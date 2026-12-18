#!/usr/bin/env python3
"""Kingdom Signal Studios Client Approval Portal MVP (v0.4.0)."""
from __future__ import annotations
import threading
import youtube_publishing as publishing
import argparse, hashlib, hmac, json, os, re, secrets, smtplib, sqlite3, ssl, sys, time, urllib.error, urllib.parse, urllib.request, http.client
from contextlib import contextmanager
from datetime import datetime, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DB_PATH = Path(os.environ.get("PORTAL_DB", ROOT / "data" / "portal.sqlite3"))
PORT = int(os.environ.get("PORT", "8080"))
HOST = os.environ.get("HOST", "0.0.0.0" if DATABASE_URL else "127.0.0.1")
SESSION_DAYS = int(os.environ.get("SESSION_DAYS", "7"))
CODE_MINUTES = int(os.environ.get("CODE_MINUTES", "10"))
APP_SECRET = os.environ.get("PORTAL_SECRET", "")
EXPECTED_ORIGIN = os.environ.get("PORTAL_ORIGIN", "").rstrip("/")
SECURE_COOKIE = os.environ.get("PORTAL_SECURE_COOKIE", "1") != "0"
YOUTUBE_CLIENT_ID = os.environ.get("YOUTUBE_CLIENT_ID", "").strip()
YOUTUBE_CLIENT_SECRET = os.environ.get("YOUTUBE_CLIENT_SECRET", "").strip()
YOUTUBE_TOKEN_ENCRYPTION_KEY = os.environ.get("YOUTUBE_TOKEN_ENCRYPTION_KEY", "").strip()
YOUTUBE_VIDEO_HOSTS = {x.strip().lower() for x in os.environ.get("YOUTUBE_VIDEO_HOSTS", "").split(",") if x.strip()}
YOUTUBE_MAX_UPLOAD_BYTES = int(os.environ.get("YOUTUBE_MAX_UPLOAD_MB", "512")) * 1024 * 1024
YOUTUBE_SCOPE = "https://www.googleapis.com/auth/youtube.readonly https://www.googleapis.com/auth/youtube.upload"
PLATFORMS = ("YouTube", "Instagram", "Facebook", "TikTok", "X")
STATUSES = {"approved": "Approved", "changes_requested": "Changes requested", "excluded": "Excluded"}


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class PGConnection:
    """Tiny compatibility layer for the MVP's SQLite-style SQL and row access."""
    def __init__(self, raw): self.raw = raw
    def __enter__(self): return self
    def __exit__(self, typ, value, tb):
        try:
            if typ: self.raw.rollback()
            else: self.raw.commit()
        finally: self.raw.close()
    def execute(self, sql, params=()):
        return self.raw.execute(sql.replace("?", "%s"), params)
    def executemany(self, sql, params_seq):
        with self.raw.cursor() as cursor:
            cursor.executemany(sql.replace("?", "%s"), params_seq)
    def executescript(self, sql):
        for statement in sql.split(";"):
            if statement.strip(): self.raw.execute(statement)

@contextmanager
def db():
    if DATABASE_URL:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as e:
            raise RuntimeError("PostgreSQL support requires dependencies from requirements.txt") from e
        with psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10) as raw:
            yield PGConnection(raw)
    else:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(DB_PATH, timeout=15)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA journal_mode=WAL")
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()

def init_db():
    with db() as c:
        schema = """
        CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('client','admin')), display_name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS login_codes(email TEXT PRIMARY KEY REFERENCES users(email) ON DELETE CASCADE, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, sent_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, email TEXT NOT NULL REFERENCES users(email) ON DELETE CASCADE, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS posts(id TEXT PRIMARY KEY, client_email TEXT NOT NULL REFERENCES users(email), title TEXT NOT NULL, caption TEXT NOT NULL, video_url TEXT NOT NULL DEFAULT '', version TEXT NOT NULL, content_id TEXT NOT NULL, scheduled_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS post_platforms(post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE, platform TEXT NOT NULL, PRIMARY KEY(post_id, platform));
        CREATE TABLE IF NOT EXISTS current_decisions(post_id TEXT NOT NULL, platform TEXT NOT NULL, status TEXT NOT NULL, category TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', content_id TEXT NOT NULL, actor_email TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(post_id, platform), FOREIGN KEY(post_id, platform) REFERENCES post_platforms(post_id, platform) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS decision_events(id INTEGER PRIMARY KEY AUTOINCREMENT, post_id TEXT NOT NULL, platform TEXT NOT NULL, status TEXT NOT NULL, category TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', content_id TEXT NOT NULL, actor_email TEXT NOT NULL, created_at TEXT NOT NULL, FOREIGN KEY(post_id, platform) REFERENCES post_platforms(post_id, platform) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS youtube_connections(email TEXT PRIMARY KEY REFERENCES users(email) ON DELETE CASCADE, encrypted_refresh_token TEXT NOT NULL, channel_id TEXT NOT NULL, channel_title TEXT NOT NULL, scope TEXT NOT NULL, connected_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS oauth_states(state_hash TEXT PRIMARY KEY, email TEXT NOT NULL REFERENCES users(email) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS youtube_uploads(post_id TEXT PRIMARY KEY REFERENCES posts(id) ON DELETE CASCADE, video_id TEXT NOT NULL, privacy TEXT NOT NULL, uploaded_at TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS events_created_idx ON decision_events(created_at DESC);
        """
        if DATABASE_URL:
            schema = schema.replace("id INTEGER PRIMARY KEY AUTOINCREMENT", "id BIGSERIAL PRIMARY KEY")
        c.executescript(schema)
        publishing.initialize(c, bool(DATABASE_URL))

def normalized_email(s):
    s = str(s or "").strip().lower()
    return s if len(s) <= 254 and re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", s) else ""

def secret_ready():
    return len(APP_SECRET) >= 32

def code_digest(email, code):
    return hmac.new(APP_SECRET.encode(), f"{email}:{code}".encode(), hashlib.sha256).hexdigest()

def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def send_code(email, code):
    host = os.environ.get("SMTP_HOST", "")
    if not host:
        raise RuntimeError("SMTP is not configured; login email was not sent.")
    port = int(os.environ.get("SMTP_PORT", "465"))
    user = os.environ.get("SMTP_USER", "")
    password = os.environ.get("SMTP_PASSWORD", "")
    sender = os.environ.get("SMTP_FROM", user)
    msg = EmailMessage()
    msg["Subject"] = "Your Kingdom Signal Studios sign-in code"
    msg["From"] = sender
    msg["To"] = email
    msg.set_content(f"Your sign-in code is {code}. It expires in {CODE_MINUTES} minutes. If you did not request it, you can ignore this email.")
    if os.environ.get("SMTP_STARTTLS", "0") == "1":
        with smtplib.SMTP(host, port, timeout=15) as s:
            s.ehlo(); s.starttls(context=ssl.create_default_context()); s.ehlo()
            if user: s.login(user, password)
            s.send_message(msg)
    else:
        with smtplib.SMTP_SSL(host, port, timeout=15, context=ssl.create_default_context()) as s:
            if user: s.login(user, password)
            s.send_message(msg)

class Handler(BaseHTTPRequestHandler):
    server_version = "KSSPortal/0.8"
    def log_message(self, fmt, *args):
        message=fmt % args
        message=re.sub(r'((?:GET|POST) )/oauth/youtube/callback[^ ]*',r'\1/oauth/youtube/callback',message)
        sys.stderr.write("%s - %s\n" % (self.address_string(), message))
    def send_bytes(self, status, body, mime, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https:; media-src 'self' https:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        self.send_header("Cache-Control", "no-store")
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(body)
    def json(self, status, data, extra=None):
        self.send_bytes(status, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8", extra)
    def body_json(self):
        try:
            n=int(self.headers.get("Content-Length","0"))
            if n > 20000: return None
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception: return None
    def same_origin(self):
        origin=self.headers.get("Origin", "")
        if not origin: return True
        if EXPECTED_ORIGIN: return origin.rstrip("/") == EXPECTED_ORIGIN
        return origin == f"{self.headers.get('X-Forwarded-Proto','http')}://{self.headers.get('Host','')}" or origin == f"http://{self.headers.get('Host','')}" or origin == f"https://{self.headers.get('Host','')}"
    def cookie_token(self):
        raw=self.headers.get("Cookie","")
        for part in raw.split(";"):
            k,sep,v=part.strip().partition("=")
            if sep and k=="kss_portal": return v
        return ""
    def user(self):
        token=self.cookie_token()
        if not token: return None
        with db() as c:
            row=c.execute("SELECT u.email,u.role,u.display_name FROM sessions s JOIN users u ON u.email=s.email WHERE s.token_hash=? AND s.expires_at>?",(token_digest(token),int(time.time()))).fetchone()
            return dict(row) if row else None
    def do_GET(self):
        parsed=urlparse(self.path); path=parsed.path
        if path=="/oauth/youtube/callback": self.youtube_callback(urllib.parse.parse_qs(parsed.query,keep_blank_values=True)); return
        if path=="/oauth/youtube/connect":
            u=self.user()
            if not u: self.redirect("/?youtube=signin_required"); return
            if u["role"]!="client": self.redirect("/?youtube=client_account_required"); return
            if not self.youtube_configured(): self.redirect("/?youtube=not_configured"); return
            state=secrets.token_urlsafe(32)
            with db() as c:
                c.execute("DELETE FROM oauth_states WHERE expires_at<=?",(int(time.time()),))
                c.execute("INSERT INTO oauth_states(state_hash,email,expires_at) VALUES(?,?,?)",(token_digest(state),u["email"],int(time.time())+600))
            params={"client_id":YOUTUBE_CLIENT_ID,"redirect_uri":self.youtube_redirect_uri(),"response_type":"code","scope":YOUTUBE_SCOPE,"access_type":"offline","include_granted_scopes":"true","prompt":"consent select_account","state":state}
            cookie="kss_oauth_state="+state+"; Path=/oauth/youtube/callback; HttpOnly; SameSite=Lax; Max-Age=600"+("; Secure" if SECURE_COOKIE else "")
            self.redirect("https://accounts.google.com/o/oauth2/v2/auth?"+urllib.parse.urlencode(params),{"Set-Cookie":cookie}); return
        if path=="/":
            f=STATIC/"index.html"; self.send_bytes(200,f.read_bytes(),"text/html; charset=utf-8"); return
        if path.startswith("/static/"):
            name=path.removeprefix("/static/")
            if name not in ("app.js","style.css","brand.png"): self.json(404,{"error":"Not found"}); return
            f=STATIC/name
            if f.exists(): self.send_bytes(200,f.read_bytes(),{".js":"text/javascript; charset=utf-8",".css":"text/css; charset=utf-8",".png":"image/png"}[f.suffix]); return
        if path=="/api/me":
            u=self.user(); self.json(200,{"user":u}); return
        if path=="/api/youtube/status":
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            if u["role"]!="client": self.json(403,{"error":"Client account required"}); return
            with db() as c: row=c.execute("SELECT channel_id,channel_title,connected_at FROM youtube_connections WHERE email=?",(u["email"],)).fetchone()
            self.json(200,{"configured":self.youtube_configured(),"publishing_enabled":publishing.ENABLED,"connection":dict(row) if row else None}); return
        if path.startswith("/api/media/"):
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            post_id=path.removeprefix("/api/media/")
            with db() as c:
                row=c.execute("SELECT j.media FROM youtube_jobs j JOIN posts p ON p.id=j.post_id WHERE j.post_id=? AND (p.client_email=? OR ?='admin')",(post_id,u["email"],u["role"])).fetchone()
                if not row: self.json(404,{"error":"Media not found"}); return
                media=bytes(row["media"])
            size=len(media); range_header=self.headers.get("Range","")
            if range_header:
                match=re.fullmatch(r"bytes=(\d+)-(\d*)",range_header)
                if not match: self.json(416,{"error":"Invalid range"}); return
                start=int(match.group(1)); end=min(int(match.group(2)) if match.group(2) else size-1,size-1)
                if start>end or start>=size: self.json(416,{"error":"Invalid range"}); return
                self.send_bytes(206,media[start:end+1],"video/mp4",{"Accept-Ranges":"bytes","Content-Range":f"bytes {start}-{end}/{size}"}); return
            self.send_bytes(200,media,"video/mp4",{"Accept-Ranges":"bytes"}); return
        if path=="/api/posts":
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            if u["role"]!="client": self.json(403,{"error":"Client account required"}); return
            with db() as c:
                posts=c.execute("SELECT * FROM posts WHERE client_email=? ORDER BY created_at DESC",(u["email"],)).fetchall()
                out=[]
                for p in posts:
                    platforms=c.execute("SELECT pp.platform,cd.status,cd.category,cd.note,cd.updated_at FROM post_platforms pp LEFT JOIN current_decisions cd ON cd.post_id=pp.post_id AND cd.platform=pp.platform WHERE pp.post_id=? ORDER BY pp.platform",(p["id"],)).fetchall()
                    out.append({**dict(p),"platforms":[dict(x) for x in platforms],"publication":publishing.details(c,p["id"])})
            self.json(200,{"posts":out}); return
        if path=="/api/admin/youtube/jobs":
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            if u["role"]!="admin": self.json(403,{"error":"Team account required"}); return
            with db() as c:
                rows=c.execute("""SELECT j.post_id,p.title,j.channel_title,j.due_at,j.privacy,j.state,
                    j.video_id,j.detail FROM youtube_jobs j JOIN posts p ON p.id=j.post_id
                    ORDER BY j.due_at DESC LIMIT 100""").fetchall()
            self.json(200,{"enabled":publishing.ENABLED,"jobs":[dict(r) for r in rows]}); return
        if path in ("/api/admin/reviews", "/api/admin/clients"):
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            if u["role"]!="admin": self.json(403,{"error":"Team account required"}); return
            with db() as c:
                if path=="/api/admin/clients":
                    rows=c.execute("SELECT u.email,u.display_name,u.created_at,COUNT(p.id) AS post_count FROM users u LEFT JOIN posts p ON p.client_email=u.email WHERE u.role='client' GROUP BY u.email ORDER BY u.email").fetchall()
                    self.json(200,{"clients":[dict(r) for r in rows]}); return
                current=c.execute("SELECT cd.post_id,p.title,p.client_email,p.video_url,cd.platform,cd.status,cd.category,cd.note,cd.content_id,cd.actor_email,cd.updated_at,p.version,yu.video_id AS youtube_video_id,yu.privacy AS youtube_privacy,yc.channel_title AS youtube_channel,(SELECT COUNT(*) FROM decision_events e WHERE e.post_id=cd.post_id AND e.platform=cd.platform) AS event_count FROM current_decisions cd JOIN posts p ON p.id=cd.post_id LEFT JOIN youtube_uploads yu ON yu.post_id=cd.post_id AND cd.platform='YouTube' LEFT JOIN youtube_connections yc ON yc.email=p.client_email ORDER BY cd.updated_at DESC").fetchall()
                events=c.execute("SELECT e.id,e.post_id,p.title,p.client_email,e.platform,e.status,e.category,e.note,e.content_id,e.actor_email,e.created_at,p.version FROM decision_events e JOIN posts p ON p.id=e.post_id ORDER BY e.created_at DESC LIMIT 100").fetchall()
            self.json(200,{"current":[dict(r) for r in current],"events":[dict(r) for r in events]}); return
        self.json(404,{"error":"Not found"})
    def do_POST(self):
        if not self.same_origin(): self.json(403,{"error":"Request origin rejected"}); return
        path=urlparse(self.path).path
        if path=="/api/admin/youtube/prepare":
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            if u["role"]!="admin": self.json(403,{"error":"Team account required"}); return
            query=urllib.parse.parse_qs(urlparse(self.path).query)
            post_id=(query.get("post_id") or [""])[0][:80]
            privacy=(query.get("privacy") or ["private"])[0]
            try:
                size=int(self.headers.get("Content-Length","0"))
                if self.headers.get_content_type()!="video/mp4" or not 0<size<=publishing.MAX_MEDIA:
                    raise ValueError("Upload an MP4 up to 64 MiB.")
                media=self.rfile.read(size)
                if len(media)!=size: raise ValueError("Incomplete upload.")
                with db() as c: publishing.prepare(c,post_id,media,privacy,bool(DATABASE_URL),now_iso())
                self.json(201,{"ok":True}); return
            except ValueError as e: self.json(400,{"error":str(e)}); return
        if path=="/api/admin/youtube/publish":
            self.json(409,{"error":"Direct publishing is disabled. Prepare a new review with frozen publishing details."}); return
        data=self.body_json()
        if data is None: self.json(400,{"error":"Invalid request"}); return
        if path=="/api/request-code":
            email=normalized_email(data.get("email"))
            if not email: self.json(200,{"ok":True,"message":"If this address is enabled, a sign-in code will arrive shortly."}); return
            if not secret_ready(): self.json(503,{"error":"Server secret is not configured"}); return
            now=int(time.time())
            with db() as c:
                u=c.execute("SELECT email FROM users WHERE email=?",(email,)).fetchone()
                previous=c.execute("SELECT sent_at FROM login_codes WHERE email=?",(email,)).fetchone()
                if not u or (previous and now-previous["sent_at"]<60): self.json(200,{"ok":True,"message":"If this address is enabled, a sign-in code will arrive shortly."}); return
                code=f"{secrets.randbelow(1000000):06d}"
                c.execute("INSERT INTO login_codes(email,code_hash,expires_at,attempts,sent_at) VALUES(?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0,sent_at=excluded.sent_at",(email,code_digest(email,code),now+CODE_MINUTES*60,0,now))
            try:
                if os.environ.get("PORTAL_DEV_CODE") == "1" and HOST in ("127.0.0.1", "localhost", "::1"):
                    print(f"DEV SIGN-IN CODE for {email}: {code}", flush=True)
                else:
                    send_code(email,code)
            except Exception as e:
                with db() as c: c.execute("DELETE FROM login_codes WHERE email=?",(email,))
                sys.stderr.write(f"SMTP send failed: {e}\n")
                self.json(503,{"error":"Could not send sign-in email. Contact the portal administrator."}); return
            self.json(200,{"ok":True,"message":"If this address is enabled, a sign-in code will arrive shortly."}); return
        if path=="/api/verify-code":
            email=normalized_email(data.get("email")); code=str(data.get("code","")).strip()
            if not email or not re.fullmatch(r"\d{6}",code): self.json(401,{"error":"The code is invalid or expired"}); return
            now=int(time.time())
            with db() as c:
                row=c.execute("SELECT code_hash,expires_at,attempts FROM login_codes WHERE email=?",(email,)).fetchone()
                if not row or row["expires_at"]<now or row["attempts"]>=5 or not hmac.compare_digest(row["code_hash"],code_digest(email,code)):
                    if row:
                        if row["attempts"]>=4 or row["expires_at"]<now: c.execute("DELETE FROM login_codes WHERE email=?",(email,))
                        else: c.execute("UPDATE login_codes SET attempts=attempts+1 WHERE email=?",(email,))
                    self.json(401,{"error":"The code is invalid or expired"}); return
                c.execute("DELETE FROM login_codes WHERE email=?",(email,))
                raw=secrets.token_urlsafe(32); exp=now+SESSION_DAYS*86400
                c.execute("INSERT INTO sessions(token_hash,email,expires_at,created_at) VALUES(?,?,?,?)",(token_digest(raw),email,exp,now_iso()))
                flags="Path=/; HttpOnly; SameSite=Strict; Max-Age="+str(SESSION_DAYS*86400)+("; Secure" if SECURE_COOKIE else "")
                u=c.execute("SELECT email,role,display_name FROM users WHERE email=?",(email,)).fetchone()
            self.json(200,{"ok":True,"user":dict(u)},{"Set-Cookie":"kss_portal="+raw+"; "+flags}); return
        if path=="/api/logout":
            raw=self.cookie_token()
            with db() as c:
                if raw: c.execute("DELETE FROM sessions WHERE token_hash=?",(token_digest(raw),))
            flags="kss_portal=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"+("; Secure" if SECURE_COOKIE else "")
            self.json(200,{"ok":True},{"Set-Cookie":flags}); return
        if path=="/api/youtube/disconnect":
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            if u["role"]!="client": self.json(403,{"error":"Client account required"}); return
            with db() as c: row=c.execute("SELECT encrypted_refresh_token FROM youtube_connections WHERE email=?",(u["email"],)).fetchone()
            if row and YOUTUBE_TOKEN_ENCRYPTION_KEY:
                try:
                    from cryptography.fernet import Fernet
                    refresh=Fernet(YOUTUBE_TOKEN_ENCRYPTION_KEY.encode()).decrypt(row["encrypted_refresh_token"].encode()).decode()
                    self.google_post("https://oauth2.googleapis.com/revoke",{"token":refresh})
                except Exception:
                    pass
            with db() as c: c.execute("DELETE FROM youtube_connections WHERE email=?",(u["email"],))
            self.json(200,{"ok":True}); return
        if path=="/api/admin/clients":
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            if u["role"]!="admin": self.json(403,{"error":"Team account required"}); return
            email=normalized_email(data.get("email")); name=str(data.get("name","")).strip()[:120]
            if not email: self.json(400,{"error":"Enter a valid client email"}); return
            with db() as c:
                existing=c.execute("SELECT role FROM users WHERE email=?",(email,)).fetchone()
                if existing and existing["role"]=="admin": self.json(409,{"error":"That address is already a team account"}); return
                c.execute("INSERT INTO users(email,role,display_name,created_at) VALUES(?,'client',?,?) ON CONFLICT(email) DO UPDATE SET display_name=excluded.display_name",(email,name,now_iso()))
            self.json(200,{"ok":True,"client":{"email":email,"display_name":name}}); return
        if path=="/api/admin/posts":
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            if u["role"]!="admin": self.json(403,{"error":"Team account required"}); return
            email=normalized_email(data.get("client_email")); title=str(data.get("title","")).strip()[:180]; caption=str(data.get("caption","")).strip()[:3000]
            video=str(data.get("video_url","")).strip()[:2000]; version=str(data.get("version","1")).strip()[:40] or "1"; scheduled=str(data.get("scheduled_at","")).strip()[:100]
            requested=data.get("platforms",[]); platforms=list(dict.fromkeys(x for x in requested if x in PLATFORMS)) if isinstance(requested,list) else []
            if not email or not title or not caption or not platforms: self.json(400,{"error":"Choose a client, enter a title and caption, and select at least one platform"}); return
            if video and (urlparse(video).scheme!="https" or not urlparse(video).netloc): self.json(400,{"error":"Preview URL must use HTTPS"}); return
            pid=secrets.token_urlsafe(9); cid=secrets.token_hex(4).upper()
            with db() as c:
                client=c.execute("SELECT 1 FROM users WHERE email=? AND role='client'",(email,)).fetchone()
                if not client: self.json(404,{"error":"Add this client before creating a post"}); return
                c.execute("INSERT INTO posts(id,client_email,title,caption,video_url,version,content_id,scheduled_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)",(pid,email,title,caption,video,version,cid,scheduled,now_iso()))
                c.executemany("INSERT INTO post_platforms(post_id,platform) VALUES(?,?)",[(pid,x) for x in platforms])
            self.json(201,{"ok":True,"post_id":pid,"content_id":cid}); return
        if path=="/api/decisions":
            u=self.user()
            if not u: self.json(401,{"error":"Sign in required"}); return
            if u["role"]!="client": self.json(403,{"error":"Client account required"}); return
            post_id=str(data.get("post_id", ""))[:80]; platform=str(data.get("platform", "")); status=str(data.get("status", ""))
            category=str(data.get("category", ""))[:100]; note=str(data.get("note", "")).strip()[:2000]
            if platform not in PLATFORMS or status not in STATUSES: self.json(400,{"error":"Choose a valid platform and action"}); return
            if status=="changes_requested" and (not category or not note): self.json(400,{"error":"Choose a change type and describe the change"}); return
            if status!="changes_requested": category=""; note=""
            stamp=now_iso()
            with db() as c:
                if platform=="YouTube": publishing.lock_post(c,post_id,bool(DATABASE_URL))
                p=c.execute("SELECT id,content_id FROM posts WHERE id=? AND client_email=?",(post_id,u["email"])).fetchone()
                allowed=c.execute("SELECT 1 FROM post_platforms WHERE post_id=? AND platform=?",(post_id,platform)).fetchone()
                if not p or not allowed: self.json(404,{"error":"Post or platform not found"}); return
                old=c.execute("SELECT status,category,note,content_id FROM current_decisions WHERE post_id=? AND platform=?",(post_id,platform)).fetchone()
                if old and old["status"]==status and old["category"]==category and old["note"]==note and old["content_id"]==p["content_id"]:
                    self.json(200,{"ok":True,"status":STATUSES[status],"duplicate":True,"message":"That exact decision was already saved."}); return
                if platform=="YouTube":
                    try: publishing.decide(c,post_id,status,stamp)
                    except ValueError as e: self.json(409,{"error":str(e)}); return
                c.execute("INSERT INTO current_decisions(post_id,platform,status,category,note,content_id,actor_email,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(post_id,platform) DO UPDATE SET status=excluded.status,category=excluded.category,note=excluded.note,content_id=excluded.content_id,actor_email=excluded.actor_email,updated_at=excluded.updated_at",(post_id,platform,status,category,note,p["content_id"],u["email"],stamp))
                c.execute("INSERT INTO decision_events(post_id,platform,status,category,note,content_id,actor_email,created_at) VALUES(?,?,?,?,?,?,?,?)",(post_id,platform,status,category,note,p["content_id"],u["email"],stamp))
            self.json(200,{"ok":True,"status":STATUSES[status],"saved_at":stamp}); return
        self.json(404,{"error":"Not found"})

    @staticmethod
    def youtube_configured():
        if not (YOUTUBE_CLIENT_ID and YOUTUBE_CLIENT_SECRET and YOUTUBE_TOKEN_ENCRYPTION_KEY): return False
        try:
            from cryptography.fernet import Fernet
            Fernet(YOUTUBE_TOKEN_ENCRYPTION_KEY.encode())
            return True
        except Exception: return False

    def redirect(self, location, extra=None):
        self.send_response(303); self.send_header("Location",location); self.send_header("Cache-Control","no-store")
        for k,v in (extra or {}).items(): self.send_header(k,v)
        self.end_headers()

    def youtube_redirect_uri(self):
        origin=EXPECTED_ORIGIN or ("https://" if SECURE_COOKIE else "http://")+self.headers.get("Host","")
        return origin+"/oauth/youtube/callback"

    def youtube_callback(self, query):
        if (query.get("error") or [""])[0]: self.redirect("/?youtube=denied"); return
        state=(query.get("state") or [""])[0]; code=(query.get("code") or [""])[0]
        cookies=dict(part.strip().split("=",1) for part in self.headers.get("Cookie","").split(";") if "=" in part)
        if not state or not code or not hmac.compare_digest(state,cookies.get("kss_oauth_state","")) or not self.youtube_configured():
            self.redirect("/?youtube=invalid_callback"); return
        with db() as c:
            row=c.execute("SELECT email,expires_at FROM oauth_states WHERE state_hash=?",(token_digest(state),)).fetchone()
            c.execute("DELETE FROM oauth_states WHERE state_hash=?",(token_digest(state),))
        if not row or row["expires_at"]<int(time.time()): self.redirect("/?youtube=expired"); return
        try:
            token=self.google_post("https://oauth2.googleapis.com/token",{"code":code,"client_id":YOUTUBE_CLIENT_ID,"client_secret":YOUTUBE_CLIENT_SECRET,"redirect_uri":self.youtube_redirect_uri(),"grant_type":"authorization_code"})
            access_token=token.get("access_token",""); refresh_token=token.get("refresh_token","")
            if not access_token or not refresh_token: raise ValueError("Google did not return persistent tokens")
            req=urllib.request.Request("https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true",headers={"Authorization":"Bearer "+access_token,"Accept":"application/json"})
            with urllib.request.urlopen(req,timeout=15) as response: channel_data=json.loads(response.read())
            items=channel_data.get("items") or []
            if not items: raise ValueError("No YouTube channel returned")
            if len(items)!=1 or channel_data.get("nextPageToken") or (channel_data.get("pageInfo",{}).get("totalResults",1)>1):
                self.redirect("/?youtube=multiple_channels"); return
            channel=items[0]; snippet=channel.get("snippet") or {}
            from cryptography.fernet import Fernet
            encrypted=Fernet(YOUTUBE_TOKEN_ENCRYPTION_KEY.encode()).encrypt(refresh_token.encode()).decode()
            with db() as c:
                c.execute("INSERT INTO youtube_connections(email,encrypted_refresh_token,channel_id,channel_title,scope,connected_at) VALUES(?,?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET encrypted_refresh_token=excluded.encrypted_refresh_token,channel_id=excluded.channel_id,channel_title=excluded.channel_title,scope=excluded.scope,connected_at=excluded.connected_at",(row["email"],encrypted,str(channel.get("id","")),str(snippet.get("title","YouTube channel"))[:200],YOUTUBE_SCOPE,now_iso()))
            self.redirect("/?youtube=connected")
        except Exception as e:
            sys.stderr.write("YouTube OAuth callback failed: "+type(e).__name__+"\n")
            self.redirect("/?youtube=connection_failed")

    @staticmethod
    def google_post(url, fields):
        request=urllib.request.Request(url,data=urllib.parse.urlencode(fields).encode(),headers={"Content-Type":"application/x-www-form-urlencoded","Accept":"application/json"},method="POST")
        with urllib.request.urlopen(request,timeout=15) as response:
            body=response.read()
            return json.loads(body) if body else {}

    def upload_approved_youtube_post(self, post, connection, privacy):
        from cryptography.fernet import Fernet
        url=post["video_url"]; parsed=urlparse(url); host=(parsed.hostname or "").lower()
        if parsed.scheme!="https" or host not in YOUTUBE_VIDEO_HOSTS or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("Video URL must use HTTPS on the approved YOUTUBE_VIDEO_HOSTS list")
        if not post["title"].strip() or len(post["title"].strip())>100:
            raise ValueError("YouTube title must be 1–100 characters")
        request=urllib.request.Request(url,headers={"User-Agent":"KSS-Portal/0.7","Accept":"video/*,application/octet-stream"})
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args,**kwargs): return None
        opener=urllib.request.build_opener(NoRedirect)
        import tempfile
        size=0
        with tempfile.TemporaryFile() as video:
            try: response=opener.open(request,timeout=45)
            except Exception as e: raise ValueError("Could not retrieve the approved video from its storage URL") from e
            with response:
                mime=response.headers.get_content_type()
                if not (mime.startswith("video/") or mime=="application/octet-stream"):
                    raise ValueError("The approved URL did not return a video file")
                length=response.headers.get("Content-Length")
                if length and int(length)>YOUTUBE_MAX_UPLOAD_BYTES: raise ValueError("Video exceeds YOUTUBE_MAX_UPLOAD_MB")
                while True:
                    chunk=response.read(1024*1024)
                    if not chunk: break
                    size+=len(chunk)
                    if size>YOUTUBE_MAX_UPLOAD_BYTES: raise ValueError("Video exceeds YOUTUBE_MAX_UPLOAD_MB")
                    video.write(chunk)
            if size==0: raise ValueError("The approved video file is empty")
            video.seek(0)
            refresh=Fernet(YOUTUBE_TOKEN_ENCRYPTION_KEY.encode()).decrypt(connection["encrypted_refresh_token"].encode()).decode()
            tokens=self.google_post("https://oauth2.googleapis.com/token",{"client_id":YOUTUBE_CLIENT_ID,"client_secret":YOUTUBE_CLIENT_SECRET,"refresh_token":refresh,"grant_type":"refresh_token"})
            access=tokens.get("access_token","")
            if not access: raise ValueError("Google did not issue a YouTube access token; reconnect the channel")
            metadata={"snippet":{"title":post["title"].strip(),"description":post["caption"]},"status":{"privacyStatus":privacy,"selfDeclaredMadeForKids":False}}
            query=urllib.parse.urlencode({"uploadType":"resumable","part":"snippet,status","notifySubscribers":"false"})
            start=urllib.request.Request("https://youtube.googleapis.com/upload/youtube/v3/videos?"+query,data=json.dumps(metadata).encode(),headers={"Authorization":"Bearer "+access,"Content-Type":"application/json; charset=UTF-8","X-Upload-Content-Length":str(size),"X-Upload-Content-Type":mime,"Accept":"application/json"},method="POST")
            try:
                with urllib.request.urlopen(start,timeout=30) as response: upload_url=response.headers.get("Location")
            except Exception as e: raise ValueError("YouTube did not start the upload") from e
            if not upload_url or not upload_url.startswith("https://youtube.googleapis.com/"):
                raise ValueError("YouTube returned an invalid upload endpoint")
            endpoint=urlparse(upload_url)
            if endpoint.hostname!="youtube.googleapis.com": raise ValueError("YouTube returned an invalid upload endpoint")
            conn=http.client.HTTPSConnection(endpoint.hostname,timeout=180)
            try:
                target=endpoint.path+("?"+endpoint.query if endpoint.query else "")
                conn.putrequest("PUT",target); conn.putheader("Authorization","Bearer "+access); conn.putheader("Content-Type",mime); conn.putheader("Content-Length",str(size)); conn.putheader("Accept","application/json"); conn.endheaders()
                while True:
                    chunk=video.read(1024*1024)
                    if not chunk: break
                    conn.send(chunk)
                response=conn.getresponse(); body=response.read()
                if response.status not in (200,201): raise ValueError("YouTube rejected the video upload (HTTP "+str(response.status)+")")
                result=json.loads(body)
            except Exception as e:
                if isinstance(e,ValueError): raise
                raise ValueError("YouTube video upload did not complete") from e
            finally: conn.close()
            video_id=str(result.get("id", ""))
            if not video_id: raise ValueError("YouTube did not return a video ID")
            return {"video_id":video_id}


def cli():
    parser=argparse.ArgumentParser(description="KSS Client Approval Portal")
    subs=parser.add_subparsers(dest="cmd",required=True)
    subs.add_parser("init",help="Create/update the SQLite schema")
    u=subs.add_parser("add-user",help="Enable an email address for client or team sign-in")
    u.add_argument("email"); u.add_argument("--role",choices=("client","admin"),default="client"); u.add_argument("--name",default="")
    p=subs.add_parser("add-post",help="Create a review post for an enabled client")
    p.add_argument("--client",required=True); p.add_argument("--title",required=True); p.add_argument("--caption",required=True); p.add_argument("--video-url",default=""); p.add_argument("--version",default="1"); p.add_argument("--content-id",default=""); p.add_argument("--scheduled-at",default=""); p.add_argument("--platform",action="append",choices=PLATFORMS)
    args=parser.parse_args(); init_db()
    if args.cmd=="init": print("Database initialized: PostgreSQL" if DATABASE_URL else f"Database initialized: {DB_PATH}"); return
    if args.cmd=="add-user":
        email=normalized_email(args.email)
        if not email: parser.error("email is not valid")
        with db() as c: c.execute("INSERT INTO users(email,role,display_name,created_at) VALUES(?,?,?,?) ON CONFLICT(email) DO UPDATE SET role=excluded.role,display_name=excluded.display_name",(email,args.role,args.name,now_iso()))
        print(f"Enabled {email} as {args.role}."); return
    if args.cmd=="add-post":
        email=normalized_email(args.client); video=args.video_url.strip()
        if not email: parser.error("client email is not valid")
        if video and (urlparse(video).scheme!="https" or not urlparse(video).netloc): parser.error("video URL must use HTTPS")
        cid=args.content_id.strip() or secrets.token_hex(4).upper(); pid=secrets.token_urlsafe(9)
        with db() as c:
            if not c.execute("SELECT 1 FROM users WHERE email=? AND role='client'",(email,)).fetchone(): parser.error("client must be enabled first with add-user")
            c.execute("INSERT INTO posts(id,client_email,title,caption,video_url,version,content_id,scheduled_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)",(pid,email,args.title[:180],args.caption[:3000],video,args.version[:40],cid[:40],args.scheduled_at[:100],now_iso()))
            for plat in (args.platform or list(PLATFORMS)): c.execute("INSERT INTO post_platforms(post_id,platform) VALUES(?,?)",(pid,plat))
        print(f"Created post {pid} for {email} ({cid})."); return
    parser.error("unknown command")

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1] in {"init","add-user","add-post"}: cli()
    else:
        if not secret_ready():
            raise SystemExit("Set PORTAL_SECRET to a random value of at least 32 characters before starting.")
        init_db()
        stop=threading.Event()
        threading.Thread(target=publishing.worker,args=(db,now_iso,stop),daemon=True).start()
        print(f"KSS Portal listening on {HOST}:{PORT}.")
        ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()


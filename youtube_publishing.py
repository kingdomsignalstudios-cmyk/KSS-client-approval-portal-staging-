"""Approval-bound YouTube publishing. Jobs are claimed once in the database."""
import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, build_opener, HTTPRedirectHandler, urlopen

from cryptography.fernet import Fernet

MAX_MEDIA = 64 * 1024 * 1024
UPLOAD_URL = "https://youtube.googleapis.com/upload/youtube/v3/videos?uploadType=resumable&part=snippet,status&notifySubscribers=false"
CHANNEL_URL = "https://www.googleapis.com/youtube/v3/channels"
ENABLED = os.environ.get("YOUTUBE_PUBLISH_ENABLED", "0") == "1"


def initialize(c, postgres):
    binary = "BYTEA" if postgres else "BLOB"
    c.executescript(f"""
      CREATE TABLE IF NOT EXISTS youtube_jobs(
        post_id TEXT PRIMARY KEY REFERENCES posts(id) ON DELETE CASCADE,
        channel_id TEXT NOT NULL, channel_title TEXT NOT NULL, due_at BIGINT NOT NULL,
        privacy TEXT NOT NULL, media {binary} NOT NULL, media_sha256 TEXT NOT NULL,
        state TEXT NOT NULL, attempt_id TEXT NOT NULL DEFAULT '',
        session_secret TEXT NOT NULL DEFAULT '', video_id TEXT NOT NULL DEFAULT '',
        detail TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS youtube_jobs_due ON youtube_jobs(state,due_at);
    """)


def lock_post(c, post_id, postgres):
    if postgres:
        c.execute("SELECT id FROM posts WHERE id=? FOR UPDATE", (post_id,)).fetchone()
    else:
        c.execute("UPDATE posts SET id=id WHERE id=?", (post_id,))


def parse_due(value):
    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if d.tzinfo is None:
            raise ValueError()
        return int(d.timestamp())
    except (TypeError, ValueError, OverflowError):
        raise ValueError("Posting time must include a time zone.")


def prepare(c, post_id, media, privacy, postgres, stamp):
    if privacy not in ("private", "unlisted", "public"):
        raise ValueError("Choose private, unlisted or public visibility.")
    if not media or len(media) > MAX_MEDIA:
        raise ValueError("Use an MP4 up to 64 MiB.")
    if len(media) < 12 or media[4:8] != b"ftyp":
        raise ValueError("The upload must be an MP4 file.")
    lock_post(c, post_id, postgres)
    p = c.execute("SELECT * FROM posts WHERE id=?", (post_id,)).fetchone()
    if not p:
        raise ValueError("Post not found.")
    if not c.execute("SELECT 1 FROM post_platforms WHERE post_id=? AND platform='YouTube'", (post_id,)).fetchone():
        raise ValueError("This post does not include YouTube.")
    if c.execute("SELECT 1 FROM current_decisions WHERE post_id=? AND platform='YouTube'", (post_id,)).fetchone():
        raise ValueError("This version was already reviewed. Create a new post.")
    if c.execute("SELECT 1 FROM youtube_uploads WHERE post_id=?", (post_id,)).fetchone():
        raise ValueError("This post has a previous upload record. Check YouTube Studio.")
    if c.execute("SELECT 1 FROM youtube_jobs WHERE post_id=?", (post_id,)).fetchone():
        raise ValueError("This post already has frozen publishing details.")
    due = parse_due(p["scheduled_at"])
    if due <= int(time.time()):
        raise ValueError("Choose a future posting time.")
    if not p["title"].strip() or len(p["title"]) > 100 or len(p["caption"]) > 5000:
        raise ValueError("YouTube requires a title of at most 100 characters.")
    channel = c.execute("SELECT channel_id,channel_title FROM youtube_connections WHERE email=?",
                        (p["client_email"],)).fetchone()
    if not channel:
        raise ValueError("The client must connect YouTube first.")
    c.execute("""INSERT INTO youtube_jobs(post_id,channel_id,channel_title,due_at,privacy,media,
        media_sha256,state,updated_at) VALUES(?,?,?,?,?,?,?,'awaiting',?)""",
        (post_id,channel["channel_id"],channel["channel_title"],due,privacy,media,
         hashlib.sha256(media).hexdigest(),stamp))


def details(c, post_id):
    r = c.execute("""SELECT channel_id,channel_title,due_at,privacy,media_sha256,state,video_id,detail
                     FROM youtube_jobs WHERE post_id=?""", (post_id,)).fetchone()
    return dict(r) if r else None


def decide(c, post_id, status, stamp):
    r = c.execute("SELECT state,due_at FROM youtube_jobs WHERE post_id=?", (post_id,)).fetchone()
    if not r:
        return
    if r["state"] not in ("awaiting", "queued", "changes_requested", "excluded"):
        raise ValueError("Publishing has started. This decision can no longer be changed.")
    if r["state"] in ("changes_requested", "excluded") and status == "approved":
        raise ValueError("Create a new version after a change request or exclusion.")
    if status == "approved" and r["due_at"] <= int(time.time()):
        raise ValueError("The posting time has passed. Create a new version.")
    state = {"approved":"queued","changes_requested":"changes_requested","excluded":"excluded"}[status]
    changed=c.execute("""UPDATE youtube_jobs SET state=?,updated_at=? WHERE post_id=? AND state=?
                         RETURNING post_id""", (state,stamp,post_id,r["state"])).fetchone()
    if not changed:
        raise ValueError("Publishing state changed. Refresh the page.")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = build_opener(NoRedirect())


def http(url, method, data=None, headers=None, timeout=180):
    try:
        with opener.open(Request(url, data=data, headers=headers or {}, method=method), timeout=timeout) as r:
            return r.status, r.headers, r.read()
    except HTTPError as e:
        return e.code, e.headers, e.read()


def valid_session_url(url):
    p = urlparse(url)
    return p.scheme == "https" and p.hostname in ("www.googleapis.com", "youtube.googleapis.com") and p.port in (None, 443) and not p.username and not p.password


def request_json(url, fields=None, bearer=None):
    headers={"Accept":"application/json"}
    if bearer: headers["Authorization"]="Bearer "+bearer
    data=None
    if fields is not None:
        data=urlencode(fields).encode()
        headers["Content-Type"]="application/x-www-form-urlencoded"
    with urlopen(Request(url,data=data,headers=headers),timeout=30) as r:
        return json.loads(r.read())


def access_token(c, job):
    import server
    if not (server.YOUTUBE_CLIENT_ID and server.YOUTUBE_CLIENT_SECRET and server.YOUTUBE_TOKEN_ENCRYPTION_KEY):
        raise ValueError("OAuth configuration unavailable.")
    cipher=Fernet(server.YOUTUBE_TOKEN_ENCRYPTION_KEY.encode())
    row=c.execute("""SELECT y.encrypted_refresh_token,y.channel_id FROM youtube_connections y
        JOIN posts p ON p.client_email=y.email WHERE p.id=?""", (job["post_id"],)).fetchone()
    if not row or row["channel_id"] != job["channel_id"]:
        raise ValueError("The connected channel has changed.")
    refresh=cipher.decrypt(row["encrypted_refresh_token"].encode()).decode()
    fresh=request_json("https://oauth2.googleapis.com/token",{
        "client_id":server.YOUTUBE_CLIENT_ID,"client_secret":server.YOUTUBE_CLIENT_SECRET,
        "refresh_token":refresh,"grant_type":"refresh_token"})
    token=fresh["access_token"]
    data=request_json(CHANNEL_URL+"?"+urlencode({"part":"id","mine":"true"}),bearer=token)
    channels=data.get("items",[])
    if len(channels)!=1 or data.get("nextPageToken") or channels[0]["id"]!=job["channel_id"]:
        raise ValueError("Google returned a different channel.")
    if fresh.get("refresh_token"):
        encrypted=cipher.encrypt(fresh["refresh_token"].encode()).decode()
        c.execute("""UPDATE youtube_connections SET encrypted_refresh_token=? WHERE channel_id=?
                     AND email=(SELECT client_email FROM posts WHERE id=?)""",
                  (encrypted,job["channel_id"],job["post_id"]))
    return token,cipher


def claim(c, stamp):
    row = c.execute("""UPDATE youtube_jobs SET state='uploading',attempt_id=?,updated_at=?
        WHERE post_id=(SELECT j.post_id FROM youtube_jobs j
          JOIN current_decisions d ON d.post_id=j.post_id AND d.platform='YouTube'
          WHERE j.state='queued' AND j.due_at<=? AND d.status='approved' AND d.content_id=(SELECT content_id FROM posts WHERE id=j.post_id)
          ORDER BY j.due_at LIMIT 1) AND state='queued' RETURNING post_id""",
        (os.urandom(16).hex(),stamp,int(time.time()))).fetchone()
    return row["post_id"] if row else None


def mark(db, post_id, state, detail, stamp, video_id=""):
    with db() as c:
        c.execute("""UPDATE youtube_jobs SET state=?,detail=?,video_id=?,updated_at=? WHERE post_id=?""",
                  (state,detail,video_id,stamp(),post_id))


def run_job(db, post_id, stamp, recover=False):
    """Resume only the stored Google session. Never start a second upload on uncertainty."""
    try:
        with db() as c:
            r=c.execute("""SELECT j.*,p.title,p.caption FROM youtube_jobs j
                JOIN posts p ON p.id=j.post_id JOIN current_decisions d
                ON d.post_id=j.post_id AND d.platform='YouTube'
                WHERE j.post_id=? AND j.state='uploading' AND d.status='approved' AND d.content_id=p.content_id""",(post_id,)).fetchone()
            if not r:
                raise ValueError("Approval is unavailable.")
            job=dict(r)
            media=bytes(job["media"])
            if hashlib.sha256(media).hexdigest()!=job["media_sha256"]:
                raise ValueError("Media integrity check failed.")
            token,cipher=access_token(c,job)
        auth={"Authorization":"Bearer "+token}
        if recover:
            if not job["session_secret"]:
                raise ValueError("No saved upload session. Inspect YouTube before creating another post.")
            session=cipher.decrypt(job["session_secret"].encode()).decode()
            if not valid_session_url(session):
                raise ValueError("Invalid saved upload session.")
            code,headers,body=http(session,"PUT",b"",{**auth,"Content-Length":"0",
                "Content-Range":"bytes */"+str(len(media))})
            if code in (200,201):
                vid=json.loads(body)["id"]
                mark(db,post_id,"uploaded","YouTube accepted the upload.",stamp,vid)
                return
            if code!=308:
                raise ValueError("Google could not confirm the saved upload session.")
            received=headers.get("Range","")
            match=re.fullmatch(r"bytes=0-(\d+)",received)
            if received and not match:
                raise ValueError("Unexpected upload offset.")
            offset=int(match.group(1))+1 if match else 0
            if offset>=len(media):
                raise ValueError("Upload completion is uncertain.")
        else:
            payload=json.dumps({"snippet":{"title":job["title"],"description":job["caption"],
                "categoryId":"22"},"status":{"privacyStatus":job["privacy"]}}).encode()
            code,headers,_=http(UPLOAD_URL,"POST",payload,{**auth,"Content-Type":"application/json",
                "X-Upload-Content-Type":"video/mp4","X-Upload-Content-Length":str(len(media))})
            session=headers.get("Location","")
            if code not in (200,201) or not valid_session_url(session):
                raise ValueError("Google did not return a valid upload session.")
            with db() as c:
                c.execute("UPDATE youtube_jobs SET session_secret=?,updated_at=? WHERE post_id=?",
                    (cipher.encrypt(session.encode()).decode(),stamp(),post_id))
            offset=0
        code,_,body=http(session,"PUT",media[offset:],{**auth,"Content-Type":"video/mp4",
            "Content-Length":str(len(media)-offset),
            "Content-Range":f"bytes {offset}-{len(media)-1}/{len(media)}"})
        if code not in (200,201):
            raise ValueError("Upload completion is uncertain.")
        vid=json.loads(body)["id"]
        mark(db,post_id,"uploaded","YouTube accepted the upload. Processing may still be pending.",stamp,vid)
    except Exception:
        # Never retry a fresh upload after an ambiguous network response or process crash.
        mark(db,post_id,"uncertain","Check the saved upload session or YouTube Studio before retrying.",stamp)


def refresh_uploaded(db, stamp):
    # Poll only accepted uploads. API failures leave the job for a later poll.
    with db() as c:
        rows=c.execute("SELECT post_id,video_id,privacy FROM youtube_jobs WHERE state='uploaded' AND video_id<>'' LIMIT 25").fetchall()
    for row in rows:
        try:
            with db() as c:
                job=c.execute("SELECT post_id,channel_id FROM youtube_jobs WHERE post_id=?", (row["post_id"],)).fetchone()
                token,_=access_token(c,job)
            url="https://www.googleapis.com/youtube/v3/videos?"+urlencode({"part":"status,processingDetails","id":row["video_id"]})
            items=request_json(url,bearer=token).get("items",[])
            if not items: continue
            status=items[0].get("status",{})
            processing=items[0].get("processingDetails",{}).get("processingStatus","")
            upload=status.get("uploadStatus","")
            if upload in ("failed","rejected","deleted") or processing=="failed":
                state,detail="failed","YouTube reported processing failure or rejection."
            elif upload=="processed" or processing=="succeeded":
                actual=status.get("privacyStatus","")
                if actual!=row["privacy"]:
                    state,detail="visibility_mismatch","YouTube applied a different visibility. Check YouTube Studio."
                else:
                    state,detail="processed","YouTube reports processing complete with the requested visibility."
            else: continue
            with db() as c:
                c.execute("UPDATE youtube_jobs SET state=?,detail=?,updated_at=? WHERE post_id=? AND state='uploaded'",
                          (state,detail,stamp(),row["post_id"]))
        except Exception:
            continue


def worker(db, stamp, stop):
    next_poll=0
    while not stop.is_set():
        if ENABLED:
            try:
                if time.time()>=next_poll:
                    refresh_uploaded(db,stamp)
                    next_poll=time.time()+60
                with db() as c:
                    # A stopped worker must not publish an old approval unexpectedly.
                    c.execute("""UPDATE youtube_jobs SET state='expired',detail=?,updated_at=?
                        WHERE state='queued' AND due_at<?""",
                        ("Posting window expired. Create a new review to reschedule.",stamp(),int(time.time())-300))
                    post_id=claim(c,stamp())
                if post_id:
                    run_job(db,post_id,stamp)
                    continue
            except Exception:
                pass
        stop.wait(5)


def recover_job(db, post_id, stamp):
    if not ENABLED:
        raise ValueError("Enable YOUTUBE_PUBLISH_ENABLED before recovery.")
    with db() as c:
        row=c.execute("""UPDATE youtube_jobs SET state='uploading',updated_at=?
            WHERE post_id=? AND (state='uncertain' OR
              (state='uploading' AND updated_at<?)) RETURNING post_id""",
            (stamp(),post_id,datetime.fromtimestamp(time.time()-1800,timezone.utc).isoformat(timespec="seconds"))).fetchone()
        if not row:
            raise ValueError("Job is not uncertain or the active upload may still be running.")
    run_job(db,post_id,stamp,recover=True)

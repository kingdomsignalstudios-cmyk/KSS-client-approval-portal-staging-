# Kingdom Signal Studios Client Approval Portal · v0.6.0 Render Staging Prep

This build preserves the v0.5.0 local workflow and adds an optional PostgreSQL connection for staging. With `DATABASE_URL` set, it uses PostgreSQL; without it, local runs continue to use SQLite. The client can approve, request a change, or exclude a post by platform. The team can see the latest state and a separate action history. Nothing is scheduled or published.

## Run a local test

Requires Python 3.10+; no third-party packages are needed.

1. Initialize the local database:

   ```sh
   python3 server.py init
   ```

2. Add one team account from Terminal. Use a second email address that you control; a client account and team account cannot use the same email at the same time:

   ```sh
   python3 server.py add-user team@example.com --role admin --name "KSS Team"
   ```

3. Start the local server. This command enables local-only test codes printed to Terminal:

   ```sh
   PORTAL_SECRET="local-only-test-secret-change-before-deployment-1234567890" PORTAL_DEV_CODE=1 PORTAL_SECURE_COOKIE=0 python3 server.py
   ```

   Keep this Terminal window open. Open `http://127.0.0.1:8080` in your browser and sign in with the team email. The six-digit code appears in Terminal.

4. In the team workspace, add a client using an email you can access. Create a review post and assign it to that client. For a channel test, include the channel name in the post title, choose the platforms, and use sample caption text. A private preview link is optional.

5. Sign out. Sign in with the client email; its code also appears in Terminal. Approve one platform, request a change on another, and optionally exclude a third.

6. Sign out and return to the team account. The current queue should show one row for each post/platform with its latest decision. Expand “Recent decision history” to see individual submissions. Repeating the exact same decision will not create a second history event.

Use different email addresses for team and client roles. They can both be addresses you control during this local test. To stop the app, return to the server Terminal and press Control-C.

## Local-test limits

- `PORTAL_DEV_CODE=1` prints sign-in codes to Terminal and is restricted to loopback binds. Never expose this mode to the internet.
- The local address only works on the Mac running the server; it is not a client-facing website.
- This build has no client file-upload feature. If you add a preview URL, use HTTPS from storage you control.
- Social accounts are not connected. Channel names are labels for the test only.

## Render staging setup (manual, not yet deployed)

The included `render.yaml` describes one web service and one PostgreSQL database. It does not create either until you import the project into Render and confirm the Blueprint. No live DNS change is needed until the service has been created and its hostname is known.

1. Put this `portal_mvp` folder in a private GitHub repository. Do not add `.env` files, database files, or client media.
2. In Render, choose **New → Blueprint**, connect that repository, and review the two resources shown: `kss-client-approval-staging` and `kss-client-approval-staging-db`. Confirm only after reviewing the current prices and region. The web service uses Render's Starter plan; the database uses Basic 256 MB.
3. In the web service's environment settings, provide SMTP values from a verified sender in Resend: `SMTP_HOST=smtp.resend.com`, `SMTP_PORT=465`, `SMTP_USER=resend`, `SMTP_PASSWORD` = the Resend SMTP key, `SMTP_FROM` = a verified sender address, and `SMTP_STARTTLS=0`. Keep the key private; never paste it into chat or commit it to Git.
4. Deploy and wait for the service to report healthy. Render's assigned `PORT` and `DATABASE_URL` are used automatically. The app creates the database schema on startup.
5. In the Render service Shell, run `python server.py add-user maulertc@gmail.com --role admin --name "KSS Team"` and `python server.py add-user truthcartel816@gmail.com --role client --name "Truth Cartel"`. This enables only those two logins. Sign-in codes go to those email addresses.
6. In the Render service, add the custom domain `portal-staging.kingdomsignalstudios.com`. Copy the Render hostname shown for that custom domain. In GoDaddy DNS, add a CNAME with **Name/Host** `portal-staging` and **Value/Points to** that exact Render hostname. Leave other DNS records unchanged. Then confirm `PORTAL_ORIGIN` is `https://portal-staging.kingdomsignalstudios.com` and redeploy if needed.
7. Confirm HTTPS, both sign-ins, decision persistence after restart, and that the team can see the decision history. Stop if any check fails.

## Pilot limits and safety

- This is an approval-only staging app. It does not publish, schedule, or connect social accounts.
- Use sample posts during initial staging. The current build accepts a direct HTTPS preview URL; it does not create private R2 uploads or expiring signed links. Do not put confidential client video at a publicly accessible URL. Private preview storage must be added before real client media is used.
- Keep `PORTAL_DEV_CODE=0`; it is disabled in the Render blueprint. The staging domain should only be shared with the pilot team and Truth Cartel.
- Render's database is separate from the local SQLite file. Local posts and decisions do not migrate automatically.

## Before a real client pilot

- Select the hosting provider and staging subdomain.
- Configure HTTPS, a real SMTP sender, a durable database, backups, and service secrets. Turn off `PORTAL_DEV_CODE` and set `PORTAL_SECURE_COOKIE=1`.
- Add private video storage with expiring preview links before using real client media.
- Test that each client can only see assigned content, and that decision history survives sign-out, restart, and backup restoration.
- Run the first pilot with one invited client only after those checks pass.

## CLI commands

- `python3 server.py init`
- `python3 server.py add-user EMAIL --role client|admin --name "Display name"`
- `python3 server.py add-post --client EMAIL --title TITLE --caption TEXT [--video-url HTTPS_URL] [--version 1] [--content-id ID] [--scheduled-at TEXT] [--platform YouTube] ...`
- Start the app with the environment variables above; use real SMTP settings and HTTPS for staging.

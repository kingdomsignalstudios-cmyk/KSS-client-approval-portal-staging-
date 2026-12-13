# v0.5.0 Staging Prep

- Added team workspace UI to add client accounts and create review posts without routine Terminal setup.
- Added client list and per-client post assignment.
- Added current-decision summary grouped by post and platform, with separate expandable history and unique post counts.
- Prevented identical repeated decisions from adding duplicate history events; disables action buttons while saving.
- Kept real SMTP and HTTPS deployment as configuration work; local-only code mode remains for development.
- Kept scheduling, publishing, social-account connections, and file uploads out of scope.
# v0.6.0 — Render staging prep

- Added optional PostgreSQL support via `DATABASE_URL`; local SQLite remains the default when it is unset.
- Added Render Blueprint for a web service and PostgreSQL database, secure staging defaults, and SMTP environment variables.
- Updated the team review query to use a correlated count supported by both SQLite and PostgreSQL.
- Documented deployment, initial account creation, DNS, email setup, and the preview privacy limitation.


# v0.7.0 — YouTube upload connection

- Added per-client Google OAuth connection for YouTube channel identification and video uploads.
- Encrypts refresh tokens at rest; clients can disconnect and revoke access.
- Gates uploads on the client's YouTube approval, supports explicit private/unlisted/public visibility, and asks for confirmation before public publishing.
- Streams approved video files from exact HTTPS host allowlists and prevents duplicate uploads.
- Does not schedule uploads; proposed posting time remains informational.

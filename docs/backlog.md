# Backlog

Known issues and follow-up work, most important first within each section.
When you fix one, delete its entry in the same pull request.

Measurements are from the release Docker image on a developer laptop, with
PostgreSQL on the same machine: `ab -k -n 20000 -c 50` (2026-12-14).

## Before `main` goes live

Done: Google requests time out, every response carries security headers, CI
runs the checks on every pull request, and the app refuses to start with an
`http://` `PUBLIC_URL` anywhere but localhost. What's left is outside the
code: production must be hosted behind HTTPS.

## Performance

### 1. Small static files stall about 40 ms when gyre is reached directly

- **Seen:** over keep-alive, `GET /` (389 bytes) took a median of 44 ms when
  served by gyre directly. In Docker, nginx now sits in front and the same
  page takes 1 ms (17,600 requests/s), so this only affects `just dev-api`
  or a deployment without nginx.
- **Likely cause:** gyre never sets `TCP_NODELAY`, so Nagle's algorithm holds
  a small body until the client's delayed ACK (~40 ms).
- **Where:** `crates/platform/gyre_entrypoint/src/lib.rs`, in `serve`.
- **Fix:** turn on `TCP_NODELAY` for every accepted connection, using axum's
  `ListenerExt::tap_io`. Do this before nginx keeps connections to gyre
  alive (`keepalive` in the `upstream` block), or the stall moves there.

### 2. Expired sessions are never deleted

- **Risk:** every sign-in inserts a row into `sessions`. Rows are only deleted
  on sign-out, so the table grows forever. Lookups stay fast (they use the
  primary key), but storage and backups grow.
- **Fix:** delete rows where `expires_at < now()` on a schedule, for example
  hourly in a background task at startup. Add an index on
  `sessions (expires_at)` in a new migration so the delete stays cheap.

### 3. `/api/auth/me` makes two database queries

- **Seen:** signed in, it ran at 15,900 requests/s with a 3 ms median. A
  request that makes one query ran at 26,600 requests/s with a 2 ms median.
- **Where:** `current_user` in `crates/accounts/auth/core/src/service.rs`
  (session lookup, then user lookup).
- **Fix:** add a `SessionRepo` method that returns the user in one
  `sessions JOIN users` query. It isn't urgent: `/me` runs once per page load.

The connection pool (10 connections) handled 200 concurrent signed-in
requests with no errors (p99 34 ms), so it needs no change yet.

## Security and secrets

### 4. Credentials are visible in `docker inspect`

- **Risk:** Compose passes `google.env` to the container as environment
  variables, so anyone who can run `docker inspect` on the host can read the
  client secret. That's acceptable on a personal machine. It isn't on a
  shared server.
- **Fix:** before deploying to a shared host, use Compose `secrets:` (mounted
  at `/run/secrets/...`). Teach `gyre_config` to read
  `GOOGLE_CLIENT_SECRET_FILE` as well as `GOOGLE_CLIENT_SECRET`. In
  production, use the host's secret store.

### 5. Dependabot security updates are off

- **Fix:** turn on Dependabot alerts and security updates for Cargo and npm in
  the repo settings, or add `.github/dependabot.yml`.

### 6. `/api/auth/me` and `/logout` are not rate limited

- **Seen:** in Docker, nginx limits the two sign-in steps per visitor
  address. `/api/auth/me` and `/api/auth/logout` have no limit, and neither
  does anything when gyre runs without nginx.
- **Risk:** low. Session tokens are 256 bits, so they can't be guessed, but a
  flood of `/me` requests costs two database queries each.
- **Fix:** add an nginx `limit_req` zone for `/api/auth/` with a generous
  burst (`/me` runs on every page load), or merge the in-app limiter
  (PR #10) after splitting its sign-in budget into start and callback. If you
  use PR #10 behind nginx, set `TRUSTED_PROXIES` to nginx's address.
  Otherwise every visitor shares one budget.

### 7. `chrono` is unmaintained

- **Seen:** `cargo audit` warns RUSTSEC-2026-0543, "chrono is unmaintained".
  It's a warning, not a known vulnerability, but fixes may stop coming.
- **Where:** `chrono` is a workspace dependency, used by the three `auth`
  crates and by sqlx's `chrono` feature.
- **Fix:** move to `time`, which the cookie code already uses, or to `jiff`.
  Switch sqlx to its matching feature, run `just hakari`, then `just check`.
  Until then, run `cargo audit` before each release.

## Process and setup

### 8. Google sign-in fails in local dev mode (port 5173)

- **Seen:** through `just dev-web`, Google answers "Access blocked: This app's
  request is invalid", because
  `http://localhost:5173/api/auth/google/callback` isn't an authorized
  redirect URI on the OAuth client. Docker on port 3000 works.
- **Fix:** add that URI to the OAuth client in Google Cloud Console →
  Credentials. No code change is needed.

### 9. The README says Docker runs on port 8080

- **Seen:** the local setup uses `GYRE_HOST_PORT=3000` so it matches the
  shared OAuth client, but the README and the compose default still say 8080.
- **Fix:** decide on one default port, then update the compose default, the
  README and `.env.example` to match.

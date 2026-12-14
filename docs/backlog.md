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

### 1. Small static files stall about 40 ms on reused connections

- **Seen:** over keep-alive, `GET /` (389 bytes) took a median of 44 ms and
  ran at ~1,450 requests/s. Without keep-alive it took 4–5 ms. Browsers always
  reuse connections, so every visitor pays this on the HTML page and on other
  small files.
- **Likely cause:** the server never sets `TCP_NODELAY`. The headers and a
  small body are written separately, and Nagle's algorithm holds the second
  write until the client's delayed ACK arrives (~40 ms). The 18 KB JS bundle
  is not affected.
- **Where:** `crates/platform/gyre_entrypoint/src/lib.rs`, in `serve`.
- **Fix:** turn on `TCP_NODELAY` for every accepted connection, using axum's
  `ListenerExt::tap_io`, then measure again with `ab -k`. Expect a median
  near 1 ms.

### 2. Expired sessions are never deleted

- **Risk:** every sign-in inserts a row into `sessions`. Rows are only deleted
  on sign-out, so the table grows forever. Lookups stay fast (they use the
  primary key), but storage and backups grow.
- **Fix:** delete rows where `expires_at < now()` on a schedule, for example
  hourly in a background task at startup. Add an index on
  `sessions (expires_at)` in a new migration so the delete stays cheap.

### 3. Static files are not compressed or cached

- **Seen:** the JS bundle goes out as 18.6 KB when gzip would make it 7.5 KB.
  Files under `/assets/` have content hashes in their names but no
  `Cache-Control`, so browsers recheck them on every visit.
- **Where:** `web_app` in `services/gyre_service/src/main.rs`.
- **Fix:** turn on the `compression-gzip` / `compression-br` features of
  `tower-http` and add a `CompressionLayer`, or pre-compress at build time and
  use `ServeDir::precompressed_gzip()`. Send
  `Cache-Control: public, max-age=31536000, immutable` for `/assets/*`, and
  `no-cache` for `index.html`.

### 4. `/api/auth/me` makes two database queries

- **Seen:** signed in, it ran at 15,900 requests/s with a 3 ms median. A
  request that makes one query ran at 26,600 requests/s with a 2 ms median.
- **Where:** `current_user` in `crates/accounts/auth/core/src/service.rs`
  (session lookup, then user lookup).
- **Fix:** add a `SessionRepo` method that returns the user in one
  `sessions JOIN users` query. It isn't urgent: `/me` runs once per page load.

The connection pool (10 connections) handled 200 concurrent signed-in
requests with no errors (p99 34 ms), so it needs no change yet.

## Security and secrets

### 5. Credentials are visible in `docker inspect`

- **Risk:** Compose passes `google.env` to the container as environment
  variables, so anyone who can run `docker inspect` on the host can read the
  client secret. That's acceptable on a personal machine. It isn't on a
  shared server.
- **Fix:** before deploying to a shared host, use Compose `secrets:` (mounted
  at `/run/secrets/...`). Teach `gyre_config` to read
  `GOOGLE_CLIENT_SECRET_FILE` as well as `GOOGLE_CLIENT_SECRET`. In
  production, use the host's secret store.

### 6. Dependabot security updates are off

- **Fix:** turn on Dependabot alerts and security updates for Cargo and npm in
  the repo settings, or add `.github/dependabot.yml`.

### 7. No rate limiting on the sign-in endpoints

- **Risk:** anyone can call `/api/auth/google/start`,
  `/api/auth/google/callback` and `/api/auth/me` as fast as they like. Each
  callback makes two requests to Google and writes to the database, so a
  flood can exhaust the connection pool or get the OAuth client throttled by
  Google. Session tokens are 256 bits, so guessing them is not a concern.
- **Fix:** add per-client-IP limits on `/api/auth/*`, for example with
  `tower_governor`. Something like 10 requests a minute for `google/start`
  and `google/callback`, and a higher limit for `me`. Behind a proxy, take the
  client address from the proxy's header, and only trust that header from
  the proxy.

### 8. `chrono` is unmaintained

- **Seen:** `cargo audit` warns RUSTSEC-2026-0543, "chrono is unmaintained".
  It's a warning, not a known vulnerability, but fixes may stop coming.
- **Where:** `chrono` is a workspace dependency, used by the three `auth`
  crates and by sqlx's `chrono` feature.
- **Fix:** move to `time`, which the cookie code already uses, or to `jiff`.
  Switch sqlx to its matching feature, run `just hakari`, then `just check`.
  Until then, run `cargo audit` before each release.

## Process and setup

### 9. Google sign-in fails in local dev mode (port 5173)

- **Seen:** through `just dev-web`, Google answers "Access blocked: This app's
  request is invalid", because
  `http://localhost:5173/api/auth/google/callback` isn't an authorized
  redirect URI on the OAuth client. Docker on port 3000 works.
- **Fix:** add that URI to the OAuth client in Google Cloud Console →
  Credentials. No code change is needed.

### 10. The README says Docker runs on port 8080

- **Seen:** the local setup uses `GYRE_HOST_PORT=3000` so it matches the
  shared OAuth client, but the README and the compose default still say 8080.
- **Fix:** decide on one default port, then update the compose default, the
  README and `.env.example` to match.

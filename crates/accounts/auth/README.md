# auth

Sign up and sign in with Google (OAuth 2.0 authorization code flow with PKCE),
and browser sessions.

- `core/` (`auth_core`): models, ports and the service. Decides who is signed in.
- `inbound/` (`auth_inbound`): axum routes under `/api/auth`, and cookies.
- `outbound/` (`auth_outbound`): the Google OAuth client and the PostgreSQL
  user and session stores.

## Flow

1. `GET /api/auth/google/start` creates a random `state` and PKCE verifier,
   keeps both in short-lived HttpOnly cookies, and redirects to Google.
2. Google redirects back to `GET /api/auth/google/callback?code=…&state=…`.
   The `state` must match the cookie. The code and verifier are exchanged for
   the profile (`openid email profile`).
3. The first sign-in with a Google account creates the user (sign-up); later
   ones update the name, email and picture.
4. A random session token is set in the `gyre_session` HttpOnly cookie. Only
   its SHA-256 hash is stored.
5. `GET /api/auth/me` returns the signed-in user; `POST /api/auth/logout`
   ends the session.

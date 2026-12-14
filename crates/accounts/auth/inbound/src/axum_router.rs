//! Axum router for the auth endpoints.
//!
//! Nested under `/api/auth` by `gyre_service`:
//! - `GET /google/start`: redirect to Google's consent page
//! - `GET /google/callback`: Google redirects here; signs in, then redirects to `/`
//! - `GET /me`: the signed-in user, or 401
//! - `POST /logout`: end the session

/// Google's redirect back to gyre.
pub mod google_callback;
/// Start a Google sign-in.
pub mod google_start;
/// End the session.
pub mod logout;
/// The signed-in user.
pub mod me;
#[cfg(test)]
mod test;

use std::sync::Arc;

use auth_core::{models::AuthError, ports::AuthService};
use axum::{
    Json, Router,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use axum_extra::extract::cookie::{Cookie, SameSite};
use model_error_response::ErrorResponse;

/// Cookie holding the session token.
pub const SESSION_COOKIE: &str = "gyre_session";
/// Cookie holding the OAuth `state` between start and callback.
pub const OAUTH_STATE_COOKIE: &str = "gyre_oauth_state";
/// Cookie holding the PKCE verifier between start and callback.
pub const OAUTH_VERIFIER_COOKIE: &str = "gyre_oauth_verifier";

/// Cookie holding what to do right after signing in: `gmail` (continue to
/// connecting Gmail) is the only value.
pub const AFTER_SIGN_IN_COOKIE: &str = "gyre_after_sign_in";

/// Path the OAuth cookies are sent to: only the callback needs them.
const OAUTH_COOKIE_PATH: &str = "/api/auth/google";
/// How long a sign-in may take at Google before the callback is refused.
const OAUTH_COOKIE_MAX_AGE_SECONDS: i64 = 600;

/// HTTP response mapping for auth errors on JSON endpoints.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct AuthApiError(#[from] pub AuthError);

impl IntoResponse for AuthApiError {
    fn into_response(self) -> axum::response::Response {
        let Self(error) = self;
        let status_code = match &error {
            AuthError::Unauthenticated => StatusCode::UNAUTHORIZED,
            AuthError::InvalidState | AuthError::EmailNotVerified => StatusCode::BAD_REQUEST,
            AuthError::Provider(_) => StatusCode::BAD_GATEWAY,
            AuthError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };

        if status_code.is_server_error() {
            tracing::error!(error = ?error, "auth request failed");
        }

        let body = ErrorResponse {
            message: error.to_string().into(),
        };
        (status_code, Json(body)).into_response()
    }
}

/// Router state containing the auth service.
pub struct AuthRouterState<S> {
    /// The auth service implementation.
    pub service: Arc<S>,
    /// Whether cookies get the `Secure` attribute. True whenever gyre is
    /// served over HTTPS.
    pub secure_cookies: bool,
    /// Where `?then=gmail` continues after signing in (the Gmail connect
    /// route), or `None` when this server doesn't offer Gmail.
    pub gmail_connect_path: Option<&'static str>,
}

// Derived `Clone` would require `S: Clone`; only the `Arc` is cloned.
impl<S> Clone for AuthRouterState<S> {
    fn clone(&self) -> Self {
        Self {
            service: Arc::clone(&self.service),
            secure_cookies: self.secure_cookies,
            gmail_connect_path: self.gmail_connect_path,
        }
    }
}

/// The auth routes, with their state applied. `gmail_connect_path` lets
/// sign-up continue straight to connecting Gmail (`?then=gmail`).
pub fn router<S: AuthService>(
    service: Arc<S>,
    secure_cookies: bool,
    gmail_connect_path: Option<&'static str>,
) -> Router {
    Router::new()
        .route("/google/start", get(google_start::handler::<S>))
        .route("/google/callback", get(google_callback::handler::<S>))
        .route("/me", get(me::handler::<S>))
        .route("/logout", post(logout::handler::<S>))
        .with_state(AuthRouterState {
            service,
            secure_cookies,
            gmail_connect_path,
        })
}

/// An HttpOnly, SameSite=Lax cookie. Lax (not Strict) so the cookies are
/// sent on Google's top-level redirect back to the callback.
fn http_only_cookie(
    name: &'static str,
    value: String,
    path: &'static str,
    max_age_seconds: i64,
    secure: bool,
) -> Cookie<'static> {
    Cookie::build((name, value))
        .path(path)
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::seconds(max_age_seconds))
        .build()
}

/// A cookie that deletes `name` at `path` when set: empty, already expired.
fn removal_cookie(name: &'static str, path: &'static str) -> Cookie<'static> {
    let mut cookie = Cookie::build((name, "")).path(path).build();
    cookie.make_removal();
    cookie
}

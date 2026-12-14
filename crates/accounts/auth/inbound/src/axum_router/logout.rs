//! Handler for `POST /api/auth/logout`.

use auth_core::{models::SessionToken, ports::AuthService};
use axum::{extract::State, http::StatusCode, response::IntoResponse};
use axum_extra::extract::CookieJar;

use super::{AuthApiError, AuthRouterState, SESSION_COOKIE, removal_cookie};

/// Ends the session and clears its cookie. Succeeds without a session, so
/// it is safe to repeat.
#[tracing::instrument(skip_all)]
pub async fn handler<S: AuthService>(
    State(state): State<AuthRouterState<S>>,
    jar: CookieJar,
) -> Result<impl IntoResponse, AuthApiError> {
    if let Some(cookie) = jar.get(SESSION_COOKIE) {
        let token = SessionToken(cookie.value().to_owned());
        state.service.sign_out(&token).await?;
    }

    Ok((
        jar.add(removal_cookie(SESSION_COOKIE, "/")),
        StatusCode::NO_CONTENT,
    ))
}

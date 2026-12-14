//! Handler for `GET /api/auth/me`.

use auth_core::{
    models::{AuthError, SessionToken, User},
    ports::AuthService,
};
use axum::{Json, extract::State};
use axum_extra::extract::CookieJar;

use super::{AuthApiError, AuthRouterState, SESSION_COOKIE};

/// The signed-in user, or 401 without a valid session.
#[tracing::instrument(skip_all)]
pub async fn handler<S: AuthService>(
    State(state): State<AuthRouterState<S>>,
    jar: CookieJar,
) -> Result<Json<User>, AuthApiError> {
    let token = jar
        .get(SESSION_COOKIE)
        .map(|cookie| SessionToken(cookie.value().to_owned()))
        .ok_or(AuthError::Unauthenticated)?;

    Ok(Json(state.service.current_user(&token).await?))
}

//! Handler for `GET /api/auth/google/start`.

use auth_core::ports::AuthService;
use axum::{
    extract::State,
    response::{IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;

use super::{
    AuthApiError, AuthRouterState, OAUTH_COOKIE_MAX_AGE_SECONDS, OAUTH_COOKIE_PATH,
    OAUTH_STATE_COOKIE, OAUTH_VERIFIER_COOKIE, http_only_cookie,
};

/// Keeps this sign-in's state and PKCE verifier in cookies and sends the
/// browser to Google.
#[tracing::instrument(skip_all)]
pub async fn handler<S: AuthService>(
    State(state): State<AuthRouterState<S>>,
    jar: CookieJar,
) -> Result<impl IntoResponse, AuthApiError> {
    let request = state.service.start_google_sign_in()?;

    let jar = jar
        .add(http_only_cookie(
            OAUTH_STATE_COOKIE,
            request.state,
            OAUTH_COOKIE_PATH,
            OAUTH_COOKIE_MAX_AGE_SECONDS,
            state.secure_cookies,
        ))
        .add(http_only_cookie(
            OAUTH_VERIFIER_COOKIE,
            request.pkce_verifier,
            OAUTH_COOKIE_PATH,
            OAUTH_COOKIE_MAX_AGE_SECONDS,
            state.secure_cookies,
        ));

    Ok((jar, Redirect::to(&request.url)))
}

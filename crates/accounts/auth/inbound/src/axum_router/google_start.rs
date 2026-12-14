//! Handler for `GET /api/auth/google/start`.

use auth_core::ports::AuthService;
use axum::{
    extract::{Query, State},
    response::{IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;
use serde::Deserialize;

use super::{
    AFTER_SIGN_IN_COOKIE, AuthApiError, AuthRouterState, OAUTH_COOKIE_MAX_AGE_SECONDS,
    OAUTH_COOKIE_PATH, OAUTH_STATE_COOKIE, OAUTH_VERIFIER_COOKIE, http_only_cookie, removal_cookie,
};

/// `?then=gmail`: the user chose, on the sign-up page, to import their
/// Gmail. Any other value is ignored.
#[derive(Debug, Deserialize)]
pub struct StartQuery {
    then: Option<String>,
}

/// Keeps this sign-in's state and PKCE verifier in cookies and sends the
/// browser to Google. With `?then=gmail` (and Gmail on), also remembers to
/// continue to connecting Gmail once signed in.
#[tracing::instrument(skip_all)]
pub async fn handler<S: AuthService>(
    State(state): State<AuthRouterState<S>>,
    Query(query): Query<StartQuery>,
    jar: CookieJar,
) -> Result<impl IntoResponse, AuthApiError> {
    let request = state.service.start_google_sign_in()?;

    let then_gmail = query.then.as_deref() == Some("gmail") && state.gmail_connect_path.is_some();
    let jar = if then_gmail {
        jar.add(http_only_cookie(
            AFTER_SIGN_IN_COOKIE,
            "gmail".to_owned(),
            OAUTH_COOKIE_PATH,
            OAUTH_COOKIE_MAX_AGE_SECONDS,
            state.secure_cookies,
        ))
    } else if jar.get(AFTER_SIGN_IN_COOKIE).is_some() {
        // A choice left from an earlier, abandoned sign-up doesn't carry over.
        jar.add(removal_cookie(AFTER_SIGN_IN_COOKIE, OAUTH_COOKIE_PATH))
    } else {
        jar
    };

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

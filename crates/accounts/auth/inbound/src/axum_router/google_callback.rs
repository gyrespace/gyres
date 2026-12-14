//! Handler for `GET /api/auth/google/callback`.

use auth_core::{
    models::{AuthError, GoogleCallback},
    ports::AuthService,
};
use axum::{
    extract::{Query, State},
    response::{IntoResponse, Redirect},
};
use axum_extra::extract::CookieJar;
use serde::Deserialize;

use super::{
    AuthRouterState, OAUTH_COOKIE_PATH, OAUTH_STATE_COOKIE, OAUTH_VERIFIER_COOKIE, SESSION_COOKIE,
    http_only_cookie, removal_cookie,
};

/// Query parameters Google sends to the callback.
#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    /// The authorization code, on success.
    pub code: Option<String>,
    /// The `state` issued at the start.
    pub state: Option<String>,
    /// Set instead of `code` when the user cancelled or Google refused.
    pub error: Option<String>,
}

/// Finishes the sign-in and redirects: a new account straight on to
/// connecting Gmail (when this server offers it), anyone else to `/`; to
/// `/?auth_error=<reason>` when it fails. This is a browser navigation, so
/// errors are redirects rather than JSON.
#[tracing::instrument(skip_all)]
pub async fn handler<S: AuthService>(
    State(state): State<AuthRouterState<S>>,
    Query(query): Query<CallbackQuery>,
    jar: CookieJar,
) -> impl IntoResponse {
    let issued_state = jar.get(OAUTH_STATE_COOKIE).map(|c| c.value().to_owned());
    let pkce_verifier = jar.get(OAUTH_VERIFIER_COOKIE).map(|c| c.value().to_owned());

    // The OAuth cookies are single-use: clear them whatever the outcome.
    let jar = jar
        .add(removal_cookie(OAUTH_STATE_COOKIE, OAUTH_COOKIE_PATH))
        .add(removal_cookie(OAUTH_VERIFIER_COOKIE, OAUTH_COOKIE_PATH));

    if let Some(error) = query.error {
        tracing::info!(%error, "Google sign-in was not completed");
        return (jar, error_redirect("access_denied"));
    }

    let (Some(code), Some(returned_state), Some(issued_state), Some(pkce_verifier)) =
        (query.code, query.state, issued_state, pkce_verifier)
    else {
        return (jar, error_redirect("invalid_state"));
    };

    let callback = GoogleCallback {
        code,
        returned_state,
        issued_state,
        pkce_verifier,
    };

    match state.service.complete_google_sign_in(callback).await {
        Ok(signed_in) => {
            let max_age = (signed_in.expires_at - chrono::Utc::now()).num_seconds();
            let session_cookie = http_only_cookie(
                SESSION_COOKIE,
                signed_in.session_token.0,
                "/",
                max_age,
                state.secure_cookies,
            );
            // Signing up asks for Gmail too: a new account goes straight on
            // to Google's Gmail consent (a separate grant, which the user may
            // decline), now that the session exists. Returning users land on
            // the app.
            let landing = match state.gmail_connect_path {
                Some(gmail_connect) if signed_in.is_new_user => gmail_connect,
                _ => "/",
            };
            (jar.add(session_cookie), Redirect::to(landing))
        }
        Err(error) => (jar, error_redirect(error_reason(&error))),
    }
}

/// The `auth_error` value the web app shows a message for.
fn error_reason(error: &AuthError) -> &'static str {
    match error {
        AuthError::InvalidState => "invalid_state",
        AuthError::EmailNotVerified => "email_not_verified",
        AuthError::Provider(source) => {
            tracing::warn!(error = %source, "Google sign-in failed");
            "google_error"
        }
        AuthError::Unauthenticated => "invalid_state",
        AuthError::Internal(source) => {
            tracing::error!(error = %source, "sign-in failed");
            "server_error"
        }
    }
}

fn error_redirect(reason: &str) -> Redirect {
    Redirect::to(&format!("/?auth_error={reason}"))
}

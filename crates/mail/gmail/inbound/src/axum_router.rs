//! Axum router for connecting Gmail.
//!
//! Nested under `/api/gmail` by `gyre_service`. Every route needs a signed-in
//! user (the `gyre_session` cookie):
//! - `GET /connect`: redirect to Google's consent screen for `gmail.modify`
//! - `GET /callback`: Google redirects here; stores the mailbox, then
//!   redirects to `/?gmail=connected` or `/?gmail_error=<reason>`
//! - `GET /account`: the connected mailbox, if any
//! - `DELETE /account`: disconnect (delete and revoke)
//! - `GET /messages?page_token=`: one page of the mailbox, metadata only,
//!   read live from Gmail (nothing stored)

#[cfg(test)]
mod test;

use std::{future::Future, sync::Arc};

use auth_inbound::axum_router::SESSION_COOKIE;
use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use gmail_core::{
    models::{ConnectCallback, GmailError, GmailUser},
    ports::GmailService,
};
use model_error_response::ErrorResponse;
use serde::{Deserialize, Serialize};

/// Cookie holding the OAuth `state` between connect and callback.
pub const GMAIL_STATE_COOKIE: &str = "gyre_gmail_state";
/// Cookie holding the PKCE verifier between connect and callback.
pub const GMAIL_VERIFIER_COOKIE: &str = "gyre_gmail_verifier";
/// Only the callback needs the OAuth cookies.
const OAUTH_COOKIE_PATH: &str = "/api/gmail/callback";
/// How long the user may take on Google's consent screen.
const OAUTH_COOKIE_MAX_AGE_SECONDS: i64 = 600;

/// Finds the signed-in user for a session token. Implemented by the service
/// over the auth family, so this family doesn't depend on its internals.
pub trait SessionUsers: Send + Sync + 'static {
    /// The user of the session `token` (their id and the address they
    /// signed in with), or `None` if it isn't valid.
    fn user(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<Option<GmailUser>, Box<dyn std::error::Error + Send + Sync>>> + Send;
}

struct RouterState<S, U> {
    service: Arc<S>,
    users: Arc<U>,
    secure_cookies: bool,
}

impl<S, U> Clone for RouterState<S, U> {
    fn clone(&self) -> Self {
        Self {
            service: Arc::clone(&self.service),
            users: Arc::clone(&self.users),
            secure_cookies: self.secure_cookies,
        }
    }
}

/// The Gmail routes, with their state applied.
pub fn router<S: GmailService, U: SessionUsers>(
    service: Arc<S>,
    users: Arc<U>,
    secure_cookies: bool,
) -> Router {
    Router::new()
        .route("/connect", get(connect::<S, U>))
        .route("/callback", get(callback::<S, U>))
        .route("/account", get(account::<S, U>).delete(disconnect::<S, U>))
        .route("/messages", get(messages::<S, U>))
        .with_state(RouterState {
            service,
            users,
            secure_cookies,
        })
}

/// Why a JSON request failed.
enum ApiError {
    NotSignedIn,
    BadPageToken,
    Gmail(GmailError),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ApiError::NotSignedIn => (StatusCode::UNAUTHORIZED, "not signed in".to_owned()),
            ApiError::BadPageToken => (StatusCode::BAD_REQUEST, "invalid page_token".to_owned()),
            ApiError::Gmail(GmailError::WrongMailbox) => {
                (StatusCode::CONFLICT, GmailError::WrongMailbox.to_string())
            }
            ApiError::Gmail(GmailError::NeedsReconnect) => {
                (StatusCode::CONFLICT, GmailError::NeedsReconnect.to_string())
            }
            ApiError::Gmail(GmailError::Provider(source)) => {
                tracing::warn!(error = %source, "Gmail request failed at Google");
                (
                    StatusCode::BAD_GATEWAY,
                    "Gmail is unavailable, try again".to_owned(),
                )
            }
            ApiError::Gmail(GmailError::NotConnected) => {
                (StatusCode::NOT_FOUND, GmailError::NotConnected.to_string())
            }
            ApiError::Gmail(error) => {
                tracing::error!(?error, "Gmail request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error".to_owned(),
                )
            }
        };
        (
            status,
            Json(ErrorResponse {
                message: message.into(),
            }),
        )
            .into_response()
    }
}

/// The signed-in user, or `None`. A lookup failure is a server error.
async fn signed_in<S, U: SessionUsers>(
    state: &RouterState<S, U>,
    jar: &CookieJar,
) -> Result<Option<GmailUser>, GmailError> {
    let Some(cookie) = jar.get(SESSION_COOKIE) else {
        return Ok(None);
    };
    state
        .users
        .user(cookie.value())
        .await
        .map_err(GmailError::Internal)
}

fn back_to_app(query: &str) -> Redirect {
    Redirect::to(&format!("/?{query}"))
}

#[tracing::instrument(skip_all)]
async fn connect<S: GmailService, U: SessionUsers>(
    State(state): State<RouterState<S, U>>,
    jar: CookieJar,
) -> Response {
    let user = match signed_in(&state, &jar).await {
        Ok(Some(user)) => user,
        Ok(None) => return back_to_app("gmail_error=not_signed_in").into_response(),
        Err(error) => {
            tracing::error!(?error, "session lookup failed");
            return back_to_app("gmail_error=server_error").into_response();
        }
    };
    let request = match state.service.start_connect(&user) {
        Ok(request) => request,
        Err(error) => {
            tracing::error!(?error, "starting Gmail connect failed");
            return back_to_app("gmail_error=server_error").into_response();
        }
    };
    let jar = jar
        .add(oauth_cookie(
            GMAIL_STATE_COOKIE,
            request.state,
            state.secure_cookies,
        ))
        .add(oauth_cookie(
            GMAIL_VERIFIER_COOKIE,
            request.pkce_verifier,
            state.secure_cookies,
        ));
    (jar, Redirect::to(&request.url)).into_response()
}

/// Query parameters Google sends to the callback.
#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[tracing::instrument(skip_all)]
async fn callback<S: GmailService, U: SessionUsers>(
    State(state): State<RouterState<S, U>>,
    Query(query): Query<CallbackQuery>,
    jar: CookieJar,
) -> Response {
    let issued_state = jar.get(GMAIL_STATE_COOKIE).map(|c| c.value().to_owned());
    let pkce_verifier = jar.get(GMAIL_VERIFIER_COOKIE).map(|c| c.value().to_owned());
    // Single use: clear them whatever happens.
    let jar = jar
        .add(removal_cookie(GMAIL_STATE_COOKIE))
        .add(removal_cookie(GMAIL_VERIFIER_COOKIE));

    let user = match signed_in(&state, &jar).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            tracing::info!(
                has_session_cookie = jar.get(SESSION_COOKIE).is_some(),
                "Gmail callback without a valid session"
            );
            return (jar, back_to_app("gmail_error=not_signed_in")).into_response();
        }
        Err(error) => {
            tracing::error!(?error, "session lookup failed");
            return (jar, back_to_app("gmail_error=server_error")).into_response();
        }
    };

    if let Some(error) = query.error {
        tracing::info!(%error, "Gmail access was not granted at Google");
        return (jar, back_to_app("gmail_error=access_denied")).into_response();
    }
    // Which pieces are missing, never their values.
    let present = (
        query.code.is_some(),
        query.state.is_some(),
        issued_state.is_some(),
        pkce_verifier.is_some(),
    );
    let (Some(code), Some(returned_state), Some(issued_state), Some(pkce_verifier)) =
        (query.code, query.state, issued_state, pkce_verifier)
    else {
        tracing::info!(
            code = present.0,
            state = present.1,
            state_cookie = present.2,
            verifier_cookie = present.3,
            "Gmail callback is missing the code, state or connect cookies"
        );
        return (jar, back_to_app("gmail_error=invalid_state")).into_response();
    };

    let callback = ConnectCallback {
        code,
        returned_state,
        issued_state,
        pkce_verifier,
    };
    let outcome = match state.service.complete_connect(&user, callback).await {
        Ok(_) => "gmail=connected",
        Err(error) => match error {
            GmailError::WrongMailbox => "gmail_error=wrong_account",
            GmailError::InvalidState => {
                tracing::info!("Gmail callback state didn't match the one issued");
                "gmail_error=invalid_state"
            }
            GmailError::ScopeNotGranted => "gmail_error=not_granted",
            GmailError::NoRefreshToken => "gmail_error=no_refresh_token",
            GmailError::Provider(source) => {
                tracing::warn!(error = %source, "Gmail connect failed at Google");
                "gmail_error=google_error"
            }
            GmailError::NotConnected | GmailError::NeedsReconnect | GmailError::Internal(_) => {
                tracing::error!(?error, "Gmail connect failed");
                "gmail_error=server_error"
            }
        },
    };
    (jar, back_to_app(outcome)).into_response()
}

/// `GET /account`: the mailbox, as the web app shows it.
#[derive(Serialize)]
struct AccountResponse {
    connected: bool,
    #[serde(flatten)]
    account: Option<gmail_core::models::GmailAccount>,
}

async fn account<S: GmailService, U: SessionUsers>(
    State(state): State<RouterState<S, U>>,
    jar: CookieJar,
) -> Result<Json<AccountResponse>, ApiError> {
    let user = signed_in(&state, &jar)
        .await
        .map_err(ApiError::Gmail)?
        .ok_or(ApiError::NotSignedIn)?;
    let account = state
        .service
        .account(&user)
        .await
        .map_err(ApiError::Gmail)?;
    Ok(Json(AccountResponse {
        connected: account.is_some(),
        account,
    }))
}

/// `GET /messages` query.
#[derive(Debug, Deserialize)]
struct MessagesQuery {
    page_token: Option<String>,
}

/// Gmail's page tokens are short and plain: refuse anything else before it
/// goes into a request to Google.
fn valid_page_token(token: &str) -> bool {
    (1..=256).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn messages<S: GmailService, U: SessionUsers>(
    State(state): State<RouterState<S, U>>,
    Query(query): Query<MessagesQuery>,
    jar: CookieJar,
) -> Result<Json<gmail_core::models::MessagePage>, ApiError> {
    let user = signed_in(&state, &jar)
        .await
        .map_err(ApiError::Gmail)?
        .ok_or(ApiError::NotSignedIn)?;
    if query
        .page_token
        .as_deref()
        .is_some_and(|t| !valid_page_token(t))
    {
        return Err(ApiError::BadPageToken);
    }
    let page = state
        .service
        .list_messages(&user, query.page_token)
        .await
        .map_err(ApiError::Gmail)?;
    Ok(Json(page))
}

async fn disconnect<S: GmailService, U: SessionUsers>(
    State(state): State<RouterState<S, U>>,
    jar: CookieJar,
) -> Result<StatusCode, ApiError> {
    let user = signed_in(&state, &jar)
        .await
        .map_err(ApiError::Gmail)?
        .ok_or(ApiError::NotSignedIn)?;
    state
        .service
        .disconnect(&user)
        .await
        .map_err(ApiError::Gmail)?;
    Ok(StatusCode::NO_CONTENT)
}

/// An HttpOnly, SameSite=Lax cookie for the callback only. Lax so it's sent
/// on Google's top-level redirect back.
fn oauth_cookie(name: &'static str, value: String, secure: bool) -> Cookie<'static> {
    Cookie::build((name, value))
        .path(OAUTH_COOKIE_PATH)
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::seconds(OAUTH_COOKIE_MAX_AGE_SECONDS))
        .build()
}

fn removal_cookie(name: &'static str) -> Cookie<'static> {
    let mut cookie = Cookie::build((name, "")).path(OAUTH_COOKIE_PATH).build();
    cookie.make_removal();
    cookie
}

//! Domain models for a connected Gmail mailbox.

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

/// The only Gmail scope gyres asks for: read the mailbox, and change labels
/// (trash, star, read/unread, move) when the user asks. It can't delete mail
/// permanently or touch the mailbox's settings.
pub const GMAIL_MODIFY_SCOPE: &str = "https://www.googleapis.com/auth/gmail.modify";

/// Errors returned by the Gmail service.
#[derive(Debug, thiserror::Error)]
pub enum GmailError {
    /// The OAuth `state` returned by Google does not match the one issued,
    /// or the connect flow took too long and its cookies expired.
    #[error("connect request is invalid or expired")]
    InvalidState,
    /// The user didn't grant `gmail.modify` on Google's consent screen.
    #[error("Gmail access was not granted")]
    ScopeNotGranted,
    /// Google returned no refresh token, so the mailbox can't be read later.
    #[error("Google returned no refresh token")]
    NoRefreshToken,
    /// The user has no connected mailbox.
    #[error("no Gmail mailbox is connected")]
    NotConnected,
    /// Google rejected a request.
    #[error("Google request failed")]
    Provider(Box<dyn std::error::Error + Send + Sync>),
    /// An internal error occurred.
    #[error("internal error")]
    Internal(Box<dyn std::error::Error + Send + Sync>),
}

impl GmailError {
    /// Wraps a store or system error.
    pub fn internal(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Internal(Box::new(error))
    }

    /// Wraps an error from Google.
    pub fn provider(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Provider(Box::new(error))
    }
}

/// A secret string (an OAuth token). Its `Debug` never shows it, so it
/// can't reach logs by accident.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl Secret {
    /// The value, for the one place that needs it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// A user's connected mailbox, as shown to them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GmailAccount {
    /// The gyres user who connected it.
    #[serde(skip)]
    pub user_id: Uuid,
    /// The mailbox's address, from Gmail's profile.
    pub email: String,
    /// When it was (last) connected.
    pub connected_at: DateTime<Utc>,
    /// Google stopped accepting the refresh token: the user must connect
    /// again before gyres can read the mailbox.
    pub needs_reconnect: bool,
}

/// A connected mailbox with its refresh token, as kept by the store.
#[derive(Clone, Debug)]
pub struct StoredAccount {
    /// The account.
    pub account: GmailAccount,
    /// The OAuth refresh token (encrypted at rest by the store).
    pub refresh_token: Secret,
}

/// What Google returned for an authorization code.
#[derive(Clone, Debug)]
pub struct GrantedTokens {
    /// Short-lived token for Gmail API calls.
    pub access_token: Secret,
    /// Long-lived token, present when Google issued one.
    pub refresh_token: Option<Secret>,
    /// The scopes actually granted (the user can untick some).
    pub scopes: Vec<String>,
}

/// Where to send the browser to connect Gmail, and the secrets the callback
/// must present to finish.
#[derive(Clone, Debug)]
pub struct ConnectRequest {
    /// Google's consent page URL.
    pub url: String,
    /// The CSRF token Google echoes back to the callback.
    pub state: String,
    /// The PKCE code verifier for the code exchange.
    pub pkce_verifier: String,
}

/// What Google's redirect brought back, with the values issued by
/// [`ConnectRequest`].
#[derive(Clone, Debug)]
pub struct ConnectCallback {
    /// The authorization code.
    pub code: String,
    /// The `state` Google returned.
    pub returned_state: String,
    /// The `state` issued at the start of this flow.
    pub issued_state: String,
    /// The PKCE verifier issued at the start of this flow.
    pub pkce_verifier: String,
}

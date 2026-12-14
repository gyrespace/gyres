//! Domain models for accounts and sessions.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Errors returned by the auth service.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// The OAuth `state` returned by Google does not match the one issued,
    /// or the sign-in took too long and it expired.
    #[error("sign-in request is invalid or expired")]
    InvalidState,
    /// Google has not verified the account's email address.
    #[error("the Google account's email address is not verified")]
    EmailNotVerified,
    /// Google rejected the code exchange or the profile request.
    #[error("Google sign-in failed")]
    Provider(Box<dyn std::error::Error + Send + Sync>),
    /// No valid session.
    #[error("not signed in")]
    Unauthenticated,
    /// An internal error occurred.
    #[error("internal error")]
    Internal(Box<dyn std::error::Error + Send + Sync>),
}

impl AuthError {
    /// Wraps a store or system error.
    pub fn internal(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Internal(Box::new(error))
    }
}

/// Identifies a user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UserId(pub Uuid);

impl UserId {
    /// A new, time-ordered id.
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for UserId {
    fn default() -> Self {
        Self::new()
    }
}

/// A gyre user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    /// The user's id.
    pub id: UserId,
    /// Email address, from Google.
    pub email: String,
    /// Display name, from Google.
    pub name: Option<String>,
    /// Profile picture URL, from Google.
    pub avatar_url: Option<String>,
    /// When the user signed up.
    pub created_at: DateTime<Utc>,
}

/// The profile Google returns for a signed-in account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoogleProfile {
    /// Google's stable account id (`sub`). Email addresses can change; this
    /// does not.
    pub subject: String,
    /// Email address.
    pub email: String,
    /// Whether Google has verified the email address.
    pub email_verified: bool,
    /// Display name.
    pub name: Option<String>,
    /// Profile picture URL.
    pub picture: Option<String>,
}

/// Where to send the browser to sign in with Google, and the secrets the
/// callback must present to finish.
#[derive(Clone, Debug)]
pub struct AuthorizationRequest {
    /// Google's consent page URL.
    pub url: String,
    /// The CSRF token Google echoes back to the callback.
    pub state: String,
    /// The PKCE code verifier for the code exchange.
    pub pkce_verifier: String,
}

/// What the Google callback returned, with the values issued by
/// [`AuthorizationRequest`].
#[derive(Clone, Debug)]
pub struct GoogleCallback {
    /// The authorization code from Google.
    pub code: String,
    /// The `state` Google returned.
    pub returned_state: String,
    /// The `state` issued at the start of this sign-in.
    pub issued_state: String,
    /// The PKCE verifier issued at the start of this sign-in.
    pub pkce_verifier: String,
}

/// An opaque session token, as kept in the browser's cookie.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken(pub String);

// Hand-written so tokens never reach logs.
impl std::fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}

/// The result of a successful Google sign-in.
#[derive(Debug)]
pub struct SignedIn {
    /// The signed-in user.
    pub user: User,
    /// Whether this sign-in created the user.
    pub is_new_user: bool,
    /// The new session's token.
    pub session_token: SessionToken,
    /// When the session ends.
    pub expires_at: DateTime<Utc>,
}

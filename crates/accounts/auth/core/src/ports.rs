//! Port definitions for the auth domain.

use std::future::Future;

use chrono::{DateTime, Utc};

use crate::models::{
    AuthError, AuthorizationRequest, GoogleCallback, GoogleProfile, SessionToken, SignedIn, User,
    UserId,
};

/// Google's OAuth 2.0 endpoints.
pub trait GoogleOAuthClient: Send + Sync + 'static {
    /// The error type returned when Google rejects a request.
    type Err: std::error::Error + Send + Sync + 'static;

    /// Google's consent page URL for this sign-in.
    fn authorization_url(&self, state: &str, pkce_challenge: &str) -> String;

    /// Exchanges an authorization code for the account's profile.
    fn fetch_profile(
        &self,
        code: &str,
        pkce_verifier: &str,
    ) -> impl Future<Output = Result<GoogleProfile, Self::Err>> + Send;
}

/// Storage for users.
pub trait UserRepo: Send + Sync + 'static {
    /// The error type returned by repository operations.
    type Err: std::error::Error + Send + Sync + 'static;

    /// Creates the user for `profile` with id `new_id`, or updates the
    /// existing user with the same Google subject. Returns the user and
    /// whether it was created.
    fn upsert_google_user(
        &self,
        new_id: UserId,
        profile: &GoogleProfile,
    ) -> impl Future<Output = Result<(User, bool), Self::Err>> + Send;

    /// The user with `id`, if any.
    fn find_by_id(
        &self,
        id: UserId,
    ) -> impl Future<Output = Result<Option<User>, Self::Err>> + Send;
}

/// Storage for sessions, keyed by the SHA-256 hash of their token.
pub trait SessionRepo: Send + Sync + 'static {
    /// The error type returned by repository operations.
    type Err: std::error::Error + Send + Sync + 'static;

    /// Stores a session for `user_id`.
    fn create(
        &self,
        token_hash: &[u8],
        user_id: UserId,
        expires_at: DateTime<Utc>,
    ) -> impl Future<Output = Result<(), Self::Err>> + Send;

    /// The user of the session with `token_hash`, if it exists and has not
    /// expired at `now`.
    fn find_user_id(
        &self,
        token_hash: &[u8],
        now: DateTime<Utc>,
    ) -> impl Future<Output = Result<Option<UserId>, Self::Err>> + Send;

    /// Deletes the session with `token_hash`. Deleting a missing session is
    /// not an error.
    fn delete(&self, token_hash: &[u8]) -> impl Future<Output = Result<(), Self::Err>> + Send;
}

/// The auth service.
pub trait AuthService: Send + Sync + 'static {
    /// Starts a Google sign-in: where to send the browser, and the secrets
    /// to keep until the callback.
    fn start_google_sign_in(&self) -> Result<AuthorizationRequest, AuthError>;

    /// Finishes a Google sign-in, signing the user up on first use, and
    /// starts a session.
    fn complete_google_sign_in(
        &self,
        callback: GoogleCallback,
    ) -> impl Future<Output = Result<SignedIn, AuthError>> + Send;

    /// The user signed in with `token`.
    fn current_user(
        &self,
        token: &SessionToken,
    ) -> impl Future<Output = Result<User, AuthError>> + Send;

    /// Ends the session with `token`.
    fn sign_out(&self, token: &SessionToken) -> impl Future<Output = Result<(), AuthError>> + Send;
}

//! Port definitions for the Gmail domain.

use std::future::Future;

use uuid::Uuid;

use crate::models::{
    ConnectCallback, ConnectRequest, GmailAccount, GmailError, GmailUser, GrantedTokens,
    MessagePage, Secret, StoredAccount,
};

/// Google's OAuth endpoints and Gmail's profile endpoint, for connecting.
pub trait GmailOAuthClient: Send + Sync + 'static {
    /// The error type returned when Google rejects a request.
    type Err: std::error::Error + Send + Sync + 'static;

    /// Google's consent page URL, asking for `gmail.modify` with offline
    /// access, for the account `login_hint` (the user's own address).
    fn authorization_url(&self, state: &str, pkce_challenge: &str, login_hint: &str) -> String;

    /// Exchanges an authorization code for tokens.
    fn exchange_code(
        &self,
        code: &str,
        pkce_verifier: &str,
    ) -> impl Future<Output = Result<GrantedTokens, Self::Err>> + Send;

    /// The connected mailbox's address (`users.getProfile`).
    fn mailbox_address(
        &self,
        access_token: &Secret,
    ) -> impl Future<Output = Result<String, Self::Err>> + Send;

    /// Revokes a token at Google, ending the grant.
    fn revoke(&self, token: &Secret) -> impl Future<Output = Result<(), Self::Err>> + Send;

    /// A fresh access token for `refresh_token`. `Ok(None)` when Google no
    /// longer accepts the refresh token (`invalid_grant`).
    fn refresh_access_token(
        &self,
        refresh_token: &Secret,
    ) -> impl Future<Output = Result<Option<Secret>, Self::Err>> + Send;

    /// One page of the mailbox's messages, newest first, metadata only
    /// (From, Subject, snippet, date, unread): never a message's body.
    fn list_messages(
        &self,
        access_token: &Secret,
        page_token: Option<&str>,
        max_results: u32,
    ) -> impl Future<Output = Result<MessagePage, Self::Err>> + Send;
}

/// Storage for connected mailboxes: one per user. Implementations encrypt
/// the address and the refresh token.
pub trait GmailAccountRepo: Send + Sync + 'static {
    /// The error type returned by repository operations.
    type Err: std::error::Error + Send + Sync + 'static;

    /// Stores the user's mailbox, replacing any earlier one (and its token).
    fn upsert(
        &self,
        user_id: Uuid,
        email: &str,
        refresh_token: &Secret,
    ) -> impl Future<Output = Result<GmailAccount, Self::Err>> + Send;

    /// The user's mailbox with its refresh token, if connected.
    fn find(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = Result<Option<StoredAccount>, Self::Err>> + Send;

    /// Records that Google no longer accepts the user's refresh token.
    fn mark_needs_reconnect(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = Result<(), Self::Err>> + Send;

    /// Deletes the user's mailbox, returning its refresh token so it can be
    /// revoked. `None` if nothing was connected.
    fn delete(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = Result<Option<Secret>, Self::Err>> + Send;
}

/// The Gmail service.
pub trait GmailService: Send + Sync + 'static {
    /// Starts connecting `user`'s own mailbox: where to send the browser,
    /// and what to keep until the callback.
    fn start_connect(&self, user: &GmailUser) -> Result<ConnectRequest, GmailError>;

    /// Finishes connecting `user`'s mailbox. Refused, and nothing stored,
    /// if the mailbox Google returns isn't the user's own account.
    fn complete_connect(
        &self,
        user: &GmailUser,
        callback: ConnectCallback,
    ) -> impl Future<Output = Result<GmailAccount, GmailError>> + Send;

    /// The user's connected mailbox, if any.
    fn account(
        &self,
        user: &GmailUser,
    ) -> impl Future<Output = Result<Option<GmailAccount>, GmailError>> + Send;

    /// Disconnects: deletes the mailbox and its token, and revokes the
    /// grant at Google (unless the mailbox isn't the user's own: that grant
    /// belongs to its owner).
    fn disconnect(&self, user: &GmailUser) -> impl Future<Output = Result<(), GmailError>> + Send;

    /// One page of the user's own mailbox, read live from Gmail; nothing is
    /// stored.
    fn list_messages(
        &self,
        user: &GmailUser,
        page_token: Option<String>,
    ) -> impl Future<Output = Result<MessagePage, GmailError>> + Send;
}

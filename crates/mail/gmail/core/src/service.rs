//! Gmail service implementation.

#[cfg(test)]
mod test;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use crate::{
    models::{
        ConnectCallback, ConnectRequest, GMAIL_MODIFY_SCOPE, GmailAccount, GmailError, GmailUser,
        MessagePage, PAGE_SIZE, Secret,
    },
    ports::{GmailAccountRepo, GmailOAuthClient, GmailService},
};

/// The concrete Gmail service.
pub struct GmailServiceImpl<G, R> {
    google: G,
    accounts: R,
}

impl<G, R> GmailServiceImpl<G, R> {
    /// Creates a service over the given Google client and store.
    pub fn new(google: G, accounts: R) -> Self {
        Self { google, accounts }
    }
}

impl<G: GmailOAuthClient, R: GmailAccountRepo> GmailServiceImpl<G, R> {
    /// Gives a grant back to Google. Best effort: a failure is logged, and
    /// the user can still remove access in their Google Account.
    async fn revoke(&self, token: &Secret, why: &'static str) {
        if let Err(error) = self.google.revoke(token).await {
            tracing::warn!(%error, why, "revoking the Gmail grant failed");
        }
    }
}

impl<G: GmailOAuthClient, R: GmailAccountRepo> GmailService for GmailServiceImpl<G, R> {
    fn start_connect(&self, user: &GmailUser) -> Result<ConnectRequest, GmailError> {
        let state = random_token()?;
        let pkce_verifier = random_token()?;
        let pkce_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes()));

        Ok(ConnectRequest {
            // Google pre-selects the user's own account on its chooser.
            url: self
                .google
                .authorization_url(&state, &pkce_challenge, &user.email),
            state,
            pkce_verifier,
        })
    }

    #[tracing::instrument(skip_all, fields(user.id = %user.id))]
    async fn complete_connect(
        &self,
        user: &GmailUser,
        callback: ConnectCallback,
    ) -> Result<GmailAccount, GmailError> {
        // CSRF: this callback must answer a connect this browser started.
        if callback.issued_state.is_empty() || callback.returned_state != callback.issued_state {
            return Err(GmailError::InvalidState);
        }

        let tokens = self
            .google
            .exchange_code(&callback.code, &callback.pkce_verifier)
            .await
            .map_err(GmailError::provider)?;
        // Revoking either token ends the whole grant; prefer the long-lived one.
        let grant = tokens
            .refresh_token
            .clone()
            .unwrap_or_else(|| tokens.access_token.clone());

        // Google lets the user untick a scope: without gmail.modify, keep
        // nothing and give back whatever was granted.
        if !tokens.scopes.iter().any(|s| s == GMAIL_MODIFY_SCOPE) {
            self.revoke(&grant, "scope not granted").await;
            return Err(GmailError::ScopeNotGranted);
        }
        let Some(refresh_token) = tokens.refresh_token else {
            self.revoke(&grant, "no refresh token").await;
            return Err(GmailError::NoRefreshToken);
        };

        let email = match self.google.mailbox_address(&tokens.access_token).await {
            Ok(email) => email,
            Err(error) => {
                self.revoke(&refresh_token, "profile failed").await;
                return Err(GmailError::provider(error));
            }
        };

        // Only the user's own mailbox. Another account (picked on Google's
        // chooser) is dropped unstored but not revoked: revoking ends that
        // Google account's whole grant to gyres, which may be its owner's
        // own connection.
        if !user.owns(&email) {
            tracing::warn!("Gmail connect chose a mailbox other than the user's own; not stored");
            return Err(GmailError::WrongMailbox);
        }

        // Reconnecting replaces the stored token. The old one isn't revoked:
        // with the same client, that could end the new grant too.
        match self.accounts.upsert(user.id, &email, &refresh_token).await {
            Ok(account) => {
                tracing::info!("Gmail connected");
                Ok(account)
            }
            Err(error) => {
                self.revoke(&refresh_token, "store failed").await;
                Err(GmailError::internal(error))
            }
        }
    }

    async fn account(&self, user: &GmailUser) -> Result<Option<GmailAccount>, GmailError> {
        Ok(self
            .accounts
            .find(user.id)
            .await
            .map_err(GmailError::internal)?
            .map(|stored| GmailAccount {
                wrong_account: !user.owns(&stored.account.email),
                ..stored.account
            }))
    }

    #[tracing::instrument(skip_all, fields(user.id = %user.id))]
    async fn disconnect(&self, user: &GmailUser) -> Result<(), GmailError> {
        let owns = match self
            .accounts
            .find(user.id)
            .await
            .map_err(GmailError::internal)?
        {
            Some(stored) => user.owns(&stored.account.email),
            None => return Err(GmailError::NotConnected),
        };
        // Delete first: the user asked for their data to go, and that must
        // not wait on Google. Then revoke, but only the user's own grant:
        // another account's belongs to its owner.
        let token = self
            .accounts
            .delete(user.id)
            .await
            .map_err(GmailError::internal)?;
        match token {
            Some(token) if owns => self.revoke(&token, "disconnect").await,
            Some(_) => tracing::info!("disconnected another account's mailbox; not revoked"),
            None => return Err(GmailError::NotConnected),
        }
        tracing::info!("Gmail disconnected");
        Ok(())
    }

    async fn list_messages(
        &self,
        user: &GmailUser,
        page_token: Option<String>,
    ) -> Result<MessagePage, GmailError> {
        self.read_page(user, page_token).await
    }
}

impl<G: GmailOAuthClient, R: GmailAccountRepo> GmailServiceImpl<G, R> {
    /// One page of the inbox, read live: a fresh access token from the
    /// stored refresh token, then the page. A refresh token Google no longer
    /// accepts is recorded, so the user is asked to connect again.
    async fn read_page(
        &self,
        user: &GmailUser,
        page_token: Option<String>,
    ) -> Result<MessagePage, GmailError> {
        let user_id = user.id;
        let stored = self
            .accounts
            .find(user_id)
            .await
            .map_err(GmailError::internal)?
            .ok_or(GmailError::NotConnected)?;
        // Never read a mailbox that isn't the user's own, even one stored
        // before this was checked.
        if !user.owns(&stored.account.email) {
            return Err(GmailError::WrongMailbox);
        }
        if stored.account.needs_reconnect {
            return Err(GmailError::NeedsReconnect);
        }

        let Some(access_token) = self
            .google
            .refresh_access_token(&stored.refresh_token)
            .await
            .map_err(GmailError::provider)?
        else {
            self.accounts
                .mark_needs_reconnect(user_id)
                .await
                .map_err(GmailError::internal)?;
            tracing::warn!(user.id = %user_id, "Google no longer accepts the Gmail grant");
            return Err(GmailError::NeedsReconnect);
        };

        self.google
            .list_messages(&access_token, page_token.as_deref(), PAGE_SIZE)
            .await
            .map_err(GmailError::provider)
    }
}

/// 256 random bits from the OS, base64url-encoded (43 characters).
fn random_token() -> Result<String, GmailError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| GmailError::Internal(e.to_string().into()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

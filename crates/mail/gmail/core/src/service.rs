//! Gmail service implementation.

#[cfg(test)]
mod test;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    models::{
        ConnectCallback, ConnectRequest, GMAIL_MODIFY_SCOPE, GmailAccount, GmailError, MessagePage,
        PAGE_SIZE, Secret,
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
    fn start_connect(&self) -> Result<ConnectRequest, GmailError> {
        let state = random_token()?;
        let pkce_verifier = random_token()?;
        let pkce_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes()));

        Ok(ConnectRequest {
            url: self.google.authorization_url(&state, &pkce_challenge),
            state,
            pkce_verifier,
        })
    }

    #[tracing::instrument(skip_all, fields(user.id = %user_id))]
    async fn complete_connect(
        &self,
        user_id: Uuid,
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

        // Reconnecting replaces the stored token. The old one isn't revoked:
        // with the same client, that could end the new grant too.
        match self.accounts.upsert(user_id, &email, &refresh_token).await {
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

    async fn account(&self, user_id: Uuid) -> Result<Option<GmailAccount>, GmailError> {
        Ok(self
            .accounts
            .find(user_id)
            .await
            .map_err(GmailError::internal)?
            .map(|stored| stored.account))
    }

    #[tracing::instrument(skip_all, fields(user.id = %user_id))]
    async fn disconnect(&self, user_id: Uuid) -> Result<(), GmailError> {
        // Delete first: the user asked for their data to go, and that must
        // not wait on Google. Then revoke.
        let token = self
            .accounts
            .delete(user_id)
            .await
            .map_err(GmailError::internal)?;
        match token {
            Some(token) => {
                self.revoke(&token, "disconnect").await;
                tracing::info!("Gmail disconnected");
                Ok(())
            }
            None => Err(GmailError::NotConnected),
        }
    }

    async fn list_messages(
        &self,
        user_id: Uuid,
        page_token: Option<String>,
    ) -> Result<MessagePage, GmailError> {
        self.read_page(user_id, page_token).await
    }
}

impl<G: GmailOAuthClient, R: GmailAccountRepo> GmailServiceImpl<G, R> {
    /// One page of the inbox, read live: a fresh access token from the
    /// stored refresh token, then the page. A refresh token Google no longer
    /// accepts is recorded, so the user is asked to connect again.
    async fn read_page(
        &self,
        user_id: Uuid,
        page_token: Option<String>,
    ) -> Result<MessagePage, GmailError> {
        let stored = self
            .accounts
            .find(user_id)
            .await
            .map_err(GmailError::internal)?
            .ok_or(GmailError::NotConnected)?;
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

//! In-memory port implementations for tests.

use std::{collections::HashMap, sync::Mutex};

use chrono::Utc;
use uuid::Uuid;

use crate::{
    models::{GMAIL_MODIFY_SCOPE, GmailAccount, GrantedTokens, Secret, StoredAccount},
    ports::{GmailAccountRepo, GmailOAuthClient},
};

/// Error returned by the fakes when told to fail.
#[derive(Debug, thiserror::Error)]
#[error("fake failure")]
pub struct FakeError;

/// What the fake Google does for a code exchange.
#[derive(Clone, Debug)]
pub enum FakeGrant {
    /// Grants `gmail.modify` with a refresh token, for `email`.
    Full {
        /// The mailbox's address.
        email: String,
    },
    /// Grants only the given scopes (the user unticked Gmail).
    Scopes(Vec<String>),
    /// Grants `gmail.modify` but returns no refresh token.
    NoRefreshToken,
    /// The code exchange fails.
    Fails,
    /// The exchange succeeds but reading the profile fails.
    ProfileFails,
}

/// A fake Google that records what was revoked.
pub struct FakeGmailOAuthClient {
    grant: FakeGrant,
    revoked: Mutex<Vec<String>>,
    issued: Mutex<u32>,
}

impl FakeGmailOAuthClient {
    /// A Google that behaves as `grant`.
    pub fn new(grant: FakeGrant) -> Self {
        Self {
            grant,
            revoked: Mutex::new(Vec::new()),
            issued: Mutex::new(0),
        }
    }

    /// Grants `gmail.modify` for `email`.
    pub fn granting(email: &str) -> Self {
        Self::new(FakeGrant::Full {
            email: email.to_owned(),
        })
    }

    /// Tokens revoked so far.
    pub fn revoked(&self) -> Vec<String> {
        self.revoked.lock().unwrap().clone()
    }
}

impl GmailOAuthClient for FakeGmailOAuthClient {
    type Err = FakeError;

    fn authorization_url(&self, state: &str, pkce_challenge: &str) -> String {
        format!("https://accounts.google.test/auth?state={state}&code_challenge={pkce_challenge}")
    }

    async fn exchange_code(
        &self,
        _code: &str,
        _verifier: &str,
    ) -> Result<GrantedTokens, FakeError> {
        let n = {
            let mut issued = self.issued.lock().unwrap();
            *issued += 1;
            *issued
        };
        let full = |refresh: bool| GrantedTokens {
            access_token: Secret(format!("access-{n}")),
            refresh_token: refresh.then(|| Secret(format!("refresh-{n}"))),
            scopes: vec![GMAIL_MODIFY_SCOPE.to_owned()],
        };
        match &self.grant {
            FakeGrant::Full { .. } | FakeGrant::ProfileFails => Ok(full(true)),
            FakeGrant::NoRefreshToken => Ok(full(false)),
            FakeGrant::Scopes(scopes) => Ok(GrantedTokens {
                scopes: scopes.clone(),
                ..full(true)
            }),
            FakeGrant::Fails => Err(FakeError),
        }
    }

    async fn mailbox_address(&self, _access_token: &Secret) -> Result<String, FakeError> {
        match &self.grant {
            FakeGrant::Full { email } => Ok(email.clone()),
            FakeGrant::ProfileFails => Err(FakeError),
            _ => Ok("someone@example.test".to_owned()),
        }
    }

    async fn revoke(&self, token: &Secret) -> Result<(), FakeError> {
        self.revoked.lock().unwrap().push(token.0.clone());
        Ok(())
    }
}

/// An in-memory store.
#[derive(Default)]
pub struct InMemoryGmailAccountRepo {
    accounts: Mutex<HashMap<Uuid, StoredAccount>>,
    fail: bool,
}

impl InMemoryGmailAccountRepo {
    /// A store whose writes always fail.
    pub fn failing() -> Self {
        Self {
            fail: true,
            ..Self::default()
        }
    }

    /// The stored refresh token for `user_id`.
    pub fn refresh_token(&self, user_id: Uuid) -> Option<String> {
        self.accounts
            .lock()
            .unwrap()
            .get(&user_id)
            .map(|s| s.refresh_token.0.clone())
    }
}

impl GmailAccountRepo for InMemoryGmailAccountRepo {
    type Err = FakeError;

    async fn upsert(
        &self,
        user_id: Uuid,
        email: &str,
        refresh_token: &Secret,
    ) -> Result<GmailAccount, FakeError> {
        if self.fail {
            return Err(FakeError);
        }
        let account = GmailAccount {
            user_id,
            email: email.to_owned(),
            connected_at: Utc::now(),
            needs_reconnect: false,
        };
        self.accounts.lock().unwrap().insert(
            user_id,
            StoredAccount {
                account: account.clone(),
                refresh_token: refresh_token.clone(),
            },
        );
        Ok(account)
    }

    async fn find(&self, user_id: Uuid) -> Result<Option<StoredAccount>, FakeError> {
        Ok(self.accounts.lock().unwrap().get(&user_id).cloned())
    }

    async fn delete(&self, user_id: Uuid) -> Result<Option<Secret>, FakeError> {
        Ok(self
            .accounts
            .lock()
            .unwrap()
            .remove(&user_id)
            .map(|s| s.refresh_token))
    }
}

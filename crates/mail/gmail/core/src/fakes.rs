//! In-memory port implementations for tests.

use std::{collections::HashMap, sync::Mutex};

use chrono::Utc;
use uuid::Uuid;

use crate::{
    models::{
        GMAIL_MODIFY_SCOPE, GmailAccount, GrantedTokens, MessagePage, MessageSummary, Secret,
        StoredAccount,
    },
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
    refresh_rejected: bool,
    pages_read: Mutex<Vec<(String, Option<String>, u32)>>,
}

impl FakeGmailOAuthClient {
    /// A Google that behaves as `grant`.
    pub fn new(grant: FakeGrant) -> Self {
        Self {
            grant,
            revoked: Mutex::new(Vec::new()),
            issued: Mutex::new(0),
            refresh_rejected: false,
            pages_read: Mutex::new(Vec::new()),
        }
    }

    /// A Google that no longer accepts any refresh token (`invalid_grant`).
    pub fn rejecting_refresh(mut self) -> Self {
        self.refresh_rejected = true;
        self
    }

    /// Pages read: (access token, page token, page size).
    pub fn pages_read(&self) -> Vec<(String, Option<String>, u32)> {
        self.pages_read.lock().unwrap().clone()
    }

    /// The fake mailbox: page one has two messages and a next page; page
    /// "p2" has one and is the last.
    pub fn page(page_token: Option<&str>) -> MessagePage {
        let message = |n: u32, unread: bool| MessageSummary {
            id: format!("m{n}"),
            thread_id: format!("t{n}"),
            from: format!("Sender {n} <s{n}@example.test>"),
            subject: format!("Subject {n}"),
            snippet: format!("Preview {n}"),
            received_at: None,
            unread,
        };
        match page_token {
            None => MessagePage {
                messages: vec![message(1, true), message(2, false)],
                next_page_token: Some("p2".to_owned()),
            },
            Some(_) => MessagePage {
                messages: vec![message(3, false)],
                next_page_token: None,
            },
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

    fn authorization_url(&self, state: &str, pkce_challenge: &str, login_hint: &str) -> String {
        format!(
            "https://accounts.google.test/auth?state={state}&code_challenge={pkce_challenge}&login_hint={login_hint}"
        )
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

    async fn refresh_access_token(
        &self,
        refresh_token: &Secret,
    ) -> Result<Option<Secret>, FakeError> {
        Ok((!self.refresh_rejected).then(|| Secret(format!("access-for-{}", refresh_token.0))))
    }

    async fn list_messages(
        &self,
        access_token: &Secret,
        page_token: Option<&str>,
        max_results: u32,
    ) -> Result<MessagePage, FakeError> {
        self.pages_read.lock().unwrap().push((
            access_token.0.clone(),
            page_token.map(str::to_owned),
            max_results,
        ));
        Ok(Self::page(page_token))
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
            wrong_account: false,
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

    async fn mark_needs_reconnect(&self, user_id: Uuid) -> Result<(), FakeError> {
        if let Some(stored) = self.accounts.lock().unwrap().get_mut(&user_id) {
            stored.account.needs_reconnect = true;
        }
        Ok(())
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

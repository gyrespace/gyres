//! In-memory port implementations for tests.

use std::{
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use chrono::{DateTime, Utc};

use crate::{
    models::{GoogleProfile, User, UserId},
    ports::{GoogleOAuthClient, SessionRepo, UserRepo},
};

/// Error returned by the fakes when told to fail.
#[derive(Debug, thiserror::Error)]
#[error("fake failure")]
pub struct FakeError;

/// A Google client that returns a fixed profile, or always fails.
pub struct FakeGoogleOAuthClient {
    profile: Option<GoogleProfile>,
    profile_requests: AtomicUsize,
}

impl FakeGoogleOAuthClient {
    /// A client that signs in as `profile`.
    pub fn returning(profile: GoogleProfile) -> Self {
        Self {
            profile: Some(profile),
            profile_requests: AtomicUsize::new(0),
        }
    }

    /// A client whose code exchange always fails.
    pub fn failing() -> Self {
        Self {
            profile: None,
            profile_requests: AtomicUsize::new(0),
        }
    }

    /// How many times `fetch_profile` was called.
    pub fn profile_requests(&self) -> usize {
        self.profile_requests.load(Ordering::SeqCst)
    }
}

impl GoogleOAuthClient for FakeGoogleOAuthClient {
    type Err = FakeError;

    fn authorization_url(&self, state: &str, pkce_challenge: &str) -> String {
        format!("https://accounts.google.test/auth?state={state}&code_challenge={pkce_challenge}")
    }

    async fn fetch_profile(
        &self,
        _code: &str,
        _pkce_verifier: &str,
    ) -> Result<GoogleProfile, FakeError> {
        self.profile_requests.fetch_add(1, Ordering::SeqCst);
        self.profile.clone().ok_or(FakeError)
    }
}

/// Users kept in memory, keyed by Google subject.
#[derive(Default)]
pub struct InMemoryUserRepo {
    users: Mutex<HashMap<String, User>>,
}

impl UserRepo for InMemoryUserRepo {
    type Err = FakeError;

    async fn upsert_google_user(
        &self,
        new_id: UserId,
        profile: &GoogleProfile,
    ) -> Result<(User, bool), FakeError> {
        let mut users = self.users.lock().map_err(|_| FakeError)?;
        let is_new = !users.contains_key(&profile.subject);

        let user = users
            .entry(profile.subject.clone())
            .or_insert_with(|| User {
                id: new_id,
                email: profile.email.clone(),
                name: None,
                avatar_url: None,
                created_at: Utc::now(),
            });
        user.email = profile.email.clone();
        user.name = profile.name.clone();
        user.avatar_url = profile.picture.clone();

        Ok((user.clone(), is_new))
    }

    async fn find_by_id(&self, id: UserId) -> Result<Option<User>, FakeError> {
        let users = self.users.lock().map_err(|_| FakeError)?;
        Ok(users.values().find(|user| user.id == id).cloned())
    }
}

/// A stored session: its user and when it expires.
type StoredSession = (UserId, DateTime<Utc>);

/// Sessions kept in memory, keyed by token hash.
#[derive(Default)]
pub struct InMemorySessionRepo {
    sessions: Mutex<HashMap<Vec<u8>, StoredSession>>,
}

impl InMemorySessionRepo {
    /// How many sessions are stored.
    pub fn len(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }

    /// Whether no sessions are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SessionRepo for InMemorySessionRepo {
    type Err = FakeError;

    async fn create(
        &self,
        token_hash: &[u8],
        user_id: UserId,
        expires_at: DateTime<Utc>,
    ) -> Result<(), FakeError> {
        let mut sessions = self.sessions.lock().map_err(|_| FakeError)?;
        sessions.insert(token_hash.to_vec(), (user_id, expires_at));
        Ok(())
    }

    async fn find_user_id(
        &self,
        token_hash: &[u8],
        now: DateTime<Utc>,
    ) -> Result<Option<UserId>, FakeError> {
        let sessions = self.sessions.lock().map_err(|_| FakeError)?;
        Ok(sessions
            .get(token_hash)
            .filter(|(_, expires_at)| *expires_at > now)
            .map(|(user_id, _)| *user_id))
    }

    async fn delete(&self, token_hash: &[u8]) -> Result<(), FakeError> {
        let mut sessions = self.sessions.lock().map_err(|_| FakeError)?;
        sessions.remove(token_hash);
        Ok(())
    }
}

/// A verified Google profile for tests.
pub fn verified_profile(subject: &str, email: &str) -> GoogleProfile {
    GoogleProfile {
        subject: subject.to_owned(),
        email: email.to_owned(),
        email_verified: true,
        name: Some("Ada Lovelace".to_owned()),
        picture: Some("https://example.test/ada.png".to_owned()),
    }
}

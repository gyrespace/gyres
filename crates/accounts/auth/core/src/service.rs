//! Auth service implementation.

#[cfg(test)]
mod test;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};

use crate::{
    models::{
        AuthError, AuthorizationRequest, GoogleCallback, SessionToken, SignedIn, User, UserId,
    },
    ports::{AuthService, GoogleOAuthClient, SessionRepo, UserRepo},
};

/// How long a session lasts unless the user signs out.
pub const DEFAULT_SESSION_TTL: Duration = Duration::days(30);

/// The concrete auth service.
pub struct AuthServiceImpl<G, U, S> {
    google: G,
    users: U,
    sessions: S,
    session_ttl: Duration,
}

impl<G, U, S> AuthServiceImpl<G, U, S> {
    /// Creates a service over the given Google client and stores.
    pub fn new(google: G, users: U, sessions: S, session_ttl: Duration) -> Self {
        Self {
            google,
            users,
            sessions,
            session_ttl,
        }
    }
}

impl<G: GoogleOAuthClient, U: UserRepo, S: SessionRepo> AuthService for AuthServiceImpl<G, U, S> {
    fn start_google_sign_in(&self) -> Result<AuthorizationRequest, AuthError> {
        let state = random_token()?;
        let pkce_verifier = random_token()?;

        // PKCE S256: Google receives the hash now and the verifier at the
        // code exchange, so an intercepted code is useless on its own.
        let pkce_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes()));

        Ok(AuthorizationRequest {
            url: self.google.authorization_url(&state, &pkce_challenge),
            state,
            pkce_verifier,
        })
    }

    #[tracing::instrument(skip_all, fields(user.id = tracing::field::Empty))]
    async fn complete_google_sign_in(
        &self,
        callback: GoogleCallback,
    ) -> Result<SignedIn, AuthError> {
        // The state proves this callback answers a sign-in this browser
        // started (CSRF protection). Check it before calling Google.
        if callback.issued_state.is_empty() || callback.returned_state != callback.issued_state {
            return Err(AuthError::InvalidState);
        }

        let profile = self
            .google
            .fetch_profile(&callback.code, &callback.pkce_verifier)
            .await
            .map_err(|e| AuthError::Provider(Box::new(e)))?;

        if !profile.email_verified {
            return Err(AuthError::EmailNotVerified);
        }

        let (user, is_new_user) = self
            .users
            .upsert_google_user(UserId::new(), &profile)
            .await
            .map_err(AuthError::internal)?;
        tracing::Span::current().record("user.id", tracing::field::display(user.id.0));

        let session_token = SessionToken(random_token()?);
        let expires_at = Utc::now() + self.session_ttl;
        self.sessions
            .create(&hash_token(&session_token), user.id, expires_at)
            .await
            .map_err(AuthError::internal)?;

        if is_new_user {
            tracing::info!(user.id = %user.id.0, "user signed up");
        }

        Ok(SignedIn {
            user,
            is_new_user,
            session_token,
            expires_at,
        })
    }

    async fn current_user(&self, token: &SessionToken) -> Result<User, AuthError> {
        let user_id = self
            .sessions
            .find_user_id(&hash_token(token), Utc::now())
            .await
            .map_err(AuthError::internal)?
            .ok_or(AuthError::Unauthenticated)?;

        self.users
            .find_by_id(user_id)
            .await
            .map_err(AuthError::internal)?
            .ok_or(AuthError::Unauthenticated)
    }

    async fn sign_out(&self, token: &SessionToken) -> Result<(), AuthError> {
        self.sessions
            .delete(&hash_token(token))
            .await
            .map_err(AuthError::internal)
    }
}

/// 256 random bits from the OS, base64url-encoded (43 characters).
fn random_token() -> Result<String, AuthError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| AuthError::Internal(e.to_string().into()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// What the session store keys a session by.
fn hash_token(token: &SessionToken) -> Vec<u8> {
    Sha256::digest(token.0.as_bytes()).to_vec()
}

//! Google's OAuth 2.0 endpoints over HTTPS.

use std::time::Duration;

use auth_core::{models::GoogleProfile, ports::GoogleOAuthClient};
use reqwest::Url;
use serde::Deserialize;

const AUTHORIZATION_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const USERINFO_ENDPOINT: &str = "https://openidconnect.googleapis.com/v1/userinfo";

/// The scopes gyre asks for: the account id, email address, name and picture.
const SCOPES: &str = "openid email profile";

/// Longest wait for each request to Google. A sign-in makes two, so a user
/// waits at most twice this before seeing "Google sign-in failed".
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait to open a connection to Google.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a request to Google failed.
#[derive(Debug, thiserror::Error)]
pub enum GoogleClientError {
    /// The request failed or Google answered with an error status.
    #[error("request to Google failed: {0}")]
    Http(#[from] reqwest::Error),
    /// An endpoint URL is malformed.
    #[error("invalid Google endpoint URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
}

/// Talks to Google with one OAuth client's credentials.
pub struct GoogleOAuthHttpClient {
    http: reqwest::Client,
    authorization_endpoint: Url,
    token_endpoint: Url,
    userinfo_endpoint: Url,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

impl GoogleOAuthHttpClient {
    /// A client for the given credentials. `redirect_uri` must be listed
    /// under the OAuth client's authorized redirect URIs in Google Cloud.
    pub fn new(
        client_id: String,
        client_secret: String,
        redirect_uri: String,
    ) -> Result<Self, GoogleClientError> {
        Self::with_endpoints(
            [AUTHORIZATION_ENDPOINT, TOKEN_ENDPOINT, USERINFO_ENDPOINT],
            REQUEST_TIMEOUT,
            client_id,
            client_secret,
            redirect_uri,
        )
    }

    /// `new` with other endpoints (authorization, token, userinfo) and
    /// request timeout, for tests.
    fn with_endpoints(
        [authorization, token, userinfo]: [&str; 3],
        request_timeout: Duration,
        client_id: String,
        client_secret: String,
        redirect_uri: String,
    ) -> Result<Self, GoogleClientError> {
        let http = reqwest::Client::builder()
            .timeout(request_timeout)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()?;

        Ok(Self {
            http,
            authorization_endpoint: Url::parse(authorization)?,
            token_endpoint: Url::parse(token)?,
            userinfo_endpoint: Url::parse(userinfo)?,
            client_id,
            client_secret,
            redirect_uri,
        })
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct UserInfo {
    sub: String,
    email: String,
    #[serde(default)]
    email_verified: bool,
    name: Option<String>,
    picture: Option<String>,
}

impl GoogleOAuthClient for GoogleOAuthHttpClient {
    type Err = GoogleClientError;

    fn authorization_url(&self, state: &str, pkce_challenge: &str) -> String {
        let mut url = self.authorization_endpoint.clone();
        url.query_pairs_mut().extend_pairs([
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("response_type", "code"),
            ("scope", SCOPES),
            ("state", state),
            ("code_challenge", pkce_challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ]);

        url.into()
    }

    async fn fetch_profile(
        &self,
        code: &str,
        pkce_verifier: &str,
    ) -> Result<GoogleProfile, GoogleClientError> {
        let form = [
            ("code", code),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("grant_type", "authorization_code"),
            ("code_verifier", pkce_verifier),
        ];
        let token: TokenResponse = self
            .http
            .post(self.token_endpoint.clone())
            .form(&form)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let info: UserInfo = self
            .http
            .get(self.userinfo_endpoint.clone())
            .bearer_auth(&token.access_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        Ok(GoogleProfile {
            subject: info.sub,
            email: info.email,
            email_verified: info.email_verified,
            name: info.name,
            picture: info.picture,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use auth_core::ports::GoogleOAuthClient;
    use tokio::net::TcpListener;

    use super::{GoogleClientError, GoogleOAuthHttpClient};

    /// A server that accepts connections and never answers, like a hung
    /// Google endpoint.
    async fn silent_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                open.push(socket);
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn a_hung_google_fails_after_the_timeout() {
        let base = silent_server().await;
        let token = format!("{base}/token");
        let userinfo = format!("{base}/userinfo");
        let client = GoogleOAuthHttpClient::with_endpoints(
            [
                "https://accounts.google.com/o/oauth2/v2/auth",
                &token,
                &userinfo,
            ],
            Duration::from_millis(200),
            "id".into(),
            "secret".into(),
            "http://localhost:3000/api/auth/google/callback".into(),
        )
        .unwrap();

        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.fetch_profile("code", "verifier"),
        )
        .await
        .expect("fetch_profile hung instead of timing out");

        assert!(
            matches!(&result, Err(GoogleClientError::Http(e)) if e.is_timeout()),
            "expected a timeout error, got {result:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn the_real_client_builds() {
        assert!(
            GoogleOAuthHttpClient::new("id".into(), "secret".into(), "https://x/cb".into()).is_ok()
        );
    }
}

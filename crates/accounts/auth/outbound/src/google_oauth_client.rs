//! Google's OAuth 2.0 endpoints over HTTPS.

use auth_core::{models::GoogleProfile, ports::GoogleOAuthClient};
use reqwest::Url;
use serde::Deserialize;

const AUTHORIZATION_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const USERINFO_ENDPOINT: &str = "https://openidconnect.googleapis.com/v1/userinfo";

/// The scopes gyre asks for: the account id, email address, name and picture.
const SCOPES: &str = "openid email profile";

/// Why a request to Google failed.
#[derive(Debug, thiserror::Error)]
pub enum GoogleClientError {
    /// The request failed or Google answered with an error status.
    #[error("request to Google failed: {0}")]
    Http(#[from] reqwest::Error),
}

/// Talks to Google with one OAuth client's credentials.
pub struct GoogleOAuthHttpClient {
    http: reqwest::Client,
    authorization_endpoint: Url,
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
    ) -> Result<Self, url::ParseError> {
        Ok(Self {
            http: reqwest::Client::new(),
            authorization_endpoint: Url::parse(AUTHORIZATION_ENDPOINT)?,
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
            .post(TOKEN_ENDPOINT)
            .form(&form)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let info: UserInfo = self
            .http
            .get(USERINFO_ENDPOINT)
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

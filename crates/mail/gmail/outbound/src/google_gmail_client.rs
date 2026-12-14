//! Google's OAuth endpoints and Gmail's profile, over HTTPS.

use std::time::Duration;

use gmail_core::{
    models::{GMAIL_MODIFY_SCOPE, GrantedTokens, Secret},
    ports::GmailOAuthClient,
};
use reqwest::Url;
use serde::Deserialize;

const AUTHORIZATION_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const PROFILE_ENDPOINT: &str = "https://gmail.googleapis.com/gmail/v1/users/me/profile";
const REVOKE_ENDPOINT: &str = "https://oauth2.googleapis.com/revoke";

/// Longest wait for each request to Google.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait to open a connection to Google.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a request to Google failed. Never includes a token.
#[derive(Debug, thiserror::Error)]
pub enum GmailClientError {
    /// The request failed or Google answered with an error status.
    #[error("request to Google failed: {0}")]
    Http(#[from] reqwest::Error),
    /// An endpoint URL is malformed.
    #[error("invalid Google endpoint URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
}

/// The endpoints the client talks to. Only tests change them.
#[derive(Clone, Debug)]
struct Endpoints {
    authorization: Url,
    token: Url,
    profile: Url,
    revoke: Url,
}

/// Talks to Google with one OAuth client's credentials.
pub struct GoogleGmailClient {
    http: reqwest::Client,
    endpoints: Endpoints,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
}

impl GoogleGmailClient {
    /// A client for the given credentials. `redirect_uri` must be listed
    /// under the OAuth client's authorized redirect URIs in Google Cloud.
    pub fn new(
        client_id: String,
        client_secret: String,
        redirect_uri: String,
    ) -> Result<Self, GmailClientError> {
        Self::with_endpoints(
            [
                AUTHORIZATION_ENDPOINT,
                TOKEN_ENDPOINT,
                PROFILE_ENDPOINT,
                REVOKE_ENDPOINT,
            ],
            client_id,
            client_secret,
            redirect_uri,
        )
    }

    fn with_endpoints(
        [authorization, token, profile, revoke]: [&str; 4],
        client_id: String,
        client_secret: String,
        redirect_uri: String,
    ) -> Result<Self, GmailClientError> {
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .connect_timeout(CONNECT_TIMEOUT)
                .build()?,
            endpoints: Endpoints {
                authorization: Url::parse(authorization)?,
                token: Url::parse(token)?,
                profile: Url::parse(profile)?,
                revoke: Url::parse(revoke)?,
            },
            client_id,
            client_secret,
            redirect_uri,
        })
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    #[serde(default)]
    scope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    email_address: String,
}

impl GmailOAuthClient for GoogleGmailClient {
    type Err = GmailClientError;

    fn authorization_url(&self, state: &str, pkce_challenge: &str) -> String {
        let mut url = self.endpoints.authorization.clone();
        url.query_pairs_mut().extend_pairs([
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("response_type", "code"),
            // Gmail only: sign-in's openid/email/profile grant is separate,
            // and isn't folded in (no include_granted_scopes).
            ("scope", GMAIL_MODIFY_SCOPE),
            // A refresh token, to read the mailbox while the user is away.
            ("access_type", "offline"),
            // Always show consent, so Google always issues a refresh token.
            ("prompt", "consent"),
            ("state", state),
            ("code_challenge", pkce_challenge),
            ("code_challenge_method", "S256"),
        ]);
        url.into()
    }

    async fn exchange_code(
        &self,
        code: &str,
        pkce_verifier: &str,
    ) -> Result<GrantedTokens, GmailClientError> {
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
            .post(self.endpoints.token.clone())
            .form(&form)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        Ok(GrantedTokens {
            access_token: Secret(token.access_token),
            refresh_token: token.refresh_token.map(Secret),
            scopes: token.scope.split_whitespace().map(str::to_owned).collect(),
        })
    }

    async fn mailbox_address(&self, access_token: &Secret) -> Result<String, GmailClientError> {
        let profile: Profile = self
            .http
            .get(self.endpoints.profile.clone())
            .bearer_auth(access_token.expose())
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(profile.email_address)
    }

    async fn revoke(&self, token: &Secret) -> Result<(), GmailClientError> {
        self.http
            .post(self.endpoints.revoke.clone())
            .form(&[("token", token.expose())])
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Form, Json, Router,
        extract::State,
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use gmail_core::{
        models::{GMAIL_MODIFY_SCOPE, Secret},
        ports::GmailOAuthClient,
    };
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::GoogleGmailClient;

    type Seen = Arc<Mutex<Vec<String>>>;

    /// A fake Google on localhost that records what it was sent.
    async fn fake_google(token_body: serde_json::Value) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let app = Router::new()
            .route(
                "/token",
                post(
                    |State((seen, body)): State<(Seen, serde_json::Value)>,
                     Form(form): Form<Vec<(String, String)>>| async move {
                        seen.lock().unwrap().push(format!("token {form:?}"));
                        Json(body)
                    },
                ),
            )
            .route(
                "/profile",
                get(|State((seen, _)): State<(Seen, serde_json::Value)>, headers: HeaderMap| async move {
                    let auth = headers["authorization"].to_str().unwrap().to_owned();
                    seen.lock().unwrap().push(format!("profile {auth}"));
                    if auth == "Bearer good-access" {
                        Ok(Json(json!({"emailAddress": "ada@gmail.test", "messagesTotal": 3})))
                    } else {
                        Err(StatusCode::UNAUTHORIZED)
                    }
                }),
            )
            .route(
                "/revoke",
                post(
                    |State((seen, _)): State<(Seen, serde_json::Value)>,
                     Form(form): Form<Vec<(String, String)>>| async move {
                        seen.lock().unwrap().push(format!("revoke {form:?}"));
                        StatusCode::OK
                    },
                ),
            )
            .with_state((seen.clone(), token_body));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, seen)
    }

    fn client(base: &str) -> GoogleGmailClient {
        GoogleGmailClient::with_endpoints(
            [
                "https://accounts.google.com/o/oauth2/v2/auth",
                &format!("{base}/token"),
                &format!("{base}/profile"),
                &format!("{base}/revoke"),
            ],
            "client-id".into(),
            "client-secret".into(),
            "http://localhost:3000/api/gmail/callback".into(),
        )
        .unwrap()
    }

    #[test]
    fn the_consent_url_asks_for_gmail_modify_offline_with_pkce() {
        let client = GoogleGmailClient::new(
            "client-id".into(),
            "secret".into(),
            "http://localhost:3000/api/gmail/callback".into(),
        )
        .unwrap();
        let url = reqwest::Url::parse(&client.authorization_url("st", "ch")).unwrap();
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

        assert_eq!(url.host_str(), Some("accounts.google.com"));
        assert_eq!(q["scope"], GMAIL_MODIFY_SCOPE);
        assert_eq!(q["access_type"], "offline");
        assert_eq!(q["prompt"], "consent");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["code_challenge"], "ch");
        assert_eq!(q["state"], "st");
        assert_eq!(
            q["redirect_uri"],
            "http://localhost:3000/api/gmail/callback"
        );
        assert!(!q.contains_key("include_granted_scopes"));
        assert!(
            !url.as_str().contains("secret"),
            "the client secret never goes to the browser"
        );
    }

    #[tokio::test]
    async fn exchange_reads_tokens_and_granted_scopes() {
        let (base, seen) = fake_google(json!({
            "access_token": "good-access",
            "refresh_token": "the-refresh",
            "scope": format!("{GMAIL_MODIFY_SCOPE} openid"),
            "expires_in": 3599,
            "token_type": "Bearer",
        }))
        .await;

        let tokens = client(&base)
            .exchange_code("the-code", "the-verifier")
            .await
            .unwrap();

        assert_eq!(tokens.access_token, Secret("good-access".into()));
        assert_eq!(tokens.refresh_token, Some(Secret("the-refresh".into())));
        assert_eq!(tokens.scopes, [GMAIL_MODIFY_SCOPE, "openid"]);
        let sent = seen.lock().unwrap()[0].clone();
        for part in [
            "the-code",
            "the-verifier",
            "authorization_code",
            "client-secret",
        ] {
            assert!(sent.contains(part), "{part} missing from {sent}");
        }
    }

    #[tokio::test]
    async fn a_missing_refresh_token_is_none() {
        let (base, _) =
            fake_google(json!({"access_token": "a", "scope": GMAIL_MODIFY_SCOPE})).await;
        let tokens = client(&base).exchange_code("c", "v").await.unwrap();
        assert_eq!(tokens.refresh_token, None);
    }

    #[tokio::test]
    async fn profile_uses_the_access_token_and_errors_are_errors() {
        let (base, _) = fake_google(json!({})).await;
        let client = client(&base);
        assert_eq!(
            client
                .mailbox_address(&Secret("good-access".into()))
                .await
                .unwrap(),
            "ada@gmail.test"
        );
        let err = client
            .mailbox_address(&Secret("bad-access".into()))
            .await
            .unwrap_err();
        assert!(
            !err.to_string().contains("bad-access"),
            "errors never quote tokens: {err}"
        );
    }

    #[tokio::test]
    async fn revoke_posts_the_token() {
        let (base, seen) = fake_google(json!({})).await;
        client(&base)
            .revoke(&Secret("the-refresh".into()))
            .await
            .unwrap();
        assert!(seen.lock().unwrap()[0].contains("the-refresh"));
    }
}

//! Google's OAuth endpoints and Gmail's profile, over HTTPS.

use std::time::Duration;

use chrono::DateTime;
use futures_util::future::try_join_all;
use gmail_core::{
    models::{GMAIL_MODIFY_SCOPE, GrantedTokens, MessagePage, MessageSummary, Secret},
    ports::GmailOAuthClient,
};
use reqwest::Url;
use serde::Deserialize;

const AUTHORIZATION_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const PROFILE_ENDPOINT: &str = "https://gmail.googleapis.com/gmail/v1/users/me/profile";
const REVOKE_ENDPOINT: &str = "https://oauth2.googleapis.com/revoke";
const MESSAGES_ENDPOINT: &str = "https://gmail.googleapis.com/gmail/v1/users/me/messages";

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
    /// Gmail answered with something that isn't a message id.
    #[error("Gmail returned an unexpected message id")]
    BadMessageId,
}

/// The endpoints the client talks to. Only tests change them.
#[derive(Clone, Debug)]
struct Endpoints {
    authorization: Url,
    token: Url,
    profile: Url,
    revoke: Url,
    messages: Url,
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
                MESSAGES_ENDPOINT,
            ],
            client_id,
            client_secret,
            redirect_uri,
        )
    }

    fn with_endpoints(
        [authorization, token, profile, revoke, messages]: [&str; 5],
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
                messages: Url::parse(messages)?,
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

#[derive(Deserialize)]
struct RefreshResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct OAuthErrorBody {
    error: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageList {
    #[serde(default)]
    messages: Vec<MessageRef>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct MessageRef {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageMetadata {
    id: String,
    #[serde(default)]
    thread_id: String,
    #[serde(default)]
    label_ids: Vec<String>,
    #[serde(default)]
    snippet: String,
    internal_date: Option<String>,
    #[serde(default)]
    payload: Payload,
}

#[derive(Default, Deserialize)]
struct Payload {
    #[serde(default)]
    headers: Vec<Header>,
}

#[derive(Deserialize)]
struct Header {
    name: String,
    value: String,
}

impl MessageMetadata {
    fn header(&self, name: &str) -> String {
        self.payload
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.clone())
            .unwrap_or_default()
    }

    fn into_summary(self) -> MessageSummary {
        MessageSummary {
            from: self.header("From"),
            subject: self.header("Subject"),
            received_at: self
                .internal_date
                .as_deref()
                .and_then(|ms| ms.parse::<i64>().ok())
                .and_then(DateTime::from_timestamp_millis),
            unread: self.label_ids.iter().any(|l| l == "UNREAD"),
            id: self.id,
            thread_id: self.thread_id,
            snippet: self.snippet,
        }
    }
}

impl GoogleGmailClient {
    /// One message's metadata: From and Subject only, never the body.
    async fn metadata(
        &self,
        access_token: &Secret,
        id: &str,
    ) -> Result<MessageSummary, GmailClientError> {
        // Gmail ids are hex; anything else must not reach the URL path.
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(GmailClientError::BadMessageId);
        }
        let mut url = self.endpoints.messages.clone();
        url.path_segments_mut()
            .map_err(|()| GmailClientError::BadMessageId)?
            .push(id);
        url.query_pairs_mut()
            .append_pair("format", "metadata")
            .append_pair("metadataHeaders", "From")
            .append_pair("metadataHeaders", "Subject");

        let message: MessageMetadata = self
            .http
            .get(url)
            .bearer_auth(access_token.expose())
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(message.into_summary())
    }
}

impl GmailOAuthClient for GoogleGmailClient {
    type Err = GmailClientError;

    fn authorization_url(&self, state: &str, pkce_challenge: &str, login_hint: &str) -> String {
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
            // The user's own account, pre-selected on Google's chooser
            // (gyres refuses any other mailbox at the callback anyway).
            ("login_hint", login_hint),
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

    async fn refresh_access_token(
        &self,
        refresh_token: &Secret,
    ) -> Result<Option<Secret>, GmailClientError> {
        let form = [
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
            ("refresh_token", refresh_token.expose()),
            ("grant_type", "refresh_token"),
        ];
        let response = self
            .http
            .post(self.endpoints.token.clone())
            .form(&form)
            .send()
            .await?;

        // A revoked or expired grant: not a failure of this request, but a
        // reason to ask the user to connect again.
        if response.status() == reqwest::StatusCode::BAD_REQUEST {
            let status_error = response.error_for_status_ref().err();
            if let Ok(body) = response.json::<OAuthErrorBody>().await
                && body.error == "invalid_grant"
            {
                return Ok(None);
            }
            return Err(status_error.expect("400 is an error status").into());
        }

        let refreshed: RefreshResponse = response.error_for_status()?.json().await?;
        Ok(Some(Secret(refreshed.access_token)))
    }

    async fn list_messages(
        &self,
        access_token: &Secret,
        page_token: Option<&str>,
        max_results: u32,
    ) -> Result<MessagePage, GmailClientError> {
        let mut url = self.endpoints.messages.clone();
        url.query_pairs_mut()
            .append_pair("maxResults", &max_results.to_string());
        if let Some(page_token) = page_token {
            url.query_pairs_mut().append_pair("pageToken", page_token);
        }

        let list: MessageList = self
            .http
            .get(url)
            .bearer_auth(access_token.expose())
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        // The page's messages side by side; the order of the list is kept.
        let messages = try_join_all(
            list.messages
                .iter()
                .map(|m| self.metadata(access_token, &m.id)),
        )
        .await?;

        Ok(MessagePage {
            messages,
            next_page_token: list.next_page_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Form, Json, Router,
        extract::{Path, Query, State},
        http::{HeaderMap, StatusCode},
        routing::{get, post},
    };
    use gmail_core::{
        models::{GMAIL_MODIFY_SCOPE, Secret},
        ports::GmailOAuthClient,
    };
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::{GmailClientError, GoogleGmailClient};

    type Seen = Arc<Mutex<Vec<String>>>;
    type Ctx = (Seen, serde_json::Value);

    fn authorized(headers: &HeaderMap) -> bool {
        headers
            .get("authorization")
            .is_some_and(|v| v == "Bearer good-access")
    }

    /// A fake Google on localhost that records what it was sent. Its
    /// mailbox has three messages, two per page.
    async fn fake_google(token_body: serde_json::Value) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let app = Router::new()
            .route(
                "/token",
                post(
                    |State((seen, body)): State<Ctx>, Form(form): Form<Vec<(String, String)>>| async move {
                        seen.lock().unwrap().push(format!("token {form:?}"));
                        let field = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
                        match field("grant_type").as_deref() {
                            Some("refresh_token") => match field("refresh_token").as_deref() {
                                Some("revoked-refresh") => (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"error": "invalid_grant", "error_description": "Token has been expired or revoked."})),
                                ),
                                Some("broken-refresh") => (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({"error": "invalid_request"})),
                                ),
                                _ => (StatusCode::OK, Json(json!({"access_token": "good-access", "expires_in": 3599}))),
                            },
                            _ => (StatusCode::OK, Json(body)),
                        }
                    },
                ),
            )
            .route(
                "/profile",
                get(|State((seen, _)): State<Ctx>, headers: HeaderMap| async move {
                    seen.lock().unwrap().push("profile".into());
                    if authorized(&headers) {
                        Ok(Json(json!({"emailAddress": "ada@gmail.test", "messagesTotal": 3})))
                    } else {
                        Err(StatusCode::UNAUTHORIZED)
                    }
                }),
            )
            .route(
                "/revoke",
                post(
                    |State((seen, _)): State<Ctx>, Form(form): Form<Vec<(String, String)>>| async move {
                        seen.lock().unwrap().push(format!("revoke {form:?}"));
                        StatusCode::OK
                    },
                ),
            )
            .route(
                "/messages",
                get(
                    |State((seen, _)): State<Ctx>,
                     headers: HeaderMap,
                     Query(q): Query<Vec<(String, String)>>| async move {
                        seen.lock().unwrap().push(format!("list {q:?}"));
                        if !authorized(&headers) {
                            return Err(StatusCode::UNAUTHORIZED);
                        }
                        let page = q.iter().find(|(k, _)| k == "pageToken").map(|(_, v)| v.as_str());
                        Ok(Json(match page {
                            None => json!({"messages": [{"id": "aa1", "threadId": "t1"}, {"id": "bb2", "threadId": "t2"}], "nextPageToken": "next-1"}),
                            Some(_) => json!({"messages": [{"id": "cc3", "threadId": "t3"}]}),
                        }))
                    },
                ),
            )
            .route(
                "/messages/{id}",
                get(
                    |State((seen, _)): State<Ctx>,
                     headers: HeaderMap,
                     Path(id): Path<String>,
                     Query(q): Query<Vec<(String, String)>>| async move {
                        seen.lock().unwrap().push(format!("get {id} {q:?}"));
                        if !authorized(&headers) {
                            return Err(StatusCode::UNAUTHORIZED);
                        }
                        Ok(Json(json!({
                            "id": id,
                            "threadId": format!("t-{id}"),
                            "labelIds": if id == "aa1" { json!(["INBOX", "UNREAD"]) } else { json!(["INBOX"]) },
                            "snippet": format!("Hello from {id} &amp; friends"),
                            "internalDate": "1765756800000",
                            "payload": {"headers": [
                                {"name": "from", "value": format!("Sender <{id}@example.test>")},
                                {"name": "Subject", "value": format!("Subject {id}")},
                            ]},
                        })))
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
                &format!("{base}/messages"),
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
        let url =
            reqwest::Url::parse(&client.authorization_url("st", "ch", "ada@gmail.test")).unwrap();
        let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

        assert_eq!(url.host_str(), Some("accounts.google.com"));
        assert_eq!(q["scope"], GMAIL_MODIFY_SCOPE);
        assert_eq!(q["access_type"], "offline");
        assert_eq!(q["prompt"], "consent");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["code_challenge"], "ch");
        assert_eq!(q["state"], "st");
        assert_eq!(q["login_hint"], "ada@gmail.test");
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

    #[tokio::test]
    async fn refresh_gets_an_access_token_or_none_for_a_revoked_grant() {
        let (base, seen) = fake_google(json!({})).await;
        let client = client(&base);

        assert_eq!(
            client
                .refresh_access_token(&Secret("ok-refresh".into()))
                .await
                .unwrap(),
            Some(Secret("good-access".into()))
        );
        assert!(seen.lock().unwrap()[0].contains("refresh_token"));

        assert_eq!(
            client
                .refresh_access_token(&Secret("revoked-refresh".into()))
                .await
                .unwrap(),
            None
        );
        // Another 400 is a real error, and doesn't quote the token.
        let err = client
            .refresh_access_token(&Secret("broken-refresh".into()))
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("broken-refresh"), "{err}");
    }

    #[tokio::test]
    async fn listing_reads_ids_then_metadata_only_in_order() {
        let (base, seen) = fake_google(json!({})).await;
        let client = client(&base);
        let access = Secret("good-access".into());

        let page = client.list_messages(&access, None, 25).await.unwrap();

        assert_eq!(page.next_page_token.as_deref(), Some("next-1"));
        let ids: Vec<_> = page.messages.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["aa1", "bb2"]);
        let first = &page.messages[0];
        assert_eq!(
            first.from, "Sender <aa1@example.test>",
            "header names match in any case"
        );
        assert_eq!(first.subject, "Subject aa1");
        assert_eq!(first.thread_id, "t-aa1");
        assert!(first.unread && !page.messages[1].unread);
        assert_eq!(first.snippet, "Hello from aa1 &amp; friends");
        assert_eq!(
            first.received_at.unwrap().to_rfc3339(),
            "2025-12-15T00:00:00+00:00"
        );

        let calls = seen.lock().unwrap().clone();
        assert!(
            calls[0].contains("maxResults") && calls[0].contains("25"),
            "{calls:?}"
        );
        for call in calls.iter().filter(|c| c.starts_with("get ")) {
            assert!(
                call.contains("\"format\", \"metadata\""),
                "metadata only: {call}"
            );
            assert!(!call.contains("full") && !call.contains("raw"), "{call}");
        }

        let last = client
            .list_messages(&access, Some("next-1"), 25)
            .await
            .unwrap();
        assert_eq!(last.messages.len(), 1);
        assert_eq!(last.next_page_token, None);
    }

    #[tokio::test]
    async fn listing_with_a_bad_access_token_fails() {
        let (base, _) = fake_google(json!({})).await;
        assert!(
            client(&base)
                .list_messages(&Secret("bad".into()), None, 25)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn an_id_that_could_change_the_url_is_refused() {
        let (base, seen) = fake_google(json!({})).await;
        let client = client(&base);
        for id in ["../profile", "a/b", "", "x?y"] {
            assert!(matches!(
                client.metadata(&Secret("good-access".into()), id).await,
                Err(GmailClientError::BadMessageId)
            ));
        }
        assert!(seen.lock().unwrap().is_empty(), "nothing was requested");
    }
}

use std::{collections::HashMap, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, Response, StatusCode, header},
};
use gmail_core::{
    fakes::{FakeGmailOAuthClient, FakeGrant, InMemoryGmailAccountRepo},
    models::GmailUser,
    service::GmailServiceImpl,
};
use tower::ServiceExt;
use uuid::Uuid;

use super::{GMAIL_STATE_COOKIE, GMAIL_VERIFIER_COOKIE, SessionUsers, router};

/// Sessions by token.
#[derive(Default)]
struct FakeSessions(HashMap<String, GmailUser>);

impl SessionUsers for FakeSessions {
    async fn user(
        &self,
        token: &str,
    ) -> Result<Option<GmailUser>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.0.get(token).cloned())
    }
}

fn signed_in_as(email: &str) -> GmailUser {
    GmailUser {
        id: Uuid::now_v7(),
        email: email.to_owned(),
    }
}

const ADA: &str = "gyre_session=ada-session";
const BOB: &str = "gyre_session=bob-session";

fn app(grant: FakeGrant) -> Router {
    let sessions = FakeSessions(HashMap::from([
        ("ada-session".to_owned(), signed_in_as("ada@gmail.test")),
        ("bob-session".to_owned(), signed_in_as("bob@gmail.test")),
    ]));
    let service = GmailServiceImpl::new(
        FakeGmailOAuthClient::new(grant),
        InMemoryGmailAccountRepo::default(),
    );
    router(Arc::new(service), Arc::new(sessions), false)
}

fn granting() -> Router {
    app(FakeGrant::Full {
        email: "ada@gmail.test".into(),
    })
}

async fn send(app: &Router, method: &str, uri: &str, cookies: &[&str]) -> Response<Body> {
    let mut request = Request::builder().method(method).uri(uri);
    if !cookies.is_empty() {
        request = request.header(header::COOKIE, cookies.join("; "));
    }
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

fn location(response: &Response<Body>) -> String {
    response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned()
}

/// `name=value` of every cookie set with a value, and the full header lines.
fn set_cookies(response: &Response<Body>) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

fn cookie_value(cookies: &[String], name: &str) -> String {
    cookies
        .iter()
        .find_map(|c| c.split(';').next()?.strip_prefix(&format!("{name}=")))
        .expect("cookie set")
        .to_owned()
}

async fn json(response: Response<Body>) -> serde_json::Value {
    serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap()
}

/// Starts connecting as `who`, returning the cookies to bring back and the state.
async fn start(app: &Router, who: &str) -> (Vec<String>, String) {
    let response = send(app, "GET", "/connect", &[who]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookies = set_cookies(&response);
    let state = cookie_value(&cookies, GMAIL_STATE_COOKIE);
    let verifier = cookie_value(&cookies, GMAIL_VERIFIER_COOKIE);
    (
        vec![
            format!("{GMAIL_STATE_COOKIE}={state}"),
            format!("{GMAIL_VERIFIER_COOKIE}={verifier}"),
        ],
        state,
    )
}

async fn finish(app: &Router, who: &str, cookies: &[String], state: &str) -> Response<Body> {
    let mut all: Vec<&str> = cookies.iter().map(String::as_str).collect();
    all.push(who);
    send(app, "GET", &format!("/callback?code=c&state={state}"), &all).await
}

#[tokio::test]
async fn connect_needs_a_signed_in_user() {
    let app = granting();
    for cookies in [&[][..], &["gyre_session=forged"][..]] {
        let response = send(&app, "GET", "/connect", cookies).await;
        assert_eq!(location(&response), "/?gmail_error=not_signed_in");
        assert!(set_cookies(&response).is_empty());
    }
}

#[tokio::test]
async fn connect_redirects_to_google_with_short_lived_callback_only_cookies() {
    let app = granting();
    let response = send(&app, "GET", "/connect", &[ADA]).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(location(&response).starts_with("https://accounts.google.test/auth?state="));
    let cookies = set_cookies(&response);
    assert_eq!(cookies.len(), 2);
    for cookie in &cookies {
        for attribute in [
            "HttpOnly",
            "SameSite=Lax",
            "Path=/api/gmail/callback",
            "Max-Age=600",
        ] {
            assert!(cookie.contains(attribute), "{attribute} missing: {cookie}");
        }
    }
}

#[tokio::test]
async fn the_full_flow_connects_shows_and_disconnects() {
    let app = granting();
    assert_eq!(
        json(send(&app, "GET", "/account", &[ADA]).await).await,
        serde_json::json!({"connected": false})
    );

    let (cookies, state) = start(&app, ADA).await;
    let response = finish(&app, ADA, &cookies, &state).await;
    assert_eq!(location(&response), "/?gmail=connected");
    // The OAuth cookies are cleared.
    assert!(
        set_cookies(&response)
            .iter()
            .all(|c| c.contains("Max-Age=0"))
    );

    let shown = json(send(&app, "GET", "/account", &[ADA]).await).await;
    assert_eq!(shown["connected"], true);
    assert_eq!(shown["email"], "ada@gmail.test");
    assert_eq!(shown["needs_reconnect"], false);
    let text = shown.to_string();
    assert!(
        !text.contains("refresh") && !text.contains("user_id"),
        "{text}"
    );

    assert_eq!(
        send(&app, "DELETE", "/account", &[ADA]).await.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        json(send(&app, "GET", "/account", &[ADA]).await).await["connected"],
        false
    );
    assert_eq!(
        send(&app, "DELETE", "/account", &[ADA]).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn one_users_mailbox_is_invisible_to_another() {
    let app = granting();
    let (cookies, state) = start(&app, ADA).await;
    finish(&app, ADA, &cookies, &state).await;

    assert_eq!(
        json(send(&app, "GET", "/account", &[BOB]).await).await["connected"],
        false
    );
    assert_eq!(
        send(&app, "DELETE", "/account", &[BOB]).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        json(send(&app, "GET", "/account", &[ADA]).await).await["connected"],
        true
    );
}

#[tokio::test]
async fn account_and_disconnect_need_a_session() {
    let app = granting();
    for (method, uri) in [("GET", "/account"), ("DELETE", "/account")] {
        let response = send(&app, method, uri, &[]).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {uri}"
        );
    }
}

#[tokio::test]
async fn callback_errors_redirect_with_a_reason() {
    let app = granting();
    let (cookies, state) = start(&app, ADA).await;

    // Forged state.
    assert_eq!(
        location(&finish(&app, ADA, &cookies, "forged").await),
        "/?gmail_error=invalid_state"
    );
    // No cookies (expired, or another browser).
    assert_eq!(
        location(&finish(&app, ADA, &[], &state).await),
        "/?gmail_error=invalid_state"
    );
    // Not signed in.
    let all: Vec<&str> = cookies.iter().map(String::as_str).collect();
    assert_eq!(
        location(
            &send(
                &app,
                "GET",
                &format!("/callback?code=c&state={state}"),
                &all
            )
            .await
        ),
        "/?gmail_error=not_signed_in"
    );
    // The user said no at Google.
    assert_eq!(
        location(&send(&app, "GET", "/callback?error=access_denied", &[ADA]).await),
        "/?gmail_error=access_denied"
    );
    assert_eq!(
        json(send(&app, "GET", "/account", &[ADA]).await).await["connected"],
        false
    );
}

#[tokio::test]
async fn unticked_gmail_or_a_google_failure_say_so() {
    for (grant, reason) in [
        (FakeGrant::Scopes(vec!["openid".into()]), "not_granted"),
        (FakeGrant::NoRefreshToken, "no_refresh_token"),
        (FakeGrant::Fails, "google_error"),
    ] {
        let app = app(grant);
        let (cookies, state) = start(&app, ADA).await;
        assert_eq!(
            location(&finish(&app, ADA, &cookies, &state).await),
            format!("/?gmail_error={reason}")
        );
    }
}

#[tokio::test]
async fn messages_lists_pages_for_a_connected_user_only() {
    let app = granting();
    assert_eq!(
        send(&app, "GET", "/messages", &[]).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&app, "GET", "/messages", &[ADA]).await.status(),
        StatusCode::NOT_FOUND
    );

    let (cookies, state) = start(&app, ADA).await;
    finish(&app, ADA, &cookies, &state).await;

    let first = json(send(&app, "GET", "/messages", &[ADA]).await).await;
    assert_eq!(first["messages"].as_array().unwrap().len(), 2);
    assert_eq!(first["messages"][0]["subject"], "Subject 1");
    assert_eq!(first["messages"][0]["unread"], true);
    assert_eq!(first["next_page_token"], "p2");

    let last = json(send(&app, "GET", "/messages?page_token=p2", &[ADA]).await).await;
    assert_eq!(last["messages"].as_array().unwrap().len(), 1);
    assert!(last["next_page_token"].is_null());

    // Bob has no mailbox, whatever Ada connected.
    assert_eq!(
        send(&app, "GET", "/messages", &[BOB]).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_strange_page_token_is_refused() {
    let app = granting();
    let (cookies, state) = start(&app, ADA).await;
    finish(&app, ADA, &cookies, &state).await;
    let long = "a".repeat(300);
    for bad in ["a%26b%3Dc", "a%20b", long.as_str()] {
        let response = send(&app, "GET", &format!("/messages?page_token={bad}"), &[ADA]).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn a_revoked_grant_answers_409_so_the_user_reconnects() {
    let sessions = FakeSessions(HashMap::from([(
        "ada-session".to_owned(),
        signed_in_as("ada@gmail.test"),
    )]));
    let service = GmailServiceImpl::new(
        FakeGmailOAuthClient::granting("ada@gmail.test").rejecting_refresh(),
        InMemoryGmailAccountRepo::default(),
    );
    let app = router(Arc::new(service), Arc::new(sessions), false);
    let (cookies, state) = start(&app, ADA).await;
    finish(&app, ADA, &cookies, &state).await;

    let response = send(&app, "GET", "/messages", &[ADA]).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(
        json(send(&app, "GET", "/account", &[ADA]).await).await["needs_reconnect"],
        true
    );
}

#[tokio::test]
async fn connecting_another_google_account_is_refused() {
    // Ada is signed in to gyres; Google returns Mallory's mailbox.
    let app = app(FakeGrant::Full {
        email: "mallory@gmail.test".into(),
    });
    let connect = send(&app, "GET", "/connect", &[ADA]).await;
    assert!(
        location(&connect).contains("login_hint=ada@gmail.test"),
        "{}",
        location(&connect)
    );

    let (cookies, state) = start(&app, ADA).await;
    assert_eq!(
        location(&finish(&app, ADA, &cookies, &state).await),
        "/?gmail_error=wrong_account"
    );
    assert_eq!(
        json(send(&app, "GET", "/account", &[ADA]).await).await["connected"],
        false
    );
    assert_eq!(
        send(&app, "GET", "/messages", &[ADA]).await.status(),
        StatusCode::NOT_FOUND
    );
}

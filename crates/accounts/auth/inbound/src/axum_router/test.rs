use std::sync::Arc;

use auth_core::{
    fakes::{FakeGoogleOAuthClient, InMemorySessionRepo, InMemoryUserRepo, verified_profile},
    service::{AuthServiceImpl, DEFAULT_SESSION_TTL},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, Response, StatusCode, header},
};
use tower::ServiceExt;

use super::router;

fn app(google: FakeGoogleOAuthClient) -> Router {
    let service = AuthServiceImpl::new(
        google,
        InMemoryUserRepo::default(),
        InMemorySessionRepo::default(),
        DEFAULT_SESSION_TTL,
    );
    router(Arc::new(service), false, Some("/api/gmail/connect"))
}

fn signing_in_app() -> Router {
    app(FakeGoogleOAuthClient::returning(verified_profile(
        "google-1",
        "ada@example.test",
    )))
}

async fn send(app: &Router, method: &str, uri: &str, cookie: Option<&str>) -> Response<Body> {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }

    app.clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response")
}

fn location(response: &Response<Body>) -> &str {
    response.headers()[header::LOCATION]
        .to_str()
        .expect("location")
}

/// `name=value` of every cookie the response sets with a value.
fn set_cookies(response: &Response<Body>) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .filter(|pair| !pair.ends_with('='))
        .map(str::to_owned)
        .collect()
}

fn cookie_value<'a>(cookies: &'a [String], name: &str) -> &'a str {
    cookies
        .iter()
        .find_map(|c| c.strip_prefix(&format!("{name}=")))
        .expect("cookie set")
}

async fn json(response: Response<Body>) -> serde_json::Value {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&bytes).expect("json")
}

#[tokio::test]
async fn start_redirects_to_google_with_cookies() {
    let app = signing_in_app();

    let response = send(&app, "GET", "/google/start", None).await;

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookies = set_cookies(&response);
    let state = cookie_value(&cookies, "gyre_oauth_state");
    assert!(location(&response).contains(&format!("state={state}")));
    cookie_value(&cookies, "gyre_oauth_verifier");

    let raw = response.headers()[header::SET_COOKIE]
        .to_str()
        .expect("cookie");
    assert!(raw.contains("HttpOnly"));
    assert!(raw.contains("SameSite=Lax"));
}

#[tokio::test]
async fn full_sign_in_sets_a_session_that_me_and_logout_use() {
    let app = signing_in_app();

    let start = send(&app, "GET", "/google/start", None).await;
    let start_cookies = set_cookies(&start);
    let state = cookie_value(&start_cookies, "gyre_oauth_state").to_owned();
    let oauth_cookies = start_cookies.join("; ");

    let callback = send(
        &app,
        "GET",
        &format!("/google/callback?code=abc&state={state}"),
        Some(&oauth_cookies),
    )
    .await;
    assert_eq!(callback.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&callback), "/");
    let session = format!(
        "gyre_session={}",
        cookie_value(&set_cookies(&callback), "gyre_session")
    );

    let me = send(&app, "GET", "/me", Some(&session)).await;
    assert_eq!(me.status(), StatusCode::OK);
    assert_eq!(json(me).await["email"], "ada@example.test");

    let logout = send(&app, "POST", "/logout", Some(&session)).await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    let removal = logout.headers()[header::SET_COOKIE]
        .to_str()
        .expect("cookie");
    assert!(removal.starts_with("gyre_session=;"));
    assert!(removal.contains("Max-Age=0"));

    let me = send(&app, "GET", "/me", Some(&session)).await;
    assert_eq!(me.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn callback_with_a_forged_state_is_refused() {
    let app = signing_in_app();

    let response = send(
        &app,
        "GET",
        "/google/callback?code=abc&state=forged",
        Some("gyre_oauth_state=issued; gyre_oauth_verifier=v"),
    )
    .await;

    assert_eq!(location(&response), "/?auth_error=invalid_state");
    assert!(
        !set_cookies(&response)
            .iter()
            .any(|c| c.starts_with("gyre_session="))
    );
}

#[tokio::test]
async fn callback_without_oauth_cookies_is_refused() {
    let app = signing_in_app();

    let response = send(&app, "GET", "/google/callback?code=abc&state=s", None).await;

    assert_eq!(location(&response), "/?auth_error=invalid_state");
}

#[tokio::test]
async fn cancelled_sign_in_reports_access_denied() {
    let app = signing_in_app();

    let response = send(&app, "GET", "/google/callback?error=access_denied", None).await;

    assert_eq!(location(&response), "/?auth_error=access_denied");
}

#[tokio::test]
async fn google_failure_reports_google_error() {
    let app = app(FakeGoogleOAuthClient::failing());

    let response = send(
        &app,
        "GET",
        "/google/callback?code=abc&state=s",
        Some("gyre_oauth_state=s; gyre_oauth_verifier=v"),
    )
    .await;

    assert_eq!(location(&response), "/?auth_error=google_error");
}

#[tokio::test]
async fn me_without_a_session_is_unauthorized() {
    let app = signing_in_app();

    let response = send(&app, "GET", "/me", None).await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json(response).await["message"], "not signed in");
}

#[tokio::test]
async fn logout_without_a_session_succeeds() {
    let app = signing_in_app();

    let response = send(&app, "POST", "/logout", None).await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

/// Signs in through start and callback; returns the callback response.
async fn sign_in(app: &Router, start_uri: &str) -> Response<Body> {
    let start = send(app, "GET", start_uri, None).await;
    let start_cookies = set_cookies(&start);
    let state = cookie_value(&start_cookies, "gyre_oauth_state").to_owned();
    send(
        app,
        "GET",
        &format!("/google/callback?code=abc&state={state}"),
        Some(&start_cookies.join("; ")),
    )
    .await
}

#[tokio::test]
async fn choosing_gmail_at_sign_up_continues_to_the_gmail_consent() {
    let app = signing_in_app();
    let start = send(&app, "GET", "/google/start?then=gmail", None).await;
    assert!(
        set_cookies(&start).contains(&"gyre_after_sign_in=gmail".to_owned()),
        "{:?}",
        set_cookies(&start)
    );

    let callback = sign_in(&app, "/google/start?then=gmail").await;
    assert_eq!(location(&callback), "/api/gmail/connect");
    // Signed in by the same response, so the Gmail route sees the session.
    assert!(
        set_cookies(&callback)
            .iter()
            .any(|c| c.starts_with("gyre_session="))
    );
    // The choice is single-use.
    assert!(
        callback
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|v| v.to_str().unwrap().starts_with("gyre_after_sign_in=;"))
    );
}

#[tokio::test]
async fn without_the_choice_sign_in_lands_on_the_app() {
    let app = signing_in_app();
    assert_eq!(location(&sign_in(&app, "/google/start").await), "/");
    // Any other value is ignored: no open redirect.
    for then in ["https%3A%2F%2Fevil.example", "%2Fadmin", "GMAIL"] {
        let callback = sign_in(&app, &format!("/google/start?then={then}")).await;
        assert_eq!(location(&callback), "/", "then={then}");
    }
}

#[tokio::test]
async fn the_choice_is_ignored_when_gmail_is_off() {
    let service = AuthServiceImpl::new(
        FakeGoogleOAuthClient::returning(verified_profile("google-1", "ada@example.test")),
        InMemoryUserRepo::default(),
        InMemorySessionRepo::default(),
        DEFAULT_SESSION_TTL,
    );
    let app = router(Arc::new(service), false, None);
    let start = send(&app, "GET", "/google/start?then=gmail", None).await;
    assert!(
        !set_cookies(&start)
            .iter()
            .any(|c| c == "gyre_after_sign_in=gmail")
    );
    assert_eq!(
        location(&sign_in(&app, "/google/start?then=gmail").await),
        "/"
    );
}

#[tokio::test]
async fn a_failed_sign_in_does_not_continue_to_gmail() {
    let app = signing_in_app();
    let start = send(&app, "GET", "/google/start?then=gmail", None).await;
    let cookies = set_cookies(&start).join("; ");
    let callback = send(
        &app,
        "GET",
        "/google/callback?error=access_denied",
        Some(&cookies),
    )
    .await;
    assert_eq!(location(&callback), "/?auth_error=access_denied");
}

#[tokio::test]
async fn an_abandoned_choice_does_not_carry_over_to_the_next_sign_in() {
    let app = signing_in_app();
    let start = send(
        &app,
        "GET",
        "/google/start",
        Some("gyre_after_sign_in=gmail"),
    )
    .await;
    assert!(
        start
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|v| v.to_str().unwrap().starts_with("gyre_after_sign_in=;"))
    );
}

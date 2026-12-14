use std::sync::Arc;

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use greeting_core::{fakes::FakeGreetingTemplateRepo, service::GreetingServiceImpl};
use tower::ServiceExt;

use super::router;

async fn get(uri: &str, repo: FakeGreetingTemplateRepo) -> (StatusCode, serde_json::Value) {
    let app = router(Arc::new(GreetingServiceImpl::new(repo)));
    let request = Request::get(uri).body(Body::empty()).expect("request");

    let response = app.oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");

    (status, serde_json::from_slice(&bytes).expect("json"))
}

#[tokio::test]
async fn returns_the_greeting() {
    let (status, body) = get("/?name=Ada", FakeGreetingTemplateRepo::new("Hi, {name}!")).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Hi, Ada!");
}

#[tokio::test]
async fn rejects_a_blank_name() {
    let (status, body) = get("/?name=%20", FakeGreetingTemplateRepo::new("Hi, {name}!")).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "name must not be empty");
}

#[tokio::test]
async fn hides_internal_errors() {
    let (status, body) = get("/", FakeGreetingTemplateRepo::failing()).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["message"], "internal error");
}

use chrono::Duration;

use super::*;
use crate::fakes::{
    FakeGoogleOAuthClient, InMemorySessionRepo, InMemoryUserRepo, verified_profile,
};

type TestService = AuthServiceImpl<FakeGoogleOAuthClient, InMemoryUserRepo, InMemorySessionRepo>;

fn service(google: FakeGoogleOAuthClient) -> TestService {
    AuthServiceImpl::new(
        google,
        InMemoryUserRepo::default(),
        InMemorySessionRepo::default(),
        DEFAULT_SESSION_TTL,
    )
}

fn callback_for(request: &AuthorizationRequest) -> GoogleCallback {
    GoogleCallback {
        code: "code-from-google".to_owned(),
        returned_state: request.state.clone(),
        issued_state: request.state.clone(),
        pkce_verifier: request.pkce_verifier.clone(),
    }
}

#[test]
fn start_issues_fresh_state_and_s256_challenge() {
    let service = service(FakeGoogleOAuthClient::failing());

    let first = service.start_google_sign_in().expect("request");
    let second = service.start_google_sign_in().expect("request");

    assert_ne!(first.state, second.state);
    assert_eq!(first.pkce_verifier.len(), 43);

    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(first.pkce_verifier.as_bytes()));
    assert!(first.url.contains(&format!("code_challenge={challenge}")));
    assert!(first.url.contains(&format!("state={}", first.state)));
}

#[tokio::test]
async fn first_sign_in_signs_up_and_later_ones_reuse_the_user() {
    let service = service(FakeGoogleOAuthClient::returning(verified_profile(
        "google-1",
        "ada@example.test",
    )));

    let request = service.start_google_sign_in().expect("request");
    let first = service
        .complete_google_sign_in(callback_for(&request))
        .await
        .expect("sign up");

    let request = service.start_google_sign_in().expect("request");
    let second = service
        .complete_google_sign_in(callback_for(&request))
        .await
        .expect("sign in");

    assert!(first.is_new_user);
    assert!(!second.is_new_user);
    assert_eq!(first.user.id, second.user.id);
    assert_eq!(first.user.email, "ada@example.test");
    assert_ne!(first.session_token, second.session_token);
}

#[tokio::test]
async fn mismatched_state_is_rejected_before_calling_google() {
    let service = service(FakeGoogleOAuthClient::returning(verified_profile(
        "google-1",
        "ada@example.test",
    )));
    let request = service.start_google_sign_in().expect("request");

    let mut callback = callback_for(&request);
    callback.returned_state = "forged".to_owned();
    let result = service.complete_google_sign_in(callback).await;

    assert!(matches!(result, Err(AuthError::InvalidState)));
    assert_eq!(service.google.profile_requests(), 0);
}

#[tokio::test]
async fn missing_issued_state_is_rejected() {
    let service = service(FakeGoogleOAuthClient::returning(verified_profile(
        "google-1",
        "ada@example.test",
    )));

    let callback = GoogleCallback {
        code: "code".to_owned(),
        returned_state: String::new(),
        issued_state: String::new(),
        pkce_verifier: "verifier".to_owned(),
    };
    let result = service.complete_google_sign_in(callback).await;

    assert!(matches!(result, Err(AuthError::InvalidState)));
}

#[tokio::test]
async fn unverified_email_is_rejected_and_no_user_is_created() {
    let mut profile = verified_profile("google-1", "ada@example.test");
    profile.email_verified = false;
    let service = service(FakeGoogleOAuthClient::returning(profile));
    let request = service.start_google_sign_in().expect("request");

    let result = service
        .complete_google_sign_in(callback_for(&request))
        .await;

    assert!(matches!(result, Err(AuthError::EmailNotVerified)));
    assert!(service.sessions.is_empty());
}

#[tokio::test]
async fn google_failure_is_a_provider_error() {
    let service = service(FakeGoogleOAuthClient::failing());
    let request = service.start_google_sign_in().expect("request");

    let result = service
        .complete_google_sign_in(callback_for(&request))
        .await;

    assert!(matches!(result, Err(AuthError::Provider(_))));
}

#[tokio::test]
async fn session_finds_the_user_until_sign_out() {
    let service = service(FakeGoogleOAuthClient::returning(verified_profile(
        "google-1",
        "ada@example.test",
    )));
    let request = service.start_google_sign_in().expect("request");
    let signed_in = service
        .complete_google_sign_in(callback_for(&request))
        .await
        .expect("sign in");

    let user = service
        .current_user(&signed_in.session_token)
        .await
        .expect("current user");
    assert_eq!(user.id, signed_in.user.id);

    service
        .sign_out(&signed_in.session_token)
        .await
        .expect("sign out");
    let result = service.current_user(&signed_in.session_token).await;

    assert!(matches!(result, Err(AuthError::Unauthenticated)));
}

#[tokio::test]
async fn expired_session_is_unauthenticated() {
    let service = AuthServiceImpl::new(
        FakeGoogleOAuthClient::returning(verified_profile("google-1", "ada@example.test")),
        InMemoryUserRepo::default(),
        InMemorySessionRepo::default(),
        Duration::seconds(-1),
    );
    let request = service.start_google_sign_in().expect("request");
    let signed_in = service
        .complete_google_sign_in(callback_for(&request))
        .await
        .expect("sign in");

    let result = service.current_user(&signed_in.session_token).await;

    assert!(matches!(result, Err(AuthError::Unauthenticated)));
}

#[tokio::test]
async fn unknown_token_is_unauthenticated() {
    let service = service(FakeGoogleOAuthClient::failing());

    let result = service
        .current_user(&SessionToken("not-a-session".to_owned()))
        .await;

    assert!(matches!(result, Err(AuthError::Unauthenticated)));
}

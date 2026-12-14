use uuid::Uuid;

use crate::{
    fakes::{FakeGmailOAuthClient, FakeGrant, InMemoryGmailAccountRepo},
    models::{ConnectCallback, GmailError},
    ports::GmailService,
    service::GmailServiceImpl,
};

type Service = GmailServiceImpl<FakeGmailOAuthClient, InMemoryGmailAccountRepo>;

fn service(grant: FakeGrant) -> Service {
    GmailServiceImpl::new(
        FakeGmailOAuthClient::new(grant),
        InMemoryGmailAccountRepo::default(),
    )
}

fn granting(email: &str) -> Service {
    service(FakeGrant::Full {
        email: email.to_owned(),
    })
}

fn callback(state: &str) -> ConnectCallback {
    ConnectCallback {
        code: "code".into(),
        returned_state: state.into(),
        issued_state: state.into(),
        pkce_verifier: "verifier".into(),
    }
}

#[test]
fn start_issues_state_and_an_s256_challenge() {
    let svc = granting("ada@gmail.test");
    let a = svc.start_connect().unwrap();
    let b = svc.start_connect().unwrap();
    assert_eq!(a.state.len(), 43);
    assert_ne!(a.state, b.state);
    assert_ne!(a.pkce_verifier, b.pkce_verifier);
    assert!(a.url.contains(&format!("state={}", a.state)));
    assert!(
        !a.url.contains(&a.pkce_verifier),
        "only the challenge goes to Google"
    );
}

#[tokio::test]
async fn connecting_stores_the_mailbox_and_its_refresh_token() {
    let svc = granting("ada@gmail.test");
    let user = Uuid::now_v7();

    let account = svc.complete_connect(user, callback("s")).await.unwrap();

    assert_eq!(account.email, "ada@gmail.test");
    assert!(!account.needs_reconnect);
    assert_eq!(svc.account(user).await.unwrap(), Some(account));
    assert_eq!(
        svc.accounts.refresh_token(user).as_deref(),
        Some("refresh-1")
    );
    assert!(svc.google.revoked().is_empty());
}

#[tokio::test]
async fn a_mismatched_or_missing_state_is_refused_before_calling_google() {
    let svc = granting("ada@gmail.test");
    let user = Uuid::now_v7();

    let mut forged = callback("s");
    forged.returned_state = "other".into();
    assert!(matches!(
        svc.complete_connect(user, forged).await,
        Err(GmailError::InvalidState)
    ));
    assert!(matches!(
        svc.complete_connect(user, callback("")).await,
        Err(GmailError::InvalidState)
    ));
    assert_eq!(svc.account(user).await.unwrap(), None);
}

#[tokio::test]
async fn without_gmail_modify_nothing_is_kept_and_the_grant_is_revoked() {
    let svc = service(FakeGrant::Scopes(vec!["openid".into(), "email".into()]));
    let user = Uuid::now_v7();

    assert!(matches!(
        svc.complete_connect(user, callback("s")).await,
        Err(GmailError::ScopeNotGranted)
    ));
    assert_eq!(svc.account(user).await.unwrap(), None);
    assert_eq!(svc.google.revoked(), ["refresh-1"]);
}

#[tokio::test]
async fn without_a_refresh_token_nothing_is_kept_and_the_grant_is_revoked() {
    let svc = service(FakeGrant::NoRefreshToken);
    let user = Uuid::now_v7();

    assert!(matches!(
        svc.complete_connect(user, callback("s")).await,
        Err(GmailError::NoRefreshToken)
    ));
    assert_eq!(svc.account(user).await.unwrap(), None);
    assert_eq!(svc.google.revoked(), ["access-1"]);
}

#[tokio::test]
async fn a_failed_profile_or_store_revokes_the_new_grant() {
    let svc = service(FakeGrant::ProfileFails);
    let user = Uuid::now_v7();
    assert!(matches!(
        svc.complete_connect(user, callback("s")).await,
        Err(GmailError::Provider(_))
    ));
    assert_eq!(svc.google.revoked(), ["refresh-1"]);

    let svc = GmailServiceImpl::new(
        FakeGmailOAuthClient::granting("ada@gmail.test"),
        InMemoryGmailAccountRepo::failing(),
    );
    assert!(matches!(
        svc.complete_connect(user, callback("s")).await,
        Err(GmailError::Internal(_))
    ));
    assert_eq!(svc.google.revoked(), ["refresh-1"]);
}

#[tokio::test]
async fn a_failed_code_exchange_is_a_provider_error() {
    let svc = service(FakeGrant::Fails);
    assert!(matches!(
        svc.complete_connect(Uuid::now_v7(), callback("s")).await,
        Err(GmailError::Provider(_))
    ));
}

#[tokio::test]
async fn reconnecting_replaces_the_token_without_revoking_the_old_one() {
    let svc = granting("ada@gmail.test");
    let user = Uuid::now_v7();
    svc.complete_connect(user, callback("s")).await.unwrap();
    svc.complete_connect(user, callback("t")).await.unwrap();

    assert_eq!(
        svc.accounts.refresh_token(user).as_deref(),
        Some("refresh-2")
    );
    assert!(svc.google.revoked().is_empty());
}

#[tokio::test]
async fn disconnecting_deletes_and_revokes() {
    let svc = granting("ada@gmail.test");
    let user = Uuid::now_v7();
    svc.complete_connect(user, callback("s")).await.unwrap();

    svc.disconnect(user).await.unwrap();

    assert_eq!(svc.account(user).await.unwrap(), None);
    assert_eq!(svc.google.revoked(), ["refresh-1"]);
    assert!(matches!(
        svc.disconnect(user).await,
        Err(GmailError::NotConnected)
    ));
}

#[tokio::test]
async fn users_never_see_each_others_mailbox() {
    let svc = granting("ada@gmail.test");
    let ada = Uuid::now_v7();
    let bob = Uuid::now_v7();
    svc.complete_connect(ada, callback("s")).await.unwrap();

    assert_eq!(svc.account(bob).await.unwrap(), None);
    assert!(matches!(
        svc.disconnect(bob).await,
        Err(GmailError::NotConnected)
    ));
    assert!(svc.account(ada).await.unwrap().is_some());
}

#[test]
fn secrets_never_show_in_debug_output() {
    let shown = format!("{:?}", crate::models::Secret("refresh-xyz".into()));
    assert!(!shown.contains("refresh-xyz"), "{shown}");
}

#[tokio::test]
async fn listing_reads_a_page_live_with_a_fresh_access_token() {
    let svc = granting("ada@gmail.test");
    let user = Uuid::now_v7();
    svc.complete_connect(user, callback("s")).await.unwrap();

    let first = svc.list_messages(user, None).await.unwrap();
    assert_eq!(first.messages.len(), 2);
    assert_eq!(first.next_page_token.as_deref(), Some("p2"));
    let last = svc.list_messages(user, Some("p2".into())).await.unwrap();
    assert_eq!(last.next_page_token, None);

    assert_eq!(
        svc.google.pages_read(),
        [
            ("access-for-refresh-1".to_owned(), None, 25),
            ("access-for-refresh-1".to_owned(), Some("p2".to_owned()), 25),
        ]
    );
}

#[tokio::test]
async fn listing_without_a_mailbox_is_not_connected() {
    let svc = granting("ada@gmail.test");
    assert!(matches!(
        svc.list_messages(Uuid::now_v7(), None).await,
        Err(GmailError::NotConnected)
    ));
    assert!(svc.google.pages_read().is_empty());
}

#[tokio::test]
async fn a_rejected_refresh_token_marks_the_mailbox_for_reconnecting() {
    let svc = GmailServiceImpl::new(
        FakeGmailOAuthClient::granting("ada@gmail.test").rejecting_refresh(),
        InMemoryGmailAccountRepo::default(),
    );
    let user = Uuid::now_v7();
    svc.complete_connect(user, callback("s")).await.unwrap();

    assert!(matches!(
        svc.list_messages(user, None).await,
        Err(GmailError::NeedsReconnect)
    ));
    assert!(svc.account(user).await.unwrap().unwrap().needs_reconnect);
    // Marked: later reads don't call Google again until reconnected.
    assert!(matches!(
        svc.list_messages(user, None).await,
        Err(GmailError::NeedsReconnect)
    ));
    assert!(svc.google.pages_read().is_empty());

    // Connecting again clears it.
    svc.complete_connect(user, callback("t")).await.unwrap();
    assert!(!svc.account(user).await.unwrap().unwrap().needs_reconnect);
}

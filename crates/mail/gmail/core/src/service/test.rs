use uuid::Uuid;

use crate::{
    fakes::{FakeGmailOAuthClient, FakeGrant, InMemoryGmailAccountRepo},
    models::{ConnectCallback, GmailError, GmailUser},
    ports::{GmailAccountRepo, GmailService},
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

/// A gyres user signed in as `email`.
fn as_user(email: &str) -> GmailUser {
    GmailUser {
        id: Uuid::now_v7(),
        email: email.to_owned(),
    }
}

/// Ada, who signed in to gyres as ada@gmail.test.
fn ada() -> GmailUser {
    as_user("ada@gmail.test")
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
    let a = svc.start_connect(&ada()).unwrap();
    let b = svc.start_connect(&ada()).unwrap();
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
    let user = ada();

    let account = svc.complete_connect(&user, callback("s")).await.unwrap();

    assert_eq!(account.email, "ada@gmail.test");
    assert!(!account.needs_reconnect);
    assert_eq!(svc.account(&user).await.unwrap(), Some(account));
    assert_eq!(
        svc.accounts.refresh_token(user.id).as_deref(),
        Some("refresh-1")
    );
    assert!(svc.google.revoked().is_empty());
}

#[tokio::test]
async fn a_mismatched_or_missing_state_is_refused_before_calling_google() {
    let svc = granting("ada@gmail.test");
    let user = ada();

    let mut forged = callback("s");
    forged.returned_state = "other".into();
    assert!(matches!(
        svc.complete_connect(&user, forged).await,
        Err(GmailError::InvalidState)
    ));
    assert!(matches!(
        svc.complete_connect(&user, callback("")).await,
        Err(GmailError::InvalidState)
    ));
    assert_eq!(svc.account(&user).await.unwrap(), None);
}

#[tokio::test]
async fn without_gmail_modify_nothing_is_kept_and_the_grant_is_revoked() {
    let svc = service(FakeGrant::Scopes(vec!["openid".into(), "email".into()]));
    let user = ada();

    assert!(matches!(
        svc.complete_connect(&user, callback("s")).await,
        Err(GmailError::ScopeNotGranted)
    ));
    assert_eq!(svc.account(&user).await.unwrap(), None);
    assert_eq!(svc.google.revoked(), ["refresh-1"]);
}

#[tokio::test]
async fn without_a_refresh_token_nothing_is_kept_and_the_grant_is_revoked() {
    let svc = service(FakeGrant::NoRefreshToken);
    let user = ada();

    assert!(matches!(
        svc.complete_connect(&user, callback("s")).await,
        Err(GmailError::NoRefreshToken)
    ));
    assert_eq!(svc.account(&user).await.unwrap(), None);
    assert_eq!(svc.google.revoked(), ["access-1"]);
}

#[tokio::test]
async fn a_failed_profile_or_store_revokes_the_new_grant() {
    let svc = service(FakeGrant::ProfileFails);
    let user = ada();
    assert!(matches!(
        svc.complete_connect(&user, callback("s")).await,
        Err(GmailError::Provider(_))
    ));
    assert_eq!(svc.google.revoked(), ["refresh-1"]);

    let svc = GmailServiceImpl::new(
        FakeGmailOAuthClient::granting("ada@gmail.test"),
        InMemoryGmailAccountRepo::failing(),
    );
    assert!(matches!(
        svc.complete_connect(&user, callback("s")).await,
        Err(GmailError::Internal(_))
    ));
    assert_eq!(svc.google.revoked(), ["refresh-1"]);
}

#[tokio::test]
async fn a_failed_code_exchange_is_a_provider_error() {
    let svc = service(FakeGrant::Fails);
    assert!(matches!(
        svc.complete_connect(&ada(), callback("s")).await,
        Err(GmailError::Provider(_))
    ));
}

#[tokio::test]
async fn reconnecting_replaces_the_token_without_revoking_the_old_one() {
    let svc = granting("ada@gmail.test");
    let user = ada();
    svc.complete_connect(&user, callback("s")).await.unwrap();
    svc.complete_connect(&user, callback("t")).await.unwrap();

    assert_eq!(
        svc.accounts.refresh_token(user.id).as_deref(),
        Some("refresh-2")
    );
    assert!(svc.google.revoked().is_empty());
}

#[tokio::test]
async fn disconnecting_deletes_and_revokes() {
    let svc = granting("ada@gmail.test");
    let user = ada();
    svc.complete_connect(&user, callback("s")).await.unwrap();

    svc.disconnect(&user).await.unwrap();

    assert_eq!(svc.account(&user).await.unwrap(), None);
    assert_eq!(svc.google.revoked(), ["refresh-1"]);
    assert!(matches!(
        svc.disconnect(&user).await,
        Err(GmailError::NotConnected)
    ));
}

#[tokio::test]
async fn users_never_see_each_others_mailbox() {
    let svc = granting("ada@gmail.test");
    let ada = ada();
    let bob = as_user("bob@gmail.test");
    svc.complete_connect(&ada, callback("s")).await.unwrap();

    assert_eq!(svc.account(&bob).await.unwrap(), None);
    assert!(matches!(
        svc.disconnect(&bob).await,
        Err(GmailError::NotConnected)
    ));
    assert!(svc.account(&ada).await.unwrap().is_some());
}

#[test]
fn secrets_never_show_in_debug_output() {
    let shown = format!("{:?}", crate::models::Secret("refresh-xyz".into()));
    assert!(!shown.contains("refresh-xyz"), "{shown}");
}

#[tokio::test]
async fn listing_reads_a_page_live_with_a_fresh_access_token() {
    let svc = granting("ada@gmail.test");
    let user = ada();
    svc.complete_connect(&user, callback("s")).await.unwrap();

    let first = svc.list_messages(&user, None).await.unwrap();
    assert_eq!(first.messages.len(), 2);
    assert_eq!(first.next_page_token.as_deref(), Some("p2"));
    let last = svc.list_messages(&user, Some("p2".into())).await.unwrap();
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
        svc.list_messages(&ada(), None).await,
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
    let user = ada();
    svc.complete_connect(&user, callback("s")).await.unwrap();

    assert!(matches!(
        svc.list_messages(&user, None).await,
        Err(GmailError::NeedsReconnect)
    ));
    assert!(svc.account(&user).await.unwrap().unwrap().needs_reconnect);
    // Marked: later reads don't call Google again until reconnected.
    assert!(matches!(
        svc.list_messages(&user, None).await,
        Err(GmailError::NeedsReconnect)
    ));
    assert!(svc.google.pages_read().is_empty());

    // Connecting again clears it.
    svc.complete_connect(&user, callback("t")).await.unwrap();
    assert!(!svc.account(&user).await.unwrap().unwrap().needs_reconnect);
}

#[test]
fn start_asks_google_for_the_users_own_account() {
    let svc = granting("ada@gmail.test");
    let request = svc.start_connect(&ada()).unwrap();
    assert!(
        request.url.contains("login_hint=ada@gmail.test"),
        "{}",
        request.url
    );
}

#[tokio::test]
async fn another_accounts_mailbox_is_refused_and_not_revoked() {
    // Signed in to gyres as Ada, but picked Mallory's Google account.
    let svc = granting("mallory@gmail.test");
    let user = ada();

    assert!(matches!(
        svc.complete_connect(&user, callback("s")).await,
        Err(GmailError::WrongMailbox)
    ));
    assert_eq!(svc.account(&user).await.unwrap(), None, "nothing stored");
    // Revoking would end Mallory's own grant to gyres.
    assert!(svc.google.revoked().is_empty());
}

#[tokio::test]
async fn addresses_match_whatever_their_case() {
    let svc = granting("Ada@Gmail.test");
    assert!(svc.complete_connect(&ada(), callback("s")).await.is_ok());
}

#[tokio::test]
async fn a_stored_mailbox_that_isnt_the_users_own_is_never_read() {
    // Stored before gyres checked: Ada's row holds Mallory's mailbox.
    let svc = granting("mallory@gmail.test");
    let user = ada();
    svc.accounts
        .upsert(
            user.id,
            "mallory@gmail.test",
            &crate::models::Secret("t".into()),
        )
        .await
        .unwrap();

    assert!(svc.account(&user).await.unwrap().unwrap().wrong_account);
    assert!(matches!(
        svc.list_messages(&user, None).await,
        Err(GmailError::WrongMailbox)
    ));
    assert!(svc.google.pages_read().is_empty(), "Gmail never called");

    // Disconnecting deletes it without revoking Mallory's grant.
    svc.disconnect(&user).await.unwrap();
    assert_eq!(svc.account(&user).await.unwrap(), None);
    assert!(svc.google.revoked().is_empty());
}

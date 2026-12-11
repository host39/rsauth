use super::*;

use crate::config::{AuthConfig, Signups};
use crate::services::fixture::{Harness, client, client_at};
use crate::testing::FakeMailer;
use crate::values::AuthMethod;

const ADMIN_MAIL: &str = "admin@example.com";

fn settings() -> crate::config::SignupBuilder {
    SignupConfig::builder("https://app.example/admin/signup")
        .notify(vec![Email::new(ADMIN_MAIL).expect("valid")])
        .product("Example")
}

async fn harness(signup: crate::config::SignupBuilder) -> Harness {
    Harness::with(
        AuthConfig::builder()
            .registration(Signups::Pending)
            .signup(signup.build().expect("valid")),
    )
    .await
}

fn service(harness: &Harness) -> Arc<SignupService> {
    harness.auth.signup().expect("on").clone()
}

/// The pending caller a pending registration signed in.
async fn pending(harness: &Harness, signed: &crate::services::SignedIn) -> Principal {
    harness
        .auth
        .identify(signed.token.expose())
        .await
        .expect("identifies")
}

fn input(email: &str, note: &str) -> SignupInput {
    SignupInput {
        email: Some(email.to_owned()),
        note: Some(note.to_owned()),
    }
}

/// Registers `username` pending, asks for approval, and returns its principal and the approve
/// and reject tokens from the mail to the administrator.
async fn requested(harness: &Harness, username: &str) -> (Principal, String, String) {
    let signed = harness.register(username).await.expect("pending");
    let principal = pending(&harness, &signed).await;
    let notice = service(harness)
        .request(
            &principal,
            input("jane@example.com", "Jane from accounting"),
            &client(),
        )
        .await
        .expect("requested");
    notice.send().await;
    let mail = harness.fakes.mailer.last(ADMIN_MAIL).expect("mailed");
    let approve = FakeMailer::token(&mail).expect("approve link");
    let reject = mail
        .reject_link()
        .and_then(|link| link.split_once("#token="))
        .map(|(_, token)| token.to_owned())
        .expect("reject link");
    (principal, approve, reject)
}

#[tokio::test]
async fn a_request_mails_the_administrators_both_links() {
    let harness = harness(settings()).await;
    harness.root().await;
    let (principal, approve, reject) = requested(&harness, "jane").await;
    assert_ne!(approve, reject);
    let mail = harness.fakes.mailer.last(ADMIN_MAIL).expect("mailed");
    assert_eq!(mail.purpose(), Purpose::Signup);
    assert_eq!(mail.subject(), "New account request for Example");
    assert!(mail.text().contains("jane@example.com (not verified)"));
    assert!(mail.text().contains("Jane from accounting"));
    assert!(mail.code().is_empty());
    let stored = SignupRepository::get(harness.fakes.store.as_ref(), principal.user_id)
        .await
        .expect("reads")
        .expect("stored");
    assert_eq!(stored.method, AuthMethod::Password);
    assert!(!stored.verified);
}

#[tokio::test]
async fn only_pending_accounts_may_ask() {
    let harness = harness(settings()).await;
    let root = harness.root().await;
    let error = service(&harness)
        .request(&root, SignupInput::default(), &client())
        .await
        .expect_err("not pending");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
}

#[tokio::test]
async fn notes_are_limited() {
    let harness = harness(settings()).await;
    harness.root().await;
    let signed = harness.register("jane").await.expect("pending");
    let principal = pending(&harness, &signed).await;
    let long = "x".repeat(MAX_NOTE_CHARS + 1);
    let error = service(&harness)
        .request(&principal, input("jane@example.com", &long), &client())
        .await
        .expect_err("too long");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "note"),
        "{error:?}"
    );
    let error = service(&harness)
        .request(&principal, input("not an address", "hi"), &client())
        .await
        .expect_err("bad address");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "email"),
        "{error:?}"
    );
}

#[tokio::test]
async fn requests_are_limited_per_client() {
    let harness = harness(settings().ip_per_hour(1)).await;
    harness.root().await;
    let signed = harness.register("jane").await.expect("pending");
    let principal = pending(&harness, &signed).await;
    let ip = client_at("203.0.113.9");
    let _ = service(&harness)
        .request(&principal, SignupInput::default(), &ip)
        .await
        .expect("first");
    let error = service(&harness)
        .request(&principal, SignupInput::default(), &ip)
        .await
        .expect_err("limited");
    assert!(matches!(error, AuthError::RateLimited { .. }), "{error:?}");
}

#[tokio::test]
async fn mails_stop_over_the_hourly_total_but_requests_are_kept() {
    let harness = harness(settings().per_hour(1)).await;
    harness.root().await;
    requested(&harness, "jane").await;
    let signed = harness.register("john").await.expect("pending");
    let principal = pending(&harness, &signed).await;
    let notice = service(&harness)
        .request(
            &principal,
            SignupInput::default(),
            &client_at("198.51.100.7"),
        )
        .await
        .expect("stored");
    assert!(notice.mails().is_empty());
    let stored = SignupRepository::get(harness.fakes.store.as_ref(), principal.user_id)
        .await
        .expect("reads");
    assert!(stored.is_some());
}

#[tokio::test]
async fn deciding_needs_an_administrator_by_default() {
    let harness = harness(settings()).await;
    let root = harness.root().await;
    let (principal, approve, _) = requested(&harness, "jane").await;
    let signup = service(&harness);
    let error = signup.review(&approve, None).await.expect_err("anonymous");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    let error = signup
        .decide(&approve, Some(&principal))
        .await
        .expect_err("not an administrator");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
    let review = signup.review(&approve, Some(&root)).await.expect("reviews");
    assert_eq!(review.verdict, Verdict::Approve);
    assert_eq!(review.user.username.as_str(), "jane");
    assert_eq!(review.request.note.as_deref(), Some("Jane from accounting"));
}

#[tokio::test]
async fn approving_lets_the_account_in_and_tells_the_person() {
    let harness = harness(settings()).await;
    let root = harness.root().await;
    let (principal, approve, reject) = requested(&harness, "jane").await;
    let signup = service(&harness);
    let decided = signup.decide(&approve, Some(&root)).await.expect("decides");
    assert_eq!(decided.verdict, Verdict::Approve);
    assert!(!decided.user.is_pending());
    decided.notice.send().await;
    let mail = harness.fakes.mailer.last("jane@example.com").expect("told");
    assert_eq!(mail.purpose(), Purpose::Approved);
    // Both links are spent.
    for token in [&approve, &reject] {
        let error = signup.decide(token, Some(&root)).await.expect_err("spent");
        assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    }
    let user = harness
        .auth
        .user(principal.user_id)
        .await
        .expect("reads")
        .expect("exists");
    assert!(!user.is_pending());
}

#[tokio::test]
async fn rejecting_deletes_the_account_and_tells_the_person() {
    let harness = harness(settings().token_only(true)).await;
    harness.root().await;
    let (principal, _, reject) = requested(&harness, "jane").await;
    let signup = service(&harness);
    // Token-only: no signed-in administrator needed.
    let review = signup.review(&reject, None).await.expect("reviews");
    assert_eq!(review.verdict, Verdict::Reject);
    let decided = signup.decide(&reject, None).await.expect("decides");
    decided.notice.send().await;
    let mail = harness.fakes.mailer.last("jane@example.com").expect("told");
    assert_eq!(mail.purpose(), Purpose::Rejected);
    assert!(
        harness
            .auth
            .user(principal.user_id)
            .await
            .expect("reads")
            .is_none()
    );
}

#[tokio::test]
async fn links_expire_and_a_new_request_replaces_them() {
    let harness = harness(settings()).await;
    let root = harness.root().await;
    let (principal, approve, _) = requested(&harness, "jane").await;
    let signup = service(&harness);
    let notice = signup
        .request(&principal, SignupInput::default(), &client())
        .await
        .expect("again");
    notice.send().await;
    let error = signup
        .decide(&approve, Some(&root))
        .await
        .expect_err("replaced");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    let mail = harness.fakes.mailer.last(ADMIN_MAIL).expect("mailed");
    let fresh = FakeMailer::token(&mail).expect("link");
    harness.fakes.clock.advance(TimeDelta::days(8));
    let error = signup
        .decide(&fresh, Some(&root))
        .await
        .expect_err("expired");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
}

#[tokio::test]
async fn the_administration_api_rejects_only_pending_accounts() {
    let harness = harness(settings()).await;
    let root = harness.root().await;
    let (principal, _, _) = requested(&harness, "jane").await;
    let signup = service(&harness);
    let error = signup.reject(root.user_id).await.expect_err("active");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
    let decided = signup.approve(principal.user_id).await.expect("approves");
    assert!(!decided.user.is_pending());
    assert_eq!(decided.notice.mails().len(), 1);
    let again = signup.approve(principal.user_id).await.expect("unchanged");
    assert!(again.notice.mails().is_empty());
}

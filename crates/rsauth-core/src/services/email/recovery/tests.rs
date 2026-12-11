//! `RecoveryService` rules: only an enabled account with a password and a verified address gets
//! a mail; a code or link offers a new password once (the old one stays until it is set), revokes every session, and clears the
//! lockout; recovery challenges never sign in, and sign-in challenges never reset; and recovery
//! exists only while both methods and the recovery page are configured.

use std::sync::Arc;

use chrono::TimeDelta;

use super::*;
use crate::config::{AuthConfig, EmailAccounts, EmailConfig, PasswordProtocol};
use crate::entities::{Principal, UserPatch};
use crate::ports::{EmailRepository, Mail, UserRepository};
use crate::services::fixture::{PASSWORD, SETUP, WRONG, client, client_at};
use crate::services::{AuthService, OpaqueService, SignIn, SignedIn};
use crate::testing::{FakeMailer, FakeOpaque, Fakes};
use crate::values::{AuthMethod, base64};

const JANE: &str = "jane@example.com";
const NEW: &str = "a brand new passphrase";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";
const RESET_PAGE: &str = "https://app.example/auth/reset";

fn settings(recovery: bool) -> EmailConfig {
    let builder = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .new_accounts(EmailAccounts::Open)
        .product("Example");
    let builder = if recovery {
        builder.recovery(RESET_PAGE)
    } else {
        builder
    };
    builder.build().expect("valid")
}

async fn start(fakes: &Fakes, methods: &[AuthMethod], recovery: bool) -> AuthService {
    let config = AuthConfig::builder()
        .methods(methods.to_vec())
        .password_protocol(PasswordProtocol::Opaque)
        .opaque_setup(base64::encode(&[5; 128]))
        .email(settings(recovery))
        .registration_open(true)
        .setup_token(SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

async fn both(fakes: &Fakes) -> (AuthService, Arc<RecoveryService>) {
    let auth = start(fakes, &[AuthMethod::Password, AuthMethod::Email], true).await;
    let recovery = auth.recovery().expect("recovery is on").clone();
    (auth, recovery)
}

fn opaque(auth: &AuthService) -> Arc<OpaqueService> {
    auth.opaque().expect("OPAQUE on").clone()
}

/// Registers `name` with OPAQUE and [`PASSWORD`] (the first account with the setup token).
async fn register(auth: &AuthService, name: &str) -> SignedIn {
    let opaque = opaque(auth);
    let step = opaque
        .register_start(name, &FakeOpaque::request())
        .await
        .expect("starts");
    let setup = (name == "root").then_some(SETUP);
    opaque
        .register_finish(
            step.token.expose(),
            name,
            setup,
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect("registers")
}

/// Signs `name` in with `password` from `from`.
async fn login(
    auth: &AuthService,
    name: &str,
    password: &str,
    from: &ClientInfo,
) -> AuthResult<SignIn> {
    let opaque = opaque(auth);
    let step = opaque
        .login_start(name, &FakeOpaque::request(), from)
        .await?;
    opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(password),
            from,
        )
        .await
}

/// Registers the new password with the enrollment of a reset.
async fn enroll(auth: &AuthService, enrollment: &Enrollment, password: &str) {
    let opaque = opaque(auth);
    let step = opaque
        .enroll_start(enrollment.token.expose(), &FakeOpaque::request())
        .await
        .expect("enrollment starts");
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(password))
        .await
        .expect("enrolled");
}

/// A password account `name` whose address `email` is verified, its signed-in caller, and the
/// session token.
async fn account(
    fakes: &Fakes,
    auth: &AuthService,
    name: &str,
    email: &str,
) -> (Principal, String) {
    let signed = register(auth, name).await;
    let address = Email::new(email).expect("valid");
    fakes
        .store
        .verify(signed.user.id, &address, Clock::now(fakes.clock.as_ref()))
        .await
        .expect("verified");
    let token = signed.token.expose().to_owned();
    (auth.verify(&token).await.expect("session"), token)
}

async fn forgot(recovery: &RecoveryService, address: &str) {
    recovery
        .forgot(address, &client())
        .expect("started")
        .send()
        .await
        .expect("delivered");
}

fn last(fakes: &Fakes, address: &str) -> Mail {
    fakes.mailer.last(address).expect("a mail was sent")
}

fn token(mail: &Mail) -> String {
    FakeMailer::token(mail).expect("a link with a token")
}

#[tokio::test]
async fn a_link_resets_to_an_enrollment_once_and_revokes_every_session() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    let (jane, session) = account(&fakes, &auth, "root", JANE).await;
    forgot(&recovery, JANE).await;
    let mail = last(&fakes, JANE);
    assert_eq!(mail.purpose(), Purpose::Recover);
    assert_eq!(mail.subject(), "Reset your password for Example");
    assert!(
        mail.link()
            .is_some_and(|link| link.starts_with("https://app.example/auth/reset#token="))
    );
    let enrollment = recovery
        .reset_token(&token(&mail), &client())
        .await
        .expect("reset");
    assert_eq!(enrollment.user.id, jane.user_id);
    assert_eq!(
        enrollment.expires_at,
        Clock::now(fakes.clock.as_ref()) + TimeDelta::minutes(15)
    );
    // Every session is gone; the old password works until the new one is registered.
    assert!(auth.verify(&session).await.is_err());
    login(&auth, "root", PASSWORD, &client())
        .await
        .expect("old password until the enrollment is used");
    // The client registers the new password with the enrollment, and signs in with it.
    enroll(&auth, &enrollment, NEW).await;
    login(&auth, "root", NEW, &client())
        .await
        .expect("new password");
    let error = login(&auth, "root", PASSWORD, &client())
        .await
        .expect_err("old password");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    // Used once.
    let error = recovery
        .reset_token(&token(&mail), &client())
        .await
        .expect_err("used");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
}

#[tokio::test]
async fn a_code_resets_and_clears_the_lockout() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    // Lock the account with wrong passwords from several addresses.
    for index in 0..5 {
        let from = client_at(&format!("192.0.2.{}", 100 + index));
        let _ = login(&auth, "root", WRONG, &from).await;
    }
    let error = login(&auth, "root", PASSWORD, &client_at("192.0.2.200"))
        .await
        .expect_err("locked");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
    forgot(&recovery, JANE).await;
    let mail = last(&fakes, JANE);
    let enrollment = recovery
        .reset_code("Jane@Example.com", &mail.code().to_lowercase(), &client())
        .await
        .expect("reset");
    enroll(&auth, &enrollment, NEW).await;
    login(&auth, "root", NEW, &client_at("192.0.2.201"))
        .await
        .expect("unlocked, new password");
}

#[tokio::test]
async fn only_enabled_password_accounts_with_a_verified_address_are_mailed() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    // No account: the start answers alike and nothing is mailed.
    forgot(&recovery, "nobody@example.com").await;
    // An account that signs in by email only has no password.
    let email = auth.email().expect("enabled").clone();
    email
        .start("mail@example.com", &client())
        .expect("started")
        .send()
        .await
        .expect("delivered");
    let sign_in = last(&fakes, "mail@example.com");
    email
        .verify_token(&token(&sign_in), &client())
        .await
        .expect("account created");
    forgot(&recovery, "mail@example.com").await;
    // A password account whose address is not verified.
    register(&auth, "root").await;
    forgot(&recovery, "root@example.com").await;
    // A disabled password account.
    let (bob, _) = account(&fakes, &auth, "bob", "bob@example.com").await;
    let patch = UserPatch {
        disabled: Some(true),
        ..UserPatch::default()
    };
    fakes
        .store
        .update(bob.user_id, &patch, Clock::now(fakes.clock.as_ref()))
        .await
        .expect("disabled");
    forgot(&recovery, "bob@example.com").await;
    let recover: Vec<Mail> = fakes
        .mailer
        .sent()
        .into_iter()
        .filter(|mail| mail.purpose() == Purpose::Recover)
        .collect();
    assert!(recover.is_empty(), "{recover:?}");
}

#[tokio::test]
async fn recovery_and_sign_in_challenges_do_not_mix() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    let email = auth.email().expect("enabled").clone();
    forgot(&recovery, JANE).await;
    let reset = last(&fakes, JANE);
    // A recovery link or code does not sign in.
    let error = email
        .verify_token(&token(&reset), &client())
        .await
        .expect_err("not a sign-in link");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    let error = email
        .verify_code(JANE, reset.code(), &client())
        .await
        .expect_err("not a sign-in code");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    // A sign-in link or code does not reset.
    email
        .start(JANE, &client())
        .expect("started")
        .send()
        .await
        .expect("delivered");
    let sign_in = last(&fakes, JANE);
    assert_eq!(sign_in.purpose(), Purpose::SignIn);
    let error = recovery
        .reset_token(&token(&sign_in), &client())
        .await
        .expect_err("not a recovery link");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    let error = recovery
        .reset_code(JANE, sign_in.code(), &client())
        .await
        .expect_err("not a recovery code");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    // The recovery challenge is still open after all that.
    recovery
        .reset_token(&token(&reset), &client())
        .await
        .expect("reset");
}

#[tokio::test]
async fn expired_superseded_and_moved_challenges_fail() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    let (jane, _) = account(&fakes, &auth, "root", JANE).await;
    forgot(&recovery, JANE).await;
    let first = last(&fakes, JANE);
    forgot(&recovery, JANE).await;
    let second = last(&fakes, JANE);
    let error = recovery
        .reset_token(&token(&first), &client())
        .await
        .expect_err("superseded");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    fakes.clock.advance(TimeDelta::minutes(15));
    let error = recovery
        .reset_token(&token(&second), &client())
        .await
        .expect_err("expired");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    // The address moved to another one after the mail went out.
    forgot(&recovery, JANE).await;
    let third = last(&fakes, JANE);
    let moved = Email::new("jane@example.org").expect("valid");
    fakes
        .store
        .verify(jane.user_id, &moved, Clock::now(fakes.clock.as_ref()))
        .await
        .expect("moved");
    let error = recovery
        .reset_token(&token(&third), &client())
        .await
        .expect_err("moved");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
}

#[tokio::test]
async fn wrong_codes_count_against_the_client() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    forgot(&recovery, JANE).await;
    let mut limited = false;
    for _ in 0..40 {
        match recovery.reset_code(JANE, "AAAA-AAAA", &client()).await {
            Err(AuthError::InvalidCode) => {}
            Err(AuthError::RateLimited { .. }) => {
                limited = true;
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(limited, "failures are limited per client IP");
    // The guesses did not cancel the person's mail: its link still resets.
    recovery
        .reset_token(&token(&last(&fakes, JANE)), &client_at("192.0.2.98"))
        .await
        .expect("the link still works");
    let error = recovery
        .reset_token("not-a-token", &client_at("192.0.2.99"))
        .await
        .expect_err("unknown");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
}

#[tokio::test]
async fn recovery_exists_only_with_both_methods_and_the_page() {
    let fakes = Fakes::new();
    let auth = start(&fakes, &[AuthMethod::Password, AuthMethod::Email], false).await;
    assert!(auth.recovery().is_none());
    assert!(!auth.setup_status().await.expect("status").password_recovery);
    let (auth, _) = both(&fakes).await;
    assert!(auth.setup_status().await.expect("status").password_recovery);
    let error = AuthConfig::builder()
        .methods(vec![AuthMethod::Password, AuthMethod::Email])
        .email(settings(true))
        .build()
        .expect_err("classic passwords only");
    assert_eq!(error.fields, ["AUTH_PASSWORD_RECOVERY_URL"]);
}

#[tokio::test]
async fn an_unfinished_recovery_keeps_the_password_and_can_start_again() {
    let fakes = Fakes::new();
    let (auth, recovery) = both(&fakes).await;
    account(&fakes, &auth, "root", JANE).await;
    forgot(&recovery, JANE).await;
    recovery
        .reset_token(&token(&last(&fakes, JANE)), &client())
        .await
        .expect("reset");
    // The person never registers a new password, and the enrollment runs out.
    fakes.clock.advance(TimeDelta::hours(2));
    login(&auth, "root", PASSWORD, &client())
        .await
        .expect("the old password still signs in");
    let before = fakes.mailer.sent().len();
    forgot(&recovery, JANE).await;
    assert_eq!(fakes.mailer.sent().len(), before + 1, "mailed again");
    let enrollment = recovery
        .reset_token(&token(&last(&fakes, JANE)), &client())
        .await
        .expect("second reset");
    enroll(&auth, &enrollment, NEW).await;
    login(&auth, "root", NEW, &client())
        .await
        .expect("new password");
}

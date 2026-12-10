//! `OpaqueService` rules (ADR-011), with the transparent `FakeOpaque` as the protocol: sign-in in
//! two round trips, unknown usernames answered like real ones, failures counted from the start
//! (abandoned starts too) and locked at the threshold, single-use states that expire, the second
//! factor after a proven password, registration, password changes, the move from classic, and
//! the protocols that seal one another off.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};

use super::*;
use crate::config::{AuthConfig, AuthConfigBuilder, MfaConfig, PasswordProtocol};
use crate::entities::Lockout;
use crate::ports::{Clock, OpaqueRepository, UserRepository};
use crate::services::fixture::{Harness, PASSWORD, SETUP, WRONG, client, client_at, registration};
use crate::services::{AdminService, AuthService, MfaService, UserChanges};
use crate::testing::{FakeOpaque, Fakes};
use crate::totp;
use crate::values::{Assurance, Password, TokenHash};

const MFA_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn setup() -> String {
    base64::encode(&[5; 128])
}

fn config(protocol: PasswordProtocol) -> AuthConfigBuilder {
    AuthConfig::builder()
        .password_protocol(protocol)
        .opaque_setup(setup())
}

async fn harness(protocol: PasswordProtocol) -> (Harness, Arc<OpaqueService>) {
    with(config(protocol)).await
}

async fn with(config: AuthConfigBuilder) -> (Harness, Arc<OpaqueService>) {
    let harness = Harness::with(config).await;
    let opaque = harness.auth.opaque().expect("OPAQUE on").clone();
    (harness, opaque)
}

/// Registers `username` with OPAQUE and the setup token (the first account becomes the
/// administrator).
async fn register(opaque: &OpaqueService, username: &str, password: &str) -> SignedIn {
    let step = opaque
        .register_start(username, &FakeOpaque::request())
        .await
        .expect("starts");
    opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(SETUP),
            &FakeOpaque::upload(password),
            &client(),
        )
        .await
        .expect("registers")
}

async fn login_from(
    opaque: &OpaqueService,
    username: &str,
    password: &str,
    client: &ClientInfo,
) -> AuthResult<SignIn> {
    let step = opaque
        .login_start(username, &FakeOpaque::request(), client)
        .await?;
    opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(password),
            client,
        )
        .await
}

async fn login(opaque: &OpaqueService, username: &str, password: &str) -> AuthResult<SignIn> {
    login_from(opaque, username, password, &client()).await
}

fn session(outcome: SignIn) -> SignedIn {
    outcome.session().expect("signed in without a second step")
}

async fn lockout(harness: &Harness, username: &str) -> Lockout {
    let username = Username::new(username).expect("valid");
    let (user, _) = UserRepository::find(harness.fakes.store.as_ref(), &username)
        .await
        .expect("reads")
        .expect("exists");
    user.lockout
}

// Registration and sign-in.

#[tokio::test]
async fn registers_and_signs_in_without_a_classic_password() {
    let (harness, opaque) = harness(PasswordProtocol::Opaque).await;
    let signed = register(&opaque, "root", PASSWORD).await;
    assert_eq!(signed.user.role, Role::Administrator);
    assert_eq!(signed.session.methods, [AuthMethod::Password]);
    assert!(harness.fakes.store.credential(signed.user.id).is_none());
    let (_, record) = OpaqueRepository::find(
        harness.fakes.store.as_ref(),
        &Username::new("ROOT").expect("valid"),
    )
    .await
    .expect("reads")
    .expect("exists");
    let record = record.expect("an OPAQUE record");
    assert_eq!(record.suite, FakeOpaque::SUITE);
    assert_eq!(record.server_key, opaque.server_key());
    assert!(!record.identifier.is_empty());
    assert_ne!(
        record.identifier, b"root",
        "a fresh random identifier, not the username"
    );
    let signed = session(login(&opaque, "Root", PASSWORD).await.expect("signs in"));
    assert_eq!(signed.session.methods, [AuthMethod::Password]);
    assert!(harness.verifies(&signed).await);
    assert!(
        harness.fakes.store.all_opaque_states().is_empty(),
        "states are used once"
    );
    let status = harness.auth.setup_status().await.expect("status");
    assert_eq!(status.password_protocol, Some(PasswordProtocol::Opaque));
}

#[tokio::test]
async fn registration_follows_the_classic_rules() {
    let (_, opaque) = harness(PasswordProtocol::Opaque).await;
    let step = opaque
        .register_start("root", &FakeOpaque::request())
        .await
        .expect("starts");
    let error = opaque
        .register_finish(
            step.token.expose(),
            "Root",
            Some("wrong"),
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect_err("setup token");
    assert!(matches!(error, AuthError::SetupRequired), "{error:?}");
    // The refusal came before the state was spent.
    opaque
        .register_finish(
            step.token.expose(),
            "Root",
            Some(SETUP),
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect("the same state still works");
    let error = opaque
        .register_start("second", &FakeOpaque::request())
        .await
        .expect_err("closed");
    assert!(matches!(error, AuthError::RegistrationClosed), "{error:?}");
    let error = opaque
        .register_start("a", &FakeOpaque::request())
        .await
        .expect_err("invalid username");
    assert!(matches!(error, AuthError::Validation { .. }), "{error:?}");
}

#[tokio::test]
async fn a_taken_username_shows_at_the_finish() {
    let (_, opaque) = with(config(PasswordProtocol::Opaque).registration_open(true)).await;
    register(&opaque, "root", PASSWORD).await;
    let step = opaque
        .register_start("ROOT", &FakeOpaque::request())
        .await
        .expect("starts like any other name");
    let error = opaque
        .register_finish(
            step.token.expose(),
            "Root",
            None,
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::UsernameTaken), "{error:?}");
}

#[tokio::test]
async fn malformed_messages_are_validation_errors() {
    let (_, opaque) = harness(PasswordProtocol::Opaque).await;
    let field = |error: AuthError| match error {
        AuthError::Validation { field, .. } => field,
        other => panic!("expected a validation error, got {other:?}"),
    };
    let error = opaque
        .register_start("root", &FakeOpaque::malformed())
        .await
        .expect_err("malformed");
    assert_eq!(field(error), "registrationRequest");
    let step = opaque
        .register_start("root", &FakeOpaque::request())
        .await
        .expect("starts");
    let error = opaque
        .register_finish(
            step.token.expose(),
            "Root",
            Some(SETUP),
            &FakeOpaque::malformed(),
            &client(),
        )
        .await
        .expect_err("malformed");
    assert_eq!(field(error), "registrationRecord");
    let error = opaque
        .login_start("root", &FakeOpaque::malformed(), &client())
        .await
        .expect_err("malformed");
    assert_eq!(field(error), "credentialRequest");
}

// Unknown usernames and brute-force protection.

#[tokio::test]
async fn unknown_usernames_get_the_same_answer_and_fail_the_same_way() {
    let (harness, opaque) = harness(PasswordProtocol::Opaque).await;
    register(&opaque, "root", PASSWORD).await;
    let known = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let unknown = opaque
        .login_start("ghost", &FakeOpaque::request(), &client())
        .await
        .expect("answered too");
    assert_eq!(known.response.len(), unknown.response.len());
    assert_eq!(known.expires_at, unknown.expires_at);
    assert_eq!(harness.fakes.opaque.starts(), 2, "the same server work");
    assert_eq!(
        harness.fakes.store.all_opaque_states().len(),
        2,
        "the same storage work"
    );
    let wrong = opaque
        .login_finish(
            known.token.expose(),
            &FakeOpaque::finalization(WRONG),
            &client(),
        )
        .await
        .expect_err("wrong password");
    let ghost = opaque
        .login_finish(
            unknown.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &client(),
        )
        .await
        .expect_err("no account");
    assert_eq!(wrong.code(), ghost.code());
    assert!(matches!(ghost, AuthError::InvalidCredentials));
}

#[tokio::test]
async fn accounts_without_a_record_answer_like_unknown_usernames() {
    let (harness, opaque) = harness(PasswordProtocol::Both).await;
    // A classic account, not moved to OPAQUE yet.
    harness.root().await;
    let error = login(&opaque, "root", PASSWORD)
        .await
        .expect_err("no record");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    assert_eq!(lockout(&harness, "root").await.failed_count, 1);
}

#[tokio::test]
async fn every_start_counts_and_a_proven_password_gives_it_back() {
    let config = config(PasswordProtocol::Opaque).lockout_threshold(3);
    let (harness, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    // Abandoned starts: the client could check its guesses against the answers alone.
    for _ in 0..2 {
        opaque
            .login_start("root", &FakeOpaque::request(), &client())
            .await
            .expect("answered");
    }
    assert_eq!(lockout(&harness, "root").await.failed_count, 2);
    session(
        login(&opaque, "root", PASSWORD)
            .await
            .expect("third attempt proves it"),
    );
    assert!(lockout(&harness, "root").await.is_clear());
}

#[tokio::test]
async fn the_start_that_fills_the_window_locks_until_it_proves_the_password() {
    let config = config(PasswordProtocol::Opaque).lockout_threshold(2);
    let (harness, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    let error = login(&opaque, "root", WRONG).await.expect_err("wrong");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    // The second start fills the window and locks at once.
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    assert!(lockout(&harness, "root").await.locked_until.is_some());
    let error = opaque
        .login_start("root", &FakeOpaque::request(), &client_at("198.51.100.7"))
        .await
        .expect_err("locked");
    assert_eq!(error.retry_after_secs(), Some(900));
    // Its own correct finish lifts the lock it set.
    session(
        opaque
            .login_finish(
                step.token.expose(),
                &FakeOpaque::finalization(PASSWORD),
                &client(),
            )
            .await
            .expect("proven"),
    );
    assert!(lockout(&harness, "root").await.is_clear());
}

#[tokio::test]
async fn wrong_passwords_lock_with_the_doubling_durations() {
    let config = config(PasswordProtocol::Opaque).lockout_threshold(2);
    let (harness, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    login(&opaque, "root", WRONG).await.expect_err("wrong");
    let error = login(&opaque, "root", WRONG).await.expect_err("locks");
    assert_eq!(error.retry_after_secs(), Some(900));
    // Even the correct password waits for the lock to end.
    let error = login(&opaque, "root", PASSWORD).await.expect_err("locked");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
    harness.fakes.clock.advance(TimeDelta::minutes(16));
    // Two abandoned starts lock again, twice as long.
    opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let error = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect_err("locked again");
    assert_eq!(error.retry_after_secs(), Some(1800));
}

#[tokio::test]
async fn unknown_usernames_lock_like_accounts() {
    let config = config(PasswordProtocol::Opaque).lockout_threshold(2);
    let (_, opaque) = with(config).await;
    login(&opaque, "ghost", WRONG).await.expect_err("unknown");
    let error = login(&opaque, "Ghost", WRONG).await.expect_err("locks");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
    let error = opaque
        .login_start("GHOST", &FakeOpaque::request(), &client())
        .await
        .expect_err("locked");
    assert!(
        matches!(error, AuthError::AccountLocked { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn starts_count_against_the_client_ip() {
    let config = config(PasswordProtocol::Opaque).ip_failure_limit(2);
    let (_, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    let attacker = client_at("203.0.113.9");
    login_from(&opaque, "ghost", WRONG, &attacker)
        .await
        .expect_err("unknown");
    // A proven password gives its start back.
    session(
        login_from(&opaque, "root", PASSWORD, &attacker)
            .await
            .expect("signs in"),
    );
    opaque
        .login_start("other", &FakeOpaque::request(), &attacker)
        .await
        .expect("one failure left");
    let error = opaque
        .login_start("other", &FakeOpaque::request(), &attacker)
        .await
        .expect_err("limit");
    assert!(matches!(error, AuthError::RateLimited { .. }), "{error:?}");
}

// States.

#[tokio::test]
async fn states_work_once_and_expire() {
    let (harness, opaque) = with(config(PasswordProtocol::Opaque).registration_open(true)).await;
    register(&opaque, "root", PASSWORD).await;
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let finalization = FakeOpaque::finalization(PASSWORD);
    opaque
        .login_finish(step.token.expose(), &finalization, &client())
        .await
        .expect("first use");
    let error = opaque
        .login_finish(step.token.expose(), &finalization, &client())
        .await
        .expect_err("used");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    assert_eq!(
        step.expires_at,
        harness.fakes.clock.now() + TimeDelta::seconds(60)
    );
    harness.fakes.clock.advance(TimeDelta::seconds(61));
    let error = opaque
        .login_finish(step.token.expose(), &finalization, &client())
        .await
        .expect_err("expired");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    assert_eq!(opaque.purge().await.expect("purges"), 1);
    // A state of one purpose does not finish another.
    let step = opaque
        .register_start("someone", &FakeOpaque::request())
        .await
        .expect("starts");
    let error = opaque
        .login_finish(step.token.expose(), &finalization, &client())
        .await
        .expect_err("not a sign-in");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
}

#[tokio::test]
async fn a_record_replaced_during_the_sign_in_withdraws_its_session() {
    let (harness, opaque) = harness(PasswordProtocol::Opaque).await;
    let signed = register(&opaque, "root", PASSWORD).await;
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let principal = harness.principal(&signed).await;
    change(&opaque, &principal, PASSWORD, "another long password")
        .await
        .expect("changed");
    let before = harness.fakes.store.all_sessions().len();
    let error = opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &client(),
        )
        .await
        .expect_err("superseded");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    assert_eq!(harness.fakes.store.all_sessions().len(), before);
}

#[tokio::test]
async fn disabled_accounts_fail_only_after_the_password() {
    let (harness, opaque) = with(config(PasswordProtocol::Opaque).registration_open(true)).await;
    let root = register(&opaque, "root", PASSWORD).await;
    let user = register(&opaque, "user", PASSWORD).await;
    let actor = harness.principal(&root).await;
    harness
        .admin
        .update(&actor, user.user.id, UserChanges::new().disabled(true))
        .await
        .expect("disabled");
    let error = login(&opaque, "user", WRONG).await.expect_err("wrong");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    let error = login(&opaque, "user", PASSWORD)
        .await
        .expect_err("disabled");
    assert!(matches!(error, AuthError::Forbidden { .. }), "{error:?}");
}

// Two-factor authentication.

fn decode32(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
    for char in text.bytes() {
        let value = ALPHABET
            .iter()
            .position(|symbol| *symbol == char)
            .expect("base32");
        bits = (bits << 5) | u32::try_from(value).expect("small");
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push(u8::try_from((bits >> count) & 0xff).expect("byte"));
        }
    }
    bytes
}

fn code(harness: &Harness, secret: &[u8]) -> String {
    let step = totp::step(harness.fakes.clock.now());
    totp::format(totp::code(harness.fakes.tokens.as_ref(), secret, step))
}

#[tokio::test]
async fn a_second_factor_follows_a_proven_password() {
    let mfa = MfaConfig::builder(MFA_KEY).build().expect("valid");
    let (harness, opaque) = with(config(PasswordProtocol::Opaque).mfa(mfa)).await;
    let mfa: Arc<MfaService> = harness.auth.mfa().expect("on").clone();
    let signed = register(&opaque, "root", PASSWORD).await;
    let principal = harness.principal(&signed).await;
    let setup = mfa.begin(&principal).await.expect("begins");
    let secret = decode32(&setup.secret);
    mfa.confirm(&principal, &code(&harness, &secret), &client())
        .await
        .expect("confirms");
    harness.fakes.clock.advance(TimeDelta::seconds(30));
    let outcome = login(&opaque, "root", PASSWORD).await.expect("proven");
    let SignIn::MfaRequired(step) = outcome else {
        panic!("expected a second step, got {outcome:?}");
    };
    let signed = mfa
        .verify(step.challenge.expose(), &code(&harness, &secret), &client())
        .await
        .expect("second step passes for an account without a classic password");
    assert_eq!(
        signed.session.methods,
        [AuthMethod::Password, AuthMethod::Totp]
    );
    assert_eq!(signed.session.assurance, Assurance::Aal2);
}

// Password changes.

async fn change(
    opaque: &OpaqueService,
    principal: &Principal,
    current: &str,
    new: &str,
) -> AuthResult<()> {
    let step = opaque
        .change_start(
            principal,
            &FakeOpaque::request(),
            &FakeOpaque::request(),
            &client(),
        )
        .await?;
    assert!(!step.registration_response.is_empty());
    opaque
        .change_finish(
            principal,
            step.token.expose(),
            &FakeOpaque::finalization(current),
            &FakeOpaque::upload(new),
            &client(),
        )
        .await
}

#[tokio::test]
async fn changes_the_password_after_proving_the_current_one() {
    let (harness, opaque) = harness(PasswordProtocol::Opaque).await;
    let first = register(&opaque, "root", PASSWORD).await;
    let other = session(login(&opaque, "root", PASSWORD).await.expect("signs in"));
    let principal = harness.principal(&first).await;
    let error = change(&opaque, &principal, WRONG, "another long password")
        .await
        .expect_err("wrong current");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "current"),
        "{error:?}"
    );
    assert_eq!(lockout(&harness, "root").await.failed_count, 1);
    change(&opaque, &principal, PASSWORD, "another long password")
        .await
        .expect("changed");
    assert!(lockout(&harness, "root").await.is_clear());
    assert!(harness.verifies(&first).await, "the current session stays");
    assert!(!harness.verifies(&other).await, "the others are revoked");
    login(&opaque, "root", PASSWORD)
        .await
        .expect_err("old password");
    session(
        login(&opaque, "root", "another long password")
            .await
            .expect("new password"),
    );
}

#[tokio::test]
async fn a_change_state_belongs_to_its_caller() {
    let (harness, opaque) = with(config(PasswordProtocol::Opaque).registration_open(true)).await;
    let root = register(&opaque, "root", PASSWORD).await;
    let user = register(&opaque, "user", PASSWORD).await;
    let root = harness.principal(&root).await;
    let user = harness.principal(&user).await;
    let step = opaque
        .change_start(
            &root,
            &FakeOpaque::request(),
            &FakeOpaque::request(),
            &client(),
        )
        .await
        .expect("starts");
    let error = opaque
        .change_finish(
            &user,
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &FakeOpaque::upload(WRONG),
            &client(),
        )
        .await
        .expect_err("another caller");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "change"),
        "{error:?}"
    );
}

// Moving from classic to OPAQUE.

#[tokio::test]
async fn a_classic_account_moves_to_opaque_and_cannot_go_back() {
    let (harness, opaque) = harness(PasswordProtocol::Both).await;
    let signed = harness
        .register("root")
        .await
        .expect("classic registration");
    let principal = harness.principal(&signed).await;
    let error = opaque
        .upgrade_start(
            &principal,
            WRONG.to_owned(),
            &FakeOpaque::request(),
            &client(),
        )
        .await
        .expect_err("wrong classic password");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "current"),
        "{error:?}"
    );
    let step = opaque
        .upgrade_start(
            &principal,
            PASSWORD.to_owned(),
            &FakeOpaque::request(),
            &client(),
        )
        .await
        .expect("starts");
    opaque
        .upgrade_finish(
            &principal,
            step.token.expose(),
            &FakeOpaque::upload(PASSWORD),
        )
        .await
        .expect("moved");
    assert!(harness.fakes.store.credential(signed.user.id).is_none());
    assert!(harness.verifies(&signed).await, "the session stays");
    session(
        login(&opaque, "root", PASSWORD)
            .await
            .expect("OPAQUE sign-in"),
    );
    let error = harness
        .login("root", PASSWORD)
        .await
        .expect_err("no downgrade");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    let error = opaque
        .upgrade_start(
            &principal,
            PASSWORD.to_owned(),
            &FakeOpaque::request(),
            &client(),
        )
        .await
        .expect_err("nothing left to move");
    assert!(matches!(error, AuthError::Validation { .. }), "{error:?}");
}

#[tokio::test]
async fn an_administrator_reset_under_both_replaces_the_record() {
    let (harness, opaque) = with(config(PasswordProtocol::Both).registration_open(true)).await;
    let root = harness.root().await;
    let user = register(&opaque, "user", PASSWORD).await;
    let password = Password::new("a temporary password".to_owned()).expect("valid");
    harness
        .admin
        .update(&root, user.user.id, UserChanges::new().password(password))
        .await
        .expect("reset");
    login(&opaque, "user", PASSWORD)
        .await
        .expect_err("record removed");
    harness
        .login("user", "a temporary password")
        .await
        .expect("classic temporary password");
}

// Protocols.

#[tokio::test]
async fn opaque_only_refuses_the_classic_operations() {
    let (harness, opaque) = harness(PasswordProtocol::Opaque).await;
    // No dummy hash: the classic protocol never runs.
    assert_eq!(harness.fakes.hasher.hashes(), 0);
    let error = harness
        .register("root")
        .await
        .expect_err("classic registration");
    assert!(
        matches!(error, AuthError::ProtocolDisabled { protocol: "opaque" }),
        "{error:?}"
    );
    let error = harness
        .login("root", PASSWORD)
        .await
        .expect_err("classic sign-in");
    assert!(
        matches!(error, AuthError::ProtocolDisabled { .. }),
        "{error:?}"
    );
    let signed = register(&opaque, "root", PASSWORD).await;
    let principal = harness.principal(&signed).await;
    let error = harness
        .password
        .change_password(
            &principal,
            PASSWORD.to_owned(),
            Password::new("x".repeat(12)).expect("valid"),
            &client(),
        )
        .await
        .expect_err("classic change");
    assert!(
        matches!(error, AuthError::ProtocolDisabled { .. }),
        "{error:?}"
    );
    let error = opaque
        .upgrade_start(
            &principal,
            PASSWORD.to_owned(),
            &FakeOpaque::request(),
            &client(),
        )
        .await
        .expect_err("the server would see the password");
    assert!(
        matches!(error, AuthError::ProtocolDisabled { .. }),
        "{error:?}"
    );
    let account = crate::services::NewAccount::new("bob", "Bob", PASSWORD.to_owned(), Role::User)
        .expect("valid");
    let error = harness
        .admin
        .create(&principal, account)
        .await
        .expect_err("no temporary password");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "temporaryPassword"),
        "{error:?}"
    );
    // Unlock stays: the lockout covers OPAQUE sign-in.
    harness
        .admin
        .unlock(&principal, signed.user.id)
        .await
        .expect("unlocks");
    let _ = registration("unused");
}

#[tokio::test]
async fn the_ports_need_a_readable_setup() {
    let fakes = Fakes::new();
    let config = AuthConfig::builder()
        .password_protocol(PasswordProtocol::Opaque)
        .opaque_setup(setup())
        .build()
        .expect("valid");
    let mut ports = fakes.ports();
    ports.opaque = None;
    let error = AuthService::new(ports, config)
        .await
        .err()
        .expect("missing port");
    assert!(
        matches!(&error, AuthError::Internal { key, .. } if key == "rsauth.opaque.ports-missing"),
        "{error:?}"
    );
}

/// An OPAQUE port that fails the test when called.
struct Sealed;

impl OpaqueServer for Sealed {
    fn suite(&self) -> &'static str {
        panic!("the OPAQUE server was called while the protocol is classic")
    }
    fn public_key(&self, _: &[u8]) -> AuthResult<Vec<u8>> {
        panic!("the OPAQUE server was called while the protocol is classic")
    }
    fn register(&self, _: &[u8], _: &[u8], _: &[u8]) -> AuthResult<Option<Vec<u8>>> {
        panic!("the OPAQUE server was called while the protocol is classic")
    }
    fn record(&self, _: &[u8]) -> Option<Vec<u8>> {
        panic!("the OPAQUE server was called while the protocol is classic")
    }
    fn start(
        &self,
        _: &[u8],
        _: Option<&[u8]>,
        _: &[u8],
        _: &[u8],
    ) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>> {
        panic!("the OPAQUE server was called while the protocol is classic")
    }
    fn finish(&self, _: &[u8], _: &[u8]) -> bool {
        panic!("the OPAQUE server was called while the protocol is classic")
    }
}

#[async_trait]
impl OpaqueRepository for Sealed {
    async fn find(&self, _: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn sign_up(&self, _: NewUser, _: NewRecord, _: RegisterPolicy) -> AuthResult<User> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn save(&self, _: UserId, _: NewRecord) -> AuthResult<()> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn delete(&self, _: UserId) -> AuthResult<bool> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn start(&self, _: &OpaqueState) -> AuthResult<()> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn take(
        &self,
        _: &TokenHash,
        _: OpaquePurpose,
        _: DateTime<Utc>,
    ) -> AuthResult<Option<OpaqueState>> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn purge(&self, _: DateTime<Utc>) -> AuthResult<u64> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
}

#[tokio::test]
async fn the_classic_protocol_seals_the_opaque_ports() {
    let fakes = Fakes::new();
    let ports = fakes
        .ports()
        .opaque(Arc::new(Sealed))
        .opaque_records(Arc::new(Sealed));
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .mfa(MfaConfig::builder(MFA_KEY).build().expect("valid"))
        // A setup given anyway is not used while the protocol is classic.
        .opaque_setup(setup())
        .build()
        .expect("valid");
    let admin = AdminService::new(ports.clone(), &config);
    let auth = AuthService::new(ports, config).await.expect("starts");
    assert!(auth.opaque().is_none());
    let password = auth.password().expect("password sign-in");
    let signed = password
        .register(registration("root"), Some(SETUP), &client())
        .await
        .expect("registers");
    let outcome = password
        .sign_in("root", PASSWORD.to_owned(), &client())
        .await
        .expect("signs in");
    assert!(matches!(outcome, SignIn::Session(_)));
    let principal = auth.verify(signed.token.expose()).await.expect("verifies");
    admin
        .update(
            &principal,
            signed.user.id,
            UserChanges::new()
                .password(Password::new("a temporary password".to_owned()).expect("valid")),
        )
        .await
        .expect("resets without OPAQUE storage");
    auth.purge().await.expect("purges");
    let status = auth.setup_status().await.expect("status");
    assert_eq!(status.password_protocol, Some(PasswordProtocol::Classic));
    let _ = fakes.clock.now();
}

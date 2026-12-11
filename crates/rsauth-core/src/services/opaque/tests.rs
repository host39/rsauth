//! `OpaqueService` rules (ADR-011), with the transparent `FakeOpaque` as the protocol: sign-in in
//! two round trips, unknown usernames answered like real ones, failures counted from the start
//! (abandoned starts too) and locked at the threshold, single-use states that expire, the second
//! factor after a proven password, registration, password changes, the move from classic, and
//! the protocols that seal one another off.

use crate::config::Signups;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};

use super::*;
use crate::config::{AuthConfig, AuthConfigBuilder, MfaConfig, PasswordProtocol};
use crate::entities::{Lockout, OpaqueEnrollment};
use crate::ports::{Clock, OpaqueRepository, TokenIssuer, UserRepository};
use crate::services::fixture::{Harness, PASSWORD, SETUP, WRONG, client, client_at, registration};
use crate::services::{AdminService, AuthService, Invitee, MfaService, NewAccount, UserChanges};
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
async fn pending_registration_creates_accounts_that_wait_for_approval() {
    let (harness, opaque) =
        with(config(PasswordProtocol::Opaque).registration(Signups::Pending)).await;
    let root = register(&opaque, "root", PASSWORD).await;
    assert!(!root.user.is_pending());
    let signed = register(&opaque, "alice", PASSWORD).await;
    assert_eq!(signed.user.role, Role::User);
    assert!(signed.user.is_pending());
    let error = harness
        .auth
        .verify(signed.token.expose())
        .await
        .expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending), "{error:?}");
}

#[tokio::test]
async fn a_taken_username_shows_at_the_finish() {
    let (_, opaque) = with(config(PasswordProtocol::Opaque).registration(Signups::Open)).await;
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
    let (harness, opaque) =
        with(config(PasswordProtocol::Opaque).registration(Signups::Open)).await;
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
    let (harness, opaque) =
        with(config(PasswordProtocol::Opaque).registration(Signups::Open)).await;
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
    let (harness, opaque) =
        with(config(PasswordProtocol::Opaque).registration(Signups::Open)).await;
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
    let (harness, opaque) = with(config(PasswordProtocol::Both).registration(Signups::Open)).await;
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

#[tokio::test]
async fn the_move_revokes_other_sessions_and_challenges() {
    let mfa = MfaConfig::builder(MFA_KEY).build().expect("valid");
    let (harness, opaque) = with(config(PasswordProtocol::Both).mfa(mfa)).await;
    let mfa: Arc<MfaService> = harness.auth.mfa().expect("on").clone();
    let first = harness
        .register("root")
        .await
        .expect("classic registration");
    let principal = harness.principal(&first).await;
    let setup = mfa.begin(&principal).await.expect("begins");
    let secret = decode32(&setup.secret);
    mfa.confirm(&principal, &code(&harness, &secret), &client())
        .await
        .expect("confirms");
    // A second device signs in, and a third sign-in waits at its second step.
    harness.fakes.clock.advance(TimeDelta::seconds(30));
    let outcome = harness
        .password
        .sign_in("root", PASSWORD.to_owned(), &client())
        .await
        .expect("proven");
    let SignIn::MfaRequired(step) = outcome else {
        panic!("expected a second step, got {outcome:?}");
    };
    let other = mfa
        .verify(step.challenge.expose(), &code(&harness, &secret), &client())
        .await
        .expect("second device");
    let outcome = harness
        .password
        .sign_in("root", PASSWORD.to_owned(), &client())
        .await
        .expect("proven");
    assert!(matches!(outcome, SignIn::MfaRequired(_)));
    assert!(!harness.fakes.store.all_mfa_challenges().is_empty());
    // Right after enrollment the first session is a recent aal2 one.
    let principal = harness.principal(&first).await;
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
    assert!(harness.verifies(&first).await, "the current session stays");
    assert!(!harness.verifies(&other).await, "the others are revoked");
    assert!(
        harness.fakes.store.all_mfa_challenges().is_empty(),
        "open challenges are revoked"
    );
}

#[tokio::test]
async fn a_record_replaced_before_the_second_step_gets_no_challenge() {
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
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    // A password change or reset lands between the two round trips.
    let principal = harness.principal(&signed).await;
    change(&opaque, &principal, PASSWORD, "another long password")
        .await
        .expect("changed");
    let error = opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &client(),
        )
        .await
        .expect_err("the old password proves nothing now");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    assert!(
        harness.fakes.store.all_mfa_challenges().is_empty(),
        "no challenge for the old password"
    );
}

#[tokio::test]
async fn a_classic_sign_in_releases_the_opaque_starts_it_follows() {
    let (harness, opaque) = with(config(PasswordProtocol::Both).ip_failure_limit(2)).await;
    assert!(harness.password.upgradable());
    harness
        .register("root")
        .await
        .expect("classic registration");
    let device = client_at("203.0.113.9");
    // The client tries OPAQUE first: the classic account answers like an unknown one.
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &device)
        .await
        .expect("answered");
    assert!(!step.response.is_empty());
    assert_eq!(lockout(&harness, "root").await.failed_count, 1);
    harness
        .login_from("root", PASSWORD, &device)
        .await
        .expect("classic fallback");
    assert!(
        harness.fakes.store.all_opaque_states().is_empty(),
        "the open start is released"
    );
    assert!(lockout(&harness, "root").await.is_clear());
    // The start's IP failure was given back: the whole limit is left.
    for _ in 0..2 {
        opaque
            .login_start("ghost", &FakeOpaque::request(), &device)
            .await
            .expect("within the limit");
    }
    let error = opaque
        .login_start("ghost", &FakeOpaque::request(), &device)
        .await
        .expect_err("limit");
    assert!(matches!(error, AuthError::RateLimited { .. }), "{error:?}");
    assert!(!Harness::start().await.password.upgradable());
    let (only, _) = with(config(PasswordProtocol::Opaque)).await;
    assert!(!only.password.upgradable());
}

#[tokio::test]
async fn a_proven_password_gives_back_the_slot_of_its_start() {
    let config = config(PasswordProtocol::Opaque).ip_failure_limit(1);
    let (_, opaque) = with(config).await;
    register(&opaque, "root", PASSWORD).await;
    let home = client_at("203.0.113.9");
    let roaming = client_at("198.51.100.4");
    let step = opaque
        .login_start("root", &FakeOpaque::request(), &home)
        .await
        .expect("answered");
    // Finished from another address: the start's address gets its slot back.
    session(
        opaque
            .login_finish(
                step.token.expose(),
                &FakeOpaque::finalization(PASSWORD),
                &roaming,
            )
            .await
            .expect("signs in"),
    );
    opaque
        .login_start("root", &FakeOpaque::request(), &home)
        .await
        .expect("the slot was given back");
}

#[tokio::test]
async fn changing_without_a_record_fails_before_anything_counts() {
    let config = config(PasswordProtocol::Both).ip_failure_limit(1);
    let (harness, opaque) = with(config).await;
    let signed = harness
        .register("root")
        .await
        .expect("classic registration");
    let principal = harness.principal(&signed).await;
    let error = opaque
        .change_start(
            &principal,
            &FakeOpaque::request(),
            &FakeOpaque::request(),
            &client(),
        )
        .await
        .expect_err("no OPAQUE password");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "current"),
        "{error:?}"
    );
    assert!(lockout(&harness, "root").await.is_clear());
    assert!(harness.fakes.store.all_opaque_states().is_empty());
    // Not counted against the client either.
    opaque
        .login_start("ghost", &FakeOpaque::request(), &client())
        .await
        .expect("the IP limit is untouched");
}

#[tokio::test]
async fn a_classic_password_set_deletes_the_opaque_record() {
    let (harness, opaque) = harness(PasswordProtocol::Opaque).await;
    let signed = register(&opaque, "root", PASSWORD).await;
    assert!(harness.fakes.store.record(signed.user.id).is_some());
    // The server switches to the classic protocol, and an administrator resets the password.
    let classic = Harness::on(harness.fakes.clone(), AuthConfig::builder()).await;
    let root = classic.principal(&signed).await;
    let temporary = Password::new("a temporary password".to_owned()).expect("valid");
    classic
        .admin
        .update(
            &root,
            signed.user.id,
            UserChanges::new().password(temporary),
        )
        .await
        .expect("reset");
    assert!(harness.fakes.store.record(signed.user.id).is_none());
    // Back on OPAQUE, the old OPAQUE password does not come back.
    let back = Harness::on(harness.fakes.clone(), config(PasswordProtocol::Both)).await;
    let opaque = back.auth.opaque().expect("OPAQUE on").clone();
    login(&opaque, "root", PASSWORD)
        .await
        .expect_err("the record is gone");
    // The same for a classic password change of the account.
    let (both, opaque) = with(config(PasswordProtocol::Both).registration(Signups::Open)).await;
    let signed = both.register("root").await.expect("classic registration");
    let principal = both.principal(&signed).await;
    OpaqueRepository::save(
        both.fakes.store.as_ref(),
        signed.user.id,
        NewRecord {
            suite: FakeOpaque::SUITE.to_owned(),
            server_key: opaque.server_key().to_owned(),
            identifier: b"stale".to_vec(),
            record: FakeOpaque::upload(PASSWORD),
            at: both.fakes.clock.now(),
        },
    )
    .await
    .expect("stored");
    UserRepository::set_password(
        both.fakes.store.as_ref(),
        principal.user_id,
        "hash".to_owned(),
        both.fakes.clock.now(),
    )
    .await
    .expect("set");
    assert!(both.fakes.store.record(signed.user.id).is_none());
}

// Enrollments.

async fn enroll(opaque: &OpaqueService, token: &str, password: &str) -> AuthResult<()> {
    let step = opaque.enroll_start(token, &FakeOpaque::request()).await?;
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(password))
        .await
}

fn invitee(name: &str) -> Invitee {
    Invitee::new(name, name, Role::User).expect("valid")
}

#[tokio::test]
async fn an_invited_account_enrolls_and_then_signs_in() {
    let (harness, opaque) = harness(PasswordProtocol::Opaque).await;
    let root = register(&opaque, "root", PASSWORD).await;
    let actor = harness.principal(&root).await;
    let invited = harness
        .admin
        .invite(&actor, invitee("bob"))
        .await
        .expect("invited");
    assert_eq!(invited.user.username.as_str(), "bob");
    assert_eq!(
        invited.expires_at,
        harness.fakes.clock.now() + TimeDelta::hours(72)
    );
    assert!(harness.fakes.store.record(invited.user.id).is_none());
    assert!(harness.fakes.store.credential(invited.user.id).is_none());
    let stored = harness.fakes.store.all_enrollments();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].token_hash,
        harness.fakes.tokens.hash(invited.token.expose()),
        "only the hash is stored"
    );
    login(&opaque, "bob", PASSWORD)
        .await
        .expect_err("no password yet");
    let step = opaque
        .enroll_start(invited.token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    assert_eq!(step.username.as_ref().map(Username::as_str), Some("bob"));
    assert_eq!(
        harness.fakes.store.all_enrollments().len(),
        1,
        "a start does not spend the enrollment"
    );
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(PASSWORD))
        .await
        .expect("enrolled");
    assert!(harness.fakes.store.all_enrollments().is_empty());
    session(login(&opaque, "bob", PASSWORD).await.expect("signs in"));
    let error = enroll(&opaque, invited.token.expose(), WRONG)
        .await
        .expect_err("spent");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
    let error = harness
        .admin
        .invite(&actor, invitee("BOB"))
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::UsernameTaken), "{error:?}");
}

#[tokio::test]
async fn a_reset_to_an_enrollment_replaces_every_credential() {
    let (harness, opaque) =
        with(config(PasswordProtocol::Opaque).registration(Signups::Open)).await;
    let root = register(&opaque, "root", PASSWORD).await;
    let user = register(&opaque, "user", PASSWORD).await;
    let actor = harness.principal(&root).await;
    for _ in 0..2 {
        login(&opaque, "user", WRONG).await.expect_err("wrong");
    }
    assert_eq!(lockout(&harness, "user").await.failed_count, 2);
    let first = harness
        .admin
        .enroll(&actor, user.user.id)
        .await
        .expect("reset");
    assert!(first.user.lockout.is_clear());
    assert!(lockout(&harness, "user").await.is_clear());
    assert!(harness.fakes.store.record(user.user.id).is_none());
    assert!(!harness.verifies(&user).await, "sessions are revoked");
    login(&opaque, "user", PASSWORD)
        .await
        .expect_err("the old password is gone");
    // A start under the first enrollment, then a newer one replaces it.
    let stale = opaque
        .enroll_start(first.token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    let second = harness
        .admin
        .enroll(&actor, user.user.id)
        .await
        .expect("reset again");
    assert_eq!(harness.fakes.store.all_enrollments().len(), 1);
    let error = opaque
        .enroll_finish(stale.token.expose(), &FakeOpaque::upload(WRONG))
        .await
        .expect_err("replaced");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
    let error = enroll(&opaque, first.token.expose(), WRONG)
        .await
        .expect_err("replaced");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
    enroll(&opaque, second.token.expose(), "a brand new password")
        .await
        .expect("enrolled");
    session(
        login(&opaque, "user", "a brand new password")
            .await
            .expect("signs in"),
    );
}

#[tokio::test]
async fn a_reset_under_both_removes_the_classic_password() {
    let mfa = MfaConfig::builder(MFA_KEY).build().expect("valid");
    let (harness, opaque) = with(config(PasswordProtocol::Both).mfa(mfa)).await;
    let mfa: Arc<MfaService> = harness.auth.mfa().expect("on").clone();
    let first = harness
        .register("root")
        .await
        .expect("classic registration");
    let actor = harness.principal(&first).await;
    let setup = mfa.begin(&actor).await.expect("begins");
    let secret = decode32(&setup.secret);
    mfa.confirm(&actor, &code(&harness, &secret), &client())
        .await
        .expect("confirms");
    let user = harness
        .create(&harness.principal(&first).await, "user", Role::User)
        .await;
    let actor = harness.principal(&first).await;
    let outcome = harness
        .password
        .sign_in("user", PASSWORD.to_owned(), &client())
        .await
        .expect("proven");
    assert!(matches!(outcome, SignIn::Session(_)));
    let reset = harness.admin.enroll(&actor, user.id).await.expect("reset");
    assert!(harness.fakes.store.credential(user.id).is_none());
    harness
        .login("user", PASSWORD)
        .await
        .expect_err("no classic password left");
    enroll(&opaque, reset.token.expose(), "a brand new password")
        .await
        .expect("enrolled");
    session(
        login(&opaque, "user", "a brand new password")
            .await
            .expect("OPAQUE sign-in"),
    );
    // Step-up rules apply: ten minutes later the administrator needs a fresh second factor.
    harness.fakes.clock.advance(TimeDelta::minutes(11));
    let actor = harness.principal(&first).await;
    let error = harness
        .admin
        .enroll(&actor, user.id)
        .await
        .expect_err("stale step-up");
    assert!(matches!(error, AuthError::StepUpRequired), "{error:?}");
    let error = harness
        .admin
        .invite(&actor, invitee("bob"))
        .await
        .expect_err("stale step-up");
    assert!(matches!(error, AuthError::StepUpRequired), "{error:?}");
}

#[tokio::test]
async fn enrollments_expire_and_are_purged() {
    let config = config(PasswordProtocol::Opaque).opaque_enrollment(TimeDelta::hours(1));
    let (harness, opaque) = with(config).await;
    let root = register(&opaque, "root", PASSWORD).await;
    let actor = harness.principal(&root).await;
    let invited = harness
        .admin
        .invite(&actor, invitee("bob"))
        .await
        .expect("invited");
    assert_eq!(
        invited.expires_at,
        harness.fakes.clock.now() + TimeDelta::hours(1)
    );
    // A state never outlives its enrollment.
    harness
        .fakes
        .clock
        .advance(TimeDelta::minutes(59) + TimeDelta::seconds(30));
    let step = opaque
        .enroll_start(invited.token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    assert_eq!(step.expires_at, invited.expires_at);
    harness.fakes.clock.advance(TimeDelta::seconds(31));
    let error = opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(PASSWORD))
        .await
        .expect_err("expired");
    assert!(matches!(error, AuthError::Validation { .. }), "{error:?}");
    let error = enroll(&opaque, invited.token.expose(), PASSWORD)
        .await
        .expect_err("expired");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
    // The enrollment and the state of its expired start.
    assert_eq!(opaque.purge().await.expect("purges"), 2);
    assert!(harness.fakes.store.all_enrollments().is_empty());
    assert!(harness.fakes.store.all_opaque_states().is_empty());
    let error = opaque
        .enroll_start("not a token", &FakeOpaque::malformed())
        .await
        .expect_err("unknown");
    assert!(
        matches!(&error, AuthError::Validation { field, .. } if field == "enrollment"),
        "{error:?}"
    );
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
    let account = NewAccount::new("bob", "Bob", PASSWORD.to_owned(), Role::User).expect("valid");
    let error = harness
        .admin
        .create(&principal, account)
        .await
        .expect_err("no temporary password");
    assert!(
        matches!(error, AuthError::ProtocolDisabled { protocol: "opaque" }),
        "{error:?}"
    );
    let reset = UserChanges::new().password(Password::new(WRONG.to_owned()).expect("valid"));
    let error = harness
        .admin
        .update(&principal, signed.user.id, reset)
        .await
        .expect_err("no temporary password");
    assert!(
        matches!(error, AuthError::ProtocolDisabled { protocol: "opaque" }),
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
    async fn invite(&self, _: NewUser, _: &OpaqueEnrollment) -> AuthResult<User> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn reset(&self, _: &OpaqueEnrollment) -> AuthResult<()> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn offer(&self, _: &OpaqueEnrollment) -> AuthResult<()> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn enrollment(
        &self,
        _: &TokenHash,
        _: DateTime<Utc>,
    ) -> AuthResult<Option<(User, OpaqueEnrollment)>> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn enroll(&self, _: UserId, _: &TokenHash, _: NewRecord) -> AuthResult<bool> {
        panic!("OPAQUE storage was called while the protocol is classic")
    }
    async fn release(
        &self,
        _: UserId,
        _: std::net::IpAddr,
        _: DateTime<Utc>,
    ) -> AuthResult<Vec<OpaqueState>> {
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
    let principal = auth.verify(signed.token.expose()).await;
    assert!(principal.is_err(), "the reset revoked the session");
    let signed = password
        .login("root", "a temporary password".to_owned(), &client())
        .await
        .expect("signs in");
    let principal = auth.verify(signed.token.expose()).await.expect("verifies");
    let invited = admin
        .invite(
            &principal,
            Invitee::new("bob", "Bob", Role::User).expect("valid"),
        )
        .await;
    assert!(
        matches!(
            invited,
            Err(AuthError::ProtocolDisabled {
                protocol: "classic"
            })
        ),
        "{invited:?}"
    );
    let reset = admin.enroll(&principal, signed.user.id).await;
    assert!(
        matches!(
            reset,
            Err(AuthError::ProtocolDisabled {
                protocol: "classic"
            })
        ),
        "{reset:?}"
    );
    assert!(!password.upgradable());
    auth.purge().await.expect("purges");
    let status = auth.setup_status().await.expect("status");
    assert_eq!(status.password_protocol, Some(PasswordProtocol::Classic));
    let _ = fakes.clock.now();
}

//! `MfaService` rules (ADR-008): a confirmed authenticator turns sign-in into two steps; codes
//! never work twice, within the skew only; parallel requests with one code pass once; wrong
//! codes lock the second step for a while; recovery codes work once and only with a primary
//! factor; a required role enrolls before it gets a session; challenges expire and work once;
//! sensitive operations need a recent step-up; changes revoke the other sessions; and while
//! `AUTH_MFA` is off nothing here runs.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};

use super::*;
use crate::config::{AuthConfig, EmailConfig, MfaBuilder, MfaConfig};
use crate::entities::{Factors, Lockout, MfaChallenge, Reservation, TotpFactor, read_code};
use crate::ports::{Clock, MfaCrypto, MfaRepository};
use crate::services::fixture::{Harness, PASSWORD, SETUP, client, client_at};
use crate::services::{AuthService, NewAccount, SignIn};
use crate::testing::Fakes;
use crate::values::{Password, Role, SessionId};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const OTHER_KEY: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";

async fn harness(settings: MfaBuilder) -> (Harness, Arc<MfaService>) {
    let config = AuthConfig::builder().mfa(settings.build().expect("valid settings"));
    let harness = Harness::with(config).await;
    let mfa = harness.auth.mfa().expect("two-factor on").clone();
    (harness, mfa)
}

async fn on() -> (Harness, Arc<MfaService>) {
    harness(MfaConfig::builder(KEY)).await
}

/// RFC 4648 base32 without padding, as `begin` returns it.
fn decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u32;
    let mut count = 0;
    let mut bytes = Vec::new();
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

/// The authenticator code `offset` steps from now.
fn code(harness: &Harness, secret: &[u8], offset: i64) -> String {
    let step = totp::step(harness.fakes.clock.now()) + offset;
    totp::format(totp::code(harness.fakes.tokens.as_ref(), secret, step))
}

/// A six-digit code that is not `code`.
fn other_code(code: &str) -> String {
    if code == "111111" { "222222" } else { "111111" }.to_owned()
}

/// Moves to the next time step, so a new code is due.
fn tick(harness: &Harness) {
    harness.fakes.clock.advance(TimeDelta::seconds(30));
}

/// Enrolls an authenticator for the caller and returns its secret.
async fn enroll(harness: &Harness, mfa: &MfaService, principal: &Principal) -> Vec<u8> {
    let setup = mfa.begin(principal).await.expect("begins");
    let secret = decode(&setup.secret);
    assert_eq!(secret.len(), totp::SECRET_BYTES);
    mfa.confirm(principal, &code(harness, &secret, 0), &client())
        .await
        .expect("confirms");
    secret
}

async fn sign_in(harness: &Harness, username: &str) -> SignIn {
    harness
        .password
        .sign_in(username, PASSWORD.to_owned(), &client())
        .await
        .expect("correct password")
}

fn challenge(outcome: SignIn) -> String {
    match outcome {
        SignIn::MfaRequired(step) => step.challenge.expose().to_owned(),
        other => panic!("expected a second step, got {other:?}"),
    }
}

#[tokio::test]
async fn enrollment_confirms_with_a_code_raises_the_session_and_revokes_the_others() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let other = harness.login("root", PASSWORD).await.expect("signs in");
    let root = harness.principal(&first).await;
    let setup = mfa.begin(&root).await.expect("begins");
    assert!(setup.uri.starts_with("otpauth://totp/RsAuth:root?secret="));
    assert_eq!(
        format!("{setup:?}"),
        r#"TotpSetup { secret: "***", uri: "***" }"#
    );
    let secret = decode(&setup.secret);
    // Not a factor until confirmed: sign-in still answers a session.
    assert!(matches!(
        sign_in(&harness, "root").await,
        SignIn::Session(_)
    ));
    let wrong = mfa
        .confirm(&root, &other_code(&code(&harness, &secret, 0)), &client())
        .await;
    assert!(matches!(wrong, Err(AuthError::InvalidCode)));
    mfa.confirm(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("confirms");
    assert!(!harness.verifies(&other).await, "other sessions end");
    let current = harness.principal(&first).await;
    assert_eq!(current.assurance, Assurance::Aal2);
    let session = harness
        .fakes
        .store
        .all_sessions()
        .into_iter()
        .find(|session| session.id == first.session.id)
        .expect("kept");
    assert_eq!(
        session.methods,
        vec![AuthMethod::Password, AuthMethod::Totp]
    );
    // A second authenticator is refused.
    let again = mfa.begin(&current).await.expect_err("one authenticator");
    assert!(matches!(again, AuthError::FactorExists));
    let summary = mfa
        .summary(&harness.auth.me(&current).await.expect("me"))
        .await
        .expect("summary");
    assert_eq!(summary.factors, vec![FactorKind::Totp]);
    assert!(!summary.required);
}

#[tokio::test]
async fn sign_in_takes_a_second_step_and_old_login_refuses_one_factor() {
    let (harness, mfa) = on().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    tick(&harness);
    let sessions = harness.fakes.store.all_sessions().len();
    let refused = harness
        .login("root", PASSWORD)
        .await
        .expect_err("needs MFA");
    assert!(matches!(refused, AuthError::MfaRequired));
    assert!(harness.fakes.store.all_mfa_challenges().is_empty());
    let SignIn::MfaRequired(step) = sign_in(&harness, "root").await else {
        panic!("second step");
    };
    assert_eq!(step.factors, vec![FactorKind::Totp]);
    assert_eq!(
        step.expires_at,
        harness.fakes.clock.now() + TimeDelta::minutes(5)
    );
    assert_eq!(
        harness.fakes.store.all_sessions().len(),
        sessions,
        "no session yet"
    );
    let token = step.challenge.expose().to_owned();
    let wrong = mfa.verify(&token, "12345", &client()).await;
    assert!(matches!(wrong, Err(AuthError::InvalidCode)));
    let signed = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await
        .expect("second factor");
    assert_eq!(
        signed.session.methods,
        vec![AuthMethod::Password, AuthMethod::Totp]
    );
    assert_eq!(signed.session.assurance, Assurance::Aal2);
    let principal = harness.principal(&signed).await;
    assert_eq!(principal.method, AuthMethod::Password);
    assert_eq!(principal.assurance, Assurance::Aal2);
    // The challenge is spent.
    tick(&harness);
    let spent = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(spent, Err(AuthError::InvalidCode)));
}

#[tokio::test]
async fn a_code_never_works_twice() {
    let (harness, mfa) = on().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    // The code that confirmed the authenticator is spent.
    let replay = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, 0),
            &client(),
        )
        .await;
    assert!(matches!(replay, Err(AuthError::InvalidCode)));
    tick(&harness);
    let fresh = code(&harness, &secret, 0);
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &fresh,
        &client(),
    )
    .await
    .expect("fresh code");
    let again = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &fresh,
            &client(),
        )
        .await;
    assert!(matches!(again, Err(AuthError::InvalidCode)));
    // An older step than the last accepted one is refused too.
    let older = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, -1),
            &client(),
        )
        .await;
    assert!(matches!(older, Err(AuthError::InvalidCode)));
}

#[tokio::test]
async fn codes_count_within_the_skew_only() {
    let (harness, mfa) = on().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    harness.fakes.clock.advance(TimeDelta::minutes(5));
    let outside = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, 2),
            &client(),
        )
        .await;
    assert!(matches!(outside, Err(AuthError::InvalidCode)));
    let outside = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, -2),
            &client(),
        )
        .await;
    assert!(matches!(outside, Err(AuthError::InvalidCode)));
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &code(&harness, &secret, -1),
        &client(),
    )
    .await
    .expect("one step behind");
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &code(&harness, &secret, 1),
        &client(),
    )
    .await
    .expect("one step ahead");
}

#[tokio::test]
async fn no_skew_accepts_the_current_step_only() {
    let (harness, mfa) = harness(MfaConfig::builder(KEY).skew(0)).await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    harness.fakes.clock.advance(TimeDelta::minutes(1));
    let behind = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, -1),
            &client(),
        )
        .await;
    assert!(matches!(behind, Err(AuthError::InvalidCode)));
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &code(&harness, &secret, 0),
        &client(),
    )
    .await
    .expect("current step");
}

#[tokio::test]
async fn parallel_requests_with_one_code_pass_once() {
    let (harness, mfa) = on().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    tick(&harness);
    let first = challenge(sign_in(&harness, "root").await);
    let second = challenge(sign_in(&harness, "root").await);
    let current = code(&harness, &secret, 0);
    let (here, there) = (client(), client_at("192.0.2.11"));
    let (one, two) = tokio::join!(
        mfa.verify(&first, &current, &here),
        mfa.verify(&second, &current, &there),
    );
    assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
    // One challenge used twice in parallel with a fresh code also passes once.
    tick(&harness);
    let shared = challenge(sign_in(&harness, "root").await);
    let ahead = code(&harness, &secret, 0);
    let (one, two) = tokio::join!(
        mfa.verify(&shared, &ahead, &here),
        mfa.verify(&shared, &ahead, &there),
    );
    assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
}

#[tokio::test]
async fn wrong_codes_lock_the_second_step_until_the_lock_ends() {
    let (harness, mfa) = on().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    tick(&harness);
    let token = challenge(sign_in(&harness, "root").await);
    let wrong = &other_code(&code(&harness, &secret, 0));
    for attempt in 1..=4 {
        let error = mfa
            .verify(&token, wrong, &client())
            .await
            .expect_err("wrong code");
        assert!(matches!(error, AuthError::InvalidCode), "attempt {attempt}");
    }
    let locked = mfa
        .verify(&token, wrong, &client())
        .await
        .expect_err("fifth");
    assert!(matches!(
        locked,
        AuthError::MfaLocked {
            retry_after_secs: 900
        }
    ));
    // Even the right code waits, and so does a step-up.
    let right = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(right, Err(AuthError::MfaLocked { .. })));
    // The password lockout is separate: the first step still works.
    assert!(matches!(
        sign_in(&harness, "root").await,
        SignIn::MfaRequired(_)
    ));
    harness.fakes.clock.advance(TimeDelta::minutes(15));
    let token = challenge(sign_in(&harness, "root").await);
    mfa.verify(&token, &code(&harness, &secret, 0), &client())
        .await
        .expect("unlocked");
}

#[tokio::test]
async fn recovery_codes_work_once_and_only_with_an_authenticator() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    tick(&harness);
    let codes = mfa
        .generate(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("generated");
    assert_eq!(codes.len(), RECOVERY_CODES);
    assert!(
        codes
            .iter()
            .all(|code| code.len() == 11 && code.as_bytes()[5] == b'-')
    );
    let me = harness.auth.me(&root).await.expect("me");
    let summary = mfa.summary(&me).await.expect("summary");
    assert_eq!(
        summary.factors,
        vec![FactorKind::Totp, FactorKind::RecoveryCode]
    );
    assert_eq!(summary.recovery_codes, 10);
    // Read leniently: lowercase, no hyphen, I for 1 and O for 0.
    let typed = codes[0].replace('-', " ").to_lowercase();
    let signed = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &typed,
            &client(),
        )
        .await
        .expect("recovery code");
    assert_eq!(
        signed.session.methods,
        vec![AuthMethod::Password, AuthMethod::RecoveryCode]
    );
    let again = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &codes[0],
            &client(),
        )
        .await;
    assert!(matches!(again, Err(AuthError::InvalidCode)));
    assert_eq!(mfa.summary(&me).await.expect("summary").recovery_codes, 9);
    // Removing the authenticator deletes them.
    let current = harness.principal(&signed).await;
    tick(&harness);
    mfa.remove(&current, &code(&harness, &secret, 0), &client())
        .await
        .expect("removed");
    assert_eq!(
        harness.fakes.store.factors(me.id).await.expect("read"),
        Factors::default()
    );
    let hashes: Vec<TokenHash> = Vec::new();
    assert!(
        !harness
            .fakes
            .store
            .redeem_code(me.id, &hashes, harness.fakes.clock.now())
            .await
            .expect("read")
    );
    assert!(matches!(
        sign_in(&harness, "root").await,
        SignIn::Session(_)
    ));
}

#[tokio::test]
async fn generating_replaces_the_earlier_codes() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    tick(&harness);
    let old = mfa
        .generate(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("generated");
    tick(&harness);
    let new = mfa
        .generate(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("generated again");
    assert_ne!(old, new);
    let stale = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &old[0],
            &client(),
        )
        .await;
    assert!(matches!(stale, Err(AuthError::InvalidCode)));
    mfa.verify(
        &challenge(sign_in(&harness, "root").await),
        &new[0],
        &client(),
    )
    .await
    .expect("new code");
    tick(&harness);
    mfa.clear(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("cleared");
    let me = harness.auth.me(&root).await.expect("me");
    assert_eq!(mfa.summary(&me).await.expect("summary").recovery_codes, 0);
}

#[tokio::test]
async fn a_required_role_enrolls_before_it_gets_a_session() {
    let (harness, mfa) =
        harness(MfaConfig::builder(KEY).required_roles(vec![Role::Administrator])).await;
    let first = harness
        .register("root")
        .await
        .expect("registration signs in");
    let refused = harness
        .login("root", PASSWORD)
        .await
        .expect_err("enroll first");
    assert!(matches!(refused, AuthError::MfaEnrollmentRequired));
    let SignIn::EnrollmentRequired(step) = sign_in(&harness, "root").await else {
        panic!("enrollment step");
    };
    assert!(step.factors.is_empty());
    let token = step.challenge.expose().to_owned();
    // An enrollment challenge does not finish a sign-in.
    let wrong = mfa.verify(&token, "123456", &client()).await;
    assert!(matches!(wrong, Err(AuthError::InvalidCode)));
    let setup = mfa.enroll(&token, &client()).await.expect("secret");
    let secret = decode(&setup.secret);
    let signed = mfa
        .finish(&token, &code(&harness, &secret, 0), &client())
        .await
        .expect("enrolled and signed in");
    assert_eq!(signed.session.assurance, Assurance::Aal2);
    assert_eq!(
        signed.session.methods,
        vec![AuthMethod::Password, AuthMethod::Totp]
    );
    assert!(
        !harness.verifies(&first).await,
        "every earlier session ends"
    );
    let spent = mfa.enroll(&token, &client()).await;
    assert!(matches!(spent, Err(AuthError::InvalidCode)));
    // From now on the account takes the second step.
    assert!(matches!(
        sign_in(&harness, "root").await,
        SignIn::MfaRequired(_)
    ));
    // And may not remove its only factor.
    let principal = harness.principal(&signed).await;
    tick(&harness);
    let last = mfa
        .remove(&principal, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(last, Err(AuthError::LastFactor)));
    let me = harness.auth.me(&principal).await.expect("me");
    assert!(mfa.summary(&me).await.expect("summary").required);
}

#[tokio::test]
async fn challenges_expire() {
    let (harness, mfa) = on().await;
    let root = harness.root().await;
    let secret = enroll(&harness, &mfa, &root).await;
    let token = challenge(sign_in(&harness, "root").await);
    harness.fakes.clock.advance(TimeDelta::minutes(5));
    let expired = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(expired, Err(AuthError::InvalidCode)));
    assert_eq!(mfa.purge().await.expect("purged"), 1);
    assert!(harness.fakes.store.all_mfa_challenges().is_empty());
}

#[tokio::test]
async fn a_password_changed_after_the_challenge_spoils_it() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    tick(&harness);
    let token = challenge(sign_in(&harness, "root").await);
    harness.fakes.clock.advance(TimeDelta::seconds(1));
    let new = Password::new("a brand new password".to_owned()).expect("valid");
    harness
        .password
        .change_password(&root, PASSWORD.to_owned(), new, &client())
        .await
        .expect("changed");
    tick(&harness);
    let spoiled = mfa
        .verify(&token, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(spoiled, Err(AuthError::InvalidCode)));
}

#[tokio::test]
async fn sensitive_operations_need_a_recent_step_up() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    // Right after enrollment the session is a recent aal2 one.
    let root = harness.principal(&first).await;
    let account = |name: &str| {
        NewAccount::new(name, name, PASSWORD.to_owned(), Role::User).expect("valid account")
    };
    harness
        .admin
        .create(&root, account("alice"))
        .await
        .expect("recent step-up");
    // Ten minutes later it is not recent any more.
    harness.fakes.clock.advance(TimeDelta::minutes(11));
    let root = harness.principal(&first).await;
    let stale = harness.admin.create(&root, account("bob")).await;
    assert!(matches!(stale, Err(AuthError::StepUpRequired)));
    let new = Password::new("a brand new password".to_owned()).expect("valid");
    let change = harness
        .password
        .change_password(&root, PASSWORD.to_owned(), new.clone(), &client())
        .await;
    assert!(matches!(change, Err(AuthError::StepUpRequired)));
    let generate = mfa
        .generate(&root, &code(&harness, &secret, 0), &client())
        .await;
    assert!(matches!(generate, Err(AuthError::StepUpRequired)));
    // Reads are not sensitive.
    harness.admin.get(&root, root.user_id).await.expect("reads");
    mfa.step_up(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("stepped up");
    let root = harness.principal(&first).await;
    assert_eq!(root.assurance, Assurance::Aal2);
    assert!(root.stepped_up_at.is_some());
    harness
        .admin
        .create(&root, account("bob"))
        .await
        .expect("after step-up");
    harness
        .password
        .change_password(&root, PASSWORD.to_owned(), new, &client())
        .await
        .expect("after step-up");
}

#[tokio::test]
async fn accounts_without_a_factor_need_no_step_up() {
    let (harness, _mfa) = on().await;
    let root = harness.root().await;
    harness.fakes.clock.advance(TimeDelta::hours(1));
    let account =
        NewAccount::new("alice", "alice", PASSWORD.to_owned(), Role::User).expect("valid account");
    harness
        .admin
        .create(&root, account)
        .await
        .expect("no factor, no step-up");
}

#[tokio::test]
async fn removing_the_authenticator_revokes_the_other_sessions() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let secret = enroll(&harness, &mfa, &root).await;
    let root = harness.principal(&first).await;
    tick(&harness);
    let other = mfa
        .verify(
            &challenge(sign_in(&harness, "root").await),
            &code(&harness, &secret, 0),
            &client(),
        )
        .await
        .expect("second session");
    tick(&harness);
    let missing = mfa.remove(&root, "", &client()).await;
    assert!(matches!(missing, Err(AuthError::InvalidCode)));
    mfa.remove(&root, &code(&harness, &secret, 0), &client())
        .await
        .expect("removed");
    assert!(!harness.verifies(&other).await);
    assert!(harness.verifies(&first).await);
    let gone = mfa.step_up(&root, "123456", &client()).await;
    assert!(matches!(gone, Err(AuthError::NotFound { .. })));
}

#[tokio::test]
async fn a_rotated_key_still_opens_secrets_and_seals_them_again() {
    let fakes = Fakes::new();
    let config = |settings: MfaBuilder| {
        AuthConfig::builder()
            .mfa(settings.build().expect("valid"))
            .setup_token(SETUP)
            .build()
            .expect("valid config")
    };
    let auth = AuthService::new(fakes.ports(), config(MfaConfig::builder(OTHER_KEY)))
        .await
        .expect("starts");
    let password = auth.password().expect("password").clone();
    let signed = password
        .register(
            crate::services::fixture::registration("root"),
            Some(SETUP),
            &client(),
        )
        .await
        .expect("registers");
    let root = auth.verify(signed.token.expose()).await.expect("verifies");
    let mfa = auth.mfa().expect("on").clone();
    let setup = mfa.begin(&root).await.expect("begins");
    let secret = decode(&setup.secret);
    let at = |offset: i64| {
        let step = totp::step(fakes.clock.now()) + offset;
        totp::format(totp::code(fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&root, &at(0), &client())
        .await
        .expect("confirms");
    let before = fakes
        .store
        .totp(root.user_id)
        .await
        .expect("read")
        .expect("stored");
    // The key rotates: the old one becomes the previous key.
    let rotated = AuthService::new(
        fakes.ports(),
        config(MfaConfig::builder(KEY).previous_key(OTHER_KEY)),
    )
    .await
    .expect("starts");
    let mfa = rotated.mfa().expect("on").clone();
    fakes.clock.advance(TimeDelta::seconds(30));
    let outcome = rotated
        .password()
        .expect("password")
        .sign_in("root", PASSWORD.to_owned(), &client())
        .await
        .expect("password");
    mfa.verify(&challenge(outcome), &at(0), &client())
        .await
        .expect("previous key opens");
    let after = fakes
        .store
        .totp(root.user_id)
        .await
        .expect("read")
        .expect("stored");
    assert_ne!(
        before.secret, after.secret,
        "sealed again under the current key"
    );
    // Without the previous key the new seal still opens.
    let current = AuthService::new(fakes.ports(), config(MfaConfig::builder(KEY)))
        .await
        .expect("starts");
    fakes.clock.advance(TimeDelta::seconds(30));
    let outcome = current
        .password()
        .expect("password")
        .sign_in("root", PASSWORD.to_owned(), &client())
        .await
        .expect("password");
    current
        .mfa()
        .expect("on")
        .verify(&challenge(outcome), &at(0), &client())
        .await
        .expect("current key opens");
}

#[tokio::test]
async fn email_sign_in_takes_the_second_step_too() {
    let fakes = Fakes::new();
    let email = EmailConfig::builder(
        "https://app.example/auth/email",
        "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa",
    )
    .new_accounts(crate::config::EmailAccounts::Open)
    .build()
    .expect("valid");
    let config = AuthConfig::builder()
        .methods(vec![AuthMethod::Email])
        .email(email)
        .mfa(MfaConfig::builder(KEY).build().expect("valid"))
        .setup_token(SETUP)
        .build()
        .expect("valid");
    let auth = AuthService::new(fakes.ports(), config)
        .await
        .expect("starts");
    let email = auth.email().expect("email").clone();
    let mfa = auth.mfa().expect("on").clone();
    let redeem = || async {
        email
            .start("jane@example.com", &client())
            .expect("started")
            .send()
            .await
            .expect("sent");
        let mail = fakes.mailer.last("jane@example.com").expect("mail");
        read_code(mail.code()).expect("code")
    };
    let code_text = redeem().await;
    let SignIn::Session(signed) = email
        .redeem_code("jane@example.com", &code_text, &client())
        .await
        .expect("signs in")
    else {
        panic!("no factor yet");
    };
    let jane = auth.verify(signed.token.expose()).await.expect("verifies");
    let setup = mfa.begin(&jane).await.expect("begins");
    let secret = decode(&setup.secret);
    let at = |offset: i64| {
        let step = totp::step(fakes.clock.now()) + offset;
        totp::format(totp::code(fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&jane, &at(0), &client())
        .await
        .expect("confirms");
    fakes.clock.advance(TimeDelta::seconds(30));
    let code_text = redeem().await;
    let refused = email
        .verify_code("jane@example.com", &code_text, &client())
        .await;
    assert!(matches!(refused, Err(AuthError::MfaRequired)));
    let code_text = redeem().await;
    let outcome = email
        .redeem_code("jane@example.com", &code_text, &client())
        .await
        .expect("first step");
    let signed = mfa
        .verify(&challenge(outcome), &at(0), &client())
        .await
        .expect("second step");
    assert_eq!(
        signed.session.methods,
        vec![AuthMethod::Email, AuthMethod::Totp]
    );
}

#[tokio::test]
async fn turning_mfa_off_downgrades_sessions_and_skips_every_check() {
    let fakes = Fakes::new();
    let on = AuthConfig::builder()
        .mfa(MfaConfig::builder(KEY).build().expect("valid"))
        .setup_token(SETUP)
        .build()
        .expect("valid");
    let auth = AuthService::new(fakes.ports(), on).await.expect("starts");
    let signed = auth
        .password()
        .expect("password")
        .register(
            crate::services::fixture::registration("root"),
            Some(SETUP),
            &client(),
        )
        .await
        .expect("registers");
    let root = auth.verify(signed.token.expose()).await.expect("verifies");
    let mfa = auth.mfa().expect("on").clone();
    let setup = mfa.begin(&root).await.expect("begins");
    let secret = decode(&setup.secret);
    let step = totp::step(fakes.clock.now());
    let current = totp::format(totp::code(fakes.tokens.as_ref(), &secret, step));
    mfa.confirm(&root, &current, &client())
        .await
        .expect("confirms");
    let off = AuthConfig::builder()
        .setup_token(SETUP)
        .build()
        .expect("valid");
    let auth = AuthService::new(fakes.ports(), off).await.expect("starts");
    assert!(auth.mfa().is_none());
    let principal = auth.verify(signed.token.expose()).await.expect("verifies");
    assert_eq!(principal.assurance, Assurance::Aal1);
    let signed = auth
        .password()
        .expect("password")
        .login("root", PASSWORD.to_owned(), &client())
        .await
        .expect("one factor while off");
    assert_eq!(signed.session.methods, vec![AuthMethod::Password]);
}

/// Ports that fail the test when called: two-factor authentication is off, so nothing may touch
/// them.
struct Sealed;

const SEALED: &str = "the two-factor ports were called while AUTH_MFA is off";

#[async_trait]
impl MfaRepository for Sealed {
    async fn factors(&self, _: UserId) -> AuthResult<Factors> {
        panic!("{SEALED}")
    }
    async fn totp(&self, _: UserId) -> AuthResult<Option<TotpFactor>> {
        panic!("{SEALED}")
    }
    async fn begin(&self, _: &TotpFactor) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn confirm(
        &self,
        _: &TotpFactor,
        _: i64,
        _: Option<&[u8]>,
        _: DateTime<Utc>,
    ) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn advance(&self, _: UserId, _: i64, _: Option<&[u8]>) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn remove(&self, _: UserId) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn replace_codes(
        &self,
        _: UserId,
        _: &[TokenHash],
        _: DateTime<Utc>,
    ) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn redeem_code(&self, _: UserId, _: &[TokenHash], _: DateTime<Utc>) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn delete_codes(&self, _: UserId) -> AuthResult<u64> {
        panic!("{SEALED}")
    }
    async fn issue(&self, _: &MfaChallenge) -> AuthResult<()> {
        panic!("{SEALED}")
    }
    async fn challenge(&self, _: &TokenHash, _: DateTime<Utc>) -> AuthResult<Option<MfaChallenge>> {
        panic!("{SEALED}")
    }
    async fn consume(&self, _: &TokenHash, _: DateTime<Utc>) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn reserve(
        &self,
        _: UserId,
        _: DateTime<Utc>,
        _: DateTime<Utc>,
        _: u32,
    ) -> AuthResult<Reservation> {
        panic!("{SEALED}")
    }
    async fn lock(&self, _: UserId, _: Lockout, _: DateTime<Utc>) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn clear(&self, _: UserId, _: DateTime<Utc>) -> AuthResult<Option<Lockout>> {
        panic!("{SEALED}")
    }
    async fn step_up(
        &self,
        _: UserId,
        _: SessionId,
        _: AuthMethod,
        _: DateTime<Utc>,
    ) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn purge(&self, _: DateTime<Utc>, _: DateTime<Utc>) -> AuthResult<u64> {
        panic!("{SEALED}")
    }
}

impl MfaCrypto for Sealed {
    fn seal(&self, _: &[u8; 32], _: &[u8], _: &[u8]) -> Vec<u8> {
        panic!("{SEALED}")
    }
    fn open(&self, _: &[u8; 32], _: &[u8], _: &[u8]) -> Option<Vec<u8>> {
        panic!("{SEALED}")
    }
    fn hmac_sha1(&self, _: &[u8], _: &[u8]) -> [u8; 20] {
        panic!("{SEALED}")
    }
    fn hmac_sha256(&self, _: &[u8], _: &[u8]) -> [u8; 32] {
        panic!("{SEALED}")
    }
    fn random(&self) -> [u8; 32] {
        panic!("{SEALED}")
    }
}

#[tokio::test]
async fn while_off_there_is_no_service_and_no_port_is_touched() {
    let fakes = Fakes::new();
    let ports = fakes
        .ports()
        .mfa(Arc::new(Sealed))
        .mfa_crypto(Arc::new(Sealed));
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .build()
        .expect("valid");
    let admin = crate::services::AdminService::new(ports.clone(), &config);
    let auth = AuthService::new(ports, config).await.expect("starts");
    assert!(auth.mfa().is_none());
    let password = auth.password().expect("password sign-in").clone();
    let signed = password
        .register(
            crate::services::fixture::registration("root"),
            Some(SETUP),
            &client(),
        )
        .await
        .expect("registers");
    let outcome = password
        .sign_in("root", PASSWORD.to_owned(), &client())
        .await
        .expect("signs in");
    assert!(matches!(outcome, SignIn::Session(_)));
    let root = auth.verify(signed.token.expose()).await.expect("verifies");
    assert_eq!(root.assurance, Assurance::Aal1);
    fakes.clock.advance(TimeDelta::hours(1));
    let account =
        NewAccount::new("alice", "alice", PASSWORD.to_owned(), Role::User).expect("valid account");
    admin.create(&root, account).await.expect("no step-up");
    let new = Password::new("a brand new password".to_owned()).expect("valid");
    password
        .change_password(&root, PASSWORD.to_owned(), new, &client())
        .await
        .expect("no step-up");
    auth.purge().await.expect("purges without MFA");
}

#[tokio::test]
async fn while_on_the_ports_are_required() {
    let fakes = Fakes::new();
    let mut ports = fakes.ports();
    ports.mfa_crypto = None;
    let config = AuthConfig::builder()
        .mfa(MfaConfig::builder(KEY).build().expect("valid"))
        .setup_token(SETUP)
        .build()
        .expect("valid");
    let error = AuthService::new(ports, config)
        .await
        .err()
        .expect("refuses to start");
    assert!(matches!(error, AuthError::Internal { .. }));
}

//! Security keys as a second factor (ADR-009), with the fake verifier: registration, the second
//! sign-in step, step-up, fresh proofs for changes, single-use ceremonies bound to what started
//! them, signature counters, keys of other accounts, the key limit, the last-factor rule,
//! recovery codes that a key alone keeps valid, enrollment through a challenge, the lockout,
//! and, while `AUTH_MFA_WEBAUTHN` is off, no call to the key ports.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};

use super::*;
use crate::config::{AuthConfig, MfaBuilder, MfaConfig, WebAuthnConfig};
use crate::entities::{NewCredential, PasskeyChallenge, Rejection, Verified};
use crate::ports::{Clock, PasskeyRepository, PasskeyVerifier};
use crate::services::SignIn;
use crate::services::fixture::{Harness, PASSWORD, client, client_at};
use crate::testing::FakeKeys;
use crate::totp;
use crate::values::{Assurance, Role, TokenHash};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn relying_party() -> WebAuthnConfig {
    WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
        .name("Example")
        .build()
        .expect("valid relying party")
}

async fn harness(settings: MfaBuilder) -> (Harness, Arc<MfaService>) {
    let settings = settings.webauthn(relying_party());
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

/// A fake key: its credential id and public key.
struct SoftKey {
    id: Vec<u8>,
    public: Vec<u8>,
}

impl SoftKey {
    fn new(name: &str) -> Self {
        Self {
            id: format!("id-{name}").into_bytes(),
            public: format!("public-{name}").into_bytes(),
        }
    }

    fn attest(&self, challenge: &[u8]) -> Attestation {
        FakeKeys::attestation(&self.id, &self.public, challenge)
    }

    fn assert(&self, challenge: &[u8], count: u32) -> Assertion {
        FakeKeys::assertion(&self.id, &self.public, challenge, count)
    }
}

/// Registers `key` for the caller.
async fn register(mfa: &MfaService, principal: &Principal, key: &SoftKey) -> Passkey {
    let options = mfa
        .register_options(principal, false)
        .await
        .expect("registration starts");
    mfa.register(
        principal,
        &key.attest(&options.challenge),
        Some("Blue key"),
        false,
    )
    .await
    .expect("registers")
}

async fn sign_in(harness: &Harness, username: &str) -> SignIn {
    harness
        .sign_in(username, PASSWORD)
        .await
        .expect("correct password")
}

fn token(outcome: SignIn) -> (String, Vec<FactorKind>) {
    match outcome {
        SignIn::MfaRequired(step) => (step.challenge.expose().to_owned(), step.factors),
        other => panic!("expected a second step, got {other:?}"),
    }
}

/// Steps the caller up with `key` (signature counter `count`).
async fn step_up(mfa: &MfaService, principal: &Principal, key: &SoftKey, count: u32) {
    let options = mfa.step_up_options(principal).await.expect("options");
    mfa.step_up(principal, &key.assert(&options.challenge, count), &client())
        .await
        .expect("stepped up");
}

#[tokio::test]
async fn registration_makes_a_factor_and_sign_in_takes_the_key() {
    let (harness, mfa) = on().await;
    assert!(mfa.webauthn());
    let first = harness.register("root").await.expect("registers");
    let other = harness.login("root", PASSWORD).await.expect("signs in");
    let root = harness.principal(&first).await;
    let options = mfa.register_options(&root, false).await.expect("starts");
    assert_eq!(options.rp_id, "example.com");
    assert_eq!(options.rp_name, "Example");
    assert_eq!(options.user_name, "root");
    // A random-looking handle, stable for the account, never the account id.
    assert_eq!(options.user_handle.len(), 32);
    assert_ne!(options.user_handle, root.user_id.as_uuid().as_bytes());
    assert!(!options.resident_key);
    assert_eq!(options.algorithms, [-7, -8, -257]);
    assert!(options.exclude.is_empty());
    assert!(!options.user_verification);
    assert_eq!(options.challenge.len(), 32);
    let blue = SoftKey::new("blue");
    let key = mfa
        .register(
            &root,
            &blue.attest(&options.challenge),
            Some("  Blue key  "),
            false,
        )
        .await
        .expect("registers");
    assert_eq!(key.label, "Blue key");
    assert_eq!(key.transports, ["usb"]);
    assert_eq!(key.discoverable, Some(true));
    assert_eq!(key.user_handle, options.user_handle);
    assert!(!key.sign_in, "a second factor, not a sign-in passkey");
    assert!(!harness.verifies(&other).await, "other sessions end");
    let root = harness.principal(&first).await;
    assert_eq!(root.assurance, Assurance::Aal2);
    // The ceremony worked once.
    let again = mfa
        .register(&root, &blue.attest(&options.challenge), None, false)
        .await;
    assert!(matches!(again, Err(AuthError::InvalidCode)));
    // A second key is excluded from nothing but the first.
    let options = mfa.register_options(&root, false).await.expect("second");
    assert_eq!(options.exclude.len(), 1);
    assert_eq!(options.exclude[0].id, blue.id);
    let summary = mfa
        .summary(&harness.fakes.store.all_users()[0], AuthMethod::Password)
        .await
        .expect("summary");
    assert_eq!(summary.factors, [FactorKind::WebAuthn]);

    let (challenge, factors) = token(sign_in(&harness, "root").await);
    assert_eq!(factors, [FactorKind::WebAuthn]);
    let options = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("options");
    assert_eq!(options.allow.len(), 1);
    assert_eq!(options.allow[0].id, blue.id);
    assert_eq!(options.allow[0].transports, ["usb"]);
    let signed = mfa
        .verify(&challenge, &blue.assert(&options.challenge, 7), &client())
        .await
        .expect("signs in");
    assert_eq!(
        signed.session.methods,
        [AuthMethod::Password, AuthMethod::WebAuthn]
    );
    assert_eq!(signed.session.assurance, Assurance::Aal2);
    let stored = &harness.fakes.store.all_passkeys()[0];
    assert_eq!(stored.sign_count, 7);
    assert!(stored.last_used_at.is_some());
}

#[tokio::test]
async fn ceremonies_work_once_for_their_own_challenge() {
    let (harness, mfa) = on().await;
    let root = harness.root().await;
    let blue = SoftKey::new("blue");
    register(&mfa, &root, &blue).await;
    let (challenge, _) = token(sign_in(&harness, "root").await);
    // No ceremony started yet.
    let early = mfa
        .verify(&challenge, &blue.assert(b"guess", 1), &client())
        .await;
    assert!(matches!(early, Err(AuthError::InvalidCode)));
    let options = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("options");
    // Another challenge in the client data: refused, and the ceremony is spent.
    let wrong = mfa
        .verify(&challenge, &blue.assert(b"another challenge", 1), &client())
        .await;
    assert!(matches!(wrong, Err(AuthError::InvalidCode)));
    let spent = mfa
        .verify(&challenge, &blue.assert(&options.challenge, 1), &client())
        .await;
    assert!(matches!(spent, Err(AuthError::InvalidCode)));
    // A step-up ceremony does not answer a sign-in.
    let up = mfa.step_up_options(&root).await.expect("step-up options");
    let crossed = mfa
        .verify(&challenge, &blue.assert(&up.challenge, 1), &client())
        .await;
    assert!(matches!(crossed, Err(AuthError::InvalidCode)));
    // A new ceremony replaces the earlier one.
    let older = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("older");
    let newer = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("newer");
    let replaced = mfa
        .verify(&challenge, &blue.assert(&older.challenge, 1), &client())
        .await;
    assert!(matches!(replaced, Err(AuthError::InvalidCode)));
    let options = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("options");
    assert_ne!(options.challenge, newer.challenge);
    let assertion = blue.assert(&options.challenge, 1);
    mfa.verify(&challenge, &assertion, &client())
        .await
        .expect("signs in");
    // Replayed: the ceremony and the challenge are spent.
    let replay = mfa.verify(&challenge, &assertion, &client()).await;
    assert!(matches!(replay, Err(AuthError::InvalidCode)));
    // Ceremonies expire.
    let (challenge, _) = token(sign_in(&harness, "root").await);
    let options = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("options");
    harness.fakes.clock.advance(TimeDelta::minutes(5));
    let expired = mfa
        .verify(&challenge, &blue.assert(&options.challenge, 2), &client())
        .await;
    assert!(matches!(expired, Err(AuthError::InvalidCode)));
}

#[tokio::test]
async fn refuses_absent_users_counter_regressions_and_keys_of_other_accounts() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    harness.create(&root, "alice", Role::User).await;
    let blue = SoftKey::new("blue");
    register(&mfa, &root, &blue).await;
    let alice = harness.login("alice", PASSWORD).await.expect("signs in");
    let alice = harness.principal(&alice).await;
    let green = SoftKey::new("green");
    register(&mfa, &alice, &green).await;
    let (challenge, _) = token(sign_in(&harness, "root").await);
    let attempt = |assertion: Assertion| {
        let mfa = mfa.clone();
        let challenge = challenge.clone();
        async move {
            let options = mfa
                .sign_in_options(&challenge, &client())
                .await
                .expect("options");
            let assertion = Assertion {
                client_data: [b"get:".as_slice(), &options.challenge].concat(),
                ..assertion
            };
            mfa.verify(&challenge, &assertion, &client()).await
        }
    };
    // The user was not present.
    let absent = FakeKeys::flagged(&blue.id, &blue.public, b"", 1, 0);
    assert!(matches!(attempt(absent).await, Err(AuthError::InvalidCode)));
    // Alice's key, even with a valid signature of hers, does not answer root's challenge.
    assert!(matches!(
        attempt(green.assert(b"", 1)).await,
        Err(AuthError::InvalidCode)
    ));
    // A key that claims root's credential id but signs with another public key.
    let forged = FakeKeys::assertion(&blue.id, &green.public, b"", 1);
    assert!(matches!(attempt(forged).await, Err(AuthError::InvalidCode)));
    // Another user handle.
    let handle = Assertion {
        user_handle: Some(vec![1; 16]),
        ..blue.assert(b"", 1)
    };
    assert!(matches!(attempt(handle).await, Err(AuthError::InvalidCode)));
    attempt(blue.assert(b"", 5)).await.expect("counter 5");
    let (challenge, _) = token(sign_in(&harness, "root").await);
    let options = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("options");
    let regressed = mfa
        .verify(&challenge, &blue.assert(&options.challenge, 5), &client())
        .await;
    assert!(matches!(regressed, Err(AuthError::InvalidCode)));
    assert_eq!(harness.fakes.store.all_passkeys()[0].sign_count, 5);
    // A counter that drops to 0 after counting is refused too (WebAuthn Level 3, 7.2 step 21).
    let options = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("options");
    let dropped = mfa
        .verify(&challenge, &blue.assert(&options.challenge, 0), &client())
        .await;
    assert!(matches!(dropped, Err(AuthError::InvalidCode)));
    // The stored counter never goes back, so a lower one is still refused afterwards.
    assert_eq!(harness.fakes.store.all_passkeys()[0].sign_count, 5);
    let (challenge, _) = token(sign_in(&harness, "root").await);
    let options = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("options");
    let lower = mfa
        .verify(&challenge, &blue.assert(&options.challenge, 3), &client())
        .await;
    assert!(matches!(lower, Err(AuthError::InvalidCode)));
}

/// A key that keeps no counter answers 0 every time and keeps working.
#[tokio::test]
async fn a_key_without_a_counter_keeps_answering_zero() {
    let (harness, mfa) = on().await;
    let root = harness.root().await;
    let blue = SoftKey::new("blue");
    register(&mfa, &root, &blue).await;
    for _ in 0..3 {
        let (challenge, _) = token(sign_in(&harness, "root").await);
        let options = mfa
            .sign_in_options(&challenge, &client())
            .await
            .expect("options");
        mfa.verify(&challenge, &blue.assert(&options.challenge, 0), &client())
            .await
            .expect("a counterless key");
    }
    assert_eq!(harness.fakes.store.all_passkeys()[0].sign_count, 0);
}

#[tokio::test]
async fn wrong_assertions_count_toward_the_lockout() {
    let (harness, mfa) = harness(MfaConfig::builder(KEY).max_failures(3)).await;
    let root = harness.root().await;
    let blue = SoftKey::new("blue");
    register(&mfa, &root, &blue).await;
    let (challenge, _) = token(sign_in(&harness, "root").await);
    for _ in 0..2 {
        let options = mfa
            .sign_in_options(&challenge, &client())
            .await
            .expect("options");
        let absent = FakeKeys::flagged(&blue.id, &blue.public, &options.challenge, 1, 0);
        let result = mfa.verify(&challenge, &absent, &client()).await;
        assert!(matches!(result, Err(AuthError::InvalidCode)));
    }
    let options = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("options");
    let absent = FakeKeys::flagged(&blue.id, &blue.public, &options.challenge, 1, 0);
    let locked = mfa.verify(&challenge, &absent, &client()).await;
    assert!(matches!(locked, Err(AuthError::MfaLocked { .. })));
    let options = mfa
        .sign_in_options(&challenge, &client())
        .await
        .expect("options");
    let right = mfa
        .verify(&challenge, &blue.assert(&options.challenge, 1), &client())
        .await;
    assert!(matches!(right, Err(AuthError::MfaLocked { .. })));
}

#[tokio::test]
async fn an_account_holds_at_most_ten_keys_and_a_credential_id_once() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    harness.create(&root, "alice", Role::User).await;
    for index in 0..MAX_PASSKEYS {
        let root = harness.principal(&first).await;
        register(&mfa, &root, &SoftKey::new(&index.to_string())).await;
    }
    let root = harness.principal(&first).await;
    let full = mfa.register_options(&root, false).await;
    assert!(matches!(full, Err(AuthError::Validation { .. })));
    assert_eq!(
        mfa.passkeys(&root).await.expect("lists").len(),
        MAX_PASSKEYS
    );
    let alice = harness.login("alice", PASSWORD).await.expect("signs in");
    let alice = harness.principal(&alice).await;
    let options = mfa.register_options(&alice, false).await.expect("starts");
    let taken = mfa
        .register(
            &alice,
            &SoftKey::new("0").attest(&options.challenge),
            None,
            false,
        )
        .await;
    assert!(matches!(taken, Err(AuthError::FactorExists)));
}

#[tokio::test]
async fn a_second_factor_needs_a_step_up_before_another_is_added() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let blue = SoftKey::new("blue");
    register(&mfa, &root, &blue).await;
    harness.fakes.clock.advance(TimeDelta::minutes(11));
    let root = harness.principal(&first).await;
    let key = mfa.register_options(&root, false).await;
    assert!(matches!(key, Err(AuthError::StepUpRequired)));
    let app = mfa.begin(&root).await;
    assert!(matches!(app, Err(AuthError::StepUpRequired)));
    step_up(&mfa, &root, &blue, 1).await;
    let root = harness.principal(&first).await;
    assert!(root.stepped_up_at.is_some());
    mfa.begin(&root).await.expect("after step-up");
    register(&mfa, &root, &SoftKey::new("green")).await;
    // Without any factor, a stale sign-in needs a new sign-in instead.
    let (fresh, fresh_mfa) = on().await;
    let first = fresh.register("root").await.expect("registers");
    fresh.fakes.clock.advance(TimeDelta::minutes(11));
    let stale = fresh.principal(&first).await;
    let refused = fresh_mfa.register_options(&stale, false).await;
    assert!(matches!(refused, Err(AuthError::ReauthRequired)));
}

#[tokio::test]
async fn a_key_alone_keeps_recovery_codes_valid_until_it_goes() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let other = harness
        .login("root", PASSWORD)
        .await
        .expect("other session");
    let root = harness.principal(&first).await;
    let blue = SoftKey::new("blue");
    let key = register(&mfa, &root, &blue).await;
    let root = harness.principal(&first).await;
    let options = mfa.step_up_options(&root).await.expect("options");
    let codes = mfa
        .generate(&root, &blue.assert(&options.challenge, 1), &client())
        .await
        .expect("generates with a key");
    assert_eq!(codes.len(), 10);
    let summary = mfa
        .summary(&harness.fakes.store.all_users()[0], AuthMethod::Password)
        .await
        .expect("summary");
    assert_eq!(
        summary.factors,
        [FactorKind::WebAuthn, FactorKind::RecoveryCode]
    );
    assert_eq!(summary.recovery_codes, 10);
    // A recovery code finishes a sign-in of a key-only account.
    let (challenge, factors) = token(sign_in(&harness, "root").await);
    assert_eq!(factors, [FactorKind::WebAuthn, FactorKind::RecoveryCode]);
    let signed = mfa
        .verify(&challenge, &codes[0], &client())
        .await
        .expect("recovery code");
    assert_eq!(
        signed.session.methods,
        [AuthMethod::Password, AuthMethod::RecoveryCode]
    );
    // Removing the key needs a fresh proof: a recovery code here.
    let root = harness.principal(&first).await;
    let proofless = mfa.remove_key(&root, key.id, "000000", &client()).await;
    assert!(matches!(proofless, Err(AuthError::InvalidCode)));
    mfa.remove_key(&root, key.id, &codes[1], &client())
        .await
        .expect("removes");
    assert!(!harness.verifies(&other).await, "other sessions end");
    assert!(harness.verifies(&first).await, "the current one stays");
    assert!(harness.fakes.store.all_passkeys().is_empty());
    let summary = mfa
        .summary(&harness.fakes.store.all_users()[0], AuthMethod::Password)
        .await
        .expect("summary");
    assert!(summary.factors.is_empty());
    assert_eq!(summary.recovery_codes, 0);
    assert!(matches!(
        sign_in(&harness, "root").await,
        SignIn::Session(_)
    ));
    let missing = mfa.remove_key(&root, key.id, &codes[2], &client()).await;
    assert!(matches!(missing, Err(AuthError::NotFound { .. })));
}

#[tokio::test]
async fn changes_need_a_step_up_and_a_fresh_proof() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let blue = SoftKey::new("blue");
    let green = SoftKey::new("green");
    let key = register(&mfa, &root, &blue).await;
    let root = harness.principal(&first).await;
    register(&mfa, &root, &green).await;
    harness.fakes.clock.advance(TimeDelta::minutes(11));
    let root = harness.principal(&first).await;
    let stale = mfa.remove_key(&root, key.id, "000000", &client()).await;
    assert!(matches!(stale, Err(AuthError::StepUpRequired)));
    let rename = mfa.rename(&root, key.id, "Old key").await;
    assert!(matches!(rename, Err(AuthError::StepUpRequired)));
    step_up(&mfa, &root, &green, 1).await;
    let root = harness.principal(&first).await;
    mfa.rename(&root, key.id, " Old key ")
        .await
        .expect("renames");
    let renamed = mfa.rename(&root, PasskeyId::generate(), "Other").await;
    assert!(matches!(renamed, Err(AuthError::NotFound { .. })));
    assert!(matches!(
        mfa.rename(&root, key.id, &"x".repeat(65)).await,
        Err(AuthError::Validation { .. })
    ));
    let listed = mfa.passkeys(&root).await.expect("lists");
    assert_eq!(listed[0].label, "Old key");
    // The step-up spent its ceremony: a fresh proof needs a new one.
    let options = mfa.step_up_options(&root).await.expect("options");
    mfa.remove_key(
        &root,
        key.id,
        &green.assert(&options.challenge, 2),
        &client(),
    )
    .await
    .expect("removes with the other key");
    assert_eq!(mfa.passkeys(&root).await.expect("lists").len(), 1);
    // A key the caller does not hold.
    let unknown = mfa
        .remove_key(&root, PasskeyId::generate(), "000000", &client())
        .await;
    assert!(matches!(unknown, Err(AuthError::NotFound { .. })));
}

#[tokio::test]
async fn the_last_primary_factor_of_a_required_role_stays() {
    let (harness, mfa) =
        harness(MfaConfig::builder(KEY).required_roles(vec![Role::Administrator])).await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let blue = SoftKey::new("blue");
    let key = register(&mfa, &root, &blue).await;
    let root = harness.principal(&first).await;
    let options = mfa.step_up_options(&root).await.expect("options");
    let last = mfa
        .remove_key(
            &root,
            key.id,
            &blue.assert(&options.challenge, 1),
            &client(),
        )
        .await;
    assert!(matches!(last, Err(AuthError::LastFactor)));
    // With an authenticator too, either may go, but not both.
    let setup = mfa.begin(&root).await.expect("begins");
    let secret = decode(&setup.secret);
    let code = |offset: i64| {
        let step = totp::step(harness.fakes.clock.now()) + offset;
        totp::format(totp::code(harness.fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&root, &code(0), &client())
        .await
        .expect("confirms");
    let options = mfa.step_up_options(&root).await.expect("options");
    mfa.remove(&root, &blue.assert(&options.challenge, 2), &client())
        .await
        .expect("removes the authenticator with the key as proof");
    let options = mfa.step_up_options(&root).await.expect("options");
    let last = mfa
        .remove_key(
            &root,
            key.id,
            &blue.assert(&options.challenge, 3),
            &client(),
        )
        .await;
    assert!(matches!(last, Err(AuthError::LastFactor)));
}

#[tokio::test]
async fn a_required_role_enrolls_a_key_through_the_challenge() {
    let (harness, mfa) = harness(MfaConfig::builder(KEY).required_roles(vec![Role::Manager])).await;
    let root = harness.root().await;
    harness.create(&root, "alice", Role::Manager).await;
    let other = harness
        .login("root", PASSWORD)
        .await
        .expect("root unaffected");
    let SignIn::EnrollmentRequired(step) = sign_in(&harness, "alice").await else {
        panic!("enrollment first");
    };
    let challenge = step.challenge.expose().to_owned();
    let blue = SoftKey::new("blue");
    // Without a ceremony, nothing is stored.
    let early = mfa
        .enroll_key(&challenge, &blue.attest(b"guess"), None, &client())
        .await;
    assert!(matches!(early, Err(AuthError::InvalidCode)));
    let options = mfa
        .enroll_options(&challenge, &client())
        .await
        .expect("options");
    assert_eq!(options.user_name, "alice");
    let signed = mfa
        .enroll_key(
            &challenge,
            &blue.attest(&options.challenge),
            None,
            &client(),
        )
        .await
        .expect("enrolls and signs in");
    assert_eq!(signed.session.assurance, Assurance::Aal2);
    assert_eq!(
        signed.session.methods,
        [AuthMethod::Password, AuthMethod::WebAuthn]
    );
    assert_eq!(harness.fakes.store.all_passkeys()[0].label, "Security key");
    assert!(harness.verifies(&other).await, "another account's session");
    // The challenge is spent.
    let again = mfa.enroll_options(&challenge, &client()).await;
    assert!(matches!(again, Err(AuthError::InvalidCode)));
    // From now on alice signs in with the key.
    let (_, factors) = token(sign_in(&harness, "alice").await);
    assert_eq!(factors, [FactorKind::WebAuthn]);
}

#[tokio::test]
async fn enrollment_plants_no_key_once_the_challenge_no_longer_stands() {
    let (harness, mfa) = harness(MfaConfig::builder(KEY).required_roles(vec![Role::Manager])).await;
    let root = harness.root().await;
    let alice = harness.create(&root, "alice", Role::Manager).await;
    let start = |harness: &Harness| {
        let password = harness.opaque.clone();
        async move {
            match crate::services::fixture::sign_in(&password, "alice", PASSWORD, &client())
                .await
                .expect("signs in")
            {
                SignIn::EnrollmentRequired(step) => step.challenge.expose().to_owned(),
                other => panic!("expected enrollment, got {other:?}"),
            }
        }
    };
    // A factor enrolled meanwhile through another challenge wins.
    let first = start(&harness).await;
    let second = start(&harness).await;
    // One ceremony per account and purpose: the newer one replaces the older.
    let stale = mfa
        .enroll_options(&second, &client())
        .await
        .expect("second");
    let one = mfa.enroll_options(&first, &client()).await.expect("first");
    let replaced = mfa
        .enroll_key(
            &second,
            &SoftKey::new("red").attest(&stale.challenge),
            None,
            &client(),
        )
        .await;
    assert!(matches!(replaced, Err(AuthError::InvalidCode)));
    mfa.enroll_key(
        &first,
        &SoftKey::new("blue").attest(&one.challenge),
        None,
        &client(),
    )
    .await
    .expect("enrolls");
    // Enrollment revoked the other challenge.
    let late = mfa.enroll_options(&second, &client()).await;
    assert!(matches!(late, Err(AuthError::InvalidCode)));
    assert_eq!(harness.fakes.store.all_passkeys().len(), 1);
    // The repository refuses a key through a challenge once a primary factor exists, and a
    // challenge that is gone.
    let now = harness.fakes.clock.now();
    let key = Passkey {
        id: PasskeyId::generate(),
        user_id: alice.id,
        credential_id: b"late".to_vec(),
        public_key: b"late".to_vec(),
        sign_count: 0,
        transports: Vec::new(),
        aaguid: vec![0; 16],
        label: "Late".to_owned(),
        backup_eligible: false,
        backup_state: false,
        discoverable: None,
        user_handle: Vec::new(),
        sign_in: false,
        created_at: now,
        last_used_at: None,
    };
    let gone = harness
        .fakes
        .store
        .add(&key, MAX_PASSKEYS, Some(&TokenHash::new([9; 32])))
        .await
        .expect("checked");
    assert_eq!(gone, Added::Spent);
}

#[tokio::test]
async fn a_disabled_account_enrolls_no_key() {
    let (harness, mfa) = harness(MfaConfig::builder(KEY).required_roles(vec![Role::Manager])).await;
    let root = harness.root().await;
    let alice = harness.create(&root, "alice", Role::Manager).await;
    let SignIn::EnrollmentRequired(step) = sign_in(&harness, "alice").await else {
        panic!("enrollment first");
    };
    let challenge = step.challenge.expose().to_owned();
    let options = mfa
        .enroll_options(&challenge, &client())
        .await
        .expect("options");
    let patch = crate::entities::UserPatch {
        disabled: Some(true),
        ..crate::entities::UserPatch::default()
    };
    crate::ports::UserRepository::update(
        harness.fakes.store.as_ref(),
        alice.id,
        &patch,
        harness.fakes.clock.now(),
    )
    .await
    .expect("disabled");
    let refused = mfa
        .enroll_key(
            &challenge,
            &SoftKey::new("blue").attest(&options.challenge),
            None,
            &client(),
        )
        .await;
    assert!(matches!(refused, Err(AuthError::Forbidden { .. })));
    assert!(harness.fakes.store.all_passkeys().is_empty());
}

#[tokio::test]
async fn sign_in_options_need_an_open_challenge_and_a_key() {
    let (harness, mfa) = on().await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    let unknown = mfa
        .sign_in_options("not-a-challenge", &client_at("192.0.2.20"))
        .await;
    assert!(matches!(unknown, Err(AuthError::InvalidCode)));
    let none = mfa.step_up_options(&root).await;
    assert!(matches!(none, Err(AuthError::NotFound { .. })));
    let microsoft = Principal::external(
        root.user_id,
        root.username.clone(),
        root.role,
        AuthMethod::Microsoft,
    );
    assert!(matches!(
        mfa.register_options(&microsoft, false).await,
        Err(AuthError::Forbidden { .. })
    ));
    assert!(matches!(
        mfa.passkeys(&microsoft).await,
        Err(AuthError::Forbidden { .. })
    ));
}

#[tokio::test]
async fn turning_keys_off_keeps_the_second_step_of_key_accounts() {
    let (harness, mfa) = on().await;
    let root = harness.root().await;
    register(&mfa, &root, &SoftKey::new("blue")).await;
    let config = AuthConfig::builder()
        .opaque_setup(crate::testing::Fakes::SETUP)
        .mfa(MfaConfig::builder(KEY).build().expect("valid"))
        .setup_token(crate::services::fixture::SETUP)
        .build()
        .expect("valid");
    let auth = crate::services::AuthService::new(harness.fakes.ports(), config)
        .await
        .expect("starts");
    let mfa = auth.mfa().expect("on");
    assert!(!mfa.webauthn());
    let outcome = crate::services::fixture::sign_in(
        auth.opaque().expect("password"),
        "root",
        PASSWORD,
        &client(),
    )
    .await
    .expect("signs in");
    let (challenge, factors) = token(outcome);
    assert!(
        factors.is_empty(),
        "no usable kind, but no one-factor session"
    );
    let off = mfa.sign_in_options(&challenge, &client()).await;
    assert!(matches!(off, Err(AuthError::MethodDisabled { .. })));
}

/// While security keys are off, a stored key cannot be used, so it does not count as the factor
/// that stays: a required role keeps its authenticator.
#[tokio::test]
async fn while_keys_are_off_a_stored_key_is_not_the_last_factor() {
    let (harness, mfa) =
        harness(MfaConfig::builder(KEY).required_roles(vec![Role::Administrator])).await;
    let first = harness.register("root").await.expect("registers");
    let root = harness.principal(&first).await;
    register(&mfa, &root, &SoftKey::new("blue")).await;
    let root = harness.principal(&first).await;
    let setup = mfa.begin(&root).await.expect("begins");
    let secret = decode(&setup.secret);
    let code = |offset: i64| {
        let step = totp::step(harness.fakes.clock.now()) + offset;
        totp::format(totp::code(harness.fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&root, &code(0), &client())
        .await
        .expect("confirms");
    let config = AuthConfig::builder()
        .opaque_setup(crate::testing::Fakes::SETUP)
        .mfa(
            MfaConfig::builder(KEY)
                .required_roles(vec![Role::Administrator])
                .build()
                .expect("valid"),
        )
        .setup_token(crate::services::fixture::SETUP)
        .build()
        .expect("valid");
    let auth = crate::services::AuthService::new(harness.fakes.ports(), config)
        .await
        .expect("starts");
    let off = auth.mfa().expect("on");
    assert!(!off.webauthn());
    let root = auth.verify(first.token.expose()).await.expect("verifies");
    let last = off.remove(&root, &code(1), &client()).await;
    assert!(matches!(last, Err(AuthError::LastFactor)));
    let factors = crate::ports::MfaRepository::factors(harness.fakes.store.as_ref(), root.user_id)
        .await
        .expect("read");
    assert!(factors.totp);
    // With keys on again, the key counts and the authenticator may go.
    mfa.remove(&root, &code(1), &client())
        .await
        .expect("removes with a usable key left");
}

/// Security key ports that fail the test when called.
pub(crate) struct SealedKeys;

const SEALED: &str = "a security key port was called while AUTH_MFA_WEBAUTHN is off";

#[async_trait]
impl PasskeyRepository for SealedKeys {
    async fn list(&self, _: UserId) -> AuthResult<Vec<Passkey>> {
        panic!("{SEALED}")
    }
    async fn add(&self, _: &Passkey, _: usize, _: Option<&TokenHash>) -> AuthResult<Added> {
        panic!("{SEALED}")
    }
    async fn rename(&self, _: UserId, _: PasskeyId, _: &str) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn remove(&self, _: UserId, _: PasskeyId, _: bool) -> AuthResult<Removal> {
        panic!("{SEALED}")
    }
    async fn used(&self, _: &Passkey, _: u32, _: bool, _: DateTime<Utc>) -> AuthResult<bool> {
        panic!("{SEALED}")
    }
    async fn start(&self, _: &Ceremony) -> AuthResult<()> {
        panic!("{SEALED}")
    }
    async fn take(
        &self,
        _: UserId,
        _: CeremonyPurpose,
        _: &[u8],
        _: DateTime<Utc>,
    ) -> AuthResult<Option<Ceremony>> {
        panic!("{SEALED}")
    }
    async fn find(&self, _: &[u8]) -> AuthResult<Option<Passkey>> {
        panic!("{SEALED}")
    }
    async fn issue(&self, _: &PasskeyChallenge) -> AuthResult<()> {
        panic!("{SEALED}")
    }
    async fn redeem(
        &self,
        _: &TokenHash,
        _: DateTime<Utc>,
    ) -> AuthResult<Option<PasskeyChallenge>> {
        panic!("{SEALED}")
    }
    async fn purge(&self, _: DateTime<Utc>) -> AuthResult<u64> {
        panic!("{SEALED}")
    }
}

impl PasskeyVerifier for SealedKeys {
    fn register(&self, _: &Expectation<'_>, _: &Attestation) -> Result<NewCredential, Rejection> {
        panic!("{SEALED}")
    }
    fn authenticate(
        &self,
        _: &Expectation<'_>,
        _: &Assertion,
        _: &[u8],
    ) -> Result<Verified, Rejection> {
        panic!("{SEALED}")
    }
}

#[tokio::test]
async fn while_keys_are_off_no_key_port_is_touched() {
    let fakes = crate::testing::Fakes::new();
    let ports = fakes
        .ports()
        .passkeys(Arc::new(SealedKeys))
        .webauthn(Arc::new(SealedKeys));
    let config = AuthConfig::builder()
        .opaque_setup(crate::testing::Fakes::SETUP)
        .mfa(MfaConfig::builder(KEY).build().expect("valid"))
        .setup_token(crate::services::fixture::SETUP)
        .build()
        .expect("valid");
    let auth = crate::services::AuthService::new(ports, config)
        .await
        .expect("starts");
    let mfa = auth.mfa().expect("on").clone();
    assert!(!mfa.webauthn());
    let password = auth.opaque().expect("password").clone();
    let signed =
        crate::services::fixture::register(&password, "root", crate::services::fixture::PASSWORD)
            .await
            .expect("registers");
    let root = auth.verify(signed.token.expose()).await.expect("verifies");
    let setup = mfa.begin(&root).await.expect("begins");
    let secret = decode(&setup.secret);
    let code = |offset: i64| {
        let step = totp::step(fakes.clock.now()) + offset;
        totp::format(totp::code(fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&root, &code(0), &client())
        .await
        .expect("confirms");
    fakes.clock.advance(TimeDelta::seconds(30));
    let root = auth.verify(signed.token.expose()).await.expect("verifies");
    let codes = mfa
        .generate(&root, &code(0), &client())
        .await
        .expect("generates");
    let summary = mfa
        .summary(&fakes.store.all_users()[0], AuthMethod::Password)
        .await
        .expect("summary");
    assert_eq!(
        summary.factors,
        [FactorKind::Totp, FactorKind::RecoveryCode]
    );
    let outcome = crate::services::fixture::sign_in(&password, "root", PASSWORD, &client())
        .await
        .expect("signs in");
    let (challenge, _) = token(outcome);
    mfa.verify(&challenge, &codes[0], &client())
        .await
        .expect("recovery code");
    fakes.clock.advance(TimeDelta::seconds(30));
    mfa.step_up(&root, &code(0), &client())
        .await
        .expect("steps up");
    // Every key call stops before a port.
    let attestation = FakeKeys::attestation(b"id", b"key", b"challenge");
    let assertion = FakeKeys::assertion(b"id", b"key", b"challenge", 1);
    for result in [
        mfa.sign_in_options(&challenge, &client()).await.map(|_| ()),
        mfa.step_up_options(&root).await.map(|_| ()),
        mfa.register_options(&root, false).await.map(|_| ()),
        mfa.register(&root, &attestation, None, false)
            .await
            .map(|_| ()),
        mfa.enroll_options(&challenge, &client()).await.map(|_| ()),
        mfa.enroll_key(&challenge, &attestation, None, &client())
            .await
            .map(|_| ()),
        mfa.passkeys(&root).await.map(|_| ()),
        mfa.rename(&root, PasskeyId::generate(), "Label").await,
        mfa.remove_key(&root, PasskeyId::generate(), &assertion, &client())
            .await,
        mfa.step_up(&root, &assertion, &client()).await,
    ] {
        assert!(matches!(result, Err(AuthError::MethodDisabled { .. })));
    }
    auth.purge().await.expect("purges");
}

#[tokio::test]
async fn while_keys_are_on_their_ports_are_required() {
    let fakes = crate::testing::Fakes::new();
    let mut ports = fakes.ports();
    ports.webauthn = None;
    let config = AuthConfig::builder()
        .opaque_setup(crate::testing::Fakes::SETUP)
        .mfa(
            MfaConfig::builder(KEY)
                .webauthn(relying_party())
                .build()
                .expect("valid"),
        )
        .setup_token(crate::services::fixture::SETUP)
        .build()
        .expect("valid");
    let error = crate::services::AuthService::new(ports, config)
        .await
        .err()
        .expect("refuses to start");
    assert!(matches!(error, AuthError::Internal { .. }));
}

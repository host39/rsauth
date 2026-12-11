//! A rotation of the OPAQUE server setup (ADR-017), with the transparent `FakeOpaque`: a record
//! under the previous setup signs in with that setup and gets a rekey token, the rekey moves it
//! to the current setup and keeps the sessions, the token belongs to its sign-in, records under
//! either setup and unknown usernames get answers of the same shape, a removed previous setup
//! leaves its records with the answer of a missing one, a second step keeps the token, the
//! administrators count the records per setup, the rekey token and the token of the move's
//! start each work only for their own step, and a grant that cannot be stored leaves no session.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};

use crate::config::{AuthConfig, AuthConfigBuilder, MfaConfig, Signups};
use crate::entities::{
    NewRecord, NewUser, OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueState, Principal,
    RegisterPolicy, User,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, OpaqueRepository};
use crate::services::fixture::{Harness, PASSWORD, SETUP, WRONG, client, register};
use crate::services::{AuthService, OpaqueService, OpaqueSignIn, RecordCounts, SignIn};
use crate::testing::{FakeOpaque, Fakes, MemoryStore};
use crate::totp;
use crate::values::{AuthMethod, TokenHash, UserId, Username, base64};

const MFA_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// The setup before the rotation; the current one is `Fakes::SETUP`.
fn old() -> String {
    Fakes::setup(6)
}

/// The services over `fakes` before the rotation: `old()` is the only setup.
async fn before(fakes: &Fakes, config: AuthConfigBuilder) -> Arc<OpaqueService> {
    let config = config
        .setup_token(SETUP)
        .opaque_setup(old())
        .build()
        .expect("valid config");
    let auth = AuthService::new(fakes.ports(), config)
        .await
        .expect("starts");
    auth.opaque().expect("password sign-in").clone()
}

/// The services over `fakes` after the rotation: `Fakes::SETUP` is current and `old()` the
/// previous setup.
async fn after(fakes: &Fakes, config: AuthConfigBuilder) -> Harness {
    Harness::on(fakes.clone(), config.opaque_previous(old())).await
}

/// `root` registered under the old setup, and the services after the rotation.
async fn rotated(config: AuthConfigBuilder) -> Harness {
    let fakes = Fakes::new();
    let opaque = before(&fakes, config.clone()).await;
    register(&opaque, "root", PASSWORD)
        .await
        .expect("registers");
    after(&fakes, config).await
}

async fn sign_in(
    opaque: &OpaqueService,
    username: &str,
    password: &str,
) -> AuthResult<OpaqueSignIn> {
    let step = opaque
        .login_start(username, &FakeOpaque::request(), &client())
        .await?;
    opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(password),
            &client(),
        )
        .await
}

async fn rekey(
    opaque: &OpaqueService,
    principal: &Principal,
    token: &str,
    password: &str,
) -> AuthResult<()> {
    let step = opaque
        .rekey_start(principal, token, &FakeOpaque::request())
        .await?;
    assert!(!step.response.is_empty());
    opaque
        .rekey_finish(
            principal,
            step.token.expose(),
            &FakeOpaque::upload(password),
        )
        .await
}

async fn record(harness: &Harness, username: &str) -> OpaqueRecord {
    let username = Username::new(username).expect("valid");
    let (_, record) = OpaqueRepository::find(harness.fakes.store.as_ref(), &username)
        .await
        .expect("reads")
        .expect("exists");
    record.expect("a record")
}

/// The public key the last sign-in start answered with (base64url).
fn answered(harness: &Harness) -> String {
    let keys = harness.fakes.opaque.keys();
    base64::encode(keys.last().expect("a start"))
}

fn rekey_error(error: &AuthError) -> bool {
    matches!(error, AuthError::Validation { field, .. } if field == "rekey")
}

#[tokio::test]
async fn a_record_under_the_previous_setup_signs_in_and_moves_to_the_current_one() {
    let harness = rotated(AuthConfig::builder()).await;
    let opaque = &harness.opaque;
    let previous = opaque.previous_key().expect("a previous setup").to_owned();
    assert_ne!(previous, opaque.server_key());
    let before = record(&harness, "root").await;
    assert_eq!(before.server_key, previous);

    let proven = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    assert_eq!(answered(&harness), previous, "the previous setup answers");
    let token = proven.rekey.clone().expect("asked to register again");
    let signed = proven.session().expect("no second step");
    let principal = harness.principal(&signed).await;
    assert_eq!(
        harness
            .admin
            .opaque_records(&principal)
            .await
            .expect("counts"),
        RecordCounts {
            current: 0,
            previous: Some(1)
        }
    );

    rekey(opaque, &principal, token.expose(), PASSWORD)
        .await
        .expect("moves");
    let after = record(&harness, "root").await;
    assert_eq!(after.server_key, opaque.server_key());
    assert_ne!(after.identifier, before.identifier, "a fresh identifier");
    assert_eq!(after.created_at, before.created_at);
    assert!(harness.verifies(&signed).await, "the session stays");
    assert_eq!(
        harness
            .admin
            .opaque_records(&principal)
            .await
            .expect("counts"),
        RecordCounts {
            current: 1,
            previous: Some(0)
        }
    );

    // The token was spent; the next sign-in uses the current setup and asks for nothing.
    let error = rekey(opaque, &principal, token.expose(), PASSWORD)
        .await
        .expect_err("spent");
    assert!(rekey_error(&error), "{error:?}");
    let again = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    assert_eq!(answered(&harness), opaque.server_key());
    assert!(again.rekey.is_none());
    let error = sign_in(opaque, "root", WRONG).await.expect_err("wrong");
    assert!(matches!(error, AuthError::InvalidCredentials));
}

#[tokio::test]
async fn records_under_the_current_setup_get_no_rekey() {
    let harness = Harness::with(AuthConfig::builder().opaque_previous(old())).await;
    harness.register("root").await.expect("registers");
    let proven = sign_in(&harness.opaque, "root", PASSWORD)
        .await
        .expect("signs in");
    assert!(proven.rekey.is_none());
    let signed = proven.session().expect("no second step");
    let principal = harness.principal(&signed).await;
    // A token of another sign-in kind cannot start one either.
    let error = rekey(&harness.opaque, &principal, "not-a-token", PASSWORD)
        .await
        .expect_err("no grant");
    assert!(rekey_error(&error), "{error:?}");
}

#[tokio::test]
async fn a_rekey_token_belongs_to_its_sign_in() {
    let config = AuthConfig::builder().registration(Signups::Open);
    let fakes = Fakes::new();
    let opaque = before(&fakes, config.clone()).await;
    let older = register(&opaque, "root", PASSWORD)
        .await
        .expect("registers");
    register(&opaque, "bob", PASSWORD).await.expect("registers");
    fakes.clock.advance(TimeDelta::minutes(1));
    let harness = after(&fakes, config).await;
    let opaque = &harness.opaque;

    // A session older than the sign-in that proved the password.
    let older = harness.principal(&older).await;
    let proven = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let error = rekey(opaque, &older, token.expose(), PASSWORD)
        .await
        .expect_err("an older session");
    assert!(rekey_error(&error), "{error:?}");

    // Another account's session.
    let proven = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let bob = sign_in(opaque, "bob", PASSWORD)
        .await
        .expect("signs in")
        .session()
        .expect("a session");
    let bob = harness.principal(&bob).await;
    let error = rekey(opaque, &bob, token.expose(), PASSWORD)
        .await
        .expect_err("another account");
    assert!(rekey_error(&error), "{error:?}");

    // A session of another method.
    let proven = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let signed = proven.session().expect("a session");
    let other = harness.principal(&signed).await.method(AuthMethod::Email);
    let error = rekey(opaque, &other, token.expose(), PASSWORD)
        .await
        .expect_err("another method");
    assert!(rekey_error(&error), "{error:?}");

    // After the recent sign-in window.
    let proven = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let signed = proven.session().expect("a session");
    let principal = harness.principal(&signed).await;
    harness.fakes.clock.advance(TimeDelta::minutes(11));
    let error = rekey(opaque, &principal, token.expose(), PASSWORD)
        .await
        .expect_err("expired");
    assert!(rekey_error(&error), "{error:?}");

    // Nothing moved, and nothing counted toward the lockout.
    assert_eq!(
        record(&harness, "root").await.server_key,
        opaque.previous_key().expect("previous")
    );
    let username = Username::new("root").expect("valid");
    let (user, _) = OpaqueRepository::find(harness.fakes.store.as_ref(), &username)
        .await
        .expect("reads")
        .expect("exists");
    assert!(user.lockout.is_clear());
}

#[tokio::test]
async fn a_record_replaced_meanwhile_is_not_moved() {
    let harness = rotated(AuthConfig::builder()).await;
    let opaque = &harness.opaque;
    let proven = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let signed = proven.session().expect("a session");
    let principal = harness.principal(&signed).await;
    let step = opaque
        .rekey_start(&principal, token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    // A password change on this session lands between the two round trips.
    crate::services::fixture::change(
        opaque,
        &principal,
        PASSWORD,
        "another long password",
        &client(),
    )
    .await
    .expect("changed");
    let changed = record(&harness, "root").await;
    assert_eq!(
        changed.server_key,
        opaque.server_key(),
        "a change moves it too"
    );
    let error = opaque
        .rekey_finish(
            &principal,
            step.token.expose(),
            &FakeOpaque::upload(PASSWORD),
        )
        .await
        .expect_err("changed meanwhile");
    assert!(rekey_error(&error), "{error:?}");
    assert_eq!(record(&harness, "root").await, changed, "the change stands");
}

#[tokio::test]
async fn records_under_either_setup_and_unknown_usernames_answer_alike() {
    let config = AuthConfig::builder().registration(Signups::Open);
    let fakes = Fakes::new();
    let opaque = before(&fakes, config.clone()).await;
    register(&opaque, "root", PASSWORD)
        .await
        .expect("registers");
    let harness = after(&fakes, config).await;
    register(&harness.opaque, "bob", PASSWORD)
        .await
        .expect("registers under the current setup");
    let states = harness.fakes.store.all_opaque_states().len();
    let mut answers = Vec::new();
    for name in ["root", "bob", "ghost"] {
        answers.push(
            harness
                .opaque
                .login_start(name, &FakeOpaque::request(), &client())
                .await
                .expect("answered"),
        );
    }
    assert!(
        answers
            .iter()
            .all(|step| step.response.len() == answers[0].response.len()
                && step.expires_at == answers[0].expires_at
                && step.username.is_none())
    );
    assert_eq!(
        harness.fakes.store.all_opaque_states().len(),
        states + 3,
        "the same storage work"
    );
    let keys = harness.fakes.opaque.keys();
    let keys: Vec<String> = keys[keys.len() - 3..]
        .iter()
        .map(|key| base64::encode(key))
        .collect();
    let current = harness.opaque.server_key().to_owned();
    let previous = harness.opaque.previous_key().expect("previous").to_owned();
    assert_eq!(keys, [previous, current.clone(), current]);
    let mut codes = Vec::new();
    for step in &answers {
        let error = harness
            .opaque
            .login_finish(
                step.token.expose(),
                &FakeOpaque::finalization(WRONG),
                &client(),
            )
            .await
            .expect_err("wrong password");
        codes.push(error.code());
    }
    assert!(
        codes.iter().all(|code| *code == "INVALID_CREDENTIALS"),
        "{codes:?}"
    );
}

#[tokio::test]
async fn without_the_previous_setup_its_records_answer_like_unknown_usernames() {
    let fakes = Fakes::new();
    let opaque = before(&fakes, AuthConfig::builder()).await;
    register(&opaque, "root", PASSWORD)
        .await
        .expect("registers");
    let old_key = opaque.server_key().to_owned();
    let harness = Harness::on(fakes, AuthConfig::builder()).await;
    assert!(harness.opaque.previous_key().is_none());
    let error = sign_in(&harness.opaque, "root", PASSWORD)
        .await
        .expect_err("the fake answer");
    assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    assert_eq!(answered(&harness), harness.opaque.server_key());
    assert_eq!(record(&harness, "root").await.server_key, old_key);
    let username = Username::new("root").expect("valid");
    let (user, _) = OpaqueRepository::find(harness.fakes.store.as_ref(), &username)
        .await
        .expect("reads")
        .expect("exists");
    assert_eq!(
        user.lockout.failed_count, 1,
        "counted like a wrong password"
    );
}

#[tokio::test]
async fn a_second_step_keeps_the_rekey_token() {
    let mfa = MfaConfig::builder(MFA_KEY).build().expect("valid");
    let config = AuthConfig::builder().mfa(mfa);
    let fakes = Fakes::new();
    let opaque = before(&fakes, config.clone()).await;
    let signed = register(&opaque, "root", PASSWORD)
        .await
        .expect("registers");
    let harness = after(&fakes, config).await;
    let mfa = harness.auth.mfa().expect("on").clone();
    let principal = harness.principal(&signed).await;
    let setup = mfa.begin(&principal).await.expect("begins");
    let secret = decode32(&setup.secret);
    mfa.confirm(&principal, &code(&harness, &secret), &client())
        .await
        .expect("confirms");
    harness.fakes.clock.advance(TimeDelta::seconds(30));

    let proven = sign_in(&harness.opaque, "root", PASSWORD)
        .await
        .expect("proven");
    let token = proven.rekey.clone().expect("a rekey with the challenge");
    let SignIn::MfaRequired(step) = proven.outcome else {
        panic!("expected a second step");
    };
    // Not before the second step: the older one-factor session cannot use it.
    let error = rekey(&harness.opaque, &principal, token.expose(), PASSWORD)
        .await
        .expect_err("an older session");
    assert!(matches!(error, AuthError::StepUpRequired), "{error:?}");
    let signed = mfa
        .verify(step.challenge.expose(), &code(&harness, &secret), &client())
        .await
        .expect("second step passes");
    let principal = harness.principal(&signed).await;
    rekey(&harness.opaque, &principal, token.expose(), PASSWORD)
        .await
        .expect("moves");
    assert_eq!(
        record(&harness, "root").await.server_key,
        harness.opaque.server_key()
    );
}

#[tokio::test]
async fn a_rekey_token_cannot_finish_a_move() {
    let harness = rotated(AuthConfig::builder()).await;
    let opaque = &harness.opaque;
    let before = record(&harness, "root").await;
    let proven = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let signed = proven.session().expect("a session");
    let principal = harness.principal(&signed).await;

    // The grant sent straight to the finish, with a record the caller made up, from the
    // sign-in's own session and from a session of another method: refused, nothing stored.
    for caller in [
        principal.clone(),
        principal.clone().method(AuthMethod::Email),
    ] {
        let error = opaque
            .rekey_finish(&caller, token.expose(), &FakeOpaque::upload("chosen"))
            .await
            .expect_err("a grant is no rekey state");
        assert!(rekey_error(&error), "{error:?}");
        assert_eq!(record(&harness, "root").await, before, "nothing moved");
    }

    // The grant still starts the move, whose own token finishes it.
    rekey(opaque, &principal, token.expose(), PASSWORD)
        .await
        .expect("moves");
    assert_eq!(
        record(&harness, "root").await.server_key,
        opaque.server_key()
    );
}

#[tokio::test]
async fn the_token_of_a_rekey_start_is_no_grant() {
    let harness = rotated(AuthConfig::builder()).await;
    let opaque = &harness.opaque;
    let proven = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let signed = proven.session().expect("a session");
    let principal = harness.principal(&signed).await;
    let step = opaque
        .rekey_start(&principal, token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    let error = opaque
        .rekey_start(&principal, step.token.expose(), &FakeOpaque::request())
        .await
        .expect_err("not a grant");
    assert!(rekey_error(&error), "{error:?}");
    opaque
        .rekey_finish(
            &principal,
            step.token.expose(),
            &FakeOpaque::upload(PASSWORD),
        )
        .await
        .expect("the start's token finishes the move");
    assert_eq!(
        record(&harness, "root").await.server_key,
        opaque.server_key()
    );
}

#[tokio::test]
async fn the_finish_of_a_move_checks_the_session_again() {
    let harness = rotated(AuthConfig::builder()).await;
    let opaque = &harness.opaque;
    let proven = sign_in(opaque, "root", PASSWORD).await.expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let signed = proven.session().expect("a session");
    let principal = harness.principal(&signed).await;
    let step = opaque
        .rekey_start(&principal, token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    let other = principal.method(AuthMethod::Email);
    let error = opaque
        .rekey_finish(&other, step.token.expose(), &FakeOpaque::upload(PASSWORD))
        .await
        .expect_err("another method");
    assert!(rekey_error(&error), "{error:?}");
    assert_eq!(
        record(&harness, "root").await.server_key,
        opaque.previous_key().expect("previous"),
        "nothing moved"
    );
}

#[tokio::test]
async fn a_grant_that_cannot_be_stored_leaves_no_session() {
    let config = AuthConfig::builder();
    let fakes = Fakes::new();
    let opaque = before(&fakes, config.clone()).await;
    register(&opaque, "root", PASSWORD)
        .await
        .expect("registers");
    let config = config
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .opaque_previous(old())
        .build()
        .expect("valid config");
    let ports = fakes
        .ports()
        .opaque_records(Arc::new(NoGrants(fakes.store.clone())));
    let auth = AuthService::new(ports, config).await.expect("starts");
    let opaque = auth.opaque().expect("password sign-in");
    let sessions = fakes.store.all_sessions().len();
    let error = sign_in(opaque, "root", PASSWORD)
        .await
        .expect_err("no grant");
    assert!(matches!(error, AuthError::Internal { .. }), "{error:?}");
    assert_eq!(fakes.store.all_sessions().len(), sessions, "no new session");
}

/// The fakes' OPAQUE storage, but a rekey grant cannot be stored.
struct NoGrants(Arc<MemoryStore>);

#[async_trait]
impl OpaqueRepository for NoGrants {
    async fn find(&self, username: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>> {
        self.0.find(username).await
    }
    async fn identifier(
        &self,
        user: UserId,
        suite: &str,
        keys: &[String],
    ) -> AuthResult<Option<Vec<u8>>> {
        self.0.identifier(user, suite, keys).await
    }
    async fn count(&self, suite: &str, server_key: &str) -> AuthResult<u64> {
        self.0.count(suite, server_key).await
    }
    async fn sign_up(
        &self,
        user: NewUser,
        record: NewRecord,
        policy: RegisterPolicy,
    ) -> AuthResult<User> {
        self.0.sign_up(user, record, policy).await
    }
    async fn save(&self, user: UserId, record: NewRecord) -> AuthResult<()> {
        self.0.save(user, record).await
    }
    async fn rekey(
        &self,
        user: UserId,
        from: &str,
        proved: &[u8],
        record: NewRecord,
    ) -> AuthResult<bool> {
        self.0.rekey(user, from, proved, record).await
    }
    async fn invite(&self, user: NewUser, enrollment: &OpaqueEnrollment) -> AuthResult<User> {
        self.0.invite(user, enrollment).await
    }
    async fn reset(&self, enrollment: &OpaqueEnrollment) -> AuthResult<()> {
        self.0.reset(enrollment).await
    }
    async fn offer(&self, enrollment: &OpaqueEnrollment) -> AuthResult<()> {
        OpaqueRepository::offer(self.0.as_ref(), enrollment).await
    }
    async fn enrollment(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<(User, OpaqueEnrollment)>> {
        self.0.enrollment(hash, at).await
    }
    async fn enroll(&self, user: UserId, hash: &TokenHash, record: NewRecord) -> AuthResult<bool> {
        self.0.enroll(user, hash, record).await
    }
    async fn start(&self, state: &OpaqueState) -> AuthResult<()> {
        if state.purpose == OpaquePurpose::RekeyGrant {
            return Err(AuthError::internal("rsauth.test.grant", "no grants"));
        }
        OpaqueRepository::start(self.0.as_ref(), state).await
    }
    async fn take(
        &self,
        hash: &TokenHash,
        purpose: OpaquePurpose,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<OpaqueState>> {
        self.0.take(hash, purpose, at).await
    }
    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        OpaqueRepository::purge(self.0.as_ref(), before).await
    }
}

#[tokio::test]
async fn the_previous_setup_must_be_readable_and_differ() {
    let fakes = Fakes::new();
    // The same server key (the fake's key is the setup's first 32 bytes).
    let mut same = vec![5; 128];
    same[100] = 9;
    let config = AuthConfig::builder()
        .opaque_setup(Fakes::SETUP)
        .opaque_previous(format!("{}:{}", FakeOpaque::SUITE, base64::encode(&same)))
        .build()
        .expect("differs as text");
    let error = AuthService::new(fakes.ports(), config)
        .await
        .err()
        .expect("refused");
    assert!(
        matches!(&error, AuthError::Internal { key, .. } if key.starts_with("rsauth.opaque.setup-repeated")),
        "{error:?}"
    );
}

/// Setups name their suite (ADR-018): the server refuses at startup a current or previous
/// setup of a suite it does not run.
#[tokio::test]
async fn setups_of_another_suite_are_refused_at_startup() {
    let fakes = Fakes::new();
    let other = format!("opaque-v1:{}", base64::encode(&[7; 128]));
    for (config, variable) in [
        (
            AuthConfig::builder().opaque_setup(&other),
            "AUTH_OPAQUE_SETUP",
        ),
        (
            AuthConfig::builder()
                .opaque_setup(Fakes::SETUP)
                .opaque_previous(&other),
            "AUTH_OPAQUE_SETUP_PREVIOUS",
        ),
    ] {
        let config = config.build().expect("valid as text");
        let error = AuthService::new(fakes.ports(), config)
            .await
            .err()
            .expect("refused");
        assert!(
            matches!(&error, AuthError::Internal { key, .. } if *key == format!("rsauth.opaque.suite-mismatch {variable}")),
            "{error:?}"
        );
    }
}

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

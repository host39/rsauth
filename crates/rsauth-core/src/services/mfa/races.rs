//! The second step racing a change to the account: a password change, a reset, or a disabled
//! account that lands after the second step checked the sign-in but before its session is
//! stored. The change revokes the account's sessions before the new one exists, so the second
//! step must withdraw it itself, as `OpaqueService::login_finish` does for one-step sign-in.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};

use crate::config::{AuthConfig, MfaConfig, WebAuthnConfig};
use crate::entities::{NewRecord, Session, User, UserPatch};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    Clock, MfaRepository, OpaqueRepository, Ports, SessionRepository, UserRepository,
};
use crate::services::fixture::{Harness, PASSWORD, SETUP, client};
use crate::services::mfa::MfaService;
use crate::services::{AdminService, AuthService, SignIn};
use crate::testing::{FakeClock, FakeKeys, FakeOpaque, Fakes, MemoryStore};
use crate::totp;
use crate::values::{Role, SessionId, TokenHash, UserId};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// What lands between the second step's last check and the insert of its session.
#[derive(Clone, Copy)]
enum Change {
    /// The password is replaced (a change on another device, or an administrator's reset).
    Password,
    /// The account is disabled by an administrator.
    Disable,
}

/// The fake session store, but the next insert of an armed account's session first applies a
/// change to that account, with the revocations the real change makes.
struct Racing {
    store: Arc<MemoryStore>,
    clock: Arc<FakeClock>,
    armed: Mutex<Option<(UserId, Change)>>,
}

impl Racing {
    fn arm(&self, user: UserId, change: Change) {
        *self.armed.lock().expect("unpoisoned") = Some((user, change));
    }

    /// Whether the armed change has not landed yet.
    fn armed(&self) -> bool {
        self.armed.lock().expect("unpoisoned").is_some()
    }

    async fn apply(&self, user: UserId, change: Change) {
        self.clock.advance(TimeDelta::seconds(1));
        let now = self.clock.now();
        match change {
            Change::Password => {
                let record = NewRecord {
                    suite: FakeOpaque::SUITE.to_owned(),
                    server_key: "replaced".to_owned(),
                    identifier: b"replaced".to_vec(),
                    record: FakeOpaque::upload("a replaced password"),
                    at: now,
                };
                OpaqueRepository::save(self.store.as_ref(), user, record)
                    .await
                    .expect("replaced");
            }
            Change::Disable => {
                let patch = UserPatch {
                    disabled: Some(true),
                    ..UserPatch::default()
                };
                UserRepository::update(self.store.as_ref(), user, &patch, now)
                    .await
                    .expect("disabled");
            }
        }
        // What the change revokes: every session and open challenge of the account (none of
        // them is the second step's session, which is not stored yet).
        SessionRepository::delete_all(self.store.as_ref(), user, None)
            .await
            .expect("revoked");
        self.store.revoke_challenges(user).await.expect("revoked");
    }
}

#[async_trait]
impl SessionRepository for Racing {
    async fn insert(&self, session: &Session) -> AuthResult<()> {
        let armed = self
            .armed
            .lock()
            .expect("unpoisoned")
            .take_if(|(user, _)| *user == session.user_id);
        if let Some((user, change)) = armed {
            self.apply(user, change).await;
        }
        self.store.insert(session).await
    }

    async fn find(&self, hash: &TokenHash) -> AuthResult<Option<(Session, User)>> {
        SessionRepository::find(self.store.as_ref(), hash).await
    }

    async fn touch(
        &self,
        id: SessionId,
        last_used_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> AuthResult<()> {
        self.store.touch(id, last_used_at, expires_at).await
    }

    async fn list(&self, user: UserId) -> AuthResult<Vec<Session>> {
        SessionRepository::list(self.store.as_ref(), user).await
    }

    async fn delete(&self, user: UserId, id: SessionId) -> AuthResult<bool> {
        SessionRepository::delete(self.store.as_ref(), user, id).await
    }

    async fn delete_all(&self, user: UserId, except: Option<SessionId>) -> AuthResult<u64> {
        SessionRepository::delete_all(self.store.as_ref(), user, except).await
    }

    async fn purge_expired(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        self.store.purge_expired(before).await
    }
}

/// The services over the fakes with the racing session store; managers must enroll.
async fn setup(keys: bool) -> (Harness, Arc<MfaService>, Arc<Racing>) {
    let mut settings = MfaConfig::builder(KEY).required_roles(vec![Role::Manager]);
    if keys {
        let relying_party =
            WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
                .build()
                .expect("valid relying party");
        settings = settings.webauthn(relying_party);
    }
    let config = AuthConfig::builder()
        .mfa(settings.build().expect("valid settings"))
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .build()
        .expect("valid config");
    let fakes = Fakes::new();
    let racing = Arc::new(Racing {
        store: fakes.store.clone(),
        clock: fakes.clock.clone(),
        armed: Mutex::new(None),
    });
    let ports = Ports {
        sessions: racing.clone(),
        ..fakes.ports()
    };
    let admin = AdminService::new(ports.clone(), &config);
    let auth = AuthService::new(ports, config).await.expect("starts");
    let opaque = auth.opaque().expect("password sign-in").clone();
    let mfa = auth.mfa().expect("two-factor on").clone();
    let harness = Harness {
        fakes,
        auth,
        opaque,
        admin,
    };
    (harness, mfa, racing)
}

async fn sign_in(harness: &Harness, username: &str) -> SignIn {
    harness
        .sign_in(username, PASSWORD)
        .await
        .expect("correct password")
}

/// RFC 4648 base32 without padding, as `begin` and `enroll` return it.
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

/// The current authenticator code.
fn code(harness: &Harness, secret: &[u8]) -> String {
    let step = totp::step(harness.fakes.clock.now());
    totp::format(totp::code(harness.fakes.tokens.as_ref(), secret, step))
}

/// The account's stored sessions.
fn sessions(harness: &Harness, user: UserId) -> usize {
    harness
        .fakes
        .store
        .all_sessions()
        .into_iter()
        .filter(|session| session.user_id == user)
        .count()
}

/// `alice`, a plain user with a confirmed authenticator, and a second-step challenge of hers.
async fn alice(harness: &Harness, mfa: &MfaService) -> (UserId, Vec<u8>, String) {
    let root = harness.root().await;
    let alice = harness.create(&root, "alice", Role::User).await;
    let signed = harness.login("alice", PASSWORD).await.expect("signs in");
    let principal = harness.principal(&signed).await;
    let setup = mfa.begin(&principal).await.expect("begins");
    let secret = decode(&setup.secret);
    mfa.confirm(&principal, &code(harness, &secret), &client())
        .await
        .expect("confirms");
    harness.fakes.clock.advance(TimeDelta::seconds(30));
    let SignIn::MfaRequired(step) = sign_in(harness, "alice").await else {
        panic!("second step");
    };
    (alice.id, secret, step.challenge.expose().to_owned())
}

/// `mgr`, a manager without a factor, an enrollment challenge of theirs, and the secret it
/// enrolls.
async fn manager(harness: &Harness, mfa: &MfaService) -> (UserId, String, Vec<u8>) {
    let root = harness.root().await;
    let mgr = harness.create(&root, "mgr", Role::Manager).await;
    let SignIn::EnrollmentRequired(step) = sign_in(harness, "mgr").await else {
        panic!("enrollment step");
    };
    let token = step.challenge.expose().to_owned();
    let setup = mfa.enroll(&token, &client()).await.expect("secret");
    (mgr.id, token, decode(&setup.secret))
}

#[tokio::test]
async fn verify_withdraws_the_session_of_a_password_changed_before_it_was_stored() {
    let (harness, mfa, racing) = setup(false).await;
    let (alice, secret, token) = alice(&harness, &mfa).await;
    racing.arm(alice, Change::Password);
    let raced = mfa
        .verify(&token, &code(&harness, &secret), &client())
        .await;
    assert!(!racing.armed(), "the change landed before the insert");
    assert!(matches!(raced, Err(AuthError::InvalidCode)), "{raced:?}");
    assert_eq!(sessions(&harness, alice), 0, "no session survives");
}

#[tokio::test]
async fn verify_withdraws_the_session_of_an_account_disabled_before_it_was_stored() {
    let (harness, mfa, racing) = setup(false).await;
    let (alice, secret, token) = alice(&harness, &mfa).await;
    racing.arm(alice, Change::Disable);
    let raced = mfa
        .verify(&token, &code(&harness, &secret), &client())
        .await;
    assert!(!racing.armed(), "the change landed before the insert");
    assert!(
        matches!(raced, Err(AuthError::Forbidden { .. })),
        "{raced:?}"
    );
    assert_eq!(sessions(&harness, alice), 0, "no session survives");
}

#[tokio::test]
async fn verify_without_a_change_keeps_its_session() {
    let (harness, mfa, _) = setup(false).await;
    let (alice, secret, token) = alice(&harness, &mfa).await;
    let signed = mfa
        .verify(&token, &code(&harness, &secret), &client())
        .await
        .expect("second step");
    assert!(harness.verifies(&signed).await);
    assert!(sessions(&harness, alice) >= 1);
}

#[tokio::test]
async fn finish_withdraws_the_session_of_a_password_changed_before_it_was_stored() {
    let (harness, mfa, racing) = setup(false).await;
    let (mgr, token, secret) = manager(&harness, &mfa).await;
    racing.arm(mgr, Change::Password);
    let raced = mfa
        .finish(&token, &code(&harness, &secret), &client())
        .await;
    assert!(!racing.armed(), "the change landed before the insert");
    assert!(matches!(raced, Err(AuthError::InvalidCode)), "{raced:?}");
    assert_eq!(sessions(&harness, mgr), 0, "no session survives");
}

#[tokio::test]
async fn finish_withdraws_the_session_of_an_account_disabled_before_it_was_stored() {
    let (harness, mfa, racing) = setup(false).await;
    let (mgr, token, secret) = manager(&harness, &mfa).await;
    racing.arm(mgr, Change::Disable);
    let raced = mfa
        .finish(&token, &code(&harness, &secret), &client())
        .await;
    assert!(!racing.armed(), "the change landed before the insert");
    assert!(
        matches!(raced, Err(AuthError::Forbidden { .. })),
        "{raced:?}"
    );
    assert_eq!(sessions(&harness, mgr), 0, "no session survives");
}

#[tokio::test]
async fn key_enrollment_withdraws_the_session_of_a_password_changed_before_it_was_stored() {
    let (harness, mfa, racing) = setup(true).await;
    let root = harness.root().await;
    let mgr = harness.create(&root, "mgr", Role::Manager).await;
    let SignIn::EnrollmentRequired(step) = sign_in(&harness, "mgr").await else {
        panic!("enrollment step");
    };
    let token = step.challenge.expose().to_owned();
    let options = mfa
        .enroll_options(&token, &client())
        .await
        .expect("options");
    let attestation = FakeKeys::attestation(b"id-blue", b"public-blue", &options.challenge);
    racing.arm(mgr.id, Change::Password);
    let raced = mfa.enroll_key(&token, &attestation, None, &client()).await;
    assert!(!racing.armed(), "the change landed before the insert");
    assert!(matches!(raced, Err(AuthError::InvalidCode)), "{raced:?}");
    assert_eq!(sessions(&harness, mgr.id), 0, "no session survives");
}

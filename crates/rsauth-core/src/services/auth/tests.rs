//! `AuthService` rules: only the enabled sign-in methods are built, each bearer token reaches
//! only the method that issues its kind, and the code of a method that is off never runs (its
//! ports are sealed here: any call to them fails the test).

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::config::{AuthConfig, EmailAccounts, EmailConfig, MicrosoftConfig, OidcConfig};
use crate::entities::{
    Challenge, ChallengeKey, Identity, IdentityKey, NewUser, Principal, Purpose, Session, User,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    EmailRepository, IdentityRepository, IdentityVerifier, KeyedHasher, Mail, Mailer,
    PasswordHasher, Ports, ReplayRepository, SessionRepository,
};
use crate::services::fixture::{PASSWORD, SETUP, client, registration};
use crate::services::{AdminService, AuthService, NewAccount, SignedIn, UserChanges};
use crate::testing::{FAKE_ISSUER, FAKE_TENANT, FakeVerifier, Fakes};
use crate::values::{AuthMethod, Email, Password, Role, SessionId, TokenHash, UserId, Username};

const CLIENT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

/// Ports of a sign-in method that must stay untouched: every call panics.
struct Sealed(&'static str);

impl Sealed {
    fn touched(&self) -> ! {
        panic!(
            "the {} port of a disabled sign-in method was called",
            self.0
        )
    }
}

#[async_trait]
impl PasswordHasher for Sealed {
    async fn hash(&self, _password: &Password) -> AuthResult<String> {
        self.touched()
    }

    async fn verify(&self, _password: &Password, _hash: &str) -> AuthResult<bool> {
        self.touched()
    }
}

#[async_trait]
impl IdentityVerifier for Sealed {
    async fn verify(&self, _token: &str, _now: DateTime<Utc>) -> AuthResult<Identity> {
        self.touched()
    }
}

#[async_trait]
impl IdentityRepository for Sealed {
    async fn find(&self, _key: &IdentityKey) -> AuthResult<Option<User>> {
        self.touched()
    }

    async fn link(
        &self,
        _key: &IdentityKey,
        _user: NewUser,
        _pending: bool,
    ) -> AuthResult<(User, bool)> {
        self.touched()
    }

    async fn claim(&self, _user: UserId, _at: DateTime<Utc>) -> AuthResult<User> {
        self.touched()
    }
}

#[async_trait]
impl SessionRepository for Sealed {
    async fn insert(&self, _session: &Session) -> AuthResult<()> {
        self.touched()
    }

    async fn find(&self, _hash: &TokenHash) -> AuthResult<Option<(Session, User)>> {
        self.touched()
    }

    async fn touch(
        &self,
        _id: SessionId,
        _last_used_at: DateTime<Utc>,
        _expires_at: DateTime<Utc>,
    ) -> AuthResult<()> {
        self.touched()
    }

    async fn list(&self, _user: UserId) -> AuthResult<Vec<Session>> {
        self.touched()
    }

    async fn delete(&self, _user: UserId, _id: SessionId) -> AuthResult<bool> {
        self.touched()
    }

    async fn delete_all(&self, _user: UserId, _except: Option<SessionId>) -> AuthResult<u64> {
        self.touched()
    }

    async fn purge_expired(&self, _before: DateTime<Utc>) -> AuthResult<u64> {
        self.touched()
    }
}

#[async_trait]
impl EmailRepository for Sealed {
    async fn account(&self, _email: &Email) -> AuthResult<Option<User>> {
        self.touched()
    }

    async fn issue(
        &self,
        _challenge: &Challenge,
        _since: DateTime<Utc>,
        _limit: u32,
    ) -> AuthResult<bool> {
        self.touched()
    }

    async fn redeem(
        &self,
        _key: &ChallengeKey,
        _code_hashes: &[TokenHash],
        _at: DateTime<Utc>,
        _max_attempts: u32,
    ) -> AuthResult<Option<Challenge>> {
        self.touched()
    }

    async fn redeem_link(
        &self,
        _purpose: Purpose,
        _token_hashes: &[TokenHash],
        _at: DateTime<Utc>,
        _max_attempts: u32,
    ) -> AuthResult<Option<Challenge>> {
        self.touched()
    }

    async fn enroll(
        &self,
        _user: NewUser,
        _email: &Email,
        _pending: bool,
    ) -> AuthResult<(User, bool)> {
        self.touched()
    }

    async fn verify(&self, _user: UserId, _email: &Email, _at: DateTime<Utc>) -> AuthResult<User> {
        self.touched()
    }

    async fn promote(&self, _user: UserId, _at: DateTime<Utc>) -> AuthResult<User> {
        self.touched()
    }

    async fn purge(&self, _before: DateTime<Utc>) -> AuthResult<u64> {
        self.touched()
    }
}

#[async_trait]
impl Mailer for Sealed {
    async fn send(&self, _mail: &Mail) -> AuthResult<()> {
        self.touched()
    }
}

impl KeyedHasher for Sealed {
    fn hash(&self, _key: &[u8], _message: &str) -> TokenHash {
        self.touched()
    }
}

#[async_trait]
impl ReplayRepository for Sealed {
    async fn take(
        &self,
        _hash: &TokenHash,
        _until: DateTime<Utc>,
        _now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        self.touched()
    }

    async fn release(&self, _hash: &TokenHash) -> AuthResult<()> {
        self.touched()
    }

    async fn purge(&self, _before: DateTime<Utc>) -> AuthResult<u64> {
        self.touched()
    }
}

fn microsoft() -> MicrosoftConfig {
    MicrosoftConfig::builder(FAKE_TENANT, CLIENT)
        .build()
        .expect("valid")
}

fn oidc() -> OidcConfig {
    OidcConfig::builder(FAKE_ISSUER, "my-app")
        .build()
        .expect("valid")
}

const NONCE: &str = "nonce-for-tests";

fn email() -> EmailConfig {
    EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .new_accounts(EmailAccounts::Open)
        .build()
        .expect("valid")
}

fn config(methods: &[AuthMethod]) -> AuthConfig {
    AuthConfig::builder()
        .methods(methods.to_vec())
        .microsoft(microsoft())
        .oidc(oidc())
        .email(email())
        .setup_token(SETUP)
        .build()
        .expect("valid config")
}

/// Fakes for Microsoft sign-in; the password and session ports (hasher, sessions) and the
/// OpenID Connect verifier are sealed.
fn microsoft_only(fakes: &Fakes) -> Ports {
    Ports {
        hasher: Arc::new(Sealed("password hasher")),
        sessions: Arc::new(Sealed("session")),
        ..fakes.ports()
    }
    .oidc(Arc::new(Sealed("OpenID Connect verifier")))
    .replays(Arc::new(Sealed("ID token record")))
    .emails(Arc::new(Sealed("email storage")))
    .mailer(Arc::new(Sealed("mailer")))
    .keyed(Arc::new(Sealed("email hash")))
}

/// Fakes for password sign-in; the Microsoft and OpenID Connect ports are sealed.
fn password_only(fakes: &Fakes) -> Ports {
    fakes
        .ports()
        .microsoft(Arc::new(Sealed("Microsoft verifier")))
        .oidc(Arc::new(Sealed("OpenID Connect verifier")))
        .identities(Arc::new(Sealed("identity")))
        .replays(Arc::new(Sealed("ID token record")))
        .emails(Arc::new(Sealed("email storage")))
        .mailer(Arc::new(Sealed("mailer")))
        .keyed(Arc::new(Sealed("email hash")))
}

/// Fakes for OpenID Connect sign-in; the password hasher and the Microsoft verifier are sealed.
fn oidc_only(fakes: &Fakes) -> Ports {
    Ports {
        hasher: Arc::new(Sealed("password hasher")),
        ..fakes.ports()
    }
    .microsoft(Arc::new(Sealed("Microsoft verifier")))
    .emails(Arc::new(Sealed("email storage")))
    .mailer(Arc::new(Sealed("mailer")))
    .keyed(Arc::new(Sealed("email hash")))
}

/// Fakes for email sign-in; the password hasher, both verifiers, and the identity storage are
/// sealed.
fn email_only(fakes: &Fakes) -> Ports {
    Ports {
        hasher: Arc::new(Sealed("password hasher")),
        ..fakes.ports()
    }
    .microsoft(Arc::new(Sealed("Microsoft verifier")))
    .oidc(Arc::new(Sealed("OpenID Connect verifier")))
    .identities(Arc::new(Sealed("identity")))
    .replays(Arc::new(Sealed("ID token record")))
}

/// Signs in by email through `auth` with the mail the fake mailer kept.
async fn email_sign_in(auth: &AuthService, fakes: &Fakes, address: &str) -> SignedIn {
    let email = auth.email().expect("email").clone();
    email
        .start(address, &client())
        .expect("started")
        .send()
        .await
        .expect("delivered");
    let mail = fakes.mailer.last(address).expect("mailed");
    email
        .verify_code(address, mail.code(), &client())
        .await
        .expect("signed in")
}

fn alice() -> Identity {
    FakeVerifier::identity(
        "oid-alice",
        Some("alice@example.com"),
        Some("Alice Example"),
    )
}

#[tokio::test]
async fn builds_only_the_enabled_methods() {
    let fakes = Fakes::new();
    let both = AuthService::new(
        fakes.ports(),
        config(&[AuthMethod::Password, AuthMethod::Microsoft]),
    )
    .await
    .expect("starts");
    assert!(both.password().is_some() && both.microsoft().is_some());
    let password = AuthService::new(password_only(&fakes), config(&[AuthMethod::Password]))
        .await
        .expect("starts");
    assert!(password.password().is_some() && password.microsoft().is_none());
    let microsoft = AuthService::new(microsoft_only(&fakes), config(&[AuthMethod::Microsoft]))
        .await
        .expect("starts without hashing anything");
    assert!(microsoft.password().is_none() && microsoft.microsoft().is_some());
    assert!(microsoft.oidc().is_none() && microsoft.session_service().is_none());
    let oidc = AuthService::new(oidc_only(&fakes), config(&[AuthMethod::Oidc]))
        .await
        .expect("starts without hashing anything");
    assert!(oidc.password().is_none() && oidc.microsoft().is_none());
    assert!(oidc.oidc().is_some() && oidc.session_service().is_some());
    assert!(password.oidc().is_none() && password.session_service().is_some());
}

#[tokio::test]
async fn oidc_sign_in_needs_its_ports() {
    let fakes = Fakes::new();
    let ports = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.hasher.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .identities(fakes.store.clone());
    let error = AuthService::new(ports, config(&[AuthMethod::Oidc]))
        .await
        .err()
        .expect("missing verifier");
    assert!(
        matches!(&error, AuthError::Internal { key, .. } if key == "rsauth.oidc.ports-missing"),
        "{error:?}"
    );
}

#[tokio::test]
async fn with_oidc_only_password_and_microsoft_code_never_runs() {
    let fakes = Fakes::new();
    fakes.oidc.accept(
        "id.alice",
        FakeVerifier::openid("sub-alice", Some("alice"), None, NONCE),
    );
    let config = config(&[AuthMethod::Oidc]);
    let auth = AuthService::new(oidc_only(&fakes), config.clone())
        .await
        .expect("starts");
    let admin = AdminService::new(oidc_only(&fakes), &config);
    // Web tokens are refused before they are read (the sealed Microsoft verifier would panic).
    for token in ["jwt.alice", "id.alice", "a.b.c"] {
        let error = auth.verify(token).await.expect_err("refused");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    let signed = auth
        .oidc()
        .expect("oidc")
        .sign_in("id.alice", NONCE, &client())
        .await
        .expect("signed in");
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Oidc);
    let root = auth
        .oidc()
        .expect("oidc")
        .setup(&principal, Some(SETUP))
        .await
        .expect("first administrator");
    let actor = auth.verify(signed.token.expose()).await.expect("approved");
    assert_eq!(actor.role, Role::Administrator);
    // The password operations of administration fail before hashing.
    let account = NewAccount::new("bob", "Bob", PASSWORD.to_owned(), Role::User).expect("valid");
    let error = admin.create(&actor, account).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    let error = admin.unlock(&actor, root.id).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    // Administrative changes still revoke the account's sessions.
    admin
        .update(
            &actor,
            root.id,
            UserChanges::new()
                .display_name(crate::values::DisplayName::new("Root").expect("valid")),
        )
        .await
        .expect("renamed");
    assert!(auth.verify(signed.token.expose()).await.is_err(), "revoked");
    auth.purge().await.expect("purged");
    assert_eq!(fakes.hasher.hashes(), 0);
}

#[tokio::test]
async fn email_sign_in_needs_its_ports() {
    let fakes = Fakes::new();
    let ports = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.hasher.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .emails(fakes.store.clone());
    let error = AuthService::new(ports, config(&[AuthMethod::Email]))
        .await
        .err()
        .expect("missing mailer");
    assert!(
        matches!(&error, AuthError::Internal { key, .. } if key == "rsauth.email.ports-missing"),
        "{error:?}"
    );
}

#[tokio::test]
async fn with_email_only_other_methods_never_run() {
    let fakes = Fakes::new();
    let config = config(&[AuthMethod::Email]);
    let auth = AuthService::new(email_only(&fakes), config.clone())
        .await
        .expect("starts without hashing anything");
    assert!(auth.email().is_some() && auth.session_service().is_some());
    assert!(auth.password().is_none() && auth.microsoft().is_none() && auth.oidc().is_none());
    let admin = AdminService::new(email_only(&fakes), &config);
    for token in ["jwt.alice", "a.b.c"] {
        let error = auth.verify(token).await.expect_err("refused");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    let signed = email_sign_in(&auth, &fakes, "alice@example.com").await;
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Email);
    let root = auth
        .email()
        .expect("email")
        .setup(&principal, Some(SETUP))
        .await
        .expect("first administrator");
    let actor = auth.verify(signed.token.expose()).await.expect("approved");
    assert_eq!(actor.role, Role::Administrator);
    let account = NewAccount::new("bob", "Bob", PASSWORD.to_owned(), Role::User).expect("valid");
    let error = admin.create(&actor, account).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    let error = admin.unlock(&actor, root.id).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    auth.purge().await.expect("purged");
    assert_eq!(fakes.hasher.hashes(), 0);
}

#[tokio::test]
async fn email_sessions_stop_verifying_when_email_is_off() {
    let fakes = Fakes::new();
    let both = AuthService::new(
        fakes.ports(),
        config(&[AuthMethod::Password, AuthMethod::Email]),
    )
    .await
    .expect("starts");
    let signed = email_sign_in(&both, &fakes, "alice@example.com").await;
    assert!(both.identify(signed.token.expose()).await.is_ok());
    let password = AuthService::new(password_only(&fakes), config(&[AuthMethod::Password]))
        .await
        .expect("starts");
    assert!(password.email().is_none());
    let error = password
        .identify(signed.token.expose())
        .await
        .expect_err("off");
    assert!(matches!(error, AuthError::Unauthorized));
    password
        .purge()
        .await
        .expect("purged without email storage");
}

#[tokio::test]
async fn sessions_of_a_disabled_method_stop_verifying() {
    let fakes = Fakes::new();
    fakes.oidc.accept(
        "id.alice",
        FakeVerifier::openid("sub-alice", Some("alice"), None, NONCE),
    );
    let both = AuthService::new(
        fakes.ports(),
        config(&[AuthMethod::Password, AuthMethod::Oidc]),
    )
    .await
    .expect("starts");
    let password = both
        .password()
        .expect("password")
        .register(registration("root"), Some(SETUP), &client())
        .await
        .expect("registered");
    let openid = both
        .oidc()
        .expect("oidc")
        .sign_in("id.alice", NONCE, &client())
        .await
        .expect("signed in");
    assert!(both.identify(password.token.expose()).await.is_ok());
    assert!(both.identify(openid.token.expose()).await.is_ok());
    // The same database, with only one of the methods on.
    let oidc = AuthService::new(oidc_only(&fakes), config(&[AuthMethod::Oidc]))
        .await
        .expect("starts");
    assert!(oidc.identify(openid.token.expose()).await.is_ok());
    let error = oidc
        .identify(password.token.expose())
        .await
        .expect_err("off");
    assert!(matches!(error, AuthError::Unauthorized));
    let password_only = AuthService::new(password_only(&fakes), config(&[AuthMethod::Password]))
        .await
        .expect("starts");
    assert!(
        password_only
            .identify(password.token.expose())
            .await
            .is_ok()
    );
    let error = password_only
        .identify(openid.token.expose())
        .await
        .expect_err("off");
    assert!(matches!(error, AuthError::Unauthorized));
}

#[tokio::test]
async fn microsoft_sign_in_needs_its_ports() {
    let fakes = Fakes::new();
    let ports = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.hasher.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    );
    let error = AuthService::new(ports, config(&[AuthMethod::Microsoft]))
        .await
        .err()
        .expect("missing ports");
    assert!(
        matches!(&error, AuthError::Internal { key, .. } if key == "rsauth.microsoft.ports-missing"),
        "{error:?}"
    );
}

#[tokio::test]
async fn with_password_only_web_tokens_are_refused_unread() {
    let fakes = Fakes::new();
    let auth = AuthService::new(password_only(&fakes), config(&[AuthMethod::Password]))
        .await
        .expect("starts");
    for token in ["jwt.alice", "a.b.c", "."] {
        let error = auth.verify(token).await.expect_err("refused");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    // Session tokens still work.
    let signed = auth
        .password()
        .expect("password")
        .register(registration("root"), Some(SETUP), &client())
        .await
        .expect("registered");
    let principal = auth.verify(signed.token.expose()).await.expect("verified");
    assert_eq!(principal.method, AuthMethod::Password);
    assert_eq!(principal.session_id, Some(signed.session.id));
}

#[tokio::test]
async fn with_microsoft_only_password_code_never_runs() {
    let fakes = Fakes::new();
    fakes.verifier.accept("jwt.alice", alice());
    let config = config(&[AuthMethod::Microsoft]);
    let auth = AuthService::new(microsoft_only(&fakes), config.clone())
        .await
        .expect("starts");
    let admin = AdminService::new(microsoft_only(&fakes), &config);
    // Session tokens are refused before any lookup (the sealed session port would panic).
    for token in ["token-1", "anything-without-a-dot"] {
        let error = auth.verify(token).await.expect_err("refused");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    let principal = auth.identify("jwt.alice").await.expect("verified");
    assert_eq!(principal.method, AuthMethod::Microsoft);
    assert_eq!(principal.session_id, None);
    // The password operations of administration fail before hashing.
    let root = auth
        .microsoft()
        .expect("microsoft")
        .setup(&principal, Some(SETUP))
        .await
        .expect("first administrator");
    let actor = Principal::external(
        root.id,
        root.username,
        Role::Administrator,
        AuthMethod::Microsoft,
    );
    let account = NewAccount::new("bob", "Bob", PASSWORD.to_owned(), Role::User).expect("valid");
    let error = admin.create(&actor, account).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    let reset = Password::new("a brand new password".to_owned()).expect("valid");
    let error = admin
        .update(&actor, root.id, UserChanges::new().password(reset))
        .await
        .expect_err("disabled");
    assert!(matches!(&error, AuthError::Validation { field, .. } if field == "password"));
    let error = admin.unlock(&actor, root.id).await.expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
    // Changes that belong to no method still work.
    let renamed = admin
        .update(
            &actor,
            root.id,
            UserChanges::new()
                .display_name(crate::values::DisplayName::new("Root").expect("valid")),
        )
        .await
        .expect("renamed");
    assert_eq!(renamed.display_name.as_str(), "Root");
    assert_eq!(auth.purge().await.expect("nothing to purge"), 0);
    assert_eq!(fakes.hasher.hashes(), 0);
}

#[tokio::test]
#[allow(deprecated)]
async fn deprecated_password_calls_fail_while_password_is_off() {
    let fakes = Fakes::new();
    let auth = AuthService::new(microsoft_only(&fakes), config(&[AuthMethod::Microsoft]))
        .await
        .expect("starts");
    let error = auth
        .login("alice", PASSWORD.to_owned(), &client())
        .await
        .expect_err("disabled");
    assert!(matches!(
        error,
        AuthError::MethodDisabled { method: "password" }
    ));
    let error = auth
        .register(registration("root"), Some(SETUP), &client())
        .await
        .expect_err("disabled");
    assert_eq!(error.code(), "METHOD_DISABLED");
}

#[tokio::test]
async fn each_token_kind_reaches_its_own_method_when_both_are_on() {
    let fakes = Fakes::new();
    fakes.verifier.accept("jwt.alice", alice());
    let auth = AuthService::new(
        fakes.ports(),
        config(&[AuthMethod::Password, AuthMethod::Microsoft]),
    )
    .await
    .expect("starts");
    let signed = auth
        .password()
        .expect("password")
        .register(registration("root"), Some(SETUP), &client())
        .await
        .expect("registered");
    assert_eq!(
        auth.verify(signed.token.expose())
            .await
            .expect("session")
            .method,
        AuthMethod::Password
    );
    assert_eq!(fakes.verifier.calls(), 0);
    assert_eq!(
        auth.identify("jwt.alice").await.expect("token").method,
        AuthMethod::Microsoft
    );
    assert_eq!(fakes.verifier.calls(), 1);
    // A session token that happens to be unknown never reaches the verifier.
    assert!(auth.verify("token-404").await.is_err());
    assert_eq!(fakes.verifier.calls(), 1);
    assert!(auth.verify("").await.is_err());
}

#[tokio::test]
async fn setup_status_reports_the_methods_and_active_administrators() {
    let fakes = Fakes::new();
    fakes.verifier.accept("jwt.alice", alice());
    let auth = AuthService::new(
        fakes.ports(),
        AuthConfig::builder()
            .methods(vec![AuthMethod::Microsoft])
            .microsoft(microsoft())
            .registration_open(true)
            .setup_token(SETUP)
            .build()
            .expect("valid"),
    )
    .await
    .expect("starts");
    let status = auth.setup_status().await.expect("status");
    assert!(status.needs_setup);
    assert!(
        !status.registration_open,
        "password sign-ups need password sign-in"
    );
    assert_eq!(status.methods, [AuthMethod::Microsoft]);
    // A pending account is no administrator: setup stays open.
    let principal = auth.identify("jwt.alice").await.expect("verified");
    assert!(principal.pending);
    assert!(auth.setup_status().await.expect("status").needs_setup);
    auth.microsoft()
        .expect("microsoft")
        .setup(&principal, Some(SETUP))
        .await
        .expect("claimed");
    assert!(!auth.setup_status().await.expect("status").needs_setup);
}

#[tokio::test]
async fn the_application_approves_pending_accounts() {
    let fakes = Fakes::new();
    fakes.verifier.accept("jwt.alice", alice());
    let auth = AuthService::new(fakes.ports(), config(&[AuthMethod::Microsoft]))
        .await
        .expect("starts");
    let pending = auth.identify("jwt.alice").await.expect("verified");
    assert!(pending.pending);
    // `verify` is for callers that may use the application: pending ones fail.
    let error = auth.verify("jwt.alice").await.expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending), "{error:?}");
    let user = auth.approve(pending.user_id).await.expect("approved");
    assert!(!user.is_pending());
    assert!(auth.verify("jwt.alice").await.is_ok());
    assert!(!auth.identify("jwt.alice").await.expect("verified").pending);
    // Approving again changes nothing; a missing account is not found.
    assert!(
        !auth
            .approve(pending.user_id)
            .await
            .expect("approved")
            .is_pending()
    );
    let error = auth.approve(UserId::generate()).await.expect_err("missing");
    assert_eq!(error.code(), "ENTITY_NOT_FOUND");
    let me = auth.me(&pending).await.expect("found");
    assert_eq!(me.username, Username::new("alice").expect("valid"));
}

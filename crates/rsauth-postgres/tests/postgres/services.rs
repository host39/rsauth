//! Core's services on the Postgres repositories (with the in-memory OPAQUE server, tokens, and
//! clock from core's `testing` feature): the adapters must uphold the rules the services rely on.

use std::sync::Arc;

use chrono::TimeDelta;
use rsauth_core::testing::{FakeOpaque, Fakes};
use rsauth_core::{
    AdminService, AuthConfig, AuthError, AuthResult, AuthService, ClientInfo, Invitee,
    OpaqueServer, OpaqueService, Ports, Role, SignIn, SignedIn, UserChanges,
};
use rsauth_postgres::{SqlxOpaqueRepository, SqlxSessionRepository, SqlxUserRepository};
use sqlx::PgPool;

const SETUP_TOKEN: &str = "a-long-enough-setup-token";
const PASSWORD: &str = "correct horse battery staple";

/// The fake OPAQUE server under the one suite the schema accepts.
struct Suited(Arc<FakeOpaque>);

impl OpaqueServer for Suited {
    fn suite(&self) -> &'static str {
        "opaque-v1"
    }

    fn public_key(&self, setup: &[u8]) -> AuthResult<Vec<u8>> {
        self.0.public_key(setup)
    }

    fn register(
        &self,
        setup: &[u8],
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<Vec<u8>>> {
        self.0.register(setup, request, identifier)
    }

    fn record(&self, upload: &[u8]) -> Option<Vec<u8>> {
        self.0.record(upload)
    }

    fn start(
        &self,
        setup: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>> {
        self.0.start(setup, record, request, identifier)
    }

    fn finish(&self, state: &[u8], finalization: &[u8]) -> bool {
        self.0.finish(state, finalization)
    }
}

fn ports(pool: &PgPool, fakes: &Fakes) -> Ports {
    Ports::new(
        Arc::new(SqlxUserRepository::new(pool.clone())),
        Arc::new(SqlxSessionRepository::new(pool.clone())),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .opaque_records(Arc::new(SqlxOpaqueRepository::new(pool.clone())))
    .opaque(Arc::new(Suited(fakes.opaque.clone())))
}

/// The fake's setup under the suite `Suited` claims: a setup names its suite, and the server
/// refuses one of another suite.
fn setup() -> String {
    let (_, encoded) = Fakes::SETUP.split_once(':').expect("named");
    format!("opaque-v1:{encoded}")
}

async fn services(pool: &PgPool, fakes: &Fakes) -> (AuthService, AdminService) {
    let config = AuthConfig::builder()
        .setup_token(SETUP_TOKEN)
        .opaque_setup(setup())
        .lockout_threshold(3)
        .build()
        .expect("valid config");
    let ports = ports(pool, fakes);
    let auth = AuthService::new(ports.clone(), config)
        .await
        .expect("auth service");
    let admin = AdminService::new(ports, auth.config());
    (auth, admin)
}

fn client() -> ClientInfo {
    ClientInfo::new(
        Some("198.51.100.4".parse().expect("valid address")),
        "example-agent/1.0",
    )
}

fn opaque(auth: &AuthService) -> &OpaqueService {
    auth.opaque().expect("password sign-in")
}

/// Registers `username` with the setup token, in two round trips.
async fn register(auth: &AuthService, username: &str) -> SignedIn {
    let opaque = opaque(auth);
    let step = opaque
        .register_start(username, &FakeOpaque::request())
        .await
        .expect("started");
    opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(SETUP_TOKEN),
            &FakeOpaque::upload(PASSWORD),
            &client(),
        )
        .await
        .expect("registered")
}

/// Signs in with `password`, in two round trips.
async fn login(auth: &AuthService, username: &str, password: &str) -> AuthResult<SignedIn> {
    let opaque = opaque(auth);
    let step = opaque
        .login_start(username, &FakeOpaque::request(), &client())
        .await?;
    let signed = opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(password),
            &client(),
        )
        .await?;
    match signed.outcome {
        SignIn::Session(signed) => Ok(*signed),
        _ => Err(AuthError::MfaRequired),
    }
}

/// An account `actor` invites, which then enrolls [`PASSWORD`].
async fn create(
    auth: &AuthService,
    admin: &AdminService,
    actor: &rsauth_core::Principal,
    username: &str,
) -> rsauth_core::User {
    let invitee = Invitee::new(username, username, Role::User).expect("valid invitee");
    let enrollment = admin.invite(actor, invitee).await.expect("invited");
    let opaque = opaque(auth);
    let step = opaque
        .enroll_start(enrollment.token.expose(), &FakeOpaque::request())
        .await
        .expect("started");
    opaque
        .enroll_finish(step.token.expose(), &FakeOpaque::upload(PASSWORD))
        .await
        .expect("enrolled");
    enrollment.user
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn sets_up_signs_in_verifies_and_slides_sessions(pool: PgPool) {
    let fakes = Fakes::new();
    let (auth, _) = services(&pool, &fakes).await;
    assert!(auth.setup_status().await.expect("status").needs_setup);

    let first = register(&auth, "Alice").await;
    assert_eq!(first.user.role, Role::Administrator);
    assert!(!auth.setup_status().await.expect("status").needs_setup);

    let second = login(&auth, "alice", PASSWORD).await.expect("signed in");
    let principal = auth.verify(second.token.expose()).await.expect("verified");
    assert_eq!(
        (principal.user_id, principal.role),
        (first.user.id, Role::Administrator)
    );
    let sessions = auth.session_service().expect("session sign-in");
    assert_eq!(sessions.list(&principal).await.expect("listed").len(), 2);

    // Used again after the touch interval: the session slides forward in the database.
    fakes.clock.advance(TimeDelta::hours(2));
    auth.verify(second.token.expose()).await.expect("verified");
    let slid = sessions
        .list(&principal)
        .await
        .expect("listed")
        .into_iter()
        .find(|session| Some(session.id) == principal.session_id)
        .expect("current session");
    assert_eq!(
        slid.last_used_at,
        second.session.created_at + TimeDelta::hours(2)
    );
    assert!(slid.expires_at > second.session.expires_at);

    assert_eq!(
        sessions.revoke_others(&principal).await.expect("revoked"),
        1
    );
    let revoked = auth
        .verify(first.token.expose())
        .await
        .expect_err("revoked");
    assert!(matches!(revoked, AuthError::Unauthorized));
    sessions.logout(&principal).await.expect("signed out");
    let signed_out = auth
        .verify(second.token.expose())
        .await
        .expect_err("signed out");
    assert!(matches!(signed_out, AuthError::Unauthorized));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn locks_accounts_in_the_database_until_unlocked(pool: PgPool) {
    let fakes = Fakes::new();
    let (auth, admin) = services(&pool, &fakes).await;
    let signed_in = register(&auth, "admin").await;
    let actor = auth
        .verify(signed_in.token.expose())
        .await
        .expect("verified");
    let bob = create(&auth, &admin, &actor, "bob").await;

    for _ in 0..2 {
        let error = login(&auth, "bob", "wrong password")
            .await
            .expect_err("wrong password");
        assert!(matches!(error, AuthError::InvalidCredentials), "{error:?}");
    }
    let locked = login(&auth, "bob", "wrong password")
        .await
        .expect_err("third failure locks");
    assert!(
        matches!(locked, AuthError::AccountLocked { .. }),
        "{locked:?}"
    );
    let starts = fakes.opaque.starts();
    let refused = login(&auth, "bob", PASSWORD)
        .await
        .expect_err("locked even with the right password");
    assert!(matches!(refused, AuthError::AccountLocked { .. }));
    assert_eq!(fakes.opaque.starts(), starts, "no exchange while locked");

    admin.unlock(&actor, bob.id).await.expect("unlocked");
    let signed_in = login(&auth, "bob", PASSWORD)
        .await
        .expect("signed in after the unlock");

    // An administrator's change revokes the user's sessions; the guard keeps the last admin.
    let changes = UserChanges::new().role(Role::Manager);
    admin
        .update(&actor, bob.id, changes)
        .await
        .expect("changed");
    let revoked = auth
        .verify(signed_in.token.expose())
        .await
        .expect_err("revoked");
    assert!(matches!(revoked, AuthError::Unauthorized));
    let demote = UserChanges::new().role(Role::User);
    let error = admin
        .update(&actor, actor.user_id, demote)
        .await
        .expect_err("last administrator");
    assert!(matches!(error, AuthError::LastAdministrator));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn unknown_usernames_lock_like_accounts_across_instances(pool: PgPool) {
    let fakes = Fakes::new();
    // Two instances on one database, as in a deployment with several servers.
    let (first, admin) = services(&pool, &fakes).await;
    let (second, _) = services(&pool, &fakes).await;
    let signed_in = register(&first, "admin").await;
    let actor = first
        .verify(signed_in.token.expose())
        .await
        .expect("verified");
    create(&first, &admin, &actor, "bob").await;

    // The threshold is three: alternate instances for every attempt.
    for attempt in 1..=4 {
        let service = if attempt % 2 == 1 { &first } else { &second };
        let real = login(service, "bob", "wrong password")
            .await
            .expect_err("wrong password");
        let missing = login(service, "nobody", "wrong password")
            .await
            .expect_err("unknown");
        let expected = if attempt < 3 {
            "INVALID_CREDENTIALS"
        } else {
            "ACCOUNT_LOCKED"
        };
        assert_eq!(
            (real.code(), missing.code()),
            (expected, expected),
            "attempt {attempt}"
        );
        assert_eq!(real.retry_after_secs(), missing.retry_after_secs());
    }
}

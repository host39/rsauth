//! `SqlxIdentityRepository`, and the pending and active-administrator rules on `auth.users`:
//! links by provider ids, one account per identity under concurrency, first-run setup decided
//! once across sign-in methods, approval, and the cascade on delete.

use rsauth_core::Signups;
use std::sync::Arc;

use rsauth_core::testing::{FAKE_TENANT, FakeVerifier, Fakes};
use rsauth_core::{
    AuthConfig, AuthError, AuthMethod, AuthService, IdentityKey, IdentityRepository,
    MicrosoftConfig, OpaqueRepository, Ports, Provider, RegisterPolicy, Role, UserPatch,
    UserRepository,
};
use rsauth_postgres::{
    SqlxIdentityRepository, SqlxOpaqueRepository, SqlxReplayRepository, SqlxSessionRepository,
    SqlxUserRepository,
};
use sqlx::PgPool;
use tokio::task::JoinSet;

use crate::support::{at, create, new_user, record};

fn key(subject: &str) -> IdentityKey {
    IdentityKey {
        provider: Provider::Microsoft,
        tenant: FAKE_TENANT.to_owned(),
        subject: subject.to_owned(),
    }
}

fn repositories(pool: &PgPool) -> (SqlxUserRepository, SqlxIdentityRepository) {
    (
        SqlxUserRepository::new(pool.clone()),
        SqlxIdentityRepository::new(pool.clone()),
    )
}

const APPROVE: UserPatch = UserPatch {
    display_name: None,
    role: None,
    disabled: None,
    approve: true,
};

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn links_a_pending_account_once(pool: PgPool) {
    let (users, identities) = repositories(&pool);
    let (created, new) = identities
        .link(&key("oid-jane"), new_user("jane", Role::User), true)
        .await
        .expect("linked");
    assert!(new);
    assert_eq!(created.pending_since, Some(at(0)));
    let found = identities
        .find(&key("oid-jane"))
        .await
        .expect("read")
        .expect("linked");
    assert_eq!(found, created);
    assert!(
        identities
            .find(&key("oid-other"))
            .await
            .expect("read")
            .is_none()
    );
    // A second link of the same identity keeps the first account and drops the new one.
    let (again, new) = identities
        .link(&key("oid-jane"), new_user("jane_2", Role::User), true)
        .await
        .expect("linked");
    assert!(!new);
    assert_eq!(again.id, created.id);
    assert_eq!(users.count().await.expect("counted"), 1);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn concurrent_first_sign_ins_link_one_account(pool: PgPool) {
    let mut running = JoinSet::new();
    for index in 0..4 {
        let identities = SqlxIdentityRepository::new(pool.clone());
        running.spawn(async move {
            identities
                .link(
                    &key("oid-jane"),
                    new_user(&format!("jane_{index}"), Role::User),
                    true,
                )
                .await
        });
    }
    let mut ids = Vec::new();
    let mut created = 0;
    while let Some(result) = running.join_next().await {
        let (user, new) = result.expect("no panic").expect("linked");
        ids.push(user.id);
        created += usize::from(new);
    }
    assert_eq!(created, 1);
    ids.dedup();
    assert_eq!(ids.len(), 1, "every request sees the same account");
    let (users, _) = repositories(&pool);
    assert_eq!(users.count().await.expect("counted"), 1);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn concurrent_first_sign_ins_with_one_username_link_one_account(pool: PgPool) {
    // The same person and the same derived username, as two browser tabs signing in at once.
    let mut running = JoinSet::new();
    for _ in 0..4 {
        let identities = SqlxIdentityRepository::new(pool.clone());
        running.spawn(async move {
            identities
                .link(&key("oid-jane"), new_user("jane", Role::User), true)
                .await
        });
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut created = 0;
    while let Some(result) = running.join_next().await {
        let (user, new) = result.expect("no panic").expect("linked without a retry");
        ids.insert(user.id);
        created += usize::from(new);
    }
    assert_eq!((created, ids.len()), (1, 1));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_taken_username_links_nothing(pool: PgPool) {
    let (users, identities) = repositories(&pool);
    create(&pool, "jane", Role::User).await;
    let error = identities
        .link(&key("oid-jane"), new_user("JANE", Role::User), true)
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::UsernameTaken), "{error:?}");
    assert!(
        identities
            .find(&key("oid-jane"))
            .await
            .expect("read")
            .is_none()
    );
    assert_eq!(users.count().await.expect("counted"), 1);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn setup_is_claimed_once_across_methods(pool: PgPool) {
    let (users, identities) = repositories(&pool);
    let (jane, _) = identities
        .link(&key("oid-jane"), new_user("jane", Role::User), true)
        .await
        .expect("linked");
    // A pending account is no administrator: setup stays open for both methods.
    assert_eq!(users.administrators().await.expect("counted"), 0);
    let first = RegisterPolicy {
        registration: Signups::Off,
        setup_token_ok: true,
    };
    let root = SqlxOpaqueRepository::new(pool.clone())
        .sign_up(new_user("root", Role::User), record(1, 0), first)
        .await
        .expect("first administrator");
    assert_eq!(root.role, Role::Administrator);
    assert_eq!(users.administrators().await.expect("counted"), 1);
    let error = identities.claim(jane.id, at(1)).await.expect_err("done");
    assert_eq!(error.code(), "FORBIDDEN");
    let stored = users.get(jane.id).await.expect("read").expect("exists");
    assert_eq!(stored.role, Role::User);
    assert!(stored.is_pending());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn claim_makes_an_approved_administrator(pool: PgPool) {
    let (users, identities) = repositories(&pool);
    let (jane, _) = identities
        .link(&key("oid-jane"), new_user("jane", Role::User), true)
        .await
        .expect("linked");
    let admin = identities.claim(jane.id, at(1)).await.expect("claimed");
    assert_eq!(admin.role, Role::Administrator);
    assert!(!admin.is_pending());
    assert_eq!(admin.updated_at, at(1));
    assert_eq!(users.administrators().await.expect("counted"), 1);
    let error = identities
        .claim(rsauth_core::UserId::generate(), at(2))
        .await
        .expect_err("done");
    assert_eq!(error.code(), "FORBIDDEN");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn approval_clears_pending_and_pending_administrators_do_not_count(pool: PgPool) {
    let (users, identities) = repositories(&pool);
    let root = create(&pool, "root", Role::Administrator).await;
    let (jane, _) = identities
        .link(
            &key("oid-jane"),
            new_user("jane", Role::Administrator),
            true,
        )
        .await
        .expect("linked");
    assert_eq!(users.administrators().await.expect("counted"), 1);
    // The only active administrator cannot step down while the other one is pending.
    let demote = UserPatch {
        role: Some(Role::User),
        ..UserPatch::default()
    };
    let error = users
        .update(root.id, &demote, at(1))
        .await
        .expect_err("last");
    assert!(matches!(error, AuthError::LastAdministrator), "{error:?}");
    let approved = users
        .update(jane.id, &APPROVE, at(2))
        .await
        .expect("approved");
    assert!(!approved.is_pending());
    assert_eq!(users.administrators().await.expect("counted"), 2);
    users
        .update(root.id, &demote, at(3))
        .await
        .expect("demoted");
    // Other changes leave the pending state alone.
    let (sam, _) = identities
        .link(&key("oid-sam"), new_user("sam", Role::User), true)
        .await
        .expect("linked");
    let disable = UserPatch {
        disabled: Some(true),
        ..UserPatch::default()
    };
    let disabled = users
        .update(sam.id, &disable, at(4))
        .await
        .expect("disabled");
    assert_eq!(disabled.pending_since, Some(at(0)));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn deleting_an_account_removes_its_links(pool: PgPool) {
    let (users, identities) = repositories(&pool);
    create(&pool, "root", Role::Administrator).await;
    let (jane, _) = identities
        .link(&key("oid-jane"), new_user("jane", Role::User), false)
        .await
        .expect("linked");
    assert!(users.delete(jane.id).await.expect("deleted"));
    assert!(
        identities
            .find(&key("oid-jane"))
            .await
            .expect("read")
            .is_none()
    );
    // The same person signs in again: a new account.
    let (again, new) = identities
        .link(&key("oid-jane"), new_user("jane", Role::User), false)
        .await
        .expect("linked");
    assert!(new);
    assert_ne!(again.id, jane.id);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn microsoft_sign_in_runs_on_postgres(pool: PgPool) {
    let fakes = Fakes::new();
    fakes.verifier.accept(
        "jwt.jane",
        FakeVerifier::identity("oid-jane", Some("jane@example.com"), Some("Jane Doe")),
    );
    let ports = Ports::new(
        Arc::new(SqlxUserRepository::new(pool.clone())),
        Arc::new(SqlxSessionRepository::new(pool.clone())),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .identities(Arc::new(SqlxIdentityRepository::new(pool.clone())))
    .microsoft(fakes.verifier.clone());
    let microsoft = MicrosoftConfig::builder(FAKE_TENANT, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .methods(vec![AuthMethod::Microsoft])
        .microsoft(microsoft)
        .setup_token("a-long-enough-setup-token")
        .build()
        .expect("valid");
    let auth = AuthService::new(ports, config).await.expect("starts");
    let jane = auth.identify("jwt.jane").await.expect("verified");
    assert!(jane.pending);
    assert_eq!(jane.username.as_str(), "jane");
    assert_eq!(
        auth.identify("jwt.jane").await.expect("again").user_id,
        jane.user_id
    );
    let admin = auth
        .microsoft()
        .expect("microsoft")
        .setup(&jane, Some("a-long-enough-setup-token"))
        .await
        .expect("claimed");
    assert_eq!(admin.role, Role::Administrator);
    let me = auth.me(&jane).await.expect("found");
    assert_eq!(me.display_name.as_str(), "Jane Doe");
    assert!(!auth.setup_status().await.expect("status").needs_setup);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn oidc_sign_in_links_by_issuer_and_subject_and_issues_sessions(pool: PgPool) {
    use rsauth_core::testing::FAKE_ISSUER;
    use rsauth_core::{ClientInfo, OidcConfig};

    const NONCE: &str = "nonce-for-tests";
    let fakes = Fakes::new();
    fakes.oidc.accept(
        "id.jane",
        FakeVerifier::openid("sub-jane", Some("Jane.Doe"), Some("Jane Doe"), NONCE),
    );
    fakes.oidc.accept(
        "id.jane-2",
        FakeVerifier::openid("sub-jane", Some("Jane.Doe"), Some("Jane Doe"), NONCE),
    );
    // Another subject with the same preferred username is another person.
    fakes.oidc.accept(
        "id.other",
        FakeVerifier::openid("sub-other", Some("Jane.Doe"), None, NONCE),
    );
    let ports = Ports::new(
        Arc::new(SqlxUserRepository::new(pool.clone())),
        Arc::new(SqlxSessionRepository::new(pool.clone())),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .identities(Arc::new(SqlxIdentityRepository::new(pool.clone())))
    .oidc(fakes.oidc.clone())
    .replays(Arc::new(SqlxReplayRepository::new(pool.clone())));
    let config = AuthConfig::builder()
        .methods(vec![AuthMethod::Oidc])
        .oidc(
            OidcConfig::builder(FAKE_ISSUER, "my-app")
                .build()
                .expect("valid"),
        )
        .setup_token("a-long-enough-setup-token")
        .build()
        .expect("valid");
    let auth = AuthService::new(ports.clone(), config.clone())
        .await
        .expect("starts");
    // A second instance on the same database shares the record of exchanged tokens.
    let other_instance = AuthService::new(ports, config).await.expect("starts");
    let oidc = auth.oidc().expect("enabled");
    let client = ClientInfo::new(None, "example-agent/1.0");
    let jane = oidc
        .sign_in("id.jane", NONCE, &client)
        .await
        .expect("signed in");
    assert_eq!(jane.user.username.as_str(), "jane_doe");
    assert!(jane.user.is_pending());
    let principal = auth.identify(jane.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Oidc);
    let root = oidc
        .setup(&principal, Some("a-long-enough-setup-token"))
        .await
        .expect("claimed");
    assert_eq!(root.role, Role::Administrator);
    assert!(
        oidc.sign_in("id.jane", NONCE, &client).await.is_err(),
        "used"
    );
    assert!(
        other_instance
            .oidc()
            .expect("enabled")
            .sign_in("id.jane", NONCE, &client)
            .await
            .is_err(),
        "used on another instance"
    );
    let again = oidc
        .sign_in("id.jane-2", NONCE, &client)
        .await
        .expect("again");
    assert_eq!(again.user.id, jane.user.id);
    let other = oidc
        .sign_in("id.other", NONCE, &client)
        .await
        .expect("other");
    assert_ne!(other.user.id, jane.user.id);
    assert_eq!(other.user.username.as_str(), "jane_doe_2");
    let sessions = auth.session_service().expect("sessions");
    let listed = sessions.list(&principal).await.expect("listed");
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .all(|session| session.methods == [AuthMethod::Oidc])
    );
    let stored = SqlxIdentityRepository::new(pool.clone())
        .find(&IdentityKey {
            provider: Provider::Oidc,
            tenant: FAKE_ISSUER.to_owned(),
            subject: "sub-jane".to_owned(),
        })
        .await
        .expect("read")
        .expect("linked");
    assert_eq!(stored.id, jane.user.id);
}

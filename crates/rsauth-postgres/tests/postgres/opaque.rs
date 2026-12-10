//! `SqlxOpaqueRepository`: OPAQUE self-registration decides the first administrator under the
//! shared lock, a record round-trips and replaces the classic credential, a replacement keeps
//! `created_at`, states are taken once and only for their purpose before they expire, purge
//! deletes expired states, and deleting an account takes its record and states.

use rsauth_core::{
    AuthError, NewRecord, OpaquePurpose, OpaqueRepository, OpaqueState, RegisterPolicy, Role,
    TokenHash, UserId, UserRepository, Username,
};
use rsauth_postgres::{SqlxOpaqueRepository, SqlxUserRepository};
use sqlx::PgPool;

use crate::support::{at, create, new_user};

const FIRST: RegisterPolicy = RegisterPolicy {
    registration_open: false,
    setup_token_ok: true,
};

fn record(seed: u8, minutes: i64) -> NewRecord {
    NewRecord {
        suite: "opaque-v1".to_owned(),
        server_key: "c2VydmVyLWtleQ".to_owned(),
        identifier: vec![seed; 43],
        record: vec![seed; 192],
        at: at(minutes),
    }
}

fn state(seed: u8, purpose: OpaquePurpose, user: Option<UserId>) -> OpaqueState {
    OpaqueState {
        token_hash: TokenHash::new([seed; TokenHash::LEN]),
        purpose,
        user_id: user,
        username: Some(Username::new("Alice").expect("valid")),
        identifier: Some(vec![seed; 43]),
        state: Some(vec![seed; 192]),
        failures: 3,
        locked_until: Some(at(10)),
        created_at: at(0),
        expires_at: at(1),
    }
}

async fn states(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM auth.opaque_states")
        .fetch_one(pool)
        .await
        .expect("counted")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn signs_up_under_the_registration_rules_without_a_classic_password(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let users = SqlxUserRepository::new(pool.clone());
    let first = records
        .sign_up(new_user("Alice", Role::User), record(1, 0), FIRST)
        .await
        .expect("first");
    assert_eq!(first.role, Role::Administrator);
    let (user, stored) = OpaqueRepository::find(&records, &Username::new("ALICE").expect("valid"))
        .await
        .expect("reads")
        .expect("exists");
    assert_eq!(user, first);
    let stored = stored.expect("a record");
    assert_eq!(stored.user_id, first.id);
    assert_eq!(stored.suite, "opaque-v1");
    assert_eq!(stored.server_key, "c2VydmVyLWtleQ");
    assert_eq!(stored.identifier, vec![1; 43]);
    assert_eq!(stored.record, vec![1; 192]);
    assert_eq!((stored.created_at, stored.changed_at), (at(0), at(0)));
    let (_, classic) = UserRepository::find(&users, &Username::new("alice").expect("valid"))
        .await
        .expect("reads")
        .expect("exists");
    assert!(classic.is_none(), "no classic credential");

    // The classic and the OPAQUE registration share the lock and the count.
    let closed = records
        .sign_up(new_user("bob", Role::User), record(2, 0), FIRST)
        .await
        .expect_err("closed");
    assert!(matches!(closed, AuthError::RegistrationClosed));
    let taken = records
        .sign_up(
            new_user("alice", Role::User),
            record(2, 0),
            RegisterPolicy {
                registration_open: true,
                setup_token_ok: false,
            },
        )
        .await
        .expect_err("taken");
    assert!(matches!(taken, AuthError::UsernameTaken));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.opaque_credentials")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(count, 1, "nothing stored for the refused registrations");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_saved_record_replaces_the_classic_credential(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let users = SqlxUserRepository::new(pool.clone());
    let alice = create(&users, "alice", Role::User).await;
    let name = Username::new("alice").expect("valid");
    let (_, none) = OpaqueRepository::find(&records, &name)
        .await
        .expect("reads")
        .expect("exists");
    assert!(none.is_none());
    records.save(alice.id, record(1, 5)).await.expect("saved");
    let (_, classic) = UserRepository::find(&users, &name)
        .await
        .expect("reads")
        .expect("exists");
    assert!(classic.is_none(), "the classic credential is gone");
    records
        .save(alice.id, record(2, 9))
        .await
        .expect("replaced");
    let (_, stored) = OpaqueRepository::find(&records, &name)
        .await
        .expect("reads")
        .expect("exists");
    let stored = stored.expect("a record");
    assert_eq!(stored.record, vec![2; 192]);
    assert_eq!((stored.created_at, stored.changed_at), (at(5), at(9)));

    let missing = records
        .save(UserId::generate(), record(3, 0))
        .await
        .expect_err("no account");
    assert!(matches!(missing, AuthError::NotFound { .. }), "{missing:?}");
    let rejected = records
        .save(
            alice.id,
            NewRecord {
                suite: "unknown".to_owned(),
                ..record(4, 0)
            },
        )
        .await
        .expect_err("an unknown suite");
    assert!(matches!(rejected, AuthError::Internal { .. }));

    assert!(records.delete(alice.id).await.expect("deleted"));
    assert!(!records.delete(alice.id).await.expect("deleted once"));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn states_are_taken_once_for_their_purpose_before_they_expire(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let alice = create(&SqlxUserRepository::new(pool.clone()), "alice", Role::User).await;
    let login = state(1, OpaquePurpose::Login, Some(alice.id));
    records.start(&login).await.expect("stored");
    let hash = login.token_hash;
    assert!(
        records
            .take(&hash, OpaquePurpose::Change, at(0))
            .await
            .expect("reads")
            .is_none(),
        "another purpose"
    );
    assert!(
        records
            .take(&hash, OpaquePurpose::Login, at(1))
            .await
            .expect("reads")
            .is_none(),
        "expired"
    );
    let taken = records
        .take(&hash, OpaquePurpose::Login, at(0))
        .await
        .expect("reads")
        .expect("open");
    assert_eq!(taken.user_id, Some(alice.id));
    assert_eq!(taken.username.as_ref().map(Username::as_str), Some("Alice"));
    assert_eq!(taken.identifier, Some(vec![1; 43]));
    assert_eq!(taken.state, Some(vec![1; 192]));
    assert_eq!(taken.failures, 3);
    assert_eq!(taken.locked_until, Some(at(10)));
    assert_eq!((taken.created_at, taken.expires_at), (at(0), at(1)));
    assert!(
        records
            .take(&hash, OpaquePurpose::Login, at(0))
            .await
            .expect("reads")
            .is_none(),
        "used once"
    );

    // A state of an unknown name has no account; one of a missing account is refused.
    let unknown = OpaqueState {
        username: None,
        identifier: None,
        state: None,
        ..state(2, OpaquePurpose::Register, None)
    };
    records.start(&unknown).await.expect("stored");
    let missing = records
        .start(&state(3, OpaquePurpose::Login, Some(UserId::generate())))
        .await
        .expect_err("no account");
    assert!(matches!(missing, AuthError::NotFound { .. }), "{missing:?}");
    records
        .start(&state(4, OpaquePurpose::Upgrade, Some(alice.id)))
        .await
        .expect("stored");
    assert_eq!(records.purge(at(1)).await.expect("purged"), 0);
    assert_eq!(records.purge(at(2)).await.expect("purged"), 2);
    assert_eq!(states(&pool).await, 0);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn deleting_an_account_takes_its_record_and_states(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let users = SqlxUserRepository::new(pool.clone());
    let alice = create(&users, "alice", Role::User).await;
    create(&users, "root", Role::Administrator).await;
    records.save(alice.id, record(1, 0)).await.expect("saved");
    records
        .start(&state(1, OpaquePurpose::Change, Some(alice.id)))
        .await
        .expect("stored");
    assert!(users.delete(alice.id).await.expect("deleted"));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.opaque_credentials")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(count, 0);
    assert_eq!(states(&pool).await, 0);
}

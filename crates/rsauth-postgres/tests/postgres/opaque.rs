//! `SqlxOpaqueRepository`: OPAQUE self-registration decides the first administrator under the
//! shared lock, a record round-trips and replaces the classic credential, a replacement keeps
//! `created_at`, a classic password set deletes the record, states are taken once and only for
//! their purpose before they expire, a classic sign-in releases the sign-in states of its
//! account and IP, enrollments are spent once and replaced by newer ones, credential changes
//! of one account queue on its row, purge deletes expired states and enrollments, and deleting
//! an account takes its record, states, and enrollment.

use rsauth_core::Signups;
use std::net::IpAddr;
use std::time::Duration;

use rsauth_core::{
    AuthError, NewRecord, OpaqueEnrollment, OpaquePurpose, OpaqueRepository, OpaqueState,
    RegisterPolicy, Role, TokenHash, UserId, UserRepository, Username,
};
use rsauth_postgres::{SqlxOpaqueRepository, SqlxUserRepository};
use sqlx::{Connection, PgConnection, PgPool};

use crate::support::{at, create, new_user};

const FIRST: RegisterPolicy = RegisterPolicy {
    registration: Signups::Off,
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
        enrollment: None,
        ip: Some((address("203.0.113.7"), at(0))),
        created_at: at(0),
        expires_at: at(1),
    }
}

fn address(text: &str) -> IpAddr {
    text.parse().expect("valid address")
}

fn enrollment(seed: u8, user: UserId, minutes: i64) -> OpaqueEnrollment {
    OpaqueEnrollment {
        user_id: user,
        token_hash: TokenHash::new([seed; TokenHash::LEN]),
        created_at: at(0),
        expires_at: at(minutes),
    }
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    let query = match table {
        "credentials" => "SELECT count(*) FROM auth.opaque_credentials",
        "passwords" => "SELECT count(*) FROM auth.password_credentials",
        _ => "SELECT count(*) FROM auth.opaque_enrollments",
    };
    sqlx::query_scalar(query)
        .fetch_one(pool)
        .await
        .expect("counted")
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
                registration: Signups::Open,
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

    // A classic password set (a change, or an administrator's reset) deletes the record in the
    // same transaction, whatever the protocol.
    users
        .set_password(alice.id, "new-hash".to_owned(), at(10))
        .await
        .expect("set");
    let (_, stored) = OpaqueRepository::find(&records, &name)
        .await
        .expect("reads")
        .expect("exists");
    assert!(stored.is_none(), "the old OPAQUE password cannot come back");
    let (_, classic) = UserRepository::find(&users, &name)
        .await
        .expect("reads")
        .expect("exists");
    assert_eq!(classic.expect("a classic credential").hash, "new-hash");
    let missing = users
        .set_password(UserId::generate(), "hash".to_owned(), at(10))
        .await
        .expect_err("no account");
    assert!(matches!(missing, AuthError::NotFound { .. }), "{missing:?}");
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
    assert_eq!(taken.ip, Some((address("203.0.113.7"), at(0))));
    assert_eq!(taken.enrollment, None);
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
        ip: None,
        enrollment: Some(TokenHash::new([9; TokenHash::LEN])),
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

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_classic_sign_in_releases_its_accounts_states_from_its_ip(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let users = SqlxUserRepository::new(pool.clone());
    let alice = create(&users, "alice", Role::User).await;
    let bob = create(&users, "bob", Role::User).await;
    records
        .start(&state(1, OpaquePurpose::Login, Some(alice.id)))
        .await
        .expect("stored");
    let elsewhere = OpaqueState {
        ip: Some((address("2001:db8::"), at(0))),
        ..state(2, OpaquePurpose::Login, Some(alice.id))
    };
    records.start(&elsewhere).await.expect("stored");
    records
        .start(&state(3, OpaquePurpose::Change, Some(alice.id)))
        .await
        .expect("stored");
    records
        .start(&state(4, OpaquePurpose::Login, Some(bob.id)))
        .await
        .expect("stored");
    let released = records
        .release(alice.id, address("203.0.113.7"), at(0))
        .await
        .expect("released");
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].token_hash, TokenHash::new([1; TokenHash::LEN]));
    assert_eq!(released[0].ip, Some((address("203.0.113.7"), at(0))));
    assert_eq!(
        states(&pool).await,
        3,
        "other IPs, purposes, and accounts stay"
    );
    let ipv6 = records
        .release(alice.id, address("2001:db8::"), at(0))
        .await
        .expect("released");
    assert_eq!(ipv6.len(), 1);
    assert!(
        records
            .release(bob.id, address("203.0.113.7"), at(1))
            .await
            .expect("released")
            .is_empty(),
        "expired"
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn enrollments_are_spent_once_and_replaced_by_newer_ones(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let users = SqlxUserRepository::new(pool.clone());
    let invited = new_user("Bob", Role::Manager);
    let id = invited.id;
    let bob = records
        .invite(invited, &enrollment(1, id, 60))
        .await
        .expect("invited");
    assert_eq!(bob.role, Role::Manager);
    assert_eq!(count(&pool, "passwords").await, 0, "no credential");
    let taken = records
        .invite(
            new_user("bob", Role::User),
            &enrollment(2, UserId::generate(), 60),
        )
        .await
        .expect_err("taken");
    assert!(matches!(taken, AuthError::UsernameTaken));
    assert_eq!(count(&pool, "enrollments").await, 1);

    let first = TokenHash::new([1; TokenHash::LEN]);
    let (user, found) = records
        .enrollment(&first, at(0))
        .await
        .expect("reads")
        .expect("open");
    assert_eq!(user.id, bob.id);
    assert_eq!(found, enrollment(1, id, 60));
    assert!(
        records
            .enrollment(&first, at(60))
            .await
            .expect("reads")
            .is_none(),
        "expired"
    );
    assert!(
        !records
            .enroll(bob.id, &first, record(1, 60))
            .await
            .expect("refused"),
        "expired at the finish"
    );
    assert!(
        records
            .enroll(bob.id, &first, record(1, 5))
            .await
            .expect("spent")
    );
    assert_eq!(count(&pool, "enrollments").await, 0);
    assert_eq!(count(&pool, "credentials").await, 1);
    assert!(
        !records
            .enroll(bob.id, &first, record(2, 6))
            .await
            .expect("refused"),
        "used once"
    );

    // A reset deletes the record and any classic password and replaces the enrollment.
    users
        .set_password(bob.id, "hash".to_owned(), at(7))
        .await
        .expect("set");
    records.reset(&enrollment(3, id, 60)).await.expect("reset");
    records
        .reset(&enrollment(4, id, 60))
        .await
        .expect("replaced");
    assert_eq!(count(&pool, "credentials").await, 0);
    assert_eq!(count(&pool, "passwords").await, 0);
    assert_eq!(count(&pool, "enrollments").await, 1);
    let third = TokenHash::new([3; TokenHash::LEN]);
    assert!(
        records
            .enrollment(&third, at(0))
            .await
            .expect("reads")
            .is_none()
    );
    assert!(
        !records
            .enroll(bob.id, &third, record(3, 8))
            .await
            .expect("refused"),
        "replaced"
    );
    let missing = records
        .reset(&enrollment(5, UserId::generate(), 60))
        .await
        .expect_err("no account");
    assert!(matches!(missing, AuthError::NotFound { .. }), "{missing:?}");

    // A credential set by other means voids the enrollment.
    users
        .set_password(bob.id, "hash".to_owned(), at(9))
        .await
        .expect("set");
    assert_eq!(count(&pool, "enrollments").await, 0);
    records.reset(&enrollment(6, id, 60)).await.expect("reset");
    records.save(bob.id, record(6, 9)).await.expect("saved");
    assert_eq!(count(&pool, "enrollments").await, 0);

    // Purge deletes expired enrollments with the states.
    records.reset(&enrollment(7, id, 1)).await.expect("reset");
    assert_eq!(records.purge(at(2)).await.expect("purged"), 1);
    records.reset(&enrollment(8, id, 60)).await.expect("reset");
    assert!(users.delete(bob.id).await.expect("deleted"));
    assert_eq!(count(&pool, "enrollments").await, 0);
}

/// A move to OPAQUE (`save`) and an administrator's reset to a classic password
/// (`set_password`) of the same account queue on its row: held back by a transaction that holds
/// the row, both wait, and the account ends up with exactly one credential.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn credential_changes_of_one_account_queue_on_its_row(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let users = SqlxUserRepository::new(pool.clone());
    let alice = create(&users, "alice", Role::User).await;
    for round in 0..3_u8 {
        let mut gate = PgConnection::connect_with(&pool.connect_options())
            .await
            .expect("gate connected");
        sqlx::query("BEGIN")
            .execute(&mut gate)
            .await
            .expect("began");
        sqlx::query("SELECT 1 FROM auth.users WHERE id = $1 FOR UPDATE")
            .bind(alice.id.as_uuid())
            .execute(&mut gate)
            .await
            .expect("row held");
        let save = {
            let records = records.clone();
            tokio::spawn(async move { records.save(alice.id, record(round, 1)).await })
        };
        let reset = {
            let users = users.clone();
            tokio::spawn(
                async move { users.set_password(alice.id, "hash".to_owned(), at(1)).await },
            )
        };
        let mut blocked = 0;
        for _ in 0..1000 {
            sqlx::query("SELECT pg_stat_clear_snapshot()")
                .execute(&mut gate)
                .await
                .expect("cleared");
            blocked = sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&mut gate)
            .await
            .expect("counted");
            if blocked >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(blocked, 2, "both changes wait for the row");
        sqlx::query("COMMIT")
            .execute(&mut gate)
            .await
            .expect("released");
        save.await.expect("joined").expect("saved");
        reset.await.expect("joined").expect("set");
        let credentials = count(&pool, "credentials").await + count(&pool, "passwords").await;
        assert_eq!(credentials, 1, "exactly one credential in round {round}");
    }
}

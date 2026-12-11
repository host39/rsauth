//! `SqlxOpaqueRepository`: self-registration decides the first administrator under the shared
//! lock, a record round-trips and a replacement keeps `created_at`, states are taken once and
//! only for their purpose before they expire, enrollments are spent once and replaced by newer
//! ones, credential changes of one account queue on its row, purge deletes expired states and
//! enrollments, deleting an account takes its record, states, and enrollment, and a rekey moves
//! only a record still under the previous server key.

use rsauth_core::Signups;
use std::net::IpAddr;
use std::time::Duration;

use rsauth_core::{
    AuthError, NewRecord, OpaqueEnrollment, OpaquePurpose, OpaqueRepository, OpaqueState,
    RegisterPolicy, Role, TokenHash, UserId, UserRepository, Username,
};
use rsauth_postgres::{SqlxOpaqueRepository, SqlxUserRepository};
use sqlx::{Connection, PgConnection, PgPool};

use crate::support::{at, create, new_user, record};

const FIRST: RegisterPolicy = RegisterPolicy {
    registration: Signups::Off,
    setup_token_ok: true,
};

fn state(seed: u8, purpose: OpaquePurpose, user: Option<UserId>) -> OpaqueState {
    OpaqueState {
        token_hash: TokenHash::new([seed; TokenHash::LEN]),
        purpose,
        user_id: user,
        username: Some(Username::new("Alice").expect("valid")),
        identifier: Some(vec![seed; 43]),
        proved: None,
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
async fn signs_up_under_the_registration_rules(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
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

/// The suite and server key of [`record`].
const SUITE: &str = "opaque-v1";
const KEY: &str = "c2VydmVyLWtleQ";

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_saved_record_replaces_the_previous_one(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let alice = create(&pool, "alice", Role::User).await;
    let name = Username::new("alice").expect("valid");
    let (_, none) = OpaqueRepository::find(&records, &name)
        .await
        .expect("reads")
        .expect("exists");
    assert!(none.is_none());
    assert_eq!(
        records
            .identifier(alice.id, SUITE, &[KEY.to_owned()])
            .await
            .expect("reads"),
        None
    );
    records.save(alice.id, record(1, 5)).await.expect("saved");
    assert_eq!(
        records
            .identifier(alice.id, SUITE, &[KEY.to_owned()])
            .await
            .expect("reads"),
        Some(vec![1; 43])
    );
    records
        .save(alice.id, record(2, 9))
        .await
        .expect("replaced");
    assert_eq!(
        records
            .identifier(alice.id, SUITE, &[KEY.to_owned()])
            .await
            .expect("reads"),
        Some(vec![2; 43]),
        "a new registration has another one"
    );
    for (suite, key) in [(SUITE, "YW5vdGhlci1rZXk"), ("opaque-v2", KEY)] {
        assert_eq!(
            records
                .identifier(alice.id, suite, &[key.to_owned()])
                .await
                .expect("reads"),
            None,
            "a record of another setup or suite counts as missing"
        );
    }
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
}

const PREVIOUS: &str = "cHJldmlvdXMta2V5";

/// A record of `seed` made under the previous server key.
fn outdated(seed: u8, minutes: i64) -> NewRecord {
    NewRecord {
        server_key: PREVIOUS.to_owned(),
        ..record(seed, minutes)
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_rekey_moves_only_a_record_still_under_the_previous_key(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let alice = create(&pool, "alice", Role::User).await;
    let bob = create(&pool, "bob", Role::User).await;
    records.save(alice.id, outdated(1, 5)).await.expect("saved");
    records.save(bob.id, outdated(2, 5)).await.expect("saved");
    assert_eq!(records.count(SUITE, PREVIOUS).await.expect("counts"), 2);
    assert_eq!(records.count(SUITE, KEY).await.expect("counts"), 0);
    assert_eq!(
        records.count("opaque-v2", PREVIOUS).await.expect("counts"),
        0
    );
    let both = [KEY.to_owned(), PREVIOUS.to_owned()];
    assert_eq!(
        records
            .identifier(alice.id, SUITE, &both)
            .await
            .expect("reads"),
        Some(vec![1; 43]),
        "a record under either key counts"
    );

    // Another record than the sign-in proved: nothing.
    assert!(
        !records
            .rekey(alice.id, PREVIOUS, &[2; 43], record(3, 9))
            .await
            .expect("reads")
    );
    assert!(
        records
            .rekey(alice.id, PREVIOUS, &[1; 43], record(3, 9))
            .await
            .expect("moves")
    );
    let (_, stored) = OpaqueRepository::find(&records, &Username::new("alice").expect("valid"))
        .await
        .expect("reads")
        .expect("exists");
    let stored = stored.expect("a record");
    assert_eq!(stored.server_key, KEY);
    assert_eq!(stored.identifier, vec![3; 43]);
    assert_eq!((stored.created_at, stored.changed_at), (at(5), at(9)));
    assert_eq!(records.count(SUITE, PREVIOUS).await.expect("counts"), 1);
    assert_eq!(records.count(SUITE, KEY).await.expect("counts"), 1);

    // Moved already, replaced by a change, without a record, or without an account: nothing.
    assert!(
        !records
            .rekey(alice.id, PREVIOUS, &[1; 43], record(4, 10))
            .await
            .expect("reads")
    );
    records.save(bob.id, record(5, 10)).await.expect("changed");
    assert!(
        !records
            .rekey(bob.id, PREVIOUS, &[2; 43], record(6, 11))
            .await
            .expect("reads")
    );
    let carol = create(&pool, "carol", Role::User).await;
    assert!(
        !records
            .rekey(carol.id, PREVIOUS, &[7; 43], record(7, 11))
            .await
            .expect("reads")
    );
    assert!(
        !records
            .rekey(UserId::generate(), PREVIOUS, &[8; 43], record(8, 11))
            .await
            .expect("reads")
    );
    let (_, kept) = OpaqueRepository::find(&records, &Username::new("bob").expect("valid"))
        .await
        .expect("reads")
        .expect("exists");
    assert_eq!(kept.expect("a record").identifier, vec![5; 43]);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn rekey_states_are_stored_and_taken(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let alice = create(&pool, "alice", Role::User).await;
    for (seed, purpose, other) in [
        (8, OpaquePurpose::RekeyGrant, OpaquePurpose::Rekey),
        (9, OpaquePurpose::Rekey, OpaquePurpose::RekeyGrant),
    ] {
        let rekey = OpaqueState {
            proved: Some(vec![seed + 1; 43]),
            state: None,
            locked_until: None,
            failures: 0,
            ip: None,
            ..state(seed, purpose, Some(alice.id))
        };
        records.start(&rekey).await.expect("stored");
        assert!(
            records
                .take(&rekey.token_hash, other, at(0))
                .await
                .expect("reads")
                .is_none(),
            "a grant is not a rekey, nor the other way around"
        );
        let taken = records
            .take(&rekey.token_hash, purpose, at(0))
            .await
            .expect("reads")
            .expect("taken");
        assert_eq!(taken, rekey);
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn states_are_taken_once_for_their_purpose_before_they_expire(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let alice = create(&pool, "alice", Role::User).await;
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
        .start(&state(4, OpaquePurpose::Change, Some(alice.id)))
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
    let alice = create(&pool, "alice", Role::User).await;
    create(&pool, "root", Role::Administrator).await;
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
    assert_eq!(count(&pool, "credentials").await, 0, "no credential");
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

    // A reset deletes the record and replaces the enrollment.
    records.reset(&enrollment(3, id, 60)).await.expect("reset");
    records
        .reset(&enrollment(4, id, 60))
        .await
        .expect("replaced");
    assert_eq!(count(&pool, "credentials").await, 0);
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

    // A record saved by other means voids the enrollment.
    records.save(bob.id, record(6, 9)).await.expect("saved");
    assert_eq!(count(&pool, "enrollments").await, 0);

    // Purge deletes expired enrollments with the states.
    records.reset(&enrollment(7, id, 1)).await.expect("reset");
    assert_eq!(records.purge(at(2)).await.expect("purged"), 1);
    records.reset(&enrollment(8, id, 60)).await.expect("reset");
    assert!(users.delete(bob.id).await.expect("deleted"));
    assert_eq!(count(&pool, "enrollments").await, 0);
}

/// A new record (`save`) and an administrator's reset (`reset`) of the same account queue on its
/// row: held back by a transaction that holds the row, both wait, and the account ends up with
/// either a record or an enrollment, never both or neither.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn credential_changes_of_one_account_queue_on_its_row(pool: PgPool) {
    let records = SqlxOpaqueRepository::new(pool.clone());
    let alice = create(&pool, "alice", Role::User).await;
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
            let records = records.clone();
            let offer = enrollment(round.wrapping_add(10), alice.id, 60);
            tokio::spawn(async move { records.reset(&offer).await })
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
        reset.await.expect("joined").expect("reset");
        let credentials = count(&pool, "credentials").await + count(&pool, "enrollments").await;
        assert_eq!(credentials, 1, "a record or an enrollment in round {round}");
    }
}

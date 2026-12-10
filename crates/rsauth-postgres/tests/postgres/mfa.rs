//! `SqlxMfaRepository`: authenticators confirm and advance only to a newer time step (one of two
//! parallel requests with the same step wins), recovery codes work once and only with a
//! confirmed authenticator, challenges are consumed once, the second-step lockout follows the
//! password lockout's steps (parallel checks never pass its threshold), a step-up raises the
//! session, and deleting an account takes it all.

use std::sync::Arc;

use chrono::TimeDelta;
use rsauth_core::{
    Assurance, AuthMethod, Factors, MfaChallenge, MfaPurpose, MfaRepository, Removal, Reservation,
    Role, SessionRepository, TokenHash, TotpFactor, User, UserId, UserRepository,
};
use rsauth_postgres::{SqlxMfaRepository, SqlxSessionRepository, SqlxUserRepository};
use sqlx::PgPool;
use tokio::task::JoinSet;

use crate::support::{at, create, session};

fn factor(user: UserId, secret: u8) -> TotpFactor {
    TotpFactor {
        user_id: user,
        secret: vec![secret; 60],
        last_step: 0,
        created_at: at(0),
        confirmed_at: None,
    }
}

fn hash(seed: u8) -> TokenHash {
    TokenHash::new([seed; TokenHash::LEN])
}

async fn account(pool: &PgPool, name: &str) -> User {
    create(&SqlxUserRepository::new(pool.clone()), name, Role::User).await
}

/// An account with a confirmed authenticator at step 100.
async fn confirmed(pool: &PgPool, repo: &SqlxMfaRepository, name: &str) -> User {
    let user = account(pool, name).await;
    let seen = factor(user.id, 1);
    assert!(repo.begin(&seen).await.expect("begins"));
    assert!(
        repo.confirm(&seen, 100, None, at(1), None)
            .await
            .expect("confirms")
    );
    user
}

/// The confirmed authenticator of [`confirmed`] as stored.
async fn stored(repo: &SqlxMfaRepository, user: UserId) -> TotpFactor {
    repo.totp(user).await.expect("read").expect("stored")
}

fn enrollment(user: UserId, seed: u8) -> MfaChallenge {
    MfaChallenge {
        token_hash: hash(seed),
        user_id: user,
        purpose: MfaPurpose::Enroll,
        method: AuthMethod::Password,
        created_at: at(0),
        expires_at: at(5),
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn enrollment_replaces_unconfirmed_secrets_and_confirms_once(pool: PgPool) {
    let repo = SqlxMfaRepository::new(pool.clone());
    let user = account(&pool, "alice").await;
    assert_eq!(
        repo.factors(user.id).await.expect("read"),
        Factors::default()
    );
    let first = factor(user.id, 1);
    assert!(repo.begin(&first).await.expect("begins"));
    let second = factor(user.id, 2);
    assert!(repo.begin(&second).await.expect("replaces"));
    // The first secret is gone: confirming it fails.
    assert!(
        !repo
            .confirm(&first, 10, None, at(1), None)
            .await
            .expect("stale")
    );
    assert!(
        repo.confirm(&second, 10, Some(&[3; 60]), at(1), None)
            .await
            .expect("confirms")
    );
    let stored = repo.totp(user.id).await.expect("read").expect("stored");
    assert_eq!(stored.secret, vec![3; 60]);
    assert_eq!(stored.last_step, 10);
    assert_eq!(stored.confirmed_at, Some(at(1)));
    assert!(repo.factors(user.id).await.expect("read").totp);
    // Confirmed: no new secret replaces it.
    assert!(!repo.begin(&factor(user.id, 4)).await.expect("refused"));
    let missing = repo.begin(&factor(UserId::generate(), 5)).await;
    assert!(matches!(
        missing,
        Err(rsauth_core::AuthError::NotFound { .. })
    ));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_time_step_is_accepted_once_even_in_parallel(pool: PgPool) {
    let repo = Arc::new(SqlxMfaRepository::new(pool.clone()));
    let user = confirmed(&pool, &repo, "alice").await;
    let seen = stored(&repo, user.id).await;
    assert!(!repo.advance(&seen, 100, None).await.expect("same step"));
    assert!(!repo.advance(&seen, 99, None).await.expect("older step"));
    let mut tasks = JoinSet::new();
    for _ in 0..8 {
        let (repo, seen) = (repo.clone(), seen.clone());
        tasks.spawn(async move { repo.advance(&seen, 101, None).await });
    }
    let mut accepted = 0;
    while let Some(result) = tasks.join_next().await {
        if result.expect("joined").expect("advanced") {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 1);
    assert!(
        repo.advance(&seen, 102, Some(&[9; 60]))
            .await
            .expect("next")
    );
    let after = stored(&repo, user.id).await;
    assert_eq!((after.last_step, after.secret.clone()), (102, vec![9; 60]));
    // A secret read before it was sealed again no longer advances.
    assert!(
        !repo
            .advance(&seen, 103, None)
            .await
            .expect("changed secret")
    );
    assert!(
        repo.advance(&after, 103, None)
            .await
            .expect("current secret")
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn confirming_through_a_challenge_consumes_it_or_does_nothing(pool: PgPool) {
    let repo = Arc::new(SqlxMfaRepository::new(pool.clone()));
    let user = account(&pool, "alice").await;
    let seen = factor(user.id, 1);
    assert!(repo.begin(&seen).await.expect("begins"));
    // No challenge: nothing confirms.
    assert!(
        !repo
            .confirm(&seen, 10, None, at(1), Some(&hash(7)))
            .await
            .expect("no challenge")
    );
    assert!(stored(&repo, user.id).await.confirmed_at.is_none());
    // An expired challenge confirms nothing and stays for the purge.
    repo.issue(&enrollment(user.id, 7)).await.expect("issued");
    assert!(
        !repo
            .confirm(&seen, 10, None, at(5), Some(&hash(7)))
            .await
            .expect("expired")
    );
    assert!(stored(&repo, user.id).await.confirmed_at.is_none());
    // A replayed step rolls the consumption back: the challenge stays.
    repo.issue(&enrollment(user.id, 8)).await.expect("issued");
    let stale = TotpFactor {
        secret: vec![2; 60],
        ..seen.clone()
    };
    assert!(
        !repo
            .confirm(&stale, 10, None, at(1), Some(&hash(8)))
            .await
            .expect("other secret")
    );
    assert!(
        repo.challenge(&hash(8), at(1))
            .await
            .expect("read")
            .is_some()
    );
    // Parallel confirmations with one challenge: one wins, and it takes the challenge.
    let mut tasks = JoinSet::new();
    for _ in 0..4 {
        let (repo, seen) = (repo.clone(), seen.clone());
        tasks.spawn(async move { repo.confirm(&seen, 10, None, at(1), Some(&hash(8))).await });
    }
    let mut confirmed = 0;
    while let Some(result) = tasks.join_next().await {
        if result.expect("joined").expect("confirmed") {
            confirmed += 1;
        }
    }
    assert_eq!(confirmed, 1);
    assert!(stored(&repo, user.id).await.confirmed_at.is_some());
    assert!(
        repo.challenge(&hash(8), at(1))
            .await
            .expect("read")
            .is_none()
    );
    // Another account's challenge never confirms this one.
    let bob = account(&pool, "bob").await;
    let other = factor(bob.id, 3);
    assert!(repo.begin(&other).await.expect("begins"));
    repo.issue(&enrollment(user.id, 9)).await.expect("issued");
    assert!(
        !repo
            .confirm(&other, 10, None, at(1), Some(&hash(9)))
            .await
            .expect("not theirs")
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn revoking_challenges_takes_only_the_accounts_own(pool: PgPool) {
    let repo = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let bob = account(&pool, "bob").await;
    repo.issue(&enrollment(alice.id, 1)).await.expect("issued");
    repo.issue(&enrollment(alice.id, 2)).await.expect("issued");
    repo.issue(&enrollment(bob.id, 3)).await.expect("issued");
    assert_eq!(repo.revoke_challenges(alice.id).await.expect("revoked"), 2);
    assert_eq!(repo.revoke_challenges(alice.id).await.expect("none"), 0);
    assert!(
        repo.challenge(&hash(1), at(1))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        repo.challenge(&hash(3), at(1))
            .await
            .expect("read")
            .is_some()
    );
    let unknown = MfaChallenge {
        method: AuthMethod::Oidc,
        ..enrollment(bob.id, 4)
    };
    assert!(
        repo.issue(&unknown).await.is_err(),
        "only password and email challenges are stored"
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn recovery_codes_work_once_and_only_with_an_authenticator(pool: PgPool) {
    let repo = Arc::new(SqlxMfaRepository::new(pool.clone()));
    let user = account(&pool, "alice").await;
    let codes = [hash(1), hash(2), hash(3)];
    // No confirmed authenticator: nothing is stored or redeemed.
    assert!(
        !repo
            .replace_codes(user.id, &codes, at(0))
            .await
            .expect("refused")
    );
    let user = confirmed(&pool, &repo, "bob").await;
    assert!(
        repo.replace_codes(user.id, &codes, at(0))
            .await
            .expect("stored")
    );
    assert_eq!(repo.factors(user.id).await.expect("read").recovery_codes, 3);
    // Parallel redemptions of one code: one wins.
    let mut tasks = JoinSet::new();
    for _ in 0..6 {
        let repo = repo.clone();
        tasks.spawn(async move { repo.redeem_code(user.id, &[hash(9), hash(2)], at(1)).await });
    }
    let mut redeemed = 0;
    while let Some(result) = tasks.join_next().await {
        if result.expect("joined").expect("redeemed") {
            redeemed += 1;
        }
    }
    assert_eq!(redeemed, 1);
    assert_eq!(repo.factors(user.id).await.expect("read").recovery_codes, 2);
    // Generating replaces every code.
    assert!(
        repo.replace_codes(user.id, &[hash(4)], at(2))
            .await
            .expect("replaced")
    );
    assert!(
        !repo
            .redeem_code(user.id, &[hash(1)], at(3))
            .await
            .expect("old code")
    );
    // Removing the authenticator deletes the codes too.
    assert_eq!(
        repo.remove(user.id, false, true).await.expect("removed"),
        Removal::Removed
    );
    assert_eq!(
        repo.remove(user.id, false, true)
            .await
            .expect("nothing left"),
        Removal::Missing
    );
    assert_eq!(
        repo.factors(user.id).await.expect("read"),
        Factors::default()
    );
    assert!(
        !repo
            .redeem_code(user.id, &[hash(4)], at(3))
            .await
            .expect("gone")
    );
    assert!(
        repo.replace_codes(user.id, &codes, at(3))
            .await
            .is_ok_and(|done| !done)
    );
    assert_eq!(repo.delete_codes(user.id).await.expect("deleted"), 0);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn challenges_are_consumed_once_and_purged_after_expiry(pool: PgPool) {
    let repo = Arc::new(SqlxMfaRepository::new(pool.clone()));
    let user = account(&pool, "alice").await;
    let challenge = MfaChallenge {
        token_hash: hash(7),
        user_id: user.id,
        purpose: MfaPurpose::Enroll,
        method: AuthMethod::Email,
        created_at: at(0),
        expires_at: at(5),
    };
    repo.issue(&challenge).await.expect("issued");
    let found = repo
        .challenge(&hash(7), at(1))
        .await
        .expect("read")
        .expect("open");
    assert_eq!(found, challenge);
    assert!(
        repo.challenge(&hash(7), at(5))
            .await
            .expect("read")
            .is_none()
    );
    let mut tasks = JoinSet::new();
    for _ in 0..4 {
        let repo = repo.clone();
        tasks.spawn(async move { repo.consume(&hash(7), at(1)).await });
    }
    let mut consumed = 0;
    while let Some(result) = tasks.join_next().await {
        if result.expect("joined").expect("consumed") {
            consumed += 1;
        }
    }
    assert_eq!(consumed, 1);
    let later = MfaChallenge {
        token_hash: hash(8),
        ..challenge
    };
    repo.issue(&later).await.expect("issued");
    assert!(!repo.consume(&hash(8), at(5)).await.expect("expired"));
    // Unconfirmed secrets older than the stale cutoff go too.
    assert!(repo.begin(&factor(user.id, 1)).await.expect("begins"));
    assert_eq!(repo.purge(at(5), at(1)).await.expect("purged"), 2);
    assert!(repo.totp(user.id).await.expect("read").is_none());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn the_second_step_locks_like_the_password_lockout(pool: PgPool) {
    let repo = SqlxMfaRepository::new(pool.clone());
    let user = account(&pool, "alice").await;
    let since = at(0) - TimeDelta::minutes(15);
    let Reservation::Granted(seen) = repo.reserve(user.id, at(0), since, 2).await.expect("ok")
    else {
        panic!("first check granted");
    };
    assert_eq!(seen.failed_count, 1);
    let Reservation::Granted(seen) = repo.reserve(user.id, at(0), since, 2).await.expect("ok")
    else {
        panic!("second check granted");
    };
    assert!(matches!(
        repo.reserve(user.id, at(0), since, 2).await.expect("ok"),
        Reservation::Refused(_)
    ));
    let until = at(15);
    assert!(repo.lock(user.id, seen, until).await.expect("locked"));
    assert!(!repo.lock(user.id, seen, until).await.expect("once"));
    let locked = repo.clear(user.id, at(1)).await.expect("ok");
    assert_eq!(
        locked.and_then(|lockout| lockout.locked(at(1))),
        Some(until)
    );
    assert!(matches!(
        repo.reserve(user.id, at(1), at(1) - TimeDelta::minutes(15), 2)
            .await
            .expect("ok"),
        Reservation::Refused(_)
    ));
    // A record that locked survives the purge, so the next lock doubles.
    let seen = match repo
        .reserve(user.id, at(16), at(16) - TimeDelta::minutes(15), 2)
        .await
        .expect("ok")
    {
        Reservation::Granted(lockout) => lockout,
        Reservation::Refused(_) => panic!("unlocked"),
    };
    assert_eq!(seen.lockouts, 1);
    assert_eq!(repo.purge(at(100), at(100)).await.expect("purged"), 0);
    let kept = repo.clear(user.id, at(16)).await.expect("cleared");
    assert_eq!(kept, None);
    // A record that never locked goes once its failures are stale.
    repo.reserve(user.id, at(17), at(17) - TimeDelta::minutes(15), 2)
        .await
        .expect("reserved");
    assert_eq!(repo.purge(at(17), at(17)).await.expect("too recent"), 0);
    assert_eq!(repo.purge(at(18), at(18)).await.expect("purged"), 1);
    // The password lockout is untouched.
    let stored = SqlxUserRepository::new(pool.clone())
        .get(user.id)
        .await
        .expect("read")
        .expect("exists");
    assert!(stored.lockout.is_clear());
    let missing = repo.reserve(UserId::generate(), at(0), since, 2).await;
    assert!(matches!(
        missing,
        Err(rsauth_core::AuthError::NotFound { .. })
    ));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn concurrent_reservations_never_pass_the_threshold(pool: PgPool) {
    let repo = SqlxMfaRepository::new(pool.clone());
    let user = account(&pool, "alice").await;
    // Twice: with no record yet, and with a record whose failures are no longer in the window.
    for minute in [0, 30] {
        let (now, since) = (at(minute), at(minute) - TimeDelta::minutes(15));
        let mut tasks = JoinSet::new();
        for _ in 0..12 {
            let repo = repo.clone();
            tasks.spawn(async move { repo.reserve(user.id, now, since, 5).await });
        }
        let results = tasks.join_all().await;
        let mut counts: Vec<u32> = results
            .iter()
            .filter_map(|result| match result {
                Ok(Reservation::Granted(lockout)) => Some(lockout.failed_count),
                Ok(Reservation::Refused(_)) => None,
                Err(error) => panic!("{error:?}"),
            })
            .collect();
        counts.sort_unstable();
        assert_eq!(counts, [1, 2, 3, 4, 5], "at minute {minute}");
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_step_up_raises_the_session_and_deletion_takes_everything(pool: PgPool) {
    let repo = SqlxMfaRepository::new(pool.clone());
    let sessions = SqlxSessionRepository::new(pool.clone());
    let users = SqlxUserRepository::new(pool.clone());
    let user = confirmed(&pool, &repo, "alice").await;
    let current = session(user.id, 1);
    sessions.insert(&current).await.expect("inserted");
    assert!(
        repo.step_up(user.id, current.id, AuthMethod::Totp, at(2))
            .await
            .expect("stepped up")
    );
    // A second step-up does not repeat the method.
    assert!(
        repo.step_up(user.id, current.id, AuthMethod::Totp, at(3))
            .await
            .expect("stepped up")
    );
    let (stored, _) = sessions
        .find(&current.token_hash)
        .await
        .expect("read")
        .expect("found");
    assert_eq!(stored.assurance, Assurance::Aal2);
    assert_eq!(stored.methods, vec![AuthMethod::Password, AuthMethod::Totp]);
    assert_eq!(stored.stepped_up_at, Some(at(3)));
    assert!(
        !repo
            .step_up(UserId::generate(), current.id, AuthMethod::Totp, at(3))
            .await
            .expect("not theirs")
    );
    assert!(
        repo.replace_codes(user.id, &[hash(1)], at(3))
            .await
            .expect("stored")
    );
    repo.issue(&MfaChallenge {
        token_hash: hash(2),
        user_id: user.id,
        purpose: MfaPurpose::Verify,
        method: AuthMethod::Password,
        created_at: at(3),
        expires_at: at(8),
    })
    .await
    .expect("issued");
    let since = at(3) - TimeDelta::minutes(15);
    repo.reserve(user.id, at(3), since, 5)
        .await
        .expect("reserved");
    assert!(users.delete(user.id).await.expect("deleted"));
    assert!(repo.totp(user.id).await.expect("read").is_none());
    assert_eq!(
        repo.factors(user.id).await.expect("read"),
        Factors::default()
    );
    assert!(
        repo.challenge(&hash(2), at(4))
            .await
            .expect("read")
            .is_none()
    );
}

//! `SqlxPasskeyRepository`: keys round-trip, a credential id is registered once across
//! accounts, an account holds at most the limit, enrollment through a challenge consumes it or
//! stores nothing, the last primary factor stays when asked, recovery codes live while any
//! primary factor does, a use advances the counter once, ceremonies are taken once, and deleting
//! an account takes its keys. Passkey sign-in finds a key by its credential id, takes its
//! usernameless ceremonies once, and an administrator's reset clears every factor.

use std::sync::Arc;

use rsauth_core::{
    Added, AuthMethod, Ceremony, CeremonyPurpose, MfaChallenge, MfaPurpose, MfaRepository, Passkey,
    PasskeyChallenge, PasskeyId, PasskeyRepository, Removal, Role, TokenHash, TotpFactor, User,
    UserId, UserRepository,
};
use rsauth_postgres::{SqlxMfaRepository, SqlxPasskeyRepository, SqlxUserRepository};
use sqlx::PgPool;
use tokio::task::JoinSet;

use crate::support::{at, create};

async fn account(pool: &PgPool, name: &str) -> User {
    create(pool, name, Role::User).await
}

fn key(user: UserId, seed: u8) -> Passkey {
    Passkey {
        id: PasskeyId::generate(),
        user_id: user,
        credential_id: vec![seed; 32],
        public_key: vec![seed; 77],
        sign_count: 0,
        transports: vec!["usb".to_owned(), "nfc".to_owned()],
        aaguid: vec![seed; 16],
        label: format!("Key {seed}"),
        backup_eligible: true,
        backup_state: false,
        discoverable: Some(true),
        user_handle: user.as_uuid().as_bytes().to_vec(),
        sign_in: seed % 2 == 1,
        created_at: at(i64::from(seed)),
        last_used_at: None,
    }
}

fn hash(seed: u8) -> TokenHash {
    TokenHash::new([seed; TokenHash::LEN])
}

fn ceremony(user: UserId, purpose: CeremonyPurpose, binding: &[u8], seed: u8) -> Ceremony {
    Ceremony {
        user_id: user,
        purpose,
        binding: binding.to_vec(),
        challenge: vec![seed; 32],
        created_at: at(0),
        expires_at: at(5),
    }
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn keys_round_trip_and_a_credential_id_is_registered_once(pool: PgPool) {
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let bob = account(&pool, "bob").await;
    let first = key(alice.id, 1);
    assert_eq!(
        keys.add(&first, 10, None).await.expect("adds"),
        Added::Added
    );
    assert_eq!(
        keys.add(&key(alice.id, 2), 10, None).await.expect("adds"),
        Added::Added
    );
    let listed = keys.list(alice.id).await.expect("lists");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0], first);
    assert_eq!(mfa.factors(alice.id).await.expect("read").passkeys, 2);
    // The same credential id for another account.
    let taken = Passkey {
        user_id: bob.id,
        ..key(bob.id, 1)
    };
    assert_eq!(
        keys.add(&taken, 10, None).await.expect("checked"),
        Added::Taken
    );
    // The limit.
    assert_eq!(
        keys.add(&key(alice.id, 3), 2, None).await.expect("checked"),
        Added::Full
    );
    // A missing account.
    let orphan = keys.add(&key(UserId::generate(), 4), 10, None).await;
    assert!(orphan.is_err());
    assert!(
        keys.rename(alice.id, first.id, "Blue")
            .await
            .expect("renames")
    );
    assert!(
        !keys
            .rename(bob.id, first.id, "Mine")
            .await
            .expect("not bob's")
    );
    assert_eq!(keys.list(alice.id).await.expect("lists")[0].label, "Blue");
    // A use advances the counter once, even in parallel.
    let keys = Arc::new(keys);
    let mut tasks = JoinSet::new();
    for count in 1..=4u32 {
        let keys = keys.clone();
        let seen = first.clone();
        tasks.spawn(async move { keys.used(&seen, count, true, at(9)).await });
    }
    let mut won = 0;
    while let Some(result) = tasks.join_next().await {
        if result.expect("joined").expect("recorded") {
            won += 1;
        }
    }
    assert_eq!(won, 1);
    let stored = keys.list(alice.id).await.expect("lists").remove(0);
    assert!(stored.sign_count > 0);
    assert!(stored.backup_state);
    assert_eq!(stored.last_used_at, Some(at(9)));
    // Deleting the account takes its keys.
    let users = SqlxUserRepository::new(pool.clone());
    assert!(users.delete(alice.id).await.expect("deleted"));
    assert!(keys.list(alice.id).await.expect("lists").is_empty());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn removal_keeps_the_last_factor_when_asked_and_takes_codes_with_it(pool: PgPool) {
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let blue = key(alice.id, 1);
    let green = key(alice.id, 2);
    keys.add(&blue, 10, None).await.expect("adds");
    keys.add(&green, 10, None).await.expect("adds");
    // Recovery codes live while a key does, without an authenticator.
    assert!(
        mfa.replace_codes(alice.id, &[hash(1), hash(2)], at(1))
            .await
            .expect("stored")
    );
    assert!(
        mfa.redeem_code(alice.id, &[hash(1)], at(2))
            .await
            .expect("redeemed")
    );
    assert_eq!(
        keys.remove(alice.id, blue.id, true).await.expect("removes"),
        Removal::Removed
    );
    assert_eq!(
        keys.remove(alice.id, green.id, true)
            .await
            .expect("refused"),
        Removal::Last
    );
    assert_eq!(keys.list(alice.id).await.expect("lists").len(), 1);
    assert_eq!(mfa.factors(alice.id).await.expect("read").recovery_codes, 1);
    assert_eq!(
        keys.remove(alice.id, blue.id, false).await.expect("gone"),
        Removal::Missing
    );
    // With an authenticator too, the key goes and the codes stay.
    let factor = TotpFactor {
        user_id: alice.id,
        secret: vec![7; 60],
        last_step: 0,
        created_at: at(0),
        confirmed_at: None,
    };
    assert!(mfa.begin(&factor).await.expect("begins"));
    assert!(
        mfa.confirm(&factor, 10, None, at(1), None)
            .await
            .expect("confirms")
    );
    assert_eq!(
        keys.remove(alice.id, green.id, true)
            .await
            .expect("removes"),
        Removal::Removed
    );
    assert_eq!(mfa.factors(alice.id).await.expect("read").recovery_codes, 1);
    // A key back, then removing the authenticator keeps the codes; removing the last key
    // deletes them.
    keys.add(&key(alice.id, 3), 10, None).await.expect("adds");
    // While security keys are off, a stored key is not the factor that stays.
    assert_eq!(
        mfa.remove(alice.id, true, false).await.expect("refused"),
        Removal::Last
    );
    assert!(mfa.factors(alice.id).await.expect("read").totp);
    assert_eq!(
        mfa.remove(alice.id, true, true).await.expect("removes"),
        Removal::Removed
    );
    assert_eq!(mfa.factors(alice.id).await.expect("read").recovery_codes, 1);
    let last = keys.list(alice.id).await.expect("lists").remove(0);
    assert_eq!(
        keys.remove(alice.id, last.id, false)
            .await
            .expect("removes"),
        Removal::Removed
    );
    let factors = mfa.factors(alice.id).await.expect("read");
    assert_eq!((factors.passkeys, factors.recovery_codes), (0, 0));
    // Without a key, removing the authenticator with `keep` is refused.
    assert!(mfa.begin(&factor).await.expect("begins"));
    assert!(
        mfa.confirm(&factor, 11, None, at(1), None)
            .await
            .expect("confirms")
    );
    assert_eq!(
        mfa.remove(alice.id, true, true).await.expect("refused"),
        Removal::Last
    );
    assert!(mfa.factors(alice.id).await.expect("read").totp);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn enrollment_consumes_the_challenge_or_stores_nothing(pool: PgPool) {
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let challenge = |seed: u8| MfaChallenge {
        token_hash: hash(seed),
        user_id: alice.id,
        purpose: MfaPurpose::Enroll,
        method: AuthMethod::Password,
        created_at: at(0),
        expires_at: at(5),
    };
    mfa.issue(&challenge(1)).await.expect("issued");
    mfa.issue(&challenge(2)).await.expect("issued");
    // Expired at the key's creation time: nothing stored.
    let late = Passkey {
        created_at: at(6),
        ..key(alice.id, 9)
    };
    assert_eq!(
        keys.add(&late, 10, Some(&hash(1))).await.expect("checked"),
        Added::Spent
    );
    assert!(keys.list(alice.id).await.expect("lists").is_empty());
    assert_eq!(
        keys.add(&key(alice.id, 1), 10, Some(&hash(1)))
            .await
            .expect("adds"),
        Added::Added
    );
    assert!(
        mfa.challenge(&hash(1), at(2))
            .await
            .expect("read")
            .is_none()
    );
    // A second enrollment challenge finds a primary factor now: nothing is stored, and the
    // transaction leaves the challenge as it was.
    assert_eq!(
        keys.add(&key(alice.id, 2), 10, Some(&hash(2)))
            .await
            .expect("checked"),
        Added::Enrolled
    );
    assert_eq!(keys.list(alice.id).await.expect("lists").len(), 1);
    // An authenticator confirmation through a challenge refuses once a key exists.
    mfa.issue(&challenge(3)).await.expect("issued");
    let factor = TotpFactor {
        user_id: alice.id,
        secret: vec![7; 60],
        last_step: 0,
        created_at: at(0),
        confirmed_at: None,
    };
    assert!(mfa.begin(&factor).await.expect("begins"));
    assert!(
        !mfa.confirm(&factor, 10, None, at(1), Some(&hash(3)))
            .await
            .expect("refused")
    );
    assert!(!mfa.factors(alice.id).await.expect("read").totp);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn ceremonies_are_taken_once_by_their_binding(pool: PgPool) {
    let keys = Arc::new(SqlxPasskeyRepository::new(pool.clone()));
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let verify = ceremony(alice.id, CeremonyPurpose::Verify, b"challenge", 1);
    keys.start(&verify).await.expect("started");
    // A new one of the same purpose replaces it.
    let newer = ceremony(alice.id, CeremonyPurpose::Verify, b"challenge", 2);
    keys.start(&newer).await.expect("replaced");
    keys.start(&ceremony(alice.id, CeremonyPurpose::StepUp, b"session", 3))
        .await
        .expect("started");
    // Another binding or purpose takes nothing.
    assert!(
        keys.take(alice.id, CeremonyPurpose::Verify, b"other", at(1))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        keys.take(alice.id, CeremonyPurpose::Register, b"challenge", at(1))
            .await
            .expect("read")
            .is_none()
    );
    // Parallel takes: one wins.
    let mut tasks = JoinSet::new();
    for _ in 0..4 {
        let keys = keys.clone();
        tasks.spawn(async move {
            keys.take(alice.id, CeremonyPurpose::Verify, b"challenge", at(1))
                .await
        });
    }
    let mut taken = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Some(ceremony) = result.expect("joined").expect("read") {
            taken.push(ceremony);
        }
    }
    assert_eq!(taken, [newer]);
    // Expired: not taken, and purged.
    assert!(
        keys.take(alice.id, CeremonyPurpose::StepUp, b"session", at(5))
            .await
            .expect("read")
            .is_none()
    );
    assert!(mfa.purge(at(5), at(0)).await.expect("purged") >= 1);
    // Revoking the account's challenges takes its ceremonies too.
    keys.start(&ceremony(alice.id, CeremonyPurpose::StepUp, b"session", 4))
        .await
        .expect("started");
    mfa.revoke_challenges(alice.id).await.expect("revoked");
    assert!(
        keys.take(alice.id, CeremonyPurpose::StepUp, b"session", at(1))
            .await
            .expect("read")
            .is_none()
    );
    let orphan = keys
        .start(&ceremony(
            UserId::generate(),
            CeremonyPurpose::Verify,
            b"x",
            5,
        ))
        .await;
    assert!(orphan.is_err());
    let users = SqlxUserRepository::new(pool.clone());
    assert!(users.delete(alice.id).await.expect("deleted"));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn passkey_sign_in_finds_keys_and_takes_ceremonies_once(pool: PgPool) {
    let keys = Arc::new(SqlxPasskeyRepository::new(pool.clone()));
    let alice = account(&pool, "alice").await;
    keys.add(&key(alice.id, 1), 10, None).await.expect("adds");
    keys.add(&key(alice.id, 2), 10, None).await.expect("adds");
    let found = keys.find(&[1; 32]).await.expect("finds").expect("stored");
    assert_eq!(found.user_id, alice.id);
    assert!(found.sign_in);
    let second = keys.find(&[2; 32]).await.expect("finds").expect("stored");
    assert!(!second.sign_in);
    assert!(keys.find(&[3; 32]).await.expect("finds").is_none());

    let challenge = |seed: u8, expires: i64| PasskeyChallenge {
        token_hash: hash(seed),
        challenge: vec![seed; 32],
        created_at: at(0),
        expires_at: at(expires),
    };
    keys.issue(&challenge(1, 5)).await.expect("issued");
    keys.issue(&challenge(2, 5)).await.expect("issued");
    keys.issue(&challenge(3, 1)).await.expect("issued");
    // Two parallel redemptions: one wins.
    let mut tasks = JoinSet::new();
    for _ in 0..2 {
        let keys = keys.clone();
        tasks.spawn(async move { keys.redeem(&hash(1), at(2)).await.expect("redeems") });
    }
    let mut won = 0;
    while let Some(result) = tasks.join_next().await {
        if let Some(taken) = result.expect("joins") {
            assert_eq!(taken.challenge, vec![1; 32]);
            won += 1;
        }
    }
    assert_eq!(won, 1);
    // Expired: not taken, left for the purge with the other one that expires meanwhile.
    assert!(
        keys.redeem(&hash(3), at(2))
            .await
            .expect("redeems")
            .is_none()
    );
    assert_eq!(keys.purge(at(10)).await.expect("purges"), 2);
    assert!(
        keys.redeem(&hash(2), at(2))
            .await
            .expect("redeems")
            .is_none()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_reset_clears_every_factor_of_the_account(pool: PgPool) {
    let keys = SqlxPasskeyRepository::new(pool.clone());
    let mfa = SqlxMfaRepository::new(pool.clone());
    let alice = account(&pool, "alice").await;
    let bob = account(&pool, "bob").await;
    keys.add(&key(alice.id, 1), 10, None).await.expect("adds");
    keys.add(&key(alice.id, 2), 10, None).await.expect("adds");
    keys.add(&key(bob.id, 3), 10, None).await.expect("adds");
    mfa.replace_codes(alice.id, &[hash(7)], at(0))
        .await
        .expect("codes");
    keys.start(&ceremony(alice.id, CeremonyPurpose::StepUp, b"session", 4))
        .await
        .expect("starts");
    assert_eq!(mfa.reset(alice.id).await.expect("resets"), 2);
    let factors = mfa.factors(alice.id).await.expect("factors");
    assert!(!factors.any());
    assert_eq!(factors.recovery_codes, 0);
    assert!(
        keys.take(alice.id, CeremonyPurpose::StepUp, b"session", at(1))
            .await
            .expect("takes")
            .is_none()
    );
    assert_eq!(keys.list(bob.id).await.expect("lists").len(), 1);
    assert_eq!(mfa.reset(alice.id).await.expect("resets"), 0);
}

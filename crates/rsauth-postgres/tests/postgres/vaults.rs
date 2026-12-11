//! `SqlxVaultRepository`: vaults round-trip with every kind of slot, writes are guarded by the
//! epoch (one of two concurrent saves wins), and an account's deletion takes its vault along.

use std::sync::Arc;

use rsauth_core::{
    CredentialId, KdfParams, KeySlot, Kid, Label, PrfSalt, Role, RpId, Salt, Scheme, Seal, SlotId,
    SlotKind, UserId, UserRepository, Vault, VaultRepository, VaultScheme, Verifier, Wrap,
};
use rsauth_postgres::{SqlxUserRepository, SqlxVaultRepository};
use sqlx::PgPool;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::support::{at, create};

fn encode(bytes: &[u8]) -> String {
    rsauth_core::values::base64::encode(bytes)
}

fn id(index: u128) -> SlotId {
    SlotId::from(Uuid::from_u128(
        0x0195_a2b4_7c1d_7e3f_8a9b_0000_0000_0000 + index,
    ))
}

fn wrap(byte: u8) -> Wrap {
    Wrap::parse(
        &format!("{}.{}", encode(&[byte; 24]), encode(&[byte; 48])),
        "wrap",
    )
    .expect("wrap")
}

fn slots() -> Vec<KeySlot> {
    let scheme = Scheme::parse("rsauth/v1", "scheme").expect("scheme");
    vec![
        KeySlot::new(
            id(1),
            SlotKind::Passphrase,
            scheme.clone(),
            Label::parse("Passphrase", "label").expect("label"),
            wrap(1),
            at(0),
        )
        .kdf(KdfParams::parse("argon2id", 65536, 10, 1, &encode(&[1; 16]), "kdf").expect("kdf")),
        KeySlot::new(
            id(2),
            SlotKind::SecurityKey,
            scheme.clone(),
            Label::parse("Blue key", "label").expect("label"),
            wrap(2),
            at(0),
        )
        .security_key(
            PrfSalt::parse(&encode(&[2; 32]), "prf").expect("prf"),
            CredentialId::parse(&encode(&[2; 64]), "credential").expect("credential"),
        )
        .rp_id(RpId::parse("example.com", "rp").expect("rp")),
        KeySlot::new(
            id(3),
            SlotKind::RecoveryKey,
            Scheme::parse("my-app/keyring/v1", "scheme").expect("scheme"),
            Label::default(),
            wrap(3),
            at(0),
        ),
        KeySlot::new(
            id(4),
            SlotKind::SecurityKey,
            scheme.clone(),
            Label::parse("Phone passkey", "label").expect("label"),
            wrap(4),
            at(0),
        )
        .security_key(
            PrfSalt::parse(&encode(&[4; 32]), "prf").expect("prf"),
            CredentialId::parse(&encode(&[4; 16]), "credential").expect("credential"),
        )
        .rp_id(RpId::parse("vault.example.com", "rp").expect("rp")),
        KeySlot::new(
            id(5),
            SlotKind::Password,
            scheme.clone(),
            Label::parse("Password", "label").expect("label"),
            wrap(5),
            at(0),
        )
        .password(
            Salt::parse(&encode(&[5; 32]), "salt").expect("salt"),
            vec![6; 32],
        ),
    ]
}

fn vault(user: UserId, byte: u8) -> Vault {
    Vault::new(
        user,
        VaultScheme::RsAuthV1,
        Kid::parse(&encode(&[byte; 16]), "kid").expect("kid"),
        Verifier::parse(&encode(&[byte; 32]), "verifier").expect("verifier"),
        Seal::parse(&encode(&[byte; 32]), "seal").expect("seal"),
        slots(),
        at(0),
    )
}

/// The header's scheme is stored, and the column refuses schemes the library does not know
/// (ADR-018).
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn vault_schemes_are_stored_and_checked(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "jane", Role::User).await;
    assert!(vaults.insert(&vault(user.id, 1)).await.expect("insert"));
    let stored = vaults.find(user.id).await.expect("read").expect("a vault");
    assert_eq!(stored.scheme, VaultScheme::RsAuthV1);
    let scheme: String = sqlx::query_scalar("SELECT scheme FROM auth.vaults WHERE user_id = $1")
        .bind(user.id.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("scheme");
    assert_eq!(scheme, "rsauth/v1");
    let refused = sqlx::query("UPDATE auth.vaults SET scheme = 'rsauth/v2' WHERE user_id = $1")
        .bind(user.id.as_uuid())
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "an unknown scheme");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn vaults_round_trip(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    assert_eq!(vaults.find(user.id).await.expect("read"), None);
    assert_eq!(vaults.status(user.id).await.expect("read"), None);
    let stored = vault(user.id, 1);
    assert!(vaults.insert(&stored).await.expect("inserted"));
    assert!(!vaults.insert(&vault(user.id, 2)).await.expect("exists"));
    assert_eq!(
        vaults.find(user.id).await.expect("read"),
        Some(stored.clone())
    );
    assert_eq!(
        vaults.status(user.id).await.expect("read"),
        Some(stored.status())
    );
    // Touching a slot changes only its last use.
    assert!(vaults.touch(user.id, id(3), at(5)).await.expect("touched"));
    assert!(!vaults.touch(user.id, id(9), at(5)).await.expect("missing"));
    let read = vaults.find(user.id).await.expect("read").expect("vault");
    assert_eq!(read.slots[2].last_used_at, Some(at(5)));
    assert_eq!(read.epoch, 1);
    assert_eq!(
        read.slots[3].rp_id.as_ref().map(RpId::as_str),
        Some("vault.example.com")
    );
    // Only security key slots hold a relying party id.
    let refused = sqlx::query("UPDATE auth.vault_slots SET rp_id = 'example.com' WHERE id = $1")
        .bind(id(3).as_uuid())
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "the check refuses it");
    // The password slot keeps its salt and the record it is bound to; only it has them.
    assert_eq!(read.slots[4].password_record, Some(vec![6; 32]));
    assert_eq!(
        read.slots[4].salt.as_ref().map(Salt::bytes),
        Some(vec![5; 32])
    );
    let refused = sqlx::query("UPDATE auth.vault_slots SET salt = 'AAAA' WHERE id = $1")
        .bind(id(3).as_uuid())
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "a salt on another kind");
    let refused = sqlx::query("UPDATE auth.vault_slots SET password_record = NULL WHERE id = $1")
        .bind(id(5).as_uuid())
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "a password slot without its record");
    let refused =
        sqlx::query("UPDATE auth.vault_slots SET password_record = '\\x01' WHERE id = $1")
            .bind(id(5).as_uuid())
            .execute(&pool)
            .await;
    assert!(refused.is_err(), "a digest of another size");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_vault_holds_one_password_slot(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    let mut stored = vault(user.id, 1);
    let mut second = stored.slots[4].clone();
    second.id = id(6);
    stored.slots.push(second);
    assert!(
        vaults.insert(&stored).await.is_err(),
        "the index refuses it"
    );
    assert_eq!(
        vaults.find(user.id).await.expect("read"),
        None,
        "rolled back"
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn saves_are_guarded_by_the_epoch(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    let first = vault(user.id, 1);
    vaults.insert(&first).await.expect("inserted");
    let mut next = vault(user.id, 2).stamped(2, at(0), at(10));
    next.slots.truncate(1);
    assert!(!vaults.save(&next, 7).await.expect("stale"));
    assert!(vaults.save(&next, 1).await.expect("saved"));
    assert_eq!(
        vaults.find(user.id).await.expect("read"),
        Some(next.clone())
    );
    assert!(!vaults.save(&next, 1).await.expect("stale now"));
    assert!(!vaults.delete(user.id, 1, at(0)).await.expect("stale"));
    assert!(
        !vaults
            .delete(user.id, 2, at(9))
            .await
            .expect("another vault")
    );
    assert!(vaults.delete(user.id, 2, at(0)).await.expect("deleted"));
    assert_eq!(vaults.find(user.id).await.expect("read"), None);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.vault_slots")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(count, 0, "slots go with their vault");
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn one_of_two_concurrent_saves_wins(pool: PgPool) {
    let vaults = Arc::new(SqlxVaultRepository::new(pool.clone()));
    let user = create(&pool, "alice", Role::User).await;
    vaults.insert(&vault(user.id, 1)).await.expect("inserted");
    let mut tasks = JoinSet::new();
    for byte in 2..10u8 {
        let vaults = vaults.clone();
        let next = vault(user.id, byte).stamped(2, at(0), at(1));
        tasks.spawn(async move { vaults.save(&next, 1).await });
    }
    let mut saved = 0;
    while let Some(result) = tasks.join_next().await {
        if result.expect("joined").expect("answered") {
            saved += 1;
        }
    }
    assert_eq!(saved, 1);
    let read = vaults.find(user.id).await.expect("read").expect("vault");
    assert_eq!(read.epoch, 2);
    assert_eq!(read.slots.len(), 5);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn slot_ids_are_unique_per_vault_only(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let alice = create(&pool, "alice", Role::User).await;
    let bob = create(&pool, "bob", Role::User).await;
    assert!(vaults.insert(&vault(alice.id, 1)).await.expect("alice"));
    assert!(
        vaults
            .insert(&vault(bob.id, 2))
            .await
            .expect("bob, same slot ids")
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn deleting_the_account_deletes_its_vault(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone());
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    vaults.insert(&vault(user.id, 1)).await.expect("inserted");
    assert!(users.delete(user.id).await.expect("deleted"));
    assert_eq!(vaults.find(user.id).await.expect("read"), None);
}

/// A change that read a vault which was then disabled and created again (back at epoch 1) must
/// not overwrite the new vault, nor delete it.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_recreated_vault_is_not_changed_by_a_late_save(pool: PgPool) {
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    let old = vault(user.id, 1);
    vaults.insert(&old).await.expect("inserted");
    // A change reads the old vault, then the vault is disabled and created again.
    let late = vault(user.id, 2).stamped(2, old.created_at, at(10));
    assert!(
        vaults
            .delete(user.id, 1, old.created_at)
            .await
            .expect("deleted")
    );
    let new = vault(user.id, 3).stamped(1, at(5), at(5));
    vaults.insert(&new).await.expect("inserted again");
    assert!(!vaults.save(&late, 1).await.expect("refused"));
    assert!(
        !vaults
            .delete(user.id, 1, old.created_at)
            .await
            .expect("refused")
    );
    assert_eq!(vaults.find(user.id).await.expect("read"), Some(new));
}

/// Deleting a vault records its epoch, keeps the highest one, and an account's deletion takes
/// the record along.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn deleted_vaults_leave_their_epoch(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone());
    let vaults = SqlxVaultRepository::new(pool.clone());
    let user = create(&pool, "alice", Role::User).await;
    assert_eq!(vaults.retired(user.id).await.expect("none"), 0);
    let first = vault(user.id, 1).stamped(7, at(0), at(1));
    vaults.insert(&first).await.expect("inserted");
    // A refused delete records nothing.
    assert!(
        !vaults
            .delete(user.id, 6, first.created_at)
            .await
            .expect("refused")
    );
    assert_eq!(vaults.retired(user.id).await.expect("none"), 0);
    assert!(
        vaults
            .delete(user.id, 7, first.created_at)
            .await
            .expect("deleted")
    );
    assert_eq!(vaults.retired(user.id).await.expect("seven"), 7);
    // A lower epoch (a client that started at 1) never lowers the record.
    let second = vault(user.id, 2).stamped(1, at(2), at(2));
    vaults.insert(&second).await.expect("inserted");
    assert!(
        vaults
            .delete(user.id, 1, second.created_at)
            .await
            .expect("deleted")
    );
    assert_eq!(vaults.retired(user.id).await.expect("still seven"), 7);
    let third = vault(user.id, 3).stamped(9, at(3), at(3));
    vaults.insert(&third).await.expect("inserted");
    assert!(
        vaults
            .delete(user.id, 9, third.created_at)
            .await
            .expect("deleted")
    );
    assert_eq!(vaults.retired(user.id).await.expect("nine"), 9);
    assert!(users.delete(user.id).await.expect("account deleted"));
    assert_eq!(vaults.retired(user.id).await.expect("gone"), 0);
}

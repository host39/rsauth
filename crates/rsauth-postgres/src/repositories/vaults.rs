//! `SqlxVaultRepository`: end-to-end encryption vaults in `auth.vaults` and their slots in
//! `auth.vault_slots`.
//!
//! Stored values are read strictly: a slot of a kind this release does not know (written by a
//! newer release) fails with `rsauth.vaults.decode.failed` instead of being skipped, since a
//! later save replaces the whole slot set and would delete it.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsauth_core::{
    AuthError, AuthResult, CredentialId, KdfParams, KeySlot, Kid, Label, PrfSalt, RpId, Salt,
    Scheme, Seal, SlotId, SlotKind, UserId, Vault, VaultRepository, VaultScheme, VaultStatus,
    Verifier, Wrap,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::repositories::shared::internal;

/// [`VaultRepository`] on Postgres, with runtime-checked queries.
#[derive(Clone, Debug)]
pub struct SqlxVaultRepository {
    pool: PgPool,
}

impl SqlxVaultRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct VaultRow {
    user_id: Uuid,
    scheme: String,
    kid: String,
    epoch: i64,
    verifier: String,
    seal: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct SlotRow {
    id: Uuid,
    kind: String,
    scheme: String,
    label: String,
    kdf_alg: Option<String>,
    kdf_memory: Option<i32>,
    kdf_passes: Option<i32>,
    kdf_lanes: Option<i32>,
    kdf_salt: Option<String>,
    prf_salt: Option<String>,
    credential_id: Option<String>,
    rp_id: Option<String>,
    salt: Option<String>,
    password_record: Option<Vec<u8>>,
    wrap: String,
    last_used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

const DECODE: &str = "rsauth.vaults.decode.failed";

fn decode(error: AuthError) -> AuthError {
    AuthError::internal(DECODE, error.to_string())
}

fn unsigned(value: Option<i32>) -> AuthResult<u32> {
    value
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| AuthError::internal(DECODE, "missing or negative KDF parameter"))
}

impl TryFrom<SlotRow> for KeySlot {
    type Error = AuthError;

    fn try_from(row: SlotRow) -> AuthResult<Self> {
        let mut slot = KeySlot::new(
            SlotId::from(row.id),
            SlotKind::parse(&row.kind, "kind").map_err(decode)?,
            Scheme::parse(&row.scheme, "scheme").map_err(decode)?,
            Label::parse(&row.label, "label").map_err(decode)?,
            Wrap::parse(&row.wrap, "wrap").map_err(decode)?,
            row.created_at,
        )
        .stamped(row.last_used_at, row.created_at, row.updated_at);
        if let (Some(alg), Some(salt)) = (&row.kdf_alg, &row.kdf_salt) {
            let kdf = KdfParams::parse(
                alg,
                unsigned(row.kdf_memory)?,
                unsigned(row.kdf_passes)?,
                unsigned(row.kdf_lanes)?,
                salt,
                "kdf",
            )
            .map_err(decode)?;
            slot = slot.kdf(kdf);
        }
        if let (Some(salt), Some(credential)) = (&row.prf_salt, &row.credential_id) {
            slot = slot.security_key(
                PrfSalt::parse(salt, "prf_salt").map_err(decode)?,
                CredentialId::parse(credential, "credential_id").map_err(decode)?,
            );
        }
        if let Some(rp_id) = &row.rp_id {
            slot = slot.rp_id(RpId::parse(rp_id, "rp_id").map_err(decode)?);
        }
        if let (Some(salt), Some(record)) = (&row.salt, row.password_record) {
            slot = slot.password(Salt::parse(salt, "salt").map_err(decode)?, record);
        }
        Ok(slot)
    }
}

fn vault(row: VaultRow, slots: Vec<SlotRow>) -> AuthResult<Vault> {
    let slots = slots
        .into_iter()
        .map(KeySlot::try_from)
        .collect::<AuthResult<Vec<_>>>()?;
    Ok(Vault::new(
        UserId::from(row.user_id),
        VaultScheme::parse(&row.scheme, "scheme").map_err(decode)?,
        Kid::parse(&row.kid, "kid").map_err(decode)?,
        Verifier::parse(&row.verifier, "verifier").map_err(decode)?,
        Seal::parse(&row.seal, "seal").map_err(decode)?,
        slots,
        row.created_at,
    )
    .stamped(row.epoch, row.created_at, row.updated_at))
}

fn integer(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

/// Inserts every slot of `vault` on `conn`.
async fn insert_slots(conn: &mut PgConnection, vault: &Vault, key: &'static str) -> AuthResult<()> {
    for slot in &vault.slots {
        let kdf = slot.kdf.as_ref();
        sqlx::query(
            "INSERT INTO auth.vault_slots (created_at, updated_at, last_used_at, kdf_memory, \
             kdf_passes, kdf_lanes, id, user_id, kind, scheme, label, kdf_alg, kdf_salt, \
             prf_salt, credential_id, wrap, rp_id, salt, password_record) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
             $18, $19)",
        )
        .bind(slot.created_at)
        .bind(slot.updated_at)
        .bind(slot.last_used_at)
        .bind(kdf.map(|kdf| integer(kdf.memory)))
        .bind(kdf.map(|kdf| integer(kdf.passes)))
        .bind(kdf.map(|kdf| integer(kdf.lanes)))
        .bind(slot.id.as_uuid())
        .bind(vault.user_id.as_uuid())
        .bind(slot.kind.as_str())
        .bind(slot.scheme.as_str())
        .bind(slot.label.as_str())
        .bind(kdf.map(|kdf| kdf.alg.as_str()))
        .bind(kdf.map(|kdf| kdf.salt.as_str()))
        .bind(slot.prf_salt.as_ref().map(PrfSalt::as_str))
        .bind(slot.credential_id.as_ref().map(CredentialId::as_str))
        .bind(slot.wrap.as_str())
        .bind(slot.rp_id.as_ref().map(RpId::as_str))
        .bind(slot.salt.as_ref().map(Salt::as_str))
        .bind(slot.password_record.as_deref())
        .execute(&mut *conn)
        .await
        .map_err(internal(key))?;
    }
    Ok(())
}

#[async_trait]
impl VaultRepository for SqlxVaultRepository {
    async fn find(&self, user: UserId) -> AuthResult<Option<Vault>> {
        // Both reads in one transaction, so the header and the slots come from one snapshot.
        let key = "rsauth.vaults.find.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        let row: Option<VaultRow> = sqlx::query_as(
            "SELECT user_id, scheme, kid, epoch, verifier, seal, created_at, updated_at \
             FROM auth.vaults WHERE user_id = $1",
        )
        .bind(user.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(key))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let slots: Vec<SlotRow> = sqlx::query_as(
            "SELECT id, kind, scheme, label, kdf_alg, kdf_memory, kdf_passes, kdf_lanes, \
             kdf_salt, prf_salt, credential_id, rp_id, salt, password_record, wrap, last_used_at, \
             created_at, updated_at FROM auth.vault_slots WHERE user_id = $1 ORDER BY id",
        )
        .bind(user.as_uuid())
        .fetch_all(&mut *tx)
        .await
        .map_err(internal(key))?;
        tx.commit().await.map_err(internal(key))?;
        vault(row, slots).map(Some)
    }

    async fn status(&self, user: UserId) -> AuthResult<Option<VaultStatus>> {
        let row: Option<(String, i64)> =
            sqlx::query_as("SELECT kid, epoch FROM auth.vaults WHERE user_id = $1")
                .bind(user.as_uuid())
                .fetch_optional(&self.pool)
                .await
                .map_err(internal("rsauth.vaults.status.failed"))?;
        row.map(|(kid, epoch)| {
            Ok(VaultStatus::new(
                Kid::parse(&kid, "kid").map_err(decode)?,
                epoch,
            ))
        })
        .transpose()
    }

    async fn insert(&self, vault: &Vault) -> AuthResult<bool> {
        let key = "rsauth.vaults.insert.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        let inserted = sqlx::query(
            "INSERT INTO auth.vaults \
             (created_at, updated_at, epoch, user_id, kid, verifier, seal, scheme) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(vault.created_at)
        .bind(vault.updated_at)
        .bind(vault.epoch)
        .bind(vault.user_id.as_uuid())
        .bind(vault.kid.as_str())
        .bind(vault.verifier.as_str())
        .bind(vault.seal.as_str())
        .bind(vault.scheme.as_str())
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?
        .rows_affected();
        if inserted == 0 {
            return Ok(false);
        }
        insert_slots(&mut tx, vault, key).await?;
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }

    async fn save(&self, vault: &Vault, epoch: i64) -> AuthResult<bool> {
        let key = "rsauth.vaults.save.failed";
        let mut tx = self.pool.begin().await.map_err(internal(key))?;
        // The guarded update locks the vault row, so concurrent saves run one after the other
        // and the later one sees the moved epoch.
        let updated = sqlx::query(
            "UPDATE auth.vaults SET kid = $3, epoch = $4, verifier = $5, seal = $6, \
             updated_at = $7, scheme = $9 WHERE user_id = $1 AND epoch = $2 AND created_at = $8",
        )
        .bind(vault.user_id.as_uuid())
        .bind(epoch)
        .bind(vault.kid.as_str())
        .bind(vault.epoch)
        .bind(vault.verifier.as_str())
        .bind(vault.seal.as_str())
        .bind(vault.updated_at)
        .bind(vault.created_at)
        .bind(vault.scheme.as_str())
        .execute(&mut *tx)
        .await
        .map_err(internal(key))?
        .rows_affected();
        if updated == 0 {
            return Ok(false);
        }
        sqlx::query("DELETE FROM auth.vault_slots WHERE user_id = $1")
            .bind(vault.user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(key))?;
        insert_slots(&mut tx, vault, key).await?;
        tx.commit().await.map_err(internal(key))?;
        Ok(true)
    }

    async fn delete(
        &self,
        user: UserId,
        epoch: i64,
        created_at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(internal("rsauth.vaults.delete.failed"))?;
        let deleted = sqlx::query(
            "DELETE FROM auth.vaults WHERE user_id = $1 AND epoch = $2 AND created_at = $3",
        )
        .bind(user.as_uuid())
        .bind(epoch)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(internal("rsauth.vaults.delete.failed"))?
        .rows_affected();
        if deleted == 0 {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO auth.vault_epochs (retired_at, epoch, user_id) VALUES (now(), $2, $1) \
             ON CONFLICT (user_id) DO UPDATE \
             SET epoch = GREATEST(auth.vault_epochs.epoch, excluded.epoch), \
                 retired_at = excluded.retired_at",
        )
        .bind(user.as_uuid())
        .bind(epoch)
        .execute(&mut *tx)
        .await
        .map_err(internal("rsauth.vaults.retire.failed"))?;
        tx.commit()
            .await
            .map_err(internal("rsauth.vaults.delete.failed"))?;
        Ok(true)
    }

    async fn retired(&self, user: UserId) -> AuthResult<i64> {
        let epoch: Option<i64> =
            sqlx::query_scalar("SELECT epoch FROM auth.vault_epochs WHERE user_id = $1")
                .bind(user.as_uuid())
                .fetch_optional(&self.pool)
                .await
                .map_err(internal("rsauth.vaults.retired.failed"))?;
        Ok(epoch.unwrap_or(0))
    }

    async fn touch(&self, user: UserId, slot: SlotId, at: DateTime<Utc>) -> AuthResult<bool> {
        let touched = sqlx::query(
            "UPDATE auth.vault_slots SET last_used_at = $3 WHERE user_id = $1 AND id = $2",
        )
        .bind(user.as_uuid())
        .bind(slot.as_uuid())
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.vaults.touch.failed"))?
        .rows_affected();
        Ok(touched > 0)
    }
}

//! `SqlxPasskeyRepository`: security keys and passkeys in `auth.passkeys` and their ceremonies
//! in `auth.webauthn_challenges` (ADR-009), and the usernameless ceremonies of passkey sign-in in
//! `auth.passkey_challenges` (ADR-015).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsauth_core::{
    Added, AuthError, AuthResult, BoxError, Ceremony, CeremonyPurpose, Passkey, PasskeyChallenge,
    PasskeyId, PasskeyRepository, Removal, TokenHash, UserId,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::repositories::mfa::{HAS_PRIMARY, lock_factors};
use crate::repositories::shared::{count, internal, orphaned, violates};

/// The account `$1`'s keys as [`PasskeyRow`]s, oldest first.
const LIST: &str = concat!(
    "SELECT created_at, last_used_at, sign_count, id, user_id, backup_eligible, backup_state, ",
    "discoverable, sign_in, credential_id, public_key, aaguid, user_handle, label, transports ",
    "FROM auth.passkeys WHERE user_id = $1 ORDER BY created_at, id"
);

/// The key with credential id `$1` as a [`PasskeyRow`].
const FIND: &str = concat!(
    "SELECT created_at, last_used_at, sign_count, id, user_id, backup_eligible, backup_state, ",
    "discoverable, sign_in, credential_id, public_key, aaguid, user_handle, label, transports ",
    "FROM auth.passkeys WHERE credential_id = $1"
);

/// [`PasskeyRepository`] on Postgres, with runtime-checked queries.
#[derive(Clone, Debug)]
pub struct SqlxPasskeyRepository {
    pool: PgPool,
}

impl SqlxPasskeyRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// One `auth.passkeys` row.
#[derive(sqlx::FromRow)]
struct PasskeyRow {
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
    sign_count: i64,
    id: Uuid,
    user_id: Uuid,
    backup_eligible: bool,
    backup_state: bool,
    discoverable: Option<bool>,
    sign_in: bool,
    credential_id: Vec<u8>,
    public_key: Vec<u8>,
    aaguid: Vec<u8>,
    user_handle: Vec<u8>,
    label: String,
    transports: Vec<String>,
}

impl TryFrom<PasskeyRow> for Passkey {
    type Error = AuthError;

    fn try_from(row: PasskeyRow) -> AuthResult<Self> {
        let sign_count = u32::try_from(row.sign_count)
            .map_err(|error| AuthError::internal("rsauth.passkeys.decode.failed", error))?;
        Ok(Self {
            id: row.id.into(),
            user_id: row.user_id.into(),
            credential_id: row.credential_id,
            public_key: row.public_key,
            sign_count,
            transports: row.transports,
            aaguid: row.aaguid,
            label: row.label,
            backup_eligible: row.backup_eligible,
            backup_state: row.backup_state,
            discoverable: row.discoverable,
            user_handle: row.user_handle,
            sign_in: row.sign_in,
            created_at: row.created_at,
            last_used_at: row.last_used_at,
        })
    }
}

/// One `auth.webauthn_challenges` row.
#[derive(sqlx::FromRow)]
struct CeremonyRow {
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    user_id: Uuid,
    purpose: String,
    binding: Vec<u8>,
    challenge: Vec<u8>,
}

fn ceremony_error(error: impl Into<BoxError>) -> AuthError {
    AuthError::internal("rsauth.webauthn-challenges.decode.failed", error)
}

impl TryFrom<CeremonyRow> for Ceremony {
    type Error = AuthError;

    fn try_from(row: CeremonyRow) -> AuthResult<Self> {
        Ok(Self {
            user_id: row.user_id.into(),
            purpose: row
                .purpose
                .parse::<CeremonyPurpose>()
                .map_err(ceremony_error)?,
            binding: row.binding,
            challenge: row.challenge,
            created_at: row.created_at,
            expires_at: row.expires_at,
        })
    }
}

#[async_trait]
impl PasskeyRepository for SqlxPasskeyRepository {
    async fn list(&self, user: UserId) -> AuthResult<Vec<Passkey>> {
        let rows: Vec<PasskeyRow> = sqlx::query_as(LIST)
            .bind(user.as_uuid())
            .fetch_all(&self.pool)
            .await
            .map_err(internal("rsauth.passkeys.list.failed"))?;
        rows.into_iter().map(Passkey::try_from).collect()
    }

    /// One transaction under the account's factor lock: the enrollment challenge is deleted
    /// first (its row lock orders two requests with the same challenge), then the count and
    /// the insert. Fails with `NotFound` when the user no longer exists.
    async fn add(
        &self,
        key: &Passkey,
        max: usize,
        enrollment: Option<&TokenHash>,
    ) -> AuthResult<Added> {
        const KEY: &str = "rsauth.passkeys.add.failed";
        let user = key.user_id.as_uuid();
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        lock_factors(&mut tx, key.user_id, KEY).await?;
        if let Some(hash) = enrollment {
            let consumed = sqlx::query(concat!(
                "DELETE FROM auth.mfa_challenges WHERE token_hash = $1 AND user_id = $2 ",
                "AND expires_at > $3"
            ))
            .bind(hash.as_bytes().as_slice())
            .bind(user)
            .bind(key.created_at)
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?
            .rows_affected();
            if consumed == 0 {
                return Ok(Added::Spent);
            }
            let primary: bool = sqlx::query_scalar(HAS_PRIMARY)
                .bind(user)
                .fetch_one(&mut *tx)
                .await
                .map_err(internal(KEY))?;
            if primary {
                return Ok(Added::Enrolled);
            }
        }
        let held: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.passkeys WHERE user_id = $1")
            .bind(user)
            .fetch_one(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        if usize::try_from(count(held)).unwrap_or(usize::MAX) >= max {
            return Ok(Added::Full);
        }
        let inserted = sqlx::query(concat!(
            "INSERT INTO auth.passkeys (created_at, last_used_at, sign_count, id, user_id, ",
            "backup_eligible, backup_state, discoverable, sign_in, credential_id, public_key, ",
            "aaguid, user_handle, label, transports) ",
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"
        ))
        .bind(key.created_at)
        .bind(key.last_used_at)
        .bind(i64::from(key.sign_count))
        .bind(key.id.as_uuid())
        .bind(user)
        .bind(key.backup_eligible)
        .bind(key.backup_state)
        .bind(key.discoverable)
        .bind(key.sign_in)
        .bind(key.credential_id.as_slice())
        .bind(key.public_key.as_slice())
        .bind(key.aaguid.as_slice())
        .bind(key.user_handle.as_slice())
        .bind(key.label.as_str())
        .bind(&key.transports)
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {}
            Err(error) if violates(&error, "passkeys_credential_id_key") => {
                return Ok(Added::Taken);
            }
            Err(error) if orphaned(&error) => return Err(AuthError::not_found("User")),
            Err(error) => return Err(AuthError::internal(KEY, error)),
        }
        tx.commit().await.map_err(internal(KEY))?;
        Ok(Added::Added)
    }

    async fn rename(&self, user: UserId, id: PasskeyId, label: &str) -> AuthResult<bool> {
        let done =
            sqlx::query("UPDATE auth.passkeys SET label = $3 WHERE id = $2 AND user_id = $1")
                .bind(user.as_uuid())
                .bind(id.as_uuid())
                .bind(label)
                .execute(&self.pool)
                .await
                .map_err(internal("rsauth.passkeys.rename.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    async fn remove(&self, user: UserId, id: PasskeyId, keep: bool) -> AuthResult<Removal> {
        const KEY: &str = "rsauth.passkeys.remove.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        lock_factors(&mut tx, user, KEY).await?;
        let removed = sqlx::query("DELETE FROM auth.passkeys WHERE id = $2 AND user_id = $1")
            .bind(user.as_uuid())
            .bind(id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?
            .rows_affected();
        if removed == 0 {
            return Ok(Removal::Missing);
        }
        let primary: bool = sqlx::query_scalar(HAS_PRIMARY)
            .bind(user.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        if keep && !primary {
            // Dropping the transaction rolls the delete back.
            return Ok(Removal::Last);
        }
        if !primary {
            sqlx::query("DELETE FROM auth.recovery_codes WHERE user_id = $1")
                .bind(user.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(internal(KEY))?;
        }
        tx.commit().await.map_err(internal(KEY))?;
        Ok(Removal::Removed)
    }

    /// One statement that compares the stored counter, so of two parallel uses only one wins.
    async fn used(
        &self,
        seen: &Passkey,
        sign_count: u32,
        backup_state: bool,
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let done = sqlx::query(concat!(
            "UPDATE auth.passkeys SET sign_count = $3, backup_state = $4, last_used_at = $5 ",
            "WHERE id = $1 AND user_id = $2 AND sign_count = $6"
        ))
        .bind(seen.id.as_uuid())
        .bind(seen.user_id.as_uuid())
        .bind(i64::from(sign_count))
        .bind(backup_state)
        .bind(at)
        .bind(i64::from(seen.sign_count))
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.passkeys.used.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    /// Fails with `NotFound` when the user no longer exists.
    async fn start(&self, ceremony: &Ceremony) -> AuthResult<()> {
        sqlx::query(concat!(
            "INSERT INTO auth.webauthn_challenges ",
            "(created_at, expires_at, user_id, purpose, binding, challenge) ",
            "VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (user_id, purpose) DO UPDATE SET ",
            "created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at, ",
            "binding = EXCLUDED.binding, challenge = EXCLUDED.challenge"
        ))
        .bind(ceremony.created_at)
        .bind(ceremony.expires_at)
        .bind(ceremony.user_id.as_uuid())
        .bind(ceremony.purpose.as_str())
        .bind(ceremony.binding.as_slice())
        .bind(ceremony.challenge.as_slice())
        .execute(&self.pool)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal("rsauth.webauthn-challenges.start.failed", error)
            }
        })?;
        Ok(())
    }

    /// One statement: of two requests with the same ceremony, only one gets it.
    async fn take(
        &self,
        user: UserId,
        purpose: CeremonyPurpose,
        binding: &[u8],
        at: DateTime<Utc>,
    ) -> AuthResult<Option<Ceremony>> {
        let row: Option<CeremonyRow> = sqlx::query_as(concat!(
            "DELETE FROM auth.webauthn_challenges WHERE user_id = $1 AND purpose = $2 ",
            "AND binding = $3 AND expires_at > $4 ",
            "RETURNING created_at, expires_at, user_id, purpose, binding, challenge"
        ))
        .bind(user.as_uuid())
        .bind(purpose.as_str())
        .bind(binding)
        .bind(at)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.webauthn-challenges.take.failed"))?;
        row.map(Ceremony::try_from).transpose()
    }

    async fn find(&self, credential_id: &[u8]) -> AuthResult<Option<Passkey>> {
        let row: Option<PasskeyRow> = sqlx::query_as(FIND)
            .bind(credential_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal("rsauth.passkeys.find.failed"))?;
        row.map(Passkey::try_from).transpose()
    }

    async fn issue(&self, challenge: &PasskeyChallenge) -> AuthResult<()> {
        sqlx::query(concat!(
            "INSERT INTO auth.passkey_challenges (created_at, expires_at, token_hash, challenge) ",
            "VALUES ($1, $2, $3, $4)"
        ))
        .bind(challenge.created_at)
        .bind(challenge.expires_at)
        .bind(challenge.token_hash.as_bytes().as_slice())
        .bind(challenge.challenge.as_slice())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.passkey-challenges.issue.failed"))?;
        Ok(())
    }

    /// One statement: of two requests with the same token, only one gets the challenge.
    async fn redeem(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<PasskeyChallenge>> {
        let row: Option<(DateTime<Utc>, DateTime<Utc>, Vec<u8>)> = sqlx::query_as(concat!(
            "DELETE FROM auth.passkey_challenges WHERE token_hash = $1 ",
            "RETURNING created_at, expires_at, challenge"
        ))
        .bind(hash.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.passkey-challenges.redeem.failed"))?;
        Ok(row
            .map(|(created_at, expires_at, challenge)| PasskeyChallenge {
                token_hash: *hash,
                challenge,
                created_at,
                expires_at,
            })
            .filter(|challenge| challenge.is_open(at)))
    }

    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        let done = sqlx::query("DELETE FROM auth.passkey_challenges WHERE expires_at <= $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.passkey-challenges.purge.failed"))?;
        Ok(done.rows_affected())
    }
}

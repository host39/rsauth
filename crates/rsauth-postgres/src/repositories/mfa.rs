//! `SqlxMfaRepository`: two-factor authentication in `auth.totp_factors`,
//! `auth.recovery_codes`, `auth.mfa_challenges`, and `auth.mfa_failures` (ADR-008), plus the
//! step-up column of `auth.sessions`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsauth_core::{
    AuthError, AuthMethod, AuthResult, BoxError, Factors, Lockout, MfaChallenge, MfaPurpose,
    MfaRepository, Reservation, SessionId, TokenHash, TotpFactor, UserId,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::repositories::rows::LockoutRow;
use crate::repositories::shared::{count, internal, orphaned};

/// The columns of `auth.mfa_failures` under the names of [`LockoutRow`].
macro_rules! lockout {
    () => {
        "failed_count AS failed_login_count, lockout_count, last_failed_at AS last_failed_login_at, locked_until"
    };
}

/// [`MfaRepository`] on Postgres, with runtime-checked queries. Every step that decides something
/// is one statement (or one transaction), so parallel requests cannot both pass it.
#[derive(Clone, Debug)]
pub struct SqlxMfaRepository {
    pool: PgPool,
}

impl SqlxMfaRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn lockout(&self, user: UserId, key: &'static str) -> AuthResult<Option<Lockout>> {
        let row: Option<LockoutRow> = sqlx::query_as(concat!(
            "SELECT ",
            lockout!(),
            " FROM auth.mfa_failures WHERE user_id = $1"
        ))
        .bind(user.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal(key))?;
        row.map(Lockout::try_from).transpose()
    }
}

/// One `auth.totp_factors` row.
#[derive(sqlx::FromRow)]
struct TotpRow {
    created_at: DateTime<Utc>,
    confirmed_at: Option<DateTime<Utc>>,
    last_step: i64,
    user_id: Uuid,
    secret: Vec<u8>,
}

impl From<TotpRow> for TotpFactor {
    fn from(row: TotpRow) -> Self {
        Self {
            user_id: row.user_id.into(),
            secret: row.secret,
            last_step: row.last_step,
            created_at: row.created_at,
            confirmed_at: row.confirmed_at,
        }
    }
}

/// One `auth.mfa_challenges` row.
#[derive(sqlx::FromRow)]
struct ChallengeRow {
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    user_id: Uuid,
    token_hash: Vec<u8>,
    purpose: String,
    method: String,
}

fn challenge_error(error: impl Into<BoxError>) -> AuthError {
    AuthError::internal("rsauth.mfa-challenges.decode.failed", error)
}

impl TryFrom<ChallengeRow> for MfaChallenge {
    type Error = AuthError;

    fn try_from(row: ChallengeRow) -> AuthResult<Self> {
        let method = AuthMethod::stored(&row.method)
            .ok_or_else(|| challenge_error(format!("unknown method {}", row.method)))?;
        Ok(Self {
            token_hash: TokenHash::try_from(row.token_hash.as_slice()).map_err(challenge_error)?,
            user_id: row.user_id.into(),
            purpose: row.purpose.parse::<MfaPurpose>().map_err(challenge_error)?,
            method,
            created_at: row.created_at,
            expires_at: row.expires_at,
        })
    }
}

fn to_bytes(values: &[TokenHash]) -> Vec<Vec<u8>> {
    values.iter().map(|hash| hash.as_bytes().to_vec()).collect()
}

#[async_trait]
impl MfaRepository for SqlxMfaRepository {
    async fn factors(&self, user: UserId) -> AuthResult<Factors> {
        let (totp, codes): (bool, i64) = sqlx::query_as(concat!(
            "SELECT EXISTS (SELECT 1 FROM auth.totp_factors ",
            "WHERE user_id = $1 AND confirmed_at IS NOT NULL), ",
            "(SELECT count(*) FROM auth.recovery_codes WHERE user_id = $1 AND used_at IS NULL)"
        ))
        .bind(user.as_uuid())
        .fetch_one(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.factors.failed"))?;
        Ok(Factors {
            totp,
            recovery_codes: u32::try_from(count(codes)).unwrap_or(u32::MAX),
        })
    }

    async fn totp(&self, user: UserId) -> AuthResult<Option<TotpFactor>> {
        let row: Option<TotpRow> = sqlx::query_as(concat!(
            "SELECT created_at, confirmed_at, last_step, user_id, secret ",
            "FROM auth.totp_factors WHERE user_id = $1"
        ))
        .bind(user.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.totp.failed"))?;
        Ok(row.map(TotpFactor::from))
    }

    /// Fails with `NotFound` when the user no longer exists.
    async fn begin(&self, factor: &TotpFactor) -> AuthResult<bool> {
        let done = sqlx::query(concat!(
            "INSERT INTO auth.totp_factors AS t (created_at, last_step, user_id, secret) ",
            "VALUES ($1, 0, $2, $3) ON CONFLICT (user_id) DO UPDATE SET ",
            "created_at = EXCLUDED.created_at, last_step = 0, secret = EXCLUDED.secret ",
            "WHERE t.confirmed_at IS NULL"
        ))
        .bind(factor.created_at)
        .bind(factor.user_id.as_uuid())
        .bind(factor.secret.as_slice())
        .execute(&self.pool)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal("rsauth.mfa.begin.failed", error)
            }
        })?;
        Ok(done.rows_affected() > 0)
    }

    /// With a challenge, one transaction: the challenge is deleted first (its row lock orders
    /// two requests with the same challenge), and the confirmation rolls back with it.
    async fn confirm(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
        at: DateTime<Utc>,
        challenge: Option<&TokenHash>,
    ) -> AuthResult<bool> {
        const KEY: &str = "rsauth.mfa.confirm.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        if let Some(hash) = challenge {
            let consumed = sqlx::query(concat!(
                "DELETE FROM auth.mfa_challenges WHERE token_hash = $1 AND user_id = $2 ",
                "AND expires_at > $3"
            ))
            .bind(hash.as_bytes().as_slice())
            .bind(seen.user_id.as_uuid())
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?
            .rows_affected();
            if consumed == 0 {
                return Ok(false);
            }
        }
        let confirmed = sqlx::query(concat!(
            "UPDATE auth.totp_factors SET last_step = $2, secret = COALESCE($3, secret), ",
            "confirmed_at = $4 WHERE user_id = $1 AND confirmed_at IS NULL AND secret = $5 ",
            "AND last_step < $2"
        ))
        .bind(seen.user_id.as_uuid())
        .bind(step)
        .bind(secret)
        .bind(at)
        .bind(seen.secret.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?
        .rows_affected();
        if confirmed == 0 {
            return Ok(false);
        }
        tx.commit().await.map_err(internal(KEY))?;
        Ok(true)
    }

    async fn advance(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
    ) -> AuthResult<bool> {
        let done = sqlx::query(concat!(
            "UPDATE auth.totp_factors SET last_step = $2, secret = COALESCE($3, secret) ",
            "WHERE user_id = $1 AND confirmed_at IS NOT NULL AND secret = $4 AND last_step < $2"
        ))
        .bind(seen.user_id.as_uuid())
        .bind(step)
        .bind(secret)
        .bind(seen.secret.as_slice())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.advance.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    async fn remove(&self, user: UserId) -> AuthResult<bool> {
        const KEY: &str = "rsauth.mfa.remove.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        // The factor first: its row lock orders this after a running `replace_codes`.
        let removed = sqlx::query("DELETE FROM auth.totp_factors WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?
            .rows_affected();
        sqlx::query("DELETE FROM auth.recovery_codes WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(removed > 0)
    }

    async fn replace_codes(
        &self,
        user: UserId,
        hashes: &[TokenHash],
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        const KEY: &str = "rsauth.mfa.replace-codes.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        let confirmed: Option<i32> = sqlx::query_scalar(concat!(
            "SELECT 1 FROM auth.totp_factors WHERE user_id = $1 AND confirmed_at IS NOT NULL ",
            "FOR UPDATE"
        ))
        .bind(user.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        if confirmed.is_none() {
            return Ok(false);
        }
        sqlx::query("DELETE FROM auth.recovery_codes WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        sqlx::query(concat!(
            "INSERT INTO auth.recovery_codes (created_at, user_id, code_hash) ",
            "SELECT $1, $2, code_hash FROM UNNEST($3::bytea[]) AS code_hash"
        ))
        .bind(at)
        .bind(user.as_uuid())
        .bind(to_bytes(hashes))
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(true)
    }

    /// One statement: a concurrent redemption of the same code waits on the row and then sees
    /// it used.
    async fn redeem_code(
        &self,
        user: UserId,
        hashes: &[TokenHash],
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let done = sqlx::query(concat!(
            "UPDATE auth.recovery_codes SET used_at = $3 WHERE user_id = $1 AND used_at IS NULL ",
            "AND code_hash = (SELECT code_hash FROM auth.recovery_codes WHERE user_id = $1 ",
            "AND used_at IS NULL AND code_hash = ANY($2) LIMIT 1) ",
            "AND EXISTS (SELECT 1 FROM auth.totp_factors ",
            "WHERE user_id = $1 AND confirmed_at IS NOT NULL)"
        ))
        .bind(user.as_uuid())
        .bind(to_bytes(hashes))
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.redeem-code.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    async fn delete_codes(&self, user: UserId) -> AuthResult<u64> {
        let done = sqlx::query("DELETE FROM auth.recovery_codes WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.mfa.delete-codes.failed"))?;
        Ok(done.rows_affected())
    }

    /// Fails with `NotFound` when the user no longer exists.
    async fn issue(&self, challenge: &MfaChallenge) -> AuthResult<()> {
        sqlx::query(concat!(
            "INSERT INTO auth.mfa_challenges ",
            "(created_at, expires_at, user_id, token_hash, purpose, method) ",
            "VALUES ($1, $2, $3, $4, $5, $6)"
        ))
        .bind(challenge.created_at)
        .bind(challenge.expires_at)
        .bind(challenge.user_id.as_uuid())
        .bind(challenge.token_hash.as_bytes().as_slice())
        .bind(challenge.purpose.as_str())
        .bind(challenge.method.as_str())
        .execute(&self.pool)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal("rsauth.mfa.issue.failed", error)
            }
        })?;
        Ok(())
    }

    async fn challenge(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<MfaChallenge>> {
        let row: Option<ChallengeRow> = sqlx::query_as(concat!(
            "SELECT created_at, expires_at, user_id, token_hash, purpose, method ",
            "FROM auth.mfa_challenges WHERE token_hash = $1 AND expires_at > $2"
        ))
        .bind(hash.as_bytes().as_slice())
        .bind(at)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.challenge.failed"))?;
        row.map(MfaChallenge::try_from).transpose()
    }

    async fn consume(&self, hash: &TokenHash, at: DateTime<Utc>) -> AuthResult<bool> {
        let done = sqlx::query(
            "DELETE FROM auth.mfa_challenges WHERE token_hash = $1 AND expires_at > $2",
        )
        .bind(hash.as_bytes().as_slice())
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.consume.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    async fn revoke_challenges(&self, user: UserId) -> AuthResult<u64> {
        let done = sqlx::query("DELETE FROM auth.mfa_challenges WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.mfa.revoke-challenges.failed"))?;
        Ok(done.rows_affected())
    }

    /// The upsert of `UserRepository::reserve` for usernames, on `auth.mfa_failures`. Fails with
    /// `NotFound` when the user no longer exists.
    async fn reserve(
        &self,
        user: UserId,
        at: DateTime<Utc>,
        since: DateTime<Utc>,
        threshold: u32,
    ) -> AuthResult<Reservation> {
        const KEY: &str = "rsauth.mfa.reserve.failed";
        let threshold = i32::try_from(threshold).unwrap_or(i32::MAX);
        let granted: Option<LockoutRow> = sqlx::query_as(concat!(
            "INSERT INTO auth.mfa_failures AS f (last_failed_at, failed_count, user_id) ",
            "VALUES ($2, 1, $1) ON CONFLICT (user_id) DO UPDATE SET failed_count = CASE ",
            "WHEN f.last_failed_at IS NULL OR f.last_failed_at < $3 THEN 1 ",
            "ELSE f.failed_count + 1 END, last_failed_at = $2 ",
            "WHERE (f.locked_until IS NULL OR f.locked_until <= $2) ",
            "AND (f.last_failed_at IS NULL OR f.last_failed_at < $3 OR f.failed_count < $4) ",
            "RETURNING ",
            lockout!()
        ))
        .bind(user.as_uuid())
        .bind(at)
        .bind(since)
        .bind(threshold)
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal(KEY, error)
            }
        })?;
        if let Some(row) = granted {
            return Ok(Reservation::Granted(Lockout::try_from(row)?));
        }
        // Only a refused upsert returns no row, and it leaves the row in place.
        let stored = self.lockout(user, KEY).await?.unwrap_or_default();
        Ok(Reservation::Refused(stored))
    }

    async fn lock(&self, user: UserId, seen: Lockout, until: DateTime<Utc>) -> AuthResult<bool> {
        let (Ok(lockouts), Ok(failures)) = (
            i32::try_from(seen.lockouts),
            i32::try_from(seen.failed_count),
        ) else {
            return Ok(false);
        };
        let done = sqlx::query(concat!(
            "UPDATE auth.mfa_failures SET failed_count = 0, lockout_count = lockout_count + 1, ",
            "locked_until = $2 WHERE user_id = $1 AND lockout_count = $3 AND failed_count >= $4"
        ))
        .bind(user.as_uuid())
        .bind(until)
        .bind(lockouts)
        .bind(failures)
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.lock.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    /// Deletes the row in one statement that leaves a locked one alone.
    async fn clear(&self, user: UserId, at: DateTime<Utc>) -> AuthResult<Option<Lockout>> {
        const KEY: &str = "rsauth.mfa.clear.failed";
        let done = sqlx::query(concat!(
            "DELETE FROM auth.mfa_failures ",
            "WHERE user_id = $1 AND (locked_until IS NULL OR locked_until <= $2)"
        ))
        .bind(user.as_uuid())
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(internal(KEY))?;
        if done.rows_affected() > 0 {
            return Ok(None);
        }
        Ok(self
            .lockout(user, KEY)
            .await?
            .filter(|lockout| lockout.locked(at).is_some()))
    }

    async fn step_up(
        &self,
        user: UserId,
        session: SessionId,
        method: AuthMethod,
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let done = sqlx::query(concat!(
            "UPDATE auth.sessions SET assurance = 'aal2', stepped_up_at = $3, ",
            "methods = CASE WHEN $4 = ANY(methods) THEN methods ELSE array_append(methods, $4) END ",
            "WHERE id = $1 AND user_id = $2"
        ))
        .bind(session.as_uuid())
        .bind(user.as_uuid())
        .bind(at)
        .bind(method.as_str())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.mfa.step-up.failed"))?;
        Ok(done.rows_affected() > 0)
    }

    async fn purge(&self, expired: DateTime<Utc>, stale: DateTime<Utc>) -> AuthResult<u64> {
        const KEY: &str = "rsauth.mfa.purge.failed";
        let challenges = sqlx::query("DELETE FROM auth.mfa_challenges WHERE expires_at <= $1")
            .bind(expired)
            .execute(&self.pool)
            .await
            .map_err(internal(KEY))?
            .rows_affected();
        let unconfirmed = sqlx::query(
            "DELETE FROM auth.totp_factors WHERE confirmed_at IS NULL AND created_at <= $1",
        )
        .bind(stale)
        .execute(&self.pool)
        .await
        .map_err(internal(KEY))?
        .rows_affected();
        // A row that ever locked keeps its lockout count, which doubles the next lock, until a
        // correct factor clears it (as `Lockout::is_stale`).
        let failures = sqlx::query(concat!(
            "DELETE FROM auth.mfa_failures WHERE lockout_count = 0 AND locked_until IS NULL ",
            "AND (last_failed_at IS NULL OR last_failed_at < $1)"
        ))
        .bind(stale)
        .execute(&self.pool)
        .await
        .map_err(internal(KEY))?
        .rows_affected();
        Ok(challenges + unconfirmed + failures)
    }
}

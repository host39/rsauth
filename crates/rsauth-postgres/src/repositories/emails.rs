//! `SqlxEmailRepository`: the challenges of email sign-in in `auth.email_challenges` and the
//! verified address of accounts in `auth.users.email`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsauth_core::{
    Attempt, AuthError, AuthResult, Challenge, ChallengeKey, Email, EmailRepository, NewUser,
    Purpose, TokenHash, User, UserId,
};
use sqlx::{PgConnection, PgPool};

use crate::repositories::rows::{ChallengeRow, UserRow, challenge_columns, user_columns};
use crate::repositories::shared::{count, internal, violates};
use crate::repositories::users::SqlxUserRepository;

/// First key of the two-integer advisory lock taken per address (the second is a hash of the
/// address, of its mailbox, or of an account): the ASCII bytes of `rmai`. Serializes the
/// challenges and the first account of one address across connections and processes.
const EMAIL_LOCK: i32 = i32::from_be_bytes(*b"rmai");

/// The unique index on the lowercase verified email.
const EMAIL_INDEX: &str = "users_email_key";

/// [`EmailRepository`] on Postgres, with runtime-checked queries.
#[derive(Clone, Debug)]
pub struct SqlxEmailRepository {
    pool: PgPool,
}

impl SqlxEmailRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Takes the lock of `name` (an address, a mailbox, or `account:<id>`) until the
    /// transaction on `conn` ends.
    async fn lock(conn: &mut PgConnection, name: &str, key: &'static str) -> AuthResult<()> {
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
            .bind(EMAIL_LOCK)
            .bind(name)
            .execute(conn)
            .await
            .map_err(internal(key))?;
        Ok(())
    }

    /// The account whose verified email is `email`, on `conn`.
    async fn verified(
        conn: &mut PgConnection,
        email: &Email,
        key: &'static str,
    ) -> AuthResult<Option<User>> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.users u WHERE lower(u.email) = lower($1) ",
            "AND u.email_verified_at IS NOT NULL"
        ))
        .bind(email.as_str())
        .fetch_optional(conn)
        .await
        .map_err(internal(key))?;
        row.map(User::try_from).transpose()
    }
}

/// A unique violation on the verified email becomes `EmailTaken`.
fn email_error(key: &'static str) -> impl FnOnce(sqlx::Error) -> AuthError {
    move |error| {
        if violates(&error, EMAIL_INDEX) {
            AuthError::EmailTaken
        } else {
            AuthError::internal(key, error)
        }
    }
}

#[async_trait]
impl EmailRepository for SqlxEmailRepository {
    async fn account(&self, email: &Email) -> AuthResult<Option<User>> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(internal("rsauth.users.find-email.failed"))?;
        Self::verified(&mut conn, email, "rsauth.users.find-email.failed").await
    }

    async fn issue(
        &self,
        challenge: &Challenge,
        since: DateTime<Utc>,
        limit: u32,
    ) -> AuthResult<bool> {
        const KEY: &str = "rsauth.email-challenges.insert.failed";
        let mailbox = challenge.email.mailbox();
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        // The account first, then the mailbox: every transaction takes them in this order.
        if let Some(user) = challenge.user_id {
            Self::lock(&mut tx, &format!("account:{user}"), KEY).await?;
        }
        Self::lock(&mut tx, &mailbox, KEY).await?;
        // Rows written before `mailbox` existed count by their address.
        let recent: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM auth.email_challenges ",
            "WHERE coalesce(mailbox, email) = $1 AND created_at > $2"
        ))
        .bind(&mailbox)
        .bind(since)
        .fetch_one(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        let changes: i64 = match challenge.user_id {
            Some(user) => sqlx::query_scalar(
                "SELECT count(*) FROM auth.email_challenges WHERE user_id = $1 AND created_at > $2",
            )
            .bind(user.as_uuid())
            .bind(since)
            .fetch_one(&mut *tx)
            .await
            .map_err(internal(KEY))?,
            None => 0,
        };
        if count(recent) >= u64::from(limit) || count(changes) >= u64::from(limit) {
            tx.rollback().await.map_err(internal(KEY))?;
            return Ok(false);
        }
        // The newest challenge supersedes the open ones of the same address (sign-in) or the
        // same account (address change).
        sqlx::query(concat!(
            "UPDATE auth.email_challenges SET consumed_at = $1 ",
            "WHERE consumed_at IS NULL AND purpose = $2 ",
            "AND CASE WHEN $3::uuid IS NULL THEN email = $4 AND user_id IS NULL ",
            "ELSE user_id = $3 END"
        ))
        .bind(challenge.created_at)
        .bind(challenge.purpose.as_str())
        .bind(challenge.user_id.map(|id| id.as_uuid()))
        .bind(challenge.email.as_str())
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        sqlx::query(concat!(
            "INSERT INTO auth.email_challenges (created_at, expires_at, consumed_at, attempts, ",
            "id, user_id, code_hash, token_hash, purpose, email, mailbox) ",
            "VALUES ($1, $2, NULL, 0, $3, $4, $5, $6, $7, $8, $9)"
        ))
        .bind(challenge.created_at)
        .bind(challenge.expires_at)
        .bind(challenge.id.as_uuid())
        .bind(challenge.user_id.map(|id| id.as_uuid()))
        .bind(challenge.code_hash.as_bytes().as_slice())
        .bind(challenge.token_hash.as_bytes().as_slice())
        .bind(challenge.purpose.as_str())
        .bind(challenge.email.as_str())
        .bind(&mailbox)
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(true)
    }

    async fn redeem(
        &self,
        key: &ChallengeKey,
        code_hashes: &[TokenHash],
        at: DateTime<Utc>,
        max_attempts: u32,
    ) -> AuthResult<Option<Challenge>> {
        const KEY: &str = "rsauth.email-challenges.redeem.failed";
        let (purpose, user, email) = match key {
            ChallengeKey::SignIn(email) => ("sign_in", None, Some(email.as_str())),
            ChallengeKey::Change(user) => ("change", Some(user.as_uuid()), None),
            ChallengeKey::Recover(user) => ("recover", Some(user.as_uuid()), None),
            _ => return Ok(None),
        };
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        // The newest open challenge, locked: concurrent attempts queue here and see each
        // other's counts and redemptions.
        let row: Option<ChallengeRow> = sqlx::query_as(concat!(
            "SELECT ",
            challenge_columns!(),
            " FROM auth.email_challenges WHERE consumed_at IS NULL AND purpose = $1 ",
            "AND CASE WHEN $2::uuid IS NULL THEN email = $3 AND user_id IS NULL ",
            "ELSE user_id = $2 END ",
            "ORDER BY created_at DESC LIMIT 1 FOR UPDATE"
        ))
        .bind(purpose)
        .bind(user)
        .bind(email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        let Some(challenge) = row.map(ChallengeRow::decode).transpose()?.flatten() else {
            tx.rollback().await.map_err(internal(KEY))?;
            return Ok(None);
        };
        let redeemed = match challenge.attempt(code_hashes, at, max_attempts) {
            Attempt::Redeemed => {
                sqlx::query("UPDATE auth.email_challenges SET consumed_at = $2 WHERE id = $1")
                    .bind(challenge.id.as_uuid())
                    .bind(at)
                    .execute(&mut *tx)
                    .await
                    .map_err(internal(KEY))?;
                Some(Challenge {
                    consumed_at: Some(at),
                    ..challenge
                })
            }
            Attempt::Failed => {
                sqlx::query(
                    "UPDATE auth.email_challenges SET attempts = attempts + 1 WHERE id = $1",
                )
                .bind(challenge.id.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(internal(KEY))?;
                None
            }
            Attempt::Spent => None,
        };
        tx.commit().await.map_err(internal(KEY))?;
        Ok(redeemed)
    }

    async fn redeem_link(
        &self,
        purpose: Purpose,
        token_hashes: &[TokenHash],
        at: DateTime<Utc>,
        max_attempts: u32,
    ) -> AuthResult<Option<Challenge>> {
        let hashes: Vec<&[u8]> = token_hashes
            .iter()
            .map(|hash| hash.as_bytes().as_slice())
            .collect();
        // One statement: of concurrent redemptions of the same token, one updates the row and
        // the others find it consumed. Token hashes are unique, so at most one row matches.
        let row: Option<ChallengeRow> = sqlx::query_as(concat!(
            "UPDATE auth.email_challenges SET consumed_at = $2 ",
            "WHERE token_hash = ANY($1) AND purpose = $4 AND consumed_at IS NULL ",
            "AND expires_at > $2 AND attempts < $3 RETURNING ",
            challenge_columns!()
        ))
        .bind(hashes)
        .bind(at)
        .bind(i32::try_from(max_attempts).unwrap_or(i32::MAX))
        .bind(purpose.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.email-challenges.redeem.failed"))?;
        Ok(row.map(ChallengeRow::decode).transpose()?.flatten())
    }

    async fn enroll(
        &self,
        user: NewUser,
        email: &Email,
        pending: bool,
    ) -> AuthResult<(User, bool)> {
        const KEY: &str = "rsauth.users.enroll.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        Self::lock(&mut tx, email.as_str(), KEY).await?;
        if let Some(existing) = Self::verified(&mut tx, email, KEY).await? {
            tx.rollback().await.map_err(internal(KEY))?;
            return Ok((existing, false));
        }
        let created_at = user.created_at;
        let role = user.role;
        let created = SqlxUserRepository::add(&mut tx, user, role, pending).await?;
        let row: UserRow = sqlx::query_as(concat!(
            "UPDATE auth.users AS u SET email = $2, email_verified_at = $3 ",
            "WHERE u.id = $1 RETURNING ",
            user_columns!()
        ))
        .bind(created.id.as_uuid())
        .bind(email.as_str())
        .bind(created_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(email_error(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok((User::try_from(row)?, true))
    }

    async fn verify(&self, user: UserId, email: &Email, at: DateTime<Utc>) -> AuthResult<User> {
        const KEY: &str = "rsauth.users.verify-email.failed";
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "UPDATE auth.users AS u SET email = $2, email_verified_at = $3, updated_at = $3 ",
            "WHERE u.id = $1 RETURNING ",
            user_columns!()
        ))
        .bind(user.as_uuid())
        .bind(email.as_str())
        .bind(at)
        .fetch_optional(&self.pool)
        .await
        .map_err(email_error(KEY))?;
        row.map(User::try_from)
            .transpose()?
            .ok_or(AuthError::not_found("User"))
    }

    async fn promote(&self, user: UserId, at: DateTime<Utc>) -> AuthResult<User> {
        SqlxUserRepository::claim(&self.pool, user, at, "rsauth.users.claim.failed").await
    }

    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        let result = sqlx::query("DELETE FROM auth.email_challenges WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.email-challenges.purge.failed"))?;
        Ok(result.rows_affected())
    }
}

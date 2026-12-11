//! `SqlxSignupRepository`: the requests of pending accounts for approval in
//! `auth.signup_requests` (ADR-014).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsauth_core::{
    AuthError, AuthMethod, AuthResult, Email, SignupRepository, SignupRequest, TokenHash, UserId,
    Verdict,
};
use sqlx::PgPool;
use uuid::Uuid;

use crate::repositories::shared::internal;

/// [`SignupRepository`] on Postgres, with runtime-checked queries.
#[derive(Clone, Debug)]
pub struct SqlxSignupRepository {
    pool: PgPool,
}

impl SqlxSignupRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

macro_rules! columns {
    () => {
        "created_at, updated_at, expires_at, user_id, verified, method, email, note, \
         approve_hash, reject_hash"
    };
}

#[derive(sqlx::FromRow)]
struct RequestRow {
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    user_id: Uuid,
    verified: bool,
    method: String,
    email: Option<String>,
    note: Option<String>,
    approve_hash: Vec<u8>,
    reject_hash: Vec<u8>,
}

impl TryFrom<RequestRow> for SignupRequest {
    type Error = AuthError;

    fn try_from(row: RequestRow) -> AuthResult<Self> {
        let decode = |error: String| AuthError::internal("rsauth.signups.decode.failed", error);
        let hash =
            |bytes: &[u8]| TokenHash::try_from(bytes).map_err(|error| decode(error.to_string()));
        Ok(Self {
            user_id: UserId::from(row.user_id),
            method: AuthMethod::stored(&row.method)
                .ok_or_else(|| decode(format!("unknown method {}", row.method)))?,
            email: row.email.map(Email::stored),
            verified: row.verified,
            note: row.note,
            approve_hash: hash(&row.approve_hash)?,
            reject_hash: hash(&row.reject_hash)?,
            created_at: row.created_at,
            updated_at: row.updated_at,
            expires_at: row.expires_at,
        })
    }
}

#[async_trait]
impl SignupRepository for SqlxSignupRepository {
    async fn save(&self, request: &SignupRequest) -> AuthResult<bool> {
        // Inserts only while the account exists and is pending, in one statement.
        let saved = sqlx::query(
            "INSERT INTO auth.signup_requests (created_at, updated_at, expires_at, user_id, \
             verified, method, email, note, approve_hash, reject_hash) \
             SELECT $1, $2, $3, u.id, $5, $6, $7, $8, $9, $10 FROM auth.users u \
             WHERE u.id = $4 AND u.pending_since IS NOT NULL \
             ON CONFLICT (user_id) DO UPDATE SET updated_at = EXCLUDED.updated_at, \
             expires_at = EXCLUDED.expires_at, verified = EXCLUDED.verified, \
             method = EXCLUDED.method, email = EXCLUDED.email, note = EXCLUDED.note, \
             approve_hash = EXCLUDED.approve_hash, reject_hash = EXCLUDED.reject_hash",
        )
        .bind(request.created_at)
        .bind(request.updated_at)
        .bind(request.expires_at)
        .bind(request.user_id.as_uuid())
        .bind(request.verified)
        .bind(request.method.as_str())
        .bind(request.email.as_ref().map(Email::as_str))
        .bind(request.note.as_deref())
        .bind(request.approve_hash.as_bytes().as_slice())
        .bind(request.reject_hash.as_bytes().as_slice())
        .execute(&self.pool)
        .await
        .map_err(internal("rsauth.signups.save.failed"))?;
        Ok(saved.rows_affected() > 0)
    }

    async fn get(&self, user: UserId) -> AuthResult<Option<SignupRequest>> {
        let row: Option<RequestRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM auth.signup_requests WHERE user_id = $1"
        ))
        .bind(user.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.signups.get.failed"))?;
        row.map(SignupRequest::try_from).transpose()
    }

    async fn find(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<(SignupRequest, Verdict)>> {
        let row: Option<RequestRow> = sqlx::query_as(concat!(
            "SELECT ",
            columns!(),
            " FROM auth.signup_requests ",
            "WHERE (approve_hash = $1 OR reject_hash = $1) AND expires_at > $2"
        ))
        .bind(hash.as_bytes().as_slice())
        .bind(at)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.signups.find.failed"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let request = SignupRequest::try_from(row)?;
        let verdict = if request.approve_hash.matches(hash) {
            Verdict::Approve
        } else {
            Verdict::Reject
        };
        Ok(Some((request, verdict)))
    }

    async fn delete(&self, user: UserId) -> AuthResult<bool> {
        let deleted = sqlx::query("DELETE FROM auth.signup_requests WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.signups.delete.failed"))?;
        Ok(deleted.rows_affected() > 0)
    }

    async fn administrators(&self) -> AuthResult<Vec<Email>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT email FROM auth.users WHERE role = 'administrator' \
             AND disabled_at IS NULL AND pending_since IS NULL \
             AND email IS NOT NULL AND email_verified_at IS NOT NULL ORDER BY email",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(internal("rsauth.signups.administrators.failed"))?;
        Ok(rows.into_iter().map(Email::stored).collect())
    }
}

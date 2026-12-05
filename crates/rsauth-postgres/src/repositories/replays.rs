//! `SqlxReplayRepository`: the ID tokens OpenID Connect sign-in exchanged, in
//! `auth.oidc_exchanges`, shared by every instance.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsauth_core::{AuthResult, ReplayRepository, TokenHash};
use sqlx::PgPool;

use crate::repositories::shared::internal;

/// [`ReplayRepository`] on Postgres, with runtime-checked queries.
#[derive(Clone, Debug)]
pub struct SqlxReplayRepository {
    pool: PgPool,
}

impl SqlxReplayRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ReplayRepository for SqlxReplayRepository {
    async fn take(
        &self,
        hash: &TokenHash,
        until: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        // One statement: inserts the hash, or takes over a record that ended. Of concurrent
        // calls with one hash, the primary key lets one insert; the others wait for it and then
        // find a live record, which the `WHERE` keeps, so no row comes back for them.
        let taken: Option<i32> = sqlx::query_scalar(concat!(
            "INSERT INTO auth.oidc_exchanges (expires_at, token_hash) VALUES ($1, $2) ",
            "ON CONFLICT (token_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at ",
            "WHERE auth.oidc_exchanges.expires_at <= $3 RETURNING 1"
        ))
        .bind(until)
        .bind(hash.as_bytes().as_slice())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.oidc-exchanges.insert.failed"))?;
        Ok(taken.is_some())
    }

    async fn release(&self, hash: &TokenHash) -> AuthResult<()> {
        sqlx::query("DELETE FROM auth.oidc_exchanges WHERE token_hash = $1")
            .bind(hash.as_bytes().as_slice())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.oidc-exchanges.delete.failed"))?;
        Ok(())
    }

    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        let result = sqlx::query("DELETE FROM auth.oidc_exchanges WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.oidc-exchanges.purge.failed"))?;
        Ok(result.rows_affected())
    }
}

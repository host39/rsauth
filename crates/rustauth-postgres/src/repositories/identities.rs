//! `SqlxIdentityRepository`: links between provider identities and accounts in
//! `auth.identities`, the accounts a first provider sign-in creates, and first-run setup with a
//! provider.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rustauth_core::{
    AuthError, AuthResult, IdentityKey, IdentityRepository, NewUser, Role, User, UserId,
};
use sqlx::PgPool;

use crate::repositories::rows::{UserRow, user_columns};
use crate::repositories::shared::{advisory_lock, internal};
use crate::repositories::users::SqlxUserRepository;

/// First key of the two-integer advisory lock `link` takes per identity (the second is a hash of
/// the identity): the ASCII bytes of `ruid`. The two-integer form uses a key space apart from
/// the one-integer lock of `register`, `update`, `delete`, and `claim`.
const IDENTITY_LOCK: i32 = i32::from_be_bytes(*b"ruid");

/// [`IdentityRepository`] on Postgres, with runtime-checked queries.
///
/// `link` creates the account and its link in one transaction that first takes an advisory lock
/// on the identity, so a concurrent first sign-in of the same person waits and then finds the
/// account the first one linked. `claim` takes the same advisory lock as
/// `UserRepository::register`, so first-run setup is decided once across both sign-in methods.
#[derive(Clone, Debug)]
pub struct SqlxIdentityRepository {
    pool: PgPool,
}

impl SqlxIdentityRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl IdentityRepository for SqlxIdentityRepository {
    async fn find(&self, key: &IdentityKey) -> AuthResult<Option<User>> {
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.identities i JOIN auth.users u ON u.id = i.user_id ",
            "WHERE i.provider = $1 AND i.tenant = $2 AND i.subject = $3"
        ))
        .bind(key.provider.as_str())
        .bind(&key.tenant)
        .bind(&key.subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rustauth.identities.find.failed"))?;
        row.map(User::try_from).transpose()
    }

    async fn link(
        &self,
        key: &IdentityKey,
        user: NewUser,
        pending: bool,
    ) -> AuthResult<(User, bool)> {
        const KEY: &str = "rustauth.identities.link.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        // Concurrent first sign-ins of the same person queue here; the later ones find the
        // account the first one linked instead of creating their own.
        sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
            .bind(IDENTITY_LOCK)
            .bind(format!(
                "{}/{}/{}",
                key.provider.as_str(),
                key.tenant,
                key.subject
            ))
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        let linked: Option<UserRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM auth.identities i JOIN auth.users u ON u.id = i.user_id ",
            "WHERE i.provider = $1 AND i.tenant = $2 AND i.subject = $3"
        ))
        .bind(key.provider.as_str())
        .bind(&key.tenant)
        .bind(&key.subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        if let Some(row) = linked {
            tx.rollback().await.map_err(internal(KEY))?;
            return Ok((User::try_from(row)?, false));
        }
        let created_at = user.created_at;
        let role = user.role;
        let created = SqlxUserRepository::add(&mut tx, user, role, pending).await?;
        sqlx::query(concat!(
            "INSERT INTO auth.identities (created_at, user_id, provider, tenant, subject) ",
            "VALUES ($1, $2, $3, $4, $5)"
        ))
        .bind(created_at)
        .bind(created.id.as_uuid())
        .bind(key.provider.as_str())
        .bind(&key.tenant)
        .bind(&key.subject)
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok((created, true))
    }

    async fn claim(&self, user: UserId, at: DateTime<Utc>) -> AuthResult<User> {
        const KEY: &str = "rustauth.identities.claim.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        advisory_lock(&mut tx, KEY).await?;
        if SqlxUserRepository::administrators_on(&mut tx, KEY).await? > 0 {
            return Err(AuthError::forbidden("Setup is already complete."));
        }
        let row: Option<UserRow> = sqlx::query_as(concat!(
            "UPDATE auth.users AS u SET role = $2, pending_since = NULL, updated_at = $3 ",
            "WHERE u.id = $1 RETURNING ",
            user_columns!()
        ))
        .bind(user.as_uuid())
        .bind(Role::Administrator.as_str())
        .bind(at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        let Some(row) = row else {
            return Err(AuthError::not_found("User"));
        };
        tx.commit().await.map_err(internal(KEY))?;
        User::try_from(row)
    }
}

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

/// [`IdentityRepository`] on Postgres, with runtime-checked queries.
///
/// `link` creates the account and its link in one transaction, and a concurrent first sign-in of
/// the same person waits on the link's primary key and then uses the account that won. `claim`
/// takes the same advisory lock as `UserRepository::register`, so first-run setup is decided
/// once across both sign-in methods.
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
        let created_at = user.created_at;
        let role = user.role;
        let created = SqlxUserRepository::add(&mut tx, user, role, pending).await?;
        // A concurrent first sign-in of the same person waits here until the other transaction
        // ends; if that one linked the identity, this insert does nothing.
        let linked: Option<uuid::Uuid> = sqlx::query_scalar(concat!(
            "INSERT INTO auth.identities (created_at, user_id, provider, tenant, subject) ",
            "VALUES ($1, $2, $3, $4, $5) ON CONFLICT (provider, tenant, subject) DO NOTHING ",
            "RETURNING user_id"
        ))
        .bind(created_at)
        .bind(created.id.as_uuid())
        .bind(key.provider.as_str())
        .bind(&key.tenant)
        .bind(&key.subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        if linked.is_some() {
            tx.commit().await.map_err(internal(KEY))?;
            return Ok((created, true));
        }
        tx.rollback().await.map_err(internal(KEY))?;
        match self.find(key).await? {
            Some(existing) => Ok((existing, false)),
            // The winner's account was deleted in the meantime.
            None => Err(AuthError::internal(
                KEY,
                "the identity was linked and unlinked concurrently",
            )),
        }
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

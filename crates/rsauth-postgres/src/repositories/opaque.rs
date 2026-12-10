//! `SqlxOpaqueRepository`: OPAQUE records in `auth.opaque_credentials` and the server's states
//! between round trips in `auth.opaque_states` (ADR-011).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsauth_core::{
    AuthError, AuthResult, NewRecord, NewUser, OpaquePurpose, OpaqueRecord, OpaqueRepository,
    OpaqueState, RegisterPolicy, TokenHash, User, UserId, Username,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::repositories::rows::{UserRow, user_columns};
use crate::repositories::shared::{advisory_lock, internal, orphaned};
use crate::repositories::users::SqlxUserRepository;

/// [`OpaqueRepository`] on Postgres, with runtime-checked queries (builds never need a
/// database). Self-registration takes the same advisory lock as the classic registration, so
/// the two protocols decide the first administrator together.
#[derive(Clone, Debug)]
pub struct SqlxOpaqueRepository {
    pool: PgPool,
}

impl SqlxOpaqueRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Inserts or replaces the record of `user` on `conn`, keeping `created_at` on a
    /// replacement.
    async fn upsert(
        conn: &mut PgConnection,
        user: UserId,
        record: &NewRecord,
        key: &'static str,
    ) -> AuthResult<()> {
        sqlx::query(concat!(
            "INSERT INTO auth.opaque_credentials ",
            "(created_at, changed_at, user_id, suite, server_key, identifier, record) ",
            "VALUES ($1, $1, $2, $3, $4, $5, $6) ON CONFLICT (user_id) DO UPDATE SET ",
            "changed_at = EXCLUDED.changed_at, suite = EXCLUDED.suite, ",
            "server_key = EXCLUDED.server_key, identifier = EXCLUDED.identifier, ",
            "record = EXCLUDED.record"
        ))
        .bind(record.at)
        .bind(user.as_uuid())
        .bind(&record.suite)
        .bind(&record.server_key)
        .bind(record.identifier.as_slice())
        .bind(record.record.as_slice())
        .execute(conn)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal(key, error)
            }
        })?;
        Ok(())
    }
}

/// A user with the columns of its OPAQUE record, if it has one (a `LEFT JOIN`).
#[derive(sqlx::FromRow)]
struct AccountRow {
    #[sqlx(flatten)]
    user: UserRow,
    record_created_at: Option<DateTime<Utc>>,
    record_changed_at: Option<DateTime<Utc>>,
    suite: Option<String>,
    server_key: Option<String>,
    identifier: Option<Vec<u8>>,
    record: Option<Vec<u8>>,
}

impl AccountRow {
    fn decode(self) -> AuthResult<(User, Option<OpaqueRecord>)> {
        let user = User::try_from(self.user)?;
        let record = match (
            self.record_created_at,
            self.record_changed_at,
            self.suite,
            self.server_key,
            self.identifier,
            self.record,
        ) {
            (
                Some(created_at),
                Some(changed_at),
                Some(suite),
                Some(server_key),
                Some(identifier),
                Some(record),
            ) => Some(OpaqueRecord {
                user_id: user.id,
                suite,
                server_key,
                identifier,
                record,
                created_at,
                changed_at,
            }),
            _ => None,
        };
        Ok((user, record))
    }
}

/// One `auth.opaque_states` row.
#[derive(sqlx::FromRow)]
struct StateRow {
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    locked_until: Option<DateTime<Utc>>,
    failures: i32,
    user_id: Option<Uuid>,
    token_hash: Vec<u8>,
    purpose: String,
    username: Option<String>,
    identifier: Option<Vec<u8>>,
    state: Option<Vec<u8>>,
}

impl TryFrom<StateRow> for OpaqueState {
    type Error = AuthError;

    fn try_from(row: StateRow) -> AuthResult<Self> {
        let decode = |error| AuthError::internal("rsauth.opaque-states.decode.failed", error);
        Ok(Self {
            token_hash: TokenHash::try_from(row.token_hash.as_slice())
                .map_err(|error| decode(error.to_string()))?,
            purpose: row.purpose.parse()?,
            user_id: row.user_id.map(UserId::from),
            username: row.username.map(Username::stored),
            identifier: row.identifier,
            state: row.state,
            failures: u32::try_from(row.failures).map_err(|error| decode(error.to_string()))?,
            locked_until: row.locked_until,
            created_at: row.created_at,
            expires_at: row.expires_at,
        })
    }
}

#[async_trait]
impl OpaqueRepository for SqlxOpaqueRepository {
    async fn find(&self, username: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>> {
        let row: Option<AccountRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            ", o.created_at AS record_created_at, o.changed_at AS record_changed_at, ",
            "o.suite, o.server_key, o.identifier, o.record FROM auth.users u ",
            "LEFT JOIN auth.opaque_credentials o ON o.user_id = u.id ",
            "WHERE lower(u.username) = $1"
        ))
        .bind(username.canonical())
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.opaque-credentials.find.failed"))?;
        row.map(AccountRow::decode).transpose()
    }

    async fn sign_up(
        &self,
        user: NewUser,
        record: NewRecord,
        policy: RegisterPolicy,
    ) -> AuthResult<User> {
        const KEY: &str = "rsauth.opaque-credentials.register.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        advisory_lock(&mut tx, KEY).await?;
        let administrators = SqlxUserRepository::administrators_on(&mut tx, KEY).await?;
        let role = policy.decide(administrators)?;
        let user = SqlxUserRepository::add(&mut tx, user, role, false).await?;
        Self::upsert(&mut tx, user.id, &record, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(user)
    }

    async fn save(&self, user: UserId, record: NewRecord) -> AuthResult<()> {
        const KEY: &str = "rsauth.opaque-credentials.save.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        Self::upsert(&mut tx, user, &record, KEY).await?;
        sqlx::query("DELETE FROM auth.password_credentials WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(())
    }

    async fn delete(&self, user: UserId) -> AuthResult<bool> {
        let result = sqlx::query("DELETE FROM auth.opaque_credentials WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.opaque-credentials.delete.failed"))?;
        Ok(result.rows_affected() > 0)
    }

    async fn start(&self, state: &OpaqueState) -> AuthResult<()> {
        sqlx::query(concat!(
            "INSERT INTO auth.opaque_states (created_at, expires_at, locked_until, failures, ",
            "user_id, token_hash, purpose, username, identifier, state) ",
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
        ))
        .bind(state.created_at)
        .bind(state.expires_at)
        .bind(state.locked_until)
        .bind(i32::try_from(state.failures).unwrap_or(i32::MAX))
        .bind(state.user_id.map(|id| id.as_uuid()))
        .bind(state.token_hash.as_bytes().as_slice())
        .bind(state.purpose.as_str())
        .bind(state.username.as_ref().map(Username::as_str))
        .bind(state.identifier.as_deref())
        .bind(state.state.as_deref())
        .execute(&self.pool)
        .await
        .map_err(|error| {
            if orphaned(&error) {
                AuthError::not_found("User")
            } else {
                AuthError::internal("rsauth.opaque-states.start.failed", error)
            }
        })?;
        Ok(())
    }

    /// One statement: of two requests with the same token, only one gets the state.
    async fn take(
        &self,
        hash: &TokenHash,
        purpose: OpaquePurpose,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<OpaqueState>> {
        let row: Option<StateRow> = sqlx::query_as(concat!(
            "DELETE FROM auth.opaque_states WHERE token_hash = $1 AND purpose = $2 ",
            "AND expires_at > $3 RETURNING created_at, expires_at, locked_until, failures, ",
            "user_id, token_hash, purpose, username, identifier, state"
        ))
        .bind(hash.as_bytes().as_slice())
        .bind(purpose.as_str())
        .bind(at)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.opaque-states.take.failed"))?;
        row.map(OpaqueState::try_from).transpose()
    }

    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        let result = sqlx::query("DELETE FROM auth.opaque_states WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(internal("rsauth.opaque-states.purge.failed"))?;
        Ok(result.rows_affected())
    }
}

//! `SqlxOpaqueRepository`: OPAQUE records in `auth.opaque_credentials`, the server's states
//! between round trips in `auth.opaque_states`, and administrators' enrollments in
//! `auth.opaque_enrollments` (ADR-011).

use std::net::IpAddr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsauth_core::{
    AuthError, AuthResult, NewRecord, NewUser, OpaqueEnrollment, OpaquePurpose, OpaqueRecord,
    OpaqueRepository, OpaqueState, RegisterPolicy, TokenHash, User, UserId, Username,
};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::repositories::rows::{UserRow, user_columns};
use crate::repositories::shared::{advisory_lock, internal, orphaned};
use crate::repositories::users::SqlxUserRepository;

/// [`OpaqueRepository`] on Postgres, with runtime-checked queries (builds never need a
/// database). Self-registration takes the advisory lock of first-run setup and of the
/// last-administrator guard, so the first administrator is decided once. Every change of an
/// existing account's credentials locks its `auth.users` row first, so a password change, an
/// enrollment, and an administrator's reset cannot interleave.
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

    /// Stores `enrollment` on `conn`, replacing the account's earlier one.
    async fn offer(
        conn: &mut PgConnection,
        enrollment: &OpaqueEnrollment,
        key: &'static str,
    ) -> AuthResult<()> {
        sqlx::query(concat!(
            "INSERT INTO auth.opaque_enrollments (created_at, expires_at, user_id, token_hash) ",
            "VALUES ($1, $2, $3, $4) ON CONFLICT (user_id) DO UPDATE SET ",
            "created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at, ",
            "token_hash = EXCLUDED.token_hash"
        ))
        .bind(enrollment.created_at)
        .bind(enrollment.expires_at)
        .bind(enrollment.user_id.as_uuid())
        .bind(enrollment.token_hash.as_bytes().as_slice())
        .execute(conn)
        .await
        .map_err(internal(key))?;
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
    proved: Option<Vec<u8>>,
    state: Option<Vec<u8>>,
    enrollment: Option<Vec<u8>>,
    ip_window: Option<DateTime<Utc>>,
    ip: Option<String>,
}

/// The columns of [`StateRow`], for `RETURNING`.
macro_rules! state_columns {
    () => {
        "created_at, expires_at, locked_until, failures, user_id, token_hash, purpose, \
         username, identifier, proved, state, enrollment, ip_window, host(ip) AS ip"
    };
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
            proved: row.proved,
            state: row.state,
            failures: u32::try_from(row.failures).map_err(|error| decode(error.to_string()))?,
            locked_until: row.locked_until,
            enrollment: row
                .enrollment
                .map(|hash| TokenHash::try_from(hash.as_slice()))
                .transpose()
                .map_err(|error| decode(error.to_string()))?,
            ip: match (row.ip, row.ip_window) {
                (Some(ip), Some(window)) => Some((
                    ip.parse::<IpAddr>()
                        .map_err(|error| decode(error.to_string()))?,
                    window,
                )),
                _ => None,
            },
            created_at: row.created_at,
            expires_at: row.expires_at,
        })
    }
}

/// A user with the columns of its enrollment.
#[derive(sqlx::FromRow)]
struct EnrollmentRow {
    #[sqlx(flatten)]
    user: UserRow,
    enrollment_created_at: DateTime<Utc>,
    enrollment_expires_at: DateTime<Utc>,
    enrollment_hash: Vec<u8>,
}

impl EnrollmentRow {
    fn decode(self) -> AuthResult<(User, OpaqueEnrollment)> {
        let user = User::try_from(self.user)?;
        let token_hash = TokenHash::try_from(self.enrollment_hash.as_slice()).map_err(|error| {
            AuthError::internal("rsauth.opaque-enrollments.decode.failed", error.to_string())
        })?;
        let enrollment = OpaqueEnrollment {
            user_id: user.id,
            token_hash,
            created_at: self.enrollment_created_at,
            expires_at: self.enrollment_expires_at,
        };
        Ok((user, enrollment))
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

    async fn identifier(
        &self,
        user: UserId,
        suite: &str,
        keys: &[String],
    ) -> AuthResult<Option<Vec<u8>>> {
        sqlx::query_scalar(concat!(
            "SELECT identifier FROM auth.opaque_credentials ",
            "WHERE user_id = $1 AND suite = $2 AND server_key = ANY($3)"
        ))
        .bind(user.as_uuid())
        .bind(suite)
        .bind(keys)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.opaque-credentials.identifier.failed"))
    }

    async fn count(&self, suite: &str, server_key: &str) -> AuthResult<u64> {
        let count: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM auth.opaque_credentials ",
            "WHERE server_key = $1 AND suite = $2"
        ))
        .bind(server_key)
        .bind(suite)
        .fetch_one(&self.pool)
        .await
        .map_err(internal("rsauth.opaque-credentials.count.failed"))?;
        Ok(u64::try_from(count).unwrap_or_default())
    }

    /// One transaction: the account's row lock, then an update that matches only the record the
    /// sign-in proved (its credential identifier), still under the previous server key.
    async fn rekey(
        &self,
        user: UserId,
        from: &str,
        proved: &[u8],
        record: NewRecord,
    ) -> AuthResult<bool> {
        const KEY: &str = "rsauth.opaque-credentials.rekey.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        match SqlxUserRepository::hold(&mut tx, user, KEY).await {
            Err(AuthError::NotFound { .. }) => return Ok(false),
            other => other?,
        }
        let moved = sqlx::query(concat!(
            "UPDATE auth.opaque_credentials SET changed_at = $1, server_key = $2, ",
            "identifier = $3, record = $4 ",
            "WHERE user_id = $5 AND suite = $6 AND server_key = $7 AND identifier = $8"
        ))
        .bind(record.at)
        .bind(&record.server_key)
        .bind(record.identifier.as_slice())
        .bind(record.record.as_slice())
        .bind(user.as_uuid())
        .bind(&record.suite)
        .bind(from)
        .bind(proved)
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        if moved.rows_affected() == 0 {
            return Ok(false);
        }
        tx.commit().await.map_err(internal(KEY))?;
        Ok(true)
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
        let admission = policy.decide(administrators)?;
        let user =
            SqlxUserRepository::add(&mut tx, user, admission.role, admission.pending).await?;
        Self::upsert(&mut tx, user.id, &record, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(user)
    }

    async fn save(&self, user: UserId, record: NewRecord) -> AuthResult<()> {
        const KEY: &str = "rsauth.opaque-credentials.save.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, user, KEY).await?;
        Self::upsert(&mut tx, user, &record, KEY).await?;
        sqlx::query("DELETE FROM auth.opaque_enrollments WHERE user_id = $1")
            .bind(user.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(internal(KEY))?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(())
    }

    async fn invite(&self, user: NewUser, enrollment: &OpaqueEnrollment) -> AuthResult<User> {
        const KEY: &str = "rsauth.opaque-enrollments.invite.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        let role = user.role;
        let user = SqlxUserRepository::add(&mut tx, user, role, false).await?;
        Self::offer(&mut tx, enrollment, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(user)
    }

    async fn reset(&self, enrollment: &OpaqueEnrollment) -> AuthResult<()> {
        const KEY: &str = "rsauth.opaque-enrollments.reset.failed";
        let user = enrollment.user_id;
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, user, KEY).await?;
        SqlxUserRepository::forget(&mut tx, user, KEY).await?;
        Self::offer(&mut tx, enrollment, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(())
    }

    async fn offer(&self, enrollment: &OpaqueEnrollment) -> AuthResult<()> {
        const KEY: &str = "rsauth.opaque-enrollments.offer.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        SqlxUserRepository::hold(&mut tx, enrollment.user_id, KEY).await?;
        Self::offer(&mut tx, enrollment, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(())
    }

    async fn enrollment(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<(User, OpaqueEnrollment)>> {
        let row: Option<EnrollmentRow> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            ", e.created_at AS enrollment_created_at, e.expires_at AS enrollment_expires_at, ",
            "e.token_hash AS enrollment_hash FROM auth.opaque_enrollments e ",
            "JOIN auth.users u ON u.id = e.user_id WHERE e.token_hash = $1 AND e.expires_at > $2"
        ))
        .bind(hash.as_bytes().as_slice())
        .bind(at)
        .fetch_optional(&self.pool)
        .await
        .map_err(internal("rsauth.opaque-enrollments.find.failed"))?;
        row.map(EnrollmentRow::decode).transpose()
    }

    /// One transaction: the account's row lock, then the enrollment is deleted (spent) and the
    /// record stored only when the delete found it.
    async fn enroll(&self, user: UserId, hash: &TokenHash, record: NewRecord) -> AuthResult<bool> {
        const KEY: &str = "rsauth.opaque-enrollments.enroll.failed";
        let mut tx = self.pool.begin().await.map_err(internal(KEY))?;
        match SqlxUserRepository::hold(&mut tx, user, KEY).await {
            Err(AuthError::NotFound { .. }) => return Ok(false),
            other => other?,
        }
        let spent = sqlx::query(concat!(
            "DELETE FROM auth.opaque_enrollments ",
            "WHERE user_id = $1 AND token_hash = $2 AND expires_at > $3"
        ))
        .bind(user.as_uuid())
        .bind(hash.as_bytes().as_slice())
        .bind(record.at)
        .execute(&mut *tx)
        .await
        .map_err(internal(KEY))?;
        if spent.rows_affected() == 0 {
            return Ok(false);
        }
        Self::upsert(&mut tx, user, &record, KEY).await?;
        tx.commit().await.map_err(internal(KEY))?;
        Ok(true)
    }

    async fn start(&self, state: &OpaqueState) -> AuthResult<()> {
        sqlx::query(concat!(
            "INSERT INTO auth.opaque_states (created_at, expires_at, locked_until, failures, ",
            "user_id, token_hash, purpose, username, identifier, proved, state, enrollment, ",
            "ip_window, ip) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, ",
            "$14::inet)"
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
        .bind(state.proved.as_deref())
        .bind(state.state.as_deref())
        .bind(
            state
                .enrollment
                .as_ref()
                .map(|hash| hash.as_bytes().to_vec()),
        )
        .bind(state.ip.map(|(_, window)| window))
        .bind(state.ip.map(|(ip, _)| ip.to_string()))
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
            "AND expires_at > $3 RETURNING ",
            state_columns!()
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
        let mut purged = 0;
        for statement in [
            "DELETE FROM auth.opaque_states WHERE expires_at < $1",
            "DELETE FROM auth.opaque_enrollments WHERE expires_at < $1",
        ] {
            let result = sqlx::query(statement)
                .bind(before)
                .execute(&self.pool)
                .await
                .map_err(internal("rsauth.opaque-states.purge.failed"))?;
            purged += result.rows_affected();
        }
        Ok(purged)
    }
}

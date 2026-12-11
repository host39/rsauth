//! `UserRepository`: accounts and their lockout state. Password credentials (OPAQUE records)
//! live in `OpaqueRepository`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{Lockout, Reservation, Subject, User, UserPatch};
use crate::error::AuthResult;
use crate::values::{Page, UserId};

/// Storage for accounts. Usernames are unique case-insensitively ([`Username::canonical`]);
/// inserting a duplicate fails with `AuthError::UsernameTaken`.
#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn get(&self, id: UserId) -> AuthResult<Option<User>>;

    /// The accounts with these ids, in no particular order; missing ids are left out.
    async fn get_many(&self, ids: &[UserId]) -> AuthResult<Vec<User>>;

    /// A page of accounts ordered by lowercase username, plus the total count.
    async fn list(&self, page: Page) -> AuthResult<(Vec<User>, u64)>;

    /// Applies `patch` at `at` (including [`UserPatch::approve`]) and returns the updated user,
    /// in one transaction that loads the row, counts the other active administrators, and calls
    /// [`User::ensure_admin_remains`]
    /// (`AuthError::LastAdministrator`). Concurrent guard checks must be serialized (the
    /// Postgres adapter takes the same advisory lock as `OpaqueRepository::sign_up`). `NotFound` when missing.
    async fn update(&self, id: UserId, patch: &UserPatch, at: DateTime<Utc>) -> AuthResult<User>;

    /// Deletes the user with its credential and sessions; `false` when missing. Same guard and
    /// serialization as `update`. `UserInUse` when other records still reference the account.
    async fn delete(&self, id: UserId) -> AuthResult<bool>;

    async fn count(&self) -> AuthResult<u64>;

    /// The active administrators ([`User::is_active_administrator`]): approved, enabled
    /// accounts with the `administrator` role. While there is none, first-run setup is open.
    ///
    /// The default counts any account as one, the rule before accounts could be pending.
    /// Implement it when identity provider sign-in can create pending accounts.
    async fn administrators(&self) -> AuthResult<u64> {
        Ok(self.count().await?.min(1))
    }

    /// Starts a password check for `subject` at `at`: applies [`Lockout::reserve`] in one
    /// atomic step (concurrent attempts queue on it, so they cannot all pass the threshold
    /// check before any of them is counted) and returns its outcome. `since` is the start of the
    /// failure window. A [`Subject::Name`] without stored state starts from the default state.
    /// `NotFound` for a missing [`Subject::User`].
    async fn reserve(
        &self,
        subject: &Subject,
        at: DateTime<Utc>,
        since: DateTime<Utc>,
        threshold: u32,
    ) -> AuthResult<Reservation>;

    /// Applies [`Lockout::lock`] with `until`, but only while the stored state still
    /// [`Lockout::holds`] `seen` (what the caller's reservation returned), so concurrent
    /// failures lock once and a correct password that finished first is not undone. Returns
    /// whether this call locked; `false` for a missing subject.
    async fn lock(
        &self,
        subject: &Subject,
        seen: Lockout,
        until: DateTime<Utc>,
    ) -> AuthResult<bool>;

    /// Resets the state after a correct password, unless the subject is locked at `at` (a lock
    /// that a concurrent failure set during the check wins): then nothing changes and the stored
    /// state is returned. `NotFound` for a missing [`Subject::User`].
    async fn clear(&self, subject: &Subject, at: DateTime<Utc>) -> AuthResult<Option<Lockout>>;

    /// Resets an account's state (an administrator unlock or password reset). `NotFound` when
    /// the user is missing.
    async fn unlock(&self, user: UserId) -> AuthResult<()>;

    /// Deletes the stored state of usernames without an account that [`Lockout::is_stale`] at
    /// the window start `since`; returns how many.
    async fn prune(&self, since: DateTime<Utc>) -> AuthResult<u64>;
}

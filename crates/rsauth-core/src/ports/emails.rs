//! `EmailRepository`: the storage of email sign-in (challenges and verified addresses). Only
//! `EmailService` uses it, and only while `email` is enabled.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{Challenge, ChallengeKey, NewUser, User};
use crate::error::AuthResult;
use crate::values::{Email, TokenHash, UserId};

/// Storage for email challenges (`auth.email_challenges`) and the verified address of accounts
/// (`auth.users.email`).
#[async_trait]
pub trait EmailRepository: Send + Sync {
    /// The account whose verified email is `email`.
    async fn account(&self, email: &Email) -> AuthResult<Option<User>>;

    /// Stores `challenge` and marks the open challenges it supersedes (same purpose, and the
    /// same address for sign-in or the same account for a change) as consumed, in one
    /// transaction serialized per address. Stores nothing and returns `false` when `limit`
    /// challenges for the address were created after `since`.
    async fn issue(
        &self,
        challenge: &Challenge,
        since: DateTime<Utc>,
        limit: u32,
    ) -> AuthResult<bool>;

    /// Presents a code (`code_hash`) to the newest open challenge of `key`, in one transaction
    /// that locks it and applies [`Challenge::attempt`]: a redeemed challenge is consumed and
    /// returned; a wrong code is counted. `None` for every failure.
    async fn redeem(
        &self,
        key: &ChallengeKey,
        code_hash: &TokenHash,
        at: DateTime<Utc>,
        max_attempts: u32,
    ) -> AuthResult<Option<Challenge>>;

    /// Redeems the open sign-in challenge whose token hashes to `token_hash` (consumes and
    /// returns it); `None` when there is none.
    async fn redeem_token(
        &self,
        token_hash: &TokenHash,
        at: DateTime<Utc>,
        max_attempts: u32,
    ) -> AuthResult<Option<Challenge>>;

    /// The account of a first email sign-in: under a lock per address, an account that has
    /// verified `email` by then is returned with `false`; otherwise `user` is inserted (with
    /// `user.role`, pending since `user.created_at` when `pending` is set) with `email` verified
    /// at `user.created_at`. `UsernameTaken` when the username is taken (the service retries).
    async fn enroll(&self, user: NewUser, email: &Email, pending: bool)
    -> AuthResult<(User, bool)>;

    /// Sets the account's email, verified at `at`. `EmailTaken` when another account has
    /// verified it; `NotFound` when the account is gone.
    async fn verify(&self, user: UserId, email: &Email, at: DateTime<Utc>) -> AuthResult<User>;

    /// First-run setup by email: under the `register` lock, while no active administrator
    /// exists, the account becomes an approved administrator; `Forbidden` otherwise.
    async fn promote(&self, user: UserId, at: DateTime<Utc>) -> AuthResult<User>;

    /// Deletes challenges that expired before `before`; returns how many.
    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64>;
}

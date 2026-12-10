//! `EmailRepository`: the storage of email sign-in (challenges and verified addresses). Only
//! `EmailService` and `RecoveryService` use it, and only while `email` is enabled.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{Challenge, ChallengeKey, NewUser, Purpose, User};
use crate::error::AuthResult;
use crate::values::{Email, TokenHash, UserId};

/// Storage for email challenges (`auth.email_challenges`) and the verified address of accounts
/// (`auth.users.email`).
#[async_trait]
pub trait EmailRepository: Send + Sync {
    /// The account whose verified email is `email`.
    async fn account(&self, email: &Email) -> AuthResult<Option<User>>;

    /// Stores `challenge` and marks the open challenges it supersedes (same purpose, and the
    /// same address for sign-in or the same account for a change or a recovery) as consumed, in
    /// one transaction serialized per mailbox (and per account for a challenge of an account).
    /// Stores nothing and returns `false` when `limit` challenges were created after `since` for
    /// the address's mailbox ([`Email::mailbox`], so plus-addressed variants count together),
    /// or, for a challenge of an account, `limit` challenges for the account.
    async fn issue(
        &self,
        challenge: &Challenge,
        since: DateTime<Utc>,
        limit: u32,
    ) -> AuthResult<bool>;

    /// Presents a code (its hashes under each accepted secret, `code_hashes`) to the newest
    /// open challenge of `key`, in one transaction that locks it and applies
    /// [`Challenge::attempt`]: a redeemed challenge is consumed and returned; a wrong code is
    /// counted once. `None` for every failure.
    async fn redeem(
        &self,
        key: &ChallengeKey,
        code_hashes: &[TokenHash],
        at: DateTime<Utc>,
        max_attempts: u32,
    ) -> AuthResult<Option<Challenge>>;

    /// Redeems the open challenge of `purpose` whose token hash is one of `token_hashes` (the
    /// token's hashes under each accepted secret): consumes and returns it; `None` when there is
    /// none. A challenge of another purpose never matches. Wrong codes do not close the link (its
    /// token is too long to guess), so a stranger's guesses cannot cancel the person's mail.
    async fn redeem_link(
        &self,
        purpose: Purpose,
        token_hashes: &[TokenHash],
        at: DateTime<Utc>,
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

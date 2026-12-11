//! `SignupRepository`: the requests of pending accounts for approval (ADR-014).

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{SignupRequest, Verdict};
use crate::error::AuthResult;
use crate::values::{Email, TokenHash, UserId};

#[async_trait]
pub trait SignupRepository: Send + Sync {
    /// Stores the request, in place of the account's earlier one (and its tokens), but only while
    /// the account is still pending: `false` when it is missing or no longer pending.
    async fn save(&self, request: &SignupRequest) -> AuthResult<bool>;

    /// The account's request, if any.
    async fn get(&self, user: UserId) -> AuthResult<Option<SignupRequest>>;

    /// The request one of whose tokens hashes to `hash`, with what that token decides, while its
    /// links work at `at`. Reading spends nothing.
    async fn find(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<(SignupRequest, Verdict)>>;

    /// Deletes the account's request; `false` when there was none. Taking it this way is what
    /// makes a link single-use: of two concurrent decisions, one gets `true`.
    async fn delete(&self, user: UserId) -> AuthResult<bool>;

    /// The verified addresses of the active administrators ([`crate::entities::User::is_active_administrator`]),
    /// who get the approval mail unless `AUTH_SIGNUP_NOTIFY` names others.
    async fn administrators(&self) -> AuthResult<Vec<Email>>;
}

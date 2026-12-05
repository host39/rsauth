//! `ReplayRepository`: the ID tokens OpenID Connect sign-in already exchanged, shared by every
//! instance, so each token mints one session in the whole deployment.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::error::AuthResult;
use crate::values::TokenHash;

/// Storage of exchanged ID tokens by hash (`auth.oidc_exchanges`). Only `OidcService` uses it,
/// and only while `oidc` is enabled.
#[async_trait]
pub trait ReplayRepository: Send + Sync {
    /// Records `hash` as exchanged until `until`, atomically: `true` when it was not recorded
    /// (or its record ended at or before `now`), `false` when another exchange holds it. Of
    /// concurrent calls with one hash, on any instance, exactly one gets `true`.
    async fn take(
        &self,
        hash: &TokenHash,
        until: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> AuthResult<bool>;

    /// Forgets `hash`, after an exchange that failed, so the token may be tried again.
    async fn release(&self, hash: &TokenHash) -> AuthResult<()>;

    /// Deletes records that ended before `before`; returns how many.
    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64>;
}

//! `IdentityVerifier` and `IdentityRepository`: the ports of sign-in with an identity provider
//! (Microsoft Entra ID, OpenID Connect). Only the services of those methods use them, and only
//! while their method is enabled.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{Identity, IdentityKey, NewUser, User};
use crate::error::AuthResult;
use crate::values::UserId;

/// Checks a provider's token (for Microsoft, an Entra ID access token; for OpenID Connect, an ID
/// token) and says whose it is. The adapters are `rsauth-microsoft` and `rsauth-oidc`.
#[async_trait]
pub trait IdentityVerifier: Send + Sync {
    /// The identity a valid token names, checked at `now`. A token that is malformed, signed by
    /// an unknown key, expired, or meant for another tenant, audience, or scope fails with
    /// `AuthError::Unauthorized`; only infrastructure failures (the provider's signing keys
    /// cannot be fetched) fail with `AuthError::Internal`.
    async fn verify(&self, token: &str, now: DateTime<Utc>) -> AuthResult<Identity>;
}

/// Storage for the links between provider identities and accounts (`auth.identities`).
#[async_trait]
pub trait IdentityRepository: Send + Sync {
    /// The account linked to `key`.
    async fn find(&self, key: &IdentityKey) -> AuthResult<Option<User>>;

    /// Creates `user` (with `user.role`, pending since `user.created_at` when `pending` is set)
    /// and links it to `key`, in one transaction. When another request linked `key` first, the
    /// new account is not kept and that one is returned instead, with `false`.
    /// `AuthError::UsernameTaken` when the username is in use, so the caller can try another.
    async fn link(
        &self,
        key: &IdentityKey,
        user: NewUser,
        pending: bool,
    ) -> AuthResult<(User, bool)>;

    /// First-run setup with an identity provider: makes `user` an approved administrator, in one
    /// transaction that takes the same lock as `UserRepository::register` and checks that no
    /// active administrator ([`User::is_active_administrator`]) exists yet. Fails with
    /// `AuthError::Forbidden` when one does, and `NotFound` when the user is missing.
    async fn claim(&self, user: UserId, at: DateTime<Utc>) -> AuthResult<User>;
}

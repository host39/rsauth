//! `VaultRepository`: the storage of end-to-end encryption vaults, and `Digest`, the hash the
//! proof of key possession is checked with. Only `VaultService` uses them, and only while the
//! vault is on (`AUTH_VAULT`).

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{Vault, VaultStatus};
use crate::error::AuthResult;
use crate::values::{SlotId, UserId};

/// Storage for vaults (`auth.vaults`) and their slots (`auth.vault_slots`). Writes are guarded
/// by the epoch: the service decides the new state, and the repository stores it only when
/// nothing changed in between.
#[async_trait]
pub trait VaultRepository: Send + Sync {
    /// The user's vault with its slots, sorted by id.
    async fn find(&self, user: UserId) -> AuthResult<Option<Vault>>;

    /// The user's key id and epoch, without the slots.
    async fn status(&self, user: UserId) -> AuthResult<Option<VaultStatus>>;

    /// Stores a new vault and its slots in one transaction; `false` (and nothing stored) when
    /// the user already has one.
    async fn insert(&self, vault: &Vault) -> AuthResult<bool>;

    /// Replaces the stored header (key id, epoch, verifier, seal, `updated_at`) and the whole
    /// slot set with `vault`'s in one transaction, only while the stored vault is the one
    /// created at `vault.created_at` and its epoch is `epoch`; `false` (and nothing changed)
    /// otherwise, also when the vault is gone. The creation time tells a vault that was
    /// disabled and created again (whose epoch starts at 1 again) from the one the change read.
    async fn save(&self, vault: &Vault, epoch: i64) -> AuthResult<bool>;

    /// Deletes the user's vault and its slots while it is the one created at `created_at` and
    /// its epoch is `epoch`, and in the same transaction records `epoch` as the user's retired
    /// epoch (keeping the higher one); `false` (and nothing changed) otherwise.
    async fn delete(&self, user: UserId, epoch: i64, created_at: DateTime<Utc>)
    -> AuthResult<bool>;

    /// The epoch of the user's last deleted vault, 0 when none was deleted. A new vault starts
    /// above it.
    async fn retired(&self, user: UserId) -> AuthResult<i64>;

    /// Sets a slot's `last_used_at` (the epoch stays); `false` when the slot does not exist.
    async fn touch(&self, user: UserId, slot: SlotId, at: DateTime<Utc>) -> AuthResult<bool>;
}

/// Implemented by `rsauth-crypto` with SHA-256. The core compares the result with the stored
/// verifier in constant time.
pub trait Digest: Send + Sync {
    /// The SHA-256 of `data`.
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}

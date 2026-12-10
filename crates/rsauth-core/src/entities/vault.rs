//! The end-to-end encryption vault of an account (ADR-007): its header and key slots. Every
//! value is opaque to the server; only clients that hold the data key can check the seal.

use chrono::{DateTime, Utc};

use crate::values::{
    CredentialId, KdfParams, Kid, Label, PrfSalt, RpId, Scheme, Seal, SlotId, SlotKind, UserId,
    Verifier, Wrap,
};

/// The most slots one vault holds.
pub const MAX_SLOTS: usize = 24;

/// One way to unlock the vault: the data key wrapped under a key derived from the slot's
/// secret.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct KeySlot {
    pub id: SlotId,
    pub kind: SlotKind,
    pub scheme: Scheme,
    pub label: Label,
    /// Argon2id parameters; set for passphrase slots only.
    pub kdf: Option<KdfParams>,
    /// The PRF input; set for security key slots only.
    pub prf_salt: Option<PrfSalt>,
    /// The WebAuthn credential; set for security key slots only.
    pub credential_id: Option<CredentialId>,
    /// The relying party id the credential is bound to (ADR-012); security key slots only, and
    /// optional, since slots of earlier clients have none.
    pub rp_id: Option<RpId>,
    pub wrap: Wrap,
    /// When a client last reported unlocking with this slot.
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl KeySlot {
    /// A slot without KDF parameters or security key fields (add them with [`KeySlot::kdf`] and
    /// [`KeySlot::security_key`]), created and updated at `at`.
    pub fn new(
        id: SlotId,
        kind: SlotKind,
        scheme: Scheme,
        label: Label,
        wrap: Wrap,
        at: DateTime<Utc>,
    ) -> Self {
        Self {
            id,
            kind,
            scheme,
            label,
            kdf: None,
            prf_salt: None,
            credential_id: None,
            rp_id: None,
            wrap,
            last_used_at: None,
            created_at: at,
            updated_at: at,
        }
    }

    /// The same slot with Argon2id parameters.
    #[must_use]
    pub fn kdf(mut self, kdf: KdfParams) -> Self {
        self.kdf = Some(kdf);
        self
    }

    /// The same slot with a security key's PRF salt and credential id.
    #[must_use]
    pub fn security_key(mut self, prf_salt: PrfSalt, credential_id: CredentialId) -> Self {
        self.prf_salt = Some(prf_salt);
        self.credential_id = Some(credential_id);
        self
    }

    /// The same slot with the relying party id of its security key.
    #[must_use]
    pub fn rp_id(mut self, rp_id: RpId) -> Self {
        self.rp_id = Some(rp_id);
        self
    }

    /// The same slot with stored timestamps.
    #[must_use]
    pub fn stamped(
        mut self,
        last_used_at: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Self {
        self.last_used_at = last_used_at;
        self.created_at = created_at;
        self.updated_at = updated_at;
        self
    }
}

/// An account's vault: the header (key id, epoch, verifier, seal) and its slots, sorted by id.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Vault {
    pub user_id: UserId,
    pub kid: Kid,
    /// Starts at 1 and grows by one with every change of the header or the slots.
    pub epoch: i64,
    pub verifier: Verifier,
    pub seal: Seal,
    pub slots: Vec<KeySlot>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Vault {
    /// A new vault at epoch 1, created and updated at `at`; [`Vault::stamped`] sets another
    /// start epoch.
    pub fn new(
        user_id: UserId,
        kid: Kid,
        verifier: Verifier,
        seal: Seal,
        mut slots: Vec<KeySlot>,
        at: DateTime<Utc>,
    ) -> Self {
        slots.sort_by_key(|slot| slot.id);
        Self {
            user_id,
            kid,
            epoch: 1,
            verifier,
            seal,
            slots,
            created_at: at,
            updated_at: at,
        }
    }

    /// The same vault with a stored epoch and timestamps.
    #[must_use]
    pub fn stamped(
        mut self,
        epoch: i64,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Self {
        self.epoch = epoch;
        self.created_at = created_at;
        self.updated_at = updated_at;
        self
    }

    /// What an application server needs: whether encryption is on, and which key is current.
    pub fn status(&self) -> VaultStatus {
        VaultStatus {
            kid: self.kid.clone(),
            epoch: self.epoch,
        }
    }
}

/// The current key of a vault, for application servers that refuse plaintext while a vault
/// exists and records encrypted under any other key.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct VaultStatus {
    pub kid: Kid,
    pub epoch: i64,
}

impl VaultStatus {
    pub fn new(kid: Kid, epoch: i64) -> Self {
        Self { kid, epoch }
    }
}

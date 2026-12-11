//! DTOs for the `/auth/vault*` routes of the end-to-end encryption vault (ADR-007). Binary values
//! are base64url without padding. Request bodies refuse unknown fields, so a plaintext secret
//! (`passphrase`, `recoveryKey`) sent by mistake fails validation instead of reaching a log.
//!
//! Types that carry a proof print `***` for it in `Debug`.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// What `Debug` prints instead of a proof.
const REDACTED: &str = "***";

/// A slot's way to unlock the vault.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "snake_case")]
#[schema(as = rsauth::VaultSlotKind)]
#[non_exhaustive]
pub enum VaultSlotKind {
    /// An encryption passphrase through Argon2id (at most one).
    Passphrase,
    /// A random recovery key shown once (at most ten).
    RecoveryKey,
    /// The PRF output of a security key or passkey (at most ten).
    SecurityKey,
    /// The export key of the account's OPAQUE password (at most one, never the only slot;
    /// ADR-016). Only while password sign-in is enabled.
    Password,
}

/// Argon2id parameters of a passphrase slot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::VaultKdf)]
pub struct VaultKdf {
    /// Always `argon2id`.
    pub alg: String,
    /// Memory in KiB, 19456 to 131072. A new `rsauth/v1` slot under 47104 KiB needs `t` of at
    /// least 2.
    pub m: u32,
    /// Passes, 1 to 16.
    pub t: u32,
    /// Lanes, 1 to 4.
    pub p: u32,
    /// 16 to 64 bytes.
    pub salt: String,
}

/// A slot as the client sends it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::VaultSlotRequest)]
pub struct VaultSlotRequest {
    /// A UUID the client picks, lowercase and hyphenated.
    pub id: String,
    pub kind: VaultSlotKind,
    /// `rsauth/v1`, or a scheme the application registered for its earlier wraps.
    pub scheme: String,
    /// What the user calls the slot; at most 64 characters, no leading or trailing whitespace.
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub label: String,
    /// The data key wrapped under the slot's key: `nonce.ciphertext`.
    pub wrap: String,
    /// Passphrase slots only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<VaultKdf>,
    /// Security key slots only: the PRF input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_salt: Option<String>,
    /// Security key slots only: the WebAuthn credential id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// Security key slots only, and required there: the relying party id the credential is bound
    /// to (ADR-012), a lowercase domain or `localhost`. Sealed by the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    /// Password slots only: the HKDF salt of the key derived from the OPAQUE export key, 16 to
    /// 64 bytes (ADR-016).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
}

/// A stored slot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::VaultSlotResponse)]
pub struct VaultSlotResponse {
    pub id: String,
    pub kind: VaultSlotKind,
    pub scheme: String,
    pub label: String,
    pub wrap: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<VaultKdf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// The relying party id of a security key slot's credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    /// The HKDF salt of a password slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    /// A password slot that no longer opens with the account's password: the password changed or
    /// was reset since the slot was wrapped, the account has none, or password sign-in is off
    /// (ADR-016). Unlock with another slot and replace it. Always `false` for other kinds. Worked
    /// out by the server and not sealed: a hint, while the wrap failing to open is the proof.
    #[serde(default)]
    pub stale: bool,
    /// When a client last reported unlocking with this slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// The caller's vault: the header and every slot, sorted by id.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::VaultResponse)]
pub struct VaultResponse {
    /// How the client derives the key id, the verifier, and the seal: `rsauth/v1`. Clients
    /// refuse a scheme they do not know.
    pub scheme: String,
    /// Key id of the data key, 16 bytes.
    pub kid: String,
    /// Grows by one with every change; send it back with the next change.
    pub epoch: i64,
    /// SHA-256 of the proof of key possession.
    pub verifier: String,
    /// The client's MAC over the header and the slots, made with the data key.
    pub seal: String,
    pub slots: Vec<VaultSlotResponse>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// `POST /auth/vault`: a new vault, sealed for its start epoch (`epoch`, 1 when absent).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::CreateVaultRequest)]
pub struct CreateVaultRequest {
    /// The header's scheme: `rsauth/v1`, the only one the server accepts.
    pub scheme: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<VaultSlotRequest>,
    /// The epoch the vault starts at and is sealed for (`GET /auth/vault/next`); 1 when absent.
    /// Must be above the epoch of the account's last disabled vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<i64>,
}

/// `GET /auth/vault/next`: the epoch a new vault of the caller starts at.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::VaultNextResponse)]
pub struct VaultNextResponse {
    pub epoch: i64,
}

/// `PATCH /auth/vault`: one atomic change of the slots (removals, then replacements, then
/// additions), sealed for `epoch + 1`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::ChangeVaultRequest)]
pub struct ChangeVaultRequest {
    /// The epoch the client read.
    pub epoch: i64,
    /// The proof of key possession.
    pub proof: String,
    pub seal: String,
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub add: Vec<VaultSlotRequest>,
    /// Slots that exist, with new wraps or labels; the kind stays.
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub replace: Vec<VaultSlotRequest>,
    /// Ids of slots to remove.
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub remove: Vec<String>,
}

impl fmt::Debug for ChangeVaultRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ChangeVaultRequest")
            .field("epoch", &self.epoch)
            .field("proof", &REDACTED)
            .field("seal", &self.seal)
            .field("add", &self.add)
            .field("replace", &self.replace)
            .field("remove", &self.remove)
            .finish()
    }
}

/// `POST /auth/vault/rotate`: a new data key with a new key id and slot set, proven with the old
/// one and sealed for `epoch + 1`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::RotateVaultRequest)]
pub struct RotateVaultRequest {
    pub epoch: i64,
    /// The proof of the current (old) key.
    pub proof: String,
    /// The new header's scheme: `rsauth/v1`, the only one the server accepts.
    pub scheme: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<VaultSlotRequest>,
}

impl fmt::Debug for RotateVaultRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RotateVaultRequest")
            .field("epoch", &self.epoch)
            .field("proof", &REDACTED)
            .field("scheme", &self.scheme)
            .field("kid", &self.kid)
            .field("verifier", &self.verifier)
            .field("seal", &self.seal)
            .field("slots", &self.slots)
            .finish()
    }
}

/// `POST /auth/vault/disable`: deletes the vault, proven with the data key.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = rsauth::DisableVaultRequest)]
pub struct DisableVaultRequest {
    pub epoch: i64,
    pub proof: String,
}

impl fmt::Debug for DisableVaultRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DisableVaultRequest")
            .field("epoch", &self.epoch)
            .field("proof", &REDACTED)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_refuse_plaintext_secrets() {
        let body = r#"{"scheme":"rsauth/v1","kid":"a","verifier":"b","seal":"c","slots":[],"passphrase":"hunter2"}"#;
        assert!(serde_json::from_str::<CreateVaultRequest>(body).is_err());
        let slot =
            r#"{"id":"a","kind":"recovery_key","scheme":"rsauth/v1","wrap":"x","recoveryKey":"k"}"#;
        assert!(serde_json::from_str::<VaultSlotRequest>(slot).is_err());
        let slot = r#"{"id":"a","kind":"recovery_key","scheme":"rsauth/v1","wrap":"x"}"#;
        let parsed: VaultSlotRequest = serde_json::from_str(slot).expect("valid");
        assert_eq!(parsed.label, "");
        assert_eq!(parsed.kind, VaultSlotKind::RecoveryKey);
    }

    #[test]
    fn changes_default_to_empty_lists_and_redact_proofs() {
        let body = r#"{"epoch":3,"proof":"secret-proof","seal":"s","remove":["a"]}"#;
        let parsed: ChangeVaultRequest = serde_json::from_str(body).expect("valid");
        assert!(parsed.add.is_empty() && parsed.replace.is_empty());
        assert!(!format!("{parsed:?}").contains("secret-proof"));
        let disable = DisableVaultRequest {
            epoch: 1,
            proof: "secret-proof".to_owned(),
        };
        assert!(!format!("{disable:?}").contains("secret-proof"));
    }
}

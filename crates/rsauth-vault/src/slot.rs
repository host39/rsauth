//! Key slots: the data key wrapped under a key derived from the slot's secret, in the scheme
//! `rsauth/v1` (ADR-007). [`Slot`] serializes as the server's slot request and reads its slot
//! response (extra fields such as `lastUsedAt` are ignored).

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::encoding::{decode, decode_exact, encode};
use crate::error::VaultError;
use crate::frame::frame;
use crate::kdf::KdfParams;
use crate::key::{DataKey, KEY_BYTES, Kid, NONCE_BYTES, hkdf};
use crate::password;
use crate::recovery::RecoveryKey;
use crate::{Random, random};

/// The scheme of this library.
pub const SCHEME: &str = "rsauth/v1";
/// Longest label, in characters.
pub const LABEL_CHARS: usize = 64;
/// Size of a new PRF salt.
pub const PRF_SALT_BYTES: usize = 32;
/// Size of a PRF output (WebAuthn `prf`, CTAP2 `hmac-secret`).
pub const PRF_OUTPUT_BYTES: usize = 32;
/// Longest relying party id (a DNS name).
pub const RP_ID_CHARS: usize = 253;

const WRAP: &str = "rsauth/vault/wrap/v1";
/// The label of a slot's relying party id in its seal frame.
const RP_ID_PART: &str = "rsauth/vault/slot/rp_id/v1";
/// The label of a password slot's salt in its seal frame.
const SALT_PART: &str = "rsauth/vault/slot/salt/v1";

/// A slot's way to unlock the vault.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SlotKind {
    Passphrase,
    RecoveryKey,
    SecurityKey,
    /// The export key of the account's OPAQUE password (ADR-016).
    Password,
}

impl SlotKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::RecoveryKey => "recovery_key",
            Self::SecurityKey => "security_key",
            Self::Password => "password",
        }
    }
}

/// A slot as the server stores it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Slot {
    /// A UUID, lowercase and hyphenated, chosen by the client ([`new_id`]).
    pub id: String,
    pub kind: SlotKind,
    pub scheme: String,
    /// Trimmed, at most 64 characters (the server stores it trimmed).
    #[serde(default)]
    pub label: String,
    /// `nonce.ciphertext`.
    pub wrap: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf_salt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// The relying party id the security key's credential is bound to (ADR-012), set by
    /// [`crate::Keys::security_key`]. Required on security key slots, refused on the others, and
    /// sealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    /// The HKDF salt of a password slot (ADR-016), base64url. Sealed, and part of the wrap's
    /// associated data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    /// The server's hint that a password slot no longer opens with the account's password (it
    /// changed or was reset since the wrap). Read from `GET /auth/vault`, never sent, and not
    /// sealed: a server can lie about it, so the unwrap is what counts
    /// ([`VaultError::StalePassword`]).
    #[serde(default, skip_serializing)]
    pub stale: bool,
}

/// What unlocks a slot.
pub enum Secret<'a> {
    /// The passphrase as typed; it is normalized to Unicode NFC.
    Passphrase(&'a str),
    RecoveryKey(&'a RecoveryKey),
    /// The WebAuthn PRF output (32 bytes) of the slot's credential, evaluated on its
    /// `prf_salt` ([`crate::prf`] reads it from the browser's credential).
    SecurityKey(&'a [u8]),
    /// The OPAQUE export key (64 bytes) of the sign-in, registration, password change, or
    /// enrollment that just finished ([`crate::password`]).
    Password(&'a [u8]),
}

/// A new slot id: a random (version 4) UUID, lowercase and hyphenated.
pub fn new_id(source: &mut dyn Random) -> String {
    let mut bytes: [u8; 16] = random(source);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// A new PRF salt for a security key slot.
pub fn new_prf_salt(source: &mut dyn Random) -> [u8; PRF_SALT_BYTES] {
    random(source)
}

/// `label` as the server stores it: trimmed, at most 64 characters, no control characters.
pub(crate) fn label(text: &str) -> Result<String, VaultError> {
    let text = text.trim();
    if text.chars().count() > LABEL_CHARS || text.chars().any(char::is_control) {
        return Err(VaultError::invalid(
            "label must have at most 64 characters and no control characters",
        ));
    }
    Ok(text.to_owned())
}

/// Checks a relying party id: a lowercase domain name with at least one dot, or `localhost`;
/// never an IP address, a scheme, or a port (the server's rules).
pub fn check_rp_id(id: &str) -> Result<(), VaultError> {
    let labels: Vec<&str> = id.split('.').collect();
    let well_formed = !id.is_empty()
        && id.len() <= RP_ID_CHARS
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    let numeric = labels
        .last()
        .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()));
    if well_formed && !numeric && (labels.len() > 1 || id == "localhost") {
        Ok(())
    } else {
        Err(VaultError::invalid(
            "rpId must be a lowercase domain name with at least one dot, or localhost",
        ))
    }
}

pub(crate) fn check_id(id: &str) -> Result<(), VaultError> {
    let canonical = id.len() == 36
        && id.char_indices().all(|(index, symbol)| match index {
            8 | 13 | 18 | 23 => symbol == '-',
            _ => symbol.is_ascii_digit() || ('a'..='f').contains(&symbol),
        });
    if canonical && id != "00000000-0000-0000-0000-000000000000" {
        Ok(())
    } else {
        Err(VaultError::invalid(
            "slot id must be a UUID in lowercase hyphenated form",
        ))
    }
}

impl Slot {
    /// Whether a client at relying party `rp_id` may offer this slot: a security key slot of the
    /// scheme `rsauth/v1` bound to `rp_id`. A slot of another scheme is left to its own handler.
    pub fn serves(&self, rp_id: &str) -> bool {
        self.kind == SlotKind::SecurityKey
            && self.scheme == SCHEME
            && self.rp_id.as_deref() == Some(rp_id)
    }

    /// Checks that the slot has exactly the optional fields its kind has, as the server stores
    /// them: `kdf` on a passphrase slot; `prfSalt`, `credentialId`, and a well-formed `rpId` on
    /// a security key slot; a well-formed `salt` on a password slot; none on a recovery key slot.
    pub(crate) fn check(&self) -> Result<(), VaultError> {
        let passphrase = self.kind == SlotKind::Passphrase;
        let key = self.kind == SlotKind::SecurityKey;
        let password = self.kind == SlotKind::Password;
        for (present, wanted, field) in [
            (self.kdf.is_some(), passphrase, "kdf"),
            (self.prf_salt.is_some(), key, "prfSalt"),
            (self.credential_id.is_some(), key, "credentialId"),
            (self.rp_id.is_some(), key, "rpId"),
            (self.salt.is_some(), password, "salt"),
        ] {
            if present != wanted {
                let verb = if wanted { "needs" } else { "has no" };
                return Err(VaultError::invalid(format!(
                    "a {} slot {verb} {field}",
                    self.kind.as_str()
                )));
            }
        }
        if let Some(rp_id) = &self.rp_id {
            check_rp_id(rp_id)?;
        }
        if password {
            self.salt_bytes()?;
        }
        Ok(())
    }

    /// The decoded credential id of a security key slot.
    pub fn credential(&self) -> Result<Vec<u8>, VaultError> {
        self.credential_bytes()
    }

    /// The decoded PRF salt of a security key slot.
    pub fn salt(&self) -> Result<Vec<u8>, VaultError> {
        self.prf_salt_bytes()
    }

    /// The slot's key from its secret, for the scheme `rsauth/v1`.
    fn kek(&self, secret: &Secret<'_>) -> Result<Zeroizing<[u8; KEY_BYTES]>, VaultError> {
        match (self.kind, secret) {
            (SlotKind::Passphrase, Secret::Passphrase(passphrase)) => {
                let kdf = self
                    .kdf
                    .as_ref()
                    .ok_or_else(|| VaultError::invalid("a passphrase slot needs kdf"))?;
                let stretched = kdf.derive(passphrase)?;
                Ok(hkdf(
                    stretched.as_ref(),
                    None,
                    "rsauth/vault/kek/passphrase/v1",
                ))
            }
            (SlotKind::RecoveryKey, Secret::RecoveryKey(key)) => {
                Ok(hkdf(key.bytes(), None, "rsauth/vault/kek/recovery_key/v1"))
            }
            (SlotKind::SecurityKey, Secret::SecurityKey(output)) => {
                if output.len() != PRF_OUTPUT_BYTES {
                    return Err(VaultError::invalid("a PRF output has 32 bytes"));
                }
                let salt = self.prf_salt_bytes()?;
                Ok(hkdf(
                    output,
                    Some(&salt),
                    "rsauth/vault/kek/security_key/v1",
                ))
            }
            (SlotKind::Password, Secret::Password(export_key)) => {
                password::kek(export_key, &self.salt_bytes()?)
            }
            _ => Err(VaultError::WrongSecret),
        }
    }

    fn prf_salt_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let salt = decode(
            self.prf_salt
                .as_deref()
                .ok_or_else(|| VaultError::invalid("a security key slot needs prfSalt"))?,
            "prfSalt",
        )?;
        if !(16..=64).contains(&salt.len()) {
            return Err(VaultError::invalid("prfSalt must be 16 to 64 bytes"));
        }
        Ok(salt)
    }

    /// The decoded HKDF salt of a password slot.
    pub(crate) fn salt_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let salt = decode(
            self.salt
                .as_deref()
                .ok_or_else(|| VaultError::invalid("a password slot needs salt"))?,
            "salt",
        )?;
        if !password::SALT_RANGE.contains(&salt.len()) {
            return Err(VaultError::invalid("salt must be 16 to 64 bytes"));
        }
        Ok(salt)
    }

    fn credential_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let credential = decode(
            self.credential_id
                .as_deref()
                .ok_or_else(|| VaultError::invalid("a security key slot needs credentialId"))?,
            "credentialId",
        )?;
        if credential.is_empty() || credential.len() > 1023 {
            return Err(VaultError::invalid("credentialId must be 1 to 1023 bytes"));
        }
        Ok(credential)
    }

    /// The associated data of a `rsauth/v1` wrap.
    fn aad(&self, kid: &Kid) -> Result<Vec<u8>, VaultError> {
        let mut fields: Vec<Vec<u8>> = vec![
            kid.bytes().to_vec(),
            self.id.as_bytes().to_vec(),
            self.kind.as_str().as_bytes().to_vec(),
            self.scheme.as_bytes().to_vec(),
        ];
        match self.kind {
            SlotKind::Passphrase => {
                let kdf = self
                    .kdf
                    .as_ref()
                    .ok_or_else(|| VaultError::invalid("a passphrase slot needs kdf"))?;
                fields.extend(kdf.fields()?);
            }
            SlotKind::SecurityKey => {
                fields.push(self.credential_bytes()?);
                fields.push(self.prf_salt_bytes()?);
            }
            SlotKind::Password => fields.push(self.salt_bytes()?),
            SlotKind::RecoveryKey => {}
        }
        let parts: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        Ok(frame(WRAP, &parts))
    }

    /// Wraps `key` into this slot (scheme `rsauth/v1`), replacing its wrap.
    pub(crate) fn seal(
        mut self,
        source: &mut dyn Random,
        key: &DataKey,
        kid: &Kid,
        secret: &Secret<'_>,
    ) -> Result<Self, VaultError> {
        check_id(&self.id)?;
        self.label = label(&self.label)?;
        self.scheme = SCHEME.to_owned();
        let kek = DataKey::new(*self.kek(secret)?);
        let aad = self.aad(kid)?;
        let (nonce, sealed) = kek.seal(source, key.bytes(), &aad)?;
        self.wrap = format!("{}.{}", encode(&nonce), encode(&sealed));
        Ok(self)
    }

    /// Opens a `rsauth/v1` wrap with `secret`. A wrong secret, or a wrap changed or moved to
    /// another slot or key, is [`VaultError::WrongSecret`]; for a password slot it is
    /// [`VaultError::StalePassword`], since the export key of a finished OPAQUE exchange is
    /// right by construction and only another registration of the password gives another one.
    pub fn open(&self, kid: &Kid, secret: &Secret<'_>) -> Result<DataKey, VaultError> {
        if self.scheme != SCHEME {
            return Err(VaultError::UnknownScheme(self.scheme.clone()));
        }
        let (nonce, sealed) = self.parts()?;
        let kek = DataKey::new(*self.kek(secret)?);
        let aad = self.aad(kid)?;
        let wrong = || match self.kind {
            SlotKind::Password => VaultError::StalePassword,
            _ => VaultError::WrongSecret,
        };
        let plain = kek.open(&nonce, &sealed, &aad).map_err(|_| wrong())?;
        let bytes: [u8; KEY_BYTES] = plain.as_slice().try_into().map_err(|_| wrong())?;
        Ok(DataKey::new(bytes))
    }

    /// The nonce and ciphertext of the wrap.
    pub fn parts(&self) -> Result<([u8; NONCE_BYTES], Vec<u8>), VaultError> {
        let (nonce, sealed) = self
            .wrap
            .split_once('.')
            .ok_or_else(|| VaultError::invalid("wrap must be nonce.ciphertext"))?;
        Ok((
            decode_exact::<NONCE_BYTES>(nonce, "wrap nonce")?,
            decode(sealed, "wrap ciphertext")?,
        ))
    }

    /// The slot's fields as the seal frames them.
    pub(crate) fn sealed_fields(&self) -> Result<Vec<u8>, VaultError> {
        use crate::frame::optional;
        let kdf = match &self.kdf {
            Some(kdf) => {
                let fields = kdf.fields()?;
                let parts: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
                Some(frame("rsauth/vault/kdf/v1", &parts))
            }
            None => None,
        };
        let prf = self
            .prf_salt
            .as_deref()
            .map(|salt| decode(salt, "prfSalt"))
            .transpose()?;
        let credential = self
            .credential_id
            .as_deref()
            .map(|id| decode(id, "credentialId"))
            .transpose()?;
        let rp_id = self
            .rp_id
            .as_deref()
            .map(|rp_id| frame(RP_ID_PART, &[rp_id.as_bytes()]));
        let salt = self
            .salt
            .as_deref()
            .map(|salt| decode(salt, "salt"))
            .transpose()?
            .map(|salt| frame(SALT_PART, &[&salt]));
        let kdf = optional(kdf.as_deref());
        let prf = optional(prf.as_deref());
        let credential = optional(credential.as_deref());
        let mut parts: Vec<&[u8]> = vec![
            self.id.as_bytes(),
            self.kind.as_str().as_bytes(),
            self.scheme.as_bytes(),
            self.label.as_bytes(),
            &kdf,
            &prf,
            &credential,
            self.wrap.as_bytes(),
        ];
        // The optional parts of a kind, each framed under its own label so that one can never pass
        // for the other (a relying party id moved into `salt` changes the frame): the relying
        // party id of a security key slot (ADR-012) and the raw salt of a password slot
        // (ADR-016). An absent one adds nothing.
        parts.extend(rp_id.as_deref());
        parts.extend(salt.as_deref());
        Ok(frame("rsauth/vault/slot/v1", &parts))
    }
}

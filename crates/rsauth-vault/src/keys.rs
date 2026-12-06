//! [`Keys`]: an unlocked vault (data key and key id), with everything a client does with it:
//! make slots, seal the header and check it, prove possession, build the requests of the vault
//! routes, and encrypt application data. [`unlock`] opens a vault with one slot's secret.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Random;
use crate::encoding::{decode, decode_exact, encode};
use crate::error::VaultError;
use crate::frame::frame;
use crate::kdf::{KdfParams, check_passphrase};
use crate::key::{DataKey, KEY_BYTES, Kid, NONCE_BYTES, hkdf};
use crate::recovery::RecoveryKey;
use crate::slot::{SCHEME, Secret, Slot, SlotKind};

const SEAL: &str = "rsauth/vault/seal/v1";
const PROOF: &str = "rsauth/vault/proof/v1";
/// The most slots one vault holds (the server's limit).
pub const MAX_SLOTS: usize = 24;

/// The vault as `GET /auth/vault` returns it (`data`); timestamps are ignored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    pub kid: String,
    pub epoch: i64,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<Slot>,
}

/// Body of `POST /auth/vault`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewVault {
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<Slot>,
}

impl NewVault {
    /// The header the server stores for this request (epoch 1).
    pub fn header(&self) -> Header {
        Header {
            kid: self.kid.clone(),
            epoch: 1,
            verifier: self.verifier.clone(),
            seal: self.seal.clone(),
            slots: sorted(self.slots.clone()),
        }
    }
}

/// Body of `PATCH /auth/vault`. Holds the proof: keep it out of logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub epoch: i64,
    pub proof: String,
    pub seal: String,
    pub add: Vec<Slot>,
    pub replace: Vec<Slot>,
    pub remove: Vec<String>,
}

/// Body of `POST /auth/vault/rotate`. Holds the proof: keep it out of logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rotation {
    pub epoch: i64,
    pub proof: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<Slot>,
}

/// Body of `POST /auth/vault/disable`. Holds the proof: keep it out of logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Disable {
    pub epoch: i64,
    pub proof: String,
}

/// Opens slots of schemes other than `rsauth/v1` that an application registers: wraps it made
/// in its own format before it moved them into the vault.
pub trait Legacy {
    /// The scheme name this handler opens (`my-app/keyring/v1`).
    fn scheme(&self) -> &str;

    /// The data key from `slot`, or [`VaultError::WrongSecret`].
    fn open(&self, kid: &Kid, slot: &Slot, secret: &Secret<'_>) -> Result<DataKey, VaultError>;
}

fn sorted(mut slots: Vec<Slot>) -> Vec<Slot> {
    slots.sort_by(|left, right| left.id.cmp(&right.id));
    slots
}

/// An unlocked vault: the data key and its key id.
#[derive(Clone)]
pub struct Keys {
    key: DataKey,
    kid: Kid,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Keys")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl Keys {
    pub fn new(key: DataKey, kid: Kid) -> Self {
        Self { key, kid }
    }

    /// A new data key and key id.
    pub fn generate(source: &mut dyn Random) -> Self {
        let kid = Kid::generate(source);
        Self::new(DataKey::generate(source), kid)
    }

    pub fn key(&self) -> &DataKey {
        &self.key
    }

    pub fn kid(&self) -> &Kid {
        &self.kid
    }

    /// `kid.key` in base64url, for the device's secret store.
    pub fn export(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{}.{}", self.kid, encode(self.key.bytes())))
    }

    /// Reads what [`Keys::export`] wrote.
    pub fn import(text: &str) -> Result<Self, VaultError> {
        let (kid, key) = text
            .split_once('.')
            .ok_or_else(|| VaultError::invalid("keys must be kid.key"))?;
        let key = Zeroizing::new(decode_exact::<KEY_BYTES>(key, "key")?);
        Ok(Self::new(DataKey::new(*key), Kid::parse(kid)?))
    }

    /// The proof of key possession the server checks on every change, base64url.
    pub fn proof(&self) -> String {
        encode(self.proof_bytes().as_ref())
    }

    fn proof_bytes(&self) -> Zeroizing<[u8; KEY_BYTES]> {
        hkdf(self.key.bytes(), Some(self.kid.bytes()), PROOF)
    }

    /// `SHA-256(proof)`, base64url, which the server stores.
    pub fn verifier(&self) -> String {
        encode(&Sha256::digest(self.proof_bytes().as_ref()))
    }

    /// A passphrase slot with default Argon2id parameters and a fresh salt. Refuses passphrases
    /// under 12 characters.
    pub fn passphrase(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        passphrase: &str,
    ) -> Result<Slot, VaultError> {
        check_passphrase(passphrase)?;
        let slot = Slot {
            id: id.to_owned(),
            kind: SlotKind::Passphrase,
            scheme: SCHEME.to_owned(),
            label: label.to_owned(),
            wrap: String::new(),
            kdf: Some(KdfParams::generate(source)),
            prf_salt: None,
            credential_id: None,
        };
        slot.seal(
            source,
            &self.key,
            &self.kid,
            &Secret::Passphrase(passphrase),
        )
    }

    /// A recovery key slot.
    pub fn recovery(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        key: &RecoveryKey,
    ) -> Result<Slot, VaultError> {
        let slot = Slot {
            id: id.to_owned(),
            kind: SlotKind::RecoveryKey,
            scheme: SCHEME.to_owned(),
            label: label.to_owned(),
            wrap: String::new(),
            kdf: None,
            prf_salt: None,
            credential_id: None,
        };
        slot.seal(source, &self.key, &self.kid, &Secret::RecoveryKey(key))
    }

    /// A security key slot: `output` is the credential's PRF output on `prf_salt`.
    pub fn security_key(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        credential_id: &[u8],
        prf_salt: &[u8],
        output: &[u8],
    ) -> Result<Slot, VaultError> {
        let slot = Slot {
            id: id.to_owned(),
            kind: SlotKind::SecurityKey,
            scheme: SCHEME.to_owned(),
            label: label.to_owned(),
            wrap: String::new(),
            kdf: None,
            prf_salt: Some(encode(prf_salt)),
            credential_id: Some(encode(credential_id)),
        };
        slot.seal(source, &self.key, &self.kid, &Secret::SecurityKey(output))
    }

    /// The seal of a header with this key at `epoch` over `slots`.
    pub fn seal(&self, epoch: i64, verifier: &str, slots: &[Slot]) -> Result<String, VaultError> {
        let epoch = u64::try_from(epoch)
            .ok()
            .filter(|epoch| *epoch >= 1)
            .ok_or_else(|| VaultError::invalid("epoch must be at least 1"))?;
        let verifier = decode(verifier, "verifier")?;
        let slots = sorted(slots.to_vec());
        let count = u32::try_from(slots.len()).unwrap_or(u32::MAX);
        let mut fields = vec![
            self.kid.bytes().to_vec(),
            epoch.to_be_bytes().to_vec(),
            verifier,
            count.to_be_bytes().to_vec(),
        ];
        for slot in &slots {
            fields.push(slot.sealed_fields()?);
        }
        let parts: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        let key = hkdf(self.key.bytes(), None, SEAL);
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref())
            .map_err(|_| VaultError::invalid("seal key"))?;
        mac.update(&frame(SEAL, &parts));
        Ok(encode(&mac.finalize().into_bytes()))
    }

    /// Checks a header read from the server: same key id, the verifier of this key, and a seal
    /// made with this key over exactly these slots at this epoch. Anything else is
    /// [`VaultError::Seal`]. Clients should also refuse an epoch lower than one they saw.
    pub fn check(&self, header: &Header) -> Result<(), VaultError> {
        let kid = Kid::parse(&header.kid).map_err(|_| VaultError::Seal)?;
        if kid != self.kid || header.verifier != self.verifier() {
            return Err(VaultError::Seal);
        }
        let expected = self.seal(header.epoch, &header.verifier, &header.slots)?;
        let given = decode(&header.seal, "seal").map_err(|_| VaultError::Seal)?;
        let expected = decode(&expected, "seal")?;
        let key = hkdf(self.key.bytes(), None, SEAL);
        // Compare through a MAC verification, which runs in constant time.
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref())
            .map_err(|_| VaultError::invalid("seal key"))?;
        mac.update(&expected);
        let tag = mac.clone().finalize().into_bytes();
        let mut other = Hmac::<Sha256>::new_from_slice(key.as_ref())
            .map_err(|_| VaultError::invalid("seal key"))?;
        other.update(&given);
        other.verify(&tag).map_err(|_| VaultError::Seal)
    }

    /// The request that creates a vault with `slots` (at least one).
    pub fn create(&self, slots: Vec<Slot>) -> Result<NewVault, VaultError> {
        check_set(&slots)?;
        let verifier = self.verifier();
        let seal = self.seal(1, &verifier, &slots)?;
        Ok(NewVault {
            kid: self.kid.to_string(),
            verifier,
            seal,
            slots: sorted(slots),
        })
    }

    /// Starts a change of `header`'s slots; `header` must be checked ([`Keys::check`]).
    pub fn change(&self, header: &Header) -> Changes<'_> {
        Changes {
            keys: self,
            header: header.clone(),
            add: Vec::new(),
            replace: Vec::new(),
            remove: Vec::new(),
        }
    }

    /// The request that deletes the vault.
    pub fn disable(&self, header: &Header) -> Disable {
        Disable {
            epoch: header.epoch,
            proof: self.proof(),
        }
    }

    /// The request that replaces `old`'s vault (`header`) with this key and `slots`.
    pub fn rotate(
        &self,
        old: &Keys,
        header: &Header,
        slots: Vec<Slot>,
    ) -> Result<Rotation, VaultError> {
        check_set(&slots)?;
        if self.kid == old.kid {
            return Err(VaultError::invalid("a new key needs a new key id"));
        }
        let epoch = header.epoch + 1;
        let verifier = self.verifier();
        let seal = self.seal(epoch, &verifier, &slots)?;
        Ok(Rotation {
            epoch: header.epoch,
            proof: old.proof(),
            kid: self.kid.to_string(),
            verifier,
            seal,
            slots: sorted(slots),
        })
    }

    /// Encrypts application data under the data key. The associated data is `label` (chosen by
    /// the application, for example `my-app/record/v1`) framed with `fields` (for example the
    /// key id, the record's kind, and its id), so a ciphertext never opens under another label
    /// or other fields.
    pub fn encrypt(
        &self,
        source: &mut dyn Random,
        label: &str,
        fields: &[&[u8]],
        message: &[u8],
    ) -> ([u8; NONCE_BYTES], Vec<u8>) {
        self.key.seal(source, message, &frame(label, fields))
    }

    /// Decrypts what [`Keys::encrypt`] made with the same label and fields.
    pub fn decrypt(
        &self,
        label: &str,
        fields: &[&[u8]],
        nonce: &[u8; NONCE_BYTES],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.key.open(nonce, sealed, &frame(label, fields))
    }
}

/// Slot ids unique, at most [`MAX_SLOTS`], at least one.
fn check_set(slots: &[Slot]) -> Result<(), VaultError> {
    if slots.is_empty() {
        return Err(VaultError::invalid("a vault needs at least one slot"));
    }
    if slots.len() > MAX_SLOTS {
        return Err(VaultError::invalid("a vault holds at most 24 slots"));
    }
    let mut ids: Vec<&str> = slots.iter().map(|slot| slot.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != slots.len() {
        return Err(VaultError::invalid("slot ids must be unique"));
    }
    Ok(())
}

/// A change of a vault's slots being built: removals, then replacements, then additions, as the
/// server applies them.
pub struct Changes<'a> {
    keys: &'a Keys,
    header: Header,
    add: Vec<Slot>,
    replace: Vec<Slot>,
    remove: Vec<String>,
}

impl Changes<'_> {
    #[must_use]
    pub fn insert(mut self, slot: Slot) -> Self {
        self.add.push(slot);
        self
    }

    #[must_use]
    pub fn replace(mut self, slot: Slot) -> Self {
        self.replace.push(slot);
        self
    }

    #[must_use]
    pub fn remove(mut self, id: impl Into<String>) -> Self {
        self.remove.push(id.into());
        self
    }

    /// The request, and the header the server will store when it accepts it.
    pub fn finish(self) -> Result<(Change, Header), VaultError> {
        let mut slots = self.header.slots.clone();
        for id in &self.remove {
            let position = slots
                .iter()
                .position(|slot| &slot.id == id)
                .ok_or(VaultError::MissingSlot)?;
            slots.remove(position);
        }
        for slot in &self.replace {
            let stored = slots
                .iter_mut()
                .find(|stored| stored.id == slot.id)
                .ok_or(VaultError::MissingSlot)?;
            if stored.kind != slot.kind {
                return Err(VaultError::invalid("a slot keeps its kind"));
            }
            *stored = slot.clone();
        }
        for slot in &self.add {
            if slots.iter().any(|stored| stored.id == slot.id) {
                return Err(VaultError::invalid("a slot with this id already exists"));
            }
            slots.push(slot.clone());
        }
        check_set(&slots)?;
        let epoch = self.header.epoch + 1;
        let seal = self.keys.seal(epoch, &self.header.verifier, &slots)?;
        let header = Header {
            kid: self.header.kid.clone(),
            epoch,
            verifier: self.header.verifier.clone(),
            seal: seal.clone(),
            slots: sorted(slots),
        };
        let change = Change {
            epoch: self.header.epoch,
            proof: self.keys.proof(),
            seal,
            add: self.add,
            replace: self.replace,
            remove: self.remove,
        };
        Ok((change, header))
    }
}

/// Opens `header` with the secret of slot `id`: unwraps the data key (a `rsauth/v1` slot, or a
/// registered [`Legacy`] scheme), then checks the header with it ([`Keys::check`]), so a vault
/// the server changed never unlocks.
pub fn unlock(
    header: &Header,
    id: &str,
    secret: &Secret<'_>,
    legacy: &[&dyn Legacy],
) -> Result<Keys, VaultError> {
    let kid = Kid::parse(&header.kid)?;
    let slot = header
        .slots
        .iter()
        .find(|slot| slot.id == id)
        .ok_or(VaultError::MissingSlot)?;
    let key = if slot.scheme == SCHEME {
        slot.open(&kid, secret)?
    } else {
        legacy
            .iter()
            .find(|handler| handler.scheme() == slot.scheme)
            .ok_or_else(|| VaultError::UnknownScheme(slot.scheme.clone()))?
            .open(&kid, slot, secret)?
    };
    let keys = Keys::new(key, kid);
    keys.check(header)?;
    Ok(keys)
}

impl std::fmt::Debug for Change {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Change")
            .field("epoch", &self.epoch)
            .field("add", &self.add.len())
            .field("replace", &self.replace.len())
            .field("remove", &self.remove)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Rotation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Rotation")
            .field("epoch", &self.epoch)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Disable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Disable")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

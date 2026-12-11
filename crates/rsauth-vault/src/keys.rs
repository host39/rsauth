//! [`Keys`]: an unlocked vault (data key and key id), with everything a client does with it:
//! make slots, seal the header and check it, prove possession, build the requests of the vault
//! routes, and encrypt application data. [`unlock`] opens a vault with one slot's secret.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Random;
use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::frame::frame;
use crate::kdf::{KdfParams, check_passphrase};
use crate::key::{DataKey, KEY_BYTES, Kid, NONCE_BYTES, hkdf};
use crate::password;
use crate::prf::Target;
use crate::recovery::RecoveryKey;
use crate::slot::{SCHEME, Secret, Slot, SlotKind, check_id, check_rp_id, label};

/// The scheme of the header this library makes and reads (ADR-007, ADR-018): the key id, the
/// verifier from `rsauth/vault/proof/v1`, and the seal from `rsauth/vault/seal/v1`. A header of
/// another scheme is refused ([`VaultError::UnknownVaultScheme`]).
pub const VAULT_SCHEME: &str = "rsauth/v1";
/// The algorithm id of record encryption: the first byte of every sealed record, XChaCha20-
/// Poly1305 with a random 24-byte nonce under the data key ([`Keys::encrypt`]). Other ids are
/// refused ([`VaultError::UnknownAlgorithm`]).
pub const RECORD_ALGORITHM: u8 = 1;
const SEAL: &str = "rsauth/vault/seal/v1";
const PROOF: &str = "rsauth/vault/proof/v1";
/// The most slots one vault holds (the server's limit).
pub const MAX_SLOTS: usize = 24;

/// The vault as `GET /auth/vault` returns it (`data`); timestamps are ignored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    /// `rsauth/v1` ([`VAULT_SCHEME`]).
    pub scheme: String,
    pub kid: String,
    pub epoch: i64,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<Slot>,
}

impl Header {
    /// The password slot (ADR-016), if the vault has one.
    pub fn password(&self) -> Option<&Slot> {
        self.slots
            .iter()
            .find(|slot| slot.kind == SlotKind::Password)
    }
}

/// Body of `POST /auth/vault`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewVault {
    pub scheme: String,
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<Slot>,
    /// The start epoch the seal covers; left out of the body when 1, so servers from before
    /// start epochs still accept it.
    #[serde(default = "first", skip_serializing_if = "is_first")]
    pub epoch: i64,
}

fn first() -> i64 {
    1
}

fn is_first(epoch: &i64) -> bool {
    *epoch == 1
}

impl NewVault {
    /// The header the server stores for this request (at `epoch`).
    pub fn header(&self) -> Header {
        Header {
            scheme: self.scheme.clone(),
            kid: self.kid.clone(),
            epoch: self.epoch,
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
    pub scheme: String,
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

fn sorted(mut slots: Vec<Slot>) -> Vec<Slot> {
    slots.sort_by(|left, right| left.id.cmp(&right.id));
    slots
}

/// An unlocked vault: the data key and its key id.
#[derive(Clone)]
pub struct Keys {
    pub(crate) key: DataKey,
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
        let bytes = Zeroizing::new(decode(key, "key")?);
        let key: Zeroizing<[u8; KEY_BYTES]> = Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| VaultError::invalid("key must be 32 bytes"))?,
        );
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
            rp_id: None,
            salt: None,
            stale: false,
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
            rp_id: None,
            salt: None,
            stale: false,
        };
        slot.seal(source, &self.key, &self.kid, &Secret::RecoveryKey(key))
    }

    /// A security key slot for the credential and salt of `target`: `output` is the credential's
    /// PRF output on that salt (32 bytes), and `rp_id` the relying party id the credential is
    /// bound to (ADR-012), sealed with the slot; [`Keys::check`] refuses a security key slot
    /// without one. [`crate::prf`] builds the WebAuthn options and reads `output` from the
    /// browser's credential.
    pub fn security_key(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        target: &Target,
        output: &[u8],
        rp_id: &str,
    ) -> Result<Slot, VaultError> {
        check_rp_id(rp_id)?;
        let slot = Slot {
            id: id.to_owned(),
            kind: SlotKind::SecurityKey,
            scheme: SCHEME.to_owned(),
            label: label.to_owned(),
            wrap: String::new(),
            kdf: None,
            prf_salt: Some(encode(&target.prf_salt)),
            credential_id: Some(encode(&target.credential_id)),
            rp_id: Some(rp_id.to_owned()),
            salt: None,
            stale: false,
        };
        slot.seal(source, &self.key, &self.kid, &Secret::SecurityKey(output))
    }

    /// A password slot (ADR-016) from `export_key`, the 64-byte OPAQUE export key of the
    /// registration, password change, enrollment, or sign-in that just finished, with a fresh
    /// salt. After a password change, make it with the same `id` and label as the slot it
    /// replaces and send it as a replacement right after the change finishes: the old slot
    /// opens only with the old password's export key.
    pub fn password(
        &self,
        source: &mut dyn Random,
        id: &str,
        label: &str,
        export_key: &[u8],
    ) -> Result<Slot, VaultError> {
        let slot = Slot {
            id: id.to_owned(),
            kind: SlotKind::Password,
            scheme: SCHEME.to_owned(),
            label: label.to_owned(),
            wrap: String::new(),
            kdf: None,
            prf_salt: None,
            credential_id: None,
            rp_id: None,
            salt: Some(encode(&password::new_salt(source))),
            stale: false,
        };
        slot.seal(source, &self.key, &self.kid, &Secret::Password(export_key))
    }

    /// Checks that `secret` opens `slot` to this key, before the slot is sent (the "unwrap before
    /// save" rule; [`VaultError::WrongSecret`] otherwise). For a new security key slot, pass the
    /// output of a fresh assertion ([`crate::prf::Target::new`], [`crate::prf::request_options`]),
    /// never the output the creation returned: that one made the wrap, so it always passes, while
    /// some authenticators give a different output at creation than at every later unlock.
    pub fn confirm(&self, slot: &Slot, secret: &Secret<'_>) -> Result<(), VaultError> {
        if slot.open(&self.kid, secret)? == self.key {
            Ok(())
        } else {
            Err(VaultError::WrongSecret)
        }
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

    /// Checks a header read from the server: same key id, the verifier of this key, every slot
    /// with exactly the optional fields of its kind (a relying party id only and always on a
    /// security key slot, a salt only and always on a password slot), and a seal made with this
    /// key over exactly these slots at this epoch. Anything else is [`VaultError::Seal`]. Clients
    /// should also refuse an epoch lower than one they saw.
    pub fn check(&self, header: &Header) -> Result<(), VaultError> {
        known(header)?;
        let kid = Kid::parse(&header.kid).map_err(|_| VaultError::Seal)?;
        if kid != self.kid || header.verifier != self.verifier() {
            return Err(VaultError::Seal);
        }
        if header.slots.iter().any(|slot| slot.check().is_err()) {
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

    /// [`Keys::check`], and refuses a header older than `seen`, the highest epoch this client
    /// stored for the account ([`VaultError::Rollback`]). Store `header.epoch` after each check:
    /// the seal alone cannot tell an old genuine header from the current one.
    pub fn current(&self, header: &Header, seen: i64) -> Result<(), VaultError> {
        self.check(header)?;
        if header.epoch < seen {
            return Err(VaultError::Rollback);
        }
        Ok(())
    }

    /// [`Keys::current`] with `Some(seen)`, [`Keys::check`] with `None`. Every operation that
    /// reads a header takes `seen`, so skipping the rollback check is a choice the caller makes
    /// in writing (`None`: the first time an account's vault is read on this device).
    pub fn verify(&self, header: &Header, seen: Option<i64>) -> Result<(), VaultError> {
        match seen {
            Some(seen) => self.current(header, seen),
            None => self.check(header),
        }
    }

    /// The request that creates a vault with `slots` (at least one), sealed for `epoch`: the
    /// higher of the server's start epoch (`GET /auth/vault/next`) and one above the highest
    /// epoch this client stored for the account, so the rollback check never has to start
    /// over for a new vault. Labels are trimmed as the server requires.
    pub fn create(&self, slots: Vec<Slot>, epoch: i64) -> Result<NewVault, VaultError> {
        if epoch < 1 {
            return Err(VaultError::invalid("a vault starts at epoch 1 or later"));
        }
        let slots = check_set(slots)?;
        let verifier = self.verifier();
        let seal = self.seal(epoch, &verifier, &slots)?;
        Ok(NewVault {
            scheme: VAULT_SCHEME.to_owned(),
            kid: self.kid.to_string(),
            verifier,
            seal,
            slots: sorted(slots),
            epoch,
        })
    }

    /// Starts a change of `header`'s slots. [`Changes::finish`] checks the header first
    /// ([`Keys::verify`] with `seen`).
    pub fn change(&self, header: &Header, seen: Option<i64>) -> Changes<'_> {
        Changes {
            keys: self,
            header: header.clone(),
            seen,
            add: Vec::new(),
            replace: Vec::new(),
            remove: Vec::new(),
        }
    }

    /// The request that deletes the vault (after [`Keys::verify`] of `header` with `seen`).
    pub fn disable(&self, header: &Header, seen: Option<i64>) -> Result<Disable, VaultError> {
        self.verify(header, seen)?;
        Ok(Disable {
            epoch: header.epoch,
            proof: self.proof(),
        })
    }

    /// The request that replaces `old`'s vault (`header`) with this key and `slots`.
    pub fn rotate(
        &self,
        old: &Keys,
        header: &Header,
        slots: Vec<Slot>,
        seen: Option<i64>,
    ) -> Result<Rotation, VaultError> {
        old.verify(header, seen)?;
        let slots = check_set(slots)?;
        if self.kid == old.kid {
            return Err(VaultError::invalid("a new key needs a new key id"));
        }
        let epoch = next(header.epoch)?;
        let verifier = self.verifier();
        let seal = self.seal(epoch, &verifier, &slots)?;
        Ok(Rotation {
            epoch: header.epoch,
            proof: old.proof(),
            scheme: VAULT_SCHEME.to_owned(),
            kid: self.kid.to_string(),
            verifier,
            seal,
            slots: sorted(slots),
        })
    }

    /// Encrypts application data under the data key. The associated data is the algorithm id and `label` (chosen by
    /// the application, for example `my-app/record/v1`) framed with `fields`, so a ciphertext
    /// never opens under another label or other fields. Put everything that names the data in
    /// `fields` (at least the record's kind and id): a server can otherwise swap two
    /// ciphertexts under the same label. [`Keys::seal_record`] does that for records.
    ///
    /// The result is one value to store: the algorithm id ([`RECORD_ALGORITHM`], one byte), the
    /// 24-byte nonce, and the ciphertext with its tag.
    pub fn encrypt(
        &self,
        source: &mut dyn Random,
        label: &str,
        fields: &[&[u8]],
        message: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let (nonce, ciphertext) = self.key.seal(
            source,
            message,
            &record_aad(RECORD_ALGORITHM, label, fields),
        )?;
        let mut sealed = Vec::with_capacity(1 + NONCE_BYTES + ciphertext.len());
        sealed.push(RECORD_ALGORITHM);
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    /// [`Keys::encrypt`] bound to the key id, `kind`, and `id`, so a record never opens as
    /// another record, another kind, or under another key.
    pub fn seal_record(
        &self,
        source: &mut dyn Random,
        label: &str,
        kind: &str,
        id: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let kid = self.kid.to_string();
        self.encrypt(
            source,
            label,
            &[kid.as_bytes(), kind.as_bytes(), id.as_bytes()],
            message,
        )
    }

    /// Opens what [`Keys::seal_record`] made with the same label, kind, and id; anything else
    /// is `Damaged`, and another algorithm id `UnknownAlgorithm`.
    pub fn open_record(
        &self,
        label: &str,
        kind: &str,
        id: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let kid = self.kid.to_string();
        self.decrypt(
            label,
            &[kid.as_bytes(), kind.as_bytes(), id.as_bytes()],
            sealed,
        )
    }

    /// Decrypts what [`Keys::encrypt`] made with the same label and fields. Refuses an
    /// algorithm id other than [`RECORD_ALGORITHM`] ([`VaultError::UnknownAlgorithm`]); a value
    /// too short to hold a nonce and a tag, or one that does not authenticate, is `Damaged`.
    pub fn decrypt(
        &self,
        label: &str,
        fields: &[&[u8]],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let (&algorithm, rest) = sealed.split_first().ok_or(VaultError::Damaged)?;
        if algorithm != RECORD_ALGORITHM {
            return Err(VaultError::UnknownAlgorithm(algorithm));
        }
        let (nonce, ciphertext) = rest
            .split_first_chunk::<NONCE_BYTES>()
            .ok_or(VaultError::Damaged)?;
        self.key
            .open(nonce, ciphertext, &record_aad(algorithm, label, fields))
    }
}

/// The associated data of a record: the algorithm id, then the label and fields, framed, so the
/// id byte in front of the ciphertext is authenticated as well.
pub(crate) fn record_aad(algorithm: u8, label: &str, fields: &[&[u8]]) -> Vec<u8> {
    let algorithm = [algorithm];
    let mut all: Vec<&[u8]> = Vec::with_capacity(1 + fields.len());
    all.push(&algorithm);
    all.extend_from_slice(fields);
    frame(label, &all)
}

/// Refuses a header of a scheme this library does not know.
fn known(header: &Header) -> Result<(), VaultError> {
    if header.scheme == VAULT_SCHEME {
        Ok(())
    } else {
        Err(VaultError::UnknownVaultScheme(header.scheme.clone()))
    }
}

fn next(epoch: i64) -> Result<i64, VaultError> {
    epoch
        .checked_add(1)
        .ok_or_else(|| VaultError::invalid("epoch overflow"))
}

/// A slot as the server accepts it: a canonical id, a trimmed label, and exactly the optional
/// fields of its kind ([`Slot::check`]).
fn prepare(mut slot: Slot) -> Result<Slot, VaultError> {
    check_id(&slot.id)?;
    slot.label = label(&slot.label)?;
    slot.check()?;
    Ok(slot)
}

/// The server's rules of a whole slot set: at least one and at most [`MAX_SLOTS`], each kind
/// within its limit, unique ids, one slot per security key credential, and never a password
/// slot alone (a password reset would lose the data key with it, ADR-016). Returns the slots
/// prepared and sorted.
fn check_set(slots: Vec<Slot>) -> Result<Vec<Slot>, VaultError> {
    let slots = slots
        .into_iter()
        .map(prepare)
        .collect::<Result<Vec<_>, _>>()?;
    if slots.is_empty() {
        return Err(VaultError::invalid("a vault needs at least one slot"));
    }
    if slots.len() > MAX_SLOTS {
        return Err(VaultError::invalid("a vault holds at most 24 slots"));
    }
    for (kind, max) in [
        (SlotKind::Passphrase, 1),
        (SlotKind::RecoveryKey, 10),
        (SlotKind::SecurityKey, 10),
        (SlotKind::Password, 1),
    ] {
        if slots.iter().filter(|slot| slot.kind == kind).count() > max {
            return Err(VaultError::invalid(format!(
                "a vault holds at most {max} {} slots",
                kind.as_str()
            )));
        }
    }
    let mut ids: Vec<&str> = slots.iter().map(|slot| slot.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != slots.len() {
        return Err(VaultError::invalid("slot ids must be unique"));
    }
    let mut credentials: Vec<&str> = slots
        .iter()
        .filter_map(|slot| slot.credential_id.as_deref())
        .collect();
    let count = credentials.len();
    credentials.sort_unstable();
    credentials.dedup();
    if credentials.len() != count {
        return Err(VaultError::invalid(
            "each security key may have only one slot",
        ));
    }
    if slots.iter().all(|slot| slot.kind == SlotKind::Password) {
        return Err(VaultError::invalid(
            "a password slot cannot be the only slot: add a recovery key or another slot",
        ));
    }
    Ok(sorted(slots))
}

/// A change of a vault's slots being built: removals, then replacements, then additions, as the
/// server applies them.
pub struct Changes<'a> {
    keys: &'a Keys,
    header: Header,
    seen: Option<i64>,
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

    /// Checks the header ([`Keys::check`]), then returns the request and the header the server
    /// will store when it accepts it. Applies the server's rules: each slot id at most once,
    /// removals, then replacements (same kind), then additions, and the limits of a slot set.
    pub fn finish(self) -> Result<(Change, Header), VaultError> {
        self.keys.verify(&self.header, self.seen)?;
        if self.add.is_empty() && self.replace.is_empty() && self.remove.is_empty() {
            return Err(VaultError::invalid("the change is empty"));
        }
        let add = self
            .add
            .into_iter()
            .map(prepare)
            .collect::<Result<Vec<_>, _>>()?;
        let replace = self
            .replace
            .into_iter()
            .map(prepare)
            .collect::<Result<Vec<_>, _>>()?;
        let mut named: Vec<&str> = self
            .remove
            .iter()
            .map(String::as_str)
            .chain(replace.iter().map(|slot| slot.id.as_str()))
            .chain(add.iter().map(|slot| slot.id.as_str()))
            .collect();
        let count = named.len();
        named.sort_unstable();
        named.dedup();
        if named.len() != count {
            return Err(VaultError::invalid(
                "each slot may appear only once in a change",
            ));
        }
        let mut slots = self.header.slots.clone();
        for id in &self.remove {
            let position = slots
                .iter()
                .position(|slot| &slot.id == id)
                .ok_or(VaultError::MissingSlot)?;
            slots.remove(position);
        }
        for slot in &replace {
            let stored = slots
                .iter_mut()
                .find(|stored| stored.id == slot.id)
                .ok_or(VaultError::MissingSlot)?;
            if stored.kind != slot.kind {
                return Err(VaultError::invalid("a slot keeps its kind"));
            }
            *stored = slot.clone();
        }
        for slot in &add {
            if slots.iter().any(|stored| stored.id == slot.id) {
                return Err(VaultError::invalid("a slot with this id already exists"));
            }
            slots.push(slot.clone());
        }
        if slots.is_empty() {
            return Err(VaultError::invalid("at least one slot must remain"));
        }
        let slots = check_set(slots)?;
        let epoch = next(self.header.epoch)?;
        let seal = self.keys.seal(epoch, &self.header.verifier, &slots)?;
        let header = Header {
            scheme: self.header.scheme.clone(),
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
            add,
            replace,
            remove: self.remove,
        };
        Ok((change, header))
    }
}

/// Opens `header` with the secret of slot `id`: unwraps the data key (only `rsauth/v1` slots
/// open), then checks the header with it ([`Keys::verify`] with
/// `seen`), so a vault the server changed, or rolled back below `seen`, never unlocks.
pub fn unlock(
    header: &Header,
    id: &str,
    secret: &Secret<'_>,
    seen: Option<i64>,
) -> Result<Keys, VaultError> {
    known(header)?;
    let kid = Kid::parse(&header.kid)?;
    let slot = header
        .slots
        .iter()
        .find(|slot| slot.id == id)
        .ok_or(VaultError::MissingSlot)?;
    if slot.scheme != SCHEME {
        return Err(VaultError::UnknownScheme(slot.scheme.clone()));
    }
    let key = slot.open(&kid, secret)?;
    let keys = Keys::new(key, kid);
    keys.verify(header, seen)?;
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

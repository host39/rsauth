//! `VaultService`: the end-to-end encryption vault (ADR-007). Clients make the data key, wrap it
//! under one key per slot, seal the header, and send only opaque values; this service checks
//! their shape, the slot rules, the epoch, and the proof of key possession, and stores them.
//!
//! Built by `AuthService::new` only while the vault is on (`AUTH_VAULT`). While it is off,
//! nothing in this module runs: no route reaches it and its ports are never called.
//!
//! Password slots (ADR-016) wrap the data key under a key derived from OPAQUE's export key. They
//! exist only while password sign-in is enabled too: only then does the service hold the OPAQUE
//! record storage, which it reads to bind each new password wrap to the account's current
//! record and to tell which password slots are stale.

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};

use crate::config::AuthConfig;
use crate::entities::{KeySlot, MAX_SLOTS, Principal, Vault, VaultStatus};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, Digest, OpaqueRepository, Ports, VaultRepository};
use crate::services::stepup::StepUp;
use crate::values::{
    AuthMethod, CredentialId, KdfParams, Kid, Label, PrfSalt, Proof, RpId, STRONG_MEMORY, Salt,
    Scheme, Seal, SlotId, SlotKind, UserId, Verifier, Wrap, base64,
};

/// Argon2id parameters of a passphrase slot, as the client sends them.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct KdfInput {
    pub alg: String,
    /// Memory in KiB.
    pub m: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
    /// base64url.
    pub salt: String,
}

impl KdfInput {
    pub fn new(alg: impl Into<String>, m: u32, t: u32, p: u32, salt: impl Into<String>) -> Self {
        Self {
            alg: alg.into(),
            m,
            t,
            p,
            salt: salt.into(),
        }
    }
}

/// A slot as the client sends it. Binary values are base64url.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SlotInput {
    /// A UUID the client picks, lowercase and hyphenated.
    pub id: String,
    /// `passphrase`, `recovery_key`, `security_key`, or `password`.
    pub kind: String,
    pub scheme: String,
    pub label: String,
    /// `nonce.ciphertext`.
    pub wrap: String,
    /// Required for passphrase slots, refused for the others.
    pub kdf: Option<KdfInput>,
    /// Required for security key slots, refused for the others.
    pub prf_salt: Option<String>,
    /// Required for security key slots, refused for the others.
    pub credential_id: Option<String>,
    /// The relying party id of a security key slot's credential (ADR-012); required for security
    /// key slots, refused for the others.
    pub rp_id: Option<String>,
    /// The HKDF salt of a password slot (ADR-016); required for password slots, refused for the
    /// others.
    pub salt: Option<String>,
}

impl SlotInput {
    pub fn new(
        id: impl Into<String>,
        kind: impl Into<String>,
        scheme: impl Into<String>,
        label: impl Into<String>,
        wrap: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind: kind.into(),
            scheme: scheme.into(),
            label: label.into(),
            wrap: wrap.into(),
            kdf: None,
            prf_salt: None,
            credential_id: None,
            rp_id: None,
            salt: None,
        }
    }

    #[must_use]
    pub fn kdf(mut self, kdf: KdfInput) -> Self {
        self.kdf = Some(kdf);
        self
    }

    #[must_use]
    pub fn security_key(
        mut self,
        prf_salt: impl Into<String>,
        credential_id: impl Into<String>,
    ) -> Self {
        self.prf_salt = Some(prf_salt.into());
        self.credential_id = Some(credential_id.into());
        self
    }

    /// The relying party id of the security key's credential.
    #[must_use]
    pub fn rp_id(mut self, rp_id: impl Into<String>) -> Self {
        self.rp_id = Some(rp_id.into());
        self
    }

    /// The HKDF salt of a password slot.
    #[must_use]
    pub fn password(mut self, salt: impl Into<String>) -> Self {
        self.salt = Some(salt.into());
        self
    }

    /// Checks every field (`field` prefixes the names in errors, for example `slots[0]`) and
    /// the fields its kind requires and refuses. A password slot is bound to `record`.
    fn parse(&self, field: &str, at: DateTime<Utc>, record: &Record) -> AuthResult<KeySlot> {
        let name = |part: &str| format!("{field}.{part}");
        let kind = SlotKind::parse(&self.kind, &name("kind"))?;
        let mut slot = KeySlot::new(
            SlotId::parse(&self.id, &name("id"))?,
            kind,
            Scheme::parse(&self.scheme, &name("scheme"))?,
            Label::parse(&self.label, &name("label"))?,
            Wrap::parse(&self.wrap, &name("wrap"))?,
            at,
        );
        let needs_kdf = kind == SlotKind::Passphrase;
        let needs_key = kind == SlotKind::SecurityKey;
        match (&self.kdf, needs_kdf) {
            (Some(kdf), true) => {
                let params =
                    KdfParams::parse(&kdf.alg, kdf.m, kdf.t, kdf.p, &kdf.salt, &name("kdf"))?;
                // Every slot the server parses is a new wrap. Slots of other schemes carry
                // parameters an older client chose, so only `rsauth/v1` ones must be strong.
                if self.scheme == Scheme::RSAUTH_V1 && !params.strong() {
                    return Err(AuthError::validation(
                        name("kdf.t"),
                        format!("Must be at least 2 when m is under {STRONG_MEMORY} KiB."),
                    ));
                }
                slot = slot.kdf(params);
            }
            (None, true) => {
                return Err(AuthError::validation(
                    name("kdf"),
                    "A passphrase slot needs KDF parameters.",
                ));
            }
            (Some(_), false) => {
                return Err(AuthError::validation(
                    name("kdf"),
                    "Only passphrase slots have KDF parameters.",
                ));
            }
            (None, false) => {}
        }
        match (&self.prf_salt, &self.credential_id, needs_key) {
            (Some(salt), Some(credential), true) => {
                slot = slot.security_key(
                    PrfSalt::parse(salt, &name("prfSalt"))?,
                    CredentialId::parse(credential, &name("credentialId"))?,
                );
            }
            (None, _, true) => {
                return Err(AuthError::validation(
                    name("prfSalt"),
                    "A security key slot needs a PRF salt.",
                ));
            }
            (_, None, true) => {
                return Err(AuthError::validation(
                    name("credentialId"),
                    "A security key slot needs a credential id.",
                ));
            }
            (Some(_), _, false) => {
                return Err(AuthError::validation(
                    name("prfSalt"),
                    "Only security key slots have a PRF salt.",
                ));
            }
            (_, Some(_), false) => {
                return Err(AuthError::validation(
                    name("credentialId"),
                    "Only security key slots have a credential id.",
                ));
            }
            (None, None, false) => {}
        }
        match (&self.rp_id, needs_key) {
            (Some(rp_id), true) => slot = slot.rp_id(RpId::parse(rp_id, &name("rpId"))?),
            (None, true) => {
                return Err(AuthError::validation(
                    name("rpId"),
                    "A security key slot needs a relying party id.",
                ));
            }
            (Some(_), false) => {
                return Err(AuthError::validation(
                    name("rpId"),
                    "Only security key slots have a relying party id.",
                ));
            }
            (None, false) => {}
        }
        match (&self.salt, kind == SlotKind::Password) {
            (Some(salt), true) => {
                let salt = Salt::parse(salt, &name("salt"))?;
                let bound = match record {
                    Record::Off => {
                        return Err(AuthError::validation(
                            name("kind"),
                            "Password slots need password sign-in.",
                        ));
                    }
                    Record::Missing => {
                        return Err(AuthError::validation(
                            name("kind"),
                            "The account has no password to make a password slot from.",
                        ));
                    }
                    Record::Bound(digest) => digest.to_vec(),
                };
                slot = slot.password(salt, bound);
            }
            (None, true) => {
                return Err(AuthError::validation(
                    name("salt"),
                    "A password slot needs a salt.",
                ));
            }
            (Some(_), false) => {
                return Err(AuthError::validation(
                    name("salt"),
                    "Only password slots have a salt.",
                ));
            }
            (None, false) => {}
        }
        Ok(slot)
    }

    fn is_password(&self) -> bool {
        self.kind == SlotKind::Password.as_str()
    }
}

/// What a new password wrap is bound to.
#[derive(Clone, Debug)]
enum Record {
    /// Password sign-in is off: password slots are refused.
    Off,
    /// The account has no OPAQUE record.
    Missing,
    /// SHA-256 of the credential identifier of the account's OPAQUE record.
    Bound([u8; 32]),
}

/// A new vault: key id, verifier, the seal for its start epoch, and at least one slot.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct NewVault {
    pub kid: String,
    pub verifier: String,
    pub seal: String,
    pub slots: Vec<SlotInput>,
    /// The epoch the vault starts at, above the account's retired epoch
    /// ([`VaultService::next`]). `None` starts at 1, as clients before it did.
    pub epoch: Option<i64>,
}

impl NewVault {
    pub fn new(
        kid: impl Into<String>,
        verifier: impl Into<String>,
        seal: impl Into<String>,
        slots: Vec<SlotInput>,
    ) -> Self {
        Self {
            kid: kid.into(),
            verifier: verifier.into(),
            seal: seal.into(),
            slots,
            epoch: None,
        }
    }

    /// Starts the vault at `epoch` instead of 1.
    pub fn epoch(mut self, epoch: i64) -> Self {
        self.epoch = Some(epoch);
        self
    }
}

/// One atomic change of a vault's slots: remove, then replace, then add. `epoch` is the epoch
/// the client read, `seal` covers the result at `epoch + 1`. `Debug` hides the proof.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct VaultChange {
    pub epoch: i64,
    pub proof: String,
    pub seal: String,
    pub add: Vec<SlotInput>,
    /// Slots that exist, with new wraps or labels; the kind stays.
    pub replace: Vec<SlotInput>,
    /// Ids of slots to remove.
    pub remove: Vec<String>,
}

impl VaultChange {
    pub fn new(epoch: i64, proof: impl Into<String>, seal: impl Into<String>) -> Self {
        Self {
            epoch,
            proof: proof.into(),
            seal: seal.into(),
            add: Vec::new(),
            replace: Vec::new(),
            remove: Vec::new(),
        }
    }

    #[must_use]
    pub fn insert(mut self, slot: SlotInput) -> Self {
        self.add.push(slot);
        self
    }

    #[must_use]
    pub fn replace(mut self, slot: SlotInput) -> Self {
        self.replace.push(slot);
        self
    }

    #[must_use]
    pub fn remove(mut self, id: impl Into<String>) -> Self {
        self.remove.push(id.into());
        self
    }
}

/// A new data key: a new key id, verifier, and full slot set, with the old key's proof. The
/// seal covers the new vault at `epoch + 1`. `Debug` hides the proof.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct Rotation {
    pub epoch: i64,
    pub proof: String,
    pub vault: NewVault,
}

impl Rotation {
    pub fn new(epoch: i64, proof: impl Into<String>, vault: NewVault) -> Self {
        Self {
            epoch,
            proof: proof.into(),
            vault,
        }
    }
}

impl std::fmt::Debug for VaultChange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VaultChange")
            .field("epoch", &self.epoch)
            .field("proof", &"***")
            .field("seal", &self.seal)
            .field("add", &self.add)
            .field("replace", &self.replace)
            .field("remove", &self.remove)
            .finish()
    }
}

impl std::fmt::Debug for Rotation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Rotation")
            .field("epoch", &self.epoch)
            .field("proof", &"***")
            .field("vault", &self.vault)
            .finish()
    }
}

/// The OPAQUE records password slots are bound to (ADR-016), and what a record this server's
/// sign-in accepts carries: the suite and the server key of `AUTH_OPAQUE_SETUP`. A record of
/// another suite or setup counts as missing, as it does for sign-in.
struct Passwords {
    records: Arc<dyn OpaqueRepository>,
    suite: &'static str,
    server_key: String,
}

impl Passwords {
    /// Reads the OPAQUE ports and the setup only while password sign-in is enabled.
    fn new(ports: &Ports, config: &AuthConfig) -> AuthResult<Option<Self>> {
        if !config.enabled(AuthMethod::Password) {
            return Ok(None);
        }
        let (Some(records), Some(server), Some(setup)) = (
            ports.opaque_records.clone(),
            ports.opaque.as_ref(),
            config.opaque_setup(),
        ) else {
            return Ok(None);
        };
        Ok(Some(Self {
            records,
            suite: server.suite(),
            server_key: base64::encode(&server.public_key(setup.bytes())?),
        }))
    }

    /// The account's credential identifier, `None` without a usable record.
    async fn identifier(&self, user: UserId) -> AuthResult<Option<Vec<u8>>> {
        self.records
            .identifier(user, self.suite, &self.server_key)
            .await
    }
}

pub struct VaultService {
    vaults: Arc<dyn VaultRepository>,
    digest: Arc<dyn Digest>,
    /// The OPAQUE records, only while password sign-in is enabled (password slots, ADR-016).
    passwords: Option<Passwords>,
    clock: Arc<dyn Clock>,
    /// How recent the sign-in of a caller who creates a vault must be.
    recent: TimeDelta,
    /// The step-up check of vault writes while `AUTH_MFA` is on.
    step: StepUp,
}

impl VaultService {
    /// Needs [`Ports::vaults`] and [`Ports::digest`]; takes [`Ports::opaque_records`] and
    /// [`Ports::opaque`] only while password sign-in is enabled.
    pub(crate) fn new(ports: &Ports, config: &AuthConfig) -> AuthResult<Self> {
        let (Some(vaults), Some(digest)) = (ports.vaults.clone(), ports.digest.clone()) else {
            return Err(AuthError::internal(
                "rsauth.vault.ports-missing",
                "the vault needs Ports::vaults and Ports::digest",
            ));
        };
        Ok(Self {
            vaults,
            digest,
            passwords: Passwords::new(ports, config)?,
            clock: ports.clock.clone(),
            recent: config.recent_sign_in(),
            step: StepUp::new(ports, config),
        })
    }

    /// The user's current key id and epoch, `None` while the user has no vault. For
    /// application servers: refuse plaintext while it is `Some`, and records encrypted under
    /// any other key id.
    pub async fn status(&self, user: UserId) -> AuthResult<Option<VaultStatus>> {
        self.vaults.status(user).await
    }

    /// The caller's vault, with each password slot marked stale when it no longer opens with
    /// the account's password ([`KeySlot::stale`]). `VaultMissing` when there is none.
    pub async fn get(&self, principal: &Principal) -> AuthResult<Vault> {
        approved(principal)?;
        let vault = self
            .vaults
            .find(principal.user_id)
            .await?
            .ok_or(AuthError::VaultMissing)?;
        self.mark(vault).await
    }

    /// The epoch a new vault of the caller starts at: one above the current vault's epoch, or
    /// above the last disabled vault's, so the epoch never goes back for the life of the
    /// account and clients keep their rollback check across a new vault.
    pub async fn next(&self, principal: &Principal) -> AuthResult<i64> {
        approved(principal)?;
        let current = self.vaults.status(principal.user_id).await?;
        let retired = self.vaults.retired(principal.user_id).await?;
        next(current.map_or(0, |status| status.epoch).max(retired))
    }

    /// Creates the caller's vault at `input.epoch` (1 when absent). Needs a sign-in within
    /// `AUTH_RECENT_SIGNIN_MINUTES` (`ReauthRequired`), since no key proves the caller yet;
    /// `VaultExists` when the caller has one; `VaultConflict` when the epoch is not above the
    /// last disabled vault's ([`VaultService::next`]); `Validation` for a bad value or slot set.
    pub async fn create(&self, principal: &Principal, input: NewVault) -> AuthResult<Vault> {
        approved(principal)?;
        let now = self.clock.now();
        if !principal.signed_in_within(self.recent, now) {
            tracing::info!(user_id = %principal.user_id, "rsauth.vault.reauth-required");
            return Err(AuthError::ReauthRequired);
        }
        self.step.check(principal).await?;
        let record = self.record(principal.user_id, &input.slots).await?;
        let mut vault = build(principal.user_id, &input, "", now, &record)?;
        if let Some(epoch) = input.epoch {
            if epoch < 1 {
                return Err(AuthError::validation("epoch", "Must be at least 1."));
            }
            if epoch <= self.vaults.retired(principal.user_id).await? {
                return Err(AuthError::VaultConflict);
            }
            vault.epoch = epoch;
        }
        if !self.vaults.insert(&vault).await? {
            return Err(AuthError::VaultExists);
        }
        tracing::info!(
            user_id = %principal.user_id,
            slots = vault.slots.len(),
            "rsauth.vault.created"
        );
        self.mark(vault).await
    }

    /// Applies one atomic change of the caller's slots. `VaultMissing`; `ProofInvalid` without
    /// the data key's proof; `VaultConflict` when `epoch` is not the stored one; `NotFound`
    /// (`Slot`) for an id to replace or remove that does not exist; `LastSlot` when no slot
    /// would remain; `Validation` for bad values, a slot set over its limits, or a password slot
    /// that would be the only one. A password slot with a new wrap is bound to the account's
    /// current OPAQUE record; one that keeps its wrap keeps its binding.
    pub async fn change(&self, principal: &Principal, change: VaultChange) -> AuthResult<Vault> {
        approved(principal)?;
        self.step.check(principal).await?;
        let current = self
            .unlocked(principal, &change.proof, change.epoch)
            .await?;
        let now = self.clock.now();
        let seal = Seal::parse(&change.seal, "seal")?;
        let inputs: Vec<SlotInput> = change.add.iter().chain(&change.replace).cloned().collect();
        let record = self.record(principal.user_id, &inputs).await?;
        let slots = apply(&current.slots, &change, now, &record)?;
        let mut vault = current.clone();
        vault.epoch = next(current.epoch)?;
        vault.seal = seal;
        vault.slots = slots;
        vault.updated_at = now;
        self.save(&vault, current.epoch).await?;
        tracing::info!(
            user_id = %principal.user_id,
            added = change.add.len(),
            replaced = change.replace.len(),
            removed = change.remove.len(),
            "rsauth.vault.changed"
        );
        self.mark(vault).await
    }

    /// Replaces the data key: a new key id, verifier, and slot set, proven with the old key.
    /// Errors as for [`VaultService::change`]; a key id equal to the old one is `Validation`.
    pub async fn rotate(&self, principal: &Principal, rotation: Rotation) -> AuthResult<Vault> {
        approved(principal)?;
        self.step.check(principal).await?;
        let current = self
            .unlocked(principal, &rotation.proof, rotation.epoch)
            .await?;
        let now = self.clock.now();
        let record = self
            .record(principal.user_id, &rotation.vault.slots)
            .await?;
        let built = build(principal.user_id, &rotation.vault, "vault.", now, &record)?;
        if built.kid == current.kid {
            return Err(AuthError::validation(
                "vault.kid",
                "A new key needs a new key id.",
            ));
        }
        let vault = built.stamped(next(current.epoch)?, current.created_at, now);
        self.save(&vault, current.epoch).await?;
        tracing::info!(user_id = %principal.user_id, "rsauth.vault.rotated");
        self.mark(vault).await
    }

    /// Deletes the caller's vault, proven with the data key. Errors as for
    /// [`VaultService::change`].
    pub async fn disable(&self, principal: &Principal, epoch: i64, proof: &str) -> AuthResult<()> {
        approved(principal)?;
        self.step.check(principal).await?;
        let current = self.unlocked(principal, proof, epoch).await?;
        if !self
            .vaults
            .delete(principal.user_id, epoch, current.created_at)
            .await?
        {
            return Err(AuthError::VaultConflict);
        }
        tracing::info!(user_id = %principal.user_id, "rsauth.vault.disabled");
        Ok(())
    }

    /// Records that the caller unlocked with slot `id` (its `last_used_at`). `NotFound`
    /// (`Slot`) when the caller has no such slot.
    pub async fn used(&self, principal: &Principal, id: &str) -> AuthResult<()> {
        approved(principal)?;
        let id = SlotId::parse(id, "id")?;
        if self
            .vaults
            .touch(principal.user_id, id, self.clock.now())
            .await?
        {
            Ok(())
        } else {
            Err(AuthError::not_found("Slot"))
        }
    }

    /// What the password slots among `inputs` are bound to. Reads the OPAQUE record only when
    /// one of them is a password slot and password sign-in is enabled.
    async fn record(&self, user: UserId, inputs: &[SlotInput]) -> AuthResult<Record> {
        if !inputs.iter().any(SlotInput::is_password) {
            return Ok(Record::Off);
        }
        let Some(passwords) = &self.passwords else {
            return Ok(Record::Off);
        };
        Ok(match passwords.identifier(user).await? {
            Some(identifier) => Record::Bound(self.digest.sha256(&identifier)),
            None => Record::Missing,
        })
    }

    /// `vault` with [`KeySlot::stale`] worked out for its password slots: stale unless the
    /// slot's wrap was made against the account's current OPAQUE record. Reads the record only
    /// when the vault has a password slot and password sign-in is enabled; while it is off,
    /// every password slot is stale.
    async fn mark(&self, mut vault: Vault) -> AuthResult<Vault> {
        if !vault
            .slots
            .iter()
            .any(|slot| slot.kind == SlotKind::Password)
        {
            return Ok(vault);
        }
        let current = match &self.passwords {
            Some(passwords) => passwords
                .identifier(vault.user_id)
                .await?
                .map(|identifier| self.digest.sha256(&identifier).to_vec()),
            None => None,
        };
        for slot in &mut vault.slots {
            slot.stale = slot.kind == SlotKind::Password
                && (current.is_none() || slot.password_record != current);
        }
        Ok(vault)
    }

    /// The caller's vault after checking the proof, then the epoch.
    async fn unlocked(&self, principal: &Principal, proof: &str, epoch: i64) -> AuthResult<Vault> {
        let proof = Proof::parse(proof, "proof")?;
        let vault = self
            .vaults
            .find(principal.user_id)
            .await?
            .ok_or(AuthError::VaultMissing)?;
        if !self.proves(&vault.verifier, &proof) {
            tracing::warn!(user_id = %principal.user_id, "rsauth.vault.proof-invalid");
            return Err(AuthError::ProofInvalid);
        }
        if vault.epoch != epoch {
            return Err(AuthError::VaultConflict);
        }
        Ok(vault)
    }

    /// Whether `SHA-256(proof)` is the verifier, compared in constant time.
    fn proves(&self, verifier: &Verifier, proof: &Proof) -> bool {
        let digest = self.digest.sha256(proof.bytes());
        same(&digest, &verifier.bytes())
    }

    async fn save(&self, vault: &Vault, epoch: i64) -> AuthResult<()> {
        if self.vaults.save(vault, epoch).await? {
            Ok(())
        } else {
            Err(AuthError::VaultConflict)
        }
    }
}

/// Refuses pending accounts, which may not set up anything yet.
fn approved(principal: &Principal) -> AuthResult<()> {
    if principal.pending {
        Err(AuthError::AccountPending)
    } else {
        Ok(())
    }
}

fn next(epoch: i64) -> AuthResult<i64> {
    epoch
        .checked_add(1)
        .ok_or_else(|| AuthError::internal("rsauth.vault.epoch-overflow", "epoch overflow"))
}

/// Constant-time equality of two byte strings of public length.
fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let difference = left
        .iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    std::hint::black_box(difference) == 0
}

/// A new vault from client input; `prefix` goes before every field name (`vault.`). Password
/// slots are bound to `record`.
fn build(
    user: UserId,
    input: &NewVault,
    prefix: &str,
    at: DateTime<Utc>,
    record: &Record,
) -> AuthResult<Vault> {
    let kid = Kid::parse(&input.kid, &format!("{prefix}kid"))?;
    let verifier = Verifier::parse(&input.verifier, &format!("{prefix}verifier"))?;
    let seal = Seal::parse(&input.seal, &format!("{prefix}seal"))?;
    if input.slots.is_empty() {
        return Err(AuthError::validation(
            format!("{prefix}slots"),
            "A vault needs at least one slot.",
        ));
    }
    let slots = input
        .slots
        .iter()
        .enumerate()
        .map(|(index, slot)| slot.parse(&format!("{prefix}slots[{index}]"), at, record))
        .collect::<AuthResult<Vec<_>>>()?;
    check(&slots, &format!("{prefix}slots"))?;
    Ok(Vault::new(user, kid, verifier, seal, slots, at))
}

/// The slots after `change`: removals, then replacements (same id and kind; timestamps and
/// last use kept, and a password slot's binding while its wrap stays), then additions. New
/// password wraps are bound to `record`.
fn apply(
    current: &[KeySlot],
    change: &VaultChange,
    at: DateTime<Utc>,
    record: &Record,
) -> AuthResult<Vec<KeySlot>> {
    if change.add.is_empty() && change.replace.is_empty() && change.remove.is_empty() {
        return Err(AuthError::validation("change", "The change is empty."));
    }
    let mut named = BTreeSet::new();
    let mut slots = current.to_vec();
    for (index, id) in change.remove.iter().enumerate() {
        let field = format!("remove[{index}]");
        let id = SlotId::parse(id, &field)?;
        once(&mut named, id, &field)?;
        let position = slots
            .iter()
            .position(|slot| slot.id == id)
            .ok_or(AuthError::not_found("Slot"))?;
        slots.remove(position);
    }
    for (index, input) in change.replace.iter().enumerate() {
        let field = format!("replace[{index}]");
        let mut slot = input.parse(&field, at, record)?;
        once(&mut named, slot.id, &format!("{field}.id"))?;
        let stored = slots
            .iter_mut()
            .find(|stored| stored.id == slot.id)
            .ok_or(AuthError::not_found("Slot"))?;
        if stored.kind != slot.kind {
            return Err(AuthError::validation(
                format!("{field}.kind"),
                "A slot keeps its kind.",
            ));
        }
        // A relabel keeps the wrap, which was made against the password the slot is bound to.
        if slot.wrap == stored.wrap {
            slot.password_record = stored.password_record.clone();
        }
        *stored = slot.stamped(stored.last_used_at, stored.created_at, at);
    }
    for (index, input) in change.add.iter().enumerate() {
        let field = format!("add[{index}]");
        let slot = input.parse(&field, at, record)?;
        once(&mut named, slot.id, &format!("{field}.id"))?;
        if slots.iter().any(|stored| stored.id == slot.id) {
            return Err(AuthError::validation(
                format!("{field}.id"),
                "A slot with this id already exists.",
            ));
        }
        slots.push(slot);
    }
    if slots.is_empty() {
        return Err(AuthError::LastSlot);
    }
    check(&slots, "slots")?;
    slots.sort_by_key(|slot| slot.id);
    Ok(slots)
}

/// Each slot id at most once per change.
fn once(named: &mut BTreeSet<SlotId>, id: SlotId, field: &str) -> AuthResult<()> {
    if named.insert(id) {
        Ok(())
    } else {
        Err(AuthError::validation(
            field,
            "Each slot may appear only once in a change.",
        ))
    }
}

/// The rules of a whole slot set: at most [`MAX_SLOTS`], each kind within its limit, unique ids,
/// one slot per security key credential, and never a password slot alone.
fn check(slots: &[KeySlot], field: &str) -> AuthResult<()> {
    if slots.len() > MAX_SLOTS {
        return Err(AuthError::validation(
            field,
            format!("A vault holds at most {MAX_SLOTS} slots."),
        ));
    }
    for kind in SlotKind::ALL {
        let count = slots.iter().filter(|slot| slot.kind == kind).count();
        if count > kind.max() {
            return Err(AuthError::validation(
                field,
                format!("A vault holds at most {} {kind} slots.", kind.max()),
            ));
        }
    }
    let ids: BTreeSet<_> = slots.iter().map(|slot| slot.id).collect();
    if ids.len() != slots.len() {
        return Err(AuthError::validation(field, "Slot ids must be unique."));
    }
    let credentials: Vec<_> = slots
        .iter()
        .filter_map(|slot| slot.credential_id.as_ref())
        .collect();
    let unique: BTreeSet<_> = credentials.iter().map(|id| id.as_str()).collect();
    if unique.len() != credentials.len() {
        return Err(AuthError::validation(
            field,
            "Each security key may have only one slot.",
        ));
    }
    // A password reset (an enrollment) makes the password slot stale for good, so a vault
    // holding nothing else would lose its data key with it (ADR-016).
    if slots.iter().all(|slot| slot.kind == SlotKind::Password) {
        return Err(AuthError::validation(
            field,
            "A password slot cannot be the only slot: add a recovery key or another slot.",
        ));
    }
    Ok(())
}

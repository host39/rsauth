//! WebAssembly bindings to `rsauth-vault` (ADR-007) for the npm package `@rsauth/vault`, whose
//! typed wrapper is `packages/vault/ts/index.ts`.
//!
//! Keys cross the boundary as the text of `Keys::export` (`kid.key`, base64url), which the
//! application keeps in its secret store. Headers, slots and request bodies cross as the JSON the
//! vault routes use. Errors are thrown as `Error`s whose `name` is the `VaultError` variant, so
//! an application can tell a wrong secret from a forged vault. Randomness comes from
//! `crypto.getRandomValues`.

use js_sys::Error;
use rsauth_vault::prf::{self, Attachment, Credential, Setup, Target};
use rsauth_vault::{
    Header, Keys, RecoveryKey, Secret, Slot, VaultError, new_id, new_prf_salt, password, unlock,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::{JsValue, wasm_bindgen};
use zeroize::Zeroizing;

fn system(bytes: &mut [u8]) {
    // The browser's generator does not fail; a platform without one cannot encrypt at all.
    getrandom::fill(bytes).expect("the platform has a secure random generator");
}

fn thrown(error: VaultError) -> JsValue {
    let name = match &error {
        VaultError::Invalid(_) => "Invalid",
        VaultError::WeakPassphrase(_) => "WeakPassphrase",
        VaultError::RecoveryTypo => "RecoveryTypo",
        VaultError::WrongSecret => "WrongSecret",
        VaultError::Seal => "Seal",
        VaultError::Rollback => "Rollback",
        VaultError::UnknownScheme(_) => "UnknownScheme",
        VaultError::MissingSlot => "MissingSlot",
        VaultError::Damaged => "Damaged",
        VaultError::NoPrf => "NoPrf",
        VaultError::StalePassword => "StalePassword",
        _ => "Invalid",
    };
    let error = Error::new(&error.to_string());
    error.set_name(name);
    error.into()
}

fn invalid(message: impl std::fmt::Display) -> JsValue {
    thrown(VaultError::Invalid(message.to_string()))
}

fn read<T: DeserializeOwned>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(invalid)
}

fn write<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    let serializer = serde_wasm_bindgen::Serializer::json_compatible();
    value.serialize(&serializer).map_err(invalid)
}

fn keys(text: &str) -> Result<Keys, JsValue> {
    Keys::import(text).map_err(thrown)
}

/// A new data key and key id, as `kid.key`.
#[wasm_bindgen(js_name = generateKeys)]
pub fn generate_keys() -> String {
    Keys::generate(&mut system).export().to_string()
}

/// The key id of `keys`.
#[wasm_bindgen(js_name = keyId)]
pub fn key_id(keys_text: &str) -> Result<String, JsValue> {
    Ok(keys(keys_text)?.kid().to_string())
}

/// A new slot id (a random UUID).
#[wasm_bindgen(js_name = newSlotId)]
pub fn new_slot_id() -> String {
    new_id(&mut system)
}

/// A new recovery key, formatted for the user to write down.
#[wasm_bindgen(js_name = newRecoveryKey)]
pub fn new_recovery_key() -> String {
    RecoveryKey::generate(&mut system).format()
}

/// A new PRF salt for a security key slot (32 bytes).
#[wasm_bindgen(js_name = newPrfSalt)]
pub fn new_prf_salt_bytes() -> Vec<u8> {
    new_prf_salt(&mut system).to_vec()
}

/// A passphrase slot (default Argon2id parameters, fresh salt). Throws `WeakPassphrase`.
#[wasm_bindgen(js_name = passphraseSlot)]
pub fn passphrase_slot(
    keys_text: &str,
    id: &str,
    label: &str,
    passphrase: &str,
) -> Result<JsValue, JsValue> {
    let passphrase = Zeroizing::new(passphrase.to_owned());
    let slot = keys(keys_text)?
        .passphrase(&mut system, id, label, &passphrase)
        .map_err(thrown)?;
    write(&slot)
}

/// A recovery key slot. Throws `RecoveryTypo` for a mistyped key.
#[wasm_bindgen(js_name = recoverySlot)]
pub fn recovery_slot(
    keys_text: &str,
    id: &str,
    label: &str,
    recovery: &str,
) -> Result<JsValue, JsValue> {
    let recovery = RecoveryKey::parse(recovery).map_err(thrown)?;
    let slot = keys(keys_text)?
        .recovery(&mut system, id, label, &recovery)
        .map_err(thrown)?;
    write(&slot)
}

/// A security key slot: `output` is the credential's WebAuthn PRF output on `prf_salt`, bound to
/// the relying party id `rp_id` of the credential (required: ADR-012).
#[wasm_bindgen(js_name = securityKeySlot)]
pub fn security_key_slot(
    keys_text: &str,
    id: &str,
    label: &str,
    credential_id: &[u8],
    prf_salt: &[u8],
    output: &[u8],
    rp_id: &str,
) -> Result<JsValue, JsValue> {
    let target = Target::new(credential_id, prf_salt).map_err(thrown)?;
    let slot = keys(keys_text)?
        .security_key(&mut system, id, label, &target, output, rp_id)
        .map_err(thrown)?;
    write(&slot)
}

/// A password slot (ADR-016) wrapped under the key derived from `export_key`, the 64-byte OPAQUE
/// export key of the registration, password change, enrollment, or sign-in that just finished.
#[wasm_bindgen(js_name = passwordSlot)]
pub fn password_slot(
    keys_text: &str,
    id: &str,
    label: &str,
    export_key: &[u8],
) -> Result<JsValue, JsValue> {
    let export_key = Zeroizing::new(export_key.to_vec());
    let slot = keys(keys_text)?
        .password(&mut system, id, label, &export_key)
        .map_err(thrown)?;
    write(&slot)
}

/// The key-encryption key of a password slot: HKDF-SHA256 of the 64-byte `export_key` with the
/// slot's `salt` (ADR-016). A secret; `passwordSlot` and `open` derive it themselves.
#[wasm_bindgen(js_name = passwordKek)]
pub fn password_kek(export_key: &[u8], salt: &[u8]) -> Result<Vec<u8>, JsValue> {
    let export_key = Zeroizing::new(export_key.to_vec());
    let kek = password::kek(&export_key, salt).map_err(thrown)?;
    Ok(kek.to_vec())
}

/// Who a vault-only credential is for, as the wrapper passes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeySetup {
    rp_id: String,
    rp_name: String,
    account: String,
    name: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    attachment: Option<String>,
}

/// `PublicKeyCredentialCreationOptionsJSON` of a vault-only credential evaluating PRF on
/// `prf_salt`, excluding the credentials of `slots` (`null` for none) at the same relying party.
#[wasm_bindgen(js_name = securityKeyCreationOptions)]
pub fn security_key_creation_options(
    setup: JsValue,
    prf_salt: &[u8],
    slots: JsValue,
) -> Result<JsValue, JsValue> {
    let input: KeySetup = read(setup)?;
    let slots: Option<Vec<Slot>> = read(slots)?;
    let attachment = match input.attachment.as_deref() {
        None | Some("any") => Attachment::Any,
        Some("security_key") => Attachment::SecurityKey,
        Some("platform") => Attachment::Platform,
        Some(_) => return Err(invalid("attachment must be any, security_key, or platform")),
    };
    let setup = Setup::new(input.rp_id, input.rp_name, input.account, input.name)
        .display(input.display_name)
        .attachment(attachment)
        .exclude(slots.as_deref().unwrap_or_default());
    write(&setup.options(&mut system, prf_salt).map_err(thrown)?)
}

/// Request options that unlock with any security key slot of `slots` serving `rp_id`.
#[wasm_bindgen(js_name = securityKeyRequestOptions)]
pub fn security_key_request_options(rp_id: &str, slots: JsValue) -> Result<JsValue, JsValue> {
    let slots: Vec<Slot> = read(slots)?;
    let targets = Target::slots(rp_id, &slots).map_err(thrown)?;
    write(&prf::request_options(&mut system, rp_id, &targets).map_err(thrown)?)
}

/// Request options that evaluate PRF on `prf_salt` with one credential that has no slot yet.
#[wasm_bindgen(js_name = securityKeyEvaluationOptions)]
pub fn security_key_evaluation_options(
    rp_id: &str,
    credential_id: &[u8],
    prf_salt: &[u8],
) -> Result<JsValue, JsValue> {
    let target = Target::new(credential_id, prf_salt).map_err(thrown)?;
    write(&prf::request_options(&mut system, rp_id, &[target]).map_err(thrown)?)
}

/// The server's second-factor creation options with the PRF input `prf_salt`.
#[wasm_bindgen(js_name = extendCreationOptions)]
pub fn extend_creation_options(options: JsValue, prf_salt: &[u8]) -> Result<JsValue, JsValue> {
    let mut options: serde_json::Value = read(options)?;
    prf::extend_creation(&mut options, prf_salt).map_err(thrown)?;
    write(&options)
}

#[derive(Serialize)]
struct Extended {
    options: serde_json::Value,
    count: usize,
}

/// The server's second-factor request options with the salts of `slots` for the allowed
/// credentials that hold one, and how many did.
#[wasm_bindgen(js_name = extendRequestOptions)]
pub fn extend_request_options(options: JsValue, slots: JsValue) -> Result<JsValue, JsValue> {
    let mut options: serde_json::Value = read(options)?;
    let slots: Vec<Slot> = read(slots)?;
    let count = prf::extend_request(&mut options, &slots).map_err(thrown)?;
    write(&Extended { options, count })
}

/// A credential's JSON without its PRF result, for the server.
#[wasm_bindgen(js_name = withoutPrf)]
pub fn without_prf(credential: JsValue) -> Result<JsValue, JsValue> {
    let mut credential: serde_json::Value = read(credential)?;
    prf::strip(&mut credential);
    write(&credential)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Read {
    credential_id: Vec<u8>,
    /// Wiped here once written out; the JavaScript copy is the caller's.
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<Zeroizing<Vec<u8>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discoverable: Option<bool>,
}

/// The credential id and PRF output of a new credential. Throws `NoPrf`.
#[wasm_bindgen(js_name = readCreated)]
pub fn read_created(credential: JsValue) -> Result<JsValue, JsValue> {
    let credential: Credential = read(credential)?;
    let created = credential.created().map_err(thrown)?;
    write(&Read {
        credential_id: created.credential_id,
        output: created
            .output
            .as_ref()
            .map(|output| Zeroizing::new(output.bytes().to_vec())),
        discoverable: created.discoverable,
    })
}

/// The credential id and PRF output of an assertion. Throws `NoPrf`.
#[wasm_bindgen(js_name = readAsserted)]
pub fn read_asserted(credential: JsValue) -> Result<JsValue, JsValue> {
    let credential: Credential = read(credential)?;
    let asserted = credential.asserted().map_err(thrown)?;
    write(&Read {
        credential_id: asserted.credential_id,
        output: Some(Zeroizing::new(asserted.output.bytes().to_vec())),
        discoverable: None,
    })
}

#[derive(Serialize)]
struct Opened {
    keys: String,
    slot: String,
}

/// The keys from the security key slot of an assertion's credential (`seen` as for `open`).
#[wasm_bindgen(js_name = openWithSecurityKey)]
pub fn open_with_security_key(
    header: JsValue,
    credential: JsValue,
    seen: Option<f64>,
) -> Result<JsValue, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    let credential: Credential = read(credential)?;
    let (keys, slot) = prf::open(&header, &credential, seen).map_err(thrown)?;
    write(&Opened {
        keys: keys.export().to_string(),
        slot,
    })
}

/// The `POST /auth/vault` body for `slots`, sealed for the start epoch `epoch` (1 or more).
#[wasm_bindgen(js_name = createVault)]
pub fn create_vault(keys_text: &str, slots: JsValue, epoch: f64) -> Result<JsValue, JsValue> {
    let slots: Vec<Slot> = read(slots)?;
    let epoch = crate::epoch(epoch)
        .filter(|epoch| *epoch >= 1)
        .ok_or_else(|| invalid("epoch must be a whole number from 1."))?;
    write(&keys(keys_text)?.create(slots, epoch).map_err(thrown)?)
}

/// What unlocks a slot, as the wrapper passes it.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Unlock {
    Passphrase {
        passphrase: Zeroizing<String>,
    },
    RecoveryKey {
        recovery: Zeroizing<String>,
    },
    SecurityKey {
        output: Zeroizing<Vec<u8>>,
    },
    Password {
        #[serde(rename = "exportKey")]
        export_key: Zeroizing<Vec<u8>>,
    },
}

/// The keys from slot `id` of `header`, after its seal checked and its epoch is not below
/// `seen` (`null` only on a first read). Throws `WrongSecret`, `StalePassword` (a password slot
/// made with an earlier password), `Seal`, `Rollback`, `RecoveryTypo`, `MissingSlot`, or
/// `UnknownScheme`.
#[wasm_bindgen]
pub fn open(
    header: JsValue,
    id: &str,
    secret: JsValue,
    seen: Option<f64>,
) -> Result<String, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    let secret: Unlock = read(secret)?;
    let opened = match &secret {
        Unlock::Passphrase { passphrase } => {
            unlock(&header, id, &Secret::Passphrase(passphrase), seen, &[])
        }
        Unlock::RecoveryKey { recovery } => {
            let recovery = RecoveryKey::parse(recovery).map_err(thrown)?;
            unlock(&header, id, &Secret::RecoveryKey(&recovery), seen, &[])
        }
        Unlock::SecurityKey { output } => {
            unlock(&header, id, &Secret::SecurityKey(output), seen, &[])
        }
        Unlock::Password { export_key } => {
            unlock(&header, id, &Secret::Password(export_key), seen, &[])
        }
    };
    Ok(opened.map_err(thrown)?.export().to_string())
}

/// Checks a header with the keys: the seal (`Seal`) and that its epoch is not below `seen`, the
/// highest epoch the application stored (`Rollback`).
#[wasm_bindgen]
pub fn check(keys_text: &str, header: JsValue, seen: f64) -> Result<(), JsValue> {
    let seen = epoch(seen).ok_or_else(|| invalid("seen must be a whole number from 0."))?;
    let header: Header = read(header)?;
    keys(keys_text)?.current(&header, seen).map_err(thrown)
}

/// Throws `WrongSecret` unless `secret` opens `slot` to `keys`: check a new slot with a fresh
/// unlock before sending it.
#[wasm_bindgen(js_name = confirmSlot)]
pub fn confirm_slot(keys_text: &str, slot: JsValue, secret: JsValue) -> Result<(), JsValue> {
    let slot: Slot = read(slot)?;
    let secret: Unlock = read(secret)?;
    let keys = keys(keys_text)?;
    match &secret {
        Unlock::Passphrase { passphrase } => keys.confirm(&slot, &Secret::Passphrase(passphrase)),
        Unlock::RecoveryKey { recovery } => {
            let recovery = RecoveryKey::parse(recovery).map_err(thrown)?;
            keys.confirm(&slot, &Secret::RecoveryKey(&recovery))
        }
        Unlock::SecurityKey { output } => keys.confirm(&slot, &Secret::SecurityKey(output)),
        Unlock::Password { export_key } => keys.confirm(&slot, &Secret::Password(export_key)),
    }
    .map_err(thrown)
}

/// The largest integer a JavaScript number holds exactly (`Number.MAX_SAFE_INTEGER`).
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// An optional epoch from JavaScript: `null` or `undefined` skips the rollback check.
fn epochs(seen: Option<f64>) -> Result<Option<i64>, JsValue> {
    seen.map(|seen| epoch(seen).ok_or_else(|| invalid("seen must be a whole number from 0.")))
        .transpose()
}

/// An epoch from JavaScript: a whole number from 0 to `Number.MAX_SAFE_INTEGER`. Anything else
/// (`NaN` from `undefined`, a fraction, a negative number) would quietly turn the check off.
fn epoch(seen: f64) -> Option<i64> {
    (seen.fract() == 0.0 && (0.0..=MAX_SAFE).contains(&seen)).then_some(seen as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epochs_must_be_whole_safe_numbers() {
        assert_eq!(epoch(0.0), Some(0));
        assert_eq!(epoch(-0.0), Some(0));
        assert_eq!(epoch(7.0), Some(7));
        assert_eq!(epoch(MAX_SAFE), Some(9_007_199_254_740_991));
        for bad in [f64::NAN, f64::INFINITY, -1.0, 1.5, MAX_SAFE + 2.0] {
            assert_eq!(epoch(bad), None, "{bad}");
        }
    }
}

/// What a change does to the slots.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Edit {
    #[serde(default)]
    insert: Vec<Slot>,
    #[serde(default)]
    replace: Vec<Slot>,
    #[serde(default)]
    remove: Vec<String>,
}

#[derive(Serialize)]
struct Edited {
    change: rsauth_vault::Change,
    header: Header,
}

/// The `PATCH /auth/vault` body (`change`) and the header the server will store (`header`).
#[wasm_bindgen]
pub fn change(
    keys_text: &str,
    header: JsValue,
    edit: JsValue,
    seen: Option<f64>,
) -> Result<JsValue, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    let edit: Edit = read(edit)?;
    let keys = keys(keys_text)?;
    let mut changes = keys.change(&header, seen);
    for slot in edit.insert {
        changes = changes.insert(slot);
    }
    for slot in edit.replace {
        changes = changes.replace(slot);
    }
    for id in edit.remove {
        changes = changes.remove(id);
    }
    let (change, header) = changes.finish().map_err(thrown)?;
    write(&Edited { change, header })
}

/// The `POST /auth/vault/rotate` body: `next` replaces `current` with `slots` (made with `next`).
#[wasm_bindgen]
pub fn rotate(
    next: &str,
    current: &str,
    header: JsValue,
    slots: JsValue,
    seen: Option<f64>,
) -> Result<JsValue, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    let slots: Vec<Slot> = read(slots)?;
    let rotation = keys(next)?
        .rotate(&keys(current)?, &header, slots, seen)
        .map_err(thrown)?;
    write(&rotation)
}

/// The `POST /auth/vault/disable` body.
#[wasm_bindgen]
pub fn disable(keys_text: &str, header: JsValue, seen: Option<f64>) -> Result<JsValue, JsValue> {
    let seen = epochs(seen)?;
    let header: Header = read(header)?;
    write(&keys(keys_text)?.disable(&header, seen).map_err(thrown)?)
}

#[derive(Serialize)]
struct Sealed {
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn field_bytes(fields: &[String]) -> Vec<&[u8]> {
    fields.iter().map(String::as_bytes).collect()
}

/// Encrypts `message` under the data key, bound to `label` and `fields`.
#[wasm_bindgen]
pub fn encrypt(
    keys_text: &str,
    label: &str,
    fields: Vec<String>,
    message: &[u8],
) -> Result<JsValue, JsValue> {
    let (nonce, ciphertext) = keys(keys_text)?
        .encrypt(&mut system, label, &field_bytes(&fields), message)
        .map_err(thrown)?;
    write(&Sealed {
        nonce: nonce.to_vec(),
        ciphertext,
    })
}

/// Decrypts what `encrypt` made with the same label and fields. Throws `Damaged`.
#[wasm_bindgen]
pub fn decrypt(
    keys_text: &str,
    label: &str,
    fields: Vec<String>,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let nonce: [u8; 24] = nonce
        .try_into()
        .map_err(|_| invalid("nonce must be 24 bytes"))?;
    let plain = keys(keys_text)?
        .decrypt(label, &field_bytes(&fields), &nonce, ciphertext)
        .map_err(thrown)?;
    Ok(plain.to_vec())
}

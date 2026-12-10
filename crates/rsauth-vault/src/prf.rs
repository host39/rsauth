//! WebAuthn PRF ceremonies of security key slots (ADR-012), as JSON in and out, so clients do
//! not hand-roll WebAuthn options. No IO: the client passes the options to the platform
//! (`PublicKeyCredential.parseCreationOptionsFromJSON` and `navigator.credentials.create` or
//! `get` in a browser) and hands the credential's JSON back.
//!
//! The server verifies none of these ceremonies: unlocking needs the PRF output, not a signed
//! assertion, so the challenges here are random and never checked. Nothing here sends the PRF
//! output anywhere; [`split`] (or [`strip`]) removes it from a credential before one goes to the
//! server.
//!
//! - [`Setup::options`]: creation options for a vault-only credential, asking for `prf` with the
//!   new slot's salt.
//! - [`request_options`]: request options that unlock with any of a vault's security key slots
//!   at one relying party (`allowCredentials` and `prf.evalByCredential`), or evaluate a new
//!   credential's salt when creation returned no PRF result ([`Target::new`]).
//! - [`extend_creation`] and [`extend_request`]: add the PRF inputs to options the server issued
//!   for a second factor (ADR-009), so one touch registers or signs in and unlocks. Any PRF input
//!   the server put there is dropped: only the vault's own salts are evaluated.
//! - [`split`]: the body for the server, without the PRF result, and the [`Credential`] the
//!   client keeps.
//! - [`Credential::created`] and [`Credential::asserted`]: the credential id and the PRF output.
//! - [`open`]: unlock a vault with an assertion's PRF output.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::frame::frame;
use crate::keys::{Header, Keys, unlock};
use crate::slot::{PRF_OUTPUT_BYTES, Secret, Slot, SlotKind, check_rp_id};
use crate::{Random, random};

/// Milliseconds a ceremony may take, as for second factors (ADR-009).
pub const TIMEOUT: u32 = 300_000;
/// Accepted signature algorithms, in order: ES256, EdDSA, RS256 (as for second factors). The
/// server never checks a signature here; browsers refuse options without one they support.
pub const ALGORITHMS: [i64; 3] = [-7, -8, -257];
/// User verification of every vault ceremony. CTAP2 `hmac-secret` gives different outputs with
/// and without user verification, so it must be the same at creation and at every unlock; and a
/// lost key alone, without its PIN or biometric, then opens nothing.
pub const USER_VERIFICATION: &str = "required";
/// The only credential type.
pub const PUBLIC_KEY: &str = "public-key";
/// Longest credential id (WebAuthn's limit).
pub const CREDENTIAL_BYTES: usize = 1023;

const USER: &str = "rsauth/vault/user/v1";
const CHALLENGE_BYTES: usize = 32;

/// Which authenticators a new vault credential may live on.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum Attachment {
    /// Any: the browser offers security keys, platform passkeys, and phones. A discoverable
    /// credential is preferred, as passkey providers need one.
    #[default]
    Any,
    /// A roaming security key (USB, NFC, BLE), as a non-discoverable credential so vault keys
    /// do not fill the key's resident storage (`allowCredentials` always names it).
    SecurityKey,
    /// The device's own authenticator (Windows Hello, iCloud Keychain, Google Password Manager).
    Platform,
}

impl Attachment {
    fn attachment(self) -> Option<&'static str> {
        match self {
            Self::Any => None,
            Self::SecurityKey => Some("cross-platform"),
            Self::Platform => Some("platform"),
        }
    }

    fn resident_key(self) -> &'static str {
        match self {
            Self::SecurityKey => "discouraged",
            Self::Any | Self::Platform => "preferred",
        }
    }

    fn hints(self) -> Vec<String> {
        match self {
            Self::Any => Vec::new(),
            Self::SecurityKey => vec!["security-key".to_owned()],
            Self::Platform => vec!["client-device".to_owned()],
        }
    }
}

/// The user handle of an account's vault-only credentials: SHA-256 of the account id (as the
/// server returns it, compared trimmed and lowercase) framed under `rsauth/vault/user/v1`. It
/// differs from the second factor's handle (the account id's bytes), so a platform that keeps one
/// passkey per relying party and user handle never replaces a sign-in passkey with a vault one.
pub fn user_handle(account: &str) -> [u8; 32] {
    let account = account.trim().to_ascii_lowercase();
    Sha256::digest(frame(USER, &[account.as_bytes()])).into()
}

/// What a new vault-only credential is for: the relying party, the account, and the
/// authenticators allowed. [`Setup::options`] makes the creation options.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Setup {
    pub rp_id: String,
    pub rp_name: String,
    /// The account id, as `GET /auth/me` returns it; only its [`user_handle`] leaves the client.
    pub account: String,
    /// What the authenticator shows as the account (`user.name`), such as the username.
    pub name: String,
    /// `user.displayName`; the name when empty.
    pub display_name: String,
    pub attachment: Attachment,
    /// Credentials the new one must not be (base64url), from [`Setup::exclude`].
    pub exclude: Vec<String>,
}

impl Setup {
    /// `rp_id` is the relying party the credential is bound to (the site's domain in a browser);
    /// `rp_name` is what the platform shows.
    pub fn new(
        rp_id: impl Into<String>,
        rp_name: impl Into<String>,
        account: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            rp_id: rp_id.into(),
            rp_name: rp_name.into(),
            account: account.into(),
            name: name.into(),
            display_name: String::new(),
            attachment: Attachment::Any,
            exclude: Vec::new(),
        }
    }

    #[must_use]
    pub fn display(mut self, name: impl Into<String>) -> Self {
        self.display_name = name.into();
        self
    }

    #[must_use]
    pub fn attachment(mut self, attachment: Attachment) -> Self {
        self.attachment = attachment;
        self
    }

    /// Excludes the credentials of `slots` that serve this relying party, so the browser refuses
    /// an authenticator that already holds a slot instead of making a second one.
    #[must_use]
    pub fn exclude(mut self, slots: &[Slot]) -> Self {
        self.exclude.extend(
            slots
                .iter()
                .filter(|slot| slot.serves(&self.rp_id))
                .filter_map(|slot| slot.credential_id.clone()),
        );
        self
    }

    /// `PublicKeyCredentialCreationOptionsJSON` for a vault-only credential: a random challenge
    /// (never checked), ES256, EdDSA, and RS256, user verification required, no attestation, and
    /// the `prf` extension evaluated on `prf_salt` (16 to 64 bytes, the new slot's salt) plus
    /// `credProps`.
    pub fn options(
        &self,
        source: &mut dyn Random,
        prf_salt: &[u8],
    ) -> Result<CreationOptions, VaultError> {
        check_rp_id(&self.rp_id)?;
        check_salt(prf_salt)?;
        let rp_name = self.rp_name.trim();
        let name = self.name.trim();
        if rp_name.is_empty() || name.is_empty() {
            return Err(VaultError::invalid("rpName and name must not be empty"));
        }
        let display = match self.display_name.trim() {
            "" => name,
            display => display,
        };
        Ok(CreationOptions {
            rp: Party {
                id: self.rp_id.clone(),
                name: rp_name.to_owned(),
            },
            user: User {
                id: encode(&user_handle(&self.account)),
                name: name.to_owned(),
                display_name: display.to_owned(),
            },
            challenge: encode(&random::<CHALLENGE_BYTES>(source)),
            pub_key_cred_params: ALGORITHMS
                .iter()
                .map(|alg| Parameters {
                    kind: PUBLIC_KEY.to_owned(),
                    alg: *alg,
                })
                .collect(),
            timeout: TIMEOUT,
            exclude_credentials: self.exclude.iter().map(Descriptor::new).collect(),
            authenticator_selection: Selection {
                authenticator_attachment: self.attachment.attachment().map(str::to_owned),
                resident_key: self.attachment.resident_key().to_owned(),
                require_resident_key: false,
                user_verification: USER_VERIFICATION.to_owned(),
            },
            hints: self.attachment.hints(),
            attestation: "none".to_owned(),
            extensions: CreationExtensions {
                cred_props: true,
                prf: PrfInputs {
                    eval: Values {
                        first: encode(prf_salt),
                    },
                },
            },
        })
    }
}

fn check_salt(salt: &[u8]) -> Result<(), VaultError> {
    if (16..=64).contains(&salt.len()) {
        Ok(())
    } else {
        Err(VaultError::invalid("prfSalt must be 16 to 64 bytes"))
    }
}

/// `PublicKeyCredentialRpEntity`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Party {
    pub id: String,
    pub name: String,
}

/// `PublicKeyCredentialUserEntityJSON`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct User {
    /// The [`user_handle`], base64url.
    pub id: String,
    pub name: String,
    pub display_name: String,
}

/// `PublicKeyCredentialParameters`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Parameters {
    #[serde(rename = "type")]
    pub kind: String,
    pub alg: i64,
}

/// `PublicKeyCredentialDescriptorJSON`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Descriptor {
    #[serde(rename = "type")]
    pub kind: String,
    /// The credential id, base64url.
    pub id: String,
}

impl Descriptor {
    fn new(id: impl Into<String>) -> Self {
        Self {
            kind: PUBLIC_KEY.to_owned(),
            id: id.into(),
        }
    }
}

/// `AuthenticatorSelectionCriteria`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Selection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    pub resident_key: String,
    pub require_resident_key: bool,
    pub user_verification: String,
}

/// `{ first }` of the `prf` extension, base64url.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Values {
    pub first: String,
}

/// `prf` inputs at creation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PrfInputs {
    pub eval: Values,
}

/// Extensions of a vault credential's creation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreationExtensions {
    pub cred_props: bool,
    pub prf: PrfInputs,
}

/// `PublicKeyCredentialCreationOptionsJSON` of a vault-only credential.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CreationOptions {
    pub rp: Party,
    pub user: User,
    /// Random and never checked: the server verifies no vault ceremony.
    pub challenge: String,
    pub pub_key_cred_params: Vec<Parameters>,
    pub timeout: u32,
    pub exclude_credentials: Vec<Descriptor>,
    pub authenticator_selection: Selection,
    /// WebAuthn Level 3 hints (`security-key`, `client-device`); empty for [`Attachment::Any`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<String>,
    pub attestation: String,
    pub extensions: CreationExtensions,
}

/// `prf` inputs of an assertion: one salt per allowed credential (base64url keys).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PrfRequest {
    pub eval_by_credential: BTreeMap<String, Values>,
}

/// Extensions of a vault assertion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct RequestExtensions {
    pub prf: PrfRequest,
}

/// `PublicKeyCredentialRequestOptionsJSON` of a vault assertion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RequestOptions {
    /// Random and never checked.
    pub challenge: String,
    pub timeout: u32,
    pub rp_id: String,
    pub allow_credentials: Vec<Descriptor>,
    pub user_verification: String,
    pub extensions: RequestExtensions,
}

/// A credential to evaluate PRF with, and the salt to evaluate.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Target {
    pub credential_id: Vec<u8>,
    pub prf_salt: Vec<u8>,
}

impl Target {
    /// A credential that has no slot yet: one whose creation returned no PRF result.
    pub fn new(credential_id: &[u8], prf_salt: &[u8]) -> Result<Self, VaultError> {
        if credential_id.is_empty() || credential_id.len() > CREDENTIAL_BYTES {
            return Err(VaultError::invalid("credentialId must be 1 to 1023 bytes"));
        }
        check_salt(prf_salt)?;
        Ok(Self {
            credential_id: credential_id.to_vec(),
            prf_salt: prf_salt.to_vec(),
        })
    }

    /// The security key slots of `slots` that serve `rp_id` ([`Slot::serves`]). A slot whose
    /// credential id or salt does not parse is left out instead of failing the others: it could
    /// not unlock anyway, and one damaged slot must not lock every key out.
    pub fn slots(rp_id: &str, slots: &[Slot]) -> Result<Vec<Self>, VaultError> {
        check_rp_id(rp_id)?;
        Ok(slots
            .iter()
            .filter(|slot| slot.serves(rp_id))
            .filter_map(|slot| Self::new(&slot.credential().ok()?, &slot.salt().ok()?).ok())
            .collect())
    }
}

/// Request options that evaluate PRF on each target at `rp_id`: `allowCredentials` names every
/// target and `prf.evalByCredential` maps each credential id to its salt, so whichever key the
/// person touches unlocks its own slot. [`VaultError::MissingSlot`] when `targets` is empty.
pub fn request_options(
    source: &mut dyn Random,
    rp_id: &str,
    targets: &[Target],
) -> Result<RequestOptions, VaultError> {
    check_rp_id(rp_id)?;
    if targets.is_empty() {
        return Err(VaultError::MissingSlot);
    }
    let mut salts = BTreeMap::new();
    let mut allow = Vec::with_capacity(targets.len());
    for target in targets {
        let id = encode(&target.credential_id);
        salts.insert(
            id.clone(),
            Values {
                first: encode(&target.prf_salt),
            },
        );
        allow.push(Descriptor::new(id));
    }
    Ok(RequestOptions {
        challenge: encode(&random::<CHALLENGE_BYTES>(source)),
        timeout: TIMEOUT,
        rp_id: rp_id.to_owned(),
        allow_credentials: allow,
        user_verification: USER_VERIFICATION.to_owned(),
        extensions: RequestExtensions {
            prf: PrfRequest {
                eval_by_credential: salts,
            },
        },
    })
}

/// Adds the PRF input `prf_salt` to creation options the server issued for a second factor
/// (ADR-009) and requires user verification, so one registration makes both the factor and the
/// credential of a new slot. The whole `extensions.prf` is replaced: no PRF input the server set
/// survives. The server reads neither; send it the body of [`split`].
pub fn extend_creation(options: &mut Value, prf_salt: &[u8]) -> Result<(), VaultError> {
    check_salt(prf_salt)?;
    let object = options
        .as_object_mut()
        .ok_or_else(|| VaultError::invalid("the creation options must be an object"))?;
    let selection = object
        .entry("authenticatorSelection")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| VaultError::invalid("authenticatorSelection must be an object"))?;
    selection.insert("userVerification".to_owned(), json!(USER_VERIFICATION));
    extensions(object)?.insert(
        "prf".to_owned(),
        json!({ "eval": { "first": encode(prf_salt) } }),
    );
    Ok(())
}

/// Adds `prf.evalByCredential` to request options the server issued for a second factor or a
/// step-up (ADR-009), for each allowed credential that holds a slot of `slots` at the options'
/// `rpId`, and requires user verification. One touch then signs in and unlocks. Returns how many
/// credentials got a salt.
///
/// Any `extensions.prf` the server set is removed first, whatever the count: a hostile server
/// could otherwise have a key evaluate a slot's salt (`evalByCredential`, `eval`) and read the
/// output from a credential the client forgot to strip. With a count of 0 the options carry no
/// PRF input and are otherwise as they were. Send the server the body of [`split`].
pub fn extend_request(options: &mut Value, slots: &[Slot]) -> Result<usize, VaultError> {
    let object = options
        .as_object_mut()
        .ok_or_else(|| VaultError::invalid("the request options must be an object"))?;
    let rp_id = object
        .get("rpId")
        .and_then(Value::as_str)
        .ok_or_else(|| VaultError::invalid("the request options need rpId"))?
        .to_owned();
    let targets = Target::slots(&rp_id, slots)?;
    let allowed: Vec<String> = object
        .get("allowCredentials")
        .and_then(Value::as_array)
        .ok_or_else(|| VaultError::invalid("the request options need allowCredentials"))?
        .iter()
        .filter_map(|descriptor| descriptor.get("id").and_then(Value::as_str))
        .map(str::to_owned)
        .collect();
    let mut salts = Map::new();
    for id in allowed {
        let Ok(bytes) = decode(&id, "allowCredentials") else {
            continue;
        };
        if let Some(target) = targets.iter().find(|target| target.credential_id == bytes) {
            salts.insert(id, json!({ "first": encode(&target.prf_salt) }));
        }
    }
    match object.get_mut("extensions") {
        None => {}
        Some(Value::Object(extensions)) => {
            extensions.remove("prf");
        }
        Some(_) => return Err(VaultError::invalid("extensions must be an object")),
    }
    let count = salts.len();
    if count > 0 {
        object.insert("userVerification".to_owned(), json!(USER_VERIFICATION));
        extensions(object)?.insert(
            "prf".to_owned(),
            json!({ "evalByCredential": Value::Object(salts) }),
        );
    }
    Ok(count)
}

/// `extensions` of `options`, made when missing.
fn extensions(options: &mut Map<String, Value>) -> Result<&mut Map<String, Value>, VaultError> {
    options
        .entry("extensions")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| VaultError::invalid("extensions must be an object"))
}

/// Removes the PRF result from a credential's JSON (`clientExtensionResults.prf`) before it goes
/// to the server: the output is the slot's secret, and the server never needs it (the server
/// refuses a body that carries one). The removed text is wiped. Returns whether there was one.
pub fn strip(credential: &mut Value) -> bool {
    credential
        .get_mut("clientExtensionResults")
        .and_then(Value::as_object_mut)
        .and_then(|results| results.remove("prf"))
        .map(wipe)
        .is_some()
}

/// Splits a credential's JSON (`credential.toJSON()`) into the body for the server, without the
/// PRF result ([`strip`]), and the [`Credential`] that reads the output on the client
/// ([`Credential::asserted`], [`Credential::created`], [`open`]). Post only the body: it is
/// stripped by construction, so a client cannot forget.
pub fn split(mut credential: Value) -> Result<(Value, Credential), VaultError> {
    let read = Credential::deserialize(&credential);
    strip(&mut credential);
    let read = read.map_err(|_| {
        VaultError::invalid("the credential must be WebAuthn JSON with id, rawId, and type")
    })?;
    Ok((credential, read))
}

/// Wipes the text of a JSON value that is being dropped.
fn wipe(value: Value) {
    match value {
        Value::String(mut text) => text.zeroize(),
        Value::Array(items) => items.into_iter().for_each(wipe),
        Value::Object(fields) => fields.into_iter().for_each(|(_, field)| wipe(field)),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// A PRF output: 32 bytes, wiped when dropped, never printed.
#[derive(Clone, Eq, PartialEq)]
pub struct Output(Zeroizing<[u8; PRF_OUTPUT_BYTES]>);

impl Output {
    pub fn bytes(&self) -> &[u8; PRF_OUTPUT_BYTES] {
        &self.0
    }

    /// The secret that unlocks the slot.
    pub fn secret(&self) -> Secret<'_> {
        Secret::SecurityKey(self.0.as_slice())
    }

    fn parse(text: &str) -> Result<Self, VaultError> {
        let bytes = Zeroizing::new(decode(text, "prf.results.first")?);
        let bytes: [u8; PRF_OUTPUT_BYTES] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::invalid("a PRF output has 32 bytes"))?;
        Ok(Self(Zeroizing::new(bytes)))
    }
}

impl fmt::Debug for Output {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Output(..)")
    }
}

/// PRF results, base64url: the text is wiped when dropped.
#[derive(Clone, Deserialize)]
struct Results {
    first: Zeroizing<String>,
}

#[derive(Clone, Deserialize)]
struct Prf {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    results: Option<Results>,
}

#[derive(Clone, Deserialize)]
struct Properties {
    #[serde(default)]
    rk: Option<bool>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Extensions {
    #[serde(default)]
    prf: Option<Prf>,
    #[serde(default)]
    cred_props: Option<Properties>,
}

/// A credential as `credential.toJSON()` returns it after `navigator.credentials.create` or
/// `get` (`RegistrationResponseJSON`, `AuthenticationResponseJSON`), with the PRF results
/// base64url. Only `id`, `rawId`, `type`, and `clientExtensionResults` are read; the PRF results
/// are wiped when dropped. `Debug` prints the id only.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Credential {
    id: String,
    raw_id: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    client_extension_results: Option<Extensions>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credential")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What a new credential gave.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Created {
    pub credential_id: Vec<u8>,
    /// The PRF output on the salt of the creation options, when the platform evaluated it at
    /// creation. When `None`, evaluate it with an assertion ([`Target::new`], then
    /// [`request_options`]) before making the slot.
    pub output: Option<Output>,
    /// Whether the credential is discoverable (`credProps`), when the browser said.
    pub discoverable: Option<bool>,
}

/// What an assertion gave.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Asserted {
    pub credential_id: Vec<u8>,
    pub output: Output,
}

impl Credential {
    /// The credential id, base64url.
    pub fn id(&self) -> &str {
        &self.id
    }

    fn credential_id(&self) -> Result<Vec<u8>, VaultError> {
        if self.kind != PUBLIC_KEY {
            return Err(VaultError::invalid(
                "the credential type must be public-key",
            ));
        }
        if self.id != self.raw_id {
            return Err(VaultError::invalid("the credential id must equal rawId"));
        }
        let id = decode(&self.raw_id, "rawId")?;
        if id.is_empty() || id.len() > CREDENTIAL_BYTES {
            return Err(VaultError::invalid("credentialId must be 1 to 1023 bytes"));
        }
        Ok(id)
    }

    /// Reads a new credential. [`VaultError::NoPrf`] when the browser or the authenticator has
    /// no PRF (no `prf` result, or `prf.enabled` false): refuse to add such a key as a slot.
    pub fn created(&self) -> Result<Created, VaultError> {
        let credential_id = self.credential_id()?;
        let extensions = self.client_extension_results.as_ref();
        let prf = extensions
            .and_then(|extensions| extensions.prf.as_ref())
            .ok_or(VaultError::NoPrf)?;
        let output = prf
            .results
            .as_ref()
            .map(|results| Output::parse(&results.first))
            .transpose()?;
        if prf.enabled == Some(false) || (prf.enabled.is_none() && output.is_none()) {
            return Err(VaultError::NoPrf);
        }
        Ok(Created {
            credential_id,
            output,
            discoverable: extensions
                .and_then(|extensions| extensions.cred_props.as_ref())
                .and_then(|props| props.rk),
        })
    }

    /// Reads an assertion. [`VaultError::NoPrf`] when it carries no PRF result.
    pub fn asserted(&self) -> Result<Asserted, VaultError> {
        let credential_id = self.credential_id()?;
        let results = self
            .client_extension_results
            .as_ref()
            .and_then(|extensions| extensions.prf.as_ref())
            .and_then(|prf| prf.results.as_ref())
            .ok_or(VaultError::NoPrf)?;
        Ok(Asserted {
            credential_id,
            output: Output::parse(&results.first)?,
        })
    }
}

/// Opens `header` with an assertion: finds the security key slot of the asserted credential and
/// unlocks it with the PRF output ([`unlock`] with `seen`). Returns the keys and the slot's id
/// (for `POST /auth/vault/slots/{id}/used`). [`VaultError::MissingSlot`] when the credential
/// holds no slot.
pub fn open(
    header: &Header,
    credential: &Credential,
    seen: Option<i64>,
) -> Result<(Keys, String), VaultError> {
    let asserted = credential.asserted()?;
    let slot = header
        .slots
        .iter()
        .filter(|slot| slot.kind == SlotKind::SecurityKey)
        .find(|slot| slot.credential().ok().as_deref() == Some(asserted.credential_id.as_slice()))
        .ok_or(VaultError::MissingSlot)?;
    let keys = unlock(header, &slot.id, &asserted.output.secret(), seen, &[])?;
    Ok((keys, slot.id.clone()))
}

#[cfg(test)]
mod tests;

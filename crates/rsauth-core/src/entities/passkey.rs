//! Security keys and passkeys as a second factor (ADR-009): the stored credential
//! ([`Passkey`]), the server side of a ceremony ([`Ceremony`]), the options a browser gets, and
//! the plain forms of what the browser answers ([`Attestation`], [`Assertion`]) and of what the
//! verifier port finds in it.
//!
//! The core parses no WebAuthn structure: the `PasskeyVerifier` port (`rsauth-webauthn`) reads
//! the client data, the authenticator data, the attestation, and the signature; the core holds
//! the rules around it (which challenge, which keys, sign counts, lockout, limits).

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};

use crate::error::{AuthError, AuthResult};
use crate::values::{PasskeyId, TokenHash, UserId, base64};

/// Security keys and passkeys an account may register.
pub const MAX_PASSKEYS: usize = 10;
/// COSE algorithm ES256 (ECDSA on P-256 with SHA-256).
pub const ES256: i64 = -7;
/// COSE algorithm EdDSA (Ed25519).
pub const EDDSA: i64 = -8;
/// COSE algorithm RS256 (RSASSA-PKCS1-v1_5 with SHA-256).
pub const RS256: i64 = -257;
/// The algorithms registration offers, preferred first.
pub const ALGORITHMS: [i64; 3] = [ES256, EDDSA, RS256];
/// The only WebAuthn credential type (`type` of a credential and of its descriptors).
pub const PUBLIC_KEY: &str = "public-key";

/// A registered security key or passkey.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Passkey {
    pub id: PasskeyId,
    pub user_id: UserId,
    /// The credential id the authenticator chose (unique across accounts).
    pub credential_id: Vec<u8>,
    /// The credential's public key as a COSE key.
    pub public_key: Vec<u8>,
    /// The authenticator's signature counter at the last accepted use; 0 when it keeps none.
    pub sign_count: u32,
    /// How the browser may reach the authenticator (`usb`, `nfc`, `ble`, `internal`, `hybrid`).
    pub transports: Vec<String>,
    /// The authenticator model (16 bytes; all zero when the authenticator does not say).
    pub aaguid: Vec<u8>,
    /// What the person calls it ("Blue key").
    pub label: String,
    /// Whether the credential may be synced to other devices (flag BE).
    pub backup_eligible: bool,
    /// Whether it is synced now (flag BS, updated at each use).
    pub backup_state: bool,
    /// Whether the credential is discoverable (a resident key), as the browser reported it
    /// (`credProps.rk`); `None` when it did not say. Passkey sign-in uses discoverable ones.
    pub discoverable: Option<bool>,
    /// The WebAuthn user handle the credential was created with: the account's random handle
    /// (ADR-015; keys registered before it carry the account id's 16 bytes).
    pub user_handle: Vec<u8>,
    /// Whether the key signs in on its own (`passkey` in `AUTH_METHODS`, ADR-015): registered
    /// as a sign-in passkey, discoverable and with the user verified.
    pub sign_in: bool,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// What a ceremony is for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum CeremonyPurpose {
    /// The second step of a sign-in, bound to its challenge.
    Verify,
    /// A step-up, or the fresh second factor of a change, bound to the session.
    StepUp,
    /// Registering a key, bound to the session or to an enrollment challenge.
    Register,
}

impl CeremonyPurpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verify => "verify",
            Self::StepUp => "step_up",
            Self::Register => "register",
        }
    }
}

impl fmt::Display for CeremonyPurpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for CeremonyPurpose {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "verify" => Ok(Self::Verify),
            "step_up" => Ok(Self::StepUp),
            "register" => Ok(Self::Register),
            _ => Err(AuthError::validation(
                "purpose",
                "Purpose must be verify, step_up, or register.",
            )),
        }
    }
}

/// The server side of a WebAuthn ceremony: the challenge sent to the browser, for one account
/// and purpose, bound to what started it (the SHA-256 hash of a sign-in challenge token, or a
/// session id). One per account and purpose; a new one replaces it. Taken once.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ceremony {
    pub user_id: UserId,
    pub purpose: CeremonyPurpose,
    /// What started the ceremony: a challenge token hash or a session id, as bytes.
    pub binding: Vec<u8>,
    /// The random challenge the browser signs (32 bytes).
    pub challenge: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl Ceremony {
    /// Whether the ceremony still works at `now`.
    pub fn is_open(&self, now: DateTime<Utc>) -> bool {
        now < self.expires_at
    }
}

/// A credential the browser may use (`allowCredentials`) or must not create again
/// (`excludeCredentials`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct KeyDescriptor {
    pub id: Vec<u8>,
    pub transports: Vec<String>,
}

impl From<&Passkey> for KeyDescriptor {
    fn from(key: &Passkey) -> Self {
        Self {
            id: key.credential_id.clone(),
            transports: key.transports.clone(),
        }
    }
}

/// What a browser needs to register a key (`PublicKeyCredentialCreationOptions`). The JSON
/// form for `PublicKeyCredential.parseCreationOptionsFromJSON` is
/// `rsauth::contracts::WebAuthnCreationOptions::from(&options)`; the policy it carries (no
/// attestation, a preferred resident key, `credProps`) is set here.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct CreationOptions {
    pub challenge: Vec<u8>,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub display_name: String,
    /// COSE algorithms, preferred first.
    pub algorithms: Vec<i64>,
    /// The account's keys, which the browser must not register again.
    pub exclude: Vec<KeyDescriptor>,
    /// Whether user verification (a PIN or biometric) is required; otherwise preferred.
    pub user_verification: bool,
    /// Whether the credential must be discoverable (a sign-in passkey, ADR-015); otherwise
    /// preferred.
    pub resident_key: bool,
    pub timeout_ms: u32,
}

impl CreationOptions {
    /// `attestation`: RsAuth trusts no attestation, so it asks for none.
    pub const ATTESTATION: &'static str = "none";
    /// `extensions.credProps`: the browser reports whether the credential is discoverable.
    pub const CRED_PROPS: bool = true;

    /// `authenticatorSelection.userVerification`: `required` or `preferred`.
    pub fn verification(&self) -> &'static str {
        verification(self.user_verification)
    }

    /// `authenticatorSelection.residentKey`: `required` for a sign-in passkey, otherwise
    /// `preferred` (discoverable credentials are preferred, so they can sign in later);
    /// `requireResidentKey` repeats it as a boolean.
    pub fn resident(&self) -> &'static str {
        verification(self.resident_key)
    }
}

/// The server side of a passkey sign-in ceremony (ADR-015): the challenge sent to the browser,
/// with no account yet (usernameless), stored by the SHA-256 hash of the token the client holds.
/// Taken once; it lasts as long as a WebAuthn ceremony.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasskeyChallenge {
    pub token_hash: TokenHash,
    /// The random challenge the browser signs (32 bytes).
    pub challenge: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl PasskeyChallenge {
    /// Whether the challenge still works at `at`.
    pub fn is_open(&self, at: DateTime<Utc>) -> bool {
        at < self.expires_at
    }
}

/// What a browser needs to use a key (`PublicKeyCredentialRequestOptions`). The JSON form for
/// `PublicKeyCredential.parseRequestOptionsFromJSON` is
/// `rsauth::contracts::WebAuthnRequestOptions::from(&options)`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RequestOptions {
    pub challenge: Vec<u8>,
    pub rp_id: String,
    /// The account's keys; no other key is accepted.
    pub allow: Vec<KeyDescriptor>,
    /// Whether user verification is required; otherwise preferred.
    pub user_verification: bool,
    pub timeout_ms: u32,
}

impl RequestOptions {
    /// `userVerification`: `required` or `preferred`.
    pub fn verification(&self) -> &'static str {
        verification(self.user_verification)
    }
}

/// The WebAuthn text of a user verification requirement.
fn verification(required: bool) -> &'static str {
    if required { "required" } else { "preferred" }
}

/// The shape checks of a browser's credential JSON before its fields are decoded: `type` must
/// be `public-key` (`Validation` on `credential.type`) and `id` must repeat `rawId`
/// (`Validation` on `credential.id`). `rsauth::contracts` runs it in its conversions; callers
/// that read the JSON themselves run it, and [`check_prf`], before [`Attestation::decode`] or
/// [`Assertion::decode`].
pub fn check_credential(kind: &str, id: &str, raw_id: &str) -> AuthResult<()> {
    if kind != PUBLIC_KEY {
        return Err(AuthError::validation(
            "credential.type",
            "Must be public-key.",
        ));
    }
    if id != raw_id {
        return Err(AuthError::validation("credential.id", "Must equal rawId."));
    }
    Ok(())
}

/// Refuses a credential whose JSON carries PRF results (`clientExtensionResults.prf.results`):
/// `Validation` on `credential.clientExtensionResults.prf` when `results` is true. A PRF output
/// is the secret of a vault security key slot (ADR-012) that clients strip before sending a
/// credential; the server never reads it, and refusing it makes a client that leaks it fail in
/// development instead of sending the secret through proxies and logs. `prf.enabled` alone is
/// fine. `rsauth::contracts` runs it in its conversions; callers that read the JSON themselves
/// pass whether `results` is present.
pub fn check_prf(results: bool) -> AuthResult<()> {
    if results {
        return Err(AuthError::validation(
            "credential.clientExtensionResults.prf",
            "Must not carry PRF results: they are a vault secret. Strip them before sending.",
        ));
    }
    Ok(())
}

/// A registration response (`RegistrationResponseJSON`), decoded from base64url.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attestation {
    /// `rawId`.
    pub credential_id: Vec<u8>,
    /// `response.clientDataJSON`.
    pub client_data: Vec<u8>,
    /// `response.attestationObject`.
    pub attestation_object: Vec<u8>,
    /// `response.transports`.
    pub transports: Vec<String>,
    /// `clientExtensionResults.credProps.rk`, when the browser reported it.
    pub discoverable: Option<bool>,
}

/// An authentication response (`AuthenticationResponseJSON`), decoded from base64url.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Assertion {
    /// `rawId`.
    pub credential_id: Vec<u8>,
    /// `response.clientDataJSON`.
    pub client_data: Vec<u8>,
    /// `response.authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// `response.signature`.
    pub signature: Vec<u8>,
    /// `response.userHandle`, when the authenticator returned one.
    pub user_handle: Option<Vec<u8>>,
}

impl Attestation {
    /// Decodes the base64url fields of a `RegistrationResponseJSON` (`rawId`,
    /// `response.clientDataJSON`, `response.attestationObject`), as any framework receives them;
    /// `Validation` on the field (`credential.rawId`, ...) that is not canonical base64url of a
    /// sensible length.
    pub fn decode(
        raw_id: &str,
        client_data: &str,
        attestation_object: &str,
        transports: Vec<String>,
        discoverable: Option<bool>,
    ) -> AuthResult<Self> {
        Ok(Self {
            credential_id: field(raw_id, "credential.rawId", 1, CREDENTIAL_ID_BYTES)?,
            client_data: field(
                client_data,
                "credential.response.clientDataJSON",
                1,
                CLIENT_DATA_BYTES,
            )?,
            attestation_object: field(
                attestation_object,
                "credential.response.attestationObject",
                1,
                ATTESTATION_BYTES,
            )?,
            transports: transports
                .into_iter()
                .filter(|transport| {
                    !transport.is_empty()
                        && transport.len() <= 32
                        && transport.bytes().all(|byte| byte.is_ascii_graphic())
                })
                .take(8)
                .collect(),
            discoverable,
        })
    }
}

impl Assertion {
    /// Decodes the base64url fields of an `AuthenticationResponseJSON` (`rawId`,
    /// `response.clientDataJSON`, `response.authenticatorData`, `response.signature`,
    /// `response.userHandle`); `Validation` on the field that is not canonical base64url of a
    /// sensible length.
    pub fn decode(
        raw_id: &str,
        client_data: &str,
        authenticator_data: &str,
        signature: &str,
        user_handle: Option<&str>,
    ) -> AuthResult<Self> {
        Ok(Self {
            credential_id: field(raw_id, "credential.rawId", 1, CREDENTIAL_ID_BYTES)?,
            client_data: field(
                client_data,
                "credential.response.clientDataJSON",
                1,
                CLIENT_DATA_BYTES,
            )?,
            authenticator_data: field(
                authenticator_data,
                "credential.response.authenticatorData",
                37,
                AUTHENTICATOR_DATA_BYTES,
            )?,
            signature: field(
                signature,
                "credential.response.signature",
                1,
                SIGNATURE_BYTES,
            )?,
            user_handle: user_handle
                .filter(|handle| !handle.is_empty())
                .map(|handle| field(handle, "credential.response.userHandle", 1, 64))
                .transpose()?,
        })
    }
}

/// Longest credential id (WebAuthn's limit).
const CREDENTIAL_ID_BYTES: usize = 1023;
/// Longest client data accepted.
const CLIENT_DATA_BYTES: usize = 16 * 1024;
/// Longest attestation object accepted.
const ATTESTATION_BYTES: usize = 64 * 1024;
/// Longest authenticator data of an assertion accepted.
const AUTHENTICATOR_DATA_BYTES: usize = 4 * 1024;
/// Longest signature accepted (an RSA-4096 signature is 512 bytes).
const SIGNATURE_BYTES: usize = 1024;

/// Decodes one base64url field of `min` to `max` bytes.
fn field(text: &str, name: &str, min: usize, max: usize) -> AuthResult<Vec<u8>> {
    let decoded = (text.len() <= max.div_ceil(3) * 4)
        .then(|| base64::decode(text))
        .flatten()
        .ok_or_else(|| AuthError::validation(name, "Must be base64url without padding."))?;
    if (min..=max).contains(&decoded.len()) {
        Ok(decoded)
    } else {
        Err(AuthError::validation(
            name,
            format!("Must be {min} to {max} bytes."),
        ))
    }
}

/// What a response must match: the ceremony's challenge, the relying party, and whether user
/// verification is required.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Expectation<'a> {
    pub challenge: &'a [u8],
    pub rp_id: &'a str,
    pub origins: &'a [String],
    pub user_verification: bool,
}

impl<'a> Expectation<'a> {
    pub fn new(
        challenge: &'a [u8],
        rp_id: &'a str,
        origins: &'a [String],
        user_verification: bool,
    ) -> Self {
        Self {
            challenge,
            rp_id,
            origins,
            user_verification,
        }
    }
}

/// A credential the verifier accepted at registration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewCredential {
    pub credential_id: Vec<u8>,
    /// The public key as a COSE key, as the attestation carried it.
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    /// 16 bytes.
    pub aaguid: Vec<u8>,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

/// What the verifier found in an accepted assertion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Verified {
    pub sign_count: u32,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

/// Why the verifier refused a response; logged, never shown to the client (which gets
/// `INVALID_CODE`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Rejection {
    /// Not well-formed: base64, JSON, CBOR, or a structure WebAuthn defines.
    Malformed,
    /// The client data's `type` is not the ceremony's (`webauthn.create` or `webauthn.get`).
    Type,
    /// The client data carries another challenge.
    Challenge,
    /// The client data comes from an origin not in `AUTH_WEBAUTHN_ORIGINS`, or from a cross
    /// origin frame.
    Origin,
    /// The authenticator data is for another relying party id.
    RpId,
    /// The user was not present (flag UP).
    Presence,
    /// User verification was required and not performed (flag UV).
    Verification,
    /// The public key or the algorithm is not supported.
    Algorithm,
    /// The signature does not verify.
    Signature,
    /// The attestation statement does not verify, or its format is not supported.
    Attestation,
    /// The response names another credential than the one checked.
    Credential,
}

impl Rejection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Type => "type",
            Self::Challenge => "challenge",
            Self::Origin => "origin",
            Self::RpId => "rp-id",
            Self::Presence => "presence",
            Self::Verification => "verification",
            Self::Algorithm => "algorithm",
            Self::Signature => "signature",
            Self::Attestation => "attestation",
            Self::Credential => "credential",
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The outcome of storing a new key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Added {
    Added,
    /// The account holds [`MAX_PASSKEYS`] keys already.
    Full,
    /// Another key (of any account) has this credential id.
    Taken,
    /// Through an enrollment challenge: the account has a primary factor by now.
    Enrolled,
    /// Through an enrollment challenge: the challenge is gone (spent, expired, or revoked).
    Spent,
}

/// The outcome of removing a primary factor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Removal {
    Removed,
    /// There was no such factor.
    Missing,
    /// It is the account's last primary factor, and the caller asked to keep one.
    Last,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purposes_round_trip() {
        for purpose in [
            CeremonyPurpose::Verify,
            CeremonyPurpose::StepUp,
            CeremonyPurpose::Register,
        ] {
            assert_eq!(
                purpose.as_str().parse::<CeremonyPurpose>().expect("known"),
                purpose
            );
        }
        assert!("enroll".parse::<CeremonyPurpose>().is_err());
        let assertion =
            Assertion::decode("AQID", "e30", &"A".repeat(52), "AQ", Some("")).expect("valid");
        assert_eq!(assertion.credential_id, [1, 2, 3]);
        assert_eq!(assertion.client_data, b"{}");
        assert_eq!(assertion.authenticator_data.len(), 39);
        assert_eq!(assertion.user_handle, None);
        for (raw_id, data, field) in [
            ("AQID=", "A".repeat(52), "credential.rawId"),
            ("", "A".repeat(52), "credential.rawId"),
            (
                "AQID",
                "AAAA".to_owned(),
                "credential.response.authenticatorData",
            ),
        ] {
            let error = Assertion::decode(raw_id, "e30", &data, "AQ", None).expect_err("refused");
            assert!(
                matches!(&error, AuthError::Validation { field: name, .. } if name == field),
                "{error:?}"
            );
        }
        let attestation = Attestation::decode(
            "AQID",
            "e30",
            "oA",
            vec!["usb".to_owned(), String::new(), "a b".to_owned()],
            Some(true),
        )
        .expect("valid");
        assert_eq!(attestation.transports, ["usb"]);
        assert!(Attestation::decode(&"A".repeat(2000), "e30", "oA", Vec::new(), None).is_err());
        assert_eq!(Rejection::RpId.to_string(), "rp-id");
    }

    #[test]
    fn credentials_must_be_public_keys_that_repeat_their_id() {
        check_credential("public-key", "AQID", "AQID").expect("valid");
        for (kind, id, field) in [
            ("password", "AQID", "credential.type"),
            ("public-key", "AQIE", "credential.id"),
        ] {
            let error = check_credential(kind, id, "AQID").expect_err("refused");
            assert!(
                matches!(&error, AuthError::Validation { field: name, .. } if name == field),
                "{error:?}"
            );
        }
        assert_eq!(verification(false), "preferred");
        assert_eq!(verification(true), "required");
    }

    #[test]
    fn prf_results_are_refused() {
        check_prf(false).expect("no results");
        let error = check_prf(true).expect_err("a vault secret");
        assert!(
            matches!(&error, AuthError::Validation { field, .. }
                if field == "credential.clientExtensionResults.prf"),
            "{error:?}"
        );
        assert_eq!(error.status(), 400);
        assert_eq!(error.code(), "VALIDATION_ERROR");
    }
}

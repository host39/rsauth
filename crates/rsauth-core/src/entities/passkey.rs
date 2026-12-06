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

use crate::error::AuthError;
use crate::values::{PasskeyId, UserId};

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
    /// The WebAuthn user handle the credential was created with.
    pub user_handle: Vec<u8>,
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

/// What a browser needs to register a key (`PublicKeyCredentialCreationOptions`).
#[derive(Clone, Debug, Eq, PartialEq)]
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
    pub timeout_ms: u32,
}

/// What a browser needs to use a key (`PublicKeyCredentialRequestOptions`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestOptions {
    pub challenge: Vec<u8>,
    pub rp_id: String,
    /// The account's keys; no other key is accepted.
    pub allow: Vec<KeyDescriptor>,
    /// Whether user verification is required; otherwise preferred.
    pub user_verification: bool,
    pub timeout_ms: u32,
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

/// What a response must match: the ceremony's challenge, the relying party, and whether user
/// verification is required.
#[derive(Clone, Copy, Debug)]
pub struct Expectation<'a> {
    pub challenge: &'a [u8],
    pub rp_id: &'a str,
    pub origins: &'a [String],
    pub user_verification: bool,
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
        assert_eq!(Rejection::RpId.to_string(), "rp-id");
    }
}

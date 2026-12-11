//! DTOs for security keys and passkeys as a second factor (`/auth/mfa/webauthn*`,
//! `/auth/mfa/step-up/webauthn/*`, ADR-009) and for passkey sign-in (`/auth/passkey/*`,
//! ADR-015).
//!
//! The options and credentials follow the JSON serialization of WebAuthn Level 3
//! (`PublicKeyCredentialCreationOptionsJSON`, `PublicKeyCredentialRequestOptionsJSON`,
//! `RegistrationResponseJSON`, `AuthenticationResponseJSON`), so a browser passes them to
//! `PublicKeyCredential.parseCreationOptionsFromJSON` and friends and sends back what
//! `credential.toJSON()` returns. Binary values are base64url without padding. Fields a browser
//! adds that this release does not read are ignored, except PRF results
//! (`clientExtensionResults.prf.results`, a vault secret), which are refused.
//!
//! Types that carry a challenge or a signed response print `***` for it in `Debug`.
//!
//! The conversions from and to the core's types live here too, so every framework sends the
//! same options and runs the same shape checks: `WebAuthnCreationOptions::from(&options)`,
//! `WebAuthnRequestOptions::from(&options)`, `Attestation::try_from(&credential)`,
//! `Assertion::try_from(&credential)`, and `PasskeyResponse::from(&key)`.

use std::fmt;

use chrono::{DateTime, Utc};
use rsauth_core::values::base64;
use rsauth_core::{
    Assertion, Attestation, AuthError, AuthResult, CreationOptions, KeyDescriptor, Passkey,
    PasskeyStart, RequestOptions, check_credential, check_prf,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// What `Debug` prints instead of a challenge or a signed response.
const REDACTED: &str = "***";

/// The only credential type, `public-key`.
pub const PUBLIC_KEY: &str = rsauth_core::PUBLIC_KEY;

/// The relying party (`PublicKeyCredentialRpEntity`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnRelyingParty)]
pub struct WebAuthnRelyingParty {
    /// `AUTH_WEBAUTHN_RP_ID`, a domain.
    pub id: String,
    pub name: String,
}

/// The account a new credential belongs to (`PublicKeyCredentialUserEntityJSON`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnUser)]
pub struct WebAuthnUser {
    /// The user handle: 32 bytes derived from the account id under the server key, base64url
    /// (never the account id or the username).
    pub id: String,
    pub name: String,
    pub display_name: String,
}

/// An accepted signature algorithm (`PublicKeyCredentialParameters`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnCredentialParameters)]
pub struct WebAuthnCredentialParameters {
    /// Always `public-key`.
    #[serde(rename = "type")]
    #[cfg_attr(feature = "ts", ts(rename = "type"))]
    pub kind: String,
    /// A COSE algorithm: `-7` (ES256), `-8` (EdDSA), or `-257` (RS256).
    pub alg: i64,
}

/// A credential to allow or exclude (`PublicKeyCredentialDescriptorJSON`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnCredentialDescriptor)]
pub struct WebAuthnCredentialDescriptor {
    /// Always `public-key`.
    #[serde(rename = "type")]
    #[cfg_attr(feature = "ts", ts(rename = "type"))]
    pub kind: String,
    /// The credential id, base64url.
    pub id: String,
    /// How the browser may reach the authenticator (`usb`, `nfc`, `ble`, `internal`, `hybrid`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub transports: Vec<String>,
}

/// What kind of authenticator to create a credential on (`AuthenticatorSelectionCriteria`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnAuthenticatorSelection)]
pub struct WebAuthnAuthenticatorSelection {
    /// `preferred`: a discoverable credential (a passkey) when the authenticator can make one;
    /// `required` for a sign-in passkey.
    pub resident_key: String,
    /// `true` for a sign-in passkey.
    pub require_resident_key: bool,
    /// `preferred` or `required`.
    pub user_verification: String,
}

/// Extensions the server asks for when creating a credential.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnCreationExtensions)]
pub struct WebAuthnCreationExtensions {
    /// Asks whether the new credential is discoverable.
    pub cred_props: bool,
}

/// Options for `navigator.credentials.create` (`PublicKeyCredentialCreationOptionsJSON`).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnCreationOptions)]
pub struct WebAuthnCreationOptions {
    pub rp: WebAuthnRelyingParty,
    pub user: WebAuthnUser,
    /// Single use, base64url.
    pub challenge: String,
    pub pub_key_cred_params: Vec<WebAuthnCredentialParameters>,
    /// Milliseconds.
    pub timeout: u32,
    /// The account's keys, so an authenticator holding one is not registered twice.
    pub exclude_credentials: Vec<WebAuthnCredentialDescriptor>,
    pub authenticator_selection: WebAuthnAuthenticatorSelection,
    /// Always `none`: attestation statements are not trusted (ADR-009).
    pub attestation: String,
    pub extensions: WebAuthnCreationExtensions,
}

impl fmt::Debug for WebAuthnCreationOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebAuthnCreationOptions")
            .field("rp", &self.rp)
            .field("user", &self.user)
            .field("challenge", &REDACTED)
            .field("pub_key_cred_params", &self.pub_key_cred_params)
            .field("timeout", &self.timeout)
            .field("exclude_credentials", &self.exclude_credentials.len())
            .field("authenticator_selection", &self.authenticator_selection)
            .field("attestation", &self.attestation)
            .field("extensions", &self.extensions)
            .finish()
    }
}

/// Options for `navigator.credentials.get` (`PublicKeyCredentialRequestOptionsJSON`).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnRequestOptions)]
pub struct WebAuthnRequestOptions {
    /// Single use, base64url.
    pub challenge: String,
    /// Milliseconds.
    pub timeout: u32,
    pub rp_id: String,
    /// The account's keys; no other credential is accepted.
    pub allow_credentials: Vec<WebAuthnCredentialDescriptor>,
    /// `preferred` or `required`.
    pub user_verification: String,
}

impl fmt::Debug for WebAuthnRequestOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebAuthnRequestOptions")
            .field("challenge", &REDACTED)
            .field("timeout", &self.timeout)
            .field("rp_id", &self.rp_id)
            .field("allow_credentials", &self.allow_credentials.len())
            .field("user_verification", &self.user_verification)
            .finish()
    }
}

/// The `credProps` extension's output.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnCredentialProperties)]
pub struct WebAuthnCredentialProperties {
    /// Whether the credential is discoverable, when the browser knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rk: Option<bool>,
}

/// The `prf` extension's output as the server accepts it: only `enabled`. PRF `results` are the
/// secret of a vault security key slot (ADR-012); a body that carries them is refused
/// (`VALIDATION_ERROR` on `credential.clientExtensionResults.prf`, [`check_prf`]), and they are
/// never kept: only whether they were there.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnPrfOutputs)]
pub struct WebAuthnPrfOutputs {
    /// Whether the credential supports PRF, at registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Whether the body carried `results` (refused); their value is dropped unread.
    #[serde(
        default,
        rename = "results",
        skip_serializing,
        deserialize_with = "present"
    )]
    #[schema(ignore)]
    #[cfg_attr(feature = "ts", ts(skip))]
    pub results: bool,
}

/// Whether an optional field held a value other than `null`, without keeping it.
fn present<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<serde::de::IgnoredAny>::deserialize(deserializer).map(|value| value.is_some())
}

/// Extension outputs the server reads (`AuthenticationExtensionsClientOutputsJSON`); others are
/// ignored, except PRF results, which are refused ([`WebAuthnPrfOutputs`]).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnExtensionResults)]
pub struct WebAuthnExtensionResults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_props: Option<WebAuthnCredentialProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prf: Option<WebAuthnPrfOutputs>,
}

impl WebAuthnExtensionResults {
    /// Whether the credential carried PRF results (a vault secret the server refuses).
    pub fn prf_results(&self) -> bool {
        self.prf.as_ref().is_some_and(|prf| prf.results)
    }
}

/// The authenticator's answer to a registration (`AuthenticatorAttestationResponseJSON`).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnAttestationResponse)]
pub struct WebAuthnAttestationResponse {
    #[serde(rename = "clientDataJSON")]
    #[cfg_attr(feature = "ts", ts(rename = "clientDataJSON"))]
    #[schema(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub transports: Vec<String>,
    /// Sent by browsers, not read: the server takes these from `attestationObject`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_algorithm: Option<i64>,
}

impl fmt::Debug for WebAuthnAttestationResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebAuthnAttestationResponse")
            .field("client_data_json", &REDACTED)
            .field("attestation_object", &REDACTED)
            .field("transports", &self.transports)
            .finish_non_exhaustive()
    }
}

/// A new credential, as `credential.toJSON()` returns it after `navigator.credentials.create`
/// (`RegistrationResponseJSON`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnRegistration)]
pub struct WebAuthnRegistration {
    /// The credential id, base64url; must equal `rawId`.
    pub id: String,
    pub raw_id: String,
    pub response: WebAuthnAttestationResponse,
    /// `platform` or `cross-platform`, when the browser says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub client_extension_results: WebAuthnExtensionResults,
    /// Always `public-key`.
    #[serde(rename = "type")]
    #[cfg_attr(feature = "ts", ts(rename = "type"))]
    pub kind: String,
}

/// The authenticator's answer to an assertion (`AuthenticatorAssertionResponseJSON`).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnAssertionResponse)]
pub struct WebAuthnAssertionResponse {
    #[serde(rename = "clientDataJSON")]
    #[cfg_attr(feature = "ts", ts(rename = "clientDataJSON"))]
    #[schema(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    /// The user handle a discoverable credential returns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
}

impl fmt::Debug for WebAuthnAssertionResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebAuthnAssertionResponse")
            .field("client_data_json", &REDACTED)
            .field("authenticator_data", &REDACTED)
            .field("signature", &REDACTED)
            .field("user_handle", &self.user_handle.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// An assertion, as `credential.toJSON()` returns it after `navigator.credentials.get`
/// (`AuthenticationResponseJSON`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnAuthentication)]
pub struct WebAuthnAuthentication {
    /// The credential id, base64url; must equal `rawId`.
    pub id: String,
    pub raw_id: String,
    pub response: WebAuthnAssertionResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "ts", ts(optional = nullable))]
    pub client_extension_results: WebAuthnExtensionResults,
    /// Always `public-key`.
    #[serde(rename = "type")]
    #[cfg_attr(feature = "ts", ts(rename = "type"))]
    pub kind: String,
}

/// `POST /auth/mfa/webauthn/begin`: the challenge of a sign-in that answered `mfa_required`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnBeginRequest)]
pub struct WebAuthnBeginRequest {
    pub challenge: String,
}

impl fmt::Debug for WebAuthnBeginRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebAuthnBeginRequest")
            .field("challenge", &REDACTED)
            .finish()
    }
}

/// `POST /auth/mfa/webauthn/finish`: the challenge and the security key's assertion.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnVerifyRequest)]
pub struct WebAuthnVerifyRequest {
    pub challenge: String,
    pub credential: WebAuthnAuthentication,
}

impl fmt::Debug for WebAuthnVerifyRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebAuthnVerifyRequest")
            .field("challenge", &REDACTED)
            .field("credential", &self.credential)
            .finish()
    }
}

/// `POST /auth/mfa/step-up/webauthn/finish`: the security key's assertion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnStepUpRequest)]
pub struct WebAuthnStepUpRequest {
    pub credential: WebAuthnAuthentication,
}

/// `POST /auth/mfa/webauthn/register/begin`: signed in, or with the challenge of an enrollment
/// step.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnRegisterBeginRequest)]
pub struct WebAuthnRegisterBeginRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    /// `true` registers a sign-in passkey (ADR-015): a discoverable credential with user
    /// verification required. Signed in only, while `passkey` is in `AUTH_METHODS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<bool>,
}

impl fmt::Debug for WebAuthnRegisterBeginRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebAuthnRegisterBeginRequest")
            .field("challenge", &self.challenge.as_ref().map(|_| REDACTED))
            .field("passkey", &self.passkey)
            .finish()
    }
}

/// `POST /auth/mfa/webauthn/register/finish`: the new credential and an optional label; signed
/// in, or with the challenge of an enrollment step.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::WebAuthnRegisterRequest)]
pub struct WebAuthnRegisterRequest {
    pub credential: WebAuthnRegistration,
    /// What the user calls the key; 1 to 64 characters after trimming, default "Security key"
    /// ("Passkey" for a sign-in passkey).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    /// `true` registers a sign-in passkey, as the begin request asked (ADR-015).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<bool>,
}

impl fmt::Debug for WebAuthnRegisterRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebAuthnRegisterRequest")
            .field("credential", &self.credential)
            .field("label", &self.label)
            .field("challenge", &self.challenge.as_ref().map(|_| REDACTED))
            .field("passkey", &self.passkey)
            .finish()
    }
}

/// `POST /auth/passkey/begin` (ADR-015): the token that names the sign-in ceremony and the
/// options for `navigator.credentials.get` (no `allowCredentials`, so the browser offers the
/// site's passkeys; `mediation: "conditional"` works). Send the token back with the assertion.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::PasskeyBeginResponse)]
pub struct PasskeyBeginResponse {
    /// Single use; shown once.
    pub token: String,
    pub options: WebAuthnRequestOptions,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for PasskeyBeginResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasskeyBeginResponse")
            .field("token", &REDACTED)
            .field("options", &self.options)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `POST /auth/passkey/finish` (ADR-015): the token of the ceremony and the passkey's assertion
/// (without PRF results, which a client strips).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::PasskeyFinishRequest)]
pub struct PasskeyFinishRequest {
    pub token: String,
    pub credential: WebAuthnAuthentication,
}

impl fmt::Debug for PasskeyFinishRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasskeyFinishRequest")
            .field("token", &REDACTED)
            .field("credential", &self.credential)
            .finish()
    }
}

/// `PATCH /auth/mfa/webauthn/{id}`: a new label.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::PasskeyRenameRequest)]
pub struct PasskeyRenameRequest {
    /// 1 to 64 characters after trimming.
    pub label: String,
}

/// One of the caller's security keys (`GET /auth/mfa/webauthn`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::PasskeyResponse)]
pub struct PasskeyResponse {
    pub id: Uuid,
    /// The WebAuthn credential id, base64url (the `credentialId` of a vault `security_key`
    /// slot).
    pub credential_id: String,
    pub label: String,
    pub transports: Vec<String>,
    /// The credential may be synced to other devices (a synced passkey).
    pub backup_eligible: bool,
    /// The credential is synced now, as of its last use.
    pub backup_state: bool,
    /// Whether the credential is discoverable (a passkey), when the browser said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discoverable: Option<bool>,
    /// Whether the key signs in on its own (a sign-in passkey, ADR-015).
    pub sign_in: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
}

/// The JSON of a key the browser may use or must not create again.
impl From<&KeyDescriptor> for WebAuthnCredentialDescriptor {
    fn from(key: &KeyDescriptor) -> Self {
        Self {
            kind: PUBLIC_KEY.to_owned(),
            id: base64::encode(&key.id),
            transports: key.transports.clone(),
        }
    }
}

/// The `PublicKeyCredentialCreationOptionsJSON` of the core's options, with the policy the core
/// sets ([`CreationOptions::ATTESTATION`], [`CreationOptions::resident`],
/// [`CreationOptions::CRED_PROPS`], [`CreationOptions::verification`]). Applications on another
/// framework serialize it with serde as the axum routes do.
impl From<&CreationOptions> for WebAuthnCreationOptions {
    fn from(options: &CreationOptions) -> Self {
        Self {
            rp: WebAuthnRelyingParty {
                id: options.rp_id.clone(),
                name: options.rp_name.clone(),
            },
            user: WebAuthnUser {
                id: base64::encode(&options.user_handle),
                name: options.user_name.clone(),
                display_name: options.display_name.clone(),
            },
            challenge: base64::encode(&options.challenge),
            pub_key_cred_params: options
                .algorithms
                .iter()
                .map(|alg| WebAuthnCredentialParameters {
                    kind: PUBLIC_KEY.to_owned(),
                    alg: *alg,
                })
                .collect(),
            timeout: options.timeout_ms,
            exclude_credentials: options.exclude.iter().map(Into::into).collect(),
            authenticator_selection: WebAuthnAuthenticatorSelection {
                resident_key: options.resident().to_owned(),
                require_resident_key: options.resident_key,
                user_verification: options.verification().to_owned(),
            },
            attestation: CreationOptions::ATTESTATION.to_owned(),
            extensions: WebAuthnCreationExtensions {
                cred_props: CreationOptions::CRED_PROPS,
            },
        }
    }
}

/// The `PublicKeyCredentialRequestOptionsJSON` of the core's options.
impl From<&RequestOptions> for WebAuthnRequestOptions {
    fn from(options: &RequestOptions) -> Self {
        Self {
            challenge: base64::encode(&options.challenge),
            timeout: options.timeout_ms,
            rp_id: options.rp_id.clone(),
            allow_credentials: options.allow.iter().map(Into::into).collect(),
            user_verification: options.verification().to_owned(),
        }
    }
}

/// The core's attestation of a browser's `RegistrationResponseJSON`: the shape checks
/// ([`check_credential`], [`check_prf`]), then [`Attestation::decode`]. `Validation` on the field
/// at fault.
impl TryFrom<&WebAuthnRegistration> for Attestation {
    type Error = AuthError;

    fn try_from(credential: &WebAuthnRegistration) -> AuthResult<Self> {
        check_credential(&credential.kind, &credential.id, &credential.raw_id)?;
        check_prf(credential.client_extension_results.prf_results())?;
        let response = &credential.response;
        let discoverable = credential
            .client_extension_results
            .cred_props
            .as_ref()
            .and_then(|props| props.rk);
        Attestation::decode(
            &credential.raw_id,
            &response.client_data_json,
            &response.attestation_object,
            response.transports.clone(),
            discoverable,
        )
    }
}

/// The core's assertion of a browser's `AuthenticationResponseJSON`: the shape checks
/// ([`check_credential`], [`check_prf`]), then [`Assertion::decode`]. `Validation` on the field
/// at fault.
impl TryFrom<&WebAuthnAuthentication> for Assertion {
    type Error = AuthError;

    fn try_from(credential: &WebAuthnAuthentication) -> AuthResult<Self> {
        check_credential(&credential.kind, &credential.id, &credential.raw_id)?;
        check_prf(credential.client_extension_results.prf_results())?;
        let response = &credential.response;
        Assertion::decode(
            &credential.raw_id,
            &response.client_data_json,
            &response.authenticator_data,
            &response.signature,
            response.user_handle.as_deref(),
        )
    }
}

/// The start of a passkey sign-in as `POST /auth/passkey/begin` answers it.
impl From<&PasskeyStart> for PasskeyBeginResponse {
    fn from(start: &PasskeyStart) -> Self {
        Self {
            token: start.token.expose().to_owned(),
            options: WebAuthnRequestOptions::from(&start.options),
            expires_at: start.expires_at,
        }
    }
}

/// A stored key as the routes list it.
impl From<&Passkey> for PasskeyResponse {
    fn from(key: &Passkey) -> Self {
        Self {
            id: key.id.as_uuid(),
            credential_id: base64::encode(&key.credential_id),
            label: key.label.clone(),
            transports: key.transports.clone(),
            backup_eligible: key.backup_eligible,
            backup_state: key.backup_state,
            discoverable: key.discoverable,
            sign_in: key.sign_in,
            created_at: key.created_at,
            last_used_at: key.last_used_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn browser_registration() -> serde_json::Value {
        serde_json::json!({
            "id": "AQID",
            "rawId": "AQID",
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0",
                "attestationObject": "o2NmbXRkbm9uZQ",
                "authenticatorData": "AAAA",
                "transports": ["usb", "nfc"],
                "publicKey": "MFkw",
                "publicKeyAlgorithm": -7,
            },
            "clientExtensionResults": { "credProps": { "rk": true }, "prf": { "enabled": true } },
        })
    }

    #[test]
    fn a_browser_registration_reads_level_three_json() {
        let request: WebAuthnRegisterRequest = serde_json::from_value(serde_json::json!({
            "credential": browser_registration(),
            "label": "Desk key",
        }))
        .expect("valid body");
        let credential = &request.credential;
        assert_eq!(credential.raw_id, "AQID");
        assert_eq!(credential.kind, PUBLIC_KEY);
        assert_eq!(credential.response.transports, ["usb", "nfc"]);
        assert_eq!(
            credential.client_extension_results.cred_props,
            Some(WebAuthnCredentialProperties { rk: Some(true) })
        );
        assert_eq!(request.challenge, None);
        let printed = format!("{request:?}");
        assert!(!printed.contains("eyJ0eXBl"));
        assert!(!printed.contains("o2NmbXRk"));
    }

    #[test]
    fn prf_results_are_refused_and_never_kept() {
        let output = "c2VjcmV0LXByZi1vdXRwdXQtb2YtdGhpcnR5LXR3by1i";
        let mut registration = browser_registration();
        let request: WebAuthnRegisterRequest =
            serde_json::from_value(serde_json::json!({ "credential": registration.clone() }))
                .expect("valid body");
        assert!(!request.credential.client_extension_results.prf_results());
        assert_eq!(
            request.credential.client_extension_results.prf,
            Some(WebAuthnPrfOutputs {
                enabled: Some(true),
                results: false,
            })
        );
        registration["clientExtensionResults"]["prf"]["results"] =
            serde_json::json!({ "first": output });
        let leaked: WebAuthnRegistration =
            serde_json::from_value(registration).expect("parses, to refuse it by field");
        assert!(leaked.client_extension_results.prf_results());
        let printed = format!("{leaked:?}");
        assert!(!printed.contains(output), "{printed}");
        let written = serde_json::to_string(&leaked).expect("json");
        assert!(!written.contains(output), "{written}");
        let error = Attestation::try_from(&leaked).expect_err("refused");
        assert!(
            matches!(&error, AuthError::Validation { field, .. }
                if field == "credential.clientExtensionResults.prf"),
            "{error:?}"
        );
        let assertion = serde_json::json!({
            "id": "AQID", "rawId": "AQID", "type": "public-key",
            "response": { "clientDataJSON": "e30", "authenticatorData": "AAAA", "signature": "MEUC" },
            "clientExtensionResults": { "prf": { "results": { "first": output } } },
        });
        let leaked: WebAuthnAuthentication = serde_json::from_value(assertion).expect("parses");
        let error = Assertion::try_from(&leaked).expect_err("refused");
        assert!(
            matches!(&error, AuthError::Validation { field, .. }
                if field == "credential.clientExtensionResults.prf"),
            "{error:?}"
        );
        let empty: WebAuthnExtensionResults =
            serde_json::from_value(serde_json::json!({ "prf": { "results": null } }))
                .expect("null results");
        assert!(!empty.prf_results());
    }

    #[test]
    fn an_assertion_reads_without_optional_fields() {
        let request: WebAuthnVerifyRequest = serde_json::from_value(serde_json::json!({
            "challenge": "challenge-token",
            "credential": {
                "id": "AQID",
                "rawId": "AQID",
                "type": "public-key",
                "response": {
                    "clientDataJSON": "e30",
                    "authenticatorData": "AAAA",
                    "signature": "MEUC",
                    "userHandle": null,
                },
            },
        }))
        .expect("valid body");
        assert_eq!(request.credential.response.user_handle, None);
        assert_eq!(
            request.credential.client_extension_results,
            WebAuthnExtensionResults::default()
        );
        let printed = format!("{request:?}");
        assert!(!printed.contains("challenge-token"));
        assert!(!printed.contains("MEUC"));
    }

    #[test]
    fn options_write_level_three_names() {
        let options = WebAuthnCreationOptions {
            rp: WebAuthnRelyingParty {
                id: "example.com".to_owned(),
                name: "Example".to_owned(),
            },
            user: WebAuthnUser {
                id: "AAAA".to_owned(),
                name: "alice".to_owned(),
                display_name: "Alice".to_owned(),
            },
            challenge: "Y2hhbGxlbmdl".to_owned(),
            pub_key_cred_params: vec![WebAuthnCredentialParameters {
                kind: PUBLIC_KEY.to_owned(),
                alg: -7,
            }],
            timeout: 300_000,
            exclude_credentials: vec![WebAuthnCredentialDescriptor {
                kind: PUBLIC_KEY.to_owned(),
                id: "AQID".to_owned(),
                transports: Vec::new(),
            }],
            authenticator_selection: WebAuthnAuthenticatorSelection {
                resident_key: "preferred".to_owned(),
                require_resident_key: false,
                user_verification: "preferred".to_owned(),
            },
            attestation: "none".to_owned(),
            extensions: WebAuthnCreationExtensions { cred_props: true },
        };
        let json = serde_json::to_value(&options).expect("serializes");
        assert_eq!(json["pubKeyCredParams"][0]["type"], PUBLIC_KEY);
        assert_eq!(json["user"]["displayName"], "Alice");
        assert_eq!(
            json["excludeCredentials"][0],
            serde_json::json!({ "type": "public-key", "id": "AQID" })
        );
        assert_eq!(json["authenticatorSelection"]["residentKey"], "preferred");
        assert_eq!(json["extensions"]["credProps"], true);
        assert!(!format!("{options:?}").contains("Y2hhbGxlbmdl"));
        let request = WebAuthnRequestOptions {
            challenge: "Y2hhbGxlbmdl".to_owned(),
            timeout: 300_000,
            rp_id: "example.com".to_owned(),
            allow_credentials: Vec::new(),
            user_verification: "preferred".to_owned(),
        };
        let json = serde_json::to_value(&request).expect("serializes");
        assert_eq!(json["rpId"], "example.com");
        assert_eq!(json["allowCredentials"], serde_json::json!([]));
        assert!(!format!("{request:?}").contains("Y2hhbGxlbmdl"));
    }

    #[test]
    fn a_passkey_writes_camel_case() {
        let key = PasskeyResponse {
            id: Uuid::nil(),
            credential_id: "AQID".to_owned(),
            label: "Desk key".to_owned(),
            transports: vec!["usb".to_owned()],
            backup_eligible: true,
            backup_state: false,
            discoverable: None,
            sign_in: true,
            created_at: DateTime::UNIX_EPOCH,
            last_used_at: None,
        };
        let json = serde_json::to_value(&key).expect("serializes");
        assert_eq!(
            json,
            serde_json::json!({
                "id": "00000000-0000-0000-0000-000000000000",
                "credentialId": "AQID",
                "label": "Desk key",
                "transports": ["usb"],
                "backupEligible": true,
                "backupState": false,
                "signIn": true,
                "createdAt": "1970-01-01T00:00:00Z",
            })
        );
    }

    #[test]
    fn a_passkey_sign_in_hides_its_token() {
        let begin = PasskeyBeginResponse {
            token: "c2VjcmV0LXRva2Vu".to_owned(),
            options: WebAuthnRequestOptions {
                challenge: "Y2hhbGxlbmdl".to_owned(),
                timeout: 300_000,
                rp_id: "example.com".to_owned(),
                allow_credentials: Vec::new(),
                user_verification: "required".to_owned(),
            },
            expires_at: DateTime::UNIX_EPOCH,
        };
        let json = serde_json::to_value(&begin).expect("serializes");
        assert_eq!(json["options"]["userVerification"], "required");
        assert_eq!(json["options"]["allowCredentials"], serde_json::json!([]));
        assert!(json["expiresAt"].is_string());
        assert!(!format!("{begin:?}").contains("c2VjcmV0LXRva2Vu"));
        let finish: PasskeyFinishRequest = serde_json::from_value(serde_json::json!({
            "token": "c2VjcmV0LXRva2Vu",
            "credential": {
                "id": "AQID", "rawId": "AQID", "type": "public-key",
                "response": { "clientDataJSON": "e30", "authenticatorData": "AAAA", "signature": "MEUC" },
                "clientExtensionResults": {},
            },
        }))
        .expect("parses");
        assert!(!format!("{finish:?}").contains("c2VjcmV0LXRva2Vu"));
        let register: WebAuthnRegisterBeginRequest =
            serde_json::from_value(serde_json::json!({ "passkey": true })).expect("parses");
        assert_eq!(register.passkey, Some(true));
    }
}

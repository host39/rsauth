//! DTOs for the `/auth/opaque/*` routes of OPAQUE password authentication (ADR-011):
//! registration, sign-in, password changes, the move of a classic account, and the enrollment
//! of an account an administrator invited or reset. Each operation is
//! two round trips: a `start` that answers with a token and the server's message, and a
//! `finish` that sends the token back with the client's next message.
//!
//! OPAQUE messages are base64url without padding, the encoding `@serenity-kit/opaque` reads and
//! writes, so a browser passes them through unchanged. [`decode`] reads one with the field's
//! name in its error, and the `From` conversions build the answers from the core's types, so
//! every framework answers alike.
//!
//! Types that carry a token, a password, or an OPAQUE message print `***` for it in `Debug`.

use std::fmt;

use chrono::{DateTime, Utc};
use rsauth_core::values::base64;
use rsauth_core::{AuthError, AuthResult, OpaqueChange, OpaqueStep};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;

/// What `Debug` prints instead of a secret or a protocol message.
const REDACTED: &str = "***";

/// The bytes of the base64url (no padding) OPAQUE message in `field`; a `VALIDATION_ERROR` on
/// `field` when it is not canonical base64url.
pub fn decode(field: &str, value: &str) -> AuthResult<Vec<u8>> {
    base64::decode(value)
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| AuthError::validation(field, "Must be base64url without padding."))
}

/// How passwords are proven on a server (`GET /auth/setup`, `AUTH_PASSWORD_PROTOCOL`). More may
/// appear in a later release (a post-quantum OPAQUE), so clients should treat a value they do
/// not know like a missing one.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
#[schema(as = rsauth::PasswordProtocol)]
#[non_exhaustive]
pub enum PasswordProtocol {
    /// The password travels to the server, which keeps an Argon2id hash (`POST /auth/login`).
    Classic,
    /// OPAQUE only (`/auth/opaque/*`): the server never sees the password.
    Opaque,
    /// Both: OPAQUE accounts sign in with OPAQUE, the others with the classic protocol until
    /// they move (`/auth/opaque/upgrade/*`).
    Both,
}

impl PasswordProtocol {
    /// Every protocol setting.
    pub const ALL: [PasswordProtocol; 3] = [
        PasswordProtocol::Classic,
        PasswordProtocol::Opaque,
        PasswordProtocol::Both,
    ];

    /// The wire value: `classic`, `opaque`, or `both`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Opaque => "opaque",
            Self::Both => "both",
        }
    }

    /// The protocol setting with this wire value, if there is one.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.as_str() == value)
    }
}

impl From<rsauth_core::PasswordProtocol> for PasswordProtocol {
    fn from(protocol: rsauth_core::PasswordProtocol) -> Self {
        match protocol {
            rsauth_core::PasswordProtocol::Opaque => Self::Opaque,
            rsauth_core::PasswordProtocol::Both => Self::Both,
            // Classic, and a protocol a newer core adds before this crate knows it: the classic
            // routes are the ones every release has.
            _ => Self::Classic,
        }
    }
}

/// Reads a protocol leniently: a value this release does not know (from a newer server) reads
/// as missing.
pub(crate) fn known_protocol<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PasswordProtocol>, D::Error> {
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.as_deref().and_then(PasswordProtocol::parse))
}

/// `POST /auth/opaque/login/start`: the username and the client's credential request
/// (`client.startLogin` in `@serenity-kit/opaque`: `startLoginRequest`).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueLoginStartRequest)]
pub struct OpaqueLoginStartRequest {
    pub username: String,
    /// base64url.
    pub credential_request: String,
}

impl fmt::Debug for OpaqueLoginStartRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueLoginStartRequest")
            .field("username", &self.username)
            .field("credential_request", &REDACTED)
            .finish()
    }
}

/// The answer to `POST /auth/opaque/login/start`. The same for every username, whether or not
/// it has an account: an unknown one gets a fake record that no password opens.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueLoginStartResponse)]
pub struct OpaqueLoginStartResponse {
    /// Send back with `POST /auth/opaque/login/finish`. Used once.
    pub login: String,
    /// The server's credential response (`loginResponse` for `client.finishLogin`), base64url.
    pub credential_response: String,
    /// When `login` stops working (about a minute).
    pub expires_at: DateTime<Utc>,
}

impl From<&OpaqueStep> for OpaqueLoginStartResponse {
    fn from(step: &OpaqueStep) -> Self {
        Self {
            login: step.token.expose().to_owned(),
            credential_response: base64::encode(&step.response),
            expires_at: step.expires_at,
        }
    }
}

impl fmt::Debug for OpaqueLoginStartResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueLoginStartResponse")
            .field("login", &REDACTED)
            .field("credential_response", &REDACTED)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `POST /auth/opaque/login/finish`: the token of the start and the client's credential
/// finalization (`finishLoginRequest` of `client.finishLogin`). A client whose `finishLogin`
/// fails (a wrong password) may stop there: the start already counted as a failed attempt.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueLoginFinishRequest)]
pub struct OpaqueLoginFinishRequest {
    pub login: String,
    /// base64url.
    pub credential_finalization: String,
}

impl fmt::Debug for OpaqueLoginFinishRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueLoginFinishRequest")
            .field("login", &REDACTED)
            .field("credential_finalization", &REDACTED)
            .finish()
    }
}

/// `POST /auth/opaque/register/start`: the username and the client's registration request
/// (`client.startRegistration`: `registrationRequest`).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueRegisterStartRequest)]
pub struct OpaqueRegisterStartRequest {
    /// 3 to 64 characters: letters, digits, `.`, `_`, `-`.
    pub username: String,
    /// base64url.
    pub registration_request: String,
}

impl fmt::Debug for OpaqueRegisterStartRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueRegisterStartRequest")
            .field("username", &self.username)
            .field("registration_request", &REDACTED)
            .finish()
    }
}

/// The answer to `POST /auth/opaque/register/start` and `POST /auth/opaque/upgrade/start`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueRegisterStartResponse)]
pub struct OpaqueRegisterStartResponse {
    /// Send back with the matching `finish`. Used once.
    pub registration: String,
    /// The server's registration response (`registrationResponse` for
    /// `client.finishRegistration`), base64url.
    pub registration_response: String,
    /// When `registration` stops working (about a minute).
    pub expires_at: DateTime<Utc>,
}

impl From<&OpaqueStep> for OpaqueRegisterStartResponse {
    fn from(step: &OpaqueStep) -> Self {
        Self {
            registration: step.token.expose().to_owned(),
            registration_response: base64::encode(&step.response),
            expires_at: step.expires_at,
        }
    }
}

impl fmt::Debug for OpaqueRegisterStartResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueRegisterStartResponse")
            .field("registration", &REDACTED)
            .field("registration_response", &REDACTED)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `POST /auth/opaque/register/finish`: the token of the start, the display name, the setup
/// token for the first account, and the client's registration record (`registrationRecord` of
/// `client.finishRegistration`). The client checks the new password against the policy (12 to
/// 256 bytes): the server never sees it.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueRegisterFinishRequest)]
pub struct OpaqueRegisterFinishRequest {
    pub registration: String,
    /// 1 to 80 characters.
    pub display_name: String,
    /// Required for the first account (no active administrator yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_token: Option<String>,
    /// base64url.
    pub registration_record: String,
}

impl fmt::Debug for OpaqueRegisterFinishRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueRegisterFinishRequest")
            .field("registration", &REDACTED)
            .field("display_name", &self.display_name)
            .field("setup_token", &self.setup_token.as_ref().map(|_| REDACTED))
            .field("registration_record", &REDACTED)
            .finish()
    }
}

/// `POST /auth/opaque/password/start`: a new login to prove the current password
/// (`credentialRequest`) and a new registration for the new one (`registrationRequest`), in one
/// round trip.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaquePasswordStartRequest)]
pub struct OpaquePasswordStartRequest {
    /// base64url.
    pub credential_request: String,
    /// base64url.
    pub registration_request: String,
}

impl fmt::Debug for OpaquePasswordStartRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaquePasswordStartRequest")
            .field("credential_request", &REDACTED)
            .field("registration_request", &REDACTED)
            .finish()
    }
}

/// The answer to `POST /auth/opaque/password/start`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaquePasswordStartResponse)]
pub struct OpaquePasswordStartResponse {
    /// Send back with `POST /auth/opaque/password/finish`. Used once.
    pub change: String,
    /// For `client.finishLogin` with the current password, base64url.
    pub credential_response: String,
    /// For `client.finishRegistration` with the new password, base64url.
    pub registration_response: String,
    pub expires_at: DateTime<Utc>,
}

impl From<&OpaqueChange> for OpaquePasswordStartResponse {
    fn from(change: &OpaqueChange) -> Self {
        Self {
            change: change.token.expose().to_owned(),
            credential_response: base64::encode(&change.credential_response),
            registration_response: base64::encode(&change.registration_response),
            expires_at: change.expires_at,
        }
    }
}

impl fmt::Debug for OpaquePasswordStartResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaquePasswordStartResponse")
            .field("change", &REDACTED)
            .field("credential_response", &REDACTED)
            .field("registration_response", &REDACTED)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `POST /auth/opaque/password/finish`: the token of the start, the finalization that proves
/// the current password, and the record of the new one. Signs out the caller's other sessions.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaquePasswordFinishRequest)]
pub struct OpaquePasswordFinishRequest {
    pub change: String,
    /// base64url.
    pub credential_finalization: String,
    /// base64url.
    pub registration_record: String,
}

impl fmt::Debug for OpaquePasswordFinishRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaquePasswordFinishRequest")
            .field("change", &REDACTED)
            .field("credential_finalization", &REDACTED)
            .field("registration_record", &REDACTED)
            .finish()
    }
}

/// `POST /auth/opaque/upgrade/start`, while the server runs both protocols: the caller's classic
/// password once more (a stolen session alone cannot replace it) and a registration request for
/// the same or a new password.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueUpgradeStartRequest)]
pub struct OpaqueUpgradeStartRequest {
    /// The current classic password. A wrong one fails as a validation error on `current` and
    /// counts toward the account lockout.
    pub current: String,
    /// base64url.
    pub registration_request: String,
}

impl fmt::Debug for OpaqueUpgradeStartRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueUpgradeStartRequest")
            .field("current", &REDACTED)
            .field("registration_request", &REDACTED)
            .finish()
    }
}

/// `POST /auth/opaque/upgrade/finish`: the token of the start and the registration record.
/// Replaces the classic password for good.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueUpgradeFinishRequest)]
pub struct OpaqueUpgradeFinishRequest {
    pub registration: String,
    /// base64url.
    pub registration_record: String,
}

impl fmt::Debug for OpaqueUpgradeFinishRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueUpgradeFinishRequest")
            .field("registration", &REDACTED)
            .field("registration_record", &REDACTED)
            .finish()
    }
}

/// `POST /auth/opaque/enroll/start`: the enrollment token an administrator handed out and the
/// client's registration request (`client.startRegistration`: `registrationRequest`). The token
/// is checked, not spent, so a client may start again until a finish succeeds.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueEnrollStartRequest)]
pub struct OpaqueEnrollStartRequest {
    /// From `POST /admin/users/invite` or `POST /admin/users/{id}/enroll`.
    pub enrollment: String,
    /// base64url.
    pub registration_request: String,
}

impl fmt::Debug for OpaqueEnrollStartRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueEnrollStartRequest")
            .field("enrollment", &REDACTED)
            .field("registration_request", &REDACTED)
            .finish()
    }
}

/// The answer to `POST /auth/opaque/enroll/start`: as for a registration, plus the account's
/// username, so the client can show whose password it sets and sign in with it afterwards.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueEnrollStartResponse)]
pub struct OpaqueEnrollStartResponse {
    /// Send back with `POST /auth/opaque/enroll/finish`. Used once.
    pub registration: String,
    /// The server's registration response (`registrationResponse` for
    /// `client.finishRegistration`), base64url.
    pub registration_response: String,
    pub username: String,
    /// When `registration` stops working (about a minute, never after the enrollment).
    pub expires_at: DateTime<Utc>,
}

impl From<&OpaqueStep> for OpaqueEnrollStartResponse {
    fn from(step: &OpaqueStep) -> Self {
        Self {
            registration: step.token.expose().to_owned(),
            registration_response: base64::encode(&step.response),
            username: step
                .username
                .as_ref()
                .map(|username| username.as_str().to_owned())
                .unwrap_or_default(),
            expires_at: step.expires_at,
        }
    }
}

impl fmt::Debug for OpaqueEnrollStartResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueEnrollStartResponse")
            .field("registration", &REDACTED)
            .field("registration_response", &REDACTED)
            .field("username", &self.username)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `POST /auth/opaque/enroll/finish`: the token of the start and the client's registration
/// record (`registrationRecord` of `client.finishRegistration`). Spends the enrollment; the
/// person then signs in with the new password. The client checks the password against the
/// policy (12 to 256 bytes): the server never sees it.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OpaqueEnrollFinishRequest)]
pub struct OpaqueEnrollFinishRequest {
    pub registration: String,
    /// base64url.
    pub registration_record: String,
}

impl fmt::Debug for OpaqueEnrollFinishRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueEnrollFinishRequest")
            .field("registration", &REDACTED)
            .field("registration_record", &REDACTED)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_canonical_base64url_only() {
        assert_eq!(
            decode("credentialRequest", "AQID").expect("valid"),
            [1, 2, 3]
        );
        for bad in ["", "AQID=", "AQ ID", "+/+/"] {
            let error = decode("credentialRequest", bad).expect_err("invalid");
            assert_eq!(error.code(), "VALIDATION_ERROR");
            assert!(
                matches!(error, AuthError::Validation { ref field, .. } if field == "credentialRequest")
            );
        }
    }

    #[test]
    fn protocols_read_leniently() {
        for protocol in PasswordProtocol::ALL {
            assert_eq!(PasswordProtocol::parse(protocol.as_str()), Some(protocol));
        }
        assert_eq!(PasswordProtocol::parse("opaque-pq"), None);
        assert_eq!(
            PasswordProtocol::from(rsauth_core::PasswordProtocol::Both),
            PasswordProtocol::Both
        );
    }

    #[test]
    fn requests_use_camel_case_and_debug_hides_secrets() {
        let request: OpaqueRegisterFinishRequest = serde_json::from_value(serde_json::json!({
            "registration": "secret-token",
            "displayName": "Jane",
            "registrationRecord": "c2VjcmV0LXJlY29yZA",
        }))
        .expect("reads");
        assert_eq!(request.setup_token, None);
        let debug = format!("{request:?}");
        assert!(
            !debug.contains("secret-token") && !debug.contains("c2VjcmV0"),
            "{debug}"
        );
        let upgrade = OpaqueUpgradeStartRequest {
            current: "secret-password".to_owned(),
            registration_request: "AQID".to_owned(),
        };
        assert!(!format!("{upgrade:?}").contains("secret-password"));
        assert_eq!(
            serde_json::to_value(&upgrade).expect("serializes"),
            serde_json::json!({ "current": "secret-password", "registrationRequest": "AQID" })
        );
        let enroll: OpaqueEnrollStartRequest = serde_json::from_value(serde_json::json!({
            "enrollment": "secret-enrollment",
            "registrationRequest": "c2VjcmV0LXJlcXVlc3Q",
        }))
        .expect("reads");
        let finish = OpaqueEnrollFinishRequest {
            registration: "secret-token".to_owned(),
            registration_record: "c2VjcmV0LXJlY29yZA".to_owned(),
        };
        let debug = format!("{enroll:?} {finish:?}");
        assert!(
            !debug.contains("secret") && !debug.contains("c2VjcmV0"),
            "{debug}"
        );
    }
}

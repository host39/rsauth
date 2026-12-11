//! DTOs for the `/auth/*` routes: setup status, profile, sessions, the Microsoft setup route,
//! and OpenID Connect sign-in and setup. Password sign-in (`opaque`) and email sign-in (`email`)
//! have their own modules.
//!
//! Types that carry a password or a token print `***` in `Debug`, so they cannot leak into logs.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::user::UserResponse;

/// What `Debug` prints instead of a secret.
const REDACTED: &str = "***";

/// A sign-in method the server accepts. More may appear in a later release, so clients should
/// skip a value they do not know.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
#[schema(as = rsauth::SignInMethod)]
#[non_exhaustive]
pub enum SignInMethod {
    /// Username and password over OPAQUE (`/auth/opaque/*`), then a session token.
    Password,
    /// A Microsoft Entra ID access token on every request.
    Microsoft,
    /// An OpenID Connect ID token exchanged for a session (`POST /auth/oidc/session`).
    Oidc,
    /// A code or link mailed to the address, redeemed for a session (`POST /auth/email/verify`).
    Email,
    /// A discoverable passkey that verifies the user, without a username
    /// (`POST /auth/passkey/finish`), for a session at `aal2`.
    Passkey,
}

impl SignInMethod {
    /// Every method.
    pub const ALL: [SignInMethod; 5] = [
        SignInMethod::Password,
        SignInMethod::Microsoft,
        SignInMethod::Oidc,
        SignInMethod::Email,
        SignInMethod::Passkey,
    ];

    /// The wire value: `password`, `microsoft`, `oidc`, `email`, or `passkey`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Microsoft => "microsoft",
            Self::Oidc => "oidc",
            Self::Email => "email",
            Self::Passkey => "passkey",
        }
    }

    /// The method with this wire value, if there is one.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|method| method.as_str() == value)
    }
}

/// `GET /auth/setup`: what a first-run or sign-in screen needs to know.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SetupStatusResponse)]
pub struct SetupStatusResponse {
    /// No active administrator exists yet: the first one needs the setup token (with
    /// `POST /auth/opaque/register/finish`, `POST /auth/microsoft/setup`, or
    /// `POST /auth/oidc/setup`).
    pub needs_setup: bool,
    /// Who may sign up with a password once the first account exists: nobody (`off`), anyone
    /// as an account that waits for an administrator's approval (`pending`), or anyone (`open`).
    pub registration: Signups,
    /// The sign-in methods this server accepts, so a client offers only those. A method this
    /// release does not know (from a newer server) is skipped when reading.
    #[serde(deserialize_with = "known_methods")]
    pub methods: Vec<SignInMethod>,
    /// The OpenID Connect provider to sign in with, while `oidc` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcProviderResponse>,
    /// Password recovery by email is on (`POST /auth/password/forgot` and
    /// `POST /auth/password/reset`), so a sign-in screen offers "Forgot password".
    pub password_recovery: bool,
}

/// Who may create an account themselves (`AUTH_REGISTRATION`, `GET /auth/setup`).
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
#[schema(as = rsauth::Signups)]
#[non_exhaustive]
pub enum Signups {
    /// Nobody: an administrator creates every account.
    Off,
    /// Anyone, as an account that waits for an administrator's approval.
    Pending,
    /// Anyone, as an account that can use the application at once.
    Open,
}

impl From<rsauth_core::Signups> for Signups {
    fn from(signups: rsauth_core::Signups) -> Self {
        match signups {
            rsauth_core::Signups::Pending => Self::Pending,
            rsauth_core::Signups::Open => Self::Open,
            _ => Self::Off,
        }
    }
}

/// The OpenID Connect provider of a server (`GET /auth/setup`): what the sign-in screen shows,
/// and what the client's authorization request needs (the issuer's discovery document names the
/// authorization and token endpoints).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OidcProviderResponse)]
pub struct OidcProviderResponse {
    /// The provider's name for sign-in screens, for example `Example SSO`.
    pub name: String,
    /// The issuer URL.
    pub issuer: String,
    /// The client id to request tokens for.
    pub client_id: String,
}

/// `POST /auth/oidc/session`: the ID token the client got from the provider (authorization code
/// flow with PKCE), with the nonce it sent in its authorization request.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OidcSessionRequest)]
pub struct OidcSessionRequest {
    pub id_token: String,
    /// The `nonce` of the authorization request; the ID token's `nonce` claim must equal it.
    pub nonce: String,
}

impl fmt::Debug for OidcSessionRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcSessionRequest")
            .field("id_token", &REDACTED)
            .field("nonce", &REDACTED)
            .finish()
    }
}

/// `POST /auth/oidc/setup`: the setup token that makes the caller, signed in with OpenID
/// Connect, the first administrator.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::OidcSetupRequest)]
pub struct OidcSetupRequest {
    pub setup_token: String,
}

impl fmt::Debug for OidcSetupRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcSetupRequest")
            .field("setup_token", &REDACTED)
            .finish()
    }
}

/// The methods of a list whose values this release knows; the others are skipped.
fn known_methods<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<SignInMethod>, D::Error> {
    let values = Vec::<String>::deserialize(deserializer)?;
    Ok(values
        .iter()
        .filter_map(|value| SignInMethod::parse(value))
        .collect())
}

/// `POST /auth/microsoft/setup`: the setup token that makes the caller, signed in with
/// Microsoft, the first administrator.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::MicrosoftSetupRequest)]
pub struct MicrosoftSetupRequest {
    pub setup_token: String,
}

impl fmt::Debug for MicrosoftSetupRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MicrosoftSetupRequest")
            .field("setup_token", &REDACTED)
            .finish()
    }
}

/// A new session after registration or sign-in.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SignInResponse)]
pub struct SignInResponse {
    /// Send as `Authorization: Bearer <token>`. Returned only here; the server keeps a hash.
    pub token: String,
    /// When the session ends unless it is used; each use (at most hourly) moves this forward,
    /// up to the absolute session lifetime.
    pub expires_at: DateTime<Utc>,
    pub user: UserResponse,
    /// Only from `POST /auth/opaque/login/finish`, while the account's password record was made
    /// under the previous server setup (ADR-017): register the same password again under the
    /// current setup with `POST /auth/opaque/rekey/start` and `/finish` (with this session),
    /// then wrap a vault password slot again with the new export key. Returned only here;
    /// valid for the recent sign-in window (`AUTH_RECENT_SIGNIN_MINUTES`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekey: Option<String>,
}

impl fmt::Debug for SignInResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignInResponse")
            .field("token", &REDACTED)
            .field("expires_at", &self.expires_at)
            .field("user", &self.user)
            .field("rekey", &self.rekey.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// `PATCH /auth/me`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::UpdateProfileRequest)]
pub struct UpdateProfileRequest {
    /// 1 to 80 characters.
    pub display_name: String,
}

/// One signed-in device of the caller (`GET /auth/sessions`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SessionResponse)]
pub struct SessionResponse {
    pub id: Uuid,
    /// The session this request was made with.
    pub current: bool,
    /// How the session was established, for example `["password"]`. More methods may appear.
    pub methods: Vec<String>,
    /// Authenticator assurance level, for example `aal1`. More levels may appear.
    pub assurance: String,
    pub created_at: DateTime<Utc>,
    /// Updated at most once an hour.
    pub last_used_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// The first 256 characters of the `User-Agent` header at sign-in.
    pub user_agent: String,
    /// The client address at sign-in, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user::UserRole;

    #[test]
    fn debug_hides_tokens() {
        let at = DateTime::UNIX_EPOCH;
        let signed = SignInResponse {
            token: "secret-token".to_owned(),
            expires_at: at,
            user: UserResponse {
                id: Uuid::nil(),
                username: "alice".to_owned(),
                display_name: "Alice".to_owned(),
                role: UserRole::User,
                disabled: false,
                pending: false,
                locked_until: None,
                email: None,
                created_at: at,
                updated_at: at,
                mfa: None,
            },
            rekey: Some("secret-rekey".to_owned()),
        };
        let setup = MicrosoftSetupRequest {
            setup_token: "secret-setup-token".to_owned(),
        };
        let session = OidcSessionRequest {
            id_token: "secret-id-token".to_owned(),
            nonce: "secret-nonce".to_owned(),
        };
        let oidc_setup = OidcSetupRequest {
            setup_token: "secret-setup-token".to_owned(),
        };
        let printed = format!("{signed:?} {setup:?} {session:?} {oidc_setup:?}");
        assert!(!printed.contains("secret"), "{printed}");
        assert!(printed.contains("alice"));
    }

    #[test]
    fn setup_status_lists_lowercase_methods() {
        let status = SetupStatusResponse {
            needs_setup: false,
            registration: Signups::Off,
            methods: vec![SignInMethod::Microsoft, SignInMethod::Password],
            oidc: None,
            password_recovery: false,
        };
        assert_eq!(
            serde_json::to_value(&status).expect("serializes"),
            serde_json::json!({
                "needsSetup": false,
                "registration": "off",
                "methods": ["microsoft", "password"],
                "passwordRecovery": false,
            })
        );
        assert!(
            serde_json::from_str::<SetupStatusResponse>(
                r#"{"needsSetup":true,"registration":"off","passwordRecovery":false}"#,
            )
            .is_err(),
            "methods are required"
        );
        let newer: SetupStatusResponse = serde_json::from_str(
            r#"{"needsSetup":false,"registration":"off","passwordRecovery":false,"methods":["saml","microsoft"]}"#,
        )
        .expect("reads");
        assert_eq!(newer.methods, [SignInMethod::Microsoft]);
        for method in SignInMethod::ALL {
            assert_eq!(SignInMethod::parse(method.as_str()), Some(method));
        }
        assert_eq!(SignInMethod::parse("saml"), None);
        let oidc = SetupStatusResponse {
            needs_setup: false,
            registration: Signups::Off,
            methods: vec![SignInMethod::Oidc],
            oidc: Some(OidcProviderResponse {
                name: "Example SSO".to_owned(),
                issuer: "https://auth.example.com".to_owned(),
                client_id: "my-app".to_owned(),
            }),
            password_recovery: true,
        };
        assert_eq!(
            serde_json::to_value(&oidc).expect("serializes")["oidc"],
            serde_json::json!({
                "name": "Example SSO",
                "issuer": "https://auth.example.com",
                "clientId": "my-app",
            })
        );
    }

    #[test]
    fn sessions_omit_an_unknown_ip() {
        let at = DateTime::UNIX_EPOCH;
        let session = SessionResponse {
            id: Uuid::nil(),
            current: true,
            methods: vec!["password".to_owned()],
            assurance: "aal1".to_owned(),
            created_at: at,
            last_used_at: at,
            expires_at: at,
            user_agent: String::new(),
            ip: None,
        };
        let json = serde_json::to_value(session).expect("serializes");
        assert!(json.get("ip").is_none());
        assert_eq!(json["lastUsedAt"], "1970-01-01T00:00:00Z");
    }
}

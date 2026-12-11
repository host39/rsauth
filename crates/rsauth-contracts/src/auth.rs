//! DTOs for the `/auth/*` routes: setup status, register, login, profile, password, sessions,
//! the Microsoft setup route, and OpenID Connect sign-in and setup. Email sign-in has its own
//! module (`email`).
//!
//! Types that carry a password or a token print `***` in `Debug`, so they cannot leak into logs.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::opaque::{PasswordProtocol, known_protocol};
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
    /// Username and password (`POST /auth/login`), then a session token.
    Password,
    /// A Microsoft Entra ID access token on every request.
    Microsoft,
    /// An OpenID Connect ID token exchanged for a session (`POST /auth/oidc/session`).
    Oidc,
    /// A code or link mailed to the address, redeemed for a session (`POST /auth/email/verify`).
    Email,
}

impl SignInMethod {
    /// Every method.
    pub const ALL: [SignInMethod; 4] = [
        SignInMethod::Password,
        SignInMethod::Microsoft,
        SignInMethod::Oidc,
        SignInMethod::Email,
    ];

    /// The wire value: `password`, `microsoft`, `oidc`, or `email`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Microsoft => "microsoft",
            Self::Oidc => "oidc",
            Self::Email => "email",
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
    /// `POST /auth/register`, `POST /auth/microsoft/setup`, or `POST /auth/oidc/setup`).
    pub needs_setup: bool,
    /// Who may sign up with a password once the first account exists: nobody (`off`), anyone
    /// as an account that waits for an administrator's approval (`pending`), or anyone (`open`).
    pub registration: Signups,
    /// The sign-in methods this server accepts, so a client offers only those. A method this
    /// release does not know (from a newer server) is skipped when reading.
    #[serde(default, deserialize_with = "known_methods")]
    pub methods: Vec<SignInMethod>,
    /// The OpenID Connect provider to sign in with, while `oidc` is enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcProviderResponse>,
    /// How passwords are proven while `password` is enabled: `classic` (`POST /auth/login`),
    /// `opaque` (`/auth/opaque/*`), or `both`. Missing from older servers (which are classic)
    /// and while password sign-in is off; a value this release does not know reads as missing.
    #[serde(
        default,
        deserialize_with = "known_protocol",
        skip_serializing_if = "Option::is_none"
    )]
    pub password_protocol: Option<PasswordProtocol>,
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

/// `POST /auth/register`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::RegisterRequest)]
pub struct RegisterRequest {
    /// 3 to 32 letters, digits, or underscores.
    pub username: String,
    /// 12 to 256 bytes.
    pub password: String,
    /// 1 to 80 characters.
    pub display_name: String,
    /// Required while no account exists (the first account becomes the administrator).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_token: Option<String>,
}

impl fmt::Debug for RegisterRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegisterRequest")
            .field("username", &self.username)
            .field("password", &REDACTED)
            .field("display_name", &self.display_name)
            .field("setup_token", &self.setup_token.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// `POST /auth/login`.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::LoginRequest)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginRequest")
            .field("username", &self.username)
            .field("password", &REDACTED)
            .finish()
    }
}

/// A new session after registration or sign-in.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SignInResponse)]
pub struct SignInResponse {
    /// Send as `Authorization: Bearer <token>`. Returned only here; the server keeps a hash.
    pub token: String,
    /// When the session ends unless it is used; each use (at most hourly) moves this forward,
    /// up to the absolute session lifetime.
    pub expires_at: DateTime<Utc>,
    pub user: UserResponse,
    /// `true` on a classic sign-in (`POST /auth/login`) while the server runs both password
    /// protocols (`AUTH_PASSWORD_PROTOCOL=both`): the account has no OPAQUE password yet, so the
    /// client may offer the move (`POST /auth/opaque/upgrade/start`) and should remember that
    /// this account still uses the classic protocol. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "ts", ts(optional))]
    pub password_upgrade: Option<bool>,
}

impl fmt::Debug for SignInResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignInResponse")
            .field("token", &REDACTED)
            .field("expires_at", &self.expires_at)
            .field("user", &self.user)
            .field("password_upgrade", &self.password_upgrade)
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

/// `POST /auth/password`. Signs out every other session of the caller.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::ChangePasswordRequest)]
pub struct ChangePasswordRequest {
    /// The current password. A wrong one fails as a validation error on `current` and counts
    /// toward the account lockout.
    pub current: String,
    /// The new password, 12 to 256 bytes.
    pub new: String,
}

impl fmt::Debug for ChangePasswordRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ChangePasswordRequest")
            .field("current", &REDACTED)
            .field("new", &REDACTED)
            .finish()
    }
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
    fn registration_reads_camel_case_and_an_optional_setup_token() {
        let request: RegisterRequest = serde_json::from_value(serde_json::json!({
            "username": "alice",
            "password": "a long password",
            "displayName": "Alice",
        }))
        .expect("valid body");
        assert_eq!(request.display_name, "Alice");
        assert_eq!(request.setup_token, None);
        let request: RegisterRequest = serde_json::from_value(serde_json::json!({
            "username": "alice",
            "password": "a long password",
            "displayName": "Alice",
            "setupToken": "token",
        }))
        .expect("valid body");
        assert_eq!(request.setup_token.as_deref(), Some("token"));
    }

    #[test]
    fn debug_hides_passwords_and_tokens() {
        let register = RegisterRequest {
            username: "alice".to_owned(),
            password: "secret-password".to_owned(),
            display_name: "Alice".to_owned(),
            setup_token: Some("secret-setup-token".to_owned()),
        };
        let login = LoginRequest {
            username: "alice".to_owned(),
            password: "secret-password".to_owned(),
        };
        let change = ChangePasswordRequest {
            current: "secret-password".to_owned(),
            new: "secret-new-password".to_owned(),
        };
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
            password_upgrade: None,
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
        let printed = format!(
            "{register:?} {login:?} {change:?} {signed:?} {setup:?} {session:?} {oidc_setup:?}"
        );
        assert!(!printed.contains("secret"), "{printed}");
        assert!(printed.contains("alice"));
    }

    #[test]
    fn setup_status_lists_lowercase_methods_and_reads_older_servers() {
        let status = SetupStatusResponse {
            needs_setup: false,
            registration: Signups::Off,
            methods: vec![SignInMethod::Microsoft, SignInMethod::Password],
            oidc: None,
            password_protocol: None,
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
        let older: SetupStatusResponse = serde_json::from_str(
            r#"{"needsSetup":true,"registration":"off","passwordRecovery":false}"#,
        )
        .expect("reads");
        assert!(older.methods.is_empty());
        let newer: SetupStatusResponse = serde_json::from_str(
            r#"{"needsSetup":false,"registration":"off","passwordRecovery":false,"methods":["passkey","microsoft"]}"#,
        )
        .expect("reads");
        assert_eq!(newer.methods, [SignInMethod::Microsoft]);
        let protocol: SetupStatusResponse = serde_json::from_str(
            r#"{"needsSetup":false,"registration":"off","passwordRecovery":false,"passwordProtocol":"opaque"}"#,
        )
        .expect("reads");
        assert_eq!(protocol.password_protocol, Some(PasswordProtocol::Opaque));
        let unknown: SetupStatusResponse = serde_json::from_str(
            r#"{"needsSetup":false,"registration":"off","passwordRecovery":false,"passwordProtocol":"quantum"}"#,
        )
        .expect("reads");
        assert_eq!(unknown.password_protocol, None);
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
            password_protocol: Some(PasswordProtocol::Both),
            password_recovery: true,
        };
        assert_eq!(
            serde_json::to_value(&oidc).expect("serializes")["passwordProtocol"],
            "both"
        );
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

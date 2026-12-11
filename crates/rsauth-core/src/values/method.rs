//! `AuthMethod` and `Assurance`: how a session was established.

use std::fmt;
use std::str::FromStr;

use crate::error::AuthError;

/// A sign-in method: how a caller proved who they are. `password` signs in with a username and
/// password and then uses an opaque session token; `microsoft` presents a Microsoft Entra ID
/// access token on every request; `oidc` exchanges an OpenID Connect ID token once for an opaque
/// session token; `email` redeems a code or link mailed to a verified address for an opaque
/// session token; `passkey` signs in with a discoverable WebAuthn credential that verifies the
/// user (ADR-015), a session at `aal2` on its own. More come later, so match with a wildcard arm.
///
/// `totp`, `recovery_code`, and `webauthn` are second factors (ADR-008, ADR-009), not sign-in methods
/// ([`AuthMethod::is_factor`]): they appear only in a session's `methods`, after the method it
/// signed in with, and `AUTH_METHODS` never accepts them.
///
/// The methods a server accepts are chosen at startup (`AUTH_METHODS`); see
/// [`crate::AuthConfig::methods`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum AuthMethod {
    Password,
    Microsoft,
    Oidc,
    Email,
    /// A discoverable security key or passkey that verified the user, without a username
    /// (ADR-015). Not a second factor: it signs in on its own, at `aal2`.
    Passkey,
    /// A code from an authenticator app, as the second step of a sign-in or a step-up.
    Totp,
    /// A single-use recovery code, as the second step of a sign-in or a step-up.
    RecoveryCode,
    /// A security key or passkey (WebAuthn), as the second step of a sign-in or a step-up.
    WebAuthn,
}

impl AuthMethod {
    /// A method read back from storage, second factors included; `None` for one this release
    /// does not know (added by a newer one), which readers skip instead of failing the whole
    /// session.
    pub fn stored(value: &str) -> Option<Self> {
        match value {
            "totp" => Some(Self::Totp),
            "recovery_code" => Some(Self::RecoveryCode),
            "webauthn" => Some(Self::WebAuthn),
            other => other.parse().ok(),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Microsoft => "microsoft",
            Self::Oidc => "oidc",
            Self::Email => "email",
            Self::Passkey => "passkey",
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
            Self::WebAuthn => "webauthn",
        }
    }

    /// Whether this is a second factor rather than a sign-in method.
    pub fn is_factor(&self) -> bool {
        matches!(self, Self::Totp | Self::RecoveryCode | Self::WebAuthn)
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for AuthMethod {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "password" => Ok(Self::Password),
            "microsoft" => Ok(Self::Microsoft),
            "oidc" => Ok(Self::Oidc),
            "email" => Ok(Self::Email),
            "passkey" => Ok(Self::Passkey),
            _ => Err(AuthError::validation(
                "method",
                "Sign-in method must be password, microsoft, oidc, email, or passkey.",
            )),
        }
    }
}

/// Authenticator assurance level of a session (NIST SP 800-63B): `aal1` (one factor) or
/// `aal2` (a second factor verified at sign-in or by a step-up, ADR-008). Ordered so a check for
/// a minimum level works.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum Assurance {
    Aal1,
    Aal2,
}

impl Assurance {
    /// A level read back from storage. A level this release does not know (written by a newer
    /// one) reads as [`Assurance::Aal1`], the lowest, instead of failing the whole session.
    pub fn stored(value: &str) -> Self {
        value.parse().unwrap_or(Self::Aal1)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aal1 => "aal1",
            Self::Aal2 => "aal2",
        }
    }
}

impl fmt::Display for Assurance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Assurance {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "aal1" => Ok(Self::Aal1),
            "aal2" => Ok(Self::Aal2),
            _ => Err(AuthError::validation(
                "assurance",
                "Assurance level must be aal1 or aal2.",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_text() {
        assert_eq!(
            "password".parse::<AuthMethod>().expect("known"),
            AuthMethod::Password
        );
        assert_eq!(AuthMethod::Password.to_string(), "password");
        assert_eq!(
            "microsoft".parse::<AuthMethod>().expect("known"),
            AuthMethod::Microsoft
        );
        assert_eq!(AuthMethod::Microsoft.to_string(), "microsoft");
        assert_eq!(
            "oidc".parse::<AuthMethod>().expect("known"),
            AuthMethod::Oidc
        );
        assert_eq!(AuthMethod::Oidc.to_string(), "oidc");
        assert_eq!(
            "email".parse::<AuthMethod>().expect("known"),
            AuthMethod::Email
        );
        assert_eq!(AuthMethod::Email.to_string(), "email");
        assert_eq!(
            "passkey".parse::<AuthMethod>().expect("known"),
            AuthMethod::Passkey
        );
        assert_eq!(AuthMethod::Passkey.to_string(), "passkey");
        assert_eq!("aal1".parse::<Assurance>().expect("known"), Assurance::Aal1);
        assert_eq!(Assurance::Aal1.to_string(), "aal1");
        assert_eq!("aal2".parse::<Assurance>().expect("known"), Assurance::Aal2);
        assert_eq!(Assurance::Aal2.to_string(), "aal2");
        assert!(Assurance::Aal2 > Assurance::Aal1);
    }

    #[test]
    fn factors_are_stored_but_never_parsed_as_sign_in_methods() {
        for factor in [
            AuthMethod::Totp,
            AuthMethod::RecoveryCode,
            AuthMethod::WebAuthn,
        ] {
            assert!(factor.is_factor());
            assert_eq!(AuthMethod::stored(factor.as_str()), Some(factor));
            assert!(factor.as_str().parse::<AuthMethod>().is_err());
        }
        assert!(!AuthMethod::Password.is_factor());
        assert!(!AuthMethod::Email.is_factor());
    }

    #[test]
    fn stored_unknown_values_read_as_the_lowest() {
        assert_eq!(AuthMethod::stored("password"), Some(AuthMethod::Password));
        assert_eq!(AuthMethod::stored("passkey"), Some(AuthMethod::Passkey));
        assert_eq!(AuthMethod::stored("saml"), None);
        assert_eq!(Assurance::stored("aal1"), Assurance::Aal1);
        assert_eq!(Assurance::stored("aal2"), Assurance::Aal2);
        assert_eq!(Assurance::stored("aal3"), Assurance::Aal1);
    }

    #[test]
    fn rejects_unknown_values() {
        assert!("saml".parse::<AuthMethod>().is_err());
        assert!("aal3".parse::<Assurance>().is_err());
    }
}

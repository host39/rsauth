//! `AuthMethod` and `Assurance`: how a session was established.

use std::fmt;
use std::str::FromStr;

use crate::error::AuthError;

/// A sign-in method: how a caller proved who they are. `password` signs in with a username and
/// password and then uses an opaque session token; `microsoft` presents a Microsoft Entra ID
/// access token on every request; `oidc` exchanges an OpenID Connect ID token once for an opaque
/// session token; `email` redeems a code or link mailed to a verified address for an opaque
/// session token. `totp` and `passkey` come later, so match with a wildcard arm.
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
}

impl AuthMethod {
    /// A method read back from storage; `None` for one this release does not know (added by a
    /// newer one), which readers skip instead of failing the whole session.
    pub fn stored(value: &str) -> Option<Self> {
        value.parse().ok()
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Microsoft => "microsoft",
            Self::Oidc => "oidc",
            Self::Email => "email",
        }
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
            _ => Err(AuthError::validation(
                "method",
                "Sign-in method must be password, microsoft, oidc, or email.",
            )),
        }
    }
}

/// Authenticator assurance level of a session (NIST SP 800-63B). v0.1 has `aal1` (one factor);
/// `aal2` arrives with two-factor sign-in. Ordered so a check for a minimum level works.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum Assurance {
    Aal1,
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
            _ => Err(AuthError::validation(
                "assurance",
                "Assurance level must be aal1.",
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
        assert_eq!("aal1".parse::<Assurance>().expect("known"), Assurance::Aal1);
        assert_eq!(Assurance::Aal1.to_string(), "aal1");
    }

    #[test]
    fn stored_unknown_values_read_as_the_lowest() {
        assert_eq!(AuthMethod::stored("password"), Some(AuthMethod::Password));
        assert_eq!(AuthMethod::stored("totp"), None);
        assert_eq!(Assurance::stored("aal1"), Assurance::Aal1);
        assert_eq!(Assurance::stored("aal2"), Assurance::Aal1);
    }

    #[test]
    fn rejects_unknown_values() {
        assert!("passkey".parse::<AuthMethod>().is_err());
        assert!("aal3".parse::<Assurance>().is_err());
    }
}

//! `FactorKind`: the kinds of second factor (ADR-008, ADR-009).

use std::fmt;

use crate::values::AuthMethod;

/// A kind of second factor. More may come in later releases, so match with a wildcard arm;
/// clients skip a kind they do not know.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum FactorKind {
    /// An authenticator app (TOTP, RFC 6238). A primary factor.
    Totp,
    /// A single-use recovery code, valid only while a primary factor exists.
    RecoveryCode,
    /// A security key or passkey (WebAuthn, ADR-009). A primary factor; an account may hold
    /// several.
    WebAuthn,
}

impl FactorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
            Self::WebAuthn => "webauthn",
        }
    }

    /// The session method a sign-in or step-up with this factor records.
    pub fn method(&self) -> AuthMethod {
        match self {
            Self::Totp => AuthMethod::Totp,
            Self::RecoveryCode => AuthMethod::RecoveryCode,
            Self::WebAuthn => AuthMethod::WebAuthn,
        }
    }
}

impl fmt::Display for FactorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_name_their_session_method() {
        assert_eq!(FactorKind::Totp.method(), AuthMethod::Totp);
        assert_eq!(FactorKind::RecoveryCode.method(), AuthMethod::RecoveryCode);
        assert_eq!(FactorKind::WebAuthn.method(), AuthMethod::WebAuthn);
        assert_eq!(FactorKind::RecoveryCode.to_string(), "recovery_code");
        assert_eq!(FactorKind::WebAuthn.to_string(), "webauthn");
    }
}

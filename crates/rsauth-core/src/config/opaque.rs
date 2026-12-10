//! `PasswordProtocol` and the OPAQUE server setup (ADR-011): which protocol password sign-in
//! runs (`AUTH_PASSWORD_PROTOCOL`), and the root secret of OPAQUE (`AUTH_OPAQUE_SETUP`), read
//! only while the protocol includes OPAQUE and password sign-in is enabled.

use std::fmt;
use std::str::FromStr;

use crate::error::AuthError;
use crate::values::base64;

pub(crate) const PROTOCOL: &str = "AUTH_PASSWORD_PROTOCOL";
pub(crate) const SETUP: &str = "AUTH_OPAQUE_SETUP";
pub(crate) const ENROLL_HOURS: &str = "AUTH_OPAQUE_ENROLL_HOURS";

/// How long an enrollment an administrator hands out stays usable by default (three days).
pub(crate) const DEFAULT_ENROLL_HOURS: u32 = 72;
/// The longest enrollment lifetime accepted (30 days): an enrollment is a password-equivalent
/// secret in transit, so it should not live for months.
pub(crate) const MAX_ENROLL_HOURS: u32 = 720;

/// Fewer bytes cannot hold an OPRF seed and a key pair; the adapter checks the exact form.
const MIN_SETUP_BYTES: usize = 32;
/// More bytes than any OPAQUE server setup needs.
const MAX_SETUP_BYTES: usize = 1024;

/// How password sign-in proves the password (ADR-011). `classic` (the default) sends the
/// password to the server, which checks it against an Argon2id hash; `opaque` runs OPAQUE
/// (RFC 9807), so the server never sees the password; `both` runs the two side by side while
/// accounts move from classic to OPAQUE. More values come later (a hybrid post-quantum
/// protocol), so match with a wildcard arm.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum PasswordProtocol {
    #[default]
    Classic,
    Opaque,
    Both,
}

impl PasswordProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Opaque => "opaque",
            Self::Both => "both",
        }
    }

    /// Whether the classic routes and operations run (`classic` or `both`).
    pub fn classic(&self) -> bool {
        matches!(self, Self::Classic | Self::Both)
    }

    /// Whether OPAQUE runs (`opaque` or `both`).
    pub fn opaque(&self) -> bool {
        matches!(self, Self::Opaque | Self::Both)
    }
}

impl fmt::Display for PasswordProtocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for PasswordProtocol {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "classic" => Ok(Self::Classic),
            "opaque" => Ok(Self::Opaque),
            "both" => Ok(Self::Both),
            _ => Err(AuthError::validation(
                "protocol",
                "Password protocol must be classic, opaque, or both.",
            )),
        }
    }
}

/// The OPAQUE server setup (`AUTH_OPAQUE_SETUP`): the OPRF seed and the server's key pair,
/// serialized by the OPAQUE adapter. A root secret: the same on every instance, kept out of the
/// database, and backed up, since replacing or losing it makes every OPAQUE record unusable.
/// Redacted in `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct OpaqueSetup(Vec<u8>);

impl OpaqueSetup {
    /// base64url, with or without `=` padding, of 32 to 1024 bytes.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let decoded = base64::decode(text.trim().trim_end_matches('='))?;
        (MIN_SETUP_BYTES..=MAX_SETUP_BYTES)
            .contains(&decoded.len())
            .then_some(Self(decoded))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for OpaqueSetup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("***")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_protocol_in_any_case() {
        assert_eq!(
            "Opaque".parse::<PasswordProtocol>().ok(),
            Some(PasswordProtocol::Opaque)
        );
        assert_eq!(
            "BOTH".parse::<PasswordProtocol>().ok(),
            Some(PasswordProtocol::Both)
        );
        assert!("srp".parse::<PasswordProtocol>().is_err());
        assert!(PasswordProtocol::Both.classic() && PasswordProtocol::Both.opaque());
        assert!(!PasswordProtocol::Opaque.classic());
        assert!(!PasswordProtocol::Classic.opaque());
    }

    #[test]
    fn setups_are_base64url_of_a_bounded_size() {
        let text = base64::encode(&[7; 128]);
        assert_eq!(
            OpaqueSetup::parse(&text).map(|setup| setup.0.len()),
            Some(128)
        );
        assert!(OpaqueSetup::parse(&format!("{text}==")).is_some());
        assert!(OpaqueSetup::parse(&base64::encode(&[7; 16])).is_none());
        assert!(OpaqueSetup::parse("not base64!").is_none());
        let setup = OpaqueSetup::parse(&text).expect("valid");
        assert_eq!(format!("{setup:?}"), "***");
    }
}

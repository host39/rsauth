//! The OPAQUE server setup (ADR-011): the root secret of password sign-in (`AUTH_OPAQUE_SETUP`),
//! read only while password sign-in is enabled, and the previous one during a rotation
//! (`AUTH_OPAQUE_SETUP_PREVIOUS`, ADR-017).

use std::fmt;

use crate::values::base64;

pub(crate) const SETUP: &str = "AUTH_OPAQUE_SETUP";
/// The setup before a rotation (ADR-017): it still answers the records made under it, until
/// their owners sign in and move them to the current setup.
pub(crate) const SETUP_PREVIOUS: &str = "AUTH_OPAQUE_SETUP_PREVIOUS";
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

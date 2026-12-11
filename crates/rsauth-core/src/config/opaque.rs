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
/// Longest suite name in a setup value.
const MAX_SUITE_CHARS: usize = 32;

/// The OPAQUE server setup (`AUTH_OPAQUE_SETUP`): the name of the suite it is for, then the OPRF
/// seed and the server's key pair, serialized by the OPAQUE adapter (`opaque-v1:<base64url>`).
/// The startup refuses a setup of another suite than the server runs (ADR-018), so a second
/// suite gets setups of its own. A root secret: the same on every instance, kept out of the
/// database, and backed up, since replacing or losing it makes every OPAQUE record unusable.
/// Redacted in `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct OpaqueSetup {
    suite: String,
    bytes: Vec<u8>,
}

impl OpaqueSetup {
    /// `<suite>:<base64url>`: a suite name of 1 to 32 characters of `a-z`, `0-9`, and `-`, then
    /// base64url, with or without `=` padding, of 32 to 1024 bytes.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (suite, encoded) = text.trim().split_once(':')?;
        let named = !suite.is_empty()
            && suite.len() <= MAX_SUITE_CHARS
            && suite
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !named {
            return None;
        }
        let bytes = base64::decode(encoded.trim_end_matches('='))?;
        (MIN_SETUP_BYTES..=MAX_SETUP_BYTES)
            .contains(&bytes.len())
            .then(|| Self {
                suite: suite.to_owned(),
                bytes,
            })
    }

    /// The suite the setup is for (`opaque-v1`).
    pub(crate) fn suite(&self) -> &str {
        &self.suite
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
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
    fn setups_name_their_suite_then_base64url_of_a_bounded_size() {
        let text = format!("opaque-v1:{}", base64::encode(&[7; 128]));
        let setup = OpaqueSetup::parse(&text).expect("valid");
        assert_eq!((setup.suite(), setup.bytes().len()), ("opaque-v1", 128));
        assert!(OpaqueSetup::parse(&format!("{text}==")).is_some());
        assert!(OpaqueSetup::parse(&format!(" {text}\n")).is_some());
        assert_eq!(format!("{setup:?}"), "***");
    }

    #[test]
    fn refuses_setups_without_a_valid_suite_or_size() {
        let encoded = base64::encode(&[7; 128]);
        // A bare setup, as earlier versions wrote it, names no suite.
        assert!(OpaqueSetup::parse(&encoded).is_none());
        for suite in ["", "Opaque-v1", "opaque_v1", "opaque v1", &"a".repeat(33)] {
            assert!(
                OpaqueSetup::parse(&format!("{suite}:{encoded}")).is_none(),
                "{suite}"
            );
        }
        assert!(OpaqueSetup::parse(&format!("opaque-v1:{}", base64::encode(&[7; 16]))).is_none());
        assert!(OpaqueSetup::parse(&format!("opaque-v1:{}", base64::encode(&[7; 1025]))).is_none());
        assert!(OpaqueSetup::parse("opaque-v1:not base64!").is_none());
        assert!(OpaqueSetup::parse("opaque-v1:").is_none());
    }
}

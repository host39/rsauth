//! `RpId`: a WebAuthn relying party id, the domain a credential is bound to. The relying party
//! settings of security keys (`AUTH_WEBAUTHN_RP_ID`) and the vault's security key slots (ADR-012)
//! check it with the same rules.

use std::fmt;

use crate::error::{AuthError, AuthResult};

/// Longest relying party id (a DNS name).
pub const MAX_RP_ID_CHARS: usize = 253;

/// A relying party id: a lowercase domain name with at least one dot, or `localhost` for
/// development; never an IP address. A vault slot stores the one its credential is bound to, so a
/// client offers it only where it can use it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RpId(String);

impl RpId {
    /// Checks `text`; `Validation` on `field` when it is not a relying party id.
    pub fn parse(text: &str, field: &str) -> AuthResult<Self> {
        if valid_rp_id(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(AuthError::validation(
                field,
                "Must be a lowercase domain name with at least one dot, or localhost.",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RpId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A relying party id: a [`valid_host`] with at least one dot (a registrable domain or a
/// subdomain of one), or `localhost` for development. A single label such as `intranet` is
/// refused: browsers accept it only on some setups, and keys bound to it break once the site
/// moves to a real domain.
pub(crate) fn valid_rp_id(id: &str) -> bool {
    valid_host(id) && (id.contains('.') || id == "localhost")
}

/// A lowercase DNS name of letters, digits, and hyphens, labels of 1 to 63 characters that do
/// not start or end with a hyphen, not all digits in the last label (no IPv4 address).
pub(crate) fn valid_host(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_RP_ID_CHARS {
        return false;
    }
    let labels: Vec<&str> = id.split('.').collect();
    let well_formed = labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    });
    let numeric = labels
        .last()
        .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()));
    well_formed && !numeric
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_domains_and_localhost_only() {
        for good in [
            "example.com",
            "vault.example.com",
            "localhost",
            "a-b.example",
        ] {
            assert_eq!(RpId::parse(good, "rpId").expect(good).as_str(), good);
        }
        for bad in [
            "",
            "intranet",
            "Example.com",
            "example.com.",
            ".example.com",
            "-a.example.com",
            "192.0.2.1",
            "https://example.com",
            "example.com:443",
            "exa mple.com",
            &"a.".repeat(127),
        ] {
            assert!(RpId::parse(bad, "rpId").is_err(), "{bad:?}");
        }
    }
}

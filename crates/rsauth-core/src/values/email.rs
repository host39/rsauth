//! `Email`: an email address, normalised to one key per mailbox.

use std::fmt;
use std::str::FromStr;

use crate::error::{AuthError, AuthResult};

/// An email address: ASCII only (internationalised domains in their `xn--` form), stored and
/// compared lowercase, so two spellings never map to one key. The local part is 1 to 64
/// characters of letters, digits, and `!#$%&'*+-/=?^_`{|}~.` (no leading, trailing, or doubled
/// dot); the domain has at least two labels of letters, digits, and inner hyphens. At most 254
/// characters in all.
///
/// `Debug` and `Display` print the masked form (`j***@example.com`), so an address never lands
/// in a log in full; [`Email::as_str`] is for storage and mail only.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct Email(String);

impl FromStr for Email {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl Email {
    pub const MAX_CHARS: usize = 254;
    const MAX_LOCAL_CHARS: usize = 64;
    const MAX_LABEL_CHARS: usize = 63;

    /// Trims and lowercases `value`, then validates it (field `email`).
    pub fn new(value: &str) -> AuthResult<Self> {
        let value = value.trim().to_ascii_lowercase();
        if Self::valid(&value) {
            Ok(Self(value))
        } else {
            Err(AuthError::validation(
                "email",
                "Enter a valid email address.",
            ))
        }
    }

    /// An address read back from storage, trusted as written.
    pub fn stored(value: String) -> Self {
        Self(value)
    }

    /// The whole address, for storage and the mailer only. Never log it; log
    /// [`Email::masked`].
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The part before the `@`.
    pub fn local(&self) -> &str {
        self.0.rsplit_once('@').map_or(&self.0, |(local, _)| local)
    }

    /// The key the per-address sending limit counts by: the address without a `+tag` in its
    /// local part (`jane+news@example.com` counts as `jane@example.com`), so plus-addressed
    /// variants of one mailbox share one limit. For rate limiting only: accounts, challenges,
    /// and verified addresses always use the address as given.
    pub fn mailbox(&self) -> String {
        match self.0.rsplit_once('@') {
            Some((local, domain)) => {
                let base = local.split_once('+').map_or(local, |(base, _)| base);
                let base = if base.is_empty() { local } else { base };
                format!("{base}@{domain}")
            }
            None => self.0.clone(),
        }
    }

    /// The first character of the local part, then `***@` and the domain:
    /// `j***@example.com`. For logs.
    pub fn masked(&self) -> String {
        match self.0.rsplit_once('@') {
            Some((local, domain)) => {
                let first: String = local.chars().take(1).collect();
                format!("{first}***@{domain}")
            }
            None => "***".to_owned(),
        }
    }

    fn valid(value: &str) -> bool {
        if value.is_empty() || value.len() > Self::MAX_CHARS || !value.is_ascii() {
            return false;
        }
        let Some((local, domain)) = value.rsplit_once('@') else {
            return false;
        };
        Self::valid_local(local) && Self::valid_domain(domain)
    }

    fn valid_local(local: &str) -> bool {
        const SPECIAL: &str = "!#$%&'*+-/=?^_`{|}~.";
        !local.is_empty()
            && local.len() <= Self::MAX_LOCAL_CHARS
            && !local.starts_with('.')
            && !local.ends_with('.')
            && !local.contains("..")
            && local
                .chars()
                .all(|char| char.is_ascii_alphanumeric() || SPECIAL.contains(char))
    }

    fn valid_domain(domain: &str) -> bool {
        let labels: Vec<&str> = domain.split('.').collect();
        labels.len() >= 2
            && labels.iter().all(|label| {
                !label.is_empty()
                    && label.len() <= Self::MAX_LABEL_CHARS
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .chars()
                        .all(|char| char.is_ascii_alphanumeric() || char == '-')
            })
    }
}

impl fmt::Debug for Email {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Email({})", self.masked())
    }
}

impl fmt::Display for Email {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.masked())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_to_lowercase() {
        let email = Email::new("  Jane.Doe+Tag@Example.COM ").expect("valid");
        assert_eq!(email.as_str(), "jane.doe+tag@example.com");
        assert_eq!(email.local(), "jane.doe+tag");
        assert_eq!(
            email,
            Email::new("jane.doe+tag@example.com").expect("valid")
        );
    }

    #[test]
    fn mailboxes_drop_plus_tags() {
        let mailbox = |value: &str| Email::new(value).expect("valid").mailbox();
        assert_eq!(mailbox("jane@example.com"), "jane@example.com");
        assert_eq!(mailbox("Jane+News@Example.com"), "jane@example.com");
        assert_eq!(mailbox("jane+a+b@example.com"), "jane@example.com");
        assert_eq!(mailbox("jane+@example.com"), "jane@example.com");
        // A local part that is only a tag keeps it: there is no base to share.
        assert_eq!(mailbox("+tag@example.com"), "+tag@example.com");
        // Identity is untouched.
        assert_ne!(
            Email::new("jane+news@example.com").expect("valid"),
            Email::new("jane@example.com").expect("valid")
        );
    }

    #[test]
    fn rejects_malformed_addresses() {
        for value in [
            "",
            "jane",
            "@example.com",
            "jane@",
            "jane@example",
            "jane@@example.com",
            "jane doe@example.com",
            ".jane@example.com",
            "jane.@example.com",
            "ja..ne@example.com",
            "jane@-example.com",
            "jane@example..com",
            "jäne@example.com",
            "jane@exämple.com",
            "jane\r\n@example.com",
            "jane@example.com\r\nBcc: other@example.com",
            "\"jane\"@example.com",
            "jane<x>@example.com",
        ] {
            assert!(Email::new(value).is_err(), "{value:?}");
        }
        let long = format!("{}@example.com", "a".repeat(65));
        assert!(Email::new(&long).is_err());
        let domain = format!("jane@{}.com", "a".repeat(64));
        assert!(Email::new(&domain).is_err());
        assert!(Email::new("jane@xn--exmple-cua.com").is_ok());
    }

    #[test]
    fn debug_and_display_are_masked() {
        let email = Email::new("jane@example.com").expect("valid");
        assert_eq!(format!("{email:?}"), "Email(j***@example.com)");
        assert_eq!(email.to_string(), "j***@example.com");
        assert_eq!(email.masked(), "j***@example.com");
    }

    #[test]
    fn reports_the_email_field() {
        match Email::new("nope") {
            Err(AuthError::Validation { field, .. }) => assert_eq!(field, "email"),
            other => panic!("expected a validation error, got {other:?}"),
        }
    }
}

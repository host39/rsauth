//! External identities: accounts at an identity provider (Microsoft Entra ID, or any OpenID
//! Connect provider) that are linked to local accounts, and what a verified provider token says
//! about its holder.

use std::fmt;
use std::str::FromStr;

use crate::error::AuthError;
use crate::values::{DisplayName, Username};

/// An identity provider whose tokens RsAuth accepts. Stored as text (`microsoft`, `oidc`); more
/// providers may come, so match with a wildcard arm.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum Provider {
    Microsoft,
    /// An OpenID Connect provider configured by its issuer URL (the issuer is the key's
    /// `tenant`).
    Oidc,
}

impl Provider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Microsoft => "microsoft",
            Self::Oidc => "oidc",
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Provider {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "microsoft" => Ok(Self::Microsoft),
            "oidc" => Ok(Self::Oidc),
            _ => Err(AuthError::validation(
                "provider",
                "Identity provider must be microsoft or oidc.",
            )),
        }
    }
}

/// Who someone is at a provider, by the provider's stable ids: never by the email or name, which
/// people and directory administrators can change. For Microsoft these are the tenant id (`tid`)
/// and the object id (`oid`); for OpenID Connect the issuer (`iss`) and the subject (`sub`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct IdentityKey {
    pub provider: Provider,
    pub tenant: String,
    pub subject: String,
}

/// What a verified provider token says about its holder: the stable key, plus the email, the
/// preferred username, and the name, which only seed a new account's username and display name.
///
/// Built by the provider adapter with [`Identity::new`] after it verified the token.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Identity {
    pub key: IdentityKey,
    pub email: Option<String>,
    pub name: Option<String>,
    /// The username the provider suggests (OpenID Connect `preferred_username`); preferred over
    /// the email when a new account's username is derived. Never selects an account.
    pub preferred_username: Option<String>,
    /// The `nonce` claim of an OpenID Connect ID token, which the service compares with the
    /// nonce the client started its sign-in with.
    pub nonce: Option<String>,
}

/// Username of a new account when neither the email nor the subject yields one.
const FALLBACK_USERNAME: &str = "user";

impl Identity {
    pub fn new(key: IdentityKey, email: Option<String>, name: Option<String>) -> Self {
        Self {
            key,
            email,
            name,
            preferred_username: None,
            nonce: None,
        }
    }

    /// The same identity with the username the provider suggests.
    #[must_use]
    pub fn preferred_username(mut self, username: Option<String>) -> Self {
        self.preferred_username = username;
        self
    }

    /// The same identity with the token's `nonce` claim.
    #[must_use]
    pub fn nonce(mut self, nonce: Option<String>) -> Self {
        self.nonce = nonce;
        self
    }

    /// The username a new account linked to this identity starts with, with `_<suffix>`
    /// appended when given (the service retries with a suffix while the name is taken). It is
    /// the preferred username (its part before `@` when it holds one), else the part of the email
    /// before `@`, else the subject, lowercased, with every run of characters a username cannot
    /// hold turned into one `_`, and cut so the suffix fits in [`Username::MAX_CHARS`].
    pub fn username(&self, suffix: Option<&str>) -> Username {
        let preferred = self
            .preferred_username
            .as_deref()
            .map(|name| name.split_once('@').map_or(name, |(local, _)| local))
            .filter(|name| name.chars().any(|char| char.is_ascii_alphanumeric()));
        let email = self
            .email
            .as_deref()
            .and_then(|email| email.split_once('@'))
            .map(|(local, _)| local)
            .filter(|local| !local.is_empty());
        let source = preferred.or(email).unwrap_or(&self.key.subject);
        derive_username(source, suffix)
    }

    /// The display name of a new account: the provider's name for the person, else the email,
    /// else `username`. Control characters become spaces and the result is cut to
    /// [`DisplayName::MAX_CHARS`].
    pub fn display_name(&self, username: &Username) -> DisplayName {
        [self.name.as_deref(), self.email.as_deref()]
            .into_iter()
            .flatten()
            .find_map(|value| {
                let clean: String = value
                    .chars()
                    .map(|char| if char.is_control() { ' ' } else { char })
                    .collect();
                let clean: String = clean.trim().chars().take(DisplayName::MAX_CHARS).collect();
                DisplayName::new(&clean).ok()
            })
            .unwrap_or_else(|| DisplayName::stored(username.as_str()))
    }
}

/// A username for a new account from `source` (a provider's name for the person, or an email's
/// local part), with `_<suffix>` appended when given: lowercased, every run of characters a
/// username cannot hold turned into one `_`, and cut so the suffix fits in
/// [`Username::MAX_CHARS`].
pub(crate) fn derive_username(source: &str, suffix: Option<&str>) -> Username {
    let mut base = String::new();
    for char in source.chars() {
        if char.is_ascii_alphanumeric() {
            base.push(char.to_ascii_lowercase());
        } else if !base.is_empty() && !base.ends_with('_') {
            base.push('_');
        }
    }
    let mut base = base.trim_end_matches('_').to_owned();
    if base.is_empty() {
        base = FALLBACK_USERNAME.to_owned();
    } else if base.len() < Username::MIN_CHARS {
        base = format!("{base}_{FALLBACK_USERNAME}");
    }
    let suffix: String = suffix
        .map(|suffix| {
            suffix
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .take(Username::MAX_CHARS / 2)
                .collect()
        })
        .unwrap_or_default();
    let room = if suffix.is_empty() {
        Username::MAX_CHARS
    } else {
        Username::MAX_CHARS - suffix.len() - 1
    };
    // `base` is ASCII, so byte and character counts agree.
    base.truncate(room);
    let base = base.trim_end_matches('_');
    let value = if suffix.is_empty() {
        base.to_owned()
    } else {
        format!("{base}_{suffix}")
    };
    Username::new(&value).unwrap_or_else(|_| Username::stored(FALLBACK_USERNAME))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(email: Option<&str>, name: Option<&str>) -> Identity {
        Identity::new(
            IdentityKey {
                provider: Provider::Microsoft,
                tenant: "11111111-1111-1111-1111-111111111111".to_owned(),
                subject: "22222222-2222-2222-2222-222222222222".to_owned(),
            },
            email.map(str::to_owned),
            name.map(str::to_owned),
        )
    }

    fn username(email: Option<&str>, suffix: Option<&str>) -> String {
        identity(email, None).username(suffix).as_str().to_owned()
    }

    #[test]
    fn provider_round_trips_through_text() {
        assert_eq!(
            "microsoft".parse::<Provider>().expect("known"),
            Provider::Microsoft
        );
        assert_eq!(Provider::Microsoft.to_string(), "microsoft");
        assert_eq!("oidc".parse::<Provider>().expect("known"), Provider::Oidc);
        assert_eq!(Provider::Oidc.to_string(), "oidc");
        assert!("google".parse::<Provider>().is_err());
    }

    fn preferred(value: &str, email: Option<&str>) -> String {
        identity(email, None)
            .preferred_username(Some(value.to_owned()))
            .username(None)
            .as_str()
            .to_owned()
    }

    #[test]
    fn usernames_prefer_the_preferred_username() {
        assert_eq!(preferred("John.Doe", Some("jd@example.com")), "john_doe");
        assert_eq!(preferred("jane@example.com", None), "jane");
        assert_eq!(preferred("Admin; DROP TABLE", None), "admin_drop_table");
        // Nothing usable in it: the email, then the subject.
        assert_eq!(preferred("ééé", Some("jd@example.com")), "jd_user");
        assert_eq!(
            preferred("@example.com", None),
            "22222222_2222_2222_2222_22222222"
        );
        let long = preferred(&"x".repeat(200), None);
        assert_eq!(long.len(), Username::MAX_CHARS);
    }

    #[test]
    fn usernames_come_from_the_email() {
        assert_eq!(username(Some("Jane.Doe@example.com"), None), "jane_doe");
        assert_eq!(username(Some("j-o.e+x@example.com"), None), "j_o_e_x");
        assert_eq!(username(Some("..jane..@example.com"), None), "jane");
        assert_eq!(username(Some("jo@example.com"), None), "jo_user");
        assert_eq!(username(Some("ünïcode@example.com"), None), "n_code");
        assert_eq!(
            username(Some("@example.com"), None),
            "22222222_2222_2222_2222_22222222"
        );
        assert_eq!(username(Some("é@example.com"), None), "user");
    }

    #[test]
    fn usernames_without_an_email_come_from_the_subject() {
        assert_eq!(username(None, None), "22222222_2222_2222_2222_22222222");
        assert_eq!(
            username(Some("no-at-sign"), None),
            "22222222_2222_2222_2222_22222222"
        );
    }

    #[test]
    fn suffixes_fit_within_the_length_limit() {
        assert_eq!(username(Some("jane@example.com"), Some("2")), "jane_2");
        let long = format!("{}@example.com", "a".repeat(40));
        assert_eq!(username(Some(&long), None).len(), Username::MAX_CHARS);
        let suffixed = username(Some(&long), Some("1a2b3c4d"));
        assert_eq!(suffixed.len(), Username::MAX_CHARS);
        assert!(suffixed.ends_with("_1a2b3c4d"));
        assert_eq!(username(Some("jane@example.com"), Some("-!")), "jane");
    }

    #[test]
    fn every_derived_username_is_valid() {
        for email in [
            "a@x",
            "____@x",
            "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.r@x",
            "🙂🙂@x",
        ] {
            for suffix in [None, Some("9"), Some("ffffffff")] {
                let name = username(Some(email), suffix);
                assert!(Username::new(&name).is_ok(), "{name} from {email}");
            }
        }
    }

    #[test]
    fn display_names_prefer_the_name_then_the_email() {
        let fallback = Username::new("jane_doe").expect("valid");
        let named = identity(Some("jane@example.com"), Some("  Jane\nDoe "));
        assert_eq!(named.display_name(&fallback).as_str(), "Jane Doe");
        let unnamed = identity(Some("jane@example.com"), Some("   "));
        assert_eq!(unnamed.display_name(&fallback).as_str(), "jane@example.com");
        let bare = identity(None, None);
        assert_eq!(bare.display_name(&fallback).as_str(), "jane_doe");
        let long = identity(None, Some(&"x".repeat(200)));
        assert_eq!(
            long.display_name(&fallback).as_str().chars().count(),
            DisplayName::MAX_CHARS
        );
    }
}

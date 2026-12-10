//! `WebAuthnConfig`: the relying party of security keys and passkeys (ADR-009), read from the
//! `AUTH_WEBAUTHN_*` variables only while `AUTH_MFA` and `AUTH_MFA_WEBAUTHN` are `true`.
//!
//! The settings name the relying party, not the feature that uses it: passkey sign-in and vault
//! security key slots, when they come, share the same relying party id and origins, so one key
//! registered here serves them too.

use crate::config::{ConfigError, Reader};

pub(crate) const WEBAUTHN: &str = "AUTH_MFA_WEBAUTHN";
pub(crate) const RP_ID: &str = "AUTH_WEBAUTHN_RP_ID";
pub(crate) const RP_NAME: &str = "AUTH_WEBAUTHN_RP_NAME";
pub(crate) const ORIGINS: &str = "AUTH_WEBAUTHN_ORIGINS";

/// Longest relying party id (a DNS name).
const MAX_RP_ID_CHARS: usize = 253;
/// Longest relying party name.
const MAX_RP_NAME_CHARS: usize = 64;
/// Most origins accepted.
const MAX_ORIGINS: usize = 16;

/// The relying party of security keys and passkeys: its id (the domain a credential is bound
/// to), the name browsers show, and the web origins allowed to use it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebAuthnConfig {
    rp_id: String,
    rp_name: String,
    origins: Vec<String>,
}

impl WebAuthnConfig {
    /// Starts from the relying party id (`AUTH_WEBAUTHN_RP_ID`, for example `example.com`) and
    /// the origins allowed to use it (`AUTH_WEBAUTHN_ORIGINS`, for example
    /// `https://app.example.com`). The name browsers show defaults to the id.
    pub fn builder(rp_id: impl Into<String>, origins: Vec<String>) -> WebAuthnBuilder {
        let rp_id = rp_id.into().trim().to_owned();
        WebAuthnBuilder {
            config: Self {
                rp_name: rp_id.clone(),
                rp_id,
                origins: origins
                    .into_iter()
                    .map(|origin| origin.trim().trim_end_matches('/').to_owned())
                    .collect(),
            },
        }
    }

    /// The relying party id: a domain, without scheme or port. Credentials are bound to it.
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// The relying party name browsers show while registering a key.
    pub fn rp_name(&self) -> &str {
        &self.rp_name
    }

    /// The origins (`scheme://host[:port]`) a ceremony may come from.
    pub fn origins(&self) -> &[String] {
        &self.origins
    }

    /// Reads the variables; `issuer` (`AUTH_MFA_ISSUER`) is the name when `AUTH_WEBAUTHN_RP_NAME`
    /// is not set.
    pub(crate) fn parse(reader: &mut Reader<'_>, issuer: Option<&str>) -> Option<Self> {
        let rp_id = reader.text(RP_ID);
        if rp_id.is_none() {
            reader.reject(RP_ID);
        }
        let origins: Vec<String> = reader.list(ORIGINS);
        if origins.is_empty() {
            reader.reject(ORIGINS);
        }
        let name = reader.text(RP_NAME).or_else(|| issuer.map(str::to_owned));
        let mut builder = Self::builder(rp_id?, origins);
        if let Some(name) = name {
            builder = builder.name(name);
        }
        match builder.build() {
            Ok(config) => Some(config),
            Err(error) => {
                for field in error.fields {
                    reader.reject(field);
                }
                None
            }
        }
    }
}

/// Builds a [`WebAuthnConfig`]; [`WebAuthnBuilder::build`] validates it.
#[derive(Clone, Debug)]
pub struct WebAuthnBuilder {
    config: WebAuthnConfig,
}

impl WebAuthnBuilder {
    /// 1 to 64 characters, no control characters.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.config.rp_name = name.into().trim().to_owned();
        self
    }

    /// Checks the id (a lowercase domain name with at least one dot, or `localhost`; no IP
    /// address), the name, and every origin: `https://` with the id as its host or a parent of
    /// it, or `http://localhost` for development; 1 to 16 origins, without path, and without the
    /// scheme's default port (browsers leave `:443` and `:80` out of the origin they report, so
    /// such an origin would never match).
    pub fn build(self) -> Result<WebAuthnConfig, ConfigError> {
        let config = self.config;
        let id_ok = valid_rp_id(&config.rp_id);
        let checks = [
            (RP_ID, id_ok),
            (
                RP_NAME,
                !config.rp_name.is_empty()
                    && config.rp_name.chars().count() <= MAX_RP_NAME_CHARS
                    && !config.rp_name.chars().any(char::is_control),
            ),
            (
                ORIGINS,
                !config.origins.is_empty()
                    && config.origins.len() <= MAX_ORIGINS
                    && (!id_ok
                        || config
                            .origins
                            .iter()
                            .all(|origin| valid_origin(origin, &config.rp_id))),
            ),
        ];
        let fields: Vec<&'static str> = checks
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(field, _)| field)
            .collect();
        if fields.is_empty() {
            Ok(config)
        } else {
            Err(ConfigError { fields })
        }
    }
}

/// A relying party id: a [`valid_host`] with at least one dot (a registrable domain or a
/// subdomain of one), or `localhost` for development. A single label such as `intranet` is
/// refused: browsers accept it only on some setups, and keys bound to it break once the site
/// moves to a real domain.
fn valid_rp_id(id: &str) -> bool {
    valid_host(id) && (id.contains('.') || id == "localhost")
}

/// A lowercase DNS name of letters, digits, and hyphens, labels of 1 to 63 characters that do
/// not start or end with a hyphen, not all digits in the last label (no IPv4 address).
fn valid_host(id: &str) -> bool {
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

/// `https://host[:port]` (or `http://localhost[:port]`) whose host is `rp_id` or a subdomain of
/// it, as WebAuthn requires. The port has no leading zero and is not the scheme's default (443
/// or 80), since a browser's origin never carries those.
fn valid_origin(origin: &str, rp_id: &str) -> bool {
    let (rest, secure) = if let Some(rest) = origin.strip_prefix("https://") {
        (rest, true)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        (rest, false)
    } else {
        return false;
    };
    let (host, port) = rest.split_once(':').unwrap_or((rest, ""));
    let default = if secure { 443 } else { 80 };
    let port_ok = port.is_empty()
        || (port.len() <= 5
            && !port.starts_with('0')
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port
                .parse::<u16>()
                .is_ok_and(|port| port > 0 && port != default));
    let host_ok = valid_host(host)
        && (host == rp_id
            || host
                .strip_suffix(rp_id)
                .is_some_and(|prefix| prefix.ends_with('.')));
    port_ok && host_ok && (secure || host == "localhost")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origins(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn accepts_the_id_and_its_subdomains() {
        let config = WebAuthnConfig::builder(
            "example.com",
            origins(&["https://example.com", "https://app.example.com:8443/"]),
        )
        .name("Example")
        .build()
        .expect("valid");
        assert_eq!(config.rp_id(), "example.com");
        assert_eq!(config.rp_name(), "Example");
        assert_eq!(
            config.origins(),
            ["https://example.com", "https://app.example.com:8443"]
        );
        let local = WebAuthnConfig::builder(
            "localhost",
            origins(&["http://localhost:4000", "https://localhost"]),
        )
        .build()
        .expect("valid");
        assert_eq!(local.rp_name(), "localhost");
    }

    #[test]
    fn refuses_unsafe_origins_and_ids() {
        for (id, list, field) in [
            ("example.com", vec!["http://example.com"], ORIGINS),
            ("example.com", vec!["https://example.org"], ORIGINS),
            ("example.com", vec!["https://badexample.com"], ORIGINS),
            ("example.com", vec!["https://example.com/path"], ORIGINS),
            ("example.com", vec!["https://example.com:0"], ORIGINS),
            ("example.com", vec!["https://example.com:443"], ORIGINS),
            ("example.com", vec!["https://example.com:08443"], ORIGINS),
            ("localhost", vec!["http://localhost:80"], ORIGINS),
            ("intranet", vec!["https://intranet"], RP_ID),
            ("com", vec!["https://com"], RP_ID),
            ("example.com", vec!["example.com"], ORIGINS),
            ("example.com", vec![], ORIGINS),
            ("Example.com", vec!["https://example.com"], RP_ID),
            ("https://example.com", vec!["https://example.com"], RP_ID),
            ("192.168.0.1", vec!["https://192.168.0.1"], RP_ID),
            ("example.com:443", vec!["https://example.com"], RP_ID),
            ("-example.com", vec!["https://example.com"], RP_ID),
        ] {
            let error = WebAuthnConfig::builder(id, origins(&list))
                .build()
                .expect_err("refused");
            assert_eq!(error.fields, [field], "{id} {list:?}");
        }
        let name = WebAuthnConfig::builder("example.com", origins(&["https://example.com"]))
            .name("a\u{7}b")
            .build()
            .expect_err("control character");
        assert_eq!(name.fields, [RP_NAME]);
    }
}

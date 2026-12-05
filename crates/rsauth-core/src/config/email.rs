//! `EmailConfig`: the settings of email sign-in (a code and a link mailed to the address), read
//! from the `AUTH_EMAIL_*` variables only while `email` is in `AUTH_METHODS`.

use std::fmt;
use std::str::FromStr;

use chrono::TimeDelta;

use crate::config::oidc::url;
use crate::config::{ConfigError, Reader};

pub(crate) const LINK_URL: &str = "AUTH_EMAIL_LINK_URL";
pub(crate) const PRODUCT_NAME: &str = "AUTH_EMAIL_PRODUCT_NAME";
pub(crate) const NEW_ACCOUNTS: &str = "AUTH_EMAIL_NEW_ACCOUNTS";
pub(crate) const TTL_MINUTES: &str = "AUTH_EMAIL_TTL_MINUTES";
pub(crate) const PER_HOUR: &str = "AUTH_EMAIL_PER_HOUR";
pub(crate) const IP_PER_HOUR: &str = "AUTH_EMAIL_IP_PER_HOUR";
/// Builder-only: wrong codes a challenge takes before it ends.
pub(crate) const MAX_ATTEMPTS: &str = "email.max_attempts";

const DEFAULT_TTL_MINUTES: u32 = 15;
const MAX_TTL_MINUTES: u32 = 60;
const DEFAULT_PER_HOUR: u32 = 5;
const MAX_PER_HOUR: u32 = 100;
const DEFAULT_IP_PER_HOUR: u32 = 30;
const DEFAULT_MAX_ATTEMPTS: u32 = 5;
const MAX_ATTEMPTS_LIMIT: u32 = 10;
const MAX_URL_CHARS: usize = 512;
const MAX_NAME_CHARS: usize = 64;

/// What the first email sign-in of an address without an account does.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum EmailAccounts {
    /// No account is created and no mail goes to addresses without one (`off`, the default),
    /// like closed password registration.
    #[default]
    Off,
    /// A pending account is created on the first redemption (`pending`), like a first provider
    /// sign-in: the guard refuses it until the application or an administrator approves it.
    Pending,
    /// An active account is created on the first redemption (`open`, also read from `active`),
    /// like open password registration.
    Open,
}

impl EmailAccounts {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Pending => "pending",
            Self::Open => "open",
        }
    }
}

impl fmt::Display for EmailAccounts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for EmailAccounts {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "pending" => Ok(Self::Pending),
            "open" | "active" => Ok(Self::Open),
            _ => Err(ConfigError {
                fields: vec![NEW_ACCOUNTS],
            }),
        }
    }
}

/// Settings of email sign-in: where the link points, what the mail calls the product, and the
/// limits of each challenge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmailConfig {
    link_url: String,
    product: Option<String>,
    new_accounts: EmailAccounts,
    ttl: TimeDelta,
    per_hour: u32,
    ip_per_hour: u32,
    max_attempts: u32,
}

impl EmailConfig {
    /// Starts from the defaults with the application page the link opens (`link_url`, for
    /// example `https://app.example/auth/email`). The page shows a button that POSTs the token
    /// to `/auth/email/verify`; RsAuth appends `token=<token>` as a query parameter.
    pub fn builder(link_url: impl Into<String>) -> EmailBuilder {
        EmailBuilder {
            config: Self {
                link_url: link_url.into(),
                product: None,
                new_accounts: EmailAccounts::default(),
                ttl: TimeDelta::minutes(DEFAULT_TTL_MINUTES.into()),
                per_hour: DEFAULT_PER_HOUR,
                ip_per_hour: DEFAULT_IP_PER_HOUR,
                max_attempts: DEFAULT_MAX_ATTEMPTS,
            },
        }
    }

    /// The page the link opens, before the token is appended (`AUTH_EMAIL_LINK_URL`).
    pub fn link_url(&self) -> &str {
        &self.link_url
    }

    /// The link for `token`: the page with `token=<token>` appended as a query parameter.
    pub fn link(&self, token: &str) -> String {
        let separator = if self.link_url.contains('?') {
            '&'
        } else {
            '?'
        };
        format!("{}{separator}token={token}", self.link_url)
    }

    /// The product name the mail mentions (`AUTH_EMAIL_PRODUCT_NAME`); `None` (the default)
    /// leaves it out.
    pub fn product(&self) -> Option<&str> {
        self.product.as_deref()
    }

    /// What the first sign-in of an address without an account does. Default
    /// [`EmailAccounts::Off`].
    pub fn new_accounts(&self) -> EmailAccounts {
        self.new_accounts
    }

    /// How long a code and its link work. Default 15 minutes.
    pub fn ttl(&self) -> TimeDelta {
        self.ttl
    }

    /// Challenges per address per hour; more are not created (and not mailed). Default 5.
    pub fn per_hour(&self) -> u32 {
        self.per_hour
    }

    /// Starts per client IP per hour. Default 30.
    pub fn ip_per_hour(&self) -> u32 {
        self.ip_per_hour
    }

    /// Wrong codes a challenge takes before it ends (its link with it). Default 5.
    pub fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Reads the `AUTH_EMAIL_*` variables; `None` when any is invalid (each is reported to
    /// `reader`).
    pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<Self> {
        let link_url = reader.text(LINK_URL);
        if link_url.is_none() {
            reader.reject(LINK_URL);
        }
        let product = reader.text(PRODUCT_NAME);
        let new_accounts = reader.choice(NEW_ACCOUNTS, EmailAccounts::default());
        let ttl = reader.number(TTL_MINUTES, DEFAULT_TTL_MINUTES, MAX_TTL_MINUTES);
        let per_hour = reader.number(PER_HOUR, DEFAULT_PER_HOUR, MAX_PER_HOUR);
        let ip_per_hour = reader.number(IP_PER_HOUR, DEFAULT_IP_PER_HOUR, u32::MAX);
        let mut builder = Self::builder(link_url?)
            .new_accounts(new_accounts)
            .ttl(TimeDelta::minutes(ttl.into()))
            .per_hour(per_hour)
            .ip_per_hour(ip_per_hour);
        if let Some(product) = product {
            builder = builder.product(product);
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

/// Builds an [`EmailConfig`]; [`EmailBuilder::build`] validates it, and its errors name the
/// matching `AUTH_EMAIL_*` variables.
#[derive(Clone, Debug)]
pub struct EmailBuilder {
    config: EmailConfig,
}

impl EmailBuilder {
    /// The product name the mail mentions, 1 to 64 characters without control characters.
    #[must_use]
    pub fn product(mut self, product: impl Into<String>) -> Self {
        self.config.product = Some(product.into().trim().to_owned());
        self
    }

    #[must_use]
    pub fn new_accounts(mut self, new_accounts: EmailAccounts) -> Self {
        self.config.new_accounts = new_accounts;
        self
    }

    /// How long a code and its link work: 1 to 60 minutes.
    #[must_use]
    pub fn ttl(mut self, ttl: TimeDelta) -> Self {
        self.config.ttl = ttl;
        self
    }

    /// Challenges per address per hour: 1 to 100.
    #[must_use]
    pub fn per_hour(mut self, limit: u32) -> Self {
        self.config.per_hour = limit;
        self
    }

    /// Starts per client IP per hour: at least 1.
    #[must_use]
    pub fn ip_per_hour(mut self, limit: u32) -> Self {
        self.config.ip_per_hour = limit;
        self
    }

    /// Wrong codes a challenge takes: 1 to 10.
    #[must_use]
    pub fn max_attempts(mut self, attempts: u32) -> Self {
        self.config.max_attempts = attempts;
        self
    }

    pub fn build(self) -> Result<EmailConfig, ConfigError> {
        let config = self.config;
        let checks = [
            (LINK_URL, link_url(&config.link_url)),
            (
                PRODUCT_NAME,
                config.product.as_deref().is_none_or(|name| {
                    !name.is_empty()
                        && name.chars().count() <= MAX_NAME_CHARS
                        && !name.chars().any(char::is_control)
                }),
            ),
            (
                TTL_MINUTES,
                config.ttl >= TimeDelta::minutes(1)
                    && config.ttl <= TimeDelta::minutes(MAX_TTL_MINUTES.into()),
            ),
            (PER_HOUR, (1..=MAX_PER_HOUR).contains(&config.per_hour)),
            (IP_PER_HOUR, config.ip_per_hour >= 1),
            (
                MAX_ATTEMPTS,
                (1..=MAX_ATTEMPTS_LIMIT).contains(&config.max_attempts),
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

/// Whether `value` is a page a link may point at: `https://` with a host (or `http://` to the
/// loopback host, for development), an optional query, no fragment, no user info, at most 512
/// characters.
fn link_url(value: &str) -> bool {
    let (base, query) = value.split_once('?').unwrap_or((value, ""));
    value.chars().count() <= MAX_URL_CHARS
        && !value.contains('#')
        && url(base)
        && !query
            .chars()
            .any(|char| char.is_whitespace() || char.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_links_with_a_token_parameter() {
        let config = EmailConfig::builder("https://app.example/auth/email")
            .build()
            .expect("valid");
        assert_eq!(
            config.link("abc"),
            "https://app.example/auth/email?token=abc"
        );
        let config = EmailConfig::builder("https://app.example/auth?step=email")
            .build()
            .expect("valid");
        assert_eq!(
            config.link("abc"),
            "https://app.example/auth?step=email&token=abc"
        );
    }

    #[test]
    fn rejects_unsafe_link_urls() {
        for value in [
            "",
            "app.example/auth",
            "http://app.example/auth",
            "https://app.example/auth#token",
            "https://user@app.example/auth",
            "javascript:alert(1)",
            "https://app.example/a b",
            "https:///auth",
        ] {
            let error = EmailConfig::builder(value).build().expect_err(value);
            assert_eq!(error.fields, [LINK_URL], "{value}");
        }
        assert!(
            EmailConfig::builder("http://localhost:4000/auth/email")
                .build()
                .is_ok()
        );
    }

    #[test]
    fn validates_limits_and_names() {
        let error = EmailConfig::builder("https://app.example/auth/email")
            .product("")
            .ttl(TimeDelta::minutes(61))
            .per_hour(0)
            .ip_per_hour(0)
            .max_attempts(11)
            .build()
            .expect_err("invalid");
        assert_eq!(
            error.fields,
            [
                PRODUCT_NAME,
                TTL_MINUTES,
                PER_HOUR,
                IP_PER_HOUR,
                MAX_ATTEMPTS
            ]
        );
    }

    #[test]
    fn reads_new_account_modes() {
        assert_eq!(
            "off".parse::<EmailAccounts>().ok(),
            Some(EmailAccounts::Off)
        );
        assert_eq!(
            "Pending".parse::<EmailAccounts>().ok(),
            Some(EmailAccounts::Pending)
        );
        assert_eq!(
            "open".parse::<EmailAccounts>().ok(),
            Some(EmailAccounts::Open)
        );
        assert_eq!(
            "active".parse::<EmailAccounts>().ok(),
            Some(EmailAccounts::Open)
        );
        assert!("closed".parse::<EmailAccounts>().is_err());
    }
}

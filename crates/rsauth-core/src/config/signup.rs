//! Settings of self-signup with administrator approval (ADR-014): where the approval link
//! points, who is told about a request, how long its links work, whether the link alone decides,
//! and how many notifications may go out.

use chrono::TimeDelta;

use crate::config::email::{PRODUCT, link_url};
use crate::config::{ConfigError, Reader};
use crate::values::Email;

pub(crate) const LINK_URL: &str = "AUTH_SIGNUP_LINK_URL";
pub(crate) const NOTIFY: &str = "AUTH_SIGNUP_NOTIFY";
pub(crate) const TTL_DAYS: &str = "AUTH_SIGNUP_TTL_DAYS";
pub(crate) const TOKEN_ONLY: &str = "AUTH_SIGNUP_TOKEN_ONLY";
pub(crate) const PER_HOUR: &str = "AUTH_SIGNUP_PER_HOUR";
pub(crate) const IP_PER_HOUR: &str = "AUTH_SIGNUP_IP_PER_HOUR";

const DEFAULT_TTL_DAYS: u32 = 7;
const MAX_TTL_DAYS: u32 = 30;
const DEFAULT_PER_HOUR: u32 = 20;
const DEFAULT_IP_PER_HOUR: u32 = 3;
const MAX_NOTIFY: usize = 20;
const MAX_NAME_CHARS: usize = 64;

/// Settings of self-signup with administrator approval. On while `AUTH_SIGNUP_LINK_URL` is set
/// and the application gives RsAuth a `Mailer`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignupConfig {
    link_url: String,
    notify: Vec<Email>,
    product: Option<String>,
    ttl: TimeDelta,
    token_only: bool,
    per_hour: u32,
    ip_per_hour: u32,
}

impl SignupConfig {
    /// Starts from the defaults with the application page the approval links open (`link_url`,
    /// for example `https://app.example/admin/signup`). The page shows the request and POSTs the
    /// token only when the administrator presses a button; RsAuth appends `#token=<token>` as a
    /// fragment, so the token stays out of server logs and `Referer`.
    pub fn builder(link_url: impl Into<String>) -> SignupBuilder {
        SignupBuilder {
            config: Self {
                link_url: link_url.into(),
                notify: Vec::new(),
                product: None,
                ttl: TimeDelta::days(DEFAULT_TTL_DAYS.into()),
                token_only: false,
                per_hour: DEFAULT_PER_HOUR,
                ip_per_hour: DEFAULT_IP_PER_HOUR,
            },
        }
    }

    /// The page the approval links open, before the token is appended (`AUTH_SIGNUP_LINK_URL`).
    pub fn link_url(&self) -> &str {
        &self.link_url
    }

    /// The link for `token`: the page with `#token=<token>` appended as a fragment.
    pub fn link(&self, token: &str) -> String {
        format!("{}#token={token}", self.link_url)
    }

    /// Who gets the approval mail (`AUTH_SIGNUP_NOTIFY`). Empty (the default) means every active
    /// administrator with a verified email address.
    pub fn notify(&self) -> &[Email] {
        &self.notify
    }

    /// What the mails call the product (`AUTH_PRODUCT_NAME`).
    pub fn product(&self) -> Option<&str> {
        self.product.as_deref()
    }

    /// How long the approval links work (`AUTH_SIGNUP_TTL_DAYS`). Default 7 days.
    pub fn ttl(&self) -> TimeDelta {
        self.ttl
    }

    /// Whether the link alone decides (`AUTH_SIGNUP_TOKEN_ONLY`). Default `false`: the decision
    /// also needs a signed-in administrator, so access to the administrator's mailbox alone does
    /// not let anyone in.
    pub fn token_only(&self) -> bool {
        self.token_only
    }

    /// How many approval mails go out per hour in all (`AUTH_SIGNUP_PER_HOUR`). Default 20.
    pub fn per_hour(&self) -> u32 {
        self.per_hour
    }

    /// How many requests a client IP may send per hour (`AUTH_SIGNUP_IP_PER_HOUR`). Default 3.
    pub fn ip_per_hour(&self) -> u32 {
        self.ip_per_hour
    }

    /// Reads the `AUTH_SIGNUP_*` variables while `AUTH_SIGNUP_LINK_URL` is set; `None` without it
    /// (self-signup notifications off) and when a value is invalid (named in the reader).
    pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<Self> {
        let link_url = reader.text(LINK_URL)?;
        let notify = reader.list::<Email>(NOTIFY);
        let product = reader.text(PRODUCT);
        let ttl = reader.number(TTL_DAYS, DEFAULT_TTL_DAYS, MAX_TTL_DAYS);
        let token_only = reader.flag(TOKEN_ONLY, false);
        let per_hour = reader.number(PER_HOUR, DEFAULT_PER_HOUR, u32::MAX);
        let ip_per_hour = reader.number(IP_PER_HOUR, DEFAULT_IP_PER_HOUR, u32::MAX);
        let mut builder = Self::builder(link_url)
            .notify(notify)
            .ttl(TimeDelta::days(ttl.into()))
            .token_only(token_only)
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

/// Builds a [`SignupConfig`]; [`SignupBuilder::build`] validates it, and its errors name the
/// matching `AUTH_SIGNUP_*` variables.
#[derive(Clone, Debug)]
pub struct SignupBuilder {
    config: SignupConfig,
}

impl SignupBuilder {
    /// The addresses that get the approval mail instead of the administrators, at most 20.
    #[must_use]
    pub fn notify(mut self, notify: Vec<Email>) -> Self {
        self.config.notify = notify;
        self
    }

    /// The product name the mails mention, 1 to 64 characters without control characters.
    #[must_use]
    pub fn product(mut self, product: impl Into<String>) -> Self {
        self.config.product = Some(product.into());
        self
    }

    /// How long the approval links work, 1 to 30 days.
    #[must_use]
    pub fn ttl(mut self, ttl: TimeDelta) -> Self {
        self.config.ttl = ttl;
        self
    }

    /// Lets the link alone decide, without a signed-in administrator.
    #[must_use]
    pub fn token_only(mut self, token_only: bool) -> Self {
        self.config.token_only = token_only;
        self
    }

    /// Approval mails per hour in all, at least 1.
    #[must_use]
    pub fn per_hour(mut self, per_hour: u32) -> Self {
        self.config.per_hour = per_hour;
        self
    }

    /// Requests per client IP and hour, at least 1.
    #[must_use]
    pub fn ip_per_hour(mut self, ip_per_hour: u32) -> Self {
        self.config.ip_per_hour = ip_per_hour;
        self
    }

    pub fn build(self) -> Result<SignupConfig, ConfigError> {
        let config = self.config;
        let checks = [
            (LINK_URL, link_url(&config.link_url)),
            (NOTIFY, config.notify.len() <= MAX_NOTIFY),
            (
                PRODUCT,
                config.product.as_deref().is_none_or(|name| {
                    !name.is_empty()
                        && name.chars().count() <= MAX_NAME_CHARS
                        && !name.chars().any(char::is_control)
                }),
            ),
            (
                TTL_DAYS,
                config.ttl >= TimeDelta::days(1)
                    && config.ttl <= TimeDelta::days(MAX_TTL_DAYS.into()),
            ),
            (PER_HOUR, config.per_hour >= 1),
            (IP_PER_HOUR, config.ip_per_hour >= 1),
        ];
        let fields: Vec<&'static str> = checks
            .into_iter()
            .filter_map(|(field, ok)| (!ok).then_some(field))
            .collect();
        if fields.is_empty() {
            Ok(config)
        } else {
            Err(ConfigError { fields })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_links_with_a_token_fragment() {
        let config = SignupConfig::builder("https://app.example/admin/signup")
            .build()
            .expect("valid");
        assert_eq!(
            config.link("abc"),
            "https://app.example/admin/signup#token=abc"
        );
        assert_eq!(config.ttl(), TimeDelta::days(7));
        assert!(!config.token_only());
        assert!(config.notify().is_empty());
    }

    #[test]
    fn refuses_invalid_settings() {
        let error = SignupConfig::builder("not a url#x")
            .ttl(TimeDelta::days(31))
            .per_hour(0)
            .product("")
            .build()
            .expect_err("invalid");
        assert_eq!(error.fields, [LINK_URL, PRODUCT, TTL_DAYS, PER_HOUR]);
    }
}

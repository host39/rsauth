//! `SmtpConfig`: where and how the built-in mailer sends, built with [`SmtpConfig::builder`] (or
//! [`SmtpConfig::log`] for development) or parsed from the `AUTH_SMTP_*` variables with
//! [`SmtpConfig::parse`]. The URL carries the password, so `Debug` never prints it.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, Hash};
use std::time::Duration;

use lettre::message::Mailbox;
use lettre::{AsyncSmtpTransport, Tokio1Executor};
use rsauth_core::ConfigError;

pub(crate) const URL: &str = "AUTH_SMTP_URL";
pub(crate) const FROM: &str = "AUTH_SMTP_FROM";
pub(crate) const REPLY_TO: &str = "AUTH_SMTP_REPLY_TO";
pub(crate) const TIMEOUT_SECONDS: &str = "AUTH_SMTP_TIMEOUT_SECONDS";
pub(crate) const CHECK: &str = "AUTH_SMTP_CHECK";
pub(crate) const ALLOW_PLAIN: &str = "AUTH_SMTP_ALLOW_PLAIN";
pub(crate) const LOG: &str = "AUTH_SMTP_LOG";

/// The order errors list variables in.
const ORDER: [&str; 7] = [
    URL,
    FROM,
    REPLY_TO,
    TIMEOUT_SECONDS,
    CHECK,
    ALLOW_PLAIN,
    LOG,
];

const DEFAULT_TIMEOUT_SECONDS: u64 = 10;
const MAX_TIMEOUT_SECONDS: u64 = 120;
/// Longest URL accepted.
const MAX_URL_CHARS: usize = 2048;

/// How the mailer delivers.
#[derive(Clone, Eq, PartialEq)]
pub(crate) enum Delivery {
    /// Through the SMTP server of the URL.
    Smtp {
        url: String,
        timeout: Duration,
        check: bool,
        allow_plain: bool,
    },
    /// **Development only.** Logs each mail's recipient, purpose, and subject instead of
    /// sending it; never its code or link.
    Log,
}

/// Settings of the SMTP mailer. `Debug` never prints the URL (it holds the password).
#[derive(Clone, Eq, PartialEq)]
pub struct SmtpConfig {
    pub(crate) delivery: Delivery,
    pub(crate) from: String,
    pub(crate) reply_to: Option<String>,
}

impl SmtpConfig {
    /// Starts from the defaults with the server (`AUTH_SMTP_URL`) and the sender
    /// (`AUTH_SMTP_FROM`, for example `My App <no-reply@example.com>`).
    ///
    /// The URL is `smtps://user:password@mail.example.com` (TLS from the first byte, port 465 by
    /// default) or `smtp://user:password@mail.example.com:587?tls=required` (STARTTLS, refused
    /// when the server does not offer it). Percent-encode reserved characters of the user and
    /// password (`#` as `%23`). A plain `smtp://` URL, or `tls=opportunistic`, sends in the clear
    /// and is refused unless [`SmtpBuilder::allow_plain`] is set, for a local mail catcher.
    pub fn builder(url: impl Into<String>, from: impl Into<String>) -> SmtpBuilder {
        SmtpBuilder {
            url: url.into(),
            from: from.into(),
            reply_to: None,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECONDS),
            check: false,
            allow_plain: false,
        }
    }

    /// **Development only** (`AUTH_SMTP_LOG=true`): a mailer that sends nothing and logs every
    /// mail's recipient, purpose, and subject at `warn` (`rsauth.mail.logged`), never its code or link, so sign-in and
    /// recovery can be tried without a mail server. Whoever reads such logs can sign in as
    /// anyone, so never turn it on where others read the logs.
    pub fn log(from: impl Into<String>) -> Result<Self, ConfigError> {
        let from = from.into();
        if mailbox(&from).is_none() {
            return Err(ConfigError { fields: vec![FROM] });
        }
        Ok(Self {
            delivery: Delivery::Log,
            from,
            reply_to: None,
        })
    }

    /// Reads the `AUTH_SMTP_*` variables from a name to value map (for example
    /// `std::env::vars().collect()`). Blank values count as unset. `Ok(None)` while neither
    /// `AUTH_SMTP_URL` nor `AUTH_SMTP_LOG` is set: the application brings its own mailer, or
    /// none. Every invalid variable is reported in one [`ConfigError`].
    ///
    /// | Variable | Default | Meaning |
    /// | --- | --- | --- |
    /// | `AUTH_SMTP_URL` | none | Server and credentials (see [`SmtpConfig::builder`]) |
    /// | `AUTH_SMTP_FROM` | required | Sender, `Name <address>` or an address |
    /// | `AUTH_SMTP_REPLY_TO` | none | Reply address |
    /// | `AUTH_SMTP_TIMEOUT_SECONDS` | `10` | Connect and command timeout, 1 to 120 |
    /// | `AUTH_SMTP_CHECK` | `false` | Connect once at startup ([`crate::SmtpMailer::check`]) |
    /// | `AUTH_SMTP_ALLOW_PLAIN` | `false` | Accept a URL without TLS (a local mail catcher) |
    /// | `AUTH_SMTP_LOG` | `false` | Development: log mails instead of sending; no URL then |
    pub fn parse<K, V, S>(env: &HashMap<K, V, S>) -> Result<Option<Self>, ConfigError>
    where
        K: Borrow<str> + Eq + Hash,
        V: AsRef<str>,
        S: BuildHasher,
    {
        let get = |name: &str| {
            env.get(name)
                .map(|value| value.as_ref().trim())
                .filter(|value| !value.is_empty())
        };
        let mut invalid = Vec::new();
        let log = flag(get(LOG), LOG, &mut invalid);
        let check = flag(get(CHECK), CHECK, &mut invalid);
        let allow_plain = flag(get(ALLOW_PLAIN), ALLOW_PLAIN, &mut invalid);
        let url = get(URL);
        if url.is_none() && !log {
            return if invalid.is_empty() {
                Ok(None)
            } else {
                Err(sorted(invalid))
            };
        }
        if url.is_some() && log {
            invalid.push(LOG);
        }
        let from = get(FROM).unwrap_or_default();
        let timeout = match get(TIMEOUT_SECONDS) {
            None => DEFAULT_TIMEOUT_SECONDS,
            Some(value) => value.parse::<u64>().unwrap_or_else(|_| {
                invalid.push(TIMEOUT_SECONDS);
                DEFAULT_TIMEOUT_SECONDS
            }),
        };
        let built = match url {
            Some(url) => {
                let mut builder = Self::builder(url, from)
                    .timeout(Duration::from_secs(timeout))
                    .check(check)
                    .allow_plain(allow_plain);
                if let Some(reply_to) = get(REPLY_TO) {
                    builder = builder.reply_to(reply_to);
                }
                builder.build()
            }
            None => Self::log(from).and_then(|config| match get(REPLY_TO) {
                Some(reply_to) if mailbox(reply_to).is_some() => Ok(Self {
                    reply_to: Some(reply_to.to_owned()),
                    ..config
                }),
                Some(_) => Err(ConfigError {
                    fields: vec![REPLY_TO],
                }),
                None => Ok(config),
            }),
        };
        match built {
            Ok(config) if invalid.is_empty() => Ok(Some(config)),
            Ok(_) => Err(sorted(invalid)),
            Err(error) => {
                for field in error.fields {
                    if !invalid.contains(&field) {
                        invalid.push(field);
                    }
                }
                Err(sorted(invalid))
            }
        }
    }

    /// Whether the mailer only logs ([`SmtpConfig::log`]).
    pub fn logs(&self) -> bool {
        self.delivery == Delivery::Log
    }

    /// The sender.
    pub fn from(&self) -> &str {
        &self.from
    }

    /// The reply address, if one is set.
    pub fn reply_to(&self) -> Option<&str> {
        self.reply_to.as_deref()
    }

    /// Whether [`crate::SmtpMailer::start`] connects once before it returns
    /// (`AUTH_SMTP_CHECK`).
    pub fn checks(&self) -> bool {
        matches!(self.delivery, Delivery::Smtp { check: true, .. })
    }
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("SmtpConfig");
        match &self.delivery {
            Delivery::Smtp {
                url,
                timeout,
                check,
                allow_plain,
            } => debug
                .field("server", &Redacted(url))
                .field("timeout", timeout)
                .field("check", check)
                .field("allow_plain", allow_plain),
            Delivery::Log => debug.field("log", &true),
        };
        debug
            .field("from", &self.from)
            .field("reply_to", &self.reply_to)
            .finish()
    }
}

/// Prints the scheme and host of an SMTP URL, never its user or password.
struct Redacted<'a>(&'a str);

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scheme, rest) = self.0.split_once("://").unwrap_or(("?", self.0));
        let host = rest
            .rsplit_once('@')
            .map_or(rest, |(_, host)| host)
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        write!(formatter, "\"{scheme}://***@{host}\"")
    }
}

/// Builds an [`SmtpConfig`]; [`SmtpBuilder::build`] validates it, and its errors name the
/// matching `AUTH_SMTP_*` variables.
#[derive(Clone)]
pub struct SmtpBuilder {
    url: String,
    from: String,
    reply_to: Option<String>,
    timeout: Duration,
    check: bool,
    allow_plain: bool,
}

impl fmt::Debug for SmtpBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SmtpBuilder")
            .field("server", &Redacted(&self.url))
            .field("from", &self.from)
            .finish_non_exhaustive()
    }
}

impl SmtpBuilder {
    /// The reply address (`AUTH_SMTP_REPLY_TO`).
    #[must_use]
    pub fn reply_to(mut self, reply_to: impl Into<String>) -> Self {
        self.reply_to = Some(reply_to.into());
        self
    }

    /// The connect and command timeout: 1 to 120 seconds. Default 10.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Connect once in [`crate::SmtpMailer::start`], so a wrong host or wrong credentials stop
    /// the application at startup (`AUTH_SMTP_CHECK`).
    #[must_use]
    pub fn check(mut self, check: bool) -> Self {
        self.check = check;
        self
    }

    /// Accept a URL that sends in the clear (`smtp://` without `tls=required`, or
    /// `tls=opportunistic`), for a mail catcher on the local host (`AUTH_SMTP_ALLOW_PLAIN`).
    /// Credentials and codes then cross the network unencrypted.
    #[must_use]
    pub fn allow_plain(mut self, allow_plain: bool) -> Self {
        self.allow_plain = allow_plain;
        self
    }

    pub fn build(self) -> Result<SmtpConfig, ConfigError> {
        let seconds = self.timeout.as_secs();
        let checks = [
            (URL, url(&self.url, self.allow_plain)),
            (FROM, mailbox(&self.from).is_some()),
            (
                REPLY_TO,
                self.reply_to
                    .as_deref()
                    .is_none_or(|reply_to| mailbox(reply_to).is_some()),
            ),
            (
                TIMEOUT_SECONDS,
                (1..=MAX_TIMEOUT_SECONDS).contains(&seconds) && self.timeout.subsec_nanos() == 0,
            ),
        ];
        let fields: Vec<&'static str> = checks
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(field, _)| field)
            .collect();
        if !fields.is_empty() {
            return Err(ConfigError { fields });
        }
        Ok(SmtpConfig {
            delivery: Delivery::Smtp {
                url: self.url,
                timeout: self.timeout,
                check: self.check,
                allow_plain: self.allow_plain,
            },
            from: self.from,
            reply_to: self.reply_to,
        })
    }
}

/// `value` as a mailbox (`Name <address>` or an address), if it is one.
pub(crate) fn mailbox(value: &str) -> Option<Mailbox> {
    value.parse().ok()
}

/// Whether `value` is an SMTP URL the mailer accepts: `smtps://`, or `smtp://` with
/// `tls=required`; a URL that sends in the clear only with `allow_plain`. Its host, port,
/// credentials, and parameters must also be what lettre reads.
fn url(value: &str, allow_plain: bool) -> bool {
    if value.chars().count() > MAX_URL_CHARS
        || value
            .chars()
            .any(|char| char.is_whitespace() || char.is_control())
    {
        return false;
    }
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    let tls = rest
        .split_once('?')
        .map(|(_, query)| query)
        .and_then(|query| query.strip_prefix("tls="));
    let encrypted = match (scheme, tls) {
        ("smtps", None) => true,
        ("smtp", Some("required")) => true,
        ("smtp", None | Some("opportunistic")) => false,
        _ => return false,
    };
    (encrypted || allow_plain) && AsyncSmtpTransport::<Tokio1Executor>::from_url(value).is_ok()
}

/// A boolean variable (`true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off`, in any letter case);
/// unset is `false`, anything else is reported to `invalid`.
fn flag(value: Option<&str>, name: &'static str, invalid: &mut Vec<&'static str>) -> bool {
    match value.map(str::to_ascii_lowercase).as_deref() {
        None | Some("false" | "0" | "no" | "off") => false,
        Some("true" | "1" | "yes" | "on") => true,
        Some(_) => {
            invalid.push(name);
            false
        }
    }
}

/// Every invalid variable, in the documented order.
fn sorted(mut fields: Vec<&'static str>) -> ConfigError {
    fields.sort_by_key(|field| ORDER.iter().position(|name| name == field));
    fields.dedup();
    ConfigError { fields }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn fields(pairs: &[(&str, &str)]) -> Vec<&'static str> {
        SmtpConfig::parse(&env(pairs)).expect_err("invalid").fields
    }

    const FROM_VALUE: &str = "My App <no-reply@example.com>";

    #[test]
    fn nothing_without_a_url_or_the_log_flag() {
        assert_eq!(SmtpConfig::parse(&env(&[])).expect("valid"), None);
        assert_eq!(
            SmtpConfig::parse(&env(&[(FROM, FROM_VALUE)])).expect("valid"),
            None
        );
        assert_eq!(fields(&[(CHECK, "maybe")]), [CHECK]);
    }

    #[test]
    fn reads_every_variable() {
        let config = SmtpConfig::parse(&env(&[
            (URL, "smtps://user:secret-password@mail.example.com"),
            (FROM, FROM_VALUE),
            (REPLY_TO, "help@example.com"),
            (TIMEOUT_SECONDS, "30"),
            (CHECK, "true"),
        ]))
        .expect("valid")
        .expect("configured");
        assert_eq!(config.from(), FROM_VALUE);
        assert_eq!(config.reply_to(), Some("help@example.com"));
        assert!(config.checks());
        assert!(!config.logs());
        let Delivery::Smtp { timeout, .. } = &config.delivery else {
            panic!("smtp");
        };
        assert_eq!(*timeout, Duration::from_secs(30));
        let debug = format!("{config:?}");
        assert!(
            !debug.contains("secret") && !debug.contains("user"),
            "{debug}"
        );
        assert!(debug.contains("smtps://***@mail.example.com"), "{debug}");
    }

    #[test]
    fn accepts_tls_and_starttls_and_plain_only_when_allowed() {
        for url in [
            "smtps://mail.example.com",
            "smtps://user:p%23ss@mail.example.com:2465",
            "smtp://user:pass@mail.example.com:587?tls=required",
        ] {
            assert!(
                SmtpConfig::builder(url, FROM_VALUE).build().is_ok(),
                "{url}"
            );
        }
        for url in [
            "smtp://mail.example.com",
            "smtp://localhost:1025",
            "smtp://mail.example.com:587?tls=opportunistic",
        ] {
            let error = SmtpConfig::builder(url, FROM_VALUE).build().expect_err(url);
            assert_eq!(error.fields, [URL], "{url}");
            assert!(
                SmtpConfig::builder(url, FROM_VALUE)
                    .allow_plain(true)
                    .build()
                    .is_ok(),
                "{url}"
            );
        }
        for url in [
            "",
            "mail.example.com",
            "https://mail.example.com",
            "smtp://mail.example.com?tls=sometimes",
            "smtps://mail.example.com?other=1",
            "smtps://user:pa ss@mail.example.com",
            "smtps://user:pa#ss@mail.example.com",
        ] {
            let error = SmtpConfig::builder(url, FROM_VALUE)
                .allow_plain(true)
                .build()
                .expect_err(url);
            assert_eq!(error.fields, [URL], "{url}");
        }
    }

    #[test]
    fn names_every_bad_variable_at_once() {
        assert_eq!(
            fields(&[
                (URL, "smtp://user:secret@mail.example.com"),
                (FROM, "not an address"),
                (REPLY_TO, "nope"),
                (TIMEOUT_SECONDS, "0"),
                (ALLOW_PLAIN, "perhaps"),
            ]),
            [URL, FROM, REPLY_TO, TIMEOUT_SECONDS, ALLOW_PLAIN]
        );
        assert_eq!(
            fields(&[(URL, "smtps://mail.example.com"), (TIMEOUT_SECONDS, "121")]),
            [FROM, TIMEOUT_SECONDS]
        );
        assert_eq!(
            fields(&[
                (URL, "smtps://mail.example.com"),
                (FROM, FROM_VALUE),
                (LOG, "true"),
            ]),
            [LOG]
        );
    }

    #[test]
    fn errors_never_quote_the_url() {
        let error = SmtpConfig::parse(&env(&[(URL, "ftp://user:hunter2-secret@x"), (FROM, "x")]))
            .expect_err("invalid");
        assert!(!error.to_string().contains("hunter2"), "{error}");
    }

    #[test]
    fn the_log_mode_needs_only_a_sender() {
        let config = SmtpConfig::parse(&env(&[(LOG, "true"), (FROM, FROM_VALUE)]))
            .expect("valid")
            .expect("configured");
        assert!(config.logs());
        assert!(!config.checks());
        assert_eq!(fields(&[(LOG, "true")]), [FROM]);
        assert!(SmtpConfig::log("nope").is_err());
    }
}

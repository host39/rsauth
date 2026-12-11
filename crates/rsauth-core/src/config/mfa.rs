//! `MfaConfig`: the settings of two-factor authentication (ADR-008), read from the `AUTH_MFA_*`
//! variables only while `AUTH_MFA` is `true`.

use std::fmt;

use chrono::TimeDelta;

use crate::config::webauthn::WEBAUTHN;
use crate::config::{ConfigError, Reader, WebAuthnConfig};
use crate::values::{AuthMethod, Role, base64};

pub(crate) const MFA: &str = "AUTH_MFA";
pub(crate) const KEY: &str = "AUTH_MFA_KEY";
pub(crate) const KEY_PREVIOUS: &str = "AUTH_MFA_KEY_PREVIOUS";
pub(crate) const ISSUER: &str = "AUTH_MFA_ISSUER";
pub(crate) const REQUIRED_ROLES: &str = "AUTH_MFA_REQUIRED_ROLES";
pub(crate) const CHALLENGE_MINUTES: &str = "AUTH_MFA_CHALLENGE_MINUTES";
pub(crate) const TOTP_SKEW: &str = "AUTH_MFA_TOTP_SKEW";
pub(crate) const MAX_FAILURES: &str = "AUTH_MFA_MAX_FAILURES";
pub(crate) const LOCK_MINUTES: &str = "AUTH_MFA_LOCK_MINUTES";
pub(crate) const ADMIN_RESET: &str = "AUTH_MFA_ADMIN_RESET";

/// The issuer authenticator apps show unless `AUTH_MFA_ISSUER` names another.
pub const DEFAULT_ISSUER: &str = "RsAuth";
const DEFAULT_CHALLENGE_MINUTES: u32 = 5;
const MAX_CHALLENGE_MINUTES: u32 = 30;
const DEFAULT_SKEW: u32 = 1;
/// More steps either side would accept a code minutes old and make guessing easier.
const MAX_SKEW: u32 = 2;
const DEFAULT_MAX_FAILURES: u32 = 5;
/// Fewer would lock people out over typos; more would give guesses too many tries.
const MIN_FAILURES: u32 = 3;
const MAX_FAILURES_LIMIT: u32 = 10;
const DEFAULT_LOCK_MINUTES: u32 = 15;
/// A shorter first lock lets guesses through too fast.
const MIN_LOCK_MINUTES: u32 = 5;
const MAX_LOCK_MINUTES: u32 = 1440;
const MAX_ISSUER_CHARS: usize = 64;
/// Bytes of an MFA key.
pub const KEY_BYTES: usize = 32;

/// A 32-byte server key. Redacted in `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Key([u8; KEY_BYTES]);

impl Key {
    /// 32 bytes as base64url, with or without `=` padding.
    fn parse(text: &str) -> Option<Self> {
        let decoded = base64::decode(text.trim_end_matches('='))?;
        <[u8; KEY_BYTES]>::try_from(decoded.as_slice())
            .ok()
            .map(Self)
    }

    pub(crate) fn bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("***")
    }
}

/// Settings of two-factor authentication: the server key, the issuer name authenticator apps
/// show, the roles that must use a second factor, and the limits of the second step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MfaConfig {
    key: Option<Key>,
    previous: Option<Key>,
    /// The key text as given, when it did not decode (reported by `build`).
    invalid_key: bool,
    invalid_previous: bool,
    issuer: String,
    required_roles: Vec<Role>,
    challenge_ttl: TimeDelta,
    skew: u32,
    max_failures: u32,
    lock: TimeDelta,
    /// Security keys and passkeys as a second factor (`AUTH_MFA_WEBAUTHN`), with their relying
    /// party; `None` while they are off.
    webauthn: Option<WebAuthnConfig>,
    /// Whether an administrator may clear another account's factors (`AUTH_MFA_ADMIN_RESET`).
    admin_reset: bool,
}

impl MfaConfig {
    /// Starts from the defaults with the server key (`AUTH_MFA_KEY`): 32 random bytes as
    /// base64url (for example `openssl rand -base64 32 | tr '+/' '-_'`), the same on every
    /// instance and kept out of the database. It encrypts authenticator secrets and keys the
    /// hashes of recovery codes; losing it makes every authenticator unusable.
    pub fn builder(key: impl AsRef<str>) -> MfaBuilder {
        let key = Key::parse(key.as_ref());
        MfaBuilder {
            config: Self {
                invalid_key: key.is_none(),
                key,
                previous: None,
                invalid_previous: false,
                issuer: DEFAULT_ISSUER.to_owned(),
                required_roles: Vec::new(),
                challenge_ttl: TimeDelta::minutes(DEFAULT_CHALLENGE_MINUTES.into()),
                skew: DEFAULT_SKEW,
                max_failures: DEFAULT_MAX_FAILURES,
                lock: TimeDelta::minutes(DEFAULT_LOCK_MINUTES.into()),
                webauthn: None,
                admin_reset: false,
            },
        }
    }

    /// The current key, which new secrets and recovery codes use.
    pub(crate) fn key(&self) -> &Key {
        self.key
            .as_ref()
            .expect("a built MfaConfig always has a valid key")
    }

    /// The keys that open secrets and verify recovery codes: the current one first, then the
    /// previous one (`AUTH_MFA_KEY_PREVIOUS`) during a rotation.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &Key> {
        std::iter::once(self.key()).chain(self.previous.as_ref())
    }

    /// The issuer name authenticator apps show (`AUTH_MFA_ISSUER`). Default `RsAuth`.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The roles that must use a second factor (`AUTH_MFA_REQUIRED_ROLES`). Default none.
    pub fn required_roles(&self) -> &[Role] {
        &self.required_roles
    }

    /// Whether accounts of `role` must use a second factor.
    pub fn requires(&self, role: Role) -> bool {
        self.required_roles.contains(&role)
    }

    /// Whether two-factor authentication covers sign-in with `method`: password and email
    /// sign-in get a second step, and passkey sign-in is one already (`aal2`, ADR-015), so their
    /// sessions manage factors and step up. Microsoft and OpenID Connect sign-in leave it to the
    /// identity provider.
    pub fn covers(&self, method: AuthMethod) -> bool {
        matches!(
            method,
            AuthMethod::Password | AuthMethod::Email | AuthMethod::Passkey
        )
    }

    /// Whether an administrator may clear another account's second factors
    /// (`AUTH_MFA_ADMIN_RESET`, ADR-015). Default `false`: no administrator reset, only
    /// self-serve recovery (recovery codes, password recovery by email).
    pub fn admin_reset(&self) -> bool {
        self.admin_reset
    }

    /// How long a sign-in challenge works (`AUTH_MFA_CHALLENGE_MINUTES`). Default 5 minutes.
    pub fn challenge_ttl(&self) -> TimeDelta {
        self.challenge_ttl
    }

    /// Time steps accepted either side of now (`AUTH_MFA_TOTP_SKEW`). Default 1.
    pub fn skew(&self) -> u32 {
        self.skew
    }

    /// Wrong second factors within the failure window before the second step locks
    /// (`AUTH_MFA_MAX_FAILURES`). Default 5.
    pub fn max_failures(&self) -> u32 {
        self.max_failures
    }

    /// How long the second step stays locked the first time (`AUTH_MFA_LOCK_MINUTES`). Default
    /// 15 minutes; each consecutive lock doubles it ([`MfaConfig::lock_length`]).
    pub fn lock(&self) -> TimeDelta {
        self.lock
    }

    /// The relying party of security keys and passkeys while they are a second factor
    /// (`AUTH_MFA_WEBAUTHN`); `None` while they are off, and then no WebAuthn port is called.
    pub fn webauthn(&self) -> Option<&WebAuthnConfig> {
        self.webauthn.as_ref()
    }

    /// Length of the lock that follows `lockouts` earlier consecutive ones (since the last
    /// correct second factor): [`MfaConfig::lock`], doubled each time, capped at one day.
    pub fn lock_length(&self, lockouts: u32) -> TimeDelta {
        let longest = TimeDelta::minutes(MAX_LOCK_MINUTES.into());
        let factor = 1i32 << lockouts.min(30);
        self.lock
            .checked_mul(factor)
            .map_or(longest, |length| length.min(longest))
    }

    pub(crate) fn parse(reader: &mut Reader<'_>) -> Option<Self> {
        let key = reader.text(KEY);
        if key.is_none() {
            reader.reject(KEY);
        }
        let previous = reader.text(KEY_PREVIOUS);
        let issuer = reader.text(ISSUER);
        let roles = reader.list::<String>(REQUIRED_ROLES);
        let required: Result<Vec<Role>, _> = roles
            .iter()
            .map(|role| role.to_ascii_lowercase().parse())
            .collect();
        let required = required.unwrap_or_else(|_| {
            reader.reject(REQUIRED_ROLES);
            Vec::new()
        });
        let challenge = reader.number(
            CHALLENGE_MINUTES,
            DEFAULT_CHALLENGE_MINUTES,
            MAX_CHALLENGE_MINUTES,
        );
        let skew = reader.count(TOTP_SKEW, DEFAULT_SKEW, MAX_SKEW);
        let failures = reader.number(MAX_FAILURES, DEFAULT_MAX_FAILURES, MAX_FAILURES_LIMIT);
        let lock = reader.number(LOCK_MINUTES, DEFAULT_LOCK_MINUTES, MAX_LOCK_MINUTES);
        let admin_reset = reader.flag(ADMIN_RESET, false);
        // The relying party is read only while security keys are on.
        let webauthn = reader
            .flag(WEBAUTHN, false)
            .then(|| WebAuthnConfig::parse(reader, issuer.as_deref()));
        let mut builder = Self::builder(key?)
            .required_roles(required)
            .challenge_ttl(TimeDelta::minutes(challenge.into()))
            .skew(skew)
            .max_failures(failures)
            .lock(TimeDelta::minutes(lock.into()))
            .admin_reset(admin_reset);
        if let Some(previous) = previous {
            builder = builder.previous_key(previous);
        }
        if let Some(issuer) = issuer {
            builder = builder.issuer(issuer);
        }
        match webauthn {
            Some(Some(webauthn)) => builder = builder.webauthn(webauthn),
            // The relying party is invalid (already reported): the other settings still are
            // checked, so every offending variable is named at once.
            Some(None) => {
                if let Err(error) = builder.build() {
                    for field in error.fields {
                        reader.reject(field);
                    }
                }
                return None;
            }
            None => {}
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

/// Builds an [`MfaConfig`]; [`MfaBuilder::build`] validates it.
#[derive(Clone, Debug)]
pub struct MfaBuilder {
    config: MfaConfig,
}

impl MfaBuilder {
    /// The key before a rotation (`AUTH_MFA_KEY_PREVIOUS`): still opens secrets and verifies
    /// recovery codes, never encrypts new ones. Same format, different from the current key.
    #[must_use]
    pub fn previous_key(mut self, key: impl AsRef<str>) -> Self {
        let key = Key::parse(key.as_ref());
        self.config.invalid_previous = key.is_none();
        self.config.previous = key;
        self
    }

    /// 1 to 64 characters, without `:` or control characters.
    #[must_use]
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.config.issuer = issuer.into().trim().to_owned();
        self
    }

    /// Duplicates are dropped.
    #[must_use]
    pub fn required_roles(mut self, roles: Vec<Role>) -> Self {
        let mut unique = Vec::with_capacity(roles.len());
        for role in roles {
            if !unique.contains(&role) {
                unique.push(role);
            }
        }
        self.config.required_roles = unique;
        self
    }

    /// 1 to 30 minutes.
    #[must_use]
    pub fn challenge_ttl(mut self, ttl: TimeDelta) -> Self {
        self.config.challenge_ttl = ttl;
        self
    }

    /// 0 to 2 steps.
    #[must_use]
    pub fn skew(mut self, steps: u32) -> Self {
        self.config.skew = steps;
        self
    }

    /// 3 to 10.
    #[must_use]
    pub fn max_failures(mut self, failures: u32) -> Self {
        self.config.max_failures = failures;
        self
    }

    /// 5 minutes to 1 day: the first lock; consecutive ones double it up to a day.
    #[must_use]
    pub fn lock(mut self, lock: TimeDelta) -> Self {
        self.config.lock = lock;
        self
    }

    /// Turns on security keys and passkeys as a second factor, for this relying party.
    #[must_use]
    pub fn webauthn(mut self, webauthn: WebAuthnConfig) -> Self {
        self.config.webauthn = Some(webauthn);
        self
    }

    /// Lets an administrator clear another account's second factors (`AUTH_MFA_ADMIN_RESET`).
    #[must_use]
    pub fn admin_reset(mut self, on: bool) -> Self {
        self.config.admin_reset = on;
        self
    }

    pub fn build(self) -> Result<MfaConfig, ConfigError> {
        let config = self.config;
        let minutes = |value: TimeDelta, min: u32, max: u32| {
            value >= TimeDelta::minutes(min.into()) && value <= TimeDelta::minutes(max.into())
        };
        let checks = [
            (KEY, !config.invalid_key && config.key.is_some()),
            (
                KEY_PREVIOUS,
                !config.invalid_previous
                    && config
                        .previous
                        .as_ref()
                        .is_none_or(|previous| config.key.as_ref() != Some(previous)),
            ),
            (
                ISSUER,
                !config.issuer.is_empty()
                    && config.issuer.chars().count() <= MAX_ISSUER_CHARS
                    && !config
                        .issuer
                        .chars()
                        .any(|char| char == ':' || char.is_control()),
            ),
            (
                CHALLENGE_MINUTES,
                minutes(config.challenge_ttl, 1, MAX_CHALLENGE_MINUTES),
            ),
            (TOTP_SKEW, config.skew <= MAX_SKEW),
            (
                MAX_FAILURES,
                (MIN_FAILURES..=MAX_FAILURES_LIMIT).contains(&config.max_failures),
            ),
            (
                LOCK_MINUTES,
                minutes(config.lock, MIN_LOCK_MINUTES, MAX_LOCK_MINUTES),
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

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_TEXT: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    #[test]
    fn applies_the_defaults() {
        let config = MfaConfig::builder(KEY_TEXT).build().expect("valid");
        assert_eq!(config.issuer(), "RsAuth");
        assert!(config.required_roles().is_empty());
        assert_eq!(config.challenge_ttl(), TimeDelta::minutes(5));
        assert_eq!(config.skew(), 1);
        assert_eq!(config.max_failures(), 5);
        assert_eq!(config.lock(), TimeDelta::minutes(15));
        assert_eq!(config.key().bytes()[31], 31);
        assert_eq!(config.keys().count(), 1);
        assert!(config.covers(AuthMethod::Password));
        assert!(config.covers(AuthMethod::Email));
        assert!(!config.covers(AuthMethod::Oidc));
        assert!(!config.covers(AuthMethod::Microsoft));
    }

    #[test]
    fn accepts_padding_and_refuses_other_lengths() {
        assert!(MfaConfig::builder(format!("{KEY_TEXT}=")).build().is_ok());
        let short = MfaConfig::builder("AAEC").build().expect_err("short");
        assert_eq!(short.fields, [KEY]);
        let previous = MfaConfig::builder(KEY_TEXT)
            .previous_key(KEY_TEXT)
            .build()
            .expect_err("same key");
        assert_eq!(previous.fields, [KEY_PREVIOUS]);
    }

    #[test]
    fn checks_every_setting() {
        let error = MfaConfig::builder(KEY_TEXT)
            .issuer("Example: App")
            .challenge_ttl(TimeDelta::minutes(31))
            .skew(6)
            .max_failures(0)
            .lock(TimeDelta::minutes(1441))
            .build()
            .expect_err("invalid");
        assert_eq!(
            error.fields,
            [
                ISSUER,
                CHALLENGE_MINUTES,
                TOTP_SKEW,
                MAX_FAILURES,
                LOCK_MINUTES
            ]
        );
    }

    #[test]
    fn refuses_settings_that_weaken_the_second_step() {
        for (builder, field) in [
            (MfaConfig::builder(KEY_TEXT).skew(3), TOTP_SKEW),
            (MfaConfig::builder(KEY_TEXT).max_failures(2), MAX_FAILURES),
            (MfaConfig::builder(KEY_TEXT).max_failures(11), MAX_FAILURES),
            (
                MfaConfig::builder(KEY_TEXT).lock(TimeDelta::minutes(4)),
                LOCK_MINUTES,
            ),
        ] {
            assert_eq!(builder.build().expect_err("refused").fields, [field]);
        }
        let edges = MfaConfig::builder(KEY_TEXT)
            .skew(2)
            .max_failures(3)
            .lock(TimeDelta::minutes(5))
            .build();
        assert!(edges.is_ok());
        assert!(
            MfaConfig::builder(KEY_TEXT)
                .max_failures(10)
                .skew(0)
                .build()
                .is_ok()
        );
    }

    #[test]
    fn each_consecutive_lock_doubles_up_to_a_day() {
        let config = MfaConfig::builder(KEY_TEXT).build().expect("valid");
        assert_eq!(config.lock_length(0), TimeDelta::minutes(15));
        assert_eq!(config.lock_length(1), TimeDelta::minutes(30));
        assert_eq!(config.lock_length(2), TimeDelta::minutes(60));
        assert_eq!(config.lock_length(6), TimeDelta::minutes(960));
        assert_eq!(config.lock_length(7), TimeDelta::days(1));
        assert_eq!(config.lock_length(u32::MAX), TimeDelta::days(1));
    }

    #[test]
    fn debug_hides_the_keys() {
        let config = MfaConfig::builder(KEY_TEXT).build().expect("valid");
        assert!(!format!("{config:?}").contains(KEY_TEXT));
        assert!(format!("{config:?}").contains("***"));
    }
}

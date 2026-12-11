//! `AuthConfig`: settings for the services, built by hand with [`AuthConfig::builder`] or parsed
//! from the `AUTH_*` variables with [`AuthConfig::parse`]. The sign-in methods a server accepts
//! (`AUTH_METHODS`) are chosen here, at startup; the settings of a method that is not enabled
//! are not even read.

mod email;
mod mfa;
mod microsoft;
mod oidc;
mod opaque;
mod signup;
mod webauthn;

use std::borrow::Borrow;
use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, Hash};
use std::str::FromStr;

use chrono::TimeDelta;

use crate::values::{AuthMethod, IpRange};

pub use crate::config::email::{EmailBuilder, EmailConfig, Signups};
pub use crate::config::mfa::{DEFAULT_ISSUER, MfaBuilder, MfaConfig};
pub use crate::config::microsoft::{
    MicrosoftBuilder, MicrosoftCloud, MicrosoftConfig, NewAccounts,
};
pub use crate::config::oidc::{OIDC_ALGORITHMS, OidcBuilder, OidcConfig};
pub(crate) use crate::config::opaque::OpaqueSetup;
pub use crate::config::signup::{SignupBuilder, SignupConfig};
pub use crate::config::webauthn::{WebAuthnBuilder, WebAuthnConfig};

const METHODS: &str = "AUTH_METHODS";
const REGISTRATION: &str = "AUTH_REGISTRATION";
const VAULT: &str = "AUTH_VAULT";
const SETUP_TOKEN: &str = "AUTH_SETUP_TOKEN";
const SESSION_TTL_DAYS: &str = "AUTH_SESSION_TTL_DAYS";
const SESSION_MAX_DAYS: &str = "AUTH_SESSION_MAX_DAYS";
const TRUSTED_PROXIES: &str = "AUTH_TRUSTED_PROXIES";
const LOCKOUT_THRESHOLD: &str = "AUTH_LOCKOUT_THRESHOLD";
const LOCKOUT_MINUTES: &str = "AUTH_LOCKOUT_MINUTES";
const LOCKOUT_MAX_MINUTES: &str = "AUTH_LOCKOUT_MAX_MINUTES";
const IP_FAILURE_LIMIT: &str = "AUTH_IP_FAILURE_LIMIT";
const RATE_LIMIT_PER_MINUTE: &str = "AUTH_RATE_LIMIT_PER_MINUTE";
const RECENT_SIGNIN_MINUTES: &str = "AUTH_RECENT_SIGNIN_MINUTES";
/// Builder-only settings have no variable; errors name the builder method instead.
const FAILURE_WINDOW: &str = "failure_window";
const TOUCH_INTERVAL: &str = "touch_interval";
/// The order errors list fields in: the variables as documented, then builder-only settings.
const ORDER: [&str; 64] = [
    METHODS,
    opaque::SETUP,
    opaque::SETUP_PREVIOUS,
    opaque::ENROLL_HOURS,
    REGISTRATION,
    VAULT,
    SETUP_TOKEN,
    SESSION_TTL_DAYS,
    SESSION_MAX_DAYS,
    TRUSTED_PROXIES,
    LOCKOUT_THRESHOLD,
    LOCKOUT_MINUTES,
    LOCKOUT_MAX_MINUTES,
    IP_FAILURE_LIMIT,
    RATE_LIMIT_PER_MINUTE,
    RECENT_SIGNIN_MINUTES,
    microsoft::TENANT_ID,
    microsoft::CLIENT_ID,
    microsoft::CLOUD,
    microsoft::AUDIENCES,
    microsoft::CLIENTS,
    microsoft::SCOPE,
    microsoft::NEW_ACCOUNTS,
    oidc::ISSUER,
    oidc::CLIENT_ID,
    oidc::NAME,
    oidc::ALGORITHMS,
    oidc::CLOCK_SKEW_SECS,
    oidc::KEYS_URL,
    oidc::NEW_ACCOUNTS,
    oidc::ISSUER_ALIASES,
    oidc::HOSTED_DOMAINS,
    oidc::MAX_AGE,
    email::LINK_URL,
    email::SECRET,
    email::SECRET_PREVIOUS,
    email::PRODUCT,
    email::RECOVERY_URL,
    email::NEW_ACCOUNTS,
    email::TTL_MINUTES,
    email::PER_HOUR,
    email::IP_PER_HOUR,
    email::MAX_ATTEMPTS,
    signup::LINK_URL,
    signup::NOTIFY,
    signup::TTL_DAYS,
    signup::PER_HOUR,
    signup::IP_PER_HOUR,
    mfa::MFA,
    mfa::KEY,
    mfa::KEY_PREVIOUS,
    mfa::ISSUER,
    mfa::REQUIRED_ROLES,
    mfa::CHALLENGE_MINUTES,
    mfa::TOTP_SKEW,
    mfa::MAX_FAILURES,
    mfa::LOCK_MINUTES,
    mfa::ADMIN_RESET,
    webauthn::WEBAUTHN,
    webauthn::RP_ID,
    webauthn::RP_NAME,
    webauthn::ORIGINS,
    FAILURE_WINDOW,
    TOUCH_INTERVAL,
];

/// Longest session lifetimes accepted (about ten years), which keeps date arithmetic in range.
const MAX_SESSION_DAYS: u32 = 3650;
/// Longest lockout and window accepted (one year).
const MAX_LOCKOUT_MINUTES: u32 = 525_600;
/// Setup tokens shorter than this are too easy to guess.
const MIN_SETUP_TOKEN_CHARS: usize = 16;
/// Longest recent sign-in window accepted (one day).
const MAX_RECENT_SIGNIN_MINUTES: u32 = 1440;

/// Invalid configuration: names every offending variable (or builder setting) at once.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("rsauth.config.invalid {}", fields.join(", "))]
pub struct ConfigError {
    pub fields: Vec<&'static str>,
}

/// Settings for the auth services. Defaults match the design; see the table under
/// "Configuration" in `docs/design/rsauth.md`.
#[derive(Clone)]
pub struct AuthConfig {
    methods: Vec<AuthMethod>,
    opaque_setup: Option<OpaqueSetup>,
    /// `AUTH_OPAQUE_SETUP` was given but does not decode (reported by `build`).
    invalid_setup: bool,
    /// The setup before a rotation (`AUTH_OPAQUE_SETUP_PREVIOUS`, ADR-017).
    opaque_previous: Option<OpaqueSetup>,
    /// `AUTH_OPAQUE_SETUP_PREVIOUS` was given but does not decode (reported by `build`).
    invalid_previous: bool,
    opaque_enrollment: TimeDelta,
    microsoft: Option<MicrosoftConfig>,
    oidc: Option<OidcConfig>,
    email: Option<EmailConfig>,
    signup: Option<SignupConfig>,
    mfa: Option<MfaConfig>,
    registration: Signups,
    vault: bool,
    setup_token: Option<String>,
    session_ttl: TimeDelta,
    session_max: TimeDelta,
    trusted_proxies: Vec<IpRange>,
    lockout_threshold: u32,
    lockout_duration: TimeDelta,
    lockout_max: TimeDelta,
    failure_window: TimeDelta,
    ip_failure_limit: u32,
    rate_limit_per_minute: u32,
    touch_interval: TimeDelta,
    recent_sign_in: TimeDelta,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            methods: vec![AuthMethod::Password],
            opaque_setup: None,
            invalid_setup: false,
            opaque_previous: None,
            invalid_previous: false,
            opaque_enrollment: TimeDelta::hours(opaque::DEFAULT_ENROLL_HOURS.into()),
            microsoft: None,
            oidc: None,
            email: None,
            signup: None,
            mfa: None,
            registration: Signups::Off,
            vault: false,
            setup_token: None,
            session_ttl: TimeDelta::days(30),
            session_max: TimeDelta::days(90),
            trusted_proxies: Vec::new(),
            lockout_threshold: 5,
            lockout_duration: TimeDelta::minutes(15),
            lockout_max: TimeDelta::minutes(1440),
            failure_window: TimeDelta::minutes(15),
            ip_failure_limit: 30,
            rate_limit_per_minute: 60,
            touch_interval: TimeDelta::hours(1),
            recent_sign_in: TimeDelta::minutes(10),
        }
    }
}

impl AuthConfig {
    /// Starts from the defaults.
    pub fn builder() -> AuthConfigBuilder {
        AuthConfigBuilder {
            config: Self::default(),
        }
    }

    /// Reads the `AUTH_*` variables from a name to value map (for example
    /// `std::env::vars().collect()`). Blank values count as unset. Every invalid variable is
    /// reported in one [`ConfigError`].
    pub fn parse<K, V, S>(env: &HashMap<K, V, S>) -> Result<Self, ConfigError>
    where
        K: Borrow<str> + Eq + Hash,
        V: AsRef<str>,
        S: BuildHasher,
    {
        let mut reader = Reader {
            lookup: &|name: &str| env.get(name).map(AsRef::as_ref),
            invalid: Vec::new(),
        };
        let defaults = Self::default();
        let methods = reader.methods(METHODS, &defaults.methods);
        // A method that is not enabled has its settings left unread.
        let microsoft = if methods.contains(&AuthMethod::Microsoft) {
            MicrosoftConfig::parse(&mut reader)
        } else {
            None
        };
        let oidc = if methods.contains(&AuthMethod::Oidc) {
            OidcConfig::parse(&mut reader)
        } else {
            None
        };
        let email = if methods.contains(&AuthMethod::Email) {
            EmailConfig::parse(&mut reader)
        } else {
            None
        };
        let signup = SignupConfig::parse(&mut reader);
        // The OPAQUE setup is read only while password sign-in is enabled (ADR-011).
        let (opaque_setup, enroll_hours) = if methods.contains(&AuthMethod::Password) {
            let setup = reader.text(opaque::SETUP);
            if setup.as_deref().and_then(OpaqueSetup::parse).is_none() {
                reader.reject(opaque::SETUP);
            }
            let hours = reader.number(
                opaque::ENROLL_HOURS,
                opaque::DEFAULT_ENROLL_HOURS,
                opaque::MAX_ENROLL_HOURS,
            );
            (setup, hours)
        } else {
            (None, opaque::DEFAULT_ENROLL_HOURS)
        };
        // Read whatever the methods: `build` refuses a previous setup without password sign-in,
        // since it would silently answer nothing.
        let opaque_previous = reader.text(opaque::SETUP_PREVIOUS);
        let registration = reader.choice(REGISTRATION, defaults.registration);
        let vault = reader.flag(VAULT, defaults.vault);
        // Two-factor settings are read only while it is on.
        let mfa = if reader.flag(mfa::MFA, false) {
            MfaConfig::parse(&mut reader)
        } else {
            None
        };
        let setup_token = reader.text(SETUP_TOKEN);
        let session_ttl = reader.number(SESSION_TTL_DAYS, 30, MAX_SESSION_DAYS);
        let session_max = reader.number(SESSION_MAX_DAYS, 90, MAX_SESSION_DAYS);
        let trusted_proxies = reader.list::<IpRange>(TRUSTED_PROXIES);
        let lockout_threshold = reader.number(LOCKOUT_THRESHOLD, 5, u32::MAX);
        let lockout_minutes = reader.number(LOCKOUT_MINUTES, 15, MAX_LOCKOUT_MINUTES);
        let lockout_max_minutes = reader.number(LOCKOUT_MAX_MINUTES, 1440, MAX_LOCKOUT_MINUTES);
        let ip_failure_limit = reader.number(IP_FAILURE_LIMIT, 30, u32::MAX);
        let rate_limit_per_minute = reader.number(RATE_LIMIT_PER_MINUTE, 60, u32::MAX);
        let recent_minutes = reader.number(RECENT_SIGNIN_MINUTES, 10, MAX_RECENT_SIGNIN_MINUTES);

        let mut builder = Self::builder()
            .methods(methods)
            .opaque_enrollment(TimeDelta::hours(enroll_hours.into()))
            .registration(registration)
            .vault(vault)
            .session_ttl(TimeDelta::days(session_ttl.into()))
            .session_max(TimeDelta::days(session_max.into()))
            .trusted_proxies(trusted_proxies)
            .lockout_threshold(lockout_threshold)
            .lockout_duration(TimeDelta::minutes(lockout_minutes.into()))
            .lockout_max(TimeDelta::minutes(lockout_max_minutes.into()))
            .ip_failure_limit(ip_failure_limit)
            .rate_limit_per_minute(rate_limit_per_minute)
            .recent_sign_in(TimeDelta::minutes(recent_minutes.into()));
        if let Some(token) = setup_token {
            builder = builder.setup_token(token);
        }
        if let Some(setup) = opaque_setup {
            builder = builder.opaque_setup(setup);
        }
        if let Some(previous) = opaque_previous {
            builder = builder.opaque_previous(previous);
        }
        if let Some(microsoft) = microsoft {
            builder = builder.microsoft(microsoft);
        }
        if let Some(oidc) = oidc {
            builder = builder.oidc(oidc);
        }
        if let Some(email) = email {
            builder = builder.email(email);
        }
        if let Some(signup) = signup {
            builder = builder.signup(signup);
        }
        if let Some(mfa) = mfa {
            builder = builder.mfa(mfa);
        }
        let mut fields = reader.invalid;
        match builder.build() {
            Ok(config) if fields.is_empty() => Ok(config),
            Ok(_) => {
                fields.sort_by_key(|field| ORDER.iter().position(|name| name == field));
                Err(ConfigError { fields })
            }
            Err(error) => {
                // The reader already named what is wrong with the Microsoft registration; the
                // builder would only add that it is missing.
                let read = [
                    microsoft::TENANT_ID,
                    microsoft::CLIENT_ID,
                    oidc::ISSUER,
                    oidc::CLIENT_ID,
                    email::LINK_URL,
                    email::SECRET,
                    opaque::SETUP,
                ];
                for field in error.fields {
                    if !fields.contains(&field) && !read.contains(&field) {
                        fields.push(field);
                    }
                }
                fields.sort_by_key(|field| ORDER.iter().position(|name| name == field));
                Err(ConfigError { fields })
            }
        }
    }

    /// The sign-in methods this server accepts, in the order configured. Default `password`.
    /// A method that is not listed gets no routes and no service, and its tokens are refused
    /// before they are read.
    pub fn methods(&self) -> &[AuthMethod] {
        &self.methods
    }

    /// Whether `method` is enabled.
    pub fn enabled(&self, method: AuthMethod) -> bool {
        self.methods.contains(&method)
    }

    /// How long an enrollment an administrator hands out under OPAQUE stays usable
    /// (`AUTH_OPAQUE_ENROLL_HOURS`, 1 to 720 hours, default 72).
    pub fn opaque_enrollment(&self) -> TimeDelta {
        self.opaque_enrollment
    }

    /// The OPAQUE server setup (`AUTH_OPAQUE_SETUP`) while password sign-in is enabled: a root
    /// secret that only the OPAQUE port reads.
    pub(crate) fn opaque_setup(&self) -> Option<&OpaqueSetup> {
        self.opaque_setup
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Password))
    }

    /// The previous OPAQUE server setup (`AUTH_OPAQUE_SETUP_PREVIOUS`) during a rotation
    /// (ADR-017): it answers only the records made under it. A root secret like the current one.
    pub(crate) fn opaque_previous(&self) -> Option<&OpaqueSetup> {
        self.opaque_previous
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Password))
    }

    /// The Microsoft sign-in settings, while `microsoft` is enabled.
    pub fn microsoft(&self) -> Option<&MicrosoftConfig> {
        self.microsoft
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Microsoft))
    }

    /// The OpenID Connect sign-in settings, while `oidc` is enabled.
    pub fn oidc(&self) -> Option<&OidcConfig> {
        self.oidc
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Oidc))
    }

    /// The self-signup settings (`AUTH_SIGNUP_LINK_URL` and the rest, ADR-014), while set.
    pub fn signup(&self) -> Option<&SignupConfig> {
        self.signup.as_ref()
    }

    /// The email sign-in settings, while `email` is enabled.
    pub fn email(&self) -> Option<&EmailConfig> {
        self.email
            .as_ref()
            .filter(|_| self.enabled(AuthMethod::Email))
    }

    /// Whether password recovery by email is on: `password` and `email` are enabled and
    /// `AUTH_PASSWORD_RECOVERY_URL` is set (which `build` accepts only while `password` is
    /// enabled: recovery registers the new password with OPAQUE).
    pub fn recovery(&self) -> bool {
        self.enabled(AuthMethod::Password)
            && self.email().and_then(EmailConfig::recovery_url).is_some()
    }

    /// Whether a sign-in method that issues RsAuth sessions (`password`, `oidc`, `email`, or
    /// `passkey`) is enabled: only then are session tokens looked up and sessions managed.
    pub fn sessions(&self) -> bool {
        self.enabled(AuthMethod::Password)
            || self.enabled(AuthMethod::Oidc)
            || self.enabled(AuthMethod::Email)
            || self.enabled(AuthMethod::Passkey)
    }

    /// The relying party of passkey sign-in while `passkey` is enabled (ADR-015): the one of
    /// security keys (`AUTH_MFA_WEBAUTHN`), which passkey sign-in needs, since sign-in passkeys
    /// are security keys registered for sign-in. `None` while `passkey` is not enabled.
    pub fn passkey(&self) -> Option<&WebAuthnConfig> {
        self.mfa
            .as_ref()
            .and_then(MfaConfig::webauthn)
            .filter(|_| self.enabled(AuthMethod::Passkey))
    }

    /// Who may register with a password after the first (administrator) account
    /// (`AUTH_REGISTRATION`): nobody (`off`, the default), anyone as a pending account that
    /// waits for approval (`pending`), or anyone as an active account (`open`).
    pub fn registration(&self) -> Signups {
        self.registration
    }

    /// Whether the end-to-end encryption vault is on (`AUTH_VAULT`, ADR-007). Default `false`:
    /// no vault service, routes, or storage access.
    pub fn vault(&self) -> bool {
        self.vault
    }

    /// The two-factor settings while two-factor authentication is on (`AUTH_MFA`, ADR-008).
    /// `None` (the default): no MFA service, routes, second sign-in step, step-up, or storage
    /// access.
    pub fn mfa(&self) -> Option<&MfaConfig> {
        self.mfa.as_ref()
    }

    /// The token the first registration must present. When `None`, the service generates one
    /// at startup and logs it once (`rsauth.setup.token-issued`).
    pub fn setup_token(&self) -> Option<&str> {
        self.setup_token.as_deref()
    }

    /// Sliding session lifetime. Default 30 days.
    pub fn session_ttl(&self) -> TimeDelta {
        self.session_ttl
    }

    /// Absolute session lifetime from creation. Default 90 days.
    pub fn session_max(&self) -> TimeDelta {
        self.session_max
    }

    /// Peers whose `X-Forwarded-For` header is trusted. Default empty.
    pub fn trusted_proxies(&self) -> &[IpRange] {
        &self.trusted_proxies
    }

    /// Wrong passwords in a row (within the failure window) before the account locks. Default 5.
    pub fn lockout_threshold(&self) -> u32 {
        self.lockout_threshold
    }

    /// First lockout length; each consecutive lockout doubles it. Default 15 minutes.
    pub fn lockout_duration(&self) -> TimeDelta {
        self.lockout_duration
    }

    /// Longest lockout. Default 24 hours.
    pub fn lockout_max(&self) -> TimeDelta {
        self.lockout_max
    }

    /// Failures older than this start a new count, for accounts and per client IP. Default 15
    /// minutes.
    pub fn failure_window(&self) -> TimeDelta {
        self.failure_window
    }

    /// Failed sign-ins per client IP per failure window. Default 30.
    pub fn ip_failure_limit(&self) -> u32 {
        self.ip_failure_limit
    }

    /// Requests per client IP per minute to the public auth routes. Default 60.
    pub fn rate_limit_per_minute(&self) -> u32 {
        self.rate_limit_per_minute
    }

    /// How often a used session writes `last_used_at` and slides its expiry. Default 1 hour.
    pub fn touch_interval(&self) -> TimeDelta {
        self.touch_interval
    }

    /// How recent a sign-in must be for operations that need one (confirming a new email
    /// address): the caller's session was created within this window. Default 10 minutes.
    pub fn recent_sign_in(&self) -> TimeDelta {
        self.recent_sign_in
    }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthConfig")
            .field("methods", &self.methods)
            .field("opaque_setup", &self.opaque_setup)
            .field("opaque_previous", &self.opaque_previous)
            .field("opaque_enrollment", &self.opaque_enrollment)
            .field("microsoft", &self.microsoft())
            .field("oidc", &self.oidc())
            .field("email", &self.email())
            .field("registration", &self.registration)
            .field("signup", &self.signup)
            .field("vault", &self.vault)
            .field("mfa", &self.mfa)
            .field("setup_token", &self.setup_token.as_ref().map(|_| "***"))
            .field("session_ttl", &self.session_ttl)
            .field("session_max", &self.session_max)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("lockout_threshold", &self.lockout_threshold)
            .field("lockout_duration", &self.lockout_duration)
            .field("lockout_max", &self.lockout_max)
            .field("failure_window", &self.failure_window)
            .field("ip_failure_limit", &self.ip_failure_limit)
            .field("rate_limit_per_minute", &self.rate_limit_per_minute)
            .field("touch_interval", &self.touch_interval)
            .field("recent_sign_in", &self.recent_sign_in)
            .finish()
    }
}

/// Builds an [`AuthConfig`] from the defaults. [`AuthConfigBuilder::build`] validates the
/// result; its errors name the matching `AUTH_*` variable, or the builder method for settings
/// without one.
#[derive(Clone, Debug)]
pub struct AuthConfigBuilder {
    config: AuthConfig,
}

impl AuthConfigBuilder {
    /// The sign-in methods to accept; duplicates are dropped. At least one. With
    /// [`AuthMethod::Microsoft`], [`AuthConfigBuilder::microsoft`] is required, and with
    /// [`AuthMethod::Oidc`], [`AuthConfigBuilder::oidc`], and with [`AuthMethod::Email`],
    /// [`AuthConfigBuilder::email`].
    pub fn methods(mut self, methods: Vec<AuthMethod>) -> Self {
        let mut unique = Vec::with_capacity(methods.len());
        for method in methods {
            if !unique.contains(&method) {
                unique.push(method);
            }
        }
        self.config.methods = unique;
        self
    }

    /// The OPAQUE server setup (`AUTH_OPAQUE_SETUP`): base64url, with or without padding, as
    /// `rsauth::opaque::generate_setup` writes it. A root secret: the same on every instance,
    /// kept out of the database, and backed up.
    pub fn opaque_setup(mut self, setup: impl AsRef<str>) -> Self {
        let setup = OpaqueSetup::parse(setup.as_ref());
        self.config.invalid_setup = setup.is_none();
        self.config.opaque_setup = setup;
        self
    }

    /// The OPAQUE server setup before a rotation (`AUTH_OPAQUE_SETUP_PREVIOUS`, ADR-017), in the
    /// form of [`AuthConfigBuilder::opaque_setup`]. Sign-in answers the records made under it
    /// with it and asks their clients to register again under the current setup; new records
    /// always use the current one. Must differ from the current setup and needs password
    /// sign-in. Remove it once [`crate::AdminService::opaque_records`] counts no record under it,
    /// or when the rest may recover their passwords.
    pub fn opaque_previous(mut self, setup: impl AsRef<str>) -> Self {
        let setup = OpaqueSetup::parse(setup.as_ref());
        self.config.invalid_previous = setup.is_none();
        self.config.opaque_previous = setup;
        self
    }

    /// How long an enrollment an administrator hands out under OPAQUE stays usable: 1 hour to
    /// 30 days (`AUTH_OPAQUE_ENROLL_HOURS`).
    pub fn opaque_enrollment(mut self, lifetime: TimeDelta) -> Self {
        self.config.opaque_enrollment = lifetime;
        self
    }

    /// The Microsoft sign-in settings, used while [`AuthMethod::Microsoft`] is enabled.
    pub fn microsoft(mut self, microsoft: MicrosoftConfig) -> Self {
        self.config.microsoft = Some(microsoft);
        self
    }

    /// The OpenID Connect sign-in settings, used while [`AuthMethod::Oidc`] is enabled.
    pub fn oidc(mut self, oidc: OidcConfig) -> Self {
        self.config.oidc = Some(oidc);
        self
    }

    /// Turns on self-signup notifications and approval links with these settings (ADR-014).
    pub fn signup(mut self, signup: SignupConfig) -> Self {
        self.config.signup = Some(signup);
        self
    }

    /// The email sign-in settings, used while [`AuthMethod::Email`] is enabled.
    pub fn email(mut self, email: EmailConfig) -> Self {
        self.config.email = Some(email);
        self
    }

    /// Who may register with a password after the first account (`AUTH_REGISTRATION`).
    pub fn registration(mut self, registration: Signups) -> Self {
        self.config.registration = registration;
        self
    }

    /// Turns two-factor authentication on with these settings (ADR-008).
    pub fn mfa(mut self, mfa: MfaConfig) -> Self {
        self.config.mfa = Some(mfa);
        self
    }

    /// Turns the end-to-end encryption vault on or off.
    pub fn vault(mut self, on: bool) -> Self {
        self.config.vault = on;
        self
    }

    /// At least 16 characters.
    pub fn setup_token(mut self, token: impl Into<String>) -> Self {
        self.config.setup_token = Some(token.into());
        self
    }

    pub fn session_ttl(mut self, ttl: TimeDelta) -> Self {
        self.config.session_ttl = ttl;
        self
    }

    /// At least the sliding lifetime.
    pub fn session_max(mut self, max: TimeDelta) -> Self {
        self.config.session_max = max;
        self
    }

    pub fn trusted_proxies(mut self, proxies: Vec<IpRange>) -> Self {
        self.config.trusted_proxies = proxies;
        self
    }

    pub fn lockout_threshold(mut self, threshold: u32) -> Self {
        self.config.lockout_threshold = threshold;
        self
    }

    pub fn lockout_duration(mut self, duration: TimeDelta) -> Self {
        self.config.lockout_duration = duration;
        self
    }

    /// At least the first lockout length.
    pub fn lockout_max(mut self, max: TimeDelta) -> Self {
        self.config.lockout_max = max;
        self
    }

    pub fn failure_window(mut self, window: TimeDelta) -> Self {
        self.config.failure_window = window;
        self
    }

    pub fn ip_failure_limit(mut self, limit: u32) -> Self {
        self.config.ip_failure_limit = limit;
        self
    }

    pub fn rate_limit_per_minute(mut self, limit: u32) -> Self {
        self.config.rate_limit_per_minute = limit;
        self
    }

    pub fn touch_interval(mut self, interval: TimeDelta) -> Self {
        self.config.touch_interval = interval;
        self
    }

    /// How recent a sign-in must be for operations that need one: 1 minute to 1 day.
    pub fn recent_sign_in(mut self, window: TimeDelta) -> Self {
        self.config.recent_sign_in = window;
        self
    }

    pub fn build(self) -> Result<AuthConfig, ConfigError> {
        let config = self.config;
        let sessions = TimeDelta::days(MAX_SESSION_DAYS.into());
        let lockouts = TimeDelta::minutes(MAX_LOCKOUT_MINUTES.into());
        let within = |value: TimeDelta, max: TimeDelta| value > TimeDelta::zero() && value <= max;
        let microsoft = !config.enabled(AuthMethod::Microsoft) || config.microsoft.is_some();
        let oidc = !config.enabled(AuthMethod::Oidc) || config.oidc.is_some();
        let email = !config.enabled(AuthMethod::Email) || config.email.is_some();
        // Sign-in passkeys are security keys registered for sign-in (ADR-015).
        let passkey = !config.enabled(AuthMethod::Passkey)
            || config
                .mfa
                .as_ref()
                .is_some_and(|mfa| mfa.webauthn().is_some());
        let checks = [
            (
                METHODS,
                !config.methods.is_empty() && !config.methods.iter().any(AuthMethod::is_factor),
            ),
            (
                opaque::SETUP,
                !config.enabled(AuthMethod::Password)
                    || (config.opaque_setup.is_some() && !config.invalid_setup),
            ),
            (
                opaque::SETUP_PREVIOUS,
                !config.invalid_previous
                    && config.opaque_previous.as_ref().is_none_or(|previous| {
                        config.enabled(AuthMethod::Password)
                            && config.opaque_setup.as_ref() != Some(previous)
                    }),
            ),
            (
                opaque::ENROLL_HOURS,
                config.opaque_enrollment >= TimeDelta::hours(1)
                    && config.opaque_enrollment
                        <= TimeDelta::hours(opaque::MAX_ENROLL_HOURS.into()),
            ),
            (microsoft::TENANT_ID, microsoft),
            (microsoft::CLIENT_ID, microsoft),
            (oidc::ISSUER, oidc),
            (oidc::CLIENT_ID, oidc),
            (email::LINK_URL, email),
            (webauthn::WEBAUTHN, passkey),
            (
                email::RECOVERY_URL,
                config
                    .email
                    .as_ref()
                    .and_then(EmailConfig::recovery_url)
                    .is_none_or(|_| config.enabled(AuthMethod::Password)),
            ),
            (
                SETUP_TOKEN,
                config.setup_token.as_ref().is_none_or(|token| {
                    token.chars().count() >= MIN_SETUP_TOKEN_CHARS
                        && !token.chars().any(char::is_whitespace)
                }),
            ),
            (SESSION_TTL_DAYS, within(config.session_ttl, sessions)),
            (
                SESSION_MAX_DAYS,
                within(config.session_max, sessions) && config.session_max >= config.session_ttl,
            ),
            (LOCKOUT_THRESHOLD, config.lockout_threshold >= 1),
            (LOCKOUT_MINUTES, within(config.lockout_duration, lockouts)),
            (
                LOCKOUT_MAX_MINUTES,
                within(config.lockout_max, lockouts)
                    && config.lockout_max >= config.lockout_duration,
            ),
            (IP_FAILURE_LIMIT, config.ip_failure_limit >= 1),
            (RATE_LIMIT_PER_MINUTE, config.rate_limit_per_minute >= 1),
            (
                RECENT_SIGNIN_MINUTES,
                config.recent_sign_in >= TimeDelta::minutes(1)
                    && config.recent_sign_in
                        <= TimeDelta::minutes(MAX_RECENT_SIGNIN_MINUTES.into()),
            ),
            (FAILURE_WINDOW, within(config.failure_window, lockouts)),
            (TOUCH_INTERVAL, within(config.touch_interval, sessions)),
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

/// Reads variables and collects the names of invalid ones.
pub(crate) struct Reader<'a> {
    lookup: &'a dyn Fn(&str) -> Option<&'a str>,
    invalid: Vec<&'static str>,
}

impl Reader<'_> {
    fn get(&self, name: &str) -> Option<&str> {
        (self.lookup)(name)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }

    fn reject(&mut self, name: &'static str) {
        if !self.invalid.contains(&name) {
            self.invalid.push(name);
        }
    }

    fn text(&mut self, name: &'static str) -> Option<String> {
        self.get(name).map(str::to_owned)
    }

    /// One of a fixed set of values (`T::from_str` decides, in any letter case).
    fn choice<T: FromStr>(&mut self, name: &'static str, default: T) -> T {
        match self.get(name).map(str::parse::<T>) {
            None => default,
            Some(Ok(value)) => value,
            Some(Err(_)) => {
                self.reject(name);
                default
            }
        }
    }

    /// Comma-separated sign-in methods, in any letter case: at least one, every one known.
    /// Duplicates are dropped.
    fn methods(&mut self, name: &'static str, default: &[AuthMethod]) -> Vec<AuthMethod> {
        if self.get(name).is_none() {
            return default.to_vec();
        }
        let methods: Vec<String> = self.list(name);
        let parsed: Result<Vec<AuthMethod>, _> = methods
            .iter()
            .map(|method| method.to_ascii_lowercase().parse())
            .collect();
        match parsed {
            Ok(parsed) if !parsed.is_empty() => {
                let mut unique = Vec::with_capacity(parsed.len());
                for method in parsed {
                    if !unique.contains(&method) {
                        unique.push(method);
                    }
                }
                unique
            }
            _ => {
                self.reject(name);
                default.to_vec()
            }
        }
    }

    /// A whole number from 0 to `max`.
    fn count(&mut self, name: &'static str, default: u32, max: u32) -> u32 {
        match self.get(name).map(str::parse::<u32>) {
            None => default,
            Some(Ok(value)) if value <= max => value,
            Some(_) => {
                self.reject(name);
                default
            }
        }
    }

    /// `true` or `false`, in any letter case.
    fn flag(&mut self, name: &'static str, default: bool) -> bool {
        match self.get(name).map(str::to_ascii_lowercase).as_deref() {
            None => default,
            Some("true") => true,
            Some("false") => false,
            Some(_) => {
                self.reject(name);
                default
            }
        }
    }

    /// A whole number from 1 to `max`.
    fn number(&mut self, name: &'static str, default: u32, max: u32) -> u32 {
        match self.get(name).map(str::parse::<u32>) {
            None => default,
            Some(Ok(value)) if (1..=max).contains(&value) => value,
            Some(_) => {
                self.reject(name);
                default
            }
        }
    }

    /// Comma-separated values; empty entries are skipped.
    fn list<T: FromStr>(&mut self, name: &'static str) -> Vec<T> {
        let Some(value) = self.get(name) else {
            return Vec::new();
        };
        let parsed: Result<Vec<T>, _> = value
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::parse)
            .collect();
        parsed.unwrap_or_else(|_| {
            self.reject(name);
            Vec::new()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid `AUTH_OPAQUE_SETUP` (required while password sign-in is on), which `env` adds
    /// unless `pairs` set the variable themselves.
    fn setup() -> String {
        format!("opaque-v1:{}", crate::values::base64::encode(&[7; 128]))
    }

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        let mut env: HashMap<String, String> =
            HashMap::from([("AUTH_OPAQUE_SETUP".to_owned(), setup())]);
        env.extend(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        env
    }

    /// The builder with a valid OPAQUE setup.
    fn builder() -> AuthConfigBuilder {
        AuthConfig::builder().opaque_setup(setup())
    }

    fn fields(pairs: &[(&str, &str)]) -> Vec<&'static str> {
        AuthConfig::parse(&env(pairs)).expect_err("invalid").fields
    }

    const TENANT: &str = "11111111-2222-3333-4444-555555555555";
    const CLIENT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    #[test]
    fn applies_the_defaults() {
        let config = AuthConfig::parse(&env(&[])).expect("valid");
        assert_eq!(config.methods(), [AuthMethod::Password]);
        assert!(config.enabled(AuthMethod::Password));
        assert!(!config.enabled(AuthMethod::Microsoft));
        assert!(config.microsoft().is_none());
        assert_eq!(config.registration(), Signups::Off);
        assert!(!config.vault());
        assert_eq!(config.setup_token(), None);
        assert_eq!(config.session_ttl(), TimeDelta::days(30));
        assert_eq!(config.session_max(), TimeDelta::days(90));
        assert!(config.trusted_proxies().is_empty());
        assert_eq!(config.lockout_threshold(), 5);
        assert_eq!(config.lockout_duration(), TimeDelta::minutes(15));
        assert_eq!(config.lockout_max(), TimeDelta::hours(24));
        assert_eq!(config.failure_window(), TimeDelta::minutes(15));
        assert_eq!(config.ip_failure_limit(), 30);
        assert_eq!(config.rate_limit_per_minute(), 60);
        assert_eq!(config.touch_interval(), TimeDelta::hours(1));
        assert_eq!(config.recent_sign_in(), TimeDelta::minutes(10));
    }

    #[test]
    fn reads_every_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_REGISTRATION", "PENDING"),
            ("AUTH_VAULT", "true"),
            ("AUTH_SETUP_TOKEN", "a-long-enough-setup-token"),
            ("AUTH_SESSION_TTL_DAYS", "7"),
            ("AUTH_SESSION_MAX_DAYS", "14"),
            ("AUTH_TRUSTED_PROXIES", "10.0.0.0/8, ::1,"),
            ("AUTH_LOCKOUT_THRESHOLD", "3"),
            ("AUTH_LOCKOUT_MINUTES", "5"),
            ("AUTH_LOCKOUT_MAX_MINUTES", "60"),
            ("AUTH_IP_FAILURE_LIMIT", "10"),
            ("AUTH_RATE_LIMIT_PER_MINUTE", "120"),
            ("AUTH_RECENT_SIGNIN_MINUTES", "5"),
        ]))
        .expect("valid");
        assert_eq!(config.registration(), Signups::Pending);
        assert!(config.vault());
        assert_eq!(config.setup_token(), Some("a-long-enough-setup-token"));
        assert_eq!(config.session_ttl(), TimeDelta::days(7));
        assert_eq!(config.session_max(), TimeDelta::days(14));
        let proxies: Vec<String> = config
            .trusted_proxies()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(proxies, ["10.0.0.0/8", "::1/128"]);
        assert_eq!(config.lockout_threshold(), 3);
        assert_eq!(config.lockout_duration(), TimeDelta::minutes(5));
        assert_eq!(config.lockout_max(), TimeDelta::minutes(60));
        assert_eq!(config.ip_failure_limit(), 10);
        assert_eq!(config.rate_limit_per_minute(), 120);
        assert_eq!(config.recent_sign_in(), TimeDelta::minutes(5));
    }

    #[test]
    fn reads_the_opaque_setup_while_password_sign_in_is_on() {
        let setup = format!("opaque-v1:{}", crate::values::base64::encode(&[9; 128]));
        let config = AuthConfig::parse(&env(&[("AUTH_OPAQUE_SETUP", &setup)])).expect("valid");
        assert_eq!(
            config.opaque_setup().map(|setup| setup.bytes().len()),
            Some(128)
        );
        assert!(
            !format!("{config:?}").contains(&setup),
            "the setup is redacted"
        );
        assert_eq!(fields(&[("AUTH_OPAQUE_SETUP", "")]), ["AUTH_OPAQUE_SETUP"]);
        assert_eq!(
            fields(&[("AUTH_OPAQUE_SETUP", "short")]),
            ["AUTH_OPAQUE_SETUP"]
        );
        // A setup that names no suite is refused.
        let bare = crate::values::base64::encode(&[9; 128]);
        assert_eq!(
            fields(&[("AUTH_OPAQUE_SETUP", &bare)]),
            ["AUTH_OPAQUE_SETUP"]
        );
        assert_eq!(config.opaque_enrollment(), TimeDelta::hours(72));
        let short = AuthConfig::parse(&env(&[("AUTH_OPAQUE_ENROLL_HOURS", "24")])).expect("valid");
        assert_eq!(short.opaque_enrollment(), TimeDelta::hours(24));
        for hours in ["0", "721", "soon"] {
            assert_eq!(
                fields(&[("AUTH_OPAQUE_ENROLL_HOURS", hours)]),
                ["AUTH_OPAQUE_ENROLL_HOURS"]
            );
        }
        assert_eq!(
            AuthConfig::builder()
                .opaque_setup(&setup)
                .opaque_enrollment(TimeDelta::minutes(30))
                .build()
                .expect_err("too short")
                .fields,
            ["AUTH_OPAQUE_ENROLL_HOURS"]
        );
        // Without password sign-in neither variable is read.
        let email = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "email"),
            ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
            ("AUTH_EMAIL_SECRET", "q7Zt3vLx9Rk2Wm8Pn4Hd6Fj1Bc5Gs0Ya"),
            ("AUTH_OPAQUE_SETUP", "not read"),
            ("AUTH_OPAQUE_ENROLL_HOURS", "0"),
        ]))
        .expect("valid");
        assert!(email.opaque_setup().is_none());
        assert_eq!(email.opaque_enrollment(), TimeDelta::hours(72));
        let built = AuthConfig::builder().build();
        assert_eq!(built.expect_err("no setup").fields, ["AUTH_OPAQUE_SETUP"]);
    }

    #[test]
    fn reads_a_previous_opaque_setup_and_refuses_a_misconfigured_one() {
        let previous = format!("opaque-v1:{}", crate::values::base64::encode(&[8; 128]));
        let config =
            AuthConfig::parse(&env(&[("AUTH_OPAQUE_SETUP_PREVIOUS", &previous)])).expect("valid");
        assert_eq!(
            config.opaque_previous().map(|setup| setup.bytes().to_vec()),
            Some(vec![8; 128])
        );
        assert!(
            !format!("{config:?}").contains(&previous),
            "the previous setup is redacted"
        );
        assert!(
            AuthConfig::parse(&env(&[]))
                .expect("valid")
                .opaque_previous()
                .is_none()
        );
        // Unreadable, or the current setup again.
        for value in ["short", "not base64!", setup().as_str()] {
            assert_eq!(
                fields(&[("AUTH_OPAQUE_SETUP_PREVIOUS", value)]),
                ["AUTH_OPAQUE_SETUP_PREVIOUS"],
                "{value}"
            );
        }
        assert_eq!(
            builder()
                .opaque_previous(setup())
                .build()
                .expect_err("the same setup")
                .fields,
            ["AUTH_OPAQUE_SETUP_PREVIOUS"]
        );
        // Without password sign-in it would answer nothing: refused, unlike the current setup.
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "email"),
                ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
                ("AUTH_EMAIL_SECRET", "q7Zt3vLx9Rk2Wm8Pn4Hd6Fj1Bc5Gs0Ya"),
                ("AUTH_OPAQUE_SETUP_PREVIOUS", &previous),
            ]),
            ["AUTH_OPAQUE_SETUP_PREVIOUS"]
        );
    }

    const MFA_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    #[test]
    fn reads_the_two_factor_settings_only_while_on() {
        let off = AuthConfig::parse(&env(&[("AUTH_MFA_KEY", "not a key")])).expect("valid");
        assert!(off.mfa().is_none());
        let on = AuthConfig::parse(&env(&[
            ("AUTH_MFA", "true"),
            ("AUTH_MFA_KEY", MFA_KEY),
            ("AUTH_MFA_ISSUER", "Example"),
            ("AUTH_MFA_REQUIRED_ROLES", "Administrator, manager"),
            ("AUTH_MFA_CHALLENGE_MINUTES", "3"),
            ("AUTH_MFA_TOTP_SKEW", "0"),
            ("AUTH_MFA_MAX_FAILURES", "3"),
            ("AUTH_MFA_LOCK_MINUTES", "30"),
        ]))
        .expect("valid");
        let mfa = on.mfa().expect("on");
        assert_eq!(mfa.issuer(), "Example");
        assert_eq!(
            mfa.required_roles(),
            [
                crate::values::Role::Administrator,
                crate::values::Role::Manager
            ]
        );
        assert_eq!(mfa.challenge_ttl(), TimeDelta::minutes(3));
        assert_eq!(mfa.skew(), 0);
        assert_eq!(mfa.max_failures(), 3);
        assert_eq!(mfa.lock(), TimeDelta::minutes(30));
    }

    #[test]
    fn two_factor_needs_a_valid_key() {
        assert_eq!(fields(&[("AUTH_MFA", "true")]), ["AUTH_MFA_KEY"]);
        assert_eq!(
            fields(&[
                ("AUTH_MFA", "true"),
                ("AUTH_MFA_KEY", "short"),
                ("AUTH_MFA_REQUIRED_ROLES", "owner"),
                ("AUTH_MFA_TOTP_SKEW", "6"),
            ]),
            [
                "AUTH_MFA_KEY",
                "AUTH_MFA_REQUIRED_ROLES",
                "AUTH_MFA_TOTP_SKEW"
            ]
        );
        assert_eq!(fields(&[("AUTH_MFA", "maybe")]), ["AUTH_MFA"]);
        assert_eq!(
            fields(&[
                ("AUTH_MFA", "true"),
                ("AUTH_MFA_KEY", MFA_KEY),
                ("AUTH_MFA_TOTP_SKEW", "3"),
                ("AUTH_MFA_MAX_FAILURES", "2"),
                ("AUTH_MFA_LOCK_MINUTES", "4"),
            ]),
            [
                "AUTH_MFA_TOTP_SKEW",
                "AUTH_MFA_MAX_FAILURES",
                "AUTH_MFA_LOCK_MINUTES"
            ]
        );
    }

    #[test]
    fn reads_the_relying_party_only_while_security_keys_are_on() {
        let base = [("AUTH_MFA", "true"), ("AUTH_MFA_KEY", MFA_KEY)];
        let off = AuthConfig::parse(&env(&[
            base[0],
            base[1],
            ("AUTH_WEBAUTHN_RP_ID", "not a domain"),
        ]))
        .expect("valid");
        assert!(off.mfa().expect("on").webauthn().is_none());
        let on = AuthConfig::parse(&env(&[
            base[0],
            base[1],
            ("AUTH_MFA_ISSUER", "Example"),
            ("AUTH_MFA_WEBAUTHN", "true"),
            ("AUTH_WEBAUTHN_RP_ID", "example.com"),
            (
                "AUTH_WEBAUTHN_ORIGINS",
                "https://example.com, http://localhost:4000",
            ),
        ]));
        // http is accepted only for localhost, which is not under example.com.
        assert_eq!(on.expect_err("localhost").fields, ["AUTH_WEBAUTHN_ORIGINS"]);
        let on = AuthConfig::parse(&env(&[
            base[0],
            base[1],
            ("AUTH_MFA_ISSUER", "Example"),
            ("AUTH_MFA_WEBAUTHN", "true"),
            ("AUTH_WEBAUTHN_RP_ID", "example.com"),
            (
                "AUTH_WEBAUTHN_ORIGINS",
                "https://example.com, https://app.example.com",
            ),
        ]))
        .expect("valid");
        let webauthn = on.mfa().and_then(MfaConfig::webauthn).expect("keys on");
        assert_eq!(webauthn.rp_id(), "example.com");
        assert_eq!(webauthn.rp_name(), "Example");
        assert_eq!(webauthn.origins().len(), 2);
        assert_eq!(
            fields(&[
                base[0],
                ("AUTH_MFA_KEY", "short"),
                ("AUTH_MFA_WEBAUTHN", "true"),
            ]),
            [
                "AUTH_MFA_KEY",
                "AUTH_WEBAUTHN_RP_ID",
                "AUTH_WEBAUTHN_ORIGINS"
            ]
        );
        assert_eq!(
            fields(&[
                base[0],
                base[1],
                ("AUTH_MFA_TOTP_SKEW", "6"),
                ("AUTH_MFA_WEBAUTHN", "true"),
                ("AUTH_WEBAUTHN_RP_ID", "example.com"),
                ("AUTH_WEBAUTHN_ORIGINS", "https://other.org"),
            ]),
            ["AUTH_MFA_TOTP_SKEW", "AUTH_WEBAUTHN_ORIGINS"]
        );
    }

    #[test]
    fn factors_are_not_sign_in_methods() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "password,totp")]),
            ["AUTH_METHODS"]
        );
        let error = builder()
            .methods(vec![AuthMethod::Password, AuthMethod::Totp])
            .build()
            .expect_err("factor");
        assert_eq!(error.fields, ["AUTH_METHODS"]);
    }

    #[test]
    fn treats_blank_values_as_unset() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_SETUP_TOKEN", "   "),
            ("AUTH_SESSION_TTL_DAYS", ""),
        ]))
        .expect("valid");
        assert_eq!(config.setup_token(), None);
        assert_eq!(config.session_ttl(), TimeDelta::days(30));
    }

    #[test]
    fn reports_every_invalid_variable() {
        assert_eq!(
            fields(&[
                ("AUTH_REGISTRATION", "yes"),
                ("AUTH_SESSION_TTL_DAYS", "0"),
                ("AUTH_TRUSTED_PROXIES", "10.0.0.0/8,proxy.local"),
                ("AUTH_LOCKOUT_THRESHOLD", "-1"),
                ("AUTH_IP_FAILURE_LIMIT", "many"),
                ("AUTH_RATE_LIMIT_PER_MINUTE", "0"),
                ("AUTH_RECENT_SIGNIN_MINUTES", "1441"),
            ]),
            [
                "AUTH_REGISTRATION",
                "AUTH_SESSION_TTL_DAYS",
                "AUTH_TRUSTED_PROXIES",
                "AUTH_LOCKOUT_THRESHOLD",
                "AUTH_IP_FAILURE_LIMIT",
                "AUTH_RATE_LIMIT_PER_MINUTE",
                "AUTH_RECENT_SIGNIN_MINUTES",
            ]
        );
    }

    #[test]
    fn requires_the_absolute_lifetime_to_cover_the_sliding_one() {
        assert_eq!(
            fields(&[
                ("AUTH_SESSION_TTL_DAYS", "60"),
                ("AUTH_SESSION_MAX_DAYS", "30")
            ]),
            ["AUTH_SESSION_MAX_DAYS"]
        );
        assert_eq!(
            fields(&[("AUTH_SESSION_MAX_DAYS", "3651")]),
            ["AUTH_SESSION_MAX_DAYS"]
        );
    }

    #[test]
    fn requires_the_longest_lockout_to_cover_the_first() {
        assert_eq!(
            fields(&[
                ("AUTH_LOCKOUT_MINUTES", "30"),
                ("AUTH_LOCKOUT_MAX_MINUTES", "20")
            ]),
            ["AUTH_LOCKOUT_MAX_MINUTES"]
        );
        assert_eq!(
            fields(&[("AUTH_LOCKOUT_MINUTES", "0")]),
            ["AUTH_LOCKOUT_MINUTES"]
        );
    }

    #[test]
    fn rejects_weak_setup_tokens() {
        assert_eq!(
            fields(&[("AUTH_SETUP_TOKEN", "short")]),
            ["AUTH_SETUP_TOKEN"]
        );
        assert_eq!(
            fields(&[("AUTH_SETUP_TOKEN", "has a space in the middle")]),
            ["AUTH_SETUP_TOKEN"]
        );
    }

    #[test]
    fn error_message_is_a_dotted_key_with_the_variables() {
        let error = AuthConfig::parse(&env(&[
            ("AUTH_LOCKOUT_THRESHOLD", "0"),
            ("AUTH_SETUP_TOKEN", "short"),
        ]))
        .expect_err("invalid");
        assert_eq!(
            error.to_string(),
            "rsauth.config.invalid AUTH_SETUP_TOKEN, AUTH_LOCKOUT_THRESHOLD"
        );
    }

    #[test]
    fn reads_the_enabled_methods() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "Microsoft, password,microsoft"),
            ("AUTH_MICROSOFT_TENANT_ID", TENANT),
            ("AUTH_MICROSOFT_CLIENT_ID", CLIENT),
        ]))
        .expect("valid");
        assert_eq!(
            config.methods(),
            [AuthMethod::Microsoft, AuthMethod::Password]
        );
        let microsoft = config.microsoft().expect("enabled");
        assert_eq!(microsoft.tenant_id(), TENANT);
        assert_eq!(microsoft.new_accounts(), NewAccounts::Pending);
    }

    #[test]
    fn reads_every_microsoft_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "microsoft"),
            ("AUTH_MICROSOFT_TENANT_ID", TENANT),
            ("AUTH_MICROSOFT_CLIENT_ID", CLIENT),
            ("AUTH_MICROSOFT_CLOUD", "us-government"),
            ("AUTH_MICROSOFT_AUDIENCES", "api://my-app"),
            ("AUTH_MICROSOFT_SCOPE", "widgets.read"),
            ("AUTH_MICROSOFT_NEW_ACCOUNTS", "active"),
        ]))
        .expect("valid");
        assert_eq!(config.methods(), [AuthMethod::Microsoft]);
        let microsoft = config.microsoft().expect("enabled");
        assert_eq!(microsoft.cloud(), MicrosoftCloud::UsGovernment);
        assert!(microsoft.audiences().contains(&"api://my-app".to_owned()));
        assert_eq!(microsoft.scope(), "widgets.read");
        assert_eq!(microsoft.new_accounts(), NewAccounts::Active);
    }

    #[test]
    fn rejects_unknown_or_empty_method_lists() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "password,saml")]),
            ["AUTH_METHODS"]
        );
        assert_eq!(fields(&[("AUTH_METHODS", " , ")]), ["AUTH_METHODS"]);
    }

    #[test]
    fn microsoft_needs_its_registration() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "microsoft")]),
            ["AUTH_MICROSOFT_TENANT_ID", "AUTH_MICROSOFT_CLIENT_ID"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "microsoft"),
                ("AUTH_MICROSOFT_TENANT_ID", "common"),
                ("AUTH_MICROSOFT_CLIENT_ID", CLIENT),
                ("AUTH_MICROSOFT_CLOUD", "azure"),
                ("AUTH_MICROSOFT_NEW_ACCOUNTS", "maybe"),
                ("AUTH_LOCKOUT_THRESHOLD", "0"),
            ]),
            [
                "AUTH_LOCKOUT_THRESHOLD",
                "AUTH_MICROSOFT_TENANT_ID",
                "AUTH_MICROSOFT_CLOUD",
                "AUTH_MICROSOFT_NEW_ACCOUNTS",
            ]
        );
        let error = AuthConfig::builder()
            .methods(vec![AuthMethod::Microsoft])
            .build()
            .expect_err("missing settings");
        assert_eq!(
            error.fields,
            ["AUTH_MICROSOFT_TENANT_ID", "AUTH_MICROSOFT_CLIENT_ID"]
        );
        let error = AuthConfig::builder()
            .methods(Vec::new())
            .build()
            .expect_err("no methods");
        assert_eq!(error.fields, ["AUTH_METHODS"]);
    }

    #[test]
    fn settings_of_disabled_methods_are_not_read() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_MICROSOFT_TENANT_ID", "not a guid"),
            ("AUTH_MICROSOFT_CLOUD", "azure"),
        ]))
        .expect("microsoft is off");
        assert!(config.microsoft().is_none());
        let microsoft = MicrosoftConfig::builder(TENANT, CLIENT)
            .build()
            .expect("valid");
        let config = builder().microsoft(microsoft).build().expect("valid");
        assert!(config.microsoft().is_none());
    }

    #[test]
    fn reads_every_email_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "email"),
            ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
            ("AUTH_EMAIL_SECRET", SECRET),
            ("AUTH_EMAIL_SECRET_PREVIOUS", PREVIOUS),
            ("AUTH_PRODUCT_NAME", "Example"),
            ("AUTH_EMAIL_NEW_ACCOUNTS", "pending"),
            ("AUTH_EMAIL_TTL_MINUTES", "10"),
            ("AUTH_EMAIL_PER_HOUR", "3"),
            ("AUTH_EMAIL_IP_PER_HOUR", "50"),
        ]))
        .expect("valid");
        assert!(config.sessions());
        let email = config.email().expect("email settings");
        assert_eq!(email.link_url(), "https://app.example/auth/email");
        assert_eq!(email.product(), Some("Example"));
        assert_eq!(email.new_accounts(), Signups::Pending);
        assert_eq!(email.ttl(), TimeDelta::minutes(10));
        assert_eq!(email.per_hour(), 3);
        assert_eq!(email.ip_per_hour(), 50);
        assert_eq!(email.max_attempts(), 5);
        let secrets: Vec<&[u8]> = email.secrets().collect();
        assert_eq!(secrets, [SECRET.as_bytes(), PREVIOUS.as_bytes()]);
        assert!(!format!("{config:?}").contains(SECRET));
        assert!(!format!("{config:?}").contains(PREVIOUS));
    }

    #[test]
    fn recovery_needs_password_sign_in() {
        let setup = format!("opaque-v1:{}", crate::values::base64::encode(&[9; 128]));
        let base = [
            ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
            ("AUTH_EMAIL_SECRET", SECRET),
            (
                "AUTH_PASSWORD_RECOVERY_URL",
                "https://app.example/auth/reset",
            ),
            ("AUTH_OPAQUE_SETUP", setup.as_str()),
        ];
        let read = |extra: &[(&str, &str)]| {
            let pairs: Vec<(&str, &str)> = base.iter().chain(extra).copied().collect();
            AuthConfig::parse(&env(&pairs))
        };
        let config = read(&[("AUTH_METHODS", "password,email")]).expect("valid");
        assert!(config.recovery());
        assert_eq!(
            config.email().and_then(EmailConfig::recovery_url),
            Some("https://app.example/auth/reset")
        );
        let error = read(&[("AUTH_METHODS", "email")]).expect_err("no password sign-in");
        assert_eq!(error.fields, ["AUTH_PASSWORD_RECOVERY_URL"]);
        // Without email sign-in the variable is not read.
        let config = read(&[("AUTH_METHODS", "password")]).expect("valid");
        assert!(!config.recovery());
    }

    const SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";
    const PREVIOUS: &str = "u8Rk2Lx7Pq1Wv5Nt9Yb3Hc6Gm0Df4Js2A";

    #[test]
    fn email_needs_a_valid_link_url_and_a_strong_secret() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "email")]),
            ["AUTH_EMAIL_LINK_URL", "AUTH_EMAIL_SECRET"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "email"),
                ("AUTH_EMAIL_LINK_URL", "http://app.example/auth"),
                ("AUTH_EMAIL_SECRET", SECRET),
                ("AUTH_EMAIL_NEW_ACCOUNTS", "maybe"),
                ("AUTH_EMAIL_TTL_MINUTES", "61"),
            ]),
            [
                "AUTH_EMAIL_LINK_URL",
                "AUTH_EMAIL_NEW_ACCOUNTS",
                "AUTH_EMAIL_TTL_MINUTES"
            ]
        );
        for weak in [
            "too-short-0123456789",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "abcabcabcabcabcabcabcabcabcabcabcabc",
            "changeme-Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0",
            "my-email-SECRET-Zq4Hk1Vb9zR7mT2xW8pL3",
            "Zq4Hk1Vb9zR7mT2x W8pL3nC6yF0dJ5sGa",
        ] {
            assert_eq!(
                fields(&[
                    ("AUTH_METHODS", "email"),
                    ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
                    ("AUTH_EMAIL_SECRET", weak),
                ]),
                ["AUTH_EMAIL_SECRET"],
                "{weak}"
            );
        }
        // The previous secret is held to the same rules and must differ from the current one.
        for previous in ["short", SECRET] {
            assert_eq!(
                fields(&[
                    ("AUTH_METHODS", "email"),
                    ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
                    ("AUTH_EMAIL_SECRET", SECRET),
                    ("AUTH_EMAIL_SECRET_PREVIOUS", previous),
                ]),
                ["AUTH_EMAIL_SECRET_PREVIOUS"],
                "{previous}"
            );
        }
        let error = AuthConfig::builder()
            .methods(vec![AuthMethod::Email])
            .build()
            .expect_err("no email settings");
        assert_eq!(error.fields, ["AUTH_EMAIL_LINK_URL"]);
        let config =
            AuthConfig::parse(&env(&[("AUTH_EMAIL_LINK_URL", "not a url")])).expect("email is off");
        assert!(config.email().is_none());
    }

    #[test]
    fn reads_every_oidc_variable() {
        let config = AuthConfig::parse(&env(&[
            ("AUTH_METHODS", "password,oidc"),
            ("AUTH_OIDC_ISSUER", "https://auth.example.com"),
            ("AUTH_OIDC_CLIENT_ID", "my-app"),
            ("AUTH_OIDC_NAME", "Example SSO"),
            ("AUTH_OIDC_ALGORITHMS", "es256, rs256"),
            ("AUTH_OIDC_CLOCK_SKEW_SECS", "30"),
            ("AUTH_OIDC_KEYS_URL", "https://keys.example.com/jwks"),
            ("AUTH_OIDC_NEW_ACCOUNTS", "active"),
            ("AUTH_OIDC_ISSUER_ALIASES", "auth.example.com"),
            ("AUTH_OIDC_HOSTED_DOMAINS", "Example.com, example.org"),
        ]))
        .expect("valid");
        assert!(config.sessions());
        let oidc = config.oidc().expect("enabled");
        assert_eq!(oidc.issuer(), "https://auth.example.com");
        assert_eq!(oidc.client_id(), "my-app");
        assert_eq!(oidc.name(), "Example SSO");
        assert_eq!(oidc.algorithms(), ["ES256", "RS256"]);
        assert_eq!(oidc.clock_skew(), TimeDelta::seconds(30));
        assert_eq!(oidc.keys_url(), Some("https://keys.example.com/jwks"));
        assert_eq!(oidc.new_accounts(), NewAccounts::Active);
        assert_eq!(oidc.aliases(), ["auth.example.com"]);
        assert_eq!(oidc.domains(), ["example.com", "example.org"]);
    }

    #[test]
    fn oidc_needs_a_valid_issuer_and_client() {
        assert_eq!(
            fields(&[("AUTH_METHODS", "oidc")]),
            ["AUTH_OIDC_ISSUER", "AUTH_OIDC_CLIENT_ID"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "oidc"),
                ("AUTH_OIDC_ISSUER", "http://auth.example.com"),
                ("AUTH_OIDC_CLIENT_ID", "my-app"),
                ("AUTH_OIDC_ALGORITHMS", "HS256,none"),
                ("AUTH_OIDC_CLOCK_SKEW_SECS", "9999"),
            ]),
            [
                "AUTH_OIDC_ISSUER",
                "AUTH_OIDC_ALGORITHMS",
                "AUTH_OIDC_CLOCK_SKEW_SECS"
            ]
        );
        let error = AuthConfig::builder()
            .methods(vec![AuthMethod::Oidc])
            .build()
            .expect_err("missing settings");
        assert_eq!(error.fields, ["AUTH_OIDC_ISSUER", "AUTH_OIDC_CLIENT_ID"]);
        // Settings of a disabled method are not read.
        let config = AuthConfig::parse(&env(&[("AUTH_OIDC_ISSUER", "nonsense")])).expect("off");
        assert!(config.oidc().is_none());
        assert!(config.sessions());
        let microsoft = AuthConfig::builder()
            .methods(vec![AuthMethod::Microsoft])
            .microsoft(
                MicrosoftConfig::builder(TENANT, CLIENT)
                    .build()
                    .expect("valid"),
            )
            .build()
            .expect("valid");
        assert!(!microsoft.sessions());
    }

    #[test]
    fn accepts_borrowed_maps() {
        let setup = setup();
        let env: HashMap<&str, &str> = HashMap::from([
            ("AUTH_REGISTRATION", "open"),
            ("AUTH_OPAQUE_SETUP", setup.as_str()),
        ]);
        assert_eq!(
            AuthConfig::parse(&env).expect("valid").registration(),
            Signups::Open
        );
    }

    #[test]
    fn builder_validates_settings_without_variables() {
        let error = builder()
            .failure_window(TimeDelta::zero())
            .touch_interval(TimeDelta::seconds(-1))
            .build()
            .expect_err("invalid");
        assert_eq!(error.fields, ["failure_window", "touch_interval"]);
        let config = builder()
            .registration(Signups::Open)
            .session_ttl(TimeDelta::hours(1))
            .session_max(TimeDelta::hours(2))
            .build()
            .expect("valid");
        assert_eq!(config.session_ttl(), TimeDelta::hours(1));
    }

    #[test]
    fn debug_hides_the_setup_token() {
        let config = builder()
            .setup_token("a-long-enough-setup-token")
            .build()
            .expect("valid");
        let debug = format!("{config:?}");
        assert!(!debug.contains("a-long-enough-setup-token"));
        assert!(debug.contains("***"));
    }
    #[test]
    fn passkey_sign_in_needs_security_keys() {
        let keys = [
            ("AUTH_MFA", "true"),
            ("AUTH_MFA_KEY", MFA_KEY),
            ("AUTH_MFA_WEBAUTHN", "true"),
            ("AUTH_WEBAUTHN_RP_ID", "example.com"),
            ("AUTH_WEBAUTHN_ORIGINS", "https://example.com"),
        ];
        assert_eq!(
            fields(&[("AUTH_METHODS", "passkey")]),
            ["AUTH_MFA_WEBAUTHN"]
        );
        assert_eq!(
            fields(&[
                ("AUTH_METHODS", "passkey"),
                ("AUTH_MFA", "true"),
                ("AUTH_MFA_KEY", MFA_KEY),
            ]),
            ["AUTH_MFA_WEBAUTHN"]
        );
        let mut pairs = keys.to_vec();
        pairs.push(("AUTH_METHODS", "email,passkey"));
        pairs.push(("AUTH_EMAIL_LINK_URL", "https://example.com/verify"));
        pairs.push(("AUTH_EMAIL_SECRET", "q7Zt3vLx9Rk2Wm8Pn4Hd6Fj1Bc5Gs0Ya"));
        let config = AuthConfig::parse(&env(&pairs)).expect("valid");
        assert!(config.sessions());
        assert_eq!(
            config.passkey().map(WebAuthnConfig::rp_id),
            Some("example.com")
        );
        let off = AuthConfig::parse(&env(&keys)).expect("valid");
        assert!(off.passkey().is_none());
        assert!(off.mfa().is_some_and(|mfa| !mfa.admin_reset()));
        let mut reset = keys.to_vec();
        reset.push(("AUTH_MFA_ADMIN_RESET", "true"));
        let config = AuthConfig::parse(&env(&reset)).expect("valid");
        assert!(config.mfa().is_some_and(MfaConfig::admin_reset));
        assert_eq!(
            fields(&[
                ("AUTH_MFA", "true"),
                ("AUTH_MFA_KEY", MFA_KEY),
                ("AUTH_MFA_ADMIN_RESET", "maybe"),
            ]),
            ["AUTH_MFA_ADMIN_RESET"]
        );
    }
}

//! `RsAuth::builder()`: the composition root. Wires the crypto and Postgres adapters (or the
//! ports a caller supplies) into the core services, and the Microsoft and OpenID Connect
//! verifiers only while their sign-in method is enabled.

use std::fmt;
use std::sync::Arc;

use rsauth_core::{
    AdminService, AuthConfig, AuthError, AuthMethod, AuthService, EmailService, Mailer, MfaService,
    MicrosoftService, OidcService, OpaqueService, PasswordService, Ports, RateLimiter,
    RecoveryService, SessionService, SignupService, VaultService,
};

/// Why [`RsAuthBuilder::build`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// Neither `pool()` nor `ports()` was called.
    #[error("RsAuth needs storage: call pool() or ports() on the builder before build()")]
    MissingStorage,

    /// Embedded migrations are not applied yet: run `rsauth::migrate` first.
    #[error("Auth schema is out of date: run migrations")]
    SchemaOutdated { pending: Vec<i64> },

    /// The database holds migrations this version does not know, for example after a rollback
    /// of the application. Safe to allow (`allow_newer_schema(true)`) only across releases that
    /// only added to the schema.
    #[error("Auth schema is newer than this version of rsauth")]
    SchemaNewer { unknown: Vec<i64> },

    /// Applied migrations differ from the embedded files, which a release never does.
    #[error("Auth schema does not match this version of rsauth: applied migrations changed")]
    SchemaChanged { changed: Vec<i64> },

    /// The configuration enables a sign-in method this build cannot serve: `microsoft` or
    /// `oidc` without its feature, custom ports without the storage it needs (identities, the
    /// record of exchanged ID tokens, email challenges), or `email` without a mailer (or, without
    /// the `crypto` feature, without a keyed hasher).
    #[error("The {method} sign-in method is enabled but {missing}")]
    MethodUnavailable {
        method: &'static str,
        missing: &'static str,
    },

    /// The vault is on (`AUTH_VAULT`) but custom ports have no vault storage, or (without the
    /// `crypto` feature) no digest.
    #[error("The vault is enabled but {missing}")]
    VaultUnavailable { missing: &'static str },

    /// Two-factor authentication is on (`AUTH_MFA`) but custom ports have no storage for it,
    /// or (without the `crypto` feature) no cipher; or security keys are on
    /// (`AUTH_MFA_WEBAUTHN`) but custom ports have no key storage, or (without the `webauthn`
    /// feature) no verifier.
    #[error("Two-factor authentication is enabled but {missing}")]
    MfaUnavailable { missing: &'static str },

    /// OPAQUE is on (`AUTH_PASSWORD_PROTOCOL` is `opaque` or `both`) but custom ports have no
    /// OPAQUE storage, or the rsauth `opaque` feature (the OPAQUE server) is off.
    #[error("OPAQUE password authentication is enabled but {missing}")]
    OpaqueUnavailable { missing: &'static str },

    /// Self-signup is on (`AUTH_SIGNUP_LINK_URL` is set) but no mailer is set, or custom ports
    /// have no signup storage.
    #[error("Self-signup is enabled but {missing}")]
    SignupUnavailable { missing: &'static str },

    /// The services could not start (for example the database is unreachable).
    #[error(transparent)]
    Auth(#[from] AuthError),
}

/// The configured library: the core services plus the HTTP router and guard (feature `axum`).
/// Cheap to clone; every clone shares the services and their in-memory limiters.
///
/// ```no_run
/// # use std::collections::HashMap;
/// # use rsauth::{AuthConfig, RsAuth};
/// # async fn example(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
/// rsauth::migrate(&pool).await?;
/// let env: HashMap<String, String> = std::env::vars().collect();
/// let auth = RsAuth::builder()
///     .pool(pool.clone())
///     .config(AuthConfig::parse(&env)?)
///     .build()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct RsAuth {
    auth: Arc<AuthService>,
    admin: Arc<AdminService>,
    limiter: Arc<RateLimiter>,
}

impl RsAuth {
    pub fn builder() -> RsAuthBuilder {
        RsAuthBuilder::default()
    }

    /// What every sign-in method shares: token verification, setup status, the caller's
    /// account, approval of pending accounts, and account reads for background work.
    pub fn service(&self) -> &Arc<AuthService> {
        &self.auth
    }

    /// Password sign-in (registration, sign-in, sessions, password changes), while `password`
    /// is enabled.
    pub fn password(&self) -> Option<&Arc<PasswordService>> {
        self.auth.password()
    }

    /// OPAQUE password authentication (ADR-011: registration, sign-in, password changes, and
    /// the move of classic accounts), while password sign-in is enabled and
    /// `AUTH_PASSWORD_PROTOCOL` is `opaque` or `both`.
    pub fn opaque(&self) -> Option<&Arc<OpaqueService>> {
        self.auth.opaque()
    }

    /// Microsoft sign-in (first-run setup with a Microsoft account), while `microsoft` is
    /// enabled. Its tokens are checked by [`AuthService::verify`] and the guard.
    pub fn microsoft(&self) -> Option<&Arc<MicrosoftService>> {
        self.auth.microsoft()
    }

    /// OpenID Connect sign-in (exchanging an ID token for a session, first-run setup), while
    /// `oidc` is enabled.
    pub fn oidc(&self) -> Option<&Arc<OidcService>> {
        self.auth.oidc()
    }

    /// Email sign-in (a code and a link mailed to the address, first-run setup, adding an
    /// address), while `email` is enabled.
    pub fn email(&self) -> Option<&Arc<EmailService>> {
        self.auth.email()
    }

    /// Password recovery by email (ADR-013), while `password` and `email` are enabled and
    /// `AUTH_PASSWORD_RECOVERY_URL` is set.
    pub fn recovery(&self) -> Option<&Arc<RecoveryService>> {
        self.auth.recovery()
    }

    /// Self-signup with administrator approval (ADR-014), while `AUTH_SIGNUP_LINK_URL` is set.
    pub fn signup(&self) -> Option<&Arc<SignupService>> {
        self.auth.signup()
    }

    /// The end-to-end encryption vault (ADR-007), while `AUTH_VAULT` is on.
    pub fn vault(&self) -> Option<&Arc<VaultService>> {
        self.auth.vault()
    }

    /// Two-factor authentication (ADR-008), while `AUTH_MFA` is on.
    pub fn mfa(&self) -> Option<&Arc<MfaService>> {
        self.auth.mfa()
    }

    /// The sessions of password, OpenID Connect, and email sign-in (the caller's list, sign-out,
    /// revocation), while any of them is enabled.
    pub fn sessions(&self) -> Option<&Arc<SessionService>> {
        self.auth.session_service()
    }

    /// Account administration (administrators only).
    pub fn admin(&self) -> &Arc<AdminService> {
        &self.admin
    }

    /// Per-IP request limits of the public routes.
    pub fn limiter(&self) -> &Arc<RateLimiter> {
        &self.limiter
    }

    pub fn config(&self) -> &AuthConfig {
        self.auth.config()
    }

    /// The `/auth/*` and `/admin/users` routes of the enabled sign-in methods, with their state
    /// applied, for any application state `S`: merge them into the application's
    /// `OpenApiRouter<S>` (and so its OpenAPI document), usually under `/api`.
    #[cfg(feature = "axum")]
    pub fn router<S>(&self) -> utoipa_axum::router::OpenApiRouter<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        rsauth_axum::router(self.state())
    }

    /// A layer that answers `401` unless the request carries a valid bearer token of an enabled
    /// sign-in method (and `403` for a pending account), and inserts [`crate::AuthUser`] for the
    /// handlers. See [`crate::Guard`] for the optional, pending, and minimum-role variants.
    #[cfg(feature = "axum")]
    pub fn guard(&self) -> rsauth_axum::Guard {
        rsauth_axum::Guard::new(self.auth.clone())
    }

    #[cfg(feature = "axum")]
    fn state(&self) -> rsauth_axum::AuthState {
        rsauth_axum::AuthState::new(self.auth.clone(), self.admin.clone(), self.limiter.clone())
    }
}

impl fmt::Debug for RsAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RsAuth")
            .field("config", self.config())
            .finish_non_exhaustive()
    }
}

/// Where the services keep their data.
#[derive(Default)]
enum Storage {
    #[default]
    Missing,
    #[cfg(feature = "postgres")]
    Pool(sqlx::PgPool),
    /// Boxed: `Ports` is much larger than a pool handle.
    Ports(Box<Ports>),
}

/// Builds a [`RsAuth`]. Call [`RsAuthBuilder::pool`] (or [`RsAuthBuilder::ports`]), then
/// [`RsAuthBuilder::build`]. Without [`RsAuthBuilder::config`] the defaults apply.
#[derive(Default)]
pub struct RsAuthBuilder {
    storage: Storage,
    config: Option<AuthConfig>,
    allow_newer_schema: bool,
    mailer: Option<Arc<dyn Mailer>>,
    #[cfg(feature = "microsoft")]
    microsoft_keys: Option<Arc<dyn rsauth_microsoft::KeySource>>,
    #[cfg(feature = "testing")]
    verifier: Option<Arc<dyn rsauth_core::IdentityVerifier>>,
    #[cfg(feature = "oidc")]
    oidc_documents: Option<Arc<dyn rsauth_oidc::DocumentSource>>,
    #[cfg(feature = "testing")]
    oidc_verifier: Option<Arc<dyn rsauth_core::IdentityVerifier>>,
    #[cfg(feature = "testing")]
    webauthn_verifier: Option<Arc<dyn rsauth_core::PasskeyVerifier>>,
}

impl RsAuthBuilder {
    /// Postgres storage on `pool` (the application's pool, or one to a separate database), with
    /// Argon2id password hashes, random session tokens, and the system clock. `build()` checks
    /// that the `auth` migrations are applied.
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn pool(mut self, pool: sqlx::PgPool) -> Self {
        self.storage = Storage::Pool(pool);
        self
    }

    /// Supplies every adapter: custom storage, or the in-memory fakes of the `testing` feature
    /// (`rsauth::testing::Fakes::ports()`). No schema check runs. Microsoft sign-in also
    /// needs `Ports::identities`; its token verifier is built from the configuration unless
    /// `Ports::microsoft` is set.
    #[must_use]
    pub fn ports(mut self, ports: Ports) -> Self {
        self.storage = Storage::Ports(Box::new(ports));
        self
    }

    /// The settings, from `AuthConfig::parse(&env)` or `AuthConfig::builder()`.
    #[must_use]
    pub fn config(mut self, config: AuthConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Starts even when the database holds `auth` migrations this version does not know (for
    /// example after rolling the application back). Safe only across releases whose changelog
    /// says they only added to the schema. Default `false`.
    #[must_use]
    pub fn allow_newer_schema(mut self, allow: bool) -> Self {
        self.allow_newer_schema = allow;
        self
    }

    /// How email sign-in and password recovery send their mail: the built-in SMTP mailer
    /// (`crate::smtp::SmtpMailer`, feature `smtp`) or the application's own [`Mailer`] (a mail
    /// provider's API, a queue). Required while `email` is enabled or self-signup is on
    /// (`AUTH_SIGNUP_LINK_URL`); unused otherwise.
    #[must_use]
    pub fn mailer(mut self, mailer: Arc<dyn Mailer>) -> Self {
        self.mailer = Some(mailer);
        self
    }

    /// Replaces the Microsoft token verifier altogether, also with [`RsAuthBuilder::pool`]:
    /// for integration tests against a real database that sign in without Microsoft (feature
    /// `testing`, so production builds cannot skip signature checks this way). Used only while
    /// Microsoft sign-in is enabled.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn microsoft_verifier(mut self, verifier: Arc<dyn rsauth_core::IdentityVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Where Microsoft sign-in gets the tenant's signing keys, instead of the built-in HTTPS
    /// client ([`crate::microsoft::HttpsKeys`]): a client of the application's own, or fixed
    /// keys. Used only while Microsoft sign-in is enabled.
    #[cfg(feature = "microsoft")]
    #[must_use]
    pub fn microsoft_keys(mut self, source: Arc<dyn rsauth_microsoft::KeySource>) -> Self {
        self.microsoft_keys = Some(source);
        self
    }

    /// Replaces the OpenID Connect ID token verifier altogether, also with
    /// [`RsAuthBuilder::pool`]: for integration tests against a real database that sign in
    /// without a provider (feature `testing`, so production builds cannot skip signature checks
    /// this way). Used only while OpenID Connect sign-in is enabled.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn oidc_verifier(mut self, verifier: Arc<dyn rsauth_core::IdentityVerifier>) -> Self {
        self.oidc_verifier = Some(verifier);
        self
    }

    /// Replaces the WebAuthn verifier altogether, also with [`RsAuthBuilder::pool`]: for
    /// integration tests against a real database that register keys without an authenticator,
    /// such as with `rsauth::testing::FakeKeys` (feature `testing`, so production builds cannot
    /// skip signature checks this way). Used only while security keys are on.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn webauthn_verifier(mut self, verifier: Arc<dyn rsauth_core::PasskeyVerifier>) -> Self {
        self.webauthn_verifier = Some(verifier);
        self
    }

    /// Where OpenID Connect sign-in gets the provider's discovery document and key set,
    /// instead of the built-in HTTPS client ([`crate::oidc::HttpsDocuments`]): a client of the
    /// application's own, or fixed documents. Used only while OpenID Connect sign-in is enabled.
    #[cfg(feature = "oidc")]
    #[must_use]
    pub fn oidc_documents(mut self, source: Arc<dyn rsauth_oidc::DocumentSource>) -> Self {
        self.oidc_documents = Some(source);
        self
    }

    /// Checks the schema (Postgres storage), then starts the services of the enabled sign-in
    /// methods (`AUTH_METHODS`) and only those. While no active administrator exists and no
    /// setup token is configured, the service generates one and logs it once
    /// (`rsauth.setup.token-issued`); configure `AUTH_SETUP_TOKEN` when several instances run.
    ///
    /// Needs a reachable database (the schema check, and an administrator count without a
    /// configured setup token, run here without retries): with a lazy pool, call it once the
    /// database answers. Microsoft's signing keys are fetched on the first Microsoft token, and
    /// the OpenID Connect provider's metadata and keys on the first ID token, not here.
    pub async fn build(self) -> Result<RsAuth, BuildError> {
        let config = self.config.unwrap_or_default();
        let ports = match self.storage {
            Storage::Missing => return Err(BuildError::MissingStorage),
            #[cfg(feature = "postgres")]
            Storage::Pool(pool) => {
                check_schema(&pool, self.allow_newer_schema).await?;
                postgres_ports(pool, &config)
            }
            Storage::Ports(ports) => *ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.verifier {
            Some(verifier) if config.enabled(AuthMethod::Microsoft) => ports.microsoft(verifier),
            _ => ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.oidc_verifier {
            Some(verifier) if config.enabled(AuthMethod::Oidc) => ports.oidc(verifier),
            _ => ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.webauthn_verifier {
            Some(verifier) if webauthn(&config) => ports.webauthn(verifier),
            _ => ports,
        };
        let ports = match self.mailer {
            Some(mailer) if config.enabled(AuthMethod::Email) || config.signup().is_some() => {
                ports.mailer(mailer)
            }
            _ => ports,
        };
        // Codes and link tokens are hashed with HMAC-SHA256 unless the ports bring their own.
        #[cfg(feature = "crypto")]
        let ports = if config.enabled(AuthMethod::Email) && ports.keyed.is_none() {
            ports.keyed(Arc::new(rsauth_crypto::HmacHasher))
        } else {
            ports
        };
        // Proofs of key possession are hashed with SHA-256 unless the ports bring their own.
        #[cfg(feature = "crypto")]
        let ports = if config.vault() && ports.digest.is_none() {
            ports.digest(Arc::new(rsauth_crypto::ShaDigest))
        } else {
            ports
        };
        // Authenticator secrets and recovery codes use the default cipher unless the ports bring
        // their own.
        #[cfg(feature = "crypto")]
        let ports = if config.mfa().is_some() && ports.mfa_crypto.is_none() {
            ports.mfa_crypto(Arc::new(rsauth_crypto::MfaCipher))
        } else {
            ports
        };
        // Security keys use the built-in WebAuthn verifier unless the ports bring their own.
        #[cfg(feature = "webauthn")]
        let ports = if webauthn(&config) && ports.webauthn.is_none() {
            ports.webauthn(Arc::new(rsauth_webauthn::WebAuthnVerifier::new()))
        } else {
            ports
        };
        // OPAQUE uses the built-in server unless the ports bring their own.
        #[cfg(feature = "opaque")]
        let ports = if config.password_protocol().opaque() && ports.opaque.is_none() {
            ports.opaque(Arc::new(rsauth_opaque::Server::new()))
        } else {
            ports
        };
        #[cfg(feature = "microsoft")]
        let ports = microsoft_ports(ports, &config, self.microsoft_keys)?;
        #[cfg(feature = "oidc")]
        let ports = oidc_ports(ports, &config, self.oidc_documents)?;
        if config.enabled(AuthMethod::Oidc) {
            if ports.oidc.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Oidc.as_str(),
                    missing: "the rsauth `oidc` feature is off",
                });
            }
            if ports.identities.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Oidc.as_str(),
                    missing: "the ports have no identity storage (Ports::identities)",
                });
            }
            if ports.replays.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Oidc.as_str(),
                    missing: "the ports have no record of exchanged ID tokens (Ports::replays)",
                });
            }
        }
        if config.enabled(AuthMethod::Email) {
            if ports.mailer.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Email.as_str(),
                    missing: "no mailer is set (RsAuthBuilder::mailer)",
                });
            }
            if ports.emails.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Email.as_str(),
                    missing: "the ports have no email storage (Ports::emails)",
                });
            }
            if ports.keyed.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Email.as_str(),
                    missing: "the ports have no keyed hasher (Ports::keyed)",
                });
            }
        }
        if config.enabled(AuthMethod::Microsoft) {
            if ports.microsoft.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Microsoft.as_str(),
                    missing: "the rsauth `microsoft` feature is off",
                });
            }
            if ports.identities.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Microsoft.as_str(),
                    missing: "the ports have no identity storage (Ports::identities)",
                });
            }
        }
        if config.vault() {
            if ports.vaults.is_none() {
                return Err(BuildError::VaultUnavailable {
                    missing: "the ports have no vault storage (Ports::vaults)",
                });
            }
            if ports.digest.is_none() {
                return Err(BuildError::VaultUnavailable {
                    missing: "the ports have no digest (Ports::digest)",
                });
            }
        }
        if config.mfa().is_some() {
            if ports.mfa.is_none() {
                return Err(BuildError::MfaUnavailable {
                    missing: "the ports have no two-factor storage (Ports::mfa)",
                });
            }
            if ports.mfa_crypto.is_none() {
                return Err(BuildError::MfaUnavailable {
                    missing: "the ports have no two-factor cipher (Ports::mfa_crypto)",
                });
            }
        }
        if webauthn(&config) {
            if ports.passkeys.is_none() {
                return Err(BuildError::MfaUnavailable {
                    missing: "security keys are on but the ports have no key storage \
                              (Ports::passkeys)",
                });
            }
            if ports.webauthn.is_none() {
                return Err(BuildError::MfaUnavailable {
                    missing: "security keys are on but the rsauth `webauthn` feature is off",
                });
            }
        }
        if config.password_protocol().opaque() {
            if ports.opaque_records.is_none() {
                return Err(BuildError::OpaqueUnavailable {
                    missing: "the ports have no OPAQUE storage (Ports::opaque_records)",
                });
            }
            if ports.opaque.is_none() {
                return Err(BuildError::OpaqueUnavailable {
                    missing: "the rsauth `opaque` feature is off",
                });
            }
        }
        if config.signup().is_some() {
            if ports.mailer.is_none() {
                return Err(BuildError::SignupUnavailable {
                    missing: "no mailer is set (RsAuthBuilder::mailer)",
                });
            }
            if ports.signups.is_none() {
                return Err(BuildError::SignupUnavailable {
                    missing: "the ports have no signup storage (Ports::signups)",
                });
            }
        }
        let limiter = RateLimiter::new(ports.clock.clone(), config.rate_limit_per_minute());
        let admin = AdminService::new(ports.clone(), &config);
        let auth = AuthService::new(ports, config).await?;
        Ok(RsAuth {
            auth: Arc::new(auth),
            admin: Arc::new(admin),
            limiter: Arc::new(limiter),
        })
    }
}

impl fmt::Debug for RsAuthBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let storage = match self.storage {
            Storage::Missing => "missing",
            #[cfg(feature = "postgres")]
            Storage::Pool(_) => "postgres",
            Storage::Ports(_) => "ports",
        };
        formatter
            .debug_struct("RsAuthBuilder")
            .field("storage", &storage)
            .field("config", &self.config)
            .field("allow_newer_schema", &self.allow_newer_schema)
            .field("mailer", &self.mailer.is_some())
            .finish_non_exhaustive()
    }
}

/// Whether security keys are a second factor (`AUTH_MFA` and `AUTH_MFA_WEBAUTHN`).
fn webauthn(config: &AuthConfig) -> bool {
    config.mfa().is_some_and(|mfa| mfa.webauthn().is_some())
}

/// The schema check at startup (see "Upgrades and Compatibility" in the design).
#[cfg(feature = "postgres")]
async fn check_schema(pool: &sqlx::PgPool, allow_newer: bool) -> Result<(), BuildError> {
    let status = rsauth_postgres::schema_status(pool).await?;
    if !status.changed.is_empty() {
        return Err(BuildError::SchemaChanged {
            changed: status.changed,
        });
    }
    if !status.pending.is_empty() {
        return Err(BuildError::SchemaOutdated {
            pending: status.pending,
        });
    }
    if !status.unknown.is_empty() {
        if !allow_newer {
            return Err(BuildError::SchemaNewer {
                unknown: status.unknown,
            });
        }
        tracing::warn!(unknown = ?status.unknown, "rsauth.schema.newer-allowed");
    }
    Ok(())
}

/// The Postgres repositories with the default crypto adapters, plus identity storage while
/// Microsoft or OpenID Connect sign-in is enabled, the record of exchanged ID tokens while
/// OpenID Connect sign-in is, email storage while email sign-in is, vault storage while the
/// vault is on, two-factor storage while `AUTH_MFA` is on, security key storage while
/// `AUTH_MFA_WEBAUTHN` is on too, OPAQUE storage while `AUTH_PASSWORD_PROTOCOL` includes
/// OPAQUE, and signup requests while `AUTH_SIGNUP_LINK_URL` is set.
#[cfg(feature = "postgres")]
fn postgres_ports(pool: sqlx::PgPool, config: &AuthConfig) -> Ports {
    let ports = Ports::new(
        Arc::new(rsauth_postgres::SqlxUserRepository::new(pool.clone())),
        Arc::new(rsauth_postgres::SqlxSessionRepository::new(pool.clone())),
        Arc::new(rsauth_crypto::Argon2Hasher::new()),
        Arc::new(rsauth_crypto::RandomTokens),
        Arc::new(rsauth_core::SystemClock),
    );
    let ports = if config.enabled(AuthMethod::Email) {
        ports.emails(Arc::new(rsauth_postgres::SqlxEmailRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    let ports = if config.vault() {
        ports.vaults(Arc::new(rsauth_postgres::SqlxVaultRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    let ports = if config.mfa().is_some() {
        ports.mfa(Arc::new(rsauth_postgres::SqlxMfaRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    let ports = if webauthn(config) {
        ports.passkeys(Arc::new(rsauth_postgres::SqlxPasskeyRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    let ports = if config.password_protocol().opaque() {
        ports.opaque_records(Arc::new(rsauth_postgres::SqlxOpaqueRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    let ports = if config.signup().is_some() {
        ports.signups(Arc::new(rsauth_postgres::SqlxSignupRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    let ports = if config.enabled(AuthMethod::Oidc) {
        ports.replays(Arc::new(rsauth_postgres::SqlxReplayRepository::new(
            pool.clone(),
        )))
    } else {
        ports
    };
    if config.enabled(AuthMethod::Microsoft) || config.enabled(AuthMethod::Oidc) {
        ports.identities(Arc::new(rsauth_postgres::SqlxIdentityRepository::new(pool)))
    } else {
        ports
    }
}

/// `ports` with the Microsoft token verifier while Microsoft sign-in is enabled and the ports
/// have none: on the keys from `source`, or fetched over HTTPS.
#[cfg(feature = "microsoft")]
fn microsoft_ports(
    ports: Ports,
    config: &AuthConfig,
    source: Option<Arc<dyn rsauth_microsoft::KeySource>>,
) -> Result<Ports, BuildError> {
    let Some(settings) = config.microsoft() else {
        return Ok(ports);
    };
    if ports.microsoft.is_some() {
        return Ok(ports);
    }
    let verifier = match source {
        Some(source) => rsauth_microsoft::MicrosoftVerifier::with_source(settings, source),
        None => rsauth_microsoft::MicrosoftVerifier::new(settings)?,
    };
    Ok(ports.microsoft(Arc::new(verifier)))
}

/// `ports` with the OpenID Connect ID token verifier while OpenID Connect sign-in is enabled and
/// the ports have none: on the documents from `source`, or fetched over HTTPS.
#[cfg(feature = "oidc")]
fn oidc_ports(
    ports: Ports,
    config: &AuthConfig,
    source: Option<Arc<dyn rsauth_oidc::DocumentSource>>,
) -> Result<Ports, BuildError> {
    let Some(settings) = config.oidc() else {
        return Ok(ports);
    };
    if ports.oidc.is_some() {
        return Ok(ports);
    }
    let verifier = match source {
        Some(source) => rsauth_oidc::OidcVerifier::with_source(settings, source),
        None => rsauth_oidc::OidcVerifier::new(settings)?,
    };
    Ok(ports.oidc(Arc::new(verifier)))
}

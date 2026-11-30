//! `RustAuth::builder()`: the composition root. Wires the crypto and Postgres adapters (or the
//! ports a caller supplies) into the core services, and the Microsoft verifier only while
//! Microsoft sign-in is enabled.

use std::fmt;
use std::sync::Arc;

use rustauth_core::{
    AdminService, AuthConfig, AuthError, AuthMethod, AuthService, MicrosoftService,
    PasswordService, Ports, RateLimiter,
};

/// Why [`RustAuthBuilder::build`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// Neither `pool()` nor `ports()` was called.
    #[error("RustAuth needs storage: call pool() or ports() on the builder before build()")]
    MissingStorage,

    /// Embedded migrations are not applied yet: run `rustauth::migrate` first.
    #[error("Auth schema is out of date: run migrations")]
    SchemaOutdated { pending: Vec<i64> },

    /// The database holds migrations this version does not know, for example after a rollback
    /// of the application. Safe to allow (`allow_newer_schema(true)`) only across releases that
    /// only added to the schema.
    #[error("Auth schema is newer than this version of rustauth")]
    SchemaNewer { unknown: Vec<i64> },

    /// Applied migrations differ from the embedded files, which a release never does.
    #[error("Auth schema does not match this version of rustauth: applied migrations changed")]
    SchemaChanged { changed: Vec<i64> },

    /// The configuration enables a sign-in method this build cannot serve: `microsoft` without
    /// the `microsoft` feature, or custom ports without the identity storage it needs.
    #[error("The {method} sign-in method is enabled but {missing}")]
    MethodUnavailable {
        method: &'static str,
        missing: &'static str,
    },

    /// The services could not start (for example the database is unreachable).
    #[error(transparent)]
    Auth(#[from] AuthError),
}

/// The configured library: the core services plus the HTTP router and guard (feature `axum`).
/// Cheap to clone; every clone shares the services and their in-memory limiters.
///
/// ```no_run
/// # use std::collections::HashMap;
/// # use rustauth::{AuthConfig, RustAuth};
/// # async fn example(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
/// rustauth::migrate(&pool).await?;
/// let env: HashMap<String, String> = std::env::vars().collect();
/// let auth = RustAuth::builder()
///     .pool(pool.clone())
///     .config(AuthConfig::parse(&env)?)
///     .build()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct RustAuth {
    auth: Arc<AuthService>,
    admin: Arc<AdminService>,
    limiter: Arc<RateLimiter>,
}

impl RustAuth {
    pub fn builder() -> RustAuthBuilder {
        RustAuthBuilder::default()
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

    /// Microsoft sign-in (first-run setup with a Microsoft account), while `microsoft` is
    /// enabled. Its tokens are checked by [`AuthService::verify`] and the guard.
    pub fn microsoft(&self) -> Option<&Arc<MicrosoftService>> {
        self.auth.microsoft()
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
        rustauth_axum::router(self.state())
    }

    /// A layer that answers `401` unless the request carries a valid bearer token of an enabled
    /// sign-in method (and `403` for a pending account), and inserts [`crate::AuthUser`] for the
    /// handlers. See [`crate::Guard`] for the optional, pending, and minimum-role variants.
    #[cfg(feature = "axum")]
    pub fn guard(&self) -> rustauth_axum::Guard {
        rustauth_axum::Guard::new(self.auth.clone())
    }

    #[cfg(feature = "axum")]
    fn state(&self) -> rustauth_axum::AuthState {
        rustauth_axum::AuthState::new(self.auth.clone(), self.admin.clone(), self.limiter.clone())
    }
}

impl fmt::Debug for RustAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RustAuth")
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
    Ports(Ports),
}

/// Builds a [`RustAuth`]. Call [`RustAuthBuilder::pool`] (or [`RustAuthBuilder::ports`]), then
/// [`RustAuthBuilder::build`]. Without [`RustAuthBuilder::config`] the defaults apply.
#[derive(Default)]
pub struct RustAuthBuilder {
    storage: Storage,
    config: Option<AuthConfig>,
    allow_newer_schema: bool,
    #[cfg(feature = "microsoft")]
    microsoft_keys: Option<Arc<dyn rustauth_microsoft::KeySource>>,
    #[cfg(feature = "testing")]
    verifier: Option<Arc<dyn rustauth_core::IdentityVerifier>>,
}

impl RustAuthBuilder {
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
    /// (`rustauth::testing::Fakes::ports()`). No schema check runs. Microsoft sign-in also
    /// needs `Ports::identities`; its token verifier is built from the configuration unless
    /// `Ports::microsoft` is set.
    #[must_use]
    pub fn ports(mut self, ports: Ports) -> Self {
        self.storage = Storage::Ports(ports);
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

    /// Replaces the Microsoft token verifier altogether, also with [`RustAuthBuilder::pool`]:
    /// for integration tests against a real database that sign in without Microsoft (feature
    /// `testing`, so production builds cannot skip signature checks this way). Used only while
    /// Microsoft sign-in is enabled.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn microsoft_verifier(
        mut self,
        verifier: Arc<dyn rustauth_core::IdentityVerifier>,
    ) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Where Microsoft sign-in gets the tenant's signing keys, instead of the built-in HTTPS
    /// client ([`crate::microsoft::HttpsKeys`]): a client of the application's own, or fixed
    /// keys. Used only while Microsoft sign-in is enabled.
    #[cfg(feature = "microsoft")]
    #[must_use]
    pub fn microsoft_keys(mut self, source: Arc<dyn rustauth_microsoft::KeySource>) -> Self {
        self.microsoft_keys = Some(source);
        self
    }

    /// Checks the schema (Postgres storage), then starts the services of the enabled sign-in
    /// methods (`AUTH_METHODS`) and only those. While no active administrator exists and no
    /// setup token is configured, the service generates one and logs it once
    /// (`rustauth.setup.token-issued`); configure `AUTH_SETUP_TOKEN` when several instances run.
    ///
    /// Needs a reachable database (the schema check, and an administrator count without a
    /// configured setup token, run here without retries): with a lazy pool, call it once the
    /// database answers. Microsoft's signing keys are fetched on the first Microsoft token, not
    /// here.
    pub async fn build(self) -> Result<RustAuth, BuildError> {
        let config = self.config.unwrap_or_default();
        let ports = match self.storage {
            Storage::Missing => return Err(BuildError::MissingStorage),
            #[cfg(feature = "postgres")]
            Storage::Pool(pool) => {
                check_schema(&pool, self.allow_newer_schema).await?;
                postgres_ports(pool, &config)
            }
            Storage::Ports(ports) => ports,
        };
        #[cfg(feature = "testing")]
        let ports = match self.verifier {
            Some(verifier) if config.enabled(AuthMethod::Microsoft) => ports.microsoft(verifier),
            _ => ports,
        };
        #[cfg(feature = "microsoft")]
        let ports = microsoft_ports(ports, &config, self.microsoft_keys)?;
        if config.enabled(AuthMethod::Microsoft) {
            if ports.microsoft.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Microsoft.as_str(),
                    missing: "the rustauth `microsoft` feature is off",
                });
            }
            if ports.identities.is_none() {
                return Err(BuildError::MethodUnavailable {
                    method: AuthMethod::Microsoft.as_str(),
                    missing: "the ports have no identity storage (Ports::identities)",
                });
            }
        }
        let limiter = RateLimiter::new(ports.clock.clone(), config.rate_limit_per_minute());
        let admin = AdminService::new(ports.clone(), &config);
        let auth = AuthService::new(ports, config).await?;
        Ok(RustAuth {
            auth: Arc::new(auth),
            admin: Arc::new(admin),
            limiter: Arc::new(limiter),
        })
    }
}

impl fmt::Debug for RustAuthBuilder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let storage = match self.storage {
            Storage::Missing => "missing",
            #[cfg(feature = "postgres")]
            Storage::Pool(_) => "postgres",
            Storage::Ports(_) => "ports",
        };
        formatter
            .debug_struct("RustAuthBuilder")
            .field("storage", &storage)
            .field("config", &self.config)
            .field("allow_newer_schema", &self.allow_newer_schema)
            .finish_non_exhaustive()
    }
}

/// The schema check at startup (see "Upgrades and Compatibility" in the design).
#[cfg(feature = "postgres")]
async fn check_schema(pool: &sqlx::PgPool, allow_newer: bool) -> Result<(), BuildError> {
    let status = rustauth_postgres::schema_status(pool).await?;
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
        tracing::warn!(unknown = ?status.unknown, "rustauth.schema.newer-allowed");
    }
    Ok(())
}

/// The Postgres repositories with the default crypto adapters, plus identity storage while
/// Microsoft sign-in is enabled.
#[cfg(feature = "postgres")]
fn postgres_ports(pool: sqlx::PgPool, config: &AuthConfig) -> Ports {
    let ports = Ports::new(
        Arc::new(rustauth_postgres::SqlxUserRepository::new(pool.clone())),
        Arc::new(rustauth_postgres::SqlxSessionRepository::new(pool.clone())),
        Arc::new(rustauth_crypto::Argon2Hasher::new()),
        Arc::new(rustauth_crypto::RandomTokens),
        Arc::new(rustauth_core::SystemClock),
    );
    if config.enabled(AuthMethod::Microsoft) {
        ports.identities(Arc::new(rustauth_postgres::SqlxIdentityRepository::new(
            pool,
        )))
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
    source: Option<Arc<dyn rustauth_microsoft::KeySource>>,
) -> Result<Ports, BuildError> {
    let Some(settings) = config.microsoft() else {
        return Ok(ports);
    };
    if ports.microsoft.is_some() {
        return Ok(ports);
    }
    let verifier = match source {
        Some(source) => rustauth_microsoft::MicrosoftVerifier::with_source(settings, source),
        None => rustauth_microsoft::MicrosoftVerifier::new(settings)?,
    };
    Ok(ports.microsoft(Arc::new(verifier)))
}

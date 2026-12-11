//! RsAuth: reusable authentication and authorization for Rust applications on sqlx and Postgres.
//!
//! This facade is the only supported Rust surface; the inner crates (`rsauth-core`,
//! `rsauth-crypto`, `rsauth-postgres`, `rsauth-contracts`, `rsauth-axum`) may change in
//! any release. It holds [`RsAuth::builder()`], which wires the crypto and Postgres adapters
//! into the core services, [`migrate`], and the types applications use, re-exported by name.
//!
//! The library is functions first: [`AuthService`] (`auth.service()`), the services of the enabled
//! sign-in methods ([`OpaqueService`] at `auth.opaque()` for passwords, [`MicrosoftService`] at
//! `auth.microsoft()`, [`OidcService`] at `auth.oidc()`, [`EmailService`] at `auth.email()`),
//! the sessions of password, OpenID Connect, and email sign-in ([`SessionService`] at
//! `auth.sessions()`), and [`AdminService`]
//! (`auth.admin()`) hold every operation, along with the end-to-end encryption vault
//! ([`VaultService`] at `auth.vault()`, while `AUTH_VAULT` is on), two-factor authentication
//! ([`MfaService`] at `auth.mfa()`, while `AUTH_MFA` is on, with security keys while
//! `AUTH_MFA_WEBAUTHN` is on too), passkey sign-in ([`PasskeyService`] at `auth.passkey()`,
//! while `passkey` is enabled), and
//! [`bearer`], [`client_ip`], [`AuthError::status`], and [`AuthError::public_message`] read and
//! answer requests on plain strings, so any HTTP framework (or none) can use them. The axum
//! adapter (routes, guard layer, extractors), the Microsoft verifier, and the OpenID Connect
//! verifier are the opt-in `axum`, `microsoft`, and `oidc` features; see the README and
//! `docs/integration.md` for them.
//!
//! ```no_run
//! use std::collections::HashMap;
//! use std::net::IpAddr;
//!
//! use rsauth::{AuthConfig, AuthError, ClientInfo, Principal, RsAuth, SignIn, bearer, client_ip};
//!
//! /// Your framework's middleware: the caller of a request, from its `Authorization` header.
//! async fn caller(auth: &RsAuth, authorization: Option<&str>) -> Result<Principal, AuthError> {
//!     let token = authorization.and_then(bearer).ok_or(AuthError::Unauthorized)?;
//!     auth.service().verify(token).await
//! }
//!
//! /// Your framework's error response: the status, a message safe to show, and the stable code.
//! /// `401` answers add `WWW-Authenticate: Bearer`, and `429` answers `Retry-After`.
//! fn answer(error: &AuthError) -> (u16, String, &'static str) {
//!     (error.status(), error.public_message(), error.code())
//! }
//!
//! # async fn example(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
//! // In the migrate step: the `auth` schema first, then the application's own migrations.
//! rsauth::migrate(&pool).await?;
//!
//! let env: HashMap<String, String> = std::env::vars().collect();
//! let auth = RsAuth::builder()
//!     .pool(pool.clone())
//!     .config(AuthConfig::parse(&env)?)
//!     .build()
//!     .await?;
//!
//! // Sign in. A handler reads these from its request: the connection's own address, every
//! // `X-Forwarded-For` header line in order, and the `User-Agent`.
//! let peer: Option<IpAddr> = Some("203.0.113.9".parse()?);
//! let ip = client_ip(peer, Vec::<&str>::new(), auth.config().trusted_proxies());
//! let client = ClientInfo::new(ip, "example-agent/1.0");
//! auth.limiter().check(client.ip())?; // per-IP request limit of the public operations
//! // Passwords use OPAQUE: the client sends its credential request, then its finalization, and
//! // the server never sees the password (`rsauth::opaque::Login` is a Rust client).
//! # let (request, finalization) = (vec![0_u8], vec![0_u8]);
//! let opaque = auth.opaque().ok_or("password sign-in is off")?; // `AUTH_METHODS`
//! let step = opaque.login_start("alice", &request, &client).await?;
//! // ... the client finishes its half with `step.response` ...
//! let proven = opaque
//!     .login_finish(step.token.expose(), &finalization, &client)
//!     .await?;
//! // `proven.rekey`: the record predates a setup rotation; register it again (ADR-017).
//! let signed = match proven.outcome {
//!     SignIn::Session(signed) => signed,
//!     _ => return Err("a second step follows (`AUTH_MFA`)".into()),
//! };
//! let header = format!("Bearer {}", signed.token.expose()); // what the client sends back
//!
//! // Every later request: verify the token (`principal.require(Role::Manager)` checks a role),
//! // and answer a failure with `answer(&error)`.
//! let principal = caller(&auth, Some(&header)).await?;
//! let sessions = auth.sessions().ok_or("no session sign-in")?;
//! sessions.logout(&principal).await?;
//! # Ok(())
//! # }
//! ```
//!
//! Features:
//!
//! - `postgres` (default): Postgres storage and the schema check at startup; turns on `migrate`
//!   and `crypto`.
//! - `opaque` (default): OPAQUE, the only password protocol (ADR-011): the server on opaque-ke
//!   and a Rust client of the same suite (`opaque`). Without it `password` cannot be enabled.
//! - `axum` (opt-in): HTTP routes, guard layer, and extractors for axum applications; turns on
//!   `contracts`.
//! - `migrate`: only `migrate` and `schema_status`, for a crate that runs the migrate step
//!   (`default-features = false, features = ["migrate"]` pulls in no HTTP, OpenAPI, or hashing
//!   crates).
//! - `contracts`: the request and response DTOs (`contracts`).
//! - `microsoft` (opt-in): Microsoft sign-in's token verifier (`microsoft`), with the HTTPS
//!   client for the tenant's signing keys. Whether it runs is decided at startup
//!   (`AUTH_METHODS`).
//! - `oidc` (opt-in): OpenID Connect sign-in's ID token verifier (`oidc`), with the HTTPS client
//!   for the provider's discovery document and signing keys. Whether it runs is decided at
//!   startup (`AUTH_METHODS`).
//! - `smtp` (opt-in): the built-in SMTP mailer (`smtp`, ADR-013) on lettre, configured by the
//!   `AUTH_SMTP_*` variables.
//! - `crypto`: random tokens, the keyed hasher, the digest, and the two-factor cipher in `ports`,
//!   for custom storage.
//! - `testing`: in-memory fakes of every port (`testing`), for application tests.
//! - `ts`: `ts_rs::TS` derives on the contracts; turns on `contracts`.
//! - `webauthn` (opt-in): the WebAuthn verifier of security keys and passkeys (`webauthn`), on
//!   ring without OpenSSL and without IO. Whether security keys are a second factor is decided
//!   at startup (`AUTH_MFA_WEBAUTHN`).
//! - `vault` (opt-in): the client side of the end-to-end encryption vault (`vault`): data key,
//!   slots, seal, proof, recovery keys, and record encryption, for Rust and WebAssembly clients
//!   (`default-features = false, features = ["vault"]` builds for `wasm32-unknown-unknown`).
//!
//! Sign-in methods are chosen at startup with `AUTH_METHODS` (any of `password`, `microsoft`,
//! `oidc`, and `email`). Email sign-in and password recovery mail through a [`Mailer`]
//! ([`RsAuthBuilder::mailer`]): the application's own, or the built-in SMTP mailer of the `smtp`
//! feature (`smtp::SmtpMailer`).
//! A method that is not enabled gets no service, no routes, and no token checks: its code never
//! runs.
//!
//! See `docs/integration.md` for the integration guide and `docs/design/rsauth.md` for the design.

mod builder;

pub use crate::builder::{BuildError, RsAuth, RsAuthBuilder};
pub use rsauth_core::{
    AdminService, Assurance, AuthConfig, AuthConfigBuilder, AuthError, AuthMethod, AuthResult,
    AuthService, ClientInfo, ConfigError, Delivery, DisplayName, Email, EmailBuilder, EmailConfig,
    EmailService, IpRange, Lockout, Mail, Mailer, MicrosoftBuilder, MicrosoftCloud,
    MicrosoftConfig, MicrosoftService, NewAccounts, OIDC_ALGORITHMS, OidcBuilder, OidcConfig,
    OidcProvider, OidcService, Page, Password, Principal, Purpose, RateLimiter, RecoveryService,
    Role, Session, SessionId, SessionService, SessionToken, SetupStatus, SignedIn, Signups, User,
    UserChanges, UserId, Username, bearer, client_ip,
};
/// Security keys and passkeys as a second factor (ADR-009), while `AUTH_MFA_WEBAUTHN` is on:
/// the relying party, the options for the browser, the browser's responses
/// ([`check_credential`] and [`check_prf`], then [`Attestation::decode`] or
/// [`Assertion::decode`]; with the `contracts` feature, `Attestation::try_from(&credential)` does
/// all three), and the stored keys.
pub use rsauth_core::{
    Assertion, Attestation, CreationOptions, KeyDescriptor, MAX_PASSKEYS, Passkey, PasskeyId,
    RequestOptions, WebAuthnBuilder, WebAuthnConfig, check_credential, check_prf,
};
/// Self-signup with administrator approval (ADR-014), while `AUTH_SIGNUP_LINK_URL` is set.
pub use rsauth_core::{
    Decided, MAX_NOTE_CHARS, Notice, Review, SignupBuilder, SignupConfig, SignupInput,
    SignupRequest, SignupService, Verdict,
};
/// Passkey sign-in (ADR-015): [`PasskeyService`] at `auth.passkey()` while `passkey` is enabled,
/// and the start of a sign-in it returns.
pub use rsauth_core::{PasskeyService, PasskeyStart};

/// base64url without padding (RFC 4648, section 5), the text form of every binary WebAuthn and
/// vault value: `encode`, and a strict `decode` that accepts only the canonical form.
pub mod base64url {
    pub use rsauth_core::values::base64::{decode, encode};
}
/// Password sign-in over OPAQUE (ADR-011): [`OpaqueService`] at `auth.opaque()` while `password`
/// is enabled, what the round trips return (a sign-in's [`OpaqueSignIn`] carries the rekey token
/// of a rotation, ADR-017), the enrollments administrators hand out ([`AdminService::invite`],
/// [`AdminService::enroll`]), and the records per server setup
/// ([`AdminService::opaque_records`]).
pub use rsauth_core::{
    Enrollment, Invitee, OpaqueChange, OpaqueService, OpaqueSignIn, OpaqueStep, RecordCounts,
};
/// Two-factor authentication (ADR-008): [`MfaService`] at `auth.mfa()` while `AUTH_MFA` is on,
/// its configuration, the sign-in outcome with a second step, and what it returns.
pub use rsauth_core::{
    FactorKind, MfaBuilder, MfaConfig, MfaProof, MfaService, MfaStep, MfaSummary, SignIn, TotpSetup,
};
/// The end-to-end encryption vault (ADR-007): [`VaultService`] at `auth.vault()` while
/// `AUTH_VAULT` is on, its inputs, and what it returns.
pub use rsauth_core::{
    KdfInput, KeySlot, NewVault, Rotation, SlotInput, SlotKind, Vault, VaultChange, VaultService,
    VaultStatus,
};

#[cfg(feature = "axum")]
pub use rsauth_axum::{
    ADMIN_TAG, AUTH_TAG, AuthUser, Guard, GuardService, HttpError, JsonBody, OptionalAuthUser,
    QueryParams, REQUEST_ID_HEADER, SECURITY_SCHEME, request_scope,
};

#[cfg(feature = "migrate")]
pub use rsauth_postgres::{SchemaStatus, migrate, schema_status};

/// The version of this library, from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Request and response DTOs of the auth routes (camelCase JSON, `utoipa::ToSchema`, and
/// `ts_rs::TS` under the `ts` feature), for clients and for applications that export them.
#[cfg(feature = "contracts")]
pub mod contracts {
    pub use rsauth_contracts::{
        ChangeVaultRequest, CreateVaultRequest, DisableVaultRequest, RotateVaultRequest, VaultKdf,
        VaultNextResponse, VaultResponse, VaultSlotKind, VaultSlotRequest, VaultSlotResponse,
    };
    pub use rsauth_contracts::{
        DetailsResponse, EmailConfirmRequest, EmailSetupRequest, EmailStartRequest,
        EmailStartResponse, EmailVerifyRequest, EnrollmentResponse, ErrorResponse,
        InviteUserRequest, ListResponse, ListUsersQuery, MicrosoftSetupRequest,
        OidcProviderResponse, OidcSessionRequest, OidcSetupRequest, OpaqueRecordsResponse,
        SessionResponse, SetupStatusResponse, SignInMethod, SignInResponse, UpdateProfileRequest,
        UpdateUserRequest, UserResponse, UserRole,
    };
    pub use rsauth_contracts::{
        MfaChallengeResponse, MfaCodeRequest, MfaFactor, MfaStatus, MfaSummaryResponse,
        MfaVerifyRequest, RecoveryCodesResponse, TotpBeginRequest, TotpConfirmRequest,
        TotpSetupResponse,
    };
    pub use rsauth_contracts::{
        OpaqueEnrollFinishRequest, OpaqueEnrollStartRequest, OpaqueEnrollStartResponse,
        OpaqueLoginFinishRequest, OpaqueLoginStartRequest, OpaqueLoginStartResponse,
        OpaquePasswordFinishRequest, OpaquePasswordStartRequest, OpaquePasswordStartResponse,
        OpaqueRegisterFinishRequest, OpaqueRegisterStartRequest, OpaqueRegisterStartResponse,
        OpaqueRekeyFinishRequest, OpaqueRekeyStartRequest,
    };
    pub use rsauth_contracts::{
        PUBLIC_KEY, PasskeyBeginResponse, PasskeyFinishRequest, PasskeyRenameRequest,
        PasskeyResponse, WebAuthnAssertionResponse, WebAuthnAttestationResponse,
        WebAuthnAuthentication, WebAuthnAuthenticatorSelection, WebAuthnBeginRequest,
        WebAuthnCreationExtensions, WebAuthnCreationOptions, WebAuthnCredentialDescriptor,
        WebAuthnCredentialParameters, WebAuthnCredentialProperties, WebAuthnExtensionResults,
        WebAuthnPrfOutputs, WebAuthnRegisterBeginRequest, WebAuthnRegisterRequest,
        WebAuthnRegistration, WebAuthnRelyingParty, WebAuthnRequestOptions, WebAuthnStepUpRequest,
        WebAuthnUser, WebAuthnVerifyRequest,
    };

    /// Reading OPAQUE messages (base64url) with the field's name in the error.
    pub mod opaque {
        pub use rsauth_contracts::opaque::decode;
    }
}

/// The ports the services run on, for [`RsAuthBuilder::ports`]: custom storage, or the fakes
/// from [`testing`]. The default crypto adapters are here too, to combine with custom storage.
pub mod ports {
    pub use rsauth_core::{
        ALGORITHMS, Added, Ceremony, CeremonyPurpose, EDDSA, ES256, Expectation, NewCredential,
        PasskeyChallenge, PasskeyRepository, PasskeyVerifier, RS256, Rejection, Removal, Verified,
    };
    pub use rsauth_core::{
        Admission, Attempt, Challenge, ChallengeId, ChallengeKey, Clock, EmailRepository, Identity,
        IdentityKey, IdentityRepository, IdentityVerifier, KeyedHasher, NewUser, Ports, Provider,
        RegisterPolicy, ReplayRepository, Reservation, SessionRepository, SignupRepository,
        Subject, SystemClock, TokenHash, TokenIssuer, UserPatch, UserRepository,
    };
    pub use rsauth_core::{
        CredentialId, Digest, KdfParams, Kid, Label, PrfSalt, Proof, RpId, Salt, Scheme, Seal,
        SlotId, VaultRepository, Verifier, Wrap,
    };
    pub use rsauth_core::{
        Factors, MfaChallenge, MfaCrypto, MfaPurpose, MfaRepository, TotpFactor,
    };
    pub use rsauth_core::{
        NewRecord, OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueRepository, OpaqueServer,
        OpaqueState,
    };
    #[cfg(feature = "crypto")]
    pub use rsauth_crypto::{HmacHasher, MfaCipher, RandomTokens, ShaDigest};
}

/// In-memory fakes of every port, for tests without Postgres:
/// `RsAuth::builder().ports(Fakes::new().ports())`. Never use them in production: the OPAQUE
/// fake keeps passwords in the clear and the tokens are predictable.
#[cfg(feature = "testing")]
pub mod testing {
    pub use rsauth_core::testing::{
        FAKE_ISSUER, FAKE_PRESENT, FAKE_TENANT, FakeClock, FakeKeys, FakeMailer, FakeOpaque,
        FakeTokens, FakeVerifier, Fakes, MemoryStore,
    };
}

/// Microsoft sign-in's token verifier and the sources of the tenant's signing keys, for
/// [`RsAuthBuilder::microsoft_keys`] or custom ports. The builder makes the default verifier
/// from the configuration.
#[cfg(feature = "microsoft")]
pub mod microsoft {
    pub use rsauth_microsoft::{HttpsKeys, KeySource, MicrosoftVerifier};
}

/// OpenID Connect sign-in's ID token verifier and the sources of the provider's documents, for
/// [`RsAuthBuilder::oidc_documents`] or custom ports. The builder makes the default verifier
/// from the configuration.
#[cfg(feature = "oidc")]
pub mod oidc {
    pub use rsauth_oidc::{DocumentSource, HttpsDocuments, OidcVerifier};
}

/// The built-in SMTP mailer (ADR-013): [`smtp::SmtpConfig`] reads the `AUTH_SMTP_*` variables,
/// and [`smtp::SmtpMailer`] implements [`Mailer`] for [`RsAuthBuilder::mailer`].
#[cfg(feature = "smtp")]
pub mod smtp {
    pub use rsauth_smtp::{SmtpBuilder, SmtpConfig, SmtpMailer};
}

/// The WebAuthn verifier of security keys and passkeys (ADR-009), for custom ports. The builder
/// sets it while `AUTH_MFA_WEBAUTHN` is on.
#[cfg(feature = "webauthn")]
pub mod webauthn {
    pub use rsauth_webauthn::WebAuthnVerifier;
}

/// OPAQUE (ADR-011): the server the builder sets while password sign-in is on,
/// [`generate_setup`](opaque::generate_setup) for `AUTH_OPAQUE_SETUP`, and a Rust client of the
/// same suite ([`Registration`](opaque::Registration), [`Login`](opaque::Login)) for native
/// clients, tools, and tests. Browsers use `@serenity-kit/opaque` with its defaults: see
/// `docs/integration.md`, "OPAQUE Password Authentication".
#[cfg(feature = "opaque")]
pub mod opaque {
    pub use rsauth_opaque::{
        ClientError, LoggedIn, Login, Registered, Registration, SUITE, Server, generate_setup,
    };
}

/// The client side of the end-to-end encryption vault (ADR-007), for applications' clients
/// (native, Tauri, WebAssembly): see `docs/integration.md`, "Encrypting Application Data".
#[cfg(feature = "vault")]
pub mod vault {
    pub use rsauth_vault::{
        Change, Changes, DataKey, Disable, Header, KdfParams, Keys, Kid, NewVault,
        RECORD_ALGORITHM, Random, RecoveryKey, Rotation, SCHEME, Secret, Slot, SlotKind,
        VAULT_SCHEME, VaultError, check_rp_id, encoding, frame, new_id, new_prf_salt, password,
        prf, unlock,
    };

    #[cfg(feature = "vault-os")]
    pub use rsauth_vault::OsRandom;
}

#[cfg(test)]
mod fixture;
#[cfg(all(test, feature = "opaque"))]
mod opaque_flow;
#[cfg(test)]
mod plain;
#[cfg(all(test, feature = "axum"))]
mod tests;

/// The README's Rust examples, compiled as doctests so they cannot drift from the facade. One of
/// them uses the axum adapter.
#[cfg(all(doctest, feature = "axum"))]
#[doc = include_str!("../../../README.md")]
struct ReadmeExample;

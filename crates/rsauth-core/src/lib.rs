//! RsAuth domain layer: value objects, entities, ports, services, and `AuthError`.
//!
//! Services hold their ports as `Arc<dyn Trait>` (bundled in [`Ports`]). Adapter crates implement
//! the ports (`rsauth-crypto` for password hashing and session tokens, `rsauth-postgres` for
//! storage, `rsauth-microsoft` for Microsoft access tokens, `rsauth-oidc` for OpenID Connect ID
//! tokens), and the `rsauth` facade wires them together. Mail goes out through the application's
//! [`Mailer`]. Each sign-in method has its own service ([`PasswordService`],
//! [`MicrosoftService`], [`OidcService`], [`EmailService`]), built only while the configuration
//! enables it; [`SessionService`] serves the sessions of password, OpenID Connect, and email
//! sign-in.
//!
//! This crate must not depend on HTTP, database, OpenAPI, TypeScript, or hashing crates, or on any
//! other rsauth crate (`make boundaries`). See `docs/design/rsauth.md` for the domain model.
//!
//! [`bearer`] and [`client_ip`] read a request on plain strings and addresses, and
//! [`AuthError::status`] and [`AuthError::public_message`] answer one, so applications on any
//! HTTP framework (or none) handle requests the way the axum adapter does.
//!
//! The `testing` feature adds in-memory fakes of every port ([`testing`]) for unit tests here, in
//! the adapter crates, and in applications.

pub mod config;
pub mod entities;
pub mod error;
pub mod ports;
pub mod request;
pub mod services;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod totp;
pub mod values;

pub use crate::config::{
    AuthConfig, AuthConfigBuilder, ConfigError, EmailBuilder, EmailConfig, MfaBuilder, MfaConfig,
    MicrosoftBuilder, MicrosoftCloud, MicrosoftConfig, NewAccounts, OIDC_ALGORITHMS, OidcBuilder,
    OidcConfig, PasswordProtocol, SignupBuilder, SignupConfig, Signups, WebAuthnBuilder,
    WebAuthnConfig,
};
pub use crate::entities::{
    ALGORITHMS, Added, Assertion, Attestation, Ceremony, CeremonyPurpose, CreationOptions, EDDSA,
    ES256, Expectation, KeyDescriptor, MAX_PASSKEYS, NewCredential, PUBLIC_KEY, Passkey, RS256,
    Rejection, Removal, RequestOptions, Verified, check_credential, check_prf,
};
pub use crate::entities::{
    Admission, Attempt, Challenge, ChallengeKey, Factors, Identity, IdentityKey, KeySlot, Lockout,
    MAX_NOTE_CHARS, MfaChallenge, MfaPurpose, NewPassword, NewRecord, NewUser, OpaqueEnrollment,
    OpaquePurpose, OpaqueRecord, OpaqueState, PasswordCredential, Principal, Provider, Purpose,
    RegisterPolicy, Reservation, Session, SignupRequest, Subject, TotpFactor, User, UserPatch,
    Vault, VaultStatus, Verdict,
};
pub use crate::error::{AuthError, AuthResult, BoxError};
pub use crate::ports::{
    Clock, Digest, EmailRepository, IdentityRepository, IdentityVerifier, KeyedHasher, Mail,
    Mailer, MfaCrypto, MfaRepository, OpaqueRepository, OpaqueServer, PasskeyRepository,
    PasskeyVerifier, PasswordHasher, Ports, ReplayRepository, SessionRepository, SignupRepository,
    SystemClock, TokenIssuer, UserRepository, VaultRepository,
};
pub use crate::request::{bearer, client_ip};
pub use crate::services::{
    AdminService, AuthService, Decided, Delivery, EmailService, Enrollment, Invitee, KdfInput,
    LoginGuard, MfaProof, MfaService, MfaStep, MfaSummary, MicrosoftService, NewAccount, NewVault,
    Notice, OidcProvider, OidcService, OpaqueChange, OpaqueService, OpaqueStep, PasswordService,
    RateLimiter, RecoveryService, Registration, Review, Rotation, SessionService, SetupStatus,
    SignIn, SignedIn, SignupInput, SignupService, Slot, SlotInput, TotpSetup, UserChanges,
    VaultChange, VaultService,
};
pub use crate::values::{
    Assurance, AuthMethod, ChallengeId, ClientInfo, CredentialId, DisplayName, Email, FactorKind,
    IpRange, KdfParams, Kid, Label, Page, PasskeyId, Password, PrfSalt, Proof, Role, RpId, Salt,
    Scheme, Seal, SessionId, SessionToken, SlotId, SlotKind, TokenHash, UserId, Username, Verifier,
    Wrap,
};

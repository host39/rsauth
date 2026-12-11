//! Use cases over the ports. One service per sign-in method, each built only while its method is
//! enabled: `OpaqueService` (password sign-in with OPAQUE: registration, sign-in, password
//! changes, enrollments), `MicrosoftService` (Microsoft Entra ID access tokens), and `OidcService` (an OpenID
//! Connect ID token exchanged for a session), and `EmailService` (a code or link mailed to an
//! address). `SessionService` serves the sessions that password
//! and OpenID Connect sign-in issue. `AuthService` holds the enabled ones and serves what they
//! share (token dispatch, setup status, the caller's account, approval); `AdminService` administers accounts with the last-administrator guard;
//! `LoginGuard` is the account lockout and per-IP failure limit of password sign-in; and
//! `RateLimiter` limits the public routes. `VaultService` keeps end-to-end encryption keys while
//! `AUTH_VAULT` is on, and `MfaService` the second factors while `AUTH_MFA` is on.
//! `PasskeyService` signs in with a discoverable passkey while `passkey` is enabled.

mod admin;
mod auth;
mod email;
#[cfg(test)]
mod fixture;
mod guard;
mod inputs;
mod limiter;
mod mfa;
mod microsoft;
mod oidc;
mod opaque;
mod passkey;
mod sessions;
mod setup;
mod shared;
mod signup;
mod stepup;
mod vault;

pub use crate::services::admin::AdminService;
pub use crate::services::auth::AuthService;
pub use crate::services::email::{Delivery, EmailService, RecoveryService};
pub use crate::services::guard::{LoginGuard, Slot};
pub use crate::services::inputs::{
    Enrollment, Invitee, MfaProof, MfaStep, MfaSummary, OidcProvider, OpaqueChange, OpaqueSignIn,
    OpaqueStep, PasskeyStart, RecordCounts, SetupStatus, SignIn, SignedIn, TotpSetup, UserChanges,
};
pub use crate::services::limiter::RateLimiter;
pub use crate::services::mfa::MfaService;
pub use crate::services::microsoft::MicrosoftService;
pub use crate::services::oidc::OidcService;
pub use crate::services::opaque::OpaqueService;
pub use crate::services::passkey::PasskeyService;
pub use crate::services::sessions::SessionService;
pub use crate::services::signup::{Decided, Notice, Review, SignupInput, SignupService};
pub use crate::services::vault::{
    KdfInput, NewVault, Rotation, SlotInput, VaultChange, VaultService,
};

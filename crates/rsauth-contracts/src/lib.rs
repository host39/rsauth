//! RsAuth HTTP contracts: request and response DTOs.
//!
//! - JSON fields are camelCase on the wire, and every type derives `utoipa::ToSchema` (schemas
//!   are named `rsauth.*`, so they cannot collide with an application's own schemas when it
//!   merges the auth routes into its OpenAPI document).
//! - Success bodies use the RustInit template's envelopes ([`DetailsResponse`] and
//!   [`ListResponse`]) and failures its [`ErrorResponse`], so applications parse one shape.
//! - Under the `ts` feature the types derive `ts_rs::TS`. `make contracts` exports them to
//!   `packages/contracts/ts/generated/`, which the Zod schemas in `packages/contracts/ts/index.ts`
//!   must satisfy.
//!
//! This crate must not depend on database or HTTP framework crates (`make boundaries`).

pub mod admin;
pub mod auth;
pub mod email;
pub mod envelopes;
pub mod error;
pub mod mfa;
pub mod opaque;
pub mod signup;
pub mod user;
pub mod vault;
pub mod webauthn;

pub use crate::admin::{
    CreateUserRequest, EnrollmentResponse, InviteUserRequest, ListUsersQuery, UpdateUserRequest,
};
pub use crate::auth::{
    ChangePasswordRequest, LoginRequest, MicrosoftSetupRequest, OidcProviderResponse,
    OidcSessionRequest, OidcSetupRequest, RegisterRequest, SessionResponse, SetupStatusResponse,
    SignInMethod, SignInResponse, Signups, UpdateProfileRequest,
};
pub use crate::email::{
    EmailConfirmRequest, EmailSetupRequest, EmailStartRequest, EmailStartResponse,
    EmailVerifyRequest, PasswordResetRequest,
};
pub use crate::envelopes::{DetailsResponse, ListResponse};
pub use crate::error::ErrorResponse;
pub use crate::mfa::{
    MfaChallengeResponse, MfaCodeRequest, MfaFactor, MfaStatus, MfaSummaryResponse,
    MfaVerifyRequest, RecoveryCodesResponse, TotpBeginRequest, TotpConfirmRequest,
    TotpSetupResponse,
};
pub use crate::opaque::{
    OpaqueEnrollFinishRequest, OpaqueEnrollStartRequest, OpaqueEnrollStartResponse,
    OpaqueLoginFinishRequest, OpaqueLoginStartRequest, OpaqueLoginStartResponse,
    OpaquePasswordFinishRequest, OpaquePasswordStartRequest, OpaquePasswordStartResponse,
    OpaqueRegisterFinishRequest, OpaqueRegisterStartRequest, OpaqueRegisterStartResponse,
    OpaqueUpgradeFinishRequest, OpaqueUpgradeStartRequest, PasswordProtocol,
};
pub use crate::signup::{
    SignupDecisionResponse, SignupReviewResponse, SignupSubmitRequest, SignupTokenRequest,
    SignupVerdict,
};
pub use crate::user::{UserResponse, UserRole};
pub use crate::vault::{
    ChangeVaultRequest, CreateVaultRequest, DisableVaultRequest, RotateVaultRequest, VaultKdf,
    VaultNextResponse, VaultResponse, VaultSlotKind, VaultSlotRequest, VaultSlotResponse,
};
pub use crate::webauthn::{
    PUBLIC_KEY, PasskeyRenameRequest, PasskeyResponse, WebAuthnAssertionResponse,
    WebAuthnAttestationResponse, WebAuthnAuthentication, WebAuthnAuthenticatorSelection,
    WebAuthnBeginRequest, WebAuthnCreationExtensions, WebAuthnCreationOptions,
    WebAuthnCredentialDescriptor, WebAuthnCredentialParameters, WebAuthnCredentialProperties,
    WebAuthnExtensionResults, WebAuthnPrfOutputs, WebAuthnRegisterBeginRequest,
    WebAuthnRegisterRequest, WebAuthnRegistration, WebAuthnRelyingParty, WebAuthnRequestOptions,
    WebAuthnStepUpRequest, WebAuthnUser, WebAuthnVerifyRequest,
};

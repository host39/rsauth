//! `/auth/mfa/*`: two-factor authentication (ADR-008). Mounted only while `AUTH_MFA` is on.
//!
//! `POST /auth/mfa/verify` is public and rate limited. `POST /auth/mfa/totp/begin` and
//! `POST /auth/mfa/totp/confirm` work signed in, or public with the challenge of an enrollment
//! step (rate limited either way). The other routes need a signed-in caller. The routes that
//! take a fresh second factor ([`MfaCodeRequest`]) accept a code or, while security keys are on,
//! a security key's assertion (`routes::webauthn`).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, MfaCodeRequest, MfaVerifyRequest, RecoveryCodesResponse,
    SignInResponse, TotpBeginRequest, TotpConfirmRequest, TotpSetupResponse,
};
use rsauth_core::{AuthError, TotpSetup};

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody, OptionalAuthUser};
use crate::routes::convert::to_sign_in;
use crate::routes::webauthn::Fresh;
use crate::state::AuthState;

type Details<T> = Json<DetailsResponse<T>>;

fn details<T>(data: T) -> Details<T> {
    Json(DetailsResponse { data })
}

fn to_setup(setup: TotpSetup) -> TotpSetupResponse {
    TotpSetupResponse {
        secret: setup.secret,
        uri: setup.uri,
    }
}

/// Finishes a sign-in that answered `202` with `mfa_required`: the challenge and a current
/// authenticator code or an unused recovery code.
#[utoipa::path(
    post,
    path = "/auth/mfa/verify",
    operation_id = "rsauth_mfa_verify",
    tag = "rsauth.auth",
    request_body = MfaVerifyRequest,
    responses(
        (status = 200, description = "Signed in with two factors", body = DetailsResponse<SignInResponse>),
        (status = 401, description = "Wrong, replayed, or expired code, or an unknown, expired, or spent challenge (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many wrong codes for the account (`MFA_LOCKED`), or too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn verify(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<MfaVerifyRequest>,
) -> Result<Details<SignInResponse>, HttpError> {
    let signed = state
        .mfa()?
        .verify(&body.challenge, &body.code, &client)
        .await?;
    Ok(details(to_sign_in(&signed)))
}

/// Raises the caller's session to `aal2` with a second factor (a code, or a security key's
/// assertion), for the sensitive operations that answer `STEP_UP_REQUIRED`.
#[utoipa::path(
    post,
    path = "/auth/mfa/step-up",
    operation_id = "rsauth_mfa_step_up",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = MfaCodeRequest,
    responses(
        (status = 400, description = "Not exactly one of `code` and `credential`, or a malformed credential (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 204, description = "Stepped up"),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or a wrong or replayed code (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session, or a sign-in method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No authenticator (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 429, description = "Too many wrong codes (`MFA_LOCKED`) or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn step_up(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<MfaCodeRequest>,
) -> Result<StatusCode, HttpError> {
    let fresh = Fresh::read(body)?;
    state.mfa()?.step_up(&user, fresh.proof(), &client).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts enrolling an authenticator app: a new secret to type in or scan, shown once. Signed in
/// (with a recent step-up while the account has a security key, otherwise a recent sign-in), or
/// with the challenge of an enrollment step. The route sits behind
/// the optional guard, so a pending account's token is treated as no token.
#[utoipa::path(
    post,
    path = "/auth/mfa/totp/begin",
    operation_id = "rsauth_mfa_totp_begin",
    tag = "rsauth.auth",
    security((), ("bearerAuth" = [])),
    request_body = TotpBeginRequest,
    responses(
        (status = 200, description = "The new secret", body = DetailsResponse<TotpSetupResponse>),
        (status = 401, description = "No valid token and no challenge (`UNAUTHORIZED`; the token of a pending account counts as none here), no recent step-up while the account has a security key (`STEP_UP_REQUIRED`), otherwise a sign-in older than `AUTH_RECENT_SIGNIN_MINUTES` (`REAUTH_REQUIRED`), or an unknown, expired, or spent challenge (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 409, description = "An authenticator is set up already (`FACTOR_EXISTS`)", body = ErrorResponse),
        (status = 429, description = "Too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn begin(
    State(state): State<AuthState>,
    OptionalAuthUser(user): OptionalAuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<TotpBeginRequest>,
) -> Result<Details<TotpSetupResponse>, HttpError> {
    let mfa = state.mfa()?;
    let setup = match (body.challenge, user) {
        (Some(challenge), _) => mfa.enroll(&challenge, &client).await?,
        (None, Some(user)) => mfa.begin(&user).await?,
        (None, None) => return Err(AuthError::Unauthorized.into()),
    };
    Ok(details(to_setup(setup)))
}

/// Confirms the new authenticator with a current code. Signed in: the other sessions end and the
/// current one becomes `aal2` (`204`). With an enrollment challenge: every session ends and the
/// answer is a new `aal2` session (`200`).
#[utoipa::path(
    post,
    path = "/auth/mfa/totp/confirm",
    operation_id = "rsauth_mfa_totp_confirm",
    tag = "rsauth.auth",
    security((), ("bearerAuth" = [])),
    request_body = TotpConfirmRequest,
    responses(
        (status = 200, description = "Enrolled through a challenge and signed in", body = DetailsResponse<SignInResponse>),
        (status = 204, description = "Enrolled; the current session is now `aal2`"),
        (status = 401, description = "No token and no challenge (`UNAUTHORIZED`), or a wrong code or an unknown, expired, or spent challenge (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No authenticator waits for confirmation (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 409, description = "An authenticator is set up already (`FACTOR_EXISTS`)", body = ErrorResponse),
        (status = 429, description = "Too many wrong codes (`MFA_LOCKED`), or too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn confirm(
    State(state): State<AuthState>,
    OptionalAuthUser(user): OptionalAuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<TotpConfirmRequest>,
) -> Result<Response, HttpError> {
    let mfa = state.mfa()?;
    match (body.challenge, user) {
        (Some(challenge), _) => {
            let signed = mfa.finish(&challenge, &body.code, &client).await?;
            Ok(details(to_sign_in(&signed)).into_response())
        }
        (None, Some(user)) => {
            mfa.confirm(&user, &body.code, &client).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        (None, None) => Err(AuthError::Unauthorized.into()),
    }
}

/// Removes the caller's authenticator and its recovery codes, and signs out the other sessions.
/// Needs a recent step-up and a fresh code.
#[utoipa::path(
    delete,
    path = "/auth/mfa/totp",
    operation_id = "rsauth_mfa_totp_remove",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = MfaCodeRequest,
    responses(
        (status = 400, description = "Not exactly one of `code` and `credential`, or a malformed credential (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 204, description = "Removed"),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), no recent step-up (`STEP_UP_REQUIRED`), or a wrong code (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No authenticator (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 422, description = "The caller's role requires two-factor authentication (`LAST_FACTOR`)", body = ErrorResponse),
        (status = 429, description = "Too many wrong codes (`MFA_LOCKED`) or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn remove(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<MfaCodeRequest>,
) -> Result<StatusCode, HttpError> {
    let fresh = Fresh::read(body)?;
    state.mfa()?.remove(&user, fresh.proof(), &client).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Generates new recovery codes, shown once; earlier ones stop working. Needs a recent step-up
/// and a fresh code.
#[utoipa::path(
    post,
    path = "/auth/mfa/recovery-codes",
    operation_id = "rsauth_mfa_recovery_generate",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = MfaCodeRequest,
    responses(
        (status = 400, description = "Not exactly one of `code` and `credential`, or a malformed credential (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 200, description = "The new codes", body = DetailsResponse<RecoveryCodesResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), no recent step-up (`STEP_UP_REQUIRED`), or a wrong code (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No authenticator (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 429, description = "Too many wrong codes (`MFA_LOCKED`) or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn generate(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<MfaCodeRequest>,
) -> Result<Details<RecoveryCodesResponse>, HttpError> {
    let fresh = Fresh::read(body)?;
    let codes = state.mfa()?.generate(&user, fresh.proof(), &client).await?;
    Ok(details(RecoveryCodesResponse { codes }))
}

/// Deletes the caller's recovery codes. Needs a recent step-up and a fresh code.
#[utoipa::path(
    delete,
    path = "/auth/mfa/recovery-codes",
    operation_id = "rsauth_mfa_recovery_clear",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = MfaCodeRequest,
    responses(
        (status = 400, description = "Not exactly one of `code` and `credential`, or a malformed credential (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 204, description = "Deleted"),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), no recent step-up (`STEP_UP_REQUIRED`), or a wrong code (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No authenticator (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 429, description = "Too many wrong codes (`MFA_LOCKED`) or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn clear(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<MfaCodeRequest>,
) -> Result<StatusCode, HttpError> {
    let fresh = Fresh::read(body)?;
    state.mfa()?.clear(&user, fresh.proof(), &client).await?;
    Ok(StatusCode::NO_CONTENT)
}

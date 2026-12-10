//! `/auth/email/*`: the routes of email sign-in. Mounted only while `email` is enabled.
//!
//! `start` answers `202` before anything that depends on the address runs: the delivery (account
//! lookup, challenge, mail) is spawned after the checks, so the answer and its timing are the
//! same for every address. The link in the mail opens a page of the application, which POSTs the
//! token to `verify` when the person presses its button; RsAuth serves no HTML.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use rsauth_contracts::{
    DetailsResponse, EmailConfirmRequest, EmailSetupRequest, EmailStartRequest, EmailStartResponse,
    EmailVerifyRequest, ErrorResponse, MfaChallengeResponse, SignInResponse, UserResponse,
};
use rsauth_core::{AuthError, Delivery};

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody};
use crate::routes::convert::{to_outcome, to_user};
use crate::state::AuthState;

/// Runs a delivery after the answer, detached from the request. Its failures are logged by
/// `Delivery::send` (`rsauth.email.delivery-failed`).
pub(crate) fn spawn(delivery: Delivery) -> EmailStartResponse {
    let expires_in_secs = delivery.lifetime().num_seconds().unsigned_abs();
    tokio::spawn(async move {
        let _ = delivery.send().await;
    });
    EmailStartResponse { expires_in_secs }
}

/// Mails a sign-in code and link to the address. The answer is the same whether or not the
/// address has an account, and whether or not a mail was sent.
#[utoipa::path(
    post,
    path = "/auth/email/start",
    operation_id = "rsauth_email_start",
    tag = "rsauth.auth",
    request_body = EmailStartRequest,
    responses(
        (status = 202, description = "If the address may sign in, a code and link are on their way", body = DetailsResponse<EmailStartResponse>),
        (status = 400, description = "Not a valid email address, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn start(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailStartRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<EmailStartResponse>>), HttpError> {
    let delivery = state.email()?.start(&body.email, &client)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(DetailsResponse {
            data: spawn(delivery),
        }),
    ))
}

/// Redeems a mailed challenge for a session: `{ email, code }` from the mail, or `{ token }`
/// from the link. The first sign-in of an address without an account creates one when the
/// server allows it.
#[utoipa::path(
    post,
    path = "/auth/email/verify",
    operation_id = "rsauth_email_verify",
    tag = "rsauth.auth",
    request_body = EmailVerifyRequest,
    responses(
        (status = 200, description = "Signed in; `user.pending` tells whether the account waits for approval", body = DetailsResponse<SignInResponse>),
        (status = 202, description = "Correct code or link; a second step follows (`mfa_required` or `mfa_enrollment_required`)", body = DetailsResponse<MfaChallengeResponse>),
        (status = 400, description = "Neither or both forms, an invalid address, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Wrong, expired, used, or superseded code or link (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`), or the address has no account and sign-ups are off (`REGISTRATION_CLOSED`)", body = ErrorResponse),
        (status = 429, description = "Too many requests or failed attempts from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn verify(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailVerifyRequest>,
) -> Result<Response, HttpError> {
    let email = state.email()?;
    let outcome = match body {
        EmailVerifyRequest {
            email: None,
            code: None,
            token: Some(token),
        } => email.redeem_token(&token, &client).await?,
        EmailVerifyRequest {
            email: Some(address),
            code: Some(code),
            token: None,
        } => email.redeem_code(&address, &code, &client).await?,
        EmailVerifyRequest { token: Some(_), .. } => {
            return Err(AuthError::validation(
                "token",
                "Send either the email address and code, or the token.",
            )
            .into());
        }
        EmailVerifyRequest { email: None, .. } => {
            return Err(AuthError::validation("email", "Email address is missing.").into());
        }
        EmailVerifyRequest { .. } => {
            return Err(AuthError::validation("code", "Code is missing.").into());
        }
    };
    Ok(to_outcome(outcome)?)
}

/// Mails a code to a new address of the caller, to confirm it with `POST /auth/email/confirm`.
/// Needs a recent sign-in (the session was created within `AUTH_RECENT_SIGNIN_MINUTES`), and is
/// limited per client IP, per mailbox, and per account.
#[utoipa::path(
    post,
    path = "/auth/email/change",
    operation_id = "rsauth_email_change",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = EmailStartRequest,
    responses(
        (status = 202, description = "A code is on its way to the address", body = DetailsResponse<EmailStartResponse>),
        (status = 400, description = "Not a valid email address, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), a sign-in older than `AUTH_RECENT_SIGNIN_MINUTES` or without a session (`REAUTH_REQUIRED`): sign in again, or no recent step-up while the account has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "The account waits for approval (`ACCOUNT_PENDING`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn change(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailStartRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<EmailStartResponse>>), HttpError> {
    let delivery = state.email()?.change(&user, &body.email, &client).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(DetailsResponse {
            data: spawn(delivery),
        }),
    ))
}

/// Confirms the caller's new address with the mailed code: it becomes the account's verified
/// email, which email sign-in accepts.
#[utoipa::path(
    post,
    path = "/auth/email/confirm",
    operation_id = "rsauth_email_confirm",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = EmailConfirmRequest,
    responses(
        (status = 200, description = "The address is verified", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing session (`UNAUTHORIZED`), or a wrong, expired, or used code (`INVALID_CODE`)", body = ErrorResponse),
        (status = 409, description = "Another account verified this address (`EMAIL_TAKEN`)", body = ErrorResponse),
        (status = 429, description = "Too many failed attempts from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn confirm(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailConfirmRequest>,
) -> Result<Json<DetailsResponse<UserResponse>>, HttpError> {
    let account = state.email()?.confirm(&user, &body.code, &client).await?;
    Ok(Json(DetailsResponse {
        data: to_user(&account),
    }))
}

/// First-run setup with email sign-in: with the setup token, while no active administrator
/// exists, the caller's account becomes an approved administrator.
#[utoipa::path(
    post,
    path = "/auth/email/setup",
    operation_id = "rsauth_email_setup",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = EmailSetupRequest,
    responses(
        (status = 200, description = "The caller is the first administrator", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked session token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Wrong setup token (`SETUP_REQUIRED`), setup already complete or not an email sign-in (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn setup(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<EmailSetupRequest>,
) -> Result<Json<DetailsResponse<UserResponse>>, HttpError> {
    let account = state.email()?.setup(&user, Some(&body.setup_token)).await?;
    Ok(Json(DetailsResponse {
        data: to_user(&account),
    }))
}

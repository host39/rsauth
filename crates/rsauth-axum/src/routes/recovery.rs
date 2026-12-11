//! `/auth/password/forgot` and `/auth/password/reset`: password recovery by email. Mounted only
//! while recovery is on (`password` and `email` enabled, `AUTH_PASSWORD_RECOVERY_URL` set).
//!
//! `forgot` answers `202` before anything that depends on the address runs, as
//! `/auth/email/start` does. The link in the mail opens a page of the application, which asks
//! for the new password, POSTs the token to `reset` for an enrollment, and registers the
//! password with OPAQUE (`/auth/opaque/enroll/start` and `/finish`); RsAuth serves no HTML and
//! never sees the password.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{
    DetailsResponse, EmailStartRequest, EmailStartResponse, EnrollmentResponse, ErrorResponse,
    PasswordResetRequest,
};
use rsauth_core::AuthError;

use crate::error::HttpError;
use crate::extract::{Client, JsonBody};
use crate::routes::convert::to_enrollment;
use crate::routes::email::spawn;
use crate::state::AuthState;

/// Mails a password recovery code and link to the address, when it is the verified address of
/// an enabled account with a password. The answer is the same for every address, and whether
/// or not a mail was sent.
#[utoipa::path(
    post,
    path = "/auth/password/forgot",
    operation_id = "rsauth_password_forgot",
    tag = "rsauth.auth",
    request_body = EmailStartRequest,
    responses(
        (status = 202, description = "If the address belongs to an account with a password, a code and link are on their way", body = DetailsResponse<EmailStartResponse>),
        (status = 400, description = "Not a valid email address, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn forgot(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<EmailStartRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<EmailStartResponse>>), HttpError> {
    let delivery = state.recovery()?.forgot(&body.email, &client)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(DetailsResponse {
            data: spawn(delivery),
        }),
    ))
}

/// Redeems a recovery mail, `{ email, code }` from the mail or `{ token }` from the link, for an
/// OPAQUE enrollment: every session of the account is signed out and its lockout is cleared.
/// The old password keeps working until the enrollment replaces it. Register the new password with `enrollment` at
/// `POST /auth/opaque/enroll/start` and `/finish`. Second factors stay, so the next sign-in
/// still asks for one.
#[utoipa::path(
    post,
    path = "/auth/password/reset",
    operation_id = "rsauth_password_reset",
    tag = "rsauth.auth",
    request_body = PasswordResetRequest,
    responses(
        (status = 200, description = "The account and its enrollment; every session is signed out, and the old password works until the enrollment replaces it", body = DetailsResponse<EnrollmentResponse>),
        (status = 400, description = "Neither or both forms, an invalid address, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Wrong, expired, used, or superseded code or link (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests or failed attempts from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn reset(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<PasswordResetRequest>,
) -> Result<Json<DetailsResponse<EnrollmentResponse>>, HttpError> {
    let recovery = state.recovery()?;
    let PasswordResetRequest { email, code, token } = body;
    let proof = match (email, code, token) {
        (None, None, Some(token)) => Proof::Token(token),
        (Some(email), Some(code), None) => Proof::Code(email, code),
        (_, _, Some(_)) => {
            return Err(AuthError::validation(
                "token",
                "Send either the email address and code, or the token.",
            )
            .into());
        }
        (None, _, None) => {
            return Err(AuthError::validation("email", "Email address is missing.").into());
        }
        (Some(_), None, None) => {
            return Err(AuthError::validation("code", "Code is missing.").into());
        }
    };
    let enrollment = match proof {
        Proof::Token(token) => recovery.reset_token(&token, &client).await?,
        Proof::Code(email, code) => recovery.reset_code(&email, &code, &client).await?,
    };
    Ok(Json(DetailsResponse {
        data: to_enrollment(&enrollment),
    }))
}

/// How a reset proves the mail was read: the link's token, or the address and the code.
enum Proof {
    Token(String),
    Code(String, String),
}

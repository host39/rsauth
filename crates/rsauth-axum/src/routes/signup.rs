//! `/auth/signup`, `/auth/signup/review`, and `/auth/signup/decide`: self-signup with
//! administrator approval (ADR-014). Mounted only while `AUTH_SIGNUP_LINK_URL` is set.
//!
//! A pending account sends its request to `/auth/signup`, which answers `202` and mails the
//! administrators after the answer. The links in that mail open a page of the application, which
//! shows the request (`review`) and POSTs the token to `decide` only when the administrator
//! presses a button. Unless `AUTH_SIGNUP_TOKEN_ONLY` is set, both need a signed-in
//! administrator too.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, SignInMethod, SignupDecisionResponse, SignupReviewResponse,
    SignupSubmitRequest, SignupTokenRequest, SignupVerdict,
};
use rsauth_core::{SignupInput, SignupRequest};

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody, OptionalAuthUser};
use crate::routes::convert::to_user;
use crate::state::AuthState;

/// Sends the caller's request for approval to the administrators, in place of an earlier one
/// (whose links stop working). Only a pending account may ask.
#[utoipa::path(
    post,
    path = "/auth/signup",
    operation_id = "rsauth_signup",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = SignupSubmitRequest,
    responses(
        (status = 202, description = "Stored; the administrators are being told"),
        (status = 400, description = "Note too long, an invalid address, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The account is not waiting for approval (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn submit(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<SignupSubmitRequest>,
) -> Result<StatusCode, HttpError> {
    let input = SignupInput {
        email: body.email,
        note: body.note,
    };
    let notice = state.signup()?.request(&user, input, &client).await?;
    tokio::spawn(notice.send());
    Ok(StatusCode::ACCEPTED)
}

/// The request an approval link belongs to, for the decision page; spends nothing.
#[utoipa::path(
    post,
    path = "/auth/signup/review",
    operation_id = "rsauth_signup_review",
    tag = "rsauth.auth",
    request_body = SignupTokenRequest,
    responses(
        (status = 200, description = "The request and what the link decides", body = DetailsResponse<SignupReviewResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Unknown, expired, or spent link (`INVALID_CODE`), or no signed-in administrator (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The caller is not an administrator (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn review(
    State(state): State<AuthState>,
    OptionalAuthUser(user): OptionalAuthUser,
    JsonBody(body): JsonBody<SignupTokenRequest>,
) -> Result<Json<DetailsResponse<SignupReviewResponse>>, HttpError> {
    let caller = user.as_deref();
    let review = state.signup()?.review(&body.token, caller).await?;
    Ok(Json(DetailsResponse {
        data: to_review(&review.user, &review.request, review.verdict.into()),
    }))
}

/// Carries out what an approval link decides: approves the account, or deletes it, and tells the
/// person by mail. The link works once.
#[utoipa::path(
    post,
    path = "/auth/signup/decide",
    operation_id = "rsauth_signup_decide",
    tag = "rsauth.auth",
    request_body = SignupTokenRequest,
    responses(
        (status = 200, description = "Decided", body = DetailsResponse<SignupDecisionResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Unknown, expired, or spent link (`INVALID_CODE`), or no signed-in administrator (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The caller is not an administrator (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn decide(
    State(state): State<AuthState>,
    OptionalAuthUser(user): OptionalAuthUser,
    JsonBody(body): JsonBody<SignupTokenRequest>,
) -> Result<Json<DetailsResponse<SignupDecisionResponse>>, HttpError> {
    let caller = user.as_deref();
    let decided = state.signup()?.decide(&body.token, caller).await?;
    let response = SignupDecisionResponse {
        user: to_user(&decided.user),
        verdict: decided.verdict.into(),
    };
    tokio::spawn(decided.notice.send());
    Ok(Json(DetailsResponse { data: response }))
}

fn to_review(
    user: &rsauth_core::User,
    request: &SignupRequest,
    verdict: SignupVerdict,
) -> SignupReviewResponse {
    SignupReviewResponse {
        user: to_user(user),
        verdict,
        method: SignInMethod::parse(request.method.as_str()).unwrap_or(SignInMethod::Password),
        email: request
            .email
            .as_ref()
            .map(|email| email.as_str().to_owned()),
        email_verified: request.verified,
        note: request.note.clone(),
        requested_at: request.updated_at,
        expires_at: request.expires_at,
    }
}

//! `/auth/*` routes of password sign-in: registration, sign-in, and password changes. Mounted
//! only while `password` is enabled.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use rsauth_contracts::{
    ChangePasswordRequest, DetailsResponse, ErrorResponse, LoginRequest, MfaChallengeResponse,
    RegisterRequest, SignInResponse,
};
use rsauth_core::{Password, Registration};

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody};
use crate::routes::convert::{to_answer, to_sign_in};
use crate::state::AuthState;

type Details<T> = Json<DetailsResponse<T>>;

fn details<T>(data: T) -> Details<T> {
    Json(DetailsResponse { data })
}

/// Creates an account and signs it in. The first account needs the setup token and becomes the
/// administrator; later ones need open registration and become plain users.
#[utoipa::path(
    post,
    path = "/auth/register",
    operation_id = "rsauth_register",
    tag = "rsauth.auth",
    request_body = RegisterRequest,
    responses(
        (status = 201, description = "Account created and signed in", body = DetailsResponse<SignInResponse>),
        (status = 400, description = "Invalid input (`VALIDATION_ERROR` with `field`)", body = ErrorResponse),
        (status = 403, description = "Setup token missing or wrong (`SETUP_REQUIRED`), or registration closed (`REGISTRATION_CLOSED`)", body = ErrorResponse),
        (status = 409, description = "Username taken (`USERNAME_TAKEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn register(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<RegisterRequest>,
) -> Result<(StatusCode, Details<SignInResponse>), HttpError> {
    let registration = Registration::new(&body.username, &body.display_name, body.password)?;
    let signed = state
        .password()?
        .register(registration, body.setup_token.as_deref(), &client)
        .await?;
    Ok((StatusCode::CREATED, details(to_sign_in(&signed))))
}

/// Signs in with a username and password. While two-factor authentication is on, an account
/// with a second factor (or whose role requires one) gets `202` with a challenge instead of a
/// session. While the server runs both password protocols, either answer carries
/// `passwordUpgrade: true`: the account has no OPAQUE password yet.
#[utoipa::path(
    post,
    path = "/auth/login",
    operation_id = "rsauth_login",
    tag = "rsauth.auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Signed in", body = DetailsResponse<SignInResponse>),
        (status = 202, description = "Correct password; a second step follows (`mfa_required` or `mfa_enrollment_required`)", body = DetailsResponse<MfaChallengeResponse>),
        (status = 401, description = "Wrong username or password (`INVALID_CREDENTIALS`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Account locked (`ACCOUNT_LOCKED`) or too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn login(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<LoginRequest>,
) -> Result<Response, HttpError> {
    let password = state.password()?;
    let outcome = password
        .sign_in(&body.username, body.password, &client)
        .await?;
    Ok(to_answer(outcome, password.upgradable().then_some(true))?)
}

/// Changes the caller's password and signs out their other sessions.
#[utoipa::path(
    post,
    path = "/auth/password",
    operation_id = "rsauth_change_password",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = ChangePasswordRequest,
    responses(
        (status = 204, description = "Password changed"),
        (status = 400, description = "Wrong current password or invalid new one (`VALIDATION_ERROR` on `current` or `new`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no recent step-up while the account has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 429, description = "Account locked (`ACCOUNT_LOCKED`) or too many failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn change_password(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<ChangePasswordRequest>,
) -> Result<StatusCode, HttpError> {
    let new = Password::new(body.new).map_err(|error| error.with_field("new"))?;
    state
        .password()?
        .change_password(&user, body.current, new, &client)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

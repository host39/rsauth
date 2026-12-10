//! `/auth/opaque/*` routes of OPAQUE password authentication (ADR-011). Mounted only while
//! password sign-in is enabled and `AUTH_PASSWORD_PROTOCOL` includes OPAQUE; the upgrade routes
//! only while it is `both`. No route takes a password: only OPAQUE messages, tokens, and (to
//! move a classic account) the classic password the server already knows.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use rsauth_contracts::opaque::decode;
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, MfaChallengeResponse, OpaqueEnrollFinishRequest,
    OpaqueEnrollStartRequest, OpaqueEnrollStartResponse, OpaqueLoginFinishRequest,
    OpaqueLoginStartRequest, OpaqueLoginStartResponse, OpaquePasswordFinishRequest,
    OpaquePasswordStartRequest, OpaquePasswordStartResponse, OpaqueRegisterFinishRequest,
    OpaqueRegisterStartRequest, OpaqueRegisterStartResponse, OpaqueUpgradeFinishRequest,
    OpaqueUpgradeStartRequest, SignInResponse,
};

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, JsonBody};
use crate::routes::convert::{to_outcome, to_sign_in};
use crate::state::AuthState;

type Details<T> = Json<DetailsResponse<T>>;

fn details<T>(data: T) -> Details<T> {
    Json(DetailsResponse { data })
}

/// Starts an OPAQUE sign-in: the server's credential response for the client's request. Every
/// start counts as a failed attempt for the account and the client until its finish proves the
/// password, since the client can test a guess against the response offline.
#[utoipa::path(
    post,
    path = "/auth/opaque/login/start",
    operation_id = "rsauth_opaque_login_start",
    tag = "rsauth.auth",
    request_body = OpaqueLoginStartRequest,
    responses(
        (status = 200, description = "The credential response, for any username", body = DetailsResponse<OpaqueLoginStartResponse>),
        (status = 400, description = "A malformed request (`VALIDATION_ERROR` on `credentialRequest`)", body = ErrorResponse),
        (status = 429, description = "Account locked (`ACCOUNT_LOCKED`) or too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn login_start(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<OpaqueLoginStartRequest>,
) -> Result<Details<OpaqueLoginStartResponse>, HttpError> {
    let request = decode("credentialRequest", &body.credential_request)?;
    let step = state
        .opaque()?
        .login_start(&body.username, &request, &client)
        .await?;
    Ok(details(OpaqueLoginStartResponse::from(&step)))
}

/// Finishes an OPAQUE sign-in with the client's credential finalization. While two-factor
/// authentication is on, an account with a second factor (or whose role requires one) gets
/// `202` with a challenge instead of a session.
#[utoipa::path(
    post,
    path = "/auth/opaque/login/finish",
    operation_id = "rsauth_opaque_login_finish",
    tag = "rsauth.auth",
    request_body = OpaqueLoginFinishRequest,
    responses(
        (status = 200, description = "Signed in", body = DetailsResponse<SignInResponse>),
        (status = 202, description = "Proven password; a second step follows (`mfa_required` or `mfa_enrollment_required`)", body = DetailsResponse<MfaChallengeResponse>),
        (status = 400, description = "A malformed finalization (`VALIDATION_ERROR` on `credentialFinalization`)", body = ErrorResponse),
        (status = 401, description = "Wrong username or password, or an unknown, expired, or spent `login` (`INVALID_CREDENTIALS`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn login_finish(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<OpaqueLoginFinishRequest>,
) -> Result<Response, HttpError> {
    let finalization = decode("credentialFinalization", &body.credential_finalization)?;
    let outcome = state
        .opaque()?
        .login_finish(&body.login, &finalization, &client)
        .await?;
    Ok(to_outcome(outcome)?)
}

/// Starts an OPAQUE registration: the server's registration response for the client's request.
/// Whether the username is taken shows at the finish.
#[utoipa::path(
    post,
    path = "/auth/opaque/register/start",
    operation_id = "rsauth_opaque_register_start",
    tag = "rsauth.auth",
    request_body = OpaqueRegisterStartRequest,
    responses(
        (status = 200, description = "The registration response", body = DetailsResponse<OpaqueRegisterStartResponse>),
        (status = 400, description = "Invalid input (`VALIDATION_ERROR` on `username` or `registrationRequest`)", body = ErrorResponse),
        (status = 403, description = "Registration closed (`REGISTRATION_CLOSED`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn register_start(
    State(state): State<AuthState>,
    JsonBody(body): JsonBody<OpaqueRegisterStartRequest>,
) -> Result<Details<OpaqueRegisterStartResponse>, HttpError> {
    let request = decode("registrationRequest", &body.registration_request)?;
    let step = state
        .opaque()?
        .register_start(&body.username, &request)
        .await?;
    Ok(details(OpaqueRegisterStartResponse::from(&step)))
}

/// Creates the account with the client's registration record and signs it in, under the rules
/// of `POST /auth/register`: the first account needs the setup token and becomes the
/// administrator; later ones need open registration.
#[utoipa::path(
    post,
    path = "/auth/opaque/register/finish",
    operation_id = "rsauth_opaque_register_finish",
    tag = "rsauth.auth",
    request_body = OpaqueRegisterFinishRequest,
    responses(
        (status = 201, description = "Account created and signed in", body = DetailsResponse<SignInResponse>),
        (status = 400, description = "Invalid input, or an unknown, expired, or spent `registration` (`VALIDATION_ERROR` with `field`)", body = ErrorResponse),
        (status = 403, description = "Setup token missing or wrong (`SETUP_REQUIRED`), or registration closed (`REGISTRATION_CLOSED`)", body = ErrorResponse),
        (status = 409, description = "Username taken (`USERNAME_TAKEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn register_finish(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<OpaqueRegisterFinishRequest>,
) -> Result<(StatusCode, Details<SignInResponse>), HttpError> {
    let record = decode("registrationRecord", &body.registration_record)?;
    let signed = state
        .opaque()?
        .register_finish(
            &body.registration,
            &body.display_name,
            body.setup_token.as_deref(),
            &record,
            &client,
        )
        .await?;
    Ok((StatusCode::CREATED, details(to_sign_in(&signed))))
}

/// Starts a change of the caller's OPAQUE password: a login that proves the current password
/// and a registration of the new one, in one round trip.
#[utoipa::path(
    post,
    path = "/auth/opaque/password/start",
    operation_id = "rsauth_opaque_password_start",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = OpaquePasswordStartRequest,
    responses(
        (status = 200, description = "The credential and registration responses", body = DetailsResponse<OpaquePasswordStartResponse>),
        (status = 400, description = "A malformed request (`VALIDATION_ERROR` with `field`), or an account without a usable OPAQUE password (`VALIDATION_ERROR` on `current`; nothing counts toward the lockout)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no recent step-up while the account has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 429, description = "Account locked (`ACCOUNT_LOCKED`) or too many failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn password_start(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<OpaquePasswordStartRequest>,
) -> Result<Details<OpaquePasswordStartResponse>, HttpError> {
    let credential = decode("credentialRequest", &body.credential_request)?;
    let registration = decode("registrationRequest", &body.registration_request)?;
    let change = state
        .opaque()?
        .change_start(&user, &credential, &registration, &client)
        .await?;
    Ok(details(OpaquePasswordStartResponse::from(&change)))
}

/// Finishes the change: the finalization proves the current password, then the new record
/// replaces the old one and the caller's other sessions end.
#[utoipa::path(
    post,
    path = "/auth/opaque/password/finish",
    operation_id = "rsauth_opaque_password_finish",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = OpaquePasswordFinishRequest,
    responses(
        (status = 204, description = "Password changed"),
        (status = 400, description = "Wrong current password (`VALIDATION_ERROR` on `current`), a malformed message, or an unknown, expired, or spent `change` (`VALIDATION_ERROR` with `field`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no recent step-up while the account has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn password_finish(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<OpaquePasswordFinishRequest>,
) -> Result<StatusCode, HttpError> {
    let finalization = decode("credentialFinalization", &body.credential_finalization)?;
    let record = decode("registrationRecord", &body.registration_record)?;
    state
        .opaque()?
        .change_finish(&user, &body.change, &finalization, &record, &client)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts moving the caller's classic password to OPAQUE (while the server runs both
/// protocols): the classic password once more, and the registration response for the client's
/// request.
#[utoipa::path(
    post,
    path = "/auth/opaque/upgrade/start",
    operation_id = "rsauth_opaque_upgrade_start",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = OpaqueUpgradeStartRequest,
    responses(
        (status = 200, description = "The registration response", body = DetailsResponse<OpaqueRegisterStartResponse>),
        (status = 400, description = "Wrong classic password (`VALIDATION_ERROR` on `current`), a malformed request, or an account without a classic password (`VALIDATION_ERROR` with `field`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no recent step-up while the account has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 429, description = "Account locked (`ACCOUNT_LOCKED`) or too many failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn upgrade_start(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<OpaqueUpgradeStartRequest>,
) -> Result<Details<OpaqueRegisterStartResponse>, HttpError> {
    let request = decode("registrationRequest", &body.registration_request)?;
    let step = state
        .opaque()?
        .upgrade_start(&user, body.current, &request, &client)
        .await?;
    Ok(details(OpaqueRegisterStartResponse::from(&step)))
}

/// Finishes the move: the registration record replaces the classic password for good.
#[utoipa::path(
    post,
    path = "/auth/opaque/upgrade/finish",
    operation_id = "rsauth_opaque_upgrade_finish",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = OpaqueUpgradeFinishRequest,
    responses(
        (status = 204, description = "The account signs in with OPAQUE from now on"),
        (status = 400, description = "A malformed record, or an unknown, expired, or spent `registration` (`VALIDATION_ERROR` with `field`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no recent step-up while the account has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn upgrade_finish(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<OpaqueUpgradeFinishRequest>,
) -> Result<StatusCode, HttpError> {
    let record = decode("registrationRecord", &body.registration_record)?;
    state
        .opaque()?
        .upgrade_finish(&user, &body.registration, &record)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts the enrollment of an account an administrator invited or reset: checks the enrollment
/// token (without spending it) and answers the registration response and the username.
#[utoipa::path(
    post,
    path = "/auth/opaque/enroll/start",
    operation_id = "rsauth_opaque_enroll_start",
    tag = "rsauth.auth",
    request_body = OpaqueEnrollStartRequest,
    responses(
        (status = 200, description = "The registration response and the username", body = DetailsResponse<OpaqueEnrollStartResponse>),
        (status = 400, description = "An unknown, expired, spent, or replaced enrollment (`VALIDATION_ERROR` on `enrollment`), or a malformed request (`VALIDATION_ERROR` on `registrationRequest`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn enroll_start(
    State(state): State<AuthState>,
    JsonBody(body): JsonBody<OpaqueEnrollStartRequest>,
) -> Result<Details<OpaqueEnrollStartResponse>, HttpError> {
    let request = decode("registrationRequest", &body.registration_request)?;
    let step = state
        .opaque()?
        .enroll_start(&body.enrollment, &request)
        .await?;
    Ok(details(OpaqueEnrollStartResponse::from(&step)))
}

/// Finishes the enrollment: spends the enrollment and stores the record. No session: the person
/// signs in with the new password next (`POST /auth/opaque/login/start`), so a second factor
/// still applies.
#[utoipa::path(
    post,
    path = "/auth/opaque/enroll/finish",
    operation_id = "rsauth_opaque_enroll_finish",
    tag = "rsauth.auth",
    request_body = OpaqueEnrollFinishRequest,
    responses(
        (status = 204, description = "The password is set; sign in with it"),
        (status = 400, description = "A malformed record, an unknown, expired, or spent `registration`, or an enrollment spent or replaced meanwhile (`VALIDATION_ERROR` with `field`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn enroll_finish(
    State(state): State<AuthState>,
    JsonBody(body): JsonBody<OpaqueEnrollFinishRequest>,
) -> Result<StatusCode, HttpError> {
    let record = decode("registrationRecord", &body.registration_record)?;
    state
        .opaque()?
        .enroll_finish(&body.registration, &record)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

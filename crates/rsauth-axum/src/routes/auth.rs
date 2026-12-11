//! `/auth/*` routes every sign-in method shares: setup status and the caller's own account.

use axum::Json;
use axum::extract::State;
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, OidcProviderResponse, PasswordProtocol, SetupStatusResponse,
    Signups, UpdateProfileRequest, UserResponse,
};
use rsauth_core::DisplayName;

use crate::error::HttpError;
use crate::extract::{AuthUser, JsonBody};
use crate::routes::convert::{to_methods, to_summary, to_user};
use crate::state::AuthState;

type Details<T> = Json<DetailsResponse<T>>;

fn details<T>(data: T) -> Details<T> {
    Json(DetailsResponse { data })
}

/// Whether the first account still has to be created, and whether sign-ups are open.
#[utoipa::path(
    get,
    path = "/auth/setup",
    operation_id = "rsauth_setup_status",
    tag = "rsauth.auth",
    responses(
        (status = 200, description = "Setup status", body = DetailsResponse<SetupStatusResponse>),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn setup(
    State(state): State<AuthState>,
) -> Result<Details<SetupStatusResponse>, HttpError> {
    let status = state.auth().setup_status().await?;
    Ok(details(SetupStatusResponse {
        needs_setup: status.needs_setup,
        registration: Signups::from(status.registration),
        methods: to_methods(&status.methods),
        oidc: status.oidc.map(|oidc| OidcProviderResponse {
            name: oidc.name,
            issuer: oidc.issuer,
            client_id: oidc.client_id,
        }),
        password_protocol: status.password_protocol.map(PasswordProtocol::from),
        password_recovery: status.password_recovery,
    }))
}

/// The caller's account, with its two-factor state (`mfa`) while two-factor authentication is
/// on.
#[utoipa::path(
    get,
    path = "/auth/me",
    operation_id = "rsauth_get_me",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The caller's account", body = DetailsResponse<UserResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn me(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Details<UserResponse>, HttpError> {
    let account = state.auth().me(&user).await?;
    let mut response = to_user(&account);
    if let Some(mfa) = state.auth().mfa() {
        response.mfa = Some(to_summary(&mfa.summary(&account, user.method).await?));
    }
    Ok(details(response))
}

/// Changes the caller's display name.
#[utoipa::path(
    patch,
    path = "/auth/me",
    operation_id = "rsauth_update_me",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, description = "The updated account", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Invalid display name (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn update_me(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<UpdateProfileRequest>,
) -> Result<Details<UserResponse>, HttpError> {
    let display_name = DisplayName::new(&body.display_name)?;
    let account = state.auth().update_profile(&user, display_name).await?;
    Ok(details(to_user(&account)))
}

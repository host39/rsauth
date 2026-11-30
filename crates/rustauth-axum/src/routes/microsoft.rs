//! `/auth/microsoft/*`: the route of Microsoft sign-in. Mounted only while `microsoft` is enabled.
//!
//! Microsoft sign-in has no sign-in route: clients get an access token from Microsoft (for
//! example with MSAL) and send it as `Authorization: Bearer` on every request, and the guard
//! checks it each time.

use axum::Json;
use axum::extract::State;
use rustauth_contracts::{DetailsResponse, ErrorResponse, MicrosoftSetupRequest, UserResponse};

use crate::error::HttpError;
use crate::extract::{AuthUser, JsonBody};
use crate::routes::convert::to_user;
use crate::state::AuthState;

/// First-run setup with Microsoft sign-in: with the setup token, while no active administrator
/// exists, the caller's account becomes an approved administrator.
#[utoipa::path(
    post,
    path = "/auth/microsoft/setup",
    operation_id = "rustauth_microsoft_setup",
    tag = "rustauth.auth",
    security(("bearerAuth" = [])),
    request_body = MicrosoftSetupRequest,
    responses(
        (status = 200, description = "The caller is the first administrator", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing or invalid Microsoft access token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Wrong setup token (`SETUP_REQUIRED`), setup already complete or not a Microsoft sign-in (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn setup(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<MicrosoftSetupRequest>,
) -> Result<Json<DetailsResponse<UserResponse>>, HttpError> {
    let account = state
        .microsoft()?
        .setup(&user, Some(&body.setup_token))
        .await?;
    Ok(Json(DetailsResponse {
        data: to_user(&account),
    }))
}

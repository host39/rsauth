//! `/auth/*` routes of the sessions that password and OpenID Connect sign-in issue: sign-out,
//! the caller's session list, and revocation. Mounted while either method is enabled.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{ErrorResponse, ListResponse, SessionResponse};
use rsauth_core::SessionId;

use crate::error::HttpError;
use crate::extract::{AuthUser, IdPath};
use crate::routes::convert::to_session;
use crate::state::AuthState;

/// Signs out the current session.
#[utoipa::path(
    post,
    path = "/auth/logout",
    operation_id = "rsauth_logout",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 204, description = "Signed out"),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn logout(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<StatusCode, HttpError> {
    state.sessions()?.logout(&user).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The caller's active sessions (signed-in devices), most recently used first.
#[utoipa::path(
    get,
    path = "/auth/sessions",
    operation_id = "rsauth_list_sessions",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Active sessions; `current` marks this one", body = ListResponse<SessionResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn sessions(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<ListResponse<SessionResponse>>, HttpError> {
    let sessions = state.sessions()?.list(&user).await?;
    let items: Vec<SessionResponse> = sessions
        .iter()
        .map(|session| to_session(session, user.session_id))
        .collect();
    Ok(Json(ListResponse {
        total: items.len() as u64,
        items,
    }))
}

/// Signs out one of the caller's sessions.
#[utoipa::path(
    delete,
    path = "/auth/sessions/{id}",
    operation_id = "rsauth_revoke_session",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "Session id")),
    responses(
        (status = 204, description = "Session revoked"),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "No such session of the caller (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state.sessions()?.revoke(&user, SessionId::from(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Signs out every session of the caller except this one.
#[utoipa::path(
    post,
    path = "/auth/sessions/revoke-others",
    operation_id = "rsauth_revoke_other_sessions",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 204, description = "Other sessions revoked"),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke_others(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<StatusCode, HttpError> {
    state.sessions()?.revoke_others(&user).await?;
    Ok(StatusCode::NO_CONTENT)
}

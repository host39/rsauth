//! `/admin/users`: account administration. The guard in front of these routes admits
//! administrators only, and `AdminService` checks the role again.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{
    DetailsResponse, EnrollmentResponse, ErrorResponse, InviteUserRequest, ListResponse,
    ListUsersQuery, OpaqueRecordsResponse, UpdateUserRequest, UserResponse,
};
use rsauth_core::{DisplayName, Invitee, Page, UserChanges, UserId};

use crate::error::HttpError;
use crate::extract::{AuthUser, IdPath, JsonBody, QueryParams};
use crate::routes::convert::{to_enrollment, to_role, to_user};
use crate::state::AuthState;

type Details<T> = Json<DetailsResponse<T>>;

fn details<T>(data: T) -> Details<T> {
    Json(DetailsResponse { data })
}

/// Accounts ordered by username, one page at a time.
#[utoipa::path(
    get,
    path = "/admin/users",
    operation_id = "rsauth_list_users",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    params(ListUsersQuery),
    responses(
        (status = 200, description = "A page of accounts and the total count", body = ListResponse<UserResponse>),
        (status = 400, description = "Invalid query (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator (`FORBIDDEN`)", body = ErrorResponse),
    )
)]
pub(crate) async fn list(
    State(state): State<AuthState>,
    user: AuthUser,
    QueryParams(query): QueryParams<ListUsersQuery>,
) -> Result<Json<ListResponse<UserResponse>>, HttpError> {
    let page = Page::new(
        query.offset.unwrap_or(0),
        query.limit.unwrap_or(Page::DEFAULT_LIMIT),
    );
    let (users, total) = state.admin().list(&user, page).await?;
    Ok(Json(ListResponse {
        items: users.iter().map(to_user).collect(),
        total,
    }))
}

/// Creates an account without a password and answers its enrollment: a single-use token with
/// which the person sets a password (`POST /auth/opaque/enroll/start` and `/finish`). The
/// server never sees the password.
#[utoipa::path(
    post,
    path = "/admin/users/invite",
    operation_id = "rsauth_invite_user",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    request_body = InviteUserRequest,
    responses(
        (status = 201, description = "The new account and its enrollment", body = DetailsResponse<EnrollmentResponse>),
        (status = 400, description = "Invalid input (`VALIDATION_ERROR` with `field`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no recent step-up while the administrator has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator (`FORBIDDEN`)", body = ErrorResponse),
        (status = 409, description = "Username taken (`USERNAME_TAKEN`)", body = ErrorResponse),
    )
)]
pub(crate) async fn invite(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<InviteUserRequest>,
) -> Result<(StatusCode, Details<EnrollmentResponse>), HttpError> {
    let invitee = Invitee::new(&body.username, &body.display_name, to_role(body.role)?)?;
    let enrollment = state.admin().invite(&user, invitee).await?;
    Ok((StatusCode::CREATED, details(to_enrollment(&enrollment))))
}

/// Resets the account's password to a new enrollment: deletes its OPAQUE record and earlier
/// enrollment, clears a lockout, signs the account out everywhere, and answers the enrollment
/// with which the person sets a new password.
#[utoipa::path(
    post,
    path = "/admin/users/{id}/enroll",
    operation_id = "rsauth_enroll_user",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "User id")),
    responses(
        (status = 200, description = "The account and its new enrollment", body = DetailsResponse<EnrollmentResponse>),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no recent step-up while the administrator has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No such account (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn enroll(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<Details<EnrollmentResponse>, HttpError> {
    let enrollment = state.admin().enroll(&user, UserId::from(id)).await?;
    Ok(details(to_enrollment(&enrollment)))
}

/// One account.
#[utoipa::path(
    get,
    path = "/admin/users/{id}",
    operation_id = "rsauth_get_user",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "User id")),
    responses(
        (status = 200, description = "The account", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No such account (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn get(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<Details<UserResponse>, HttpError> {
    let account = state.admin().get(&user, UserId::from(id)).await?;
    Ok(details(to_user(&account)))
}

/// Changes display name, role, or disabled state. Any change signs the account out everywhere.
/// A new password is an enrollment (`POST /admin/users/{id}/enroll`).
#[utoipa::path(
    patch,
    path = "/admin/users/{id}",
    operation_id = "rsauth_update_user",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "User id")),
    request_body = UpdateUserRequest,
    responses(
        (status = 200, description = "The updated account", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Invalid input (`VALIDATION_ERROR` with `field`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No such account (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 422, description = "Would leave no enabled administrator (`LAST_ADMINISTRATOR`)", body = ErrorResponse),
    )
)]
pub(crate) async fn update(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
    JsonBody(body): JsonBody<UpdateUserRequest>,
) -> Result<Details<UserResponse>, HttpError> {
    let mut changes = UserChanges::new();
    if let Some(display_name) = &body.display_name {
        changes = changes.display_name(DisplayName::new(display_name)?);
    }
    if let Some(role) = body.role {
        changes = changes.role(to_role(role)?);
    }
    if let Some(disabled) = body.disabled {
        changes = changes.disabled(disabled);
    }
    let account = state
        .admin()
        .update(&user, UserId::from(id), changes)
        .await?;
    Ok(details(to_user(&account)))
}

/// How many OPAQUE password records the current server setup and, during a rotation, the
/// previous one (`AUTH_OPAQUE_SETUP_PREVIOUS`) answer (ADR-017). Remove the previous setup once
/// `previous` reaches `0`, or when the rest may recover their passwords.
#[utoipa::path(
    get,
    path = "/admin/opaque/records",
    operation_id = "rsauth_count_opaque_records",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The records per setup", body = DetailsResponse<OpaqueRecordsResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no `aal2` session while the administrator has a second factor (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator (`FORBIDDEN`)", body = ErrorResponse),
    )
)]
pub(crate) async fn records(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Details<OpaqueRecordsResponse>, HttpError> {
    let counts = state.admin().opaque_records(&user).await?;
    Ok(details(OpaqueRecordsResponse {
        current: counts.current,
        previous: counts.previous,
    }))
}

/// Clears the account's lockout so the person can sign in again at once.
#[utoipa::path(
    post,
    path = "/admin/users/{id}/unlock",
    operation_id = "rsauth_unlock_user",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "User id")),
    responses(
        (status = 204, description = "Unlocked"),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No such account (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn unlock(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state.admin().unlock(&user, UserId::from(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Clears the account's second factors (authenticator, security keys and passkeys, recovery
/// codes) and signs out all its sessions, for deployments without self-serve recovery. Mounted
/// only while `AUTH_MFA_ADMIN_RESET` is on (ADR-015); needs a recent step-up, as every
/// administrator write.
#[utoipa::path(
    delete,
    path = "/admin/users/{id}/mfa",
    operation_id = "rsauth_reset_user_mfa",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "User id")),
    responses(
        (status = 204, description = "Reset; the account's sessions ended"),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no recent step-up (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator, or the administrator's own account (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No such account (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn reset_mfa(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state.mfa()?.reset(&user, UserId::from(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Approves a pending account, so it can use the application. While self-signup is on, the
/// person is told by mail and the account's approval links stop working. An account that is not
/// pending is returned unchanged.
#[utoipa::path(
    post,
    path = "/admin/users/{id}/approve",
    operation_id = "rsauth_approve_user",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "User id")),
    responses(
        (status = 200, description = "The approved account", body = DetailsResponse<UserResponse>),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No such account (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn approve(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<Details<UserResponse>, HttpError> {
    let id = UserId::from(id);
    let account = match state.auth().signup() {
        Some(signup) => {
            // The administrator check of `AdminService` first.
            state.admin().get(&user, id).await?;
            let decided = signup.approve(id).await?;
            tokio::spawn(decided.notice.send());
            decided.user
        }
        None => state.admin().approve(&user, id).await?,
    };
    Ok(details(to_user(&account)))
}

/// Rejects a pending account: deletes it. While self-signup is on, the person is told by mail.
/// An account that is not pending is refused (delete it instead).
#[utoipa::path(
    post,
    path = "/admin/users/{id}/reject",
    operation_id = "rsauth_reject_user",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "User id")),
    responses(
        (status = 204, description = "Rejected and deleted"),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator, or the account is not pending (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No such account (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn reject(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    let id = UserId::from(id);
    state.admin().get(&user, id).await?;
    match state.auth().signup() {
        Some(signup) => {
            let decided = signup.reject(id).await?;
            tokio::spawn(decided.notice.send());
        }
        None => state.auth().reject(id).await?,
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes the account with its sessions. Application rows that reference `auth.users (id)`
/// with `ON DELETE CASCADE` go with it; any other reference refuses the deletion (`409`).
#[utoipa::path(
    delete,
    path = "/admin/users/{id}",
    operation_id = "rsauth_delete_user",
    tag = "rsauth.admin",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "User id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "Not an administrator (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No such account (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 409, description = "Other records still refer to the account (`USER_IN_USE`)", body = ErrorResponse),
        (status = 422, description = "Would leave no enabled administrator (`LAST_ADMINISTRATOR`)", body = ErrorResponse),
    )
)]
pub(crate) async fn delete(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state.admin().delete(&user, UserId::from(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

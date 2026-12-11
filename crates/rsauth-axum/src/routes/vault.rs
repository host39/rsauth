//! `/auth/vault*`: the end-to-end encryption vault (ADR-007). Mounted only while the vault is
//! on (`AUTH_VAULT`), for signed-in callers whose account is approved.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use rsauth_contracts::{
    ChangeVaultRequest, CreateVaultRequest, DetailsResponse, DisableVaultRequest, ErrorResponse,
    RotateVaultRequest, VaultKdf, VaultNextResponse, VaultResponse, VaultSlotKind,
    VaultSlotRequest, VaultSlotResponse,
};
use rsauth_core::{
    AuthError, KdfInput, KeySlot, NewVault, Rotation, SlotInput, SlotKind, Vault, VaultChange,
};

use crate::error::HttpError;
use crate::extract::{AuthUser, IdPath, JsonBody};
use crate::state::AuthState;

fn kind_name(kind: VaultSlotKind) -> &'static str {
    match kind {
        VaultSlotKind::Passphrase => SlotKind::Passphrase.as_str(),
        VaultSlotKind::RecoveryKey => SlotKind::RecoveryKey.as_str(),
        VaultSlotKind::SecurityKey => SlotKind::SecurityKey.as_str(),
        VaultSlotKind::Password => SlotKind::Password.as_str(),
        // A kind the contract adds before the core knows it: the service refuses it as invalid.
        _ => "unknown",
    }
}

/// The contract's kind; a kind the contract does not know yet is a server error rather than a
/// wrong kind, which would break every client's seal check.
fn to_kind(kind: SlotKind) -> Result<VaultSlotKind, AuthError> {
    match kind {
        SlotKind::Passphrase => Ok(VaultSlotKind::Passphrase),
        SlotKind::RecoveryKey => Ok(VaultSlotKind::RecoveryKey),
        SlotKind::SecurityKey => Ok(VaultSlotKind::SecurityKey),
        SlotKind::Password => Ok(VaultSlotKind::Password),
        other => Err(AuthError::internal(
            "rsauth.vault.kind-unknown",
            format!("no contract kind for {other}"),
        )),
    }
}

fn to_input(slot: VaultSlotRequest) -> SlotInput {
    let mut input = SlotInput::new(
        slot.id,
        kind_name(slot.kind),
        slot.scheme,
        slot.label,
        slot.wrap,
    );
    if let Some(kdf) = slot.kdf {
        input = input.kdf(KdfInput::new(kdf.alg, kdf.m, kdf.t, kdf.p, kdf.salt));
    }
    // A slot with only one of the two keeps it, so the service names the missing one.
    input.prf_salt = slot.prf_salt;
    input.credential_id = slot.credential_id;
    input.rp_id = slot.rp_id;
    input.salt = slot.salt;
    input
}

fn to_slot(slot: &KeySlot) -> Result<VaultSlotResponse, AuthError> {
    Ok(VaultSlotResponse {
        id: slot.id.to_string(),
        kind: to_kind(slot.kind)?,
        scheme: slot.scheme.as_str().to_owned(),
        label: slot.label.as_str().to_owned(),
        wrap: slot.wrap.as_str().to_owned(),
        kdf: slot.kdf.as_ref().map(|kdf| VaultKdf {
            alg: kdf.alg.clone(),
            m: kdf.memory,
            t: kdf.passes,
            p: kdf.lanes,
            salt: kdf.salt.as_str().to_owned(),
        }),
        prf_salt: slot.prf_salt.as_ref().map(|salt| salt.as_str().to_owned()),
        credential_id: slot.credential_id.as_ref().map(|id| id.as_str().to_owned()),
        rp_id: slot.rp_id.as_ref().map(|id| id.as_str().to_owned()),
        salt: slot.salt.as_ref().map(|salt| salt.as_str().to_owned()),
        stale: slot.stale,
        last_used_at: slot.last_used_at,
        created_at: slot.created_at,
        updated_at: slot.updated_at,
    })
}

fn to_vault(vault: &Vault) -> Result<DetailsResponse<VaultResponse>, AuthError> {
    Ok(DetailsResponse {
        data: VaultResponse {
            scheme: vault.scheme.as_str().to_owned(),
            kid: vault.kid.as_str().to_owned(),
            epoch: vault.epoch,
            verifier: vault.verifier.as_str().to_owned(),
            seal: vault.seal.as_str().to_owned(),
            slots: vault.slots.iter().map(to_slot).collect::<Result<_, _>>()?,
            created_at: vault.created_at,
            updated_at: vault.updated_at,
        },
    })
}

/// The caller's vault: header and slots, all opaque to the server. A password slot carries
/// `stale` when it no longer opens with the account's password (ADR-016).
#[utoipa::path(
    get,
    path = "/auth/vault",
    operation_id = "rsauth_vault_get",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The vault", body = DetailsResponse<VaultResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "The caller has no vault (`VAULT_MISSING`)", body = ErrorResponse),
    )
)]
pub(crate) async fn get(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<DetailsResponse<VaultResponse>>, HttpError> {
    let vault = state.vault()?.get(&user).await?;
    Ok(Json(to_vault(&vault)?))
}

/// The epoch a new vault of the caller starts at, so epochs never go back for the life of the
/// account, also after the vault was disabled.
#[utoipa::path(
    get,
    path = "/auth/vault/next",
    operation_id = "rsauth_vault_next",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The start epoch of a new vault", body = DetailsResponse<VaultNextResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
    )
)]
pub(crate) async fn next(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<DetailsResponse<VaultNextResponse>>, HttpError> {
    let epoch = state.vault()?.next(&user).await?;
    Ok(Json(DetailsResponse {
        data: VaultNextResponse { epoch },
    }))
}

/// Creates the caller's vault. Needs a recent sign-in.
#[utoipa::path(
    post,
    path = "/auth/vault",
    operation_id = "rsauth_vault_create",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = CreateVaultRequest,
    responses(
        (status = 201, description = "Vault created at its start epoch", body = DetailsResponse<VaultResponse>),
        (status = 400, description = "A bad value or slot set, or a malformed body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing token (`UNAUTHORIZED`), or the sign-in is too old (`REAUTH_REQUIRED`)", body = ErrorResponse),
        (status = 409, description = "The caller already has a vault (`VAULT_EXISTS`), or the epoch is not above the last disabled vault's (`VAULT_CONFLICT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn create(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<CreateVaultRequest>,
) -> Result<(StatusCode, Json<DetailsResponse<VaultResponse>>), HttpError> {
    let mut input = NewVault::new(
        body.scheme,
        body.kid,
        body.verifier,
        body.seal,
        body.slots.into_iter().map(to_input).collect(),
    );
    if let Some(epoch) = body.epoch {
        input = input.epoch(epoch);
    }
    let vault = state.vault()?.create(&user, input).await?;
    Ok((StatusCode::CREATED, Json(to_vault(&vault)?)))
}

/// Adds, replaces, and removes slots in one atomic step, proven with the data key.
#[utoipa::path(
    patch,
    path = "/auth/vault",
    operation_id = "rsauth_vault_change",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = ChangeVaultRequest,
    responses(
        (status = 200, description = "The changed vault", body = DetailsResponse<VaultResponse>),
        (status = 400, description = "A bad value, an empty change, a slot set over its limits, or a password slot that would be alone or that password sign-in cannot back (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The proof does not match (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 404, description = "No vault (`VAULT_MISSING`) or no such slot (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 409, description = "The vault changed since it was read (`VAULT_CONFLICT`)", body = ErrorResponse),
        (status = 422, description = "No slot would remain (`LAST_SLOT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn change(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<ChangeVaultRequest>,
) -> Result<Json<DetailsResponse<VaultResponse>>, HttpError> {
    let mut change = VaultChange::new(body.epoch, body.proof, body.seal);
    change.add = body.add.into_iter().map(to_input).collect();
    change.replace = body.replace.into_iter().map(to_input).collect();
    change.remove = body.remove;
    let vault = state.vault()?.change(&user, change).await?;
    Ok(Json(to_vault(&vault)?))
}

/// Replaces the data key with a new key id and slot set, proven with the old key.
#[utoipa::path(
    post,
    path = "/auth/vault/rotate",
    operation_id = "rsauth_vault_rotate",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = RotateVaultRequest,
    responses(
        (status = 200, description = "The vault under the new key", body = DetailsResponse<VaultResponse>),
        (status = 400, description = "A bad value or slot set, or the old key id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The proof does not match (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 404, description = "No vault (`VAULT_MISSING`)", body = ErrorResponse),
        (status = 409, description = "The vault changed since it was read (`VAULT_CONFLICT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn rotate(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<RotateVaultRequest>,
) -> Result<Json<DetailsResponse<VaultResponse>>, HttpError> {
    let vault = NewVault::new(
        body.scheme,
        body.kid,
        body.verifier,
        body.seal,
        body.slots.into_iter().map(to_input).collect(),
    );
    let rotation = Rotation::new(body.epoch, body.proof, vault);
    let vault = state.vault()?.rotate(&user, rotation).await?;
    Ok(Json(to_vault(&vault)?))
}

/// Deletes the caller's vault, proven with the data key.
#[utoipa::path(
    post,
    path = "/auth/vault/disable",
    operation_id = "rsauth_vault_disable",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = DisableVaultRequest,
    responses(
        (status = 204, description = "Vault deleted"),
        (status = 400, description = "A malformed proof or body (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "The proof does not match (`PROOF_INVALID`)", body = ErrorResponse),
        (status = 404, description = "No vault (`VAULT_MISSING`)", body = ErrorResponse),
        (status = 409, description = "The vault changed since it was read (`VAULT_CONFLICT`)", body = ErrorResponse),
    )
)]
pub(crate) async fn disable(
    State(state): State<AuthState>,
    user: AuthUser,
    JsonBody(body): JsonBody<DisableVaultRequest>,
) -> Result<StatusCode, HttpError> {
    state
        .vault()?
        .disable(&user, body.epoch, &body.proof)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Records that the caller unlocked with a slot (its `lastUsedAt`).
#[utoipa::path(
    post,
    path = "/auth/vault/slots/{id}/used",
    operation_id = "rsauth_vault_slot_used",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = Uuid, Path, description = "Slot id")),
    responses(
        (status = 204, description = "Recorded"),
        (status = 400, description = "Malformed id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 404, description = "No such slot of the caller (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn used(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
) -> Result<StatusCode, HttpError> {
    state
        .vault()?
        .used(&user, &id.hyphenated().to_string())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

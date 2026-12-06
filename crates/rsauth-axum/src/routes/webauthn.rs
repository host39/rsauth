//! `/auth/mfa/webauthn*` and `/auth/mfa/step-up/webauthn/*`: security keys and passkeys as a
//! second factor (ADR-009). Mounted only while `AUTH_MFA` and `AUTH_MFA_WEBAUTHN` are on.
//!
//! The begin routes answer WebAuthn Level 3 options JSON for
//! `PublicKeyCredential.parseCreationOptionsFromJSON` and `parseRequestOptionsFromJSON`; the
//! finish routes read what `credential.toJSON()` returns.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, ListResponse, MfaCodeRequest, PUBLIC_KEY, PasskeyRenameRequest,
    PasskeyResponse, SignInResponse, WebAuthnAuthentication, WebAuthnAuthenticatorSelection,
    WebAuthnBeginRequest, WebAuthnCreationExtensions, WebAuthnCreationOptions,
    WebAuthnCredentialDescriptor, WebAuthnCredentialParameters, WebAuthnRegisterBeginRequest,
    WebAuthnRegisterRequest, WebAuthnRegistration, WebAuthnRelyingParty, WebAuthnRequestOptions,
    WebAuthnStepUpRequest, WebAuthnUser, WebAuthnVerifyRequest,
};
use rsauth_core::values::base64;
use rsauth_core::{
    Assertion, Attestation, AuthError, AuthResult, CreationOptions, KeyDescriptor, MfaProof,
    Passkey, PasskeyId, RequestOptions,
};

use crate::error::HttpError;
use crate::extract::{AuthUser, Client, IdPath, JsonBody, OptionalAuthUser};
use crate::routes::convert::to_sign_in;
use crate::state::AuthState;

type Details<T> = Json<DetailsResponse<T>>;

fn details<T>(data: T) -> Details<T> {
    Json(DetailsResponse { data })
}

/// `preferred` or `required`.
fn verification(required: bool) -> String {
    if required { "required" } else { "preferred" }.to_owned()
}

fn to_descriptor(key: &KeyDescriptor) -> WebAuthnCredentialDescriptor {
    WebAuthnCredentialDescriptor {
        kind: PUBLIC_KEY.to_owned(),
        id: base64::encode(&key.id),
        transports: key.transports.clone(),
    }
}

fn to_request(options: &RequestOptions) -> WebAuthnRequestOptions {
    WebAuthnRequestOptions {
        challenge: base64::encode(&options.challenge),
        timeout: options.timeout_ms,
        rp_id: options.rp_id.clone(),
        allow_credentials: options.allow.iter().map(to_descriptor).collect(),
        user_verification: verification(options.user_verification),
    }
}

fn to_creation(options: &CreationOptions) -> WebAuthnCreationOptions {
    WebAuthnCreationOptions {
        rp: WebAuthnRelyingParty {
            id: options.rp_id.clone(),
            name: options.rp_name.clone(),
        },
        user: WebAuthnUser {
            id: base64::encode(&options.user_handle),
            name: options.user_name.clone(),
            display_name: options.display_name.clone(),
        },
        challenge: base64::encode(&options.challenge),
        pub_key_cred_params: options
            .algorithms
            .iter()
            .map(|alg| WebAuthnCredentialParameters {
                kind: PUBLIC_KEY.to_owned(),
                alg: *alg,
            })
            .collect(),
        timeout: options.timeout_ms,
        exclude_credentials: options.exclude.iter().map(to_descriptor).collect(),
        authenticator_selection: WebAuthnAuthenticatorSelection {
            resident_key: "preferred".to_owned(),
            require_resident_key: false,
            user_verification: verification(options.user_verification),
        },
        attestation: "none".to_owned(),
        extensions: WebAuthnCreationExtensions { cred_props: true },
    }
}

fn to_passkey(key: &Passkey) -> PasskeyResponse {
    PasskeyResponse {
        id: key.id.as_uuid(),
        credential_id: base64::encode(&key.credential_id),
        label: key.label.clone(),
        transports: key.transports.clone(),
        backup_eligible: key.backup_eligible,
        backup_state: key.backup_state,
        discoverable: key.discoverable,
        created_at: key.created_at,
        last_used_at: key.last_used_at,
    }
}

/// `type` must be `public-key` and `id` must repeat `rawId`.
fn check_credential(kind: &str, id: &str, raw_id: &str) -> AuthResult<()> {
    if kind != PUBLIC_KEY {
        return Err(AuthError::validation(
            "credential.type",
            "Must be public-key.",
        ));
    }
    if id != raw_id {
        return Err(AuthError::validation("credential.id", "Must equal rawId."));
    }
    Ok(())
}

/// The core assertion for a browser's `AuthenticationResponseJSON`.
pub(crate) fn to_assertion(credential: &WebAuthnAuthentication) -> AuthResult<Assertion> {
    check_credential(&credential.kind, &credential.id, &credential.raw_id)?;
    let response = &credential.response;
    Assertion::decode(
        &credential.raw_id,
        &response.client_data_json,
        &response.authenticator_data,
        &response.signature,
        response.user_handle.as_deref(),
    )
}

/// The core attestation for a browser's `RegistrationResponseJSON`.
fn to_attestation(credential: &WebAuthnRegistration) -> AuthResult<Attestation> {
    check_credential(&credential.kind, &credential.id, &credential.raw_id)?;
    let response = &credential.response;
    let discoverable = credential
        .client_extension_results
        .cred_props
        .as_ref()
        .and_then(|props| props.rk);
    Attestation::decode(
        &credential.raw_id,
        &response.client_data_json,
        &response.attestation_object,
        response.transports.clone(),
        discoverable,
    )
}

/// A fresh second factor read from [`MfaCodeRequest`]: a code or a security key's assertion.
pub(crate) enum Fresh {
    Code(String),
    Key(Box<Assertion>),
}

impl Fresh {
    /// Exactly one of `code` and `credential`.
    pub(crate) fn read(body: MfaCodeRequest) -> AuthResult<Self> {
        match (body.code, body.credential) {
            (Some(code), None) => Ok(Self::Code(code)),
            (None, Some(credential)) => Ok(Self::Key(Box::new(to_assertion(&credential)?))),
            _ => Err(AuthError::validation(
                "code",
                "Send either a code or a security key's credential.",
            )),
        }
    }

    pub(crate) fn proof(&self) -> MfaProof<'_> {
        match self {
            Self::Code(code) => MfaProof::from(code.as_str()),
            Self::Key(assertion) => MfaProof::from(assertion.as_ref()),
        }
    }
}

/// Starts the second step of a sign-in that answered `mfa_required` with a security key: the
/// options for `navigator.credentials.get`, limited to the account's keys.
#[utoipa::path(
    post,
    path = "/auth/mfa/webauthn/begin",
    operation_id = "rsauth_mfa_webauthn_begin",
    tag = "rsauth.auth",
    request_body = WebAuthnBeginRequest,
    responses(
        (status = 200, description = "Options for `navigator.credentials.get`", body = DetailsResponse<WebAuthnRequestOptions>),
        (status = 401, description = "An unknown, expired, or spent challenge (`INVALID_CODE`)", body = ErrorResponse),
        (status = 404, description = "The account has no security key (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 429, description = "Too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn begin(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<WebAuthnBeginRequest>,
) -> Result<Details<WebAuthnRequestOptions>, HttpError> {
    let options = state
        .mfa()?
        .sign_in_options(&body.challenge, &client)
        .await?;
    Ok(details(to_request(&options)))
}

/// Finishes a sign-in that answered `mfa_required` with the security key's assertion.
#[utoipa::path(
    post,
    path = "/auth/mfa/webauthn/finish",
    operation_id = "rsauth_mfa_webauthn_finish",
    tag = "rsauth.auth",
    request_body = WebAuthnVerifyRequest,
    responses(
        (status = 200, description = "Signed in with two factors", body = DetailsResponse<SignInResponse>),
        (status = 400, description = "A malformed credential (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "An assertion that does not verify, a key the account does not hold, or an unknown, expired, or spent challenge or ceremony (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many failed factors for the account (`MFA_LOCKED`), or too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn finish(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<WebAuthnVerifyRequest>,
) -> Result<Details<SignInResponse>, HttpError> {
    let assertion = to_assertion(&body.credential)?;
    let signed = state
        .mfa()?
        .verify(&body.challenge, &assertion, &client)
        .await?;
    Ok(details(to_sign_in(&signed)))
}

/// Starts a step-up, or the fresh second factor of a change, with a security key: the options
/// for `navigator.credentials.get`. Send the assertion to `POST /auth/mfa/step-up/webauthn/finish`,
/// or as `credential` to a route that takes a fresh second factor.
#[utoipa::path(
    post,
    path = "/auth/mfa/step-up/webauthn/begin",
    operation_id = "rsauth_mfa_step_up_webauthn_begin",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "Options for `navigator.credentials.get`", body = DetailsResponse<WebAuthnRequestOptions>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "No session, or a sign-in method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "No security key (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn step_up_begin(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Details<WebAuthnRequestOptions>, HttpError> {
    let options = state.mfa()?.step_up_options(&user).await?;
    Ok(details(to_request(&options)))
}

/// Raises the caller's session to `aal2` with a security key's assertion.
#[utoipa::path(
    post,
    path = "/auth/mfa/step-up/webauthn/finish",
    operation_id = "rsauth_mfa_step_up_webauthn_finish",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    request_body = WebAuthnStepUpRequest,
    responses(
        (status = 204, description = "Stepped up"),
        (status = 400, description = "A malformed credential (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or an assertion that does not verify (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session, or a sign-in method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many failed factors (`MFA_LOCKED`) or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn step_up_finish(
    State(state): State<AuthState>,
    user: AuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<WebAuthnStepUpRequest>,
) -> Result<StatusCode, HttpError> {
    let assertion = to_assertion(&body.credential)?;
    state.mfa()?.step_up(&user, &assertion, &client).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts registering a security key: the options for `navigator.credentials.create`. Signed
/// in (a step-up while the account has a primary factor, otherwise a recent sign-in), or with
/// the challenge of an enrollment step. The route sits behind the optional guard, so a pending
/// account's token is treated as no token.
#[utoipa::path(
    post,
    path = "/auth/mfa/webauthn/register/begin",
    operation_id = "rsauth_mfa_webauthn_register_begin",
    tag = "rsauth.auth",
    security((), ("bearerAuth" = [])),
    request_body = WebAuthnRegisterBeginRequest,
    responses(
        (status = 200, description = "Options for `navigator.credentials.create`", body = DetailsResponse<WebAuthnCreationOptions>),
        (status = 400, description = "The account holds 10 security keys (`VALIDATION_ERROR` on `credential`)", body = ErrorResponse),
        (status = 401, description = "No valid token and no challenge (`UNAUTHORIZED`), no recent step-up (`STEP_UP_REQUIRED`) or sign-in (`REAUTH_REQUIRED`), or an unknown, expired, or spent challenge (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn register_begin(
    State(state): State<AuthState>,
    OptionalAuthUser(user): OptionalAuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<WebAuthnRegisterBeginRequest>,
) -> Result<Details<WebAuthnCreationOptions>, HttpError> {
    let mfa = state.mfa()?;
    let options = match (body.challenge, user) {
        (Some(challenge), _) => mfa.enroll_options(&challenge, &client).await?,
        (None, Some(user)) => mfa.register_options(&user).await?,
        (None, None) => return Err(AuthError::Unauthorized.into()),
    };
    Ok(details(to_creation(&options)))
}

/// Finishes registering a security key with the browser's new credential. Signed in: the key is
/// added, the other sessions end, and the current one becomes `aal2` (`201` with the key). With
/// an enrollment challenge: every session ends and the answer is a new `aal2` session (`200`).
#[utoipa::path(
    post,
    path = "/auth/mfa/webauthn/register/finish",
    operation_id = "rsauth_mfa_webauthn_register_finish",
    tag = "rsauth.auth",
    security((), ("bearerAuth" = [])),
    request_body = WebAuthnRegisterRequest,
    responses(
        (status = 200, description = "Enrolled through a challenge and signed in", body = DetailsResponse<SignInResponse>),
        (status = 201, description = "Registered; the current session is now `aal2`", body = DetailsResponse<PasskeyResponse>),
        (status = 400, description = "A malformed credential or label, or the account holds 10 security keys (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "No token and no challenge (`UNAUTHORIZED`), no recent step-up (`STEP_UP_REQUIRED`) or sign-in (`REAUTH_REQUIRED`), or a credential that does not verify or an unknown, expired, or spent challenge or ceremony (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 409, description = "The credential is registered already (`FACTOR_EXISTS`)", body = ErrorResponse),
        (status = 429, description = "Too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn register_finish(
    State(state): State<AuthState>,
    OptionalAuthUser(user): OptionalAuthUser,
    Client(client): Client,
    JsonBody(body): JsonBody<WebAuthnRegisterRequest>,
) -> Result<Response, HttpError> {
    let mfa = state.mfa()?;
    let attestation = to_attestation(&body.credential)?;
    let label = body.label.as_deref();
    match (body.challenge, user) {
        (Some(challenge), _) => {
            let signed = mfa
                .enroll_key(&challenge, &attestation, label, &client)
                .await?;
            Ok(details(to_sign_in(&signed)).into_response())
        }
        (None, Some(user)) => {
            let key = mfa.register(&user, &attestation, label).await?;
            Ok((StatusCode::CREATED, details(to_passkey(&key))).into_response())
        }
        (None, None) => Err(AuthError::Unauthorized.into()),
    }
}

/// The caller's security keys, oldest first.
#[utoipa::path(
    get,
    path = "/auth/mfa/webauthn",
    operation_id = "rsauth_mfa_webauthn_list",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    responses(
        (status = 200, description = "The caller's keys", body = ListResponse<PasskeyResponse>),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
    )
)]
pub(crate) async fn list(
    State(state): State<AuthState>,
    user: AuthUser,
) -> Result<Json<ListResponse<PasskeyResponse>>, HttpError> {
    let keys = state.mfa()?.passkeys(&user).await?;
    let items: Vec<PasskeyResponse> = keys.iter().map(to_passkey).collect();
    let total = u64::try_from(items.len()).unwrap_or(u64::MAX);
    Ok(Json(ListResponse { items, total }))
}

/// Renames one of the caller's security keys. Needs a recent step-up.
#[utoipa::path(
    patch,
    path = "/auth/mfa/webauthn/{id}",
    operation_id = "rsauth_mfa_webauthn_rename",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = uuid::Uuid, Path, description = "The key's id")),
    request_body = PasskeyRenameRequest,
    responses(
        (status = 204, description = "Renamed"),
        (status = 400, description = "A bad label or id (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), or no recent step-up (`STEP_UP_REQUIRED`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "The caller holds no such key (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
    )
)]
pub(crate) async fn rename(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
    JsonBody(body): JsonBody<PasskeyRenameRequest>,
) -> Result<StatusCode, HttpError> {
    state
        .mfa()?
        .rename(&user, PasskeyId::from(id), &body.label)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes one of the caller's security keys (and the recovery codes, when no primary factor
/// remains), and signs out the other sessions. Needs a recent step-up and a fresh second factor.
#[utoipa::path(
    delete,
    path = "/auth/mfa/webauthn/{id}",
    operation_id = "rsauth_mfa_webauthn_remove",
    tag = "rsauth.auth",
    security(("bearerAuth" = [])),
    params(("id" = uuid::Uuid, Path, description = "The key's id")),
    request_body = MfaCodeRequest,
    responses(
        (status = 204, description = "Removed"),
        (status = 400, description = "A bad id, or not exactly one of `code` and `credential` (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "Missing, expired, or revoked token (`UNAUTHORIZED`), no recent step-up (`STEP_UP_REQUIRED`), or a wrong factor (`INVALID_CODE`)", body = ErrorResponse),
        (status = 403, description = "No session or a method two-factor authentication does not cover (`FORBIDDEN`)", body = ErrorResponse),
        (status = 404, description = "The caller holds no such key (`ENTITY_NOT_FOUND`)", body = ErrorResponse),
        (status = 422, description = "The caller's role requires two-factor authentication and this is the last authenticator or key (`LAST_FACTOR`)", body = ErrorResponse),
        (status = 429, description = "Too many failed factors (`MFA_LOCKED`) or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn remove(
    State(state): State<AuthState>,
    user: AuthUser,
    IdPath(id): IdPath,
    Client(client): Client,
    JsonBody(body): JsonBody<MfaCodeRequest>,
) -> Result<StatusCode, HttpError> {
    let fresh = Fresh::read(body)?;
    state
        .mfa()?
        .remove_key(&user, PasskeyId::from(id), fresh.proof(), &client)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

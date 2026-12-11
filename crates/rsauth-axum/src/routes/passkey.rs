//! `/auth/passkey/*`: passkey sign-in (ADR-015). Mounted only while `passkey` is in
//! `AUTH_METHODS`. Both routes are public and rate limited.
//!
//! `begin` answers a token and WebAuthn Level 3 request options JSON for
//! `PublicKeyCredential.parseRequestOptionsFromJSON`, with no `allowCredentials` (usernameless:
//! `navigator.credentials.get({ mediation: "conditional", publicKey })` works); `finish` reads
//! the token and what `credential.toJSON()` returns, without PRF results. Passkeys are registered
//! through `POST /auth/mfa/webauthn/register/begin` and `/finish` with `passkey: true`.

use axum::Json;
use axum::extract::State;
use rsauth_contracts::{
    DetailsResponse, ErrorResponse, PasskeyBeginResponse, PasskeyFinishRequest, SignInResponse,
};
use rsauth_core::Assertion;

use crate::error::HttpError;
use crate::extract::{Client, JsonBody};
use crate::routes::convert::to_sign_in;
use crate::state::AuthState;

type Details<T> = Json<DetailsResponse<T>>;

fn details<T>(data: T) -> Details<T> {
    Json(DetailsResponse { data })
}

/// Starts a passkey sign-in: a token and the options for `navigator.credentials.get`.
#[utoipa::path(
    post,
    path = "/auth/passkey/begin",
    operation_id = "rsauth_passkey_begin",
    tag = "rsauth.auth",
    responses(
        (status = 200, description = "The ceremony's token and the options for `navigator.credentials.get`", body = DetailsResponse<PasskeyBeginResponse>),
        (status = 429, description = "Too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn begin(
    State(state): State<AuthState>,
    Client(client): Client,
) -> Result<Details<PasskeyBeginResponse>, HttpError> {
    let start = state.passkey()?.begin(&client).await?;
    Ok(details(PasskeyBeginResponse::from(&start)))
}

/// Finishes a passkey sign-in with the token and the passkey's assertion: a session with methods
/// `passkey` at `aal2`, without a second step.
#[utoipa::path(
    post,
    path = "/auth/passkey/finish",
    operation_id = "rsauth_passkey_finish",
    tag = "rsauth.auth",
    request_body = PasskeyFinishRequest,
    responses(
        (status = 200, description = "Signed in", body = DetailsResponse<SignInResponse>),
        (status = 400, description = "A malformed credential, or one that carries PRF results (`VALIDATION_ERROR`)", body = ErrorResponse),
        (status = 401, description = "An assertion that does not pass, a credential that is not a sign-in passkey, or an unknown, expired, or spent ceremony (`PASSKEY_REJECTED`)", body = ErrorResponse),
        (status = 403, description = "The account is disabled (`FORBIDDEN`)", body = ErrorResponse),
        (status = 429, description = "Too many failed factors for the account (`MFA_LOCKED`), or too many requests or failures from this client (`RATE_LIMITED`)", body = ErrorResponse,
            headers(("Retry-After" = u64, description = "Seconds to wait"))),
    )
)]
pub(crate) async fn finish(
    State(state): State<AuthState>,
    Client(client): Client,
    JsonBody(body): JsonBody<PasskeyFinishRequest>,
) -> Result<Details<SignInResponse>, HttpError> {
    let assertion = Assertion::try_from(&body.credential)?;
    let signed = state
        .passkey()?
        .finish(&body.token, &assertion, &client)
        .await?;
    Ok(details(to_sign_in(&signed)))
}

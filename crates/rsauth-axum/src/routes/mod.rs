//! The `/auth/*` and `/admin/users` routes as a `utoipa_axum` `OpenApiRouter`.
//!
//! [`router`] applies [`AuthState`] itself and returns `OpenApiRouter<S>` for any application
//! state `S`, so applications merge it into their own router (and OpenAPI document) without
//! adding the auth services to their state:
//!
//! ```ignore
//! let (router, openapi) = OpenApiRouter::<AppState>::new()
//!     .nest("/api", auth.router().merge(widget_routes.layer(auth.guard())))
//!     .split_for_parts();
//! let app = router.with_state(app_state);
//! ```

mod admin;
mod auth;
mod convert;
mod email;
mod mfa;
mod microsoft;
mod oidc;
mod opaque;
mod password;
mod recovery;
mod sessions;
mod signup;
mod vault;
mod webauthn;

use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rsauth_core::{PasswordProtocol, Role};
use utoipa::openapi::OpenApi;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::tag::TagBuilder;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::error::HttpError;
use crate::ip::client_info;
use crate::request_id::request_scope;
use crate::state::AuthState;

/// Name of the OpenAPI security scheme (`Authorization: Bearer <token>`) the signed-in routes
/// require. Applications can list it on their own guarded routes:
/// `#[utoipa::path(..., security(("bearerAuth" = [])))]`.
pub const SECURITY_SCHEME: &str = "bearerAuth";

/// The auth routes of the enabled sign-in methods, with their own state applied. A method that
/// is not enabled has no routes at all: its paths answer as the application's router answers
/// any unknown path, and no handler of it runs.
///
/// - Every method, public and rate limited per client IP: `GET /auth/setup`.
/// - Every method, signed-in users: `PATCH /auth/me`; pending accounts too: `GET /auth/me`.
/// - Every method, administrators: `GET /admin/users`, `GET`, `PATCH`, and `DELETE
///   /admin/users/{id}`, `POST /admin/users/{id}/approve`, `POST /admin/users/{id}/reject`.
/// - Password sign-in: `POST /auth/register` and `POST /auth/login` (public, rate limited),
///   `POST /auth/password`, and for administrators `POST /admin/users` (temporary password) and
///   `POST /admin/users/{id}/unlock`. While `AUTH_PASSWORD_PROTOCOL` is `opaque`, the classic
///   ones (and a new password in `PATCH /admin/users/{id}`) answer `403` (`PROTOCOL_DISABLED`).
/// - OPAQUE, while `AUTH_PASSWORD_PROTOCOL` is `opaque` or `both`: `POST /auth/opaque/login/start`,
///   `POST /auth/opaque/login/finish`, `POST /auth/opaque/register/start`,
///   `POST /auth/opaque/register/finish`, `POST /auth/opaque/enroll/start`, and
///   `POST /auth/opaque/enroll/finish` (public, rate limited), `POST /auth/opaque/password/start`
///   and `POST /auth/opaque/password/finish` (signed in), for administrators
///   `POST /admin/users/invite` and `POST /admin/users/{id}/enroll`, and while it is `both`,
///   `POST /auth/opaque/upgrade/start` and `POST /auth/opaque/upgrade/finish` (signed in).
/// - Password, OpenID Connect, or email sign-in (the methods that issue sessions): `POST /auth/logout`
///   (pending accounts too), `GET /auth/sessions`, `DELETE /auth/sessions/{id}`, and
///   `POST /auth/sessions/revoke-others`.
/// - Microsoft sign-in: `POST /auth/microsoft/setup` (signed in, pending accounts too, rate
///   limited).
/// - OpenID Connect sign-in: `POST /auth/oidc/session` (public, rate limited) and
///   `POST /auth/oidc/setup` (signed in, pending accounts too, rate limited).
/// - Email sign-in: `POST /auth/email/start` and `POST /auth/email/verify` (public, rate
///   limited), `POST /auth/email/change` and `POST /auth/email/confirm` (signed in), and
///   `POST /auth/email/setup` (signed in, pending accounts too, rate limited).
/// - Self-signup, while `AUTH_SIGNUP_LINK_URL` is set: `POST /auth/signup` (signed in, pending
///   accounts too), and `POST /auth/signup/review` and `POST /auth/signup/decide` (public with an
///   approval link's token, rate limited; a signed-in administrator too unless
///   `AUTH_SIGNUP_TOKEN_ONLY` is set).
/// - The vault, while `AUTH_VAULT` is on (signed in): `GET`, `POST`, and `PATCH /auth/vault`,
///   `POST /auth/vault/rotate`, `POST /auth/vault/disable`, and
///   `POST /auth/vault/slots/{id}/used`.
/// - Two-factor authentication, while `AUTH_MFA` is on: `POST /auth/mfa/verify` (public, rate
///   limited), `POST /auth/mfa/totp/begin` and `POST /auth/mfa/totp/confirm` (signed in, or
///   public with an enrollment challenge; rate limited), and `POST /auth/mfa/step-up`,
///   `DELETE /auth/mfa/totp`, and `POST` and `DELETE /auth/mfa/recovery-codes` (signed in).
/// - Security keys, while `AUTH_MFA_WEBAUTHN` is on too: `POST /auth/mfa/webauthn/begin` and
///   `POST /auth/mfa/webauthn/finish` (public, rate limited),
///   `POST /auth/mfa/webauthn/register/begin` and `POST /auth/mfa/webauthn/register/finish`
///   (signed in, or public with an enrollment challenge; rate limited), and
///   `POST /auth/mfa/step-up/webauthn/begin`, `POST /auth/mfa/step-up/webauthn/finish`,
///   `GET /auth/mfa/webauthn`, and `PATCH` and `DELETE /auth/mfa/webauthn/{id}` (signed in).
///
/// Error bodies echo the `X-Request-Id` request header as `requestId`.
pub fn router<S>(state: AuthState) -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    let password = state.auth().password().is_some();
    let sessions = state.auth().session_service().is_some();
    let limited = || middleware::from_fn_with_state(state.clone(), limit);

    let mut public = OpenApiRouter::default().routes(routes!(auth::setup));
    let mut pending = OpenApiRouter::default().routes(routes!(auth::me));
    let mut signed_in = OpenApiRouter::default().routes(routes!(auth::update_me));
    let mut admin = OpenApiRouter::default()
        .routes(routes!(admin::list))
        .routes(routes!(admin::get, admin::update, admin::delete))
        .routes(routes!(admin::approve))
        .routes(routes!(admin::reject));
    let router = setups(&state);
    if password {
        public = public
            .routes(routes!(password::register))
            .routes(routes!(password::login));
        admin = admin
            .routes(routes!(admin::create))
            .routes(routes!(admin::unlock));
        if state.auth().opaque().is_some() {
            admin = admin
                .routes(routes!(admin::invite))
                .routes(routes!(admin::enroll));
        }
        signed_in = signed_in.routes(routes!(password::change_password));
    }
    if sessions {
        pending = pending.routes(routes!(sessions::logout));
        signed_in = signed_in
            .routes(routes!(sessions::sessions))
            .routes(routes!(sessions::revoke))
            .routes(routes!(sessions::revoke_others));
    }
    let (signup_pending, decisions) = signup_routes(&state);
    pending = pending.merge(signup_pending);
    let (extra_public, extra_signed_in, enrollment) = optional_routes(&state);
    public = public.merge(extra_public);
    signed_in = signed_in.merge(extra_signed_in);
    let router = router.merge(enrollment).merge(decisions);
    let mut router = router
        .merge(public.route_layer(limited()))
        .merge(pending.route_layer(state.guard().admit_pending()))
        .merge(signed_in.route_layer(state.guard()))
        .merge(admin.route_layer(state.guard().require(Role::Administrator)))
        .layer(middleware::from_fn(request_scope));
    document(router.get_openapi_mut());
    router.with_state(state)
}

/// The routes of self-signup while it is on: the request (pending accounts too) and the decision
/// page's (public with a token, a signed-in caller optional, rate limited).
fn signup_routes(state: &AuthState) -> (OpenApiRouter<AuthState>, OpenApiRouter<AuthState>) {
    if state.auth().signup().is_none() {
        return (OpenApiRouter::default(), OpenApiRouter::default());
    }
    let pending = OpenApiRouter::default().routes(routes!(signup::submit));
    let decisions = OpenApiRouter::default()
        .routes(routes!(signup::review))
        .routes(routes!(signup::decide))
        .route_layer(state.guard().optional())
        .route_layer(middleware::from_fn_with_state(state.clone(), limit));
    (pending, decisions)
}

/// The routes of OpenID Connect sign-in, the vault, email sign-in, password recovery, and
/// two-factor authentication, each only while it is on: the public ones (rate limited by the caller), the
/// signed-in ones, and the enrollment routes of two-factor authentication with their own layers
/// (signed in or with a challenge, rate limited).
fn optional_routes(
    state: &AuthState,
) -> (
    OpenApiRouter<AuthState>,
    OpenApiRouter<AuthState>,
    OpenApiRouter<AuthState>,
) {
    let auth = state.auth();
    let mut public = OpenApiRouter::default();
    let mut signed_in = OpenApiRouter::default();
    let mut enrollment = OpenApiRouter::default();
    if auth.oidc().is_some() {
        public = public.routes(routes!(oidc::session));
    }
    if auth.opaque().is_some() {
        let (opaque_public, opaque_signed_in) = opaque_routes(auth.config().password_protocol());
        public = public.merge(opaque_public);
        signed_in = signed_in.merge(opaque_signed_in);
    }
    if auth.vault().is_some() {
        signed_in = signed_in.merge(vault_routes());
    }
    if auth.email().is_some() {
        let (start, account) = email_routes();
        public = public.merge(start);
        signed_in = signed_in.merge(account);
    }
    if auth.recovery().is_some() {
        public = public
            .routes(routes!(recovery::forgot))
            .routes(routes!(recovery::reset));
    }
    if let Some(mfa) = auth.mfa() {
        public = public.routes(routes!(mfa::verify));
        signed_in = signed_in
            .routes(routes!(mfa::step_up))
            .routes(routes!(mfa::remove))
            .routes(routes!(mfa::generate, mfa::clear));
        enrollment = enrollment
            .routes(routes!(mfa::begin))
            .routes(routes!(mfa::confirm));
        if mfa.webauthn() {
            let (keys_public, keys_signed_in, keys_enrollment) = webauthn_routes();
            public = public.merge(keys_public);
            signed_in = signed_in.merge(keys_signed_in);
            enrollment = enrollment.merge(keys_enrollment);
        }
        enrollment = enrollment
            .route_layer(state.guard().optional())
            .route_layer(middleware::from_fn_with_state(state.clone(), limit));
    }
    (public, signed_in, enrollment)
}

/// The routes of OPAQUE: the public sign-in and registration, and the signed-in password change
/// (and, while both protocols run, the move of a classic account).
fn opaque_routes(
    protocol: PasswordProtocol,
) -> (OpenApiRouter<AuthState>, OpenApiRouter<AuthState>) {
    let public = OpenApiRouter::default()
        .routes(routes!(opaque::login_start))
        .routes(routes!(opaque::login_finish))
        .routes(routes!(opaque::register_start))
        .routes(routes!(opaque::register_finish))
        .routes(routes!(opaque::enroll_start))
        .routes(routes!(opaque::enroll_finish));
    let mut signed_in = OpenApiRouter::default()
        .routes(routes!(opaque::password_start))
        .routes(routes!(opaque::password_finish));
    if protocol.classic() {
        signed_in = signed_in
            .routes(routes!(opaque::upgrade_start))
            .routes(routes!(opaque::upgrade_finish));
    }
    (public, signed_in)
}

/// The routes of security keys: the public second step of sign-in, the signed-in ones, and
/// registration (signed in or with an enrollment challenge).
fn webauthn_routes() -> (
    OpenApiRouter<AuthState>,
    OpenApiRouter<AuthState>,
    OpenApiRouter<AuthState>,
) {
    let public = OpenApiRouter::default()
        .routes(routes!(webauthn::begin))
        .routes(routes!(webauthn::finish));
    let signed_in = OpenApiRouter::default()
        .routes(routes!(webauthn::step_up_begin))
        .routes(routes!(webauthn::step_up_finish))
        .routes(routes!(webauthn::list))
        .routes(routes!(webauthn::rename, webauthn::remove));
    let enrollment = OpenApiRouter::default()
        .routes(routes!(webauthn::register_begin))
        .routes(routes!(webauthn::register_finish));
    (public, signed_in, enrollment)
}

/// The routes of email sign-in besides setup: the public ones and the signed-in ones.
fn email_routes() -> (OpenApiRouter<AuthState>, OpenApiRouter<AuthState>) {
    let public = OpenApiRouter::default()
        .routes(routes!(email::start))
        .routes(routes!(email::verify));
    let signed_in = OpenApiRouter::default()
        .routes(routes!(email::change))
        .routes(routes!(email::confirm));
    (public, signed_in)
}

/// The routes of the end-to-end encryption vault, all signed in.
fn vault_routes() -> OpenApiRouter<AuthState> {
    OpenApiRouter::default()
        .routes(routes!(vault::get, vault::create, vault::change))
        .routes(routes!(vault::next))
        .routes(routes!(vault::rotate))
        .routes(routes!(vault::disable))
        .routes(routes!(vault::used))
}

/// The first-run setup routes of the enabled methods without a password (Microsoft, OpenID
/// Connect, email): signed in (pending accounts too) and rate limited. The rate limit runs
/// before the guard, so a flood never reaches token checks.
fn setups(state: &AuthState) -> OpenApiRouter<AuthState> {
    let auth = state.auth();
    let mut routes = OpenApiRouter::default();
    if auth.microsoft().is_some() {
        routes = routes.routes(routes!(microsoft::setup));
    }
    if auth.oidc().is_some() {
        routes = routes.routes(routes!(oidc::setup));
    }
    if auth.email().is_some() {
        routes = routes.routes(routes!(email::setup));
    }
    // A route layer needs a route to apply to.
    if auth.microsoft().is_none() && auth.oidc().is_none() && auth.email().is_none() {
        return routes;
    }
    routes
        .route_layer(state.guard().admit_pending())
        .route_layer(middleware::from_fn_with_state(state.clone(), limit))
}

/// Request rate limit of the public routes, per client IP.
async fn limit(State(state): State<AuthState>, request: Request, next: Next) -> Response {
    let client = client_info(request.extensions(), request.headers(), state.proxies());
    match state.limiter().check(client.ip()) {
        Ok(()) => next.run(request).await,
        Err(error) => HttpError::from(error).into_response(),
    }
}

/// OpenAPI tag of the setup, sign-in, and own-account routes. Namespaced like the schemas, so it
/// cannot merge with a tag of the application's document.
pub const AUTH_TAG: &str = "rsauth.auth";

/// OpenAPI tag of the account administration routes.
pub const ADMIN_TAG: &str = "rsauth.admin";

/// Adds the bearer security scheme and the tag descriptions.
fn document(openapi: &mut OpenApi) {
    openapi
        .components
        .get_or_insert_with(Default::default)
        .add_security_scheme(
            SECURITY_SCHEME,
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "Session token from `POST /auth/login`, `POST /auth/register`, \
                         `POST /auth/opaque/login/finish`, `POST /auth/opaque/register/finish`, \
                         `POST /auth/oidc/session`, or `POST /auth/email/verify`, or a \
                         Microsoft Entra ID access token, depending on the enabled sign-in \
                         methods.",
                    ))
                    .build(),
            ),
        );
    openapi.tags = Some(vec![
        TagBuilder::new()
            .name(AUTH_TAG)
            .description(Some(
                "RsAuth: setup, registration, sign-in, and the caller's account and sessions.",
            ))
            .build(),
        TagBuilder::new()
            .name(ADMIN_TAG)
            .description(Some(
                "RsAuth: account administration (administrators only).",
            ))
            .build(),
    ]);
}

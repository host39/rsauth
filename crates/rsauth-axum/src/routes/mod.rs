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
mod microsoft;
mod oidc;
mod password;
mod sessions;

use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use rsauth_core::Role;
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
///   /admin/users/{id}`, `POST /admin/users/{id}/approve`.
/// - Password sign-in: `POST /auth/register` and `POST /auth/login` (public, rate limited),
///   `POST /auth/password`, and for administrators `POST /admin/users` (temporary password) and
///   `POST /admin/users/{id}/unlock`.
/// - Password or OpenID Connect sign-in (the methods that issue sessions): `POST /auth/logout`
///   (pending accounts too), `GET /auth/sessions`, `DELETE /auth/sessions/{id}`, and
///   `POST /auth/sessions/revoke-others`.
/// - Microsoft sign-in: `POST /auth/microsoft/setup` (signed in, pending accounts too, rate
///   limited).
/// - OpenID Connect sign-in: `POST /auth/oidc/session` (public, rate limited) and
///   `POST /auth/oidc/setup` (signed in, pending accounts too, rate limited).
///
/// Error bodies echo the `X-Request-Id` request header as `requestId`.
pub fn router<S>(state: AuthState) -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    let password = state.auth().password().is_some();
    let microsoft = state.auth().microsoft().is_some();
    let oidc = state.auth().oidc().is_some();
    let sessions = state.auth().session_service().is_some();
    let limited = || middleware::from_fn_with_state(state.clone(), limit);

    let mut public = OpenApiRouter::default().routes(routes!(auth::setup));
    let mut pending = OpenApiRouter::default().routes(routes!(auth::me));
    let mut signed_in = OpenApiRouter::default().routes(routes!(auth::update_me));
    let mut admin = OpenApiRouter::default()
        .routes(routes!(admin::list))
        .routes(routes!(admin::get, admin::update, admin::delete))
        .routes(routes!(admin::approve));
    let mut router = OpenApiRouter::default();
    if password {
        public = public
            .routes(routes!(password::register))
            .routes(routes!(password::login));
        admin = admin
            .routes(routes!(admin::create))
            .routes(routes!(admin::unlock));
        signed_in = signed_in.routes(routes!(password::change_password));
    }
    if sessions {
        pending = pending.routes(routes!(sessions::logout));
        signed_in = signed_in
            .routes(routes!(sessions::sessions))
            .routes(routes!(sessions::revoke))
            .routes(routes!(sessions::revoke_others));
    }
    if oidc {
        public = public.routes(routes!(oidc::session));
        router = router.merge(
            OpenApiRouter::default()
                .routes(routes!(oidc::setup))
                .route_layer(state.guard().admit_pending())
                .route_layer(limited()),
        );
    }
    if microsoft {
        // The rate limit runs before the guard, so a flood never reaches token checks.
        router = router.merge(
            OpenApiRouter::default()
                .routes(routes!(microsoft::setup))
                .route_layer(state.guard().admit_pending())
                .route_layer(limited()),
        );
    }
    let mut router = router
        .merge(public.route_layer(limited()))
        .merge(pending.route_layer(state.guard().admit_pending()))
        .merge(signed_in.route_layer(state.guard()))
        .merge(admin.route_layer(state.guard().require(Role::Administrator)))
        .layer(middleware::from_fn(request_scope));
    document(router.get_openapi_mut());
    router.with_state(state)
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
                        "Session token from `POST /auth/login`, `POST /auth/register`, or \
                         `POST /auth/oidc/session`, or a Microsoft Entra ID access token, \
                         depending on the enabled sign-in methods.",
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

# RsAuth

Reusable authentication and authorization for Rust applications on sqlx and Postgres. An application adds the `rsauth` crate, runs its migrations, and calls its services from whatever serves its requests: any HTTP framework, or none. Axum applications can also turn on the optional axum adapter for ready routes and a guard layer. Every application becomes a client of this library, so security fixes and new sign-in methods land once.

## Status

**v0.1.** The library started as `rustauth` (repository `lib-rustauth`) and is now `rsauth`, functions first with axum opt-in ([ADR-004](./docs/adr/004-functions-first.md)). The version stays `0.1.0` until the owner names the next one. The domain, Postgres storage, crypto, the request helpers, the axum adapter, the `rsauth` facade, the `@rsauth/contracts` TypeScript package, and the [integration guide](./docs/integration.md) are in place and tested (unit tests with in-memory fakes, route tests, end-to-end tests against Postgres, Zod tests on captured responses, and a scratch application that installs the package from git). Until a release tag is on GitHub, pin a `rev`. What each release adds and how to upgrade to it: [CHANGELOG.md](./CHANGELOG.md).

## What It Covers

- Sign-in methods chosen at startup (`AUTH_METHODS`: any of `password`, `microsoft`, `oidc`, and `email`). A method that is off has no routes, no service, and no token checks, so its code cannot be reached.
- Microsoft Entra ID sign-in: the access token a web app gets with MSAL is checked on every request (RS256 with the tenant's published keys, issuer, tenant, audience, scope, lifetime). The first sign-in of a person creates a pending account that the application or an administrator approves.
- OpenID Connect sign-in with any standards-compliant provider (Authelia and others), configured by issuer URL: the web app runs the code flow with PKCE and exchanges the ID token once for an RsAuth session. Accounts are linked by issuer and subject, pending until approved like Microsoft ones.
- Passwordless email sign-in: one mail holds a one-time code and a link, either of which signs in once. The mail goes through a `Mailer`: the application's own, or the built-in SMTP mailer of the opt-in `smtp` feature (`rsauth::smtp`, configured with `AUTH_SMTP_*`; see [ADR-013](./docs/adr/013-smtp-mailer.md)).
- Password recovery by email (`AUTH_PASSWORD_RECOVERY_URL`, with `password` and `email` enabled): a mailed code or link resets the account to an OPAQUE enrollment through `POST /auth/password/forgot` and `/auth/password/reset`, so the server never sees the new password. See [ADR-013](./docs/adr/013-smtp-mailer.md).
- An optional end-to-end encryption key vault (`AUTH_VAULT=true`, off by default): clients wrap a data key they made into slots (passphrase, recovery key, security key) and the server stores only opaque wraps; applications encrypt their own records, with the client side in `rsauth::vault` (feature `vault`). See [ADR-007](./docs/adr/007-e2ee-vault.md).
- Username and password sign-in over OPAQUE, the only password protocol: the server never sees the password and stores no password hash; the server side and a Rust client are in `rsauth::opaque` (feature `opaque`, on by default), and browsers use `@serenity-kit/opaque`. See [ADR-011](./docs/adr/011-opaque-password-authentication.md).
- Opaque bearer session tokens, stored only as SHA-256 hashes, so they are revocable immediately and need no signing keys.
- First-run setup: the first account becomes an administrator and needs a setup token.
- Roles for authorization: `administrator`, `manager`, `user`.
- Account administration: invite (the account sets its own password with a single-use enrollment token), disable, reset password (a fresh enrollment token), change role, unlock, delete, with a last-administrator guard.
- Session management: list your own sessions, revoke one, revoke all others.
- Brute-force protection: temporary account lockout, per-IP failure limits, and rate limits on the public routes, with trusted-proxy handling.
- Postgres storage in its own schema, `auth`, with its own migration history and a schema check at startup.

Two-factor (TOTP), passkeys, other identity providers, email recovery, and fine-grained permissions are designed for and will arrive in later releases without changing the existing tables except by adding columns.

## Quick Integration

The [integration guide](./docs/integration.md) walks through every step: dependency, migrate order, `auth.users` references, configuration, calling the services, the optional axum adapter, error mapping, tests, and the web client. In short, pin a release tag (or a `rev` before the first tag):

```toml
[dependencies]
rsauth = { git = "https://github.com/host39/rsauth", rev = "<commit>" } # tag once released
```

### On Any Framework

The default features give the services and Postgres storage, with no HTTP crate. Run the auth migrations before your own, build the library from your pool and configuration, and call its services from your handlers. `bearer` and `client_ip` read the request the same way the axum adapter does (these examples are compiled as tests of the `rsauth` crate, so they stay in step with the API):

```rust
use std::collections::HashMap;
use std::net::IpAddr;

use rsauth::{
    AuthConfig, AuthError, ClientInfo, OpaqueStep, Principal, Role, RsAuth, SignIn, bearer,
    client_ip,
};

async fn start(pool: sqlx::PgPool) -> Result<RsAuth, Box<dyn std::error::Error>> {
    // In your migrate step: the `auth` schema first, then your own migrations.
    rsauth::migrate(&pool).await?;

    let env: HashMap<String, String> = std::env::vars().collect();
    let auth = RsAuth::builder()
        .pool(pool)
        .config(AuthConfig::parse(&env)?) // or AuthConfig::builder()
        .build() // checks the `auth` schema, wires the crypto and Postgres adapters
        .await?;
    Ok(auth)
}

/// The caller's client. `peer` is the connection's own address; `forwarded_for` holds every
/// `X-Forwarded-For` header line in order, trusted only from `AUTH_TRUSTED_PROXIES`.
fn client(auth: &RsAuth, peer: Option<IpAddr>, forwarded_for: &[&str], agent: &str) -> ClientInfo {
    let proxies = auth.config().trusted_proxies();
    ClientInfo::new(client_ip(peer, forwarded_for.iter().copied(), proxies), agent)
}

/// Password sign-in is OPAQUE, in two round trips, so the server never sees the password. The
/// first handler answers the client's credential request (send `step.response` and
/// `step.token.expose()` back).
async fn sign_in_start(
    auth: &RsAuth,
    client: &ClientInfo,
    (username, request): (&str, &[u8]),
) -> Result<OpaqueStep, AuthError> {
    auth.limiter().check(client.ip())?; // per-IP request limit of the public operations
    let opaque = auth.opaque().ok_or(AuthError::MethodDisabled { method: "password" })?;
    opaque.login_start(username, request, client).await
}

/// The second handler checks the client's finalization: a session (send `token.expose()` to the
/// client), or a second step while `AUTH_MFA` is on.
async fn sign_in_finish(
    auth: &RsAuth,
    client: &ClientInfo,
    (login, finalization): (&str, &[u8]),
) -> Result<SignIn, AuthError> {
    auth.limiter().check(client.ip())?;
    let opaque = auth.opaque().ok_or(AuthError::MethodDisabled { method: "password" })?;
    opaque.login_finish(login, finalization, client).await
}

/// Every protected request: the caller from the `Authorization` header, then a role check.
async fn manager(auth: &RsAuth, authorization: Option<&str>) -> Result<Principal, AuthError> {
    let token = authorization.and_then(bearer).ok_or(AuthError::Unauthorized)?;
    let principal = auth.service().verify(token).await?;
    principal.require(Role::Manager)?; // `Forbidden` below manager
    Ok(principal)
}
```

Answer a failure with `error.status()`, `error.public_message()` (a generic message for server errors), and `error.code()`, plus `WWW-Authenticate: Bearer` on `401` and `Retry-After` (`error.retry_after_secs()`) on `429`.

### With axum

Turn on the `axum` feature (`features = ["axum", "postgres"]`), merge the library's routes into your `OpenApiRouter`, and guard your own routes:

```rust
use std::collections::HashMap;
use std::net::SocketAddr;

use axum::http::StatusCode;
use rsauth::{AuthConfig, AuthUser, HttpError, Role, RsAuth};
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;

#[derive(Clone)]
struct AppState;

#[derive(OpenApi)]
#[openapi(info(title = "my-app", version = "1.0.0"))]
struct ApiDoc;

async fn serve(pool: sqlx::PgPool) -> Result<(), Box<dyn std::error::Error>> {
    // In your migrate step: the `auth` schema first, then your own migrations.
    rsauth::migrate(&pool).await?;

    let env: HashMap<String, String> = std::env::vars().collect();
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(AuthConfig::parse(&env)?) // or AuthConfig::builder()
        .build() // checks the `auth` schema, wires the crypto and Postgres adapters
        .await?;

    let widgets = OpenApiRouter::<AppState>::new()
        .route("/widgets/{id}", axum::routing::delete(delete_widget))
        .layer(auth.guard()); // 401 unless a valid bearer token
    let (router, _openapi) = OpenApiRouter::<AppState>::with_openapi(ApiDoc::openapi())
        .nest("/api", auth.router().merge(widgets)) // auth routes join your OpenAPI document
        .split_for_parts();
    let app = router.with_state(AppState);

    // Serve with the peer address, so per-IP limits and AUTH_TRUSTED_PROXIES work.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

async fn delete_widget(user: AuthUser) -> Result<StatusCode, HttpError> {
    user.require(Role::Manager)?; // 403 below manager
    // user.user_id, user.username, user.role, user.session_id ...
    Ok(StatusCode::NO_CONTENT)
}
```

- `auth.router::<S>()` works with any application state `S`; the auth routes carry their own. Schemas are named `rsauth.*`, operation ids `rsauth_*`, tags `rsauth.auth` and `rsauth.admin`, and signed-in routes use the `bearerAuth` security scheme, which your guarded routes can list too.
- `auth.guard()` loads the session and user on every request, so a disabled user or revoked session loses access at once. `auth.guard().require(Role::Manager)` answers `403` below a role, and `auth.guard().optional()` also lets anonymous requests through (read the caller with `OptionalAuthUser`).
- `AuthUser` used on a route without a guard answers `500` and logs `rsauth.guard.missing`, so a wiring mistake shows at once.
- `build()` refuses to start when `auth` migrations are pending ("Auth schema is out of date: run migrations") or when the database is newer than the library (unless `allow_newer_schema(true)`).
- While no account exists and no `AUTH_SETUP_TOKEN` is set, `build()` logs a generated setup token once (`rsauth.setup.token-issued`). Set `AUTH_SETUP_TOKEN` when several instances run.
- `auth.service()` and `auth.admin()` are the core services, also behind the routes (for example `auth.service().purge()` to delete expired sessions and stale sign-in failure records).

Your own tables may reference `auth.users (id)`, for example `user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE`. Keep all rsauth usage in one adapter module of your application, which maps `AuthError` into your error type and the caller (`Principal`, or `AuthUser` with axum) into your own actor type; an upgrade then touches one module.

For tests without a database, enable the `testing` feature and build on the in-memory fakes: `RsAuth::builder().ports(rsauth::testing::Fakes::new().ports())`.

Web apps install `@rsauth/contracts` (generated TypeScript types, Zod schemas, route paths, error codes) from this repository at the same ref, and compile its TypeScript sources with their bundler:

```sh
pnpm add "@rsauth/contracts@github:host39/rsauth#<commit-or-tag>&path:packages/contracts"
```

## HTTP API (axum Adapter)

With the `axum` feature, relative to where you mount the router (for example `/api`). Full request and response shapes are in the OpenAPI document and the [design](./docs/design/rsauth.md#http-rsauth-axum).

Only the routes of the enabled sign-in methods exist (the Method column).

| Route | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `GET /auth/setup` | any | public | `{ needsSetup, registration, methods, oidc?, passwordRecovery }` |
| `GET /auth/me` | any | user, pending too | The caller's account (`pending` says whether it waits for approval) |
| `PATCH /auth/me` | any | user | Change the display name |
| `GET /admin/users` | any | administrator | List (paged) |
| `GET`, `PATCH`, `DELETE /admin/users/{id}` | any | administrator | Read, change (role, disabled, display name), delete |
| `POST /admin/users/{id}/approve` | any | administrator | Approve a pending account |
| `POST /admin/users/{id}/reject` | any | administrator | Reject (delete) a pending account |
| `POST /auth/signup` | signup | pending | A pending account's request for approval (`email?`, `note?`); mails the administrators |
| `POST /auth/signup/review` / `decide` | signup | public with a link token (administrator unless token-only) | The decision page: show the request, then approve or reject |
| `POST /auth/logout` | password or oidc | user, pending too | Revokes the current session |
| `GET /auth/sessions` | password or oidc | user | Own sessions, the current one flagged |
| `DELETE /auth/sessions/{id}` | password or oidc | user | Revoke one |
| `POST /auth/sessions/revoke-others` | password or oidc | user | Revoke all but the current one |
| `POST /auth/opaque/login/start`, `/finish` | password | public | Sign-in in two round trips; `finish` returns token, expiry, and user |
| `POST /auth/opaque/register/start`, `/finish` | password | public | Registration (first account with `setupToken`; later ones while registration is open) |
| `POST /auth/opaque/password/start`, `/finish` | password | user | Password change with the current password; revokes other sessions |
| `POST /auth/opaque/enroll/start`, `/finish` | password | public | Sets a password with an administrator's single-use enrollment token |
| `POST /auth/password/forgot`, `/reset` | password and email, recovery URL set | public | Recovery: mails a code and link; `reset` returns an enrollment token for `/auth/opaque/enroll/*` |
| `POST /admin/users/invite` | password | administrator | Creates an account without a credential; returns an enrollment token |
| `POST /admin/users/{id}/enroll` | password | administrator | Resets the password to a fresh enrollment token; unlocks, revokes sessions |
| `POST /admin/users/{id}/unlock` | password | administrator | Clear a lockout |
| `POST /auth/microsoft/setup` | microsoft | Microsoft user, pending too | First administrator with `setupToken` |
| `POST /auth/oidc/session` | oidc | public | `idToken`, `nonce`; returns token, expiry, and user |
| `POST /auth/oidc/setup` | oidc | OpenID Connect user, pending too | First administrator with `setupToken` |
| `GET /auth/vault` | vault | user | The caller's key vault (opaque header and slots) |
| `POST /auth/vault` | vault | user, recent sign-in | Create the vault with its first slots |
| `PATCH /auth/vault` | vault | user, proof | Add, replace, and remove slots in one step |
| `POST /auth/vault/rotate` | vault | user, proof | Replace the data key and all slots |
| `POST /auth/vault/disable` | vault | user, proof | Delete the vault |
| `POST /auth/vault/slots/{id}/used` | vault | user | Record that a slot was used |

With Microsoft sign-in, clients send the Microsoft access token as `Authorization: Bearer` on every request; there is no sign-in route. With OpenID Connect sign-in, clients exchange the provider's ID token once at `POST /auth/oidc/session` and then send the session token.

Bodies use the RustInit template envelopes: `{ "data": ... }`, `{ "items": [...], "total": n }`, and on failure `{ "error", "code", "field"?, "details"?, "requestId"? }`. `429` responses carry `Retry-After` (and `details.retryAfterSecs`); `requestId` echoes the `X-Request-Id` request header.

## Configuration

`AuthConfig::parse` reads `AUTH_METHODS` (default `password`), the Microsoft settings while `microsoft` is enabled (`AUTH_MICROSOFT_TENANT_ID`, `AUTH_MICROSOFT_CLIENT_ID`, `AUTH_MICROSOFT_CLOUD`, `AUTH_MICROSOFT_AUDIENCES`, `AUTH_MICROSOFT_CLIENTS`, `AUTH_MICROSOFT_SCOPE`, `AUTH_MICROSOFT_NEW_ACCOUNTS`), the OpenID Connect settings while `oidc` is enabled (`AUTH_OIDC_ISSUER`, `AUTH_OIDC_CLIENT_ID`, `AUTH_OIDC_NAME`, `AUTH_OIDC_ALGORITHMS`, `AUTH_OIDC_CLOCK_SKEW_SECS`, `AUTH_OIDC_KEYS_URL`, `AUTH_OIDC_NEW_ACCOUNTS`, `AUTH_OIDC_ISSUER_ALIASES`, `AUTH_OIDC_HOSTED_DOMAINS`), the email settings while `email` is enabled (`AUTH_EMAIL_LINK_URL`, `AUTH_EMAIL_SECRET`, `AUTH_EMAIL_SECRET_PREVIOUS`, `AUTH_PRODUCT_NAME`, `AUTH_EMAIL_NEW_ACCOUNTS`, `AUTH_EMAIL_TTL_MINUTES`, `AUTH_EMAIL_PER_HOUR`, `AUTH_EMAIL_IP_PER_HOUR`, `AUTH_PASSWORD_RECOVERY_URL`), `AUTH_OPAQUE_SETUP` (required) and `AUTH_OPAQUE_ENROLL_HOURS` while password sign-in is on, `AUTH_VAULT` (default `false`), `AUTH_REGISTRATION` (`off`, `pending`, `open`), the self-signup settings (`AUTH_SIGNUP_LINK_URL`, `AUTH_SIGNUP_NOTIFY`, `AUTH_SIGNUP_TTL_DAYS`, `AUTH_SIGNUP_TOKEN_ONLY`, `AUTH_SIGNUP_PER_HOUR`, `AUTH_SIGNUP_IP_PER_HOUR`), `AUTH_SETUP_TOKEN`, `AUTH_SESSION_TTL_DAYS`, `AUTH_SESSION_MAX_DAYS`, `AUTH_TRUSTED_PROXIES`, `AUTH_LOCKOUT_THRESHOLD`, `AUTH_LOCKOUT_MINUTES`, `AUTH_LOCKOUT_MAX_MINUTES`, `AUTH_IP_FAILURE_LIMIT`, `AUTH_RATE_LIMIT_PER_MINUTE`, and `AUTH_RECENT_SIGNIN_MINUTES`. The opt-in `smtp` feature adds `rsauth::smtp::SmtpConfig::parse`, which reads `AUTH_SMTP_URL`, `AUTH_SMTP_FROM`, `AUTH_SMTP_REPLY_TO`, `AUTH_SMTP_TIMEOUT_SECONDS`, `AUTH_SMTP_CHECK`, `AUTH_SMTP_ALLOW_PLAIN`, and `AUTH_SMTP_LOG`. Defaults and validation rules are in the [design](./docs/design/rsauth.md#configuration).

## Example Server

[`examples/server`](./examples/server/src/main.rs) is a small axum application that uses the facade the way an application should: it reads `DATABASE_URL` and the `AUTH_*` variables, runs `rsauth::migrate`, builds `RsAuth`, mounts the auth routes, a guarded `GET /api/widgets`, and `GET /api/welcome` (which pending accounts may call) under `/api`, serves the merged OpenAPI document at `/api/openapi.json`, and listens with `ConnectInfo` on `EXAMPLE_ADDR` (default `127.0.0.1:3100`).

```sh
pnpm db:start   # local Postgres on port 5433 (or point EXAMPLE_DATABASE_URL elsewhere)
make example    # DATABASE_URL=$(EXAMPLE_DATABASE_URL) cargo run -p example-server
```

With password sign-in on (the default) it needs `AUTH_OPAQUE_SETUP`, the server's OPAQUE setup (see the [integration guide](./docs/integration.md)). On first start it logs `rsauth.setup.token-issued setup_token="..."`. Registration and sign-in run the OPAQUE protocol, so they need an OPAQUE client (`@serenity-kit/opaque` in a browser, `rsauth::opaque` in Rust) rather than plain `curl`; the first account registers at `POST /auth/opaque/register/start` and `/finish` with the setup token. Then:

```sh
API=http://127.0.0.1:3100/api
curl -s $API/auth/setup
curl -s $API/widgets -H "authorization: Bearer <token from the sign-in>"
```

The example's tests (`cargo test -p example-server`) run the same application on the in-memory fakes, so the documented integration keeps compiling against the facade.

## Repository Layout

| Path | Role |
| --- | --- |
| `crates/rsauth` | Facade: the only supported Rust surface; features `postgres` and `opaque` (default), `axum`, `microsoft`, `oidc`, `smtp`, `webauthn`, and `vault` (opt-in), `migrate`, `contracts`, `crypto`, `testing`, `ts` |
| `crates/rsauth-core` | Domain: value objects, entities, ports, services, `AuthError`, request helpers (`bearer`, `client_ip`) |
| `crates/rsauth-crypto` | Session token issuer, HMAC-SHA256 keyed hasher, digest, and two-factor cipher |
| `crates/rsauth-microsoft` | Microsoft Entra ID access token verifier and the HTTPS fetch of the tenant's signing keys |
| `crates/rsauth-oidc` | OpenID Connect ID token verifier and the HTTPS fetch of the provider's discovery document and keys |
| `crates/rsauth-smtp` | SMTP `Mailer` on lettre (rustls on aws-lc-rs, `AUTH_SMTP_*` settings, a development log mode); depends on the core only |
| `crates/rsauth-webauthn` | WebAuthn verifier of security keys and passkeys (a second factor) on ring; pure Rust, no IO |
| `crates/rsauth-opaque` | OPAQUE password authentication (the only password protocol) on `opaque-ke`: the server port and a Rust client; pure Rust, no IO |
| `crates/rsauth-vault` | Client side of the key vault: data key, slots, seal, proof, recovery keys, record encryption; pure Rust, builds for WebAssembly |
| `crates/rsauth-postgres` | sqlx repositories and embedded migrations in the `auth` schema |
| `crates/rsauth-contracts` | Request and response DTOs (serde, utoipa, optional ts-rs) |
| `crates/rsauth-axum` | Opt-in axum adapter: router, guard layer, extractors, HTTP error responses |
| `packages/contracts` | npm package `@rsauth/contracts`, installed from git |
| `examples/server` | Minimal axum application that uses the facade |
| `docs` | [Design](./docs/design/rsauth.md), [integration guide](./docs/integration.md), and [ADRs](./docs/adr/README.md) |

## Development

Prerequisites: Rust stable (1.94 or newer), Node.js 22.18 or newer with pnpm 10 (the TypeScript tests run on Node's built-in type stripping), and Docker for the local Postgres.

```sh
make install         # pnpm and Cargo dependencies
make check           # format, lint, type-check, test, boundaries
pnpm db:start        # local Postgres 18 on port 5433
make test-db         # tests that need Postgres, one throwaway database each (DATABASE_URL overrides)
make test-upgrade    # seed with the previous release tag, then migrate and test with this code
make contracts       # regenerate TypeScript bindings after changing a contract
make package         # install @rsauth/contracts from git (HEAD) into a scratch app and type-check it
```

`make help` lists every target. [CLAUDE.md](./CLAUDE.md) holds the project rules for people and Claude Code.

## License

[MIT](./LICENSE).

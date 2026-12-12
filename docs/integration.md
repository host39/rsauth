# Integration Guide

How a sqlx + Postgres application adopts RSAuth, step by step: the Rust dependency, the migrate step, the database contract, configuration, calling the services, the optional axum adapter, error mapping, tests, the web client, Microsoft sign-in, OpenID Connect sign-in, email sign-in, the key vault, two-factor authentication, and OPAQUE password authentication. The design behind each step is in [design/rsauth.md](./design/rsauth.md).

The library is functions first. Every operation is a method on its services, and the request helpers (`bearer`, `client_ip`, `AuthError::status`, `AuthError::public_message`) work on plain strings, so an application on any HTTP framework, gRPC, or no server at all uses it the same way (step 5). Axum applications can also turn on the `axum` feature for ready routes, a guard layer, and extractors (step 6).

Two rules make upgrades cheap:

- Use the `rsauth` facade crate only. The inner crates (`rsauth-core`, `rsauth-axum`, and so on) may change in any release.
- Keep all rsauth usage in one adapter module of the application. It maps `AuthError` into the application's error type and the caller (`Principal`, or `AuthUser` with axum) into the application's own actor type, so an upgrade touches one module.

## 1. Add the Rust Dependency

Pin a commit with `rev` until the first release tag exists, then a tag. Cargo records the exact commit in `Cargo.lock` either way.

```toml
# Cargo.toml (workspace root)
[workspace.dependencies]
rsauth = { git = "https://github.com/host39/rsauth", rev = "<commit>", default-features = false }
# Once a release tag is on GitHub: tag = "<release>" instead of rev.

# Same versions as rsauth, so Cargo builds one copy of each.
sqlx = { version = "0.9.1", default-features = false }
# Only with the `axum` feature:
axum = "0.8.9"
utoipa = "6.0.0"
utoipa-axum = "0.3.0"
```

Each member enables only the features it needs. The defaults are `postgres` and `opaque`: the services, the request helpers, Postgres storage, and the OPAQUE server that password sign-in needs, with no HTTP crate.

| Feature | Gives | Typical member |
| --- | --- | --- |
| `postgres` (default) | `RsAuth::builder().pool`, the startup schema check (turns on `migrate` and `crypto`) | the crate that serves requests |
| `opaque` (default) | `rsauth::opaque`, the OPAQUE server the builder uses while password sign-in is on, `generate_setup`, and a Rust client of the same suite (step 16); without it `password` cannot be enabled | the crate that serves requests, and Rust clients |
| `axum` (opt-in) | `RsAuth::router`, `guard`, `AuthUser`, `OptionalAuthUser`, `HttpError`, `request_scope` (turns on `contracts`) | an axum HTTP crate |
| `migrate` | `migrate`, `schema_status`; Postgres and sqlx only, no HTTP, OpenAPI, or hashing crates | the crate that runs migrations |
| `contracts` | `rsauth::contracts::*`, the request and response DTOs | contracts crate |
| `crypto` | `rsauth::ports::{HmacHasher, MfaCipher, RandomTokens, ShaDigest}`, to combine with custom storage | crate with custom storage |
| `microsoft` (opt-in) | `rsauth::microsoft`, the Microsoft sign-in verifier and the HTTPS fetch of the tenant's keys; rustls on aws-lc-rs ([TLS and Build Requirements](#tls-and-build-requirements)) | the crate that serves requests, with Microsoft sign-in |
| `oidc` (opt-in) | `rsauth::oidc`, the OpenID Connect verifier and the HTTPS fetch of the provider's documents; rustls on aws-lc-rs ([TLS and Build Requirements](#tls-and-build-requirements)) | the crate that serves requests, with OpenID Connect sign-in |
| `smtp` (opt-in) | `rsauth::smtp::{SmtpConfig, SmtpBuilder, SmtpMailer}`, the built-in `Mailer` over SMTP with lettre and rustls on aws-lc-rs ([Send Mail With the Built-In Mailer](#send-mail-with-the-built-in-mailer)); off by default, so applications with their own mailer build no mail crate | the crate that serves requests, when it does not bring its own mailer |
| `webauthn` (opt-in) | `rsauth::webauthn::WebAuthnVerifier`, which the builder uses while `AUTH_MFA_WEBAUTHN` is on; ring, no OpenSSL, no IO | the crate that serves requests, when security keys are on |
| `vault` (opt-in) | `rsauth::vault`, the client side of the end-to-end encryption vault; pure Rust, builds for `wasm32-unknown-unknown` with `default-features = false` | a client crate (native, Tauri, WebAssembly) |
| `testing` | `rsauth::testing::Fakes`, in-memory ports for tests without Postgres | `[dev-dependencies]` |
| `ts` | `ts_rs::TS` on `rsauth::contracts::*`, for applications whose own ts-rs types embed them (turns on `contracts`) | contracts crate |

```toml
# apps/api/Cargo.toml: an axum application. On another framework, `features = ["postgres"]`.
rsauth = { workspace = true, features = ["axum", "postgres"] }

[dev-dependencies]
rsauth = { workspace = true, features = ["axum", "postgres", "testing"] }

# packages/database/Cargo.toml: the crate with the migrate step stays free of HTTP crates.
rsauth = { workspace = true, features = ["migrate"] }
```

Depend on the facade with the `migrate` feature there, not on `rsauth-postgres`: the inner crates may change in any release. Dependency rules of the application (for example a boundaries check that keeps the database crate free of HTTP crates) should allow `rsauth` in that crate.

The library turns on no sqlx TLS backend: the application builds the `PgPool` and picks one, for example `features = ["postgres", "runtime-tokio", "tls-rustls-aws-lc-rs"]` on its own `sqlx` line (see below). `cargo tree -d` should list no second copy of `sqlx` (or of `axum` and `utoipa` with the `axum` feature); if it does, align the application's versions with the library's `Cargo.toml`.

### TLS and Build Requirements

The `microsoft` and `oidc` features make the library's HTTPS requests (the provider's signing keys), and the `smtp` feature opens SMTP connections to the mail server. Their TLS runs on rustls's aws-lc-rs provider with `prefer-post-quantum`: the client offers the hybrid post-quantum key exchange `X25519MLKEM768` first and falls back to `X25519` for servers without it, so a recorded fetch cannot be decrypted later by a quantum computer ([ADR-010](./adr/010-post-quantum-tls.md)).

- **Build.** aws-lc-rs compiles the AWS-LC C library (`aws-lc-sys`): every machine and image that builds the application needs a C compiler (`build-essential` on Debian and Ubuntu, `build-base` on Alpine, the MSVC build tools on Windows), and `cmake` on targets where the build script asks for it and for FIPS builds. Applications without these three features build no C.
- **One provider in your own TLS code.** The library hands its provider to each client configuration and never installs a process-wide default. When the application's rustls has both ring and aws-lc-rs compiled in (for example sqlx with `tls-rustls-ring-webpki` plus one of these features) and the application calls `rustls::ClientConfig::builder()` or `ServerConfig::builder()` itself, rustls cannot choose and panics: install one provider at startup (`rustls::crypto::aws_lc_rs::default_provider().install_default()`) or use `builder_with_provider`. sqlx and the library are not affected.
- **Database.** The Postgres TLS backend stays the application's choice. `tls-rustls-aws-lc-rs` is recommended: one TLS provider in the build, and hybrid post-quantum key exchange once the Postgres server offers it (OpenSSL 3.5 or later, with `X25519MLKEM768` in Postgres 18's `ssl_groups`).
- **Inbound TLS.** Requests to the application are the reverse proxy's (or load balancer's) job, not the library's. Offer `X25519MLKEM768` there too: Caddy 2.10 and later offer it by default, and nginx built against OpenSSL 3.5 or later offers it with its default groups (if `ssl_ecdh_curve` is set, list `X25519MLKEM768` first). Check a host with `openssl s_client -groups X25519MLKEM768 -connect <host>:443` from OpenSSL 3.5 or later.

## 2. Run the Auth Migrations First

The library owns the Postgres schema `auth` and tracks its migrations in `auth._sqlx_migrations`, apart from the application's `_sqlx_migrations`. The application's migrate step runs them first, because the application's tables reference `auth.users`:

```rust
/// The migrate step: the `auth` schema first, then the application's own migrations.
async fn migrate(pool: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
    rsauth::migrate(pool).await?;
    sqlx::migrate!().run(pool).await?;
    Ok(())
}
```

- `rsauth::migrate` is safe on every start and from several processes at once: applied migrations are skipped, and a Postgres advisory lock serializes the runs. Auth migrations from a newer release (after a rollback, or while an older instance restarts during a rolling deploy) are left alone; `build()` decides whether to start against them (below).
- `sqlx migrate run` (sqlx-cli) only knows the application's migrations. Use a migrate binary or startup code like the function above, also in deploy scripts and containers.
- Database tests use the same order. With `#[sqlx::test]`, turn off the automatic migrations and call the function:

```rust
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres"]
async fn widgets_follow_their_owner(pool: PgPool) {
    crate::migrate(&pool).await.expect("migrated");
    // ...
}
```

- `RsAuth::build()` checks the schema at startup. Pending auth migrations fail it with "Auth schema is out of date: run migrations". Auth migrations the library does not know (the database is newer, for example after rolling the application back) fail it with "Auth schema is newer than this version of rsauth", and so does `rsauth::migrate`.
- The pool can be the application's own (same database, separate schema, foreign keys possible) or a pool to another database (no foreign keys across databases).

## 3. Reference `auth.users` From Your Tables

`auth.users (id uuid primary key)` is the one stable database contract: no release renames, retypes, or drops it. Application tables reference it, with column order following the alignment rule (8-byte, 4-byte, `uuid`, `boolean`, variable length):

```sql
CREATE TABLE widgets (
  created_at timestamptz NOT NULL,
  id         uuid        PRIMARY KEY,
  owner_id   uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  name       text        NOT NULL
);

CREATE INDEX widgets_owner_id_idx ON widgets (owner_id);
```

- `ON DELETE CASCADE` removes the application's rows when an administrator deletes the account; use `ON DELETE SET NULL` on a nullable column for rows that outlive their author. A reference without either (Postgres' default `NO ACTION`, or `RESTRICT`) blocks deleting the account: `DELETE /admin/users/{id}` then answers `409 USER_IN_USE`, and the administrator can disable the account instead.
- Application data about a person (profile fields, settings, per-application permissions) lives in the application's tables keyed by the user id, for example `user_settings (user_id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE, ...)`.
- Never write to `auth` tables and never read them directly: they can change in any release, and they hold OPAQUE records and token hashes. Use the services (`auth.service()`, `auth.admin()`) and the HTTP routes. If the application needs account data that the library does not offer, add it to the library as a general capability.
- Work outside a signed-in request (background jobs, schedulers) reads accounts with `auth.service().user(id)` or, for many at once, `auth.service().users(&ids)`: role, disabled state, username, and display name, without an administrator caller. Select the application's own rows first, then resolve their user ids this way instead of joining `auth.users` for anything but `id`.
- Do not grant read-only reporting roles access to the `auth` schema.

## 4. Configure

`AuthConfig::parse(&env)` reads these variables from a `HashMap` of the environment; blank values count as unset. One `ConfigError` (`rsauth.config.invalid AUTH_...`) names every invalid variable, so startup fails with the whole list.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_METHODS` | `password` | Enabled sign-in methods, comma-separated: `password`, `microsoft`, `oidc` (for example `password,oidc`). A method that is off has no routes and its tokens are refused unread |
| `AUTH_OPAQUE_SETUP` | required while `password` is enabled | The OPAQUE server setup, `opaque-v1:` and base64url (step 16); password sign-in is OPAQUE only |
| `AUTH_OPAQUE_SETUP_PREVIOUS` | unset | The setup `AUTH_OPAQUE_SETUP` replaced, while records still move off it ([Rotate the Setup](#rotate-the-setup)); refused at startup when unreadable, of another suite, equal to the current setup, or set while password sign-in is off |
| `AUTH_OPAQUE_ENROLL_HOURS` | `72` | How long an enrollment link from an administrator stays valid, 1 to 720 hours (step 16; read only while `password` is enabled) |
| `AUTH_REGISTRATION` | `off` | Password sign-ups after the first (administrator) account: `off`, `pending` (the account waits for an administrator's approval), or `open` |
| `AUTH_SETUP_TOKEN` | random, logged once at startup | Token required for the first registration (16 or more characters, no whitespace) |
| `AUTH_SESSION_TTL_DAYS` | `30` | Sliding session lifetime |
| `AUTH_SESSION_MAX_DAYS` | `90` | Absolute session lifetime (at least the TTL) |
| `AUTH_TRUSTED_PROXIES` | empty | Comma-separated IPs or CIDRs whose `X-Forwarded-For` is trusted |
| `AUTH_LOCKOUT_THRESHOLD` | `5` | Wrong passwords in a row before the account locks |
| `AUTH_LOCKOUT_MINUTES` | `15` | First lockout length (doubles each time) |
| `AUTH_LOCKOUT_MAX_MINUTES` | `1440` | Longest lockout (at least the first) |
| `AUTH_IP_FAILURE_LIMIT` | `30` | Failed logins per client IP per 15 minutes |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `60` | Requests per client IP per minute to the public auth routes |
| `AUTH_VAULT` | `false` | Turns on the end-to-end encryption key vault: `auth.vault()`, the `/auth/vault` routes, and storage access ([Encrypting Application Data](#14-encrypting-application-data)) |
| `AUTH_SIGNUP_LINK_URL` | none | Turns on self-signup notifications: your decision page for the mailed Approve and Reject links ([Self-Signup With Approval](#self-signup-with-approval)) |
| `AUTH_SIGNUP_NOTIFY` | administrators | Addresses that get the approval mail instead of the active administrators with a verified address |
| `AUTH_SIGNUP_TTL_DAYS` | `7` | How long the approval links work |
| `AUTH_SIGNUP_PER_HOUR` / `AUTH_SIGNUP_IP_PER_HOUR` | `20` / `3` | Approval mails per hour in all; requests per client IP per hour |
| `AUTH_RECENT_SIGNIN_MINUTES` | `10` | How recent a sign-in must be for sensitive changes (an email address change or creating a vault, `REAUTH_REQUIRED` otherwise), 1 to 1440 |

- The `AUTH_MICROSOFT_*` variables of [Microsoft sign-in](#11-microsoft-sign-in) are read only while `microsoft` is in `AUTH_METHODS`, and the `AUTH_OIDC_*` variables of [OpenID Connect sign-in](#12-openid-connect-sign-in) only while `oidc` is.
- While no active administrator exists and `AUTH_SETUP_TOKEN` is unset, `build()` generates a token and logs it once (`rsauth.setup.token-issued`); the operator copies it into the first registration (or the Microsoft or OpenID Connect setup route). Set `AUTH_SETUP_TOKEN` when several instances run, since each would generate its own.
- Behind a reverse proxy, list the proxy in `AUTH_TRUSTED_PROXIES`, or every client shares the proxy's address in the per-IP limits.
- Applications that keep configuration elsewhere build it with `AuthConfig::builder()` (for example `.registration(Signups::Pending).setup_token(token).build()?`). Two settings exist only there: `failure_window` (15 minutes) and `touch_interval` (1 hour).
- Document the `AUTH_*` variables with the application's own environment variables.

## 5. Call the Services

Build the library once at startup and keep it in the application state; it is cheap to clone.

```rust
use rsauth::{AuthConfig, RsAuth};

let env: HashMap<String, String> = std::env::vars().collect();
let auth = RsAuth::builder()
    .pool(pool.clone())
    .config(AuthConfig::parse(&env)?)
    .build() // checks the `auth` schema, wires the crypto and Postgres adapters
    .await?;
```

`build()` needs a reachable database: it checks the `auth` schema (and counts accounts when no setup token is configured) once, without retrying. An application that starts with a lazy pool while Postgres may be down (for example to report itself not ready instead of exiting) builds `RsAuth` once the database answers, retrying with a backoff; or it fails startup and lets the orchestrator restart it.

Every operation is a method on `auth.service()` (`AuthService`, what every sign-in method shares), the service of an enabled sign-in method (`auth.opaque()` for `OpaqueService`, password sign-in; `auth.microsoft()` for `MicrosoftService`; each `None` while `AUTH_METHODS` leaves it off), `auth.sessions()` (`SessionService`, while a method that issues sessions is on), or `auth.admin()` (`AdminService`). The application's handlers, whatever serves them, call these:

| Operation | Method | Caller |
| --- | --- | --- |
| First-run status | `service().setup_status()` | anyone; rate limited |
| Create an account and sign in | `opaque().register_start(username, request)`, then `register_finish(registration, display_name, setup_token, record, &client)` | anyone; rate limited; the first account needs the setup token |
| Sign in | `opaque().login_start(username, request, &client)`, then `login_finish(login, finalization, &client)` | anyone; rate limited |
| Check a request | `service().verify(token)` | every signed-in request |
| Sign out | `sessions().logout(&principal)` | signed in |
| Own account | `service().me(&principal)`, `service().update_profile(&principal, display_name)` | signed in |
| Change password | `opaque().change_start(&principal, credential_request, registration_request, &client)`, then `change_finish(&principal, change, finalization, record, &client)` | signed in; revokes the other sessions |
| Move a record to the current setup | `opaque().rekey_start(&principal, rekey, registration_request)`, then `rekey_finish(&principal, registration, record)` | signed in, right after a sign-in that answered `rekey` |
| Own sessions (devices) | `sessions().list(&principal)`, `sessions().revoke(&principal, id)`, `sessions().revoke_others(&principal)` | signed in |
| Account administration | `admin().list`, `get`, `invite`, `enroll`, `update`, `unlock`, `delete`, `opaque_records`, each with the caller's `&principal` first | administrator (the service checks) |
| Accounts for background work | `service().user(id)`, `service().users(&ids)` | the application itself |
| Cleanup | `service().purge()` | the application itself |

The requests, records, and finalizations are OPAQUE protocol messages from the client (step 16); the server never sees a password. `login_finish` returns an `OpaqueSignIn`: its `outcome` is a `SignIn`, and its `rekey` is a token while the record still uses the previous setup ([Rotate the Setup](#rotate-the-setup)). The `SignIn` is `SignIn::Session(signed)` with the session token (`signed.token.expose()`, sent to the client once and stored only as a hash), the session, and the user, or a second step while `AUTH_MFA` is on (step 15). `register_finish` returns `SignedIn`.

### Read a Request

Three things come from each request: the bearer token, the client address, and the user agent. The request helpers read them the way the axum adapter does, so the security rules are the same everywhere:

```rust
use std::net::IpAddr;

use rsauth::{AuthError, ClientInfo, OpaqueSignIn, OpaqueStep, Principal, RsAuth, bearer, client_ip};

/// Where a request came from. `peer` is the address of the connection itself, never a header;
/// `forwarded_for` holds every `X-Forwarded-For` header value in the order they arrived.
fn client(auth: &RsAuth, peer: Option<IpAddr>, forwarded_for: &[&str], user_agent: &str) -> ClientInfo {
    let ip = client_ip(peer, forwarded_for.iter().copied(), auth.config().trusted_proxies());
    ClientInfo::new(ip, user_agent)
}

/// The signed-in caller: your framework's middleware, extractor, or interceptor.
async fn caller(auth: &RsAuth, authorization: Option<&str>) -> Result<Principal, AuthError> {
    let token = authorization.and_then(bearer).ok_or(AuthError::Unauthorized)?;
    auth.service().verify(token).await
}

/// Sign-in handlers, one per round trip of OPAQUE. The public operations (setup status,
/// registration, sign-in, enrollment) check the per-IP request limit first.
async fn sign_in_start(auth: &RsAuth, client: &ClientInfo, username: &str, request: &[u8]) -> Result<OpaqueStep, AuthError> {
    auth.limiter().check(client.ip())?;
    let opaque = auth.opaque().ok_or(AuthError::MethodDisabled { method: "password" })?;
    opaque.login_start(username, request, client).await // answer step.response and step.token.expose()
}

async fn sign_in_finish(auth: &RsAuth, client: &ClientInfo, login: &str, finalization: &[u8]) -> Result<OpaqueSignIn, AuthError> {
    auth.limiter().check(client.ip())?;
    let opaque = auth.opaque().ok_or(AuthError::MethodDisabled { method: "password" })?;
    opaque.login_finish(login, finalization, client).await // answer signed.outcome, and signed.rekey when set
}
```

- `verify` loads the session and the user from the database on every call, so a disabled account or a revoked session loses access at once. Check roles on the principal: `principal.require(Role::Manager)?` fails with `Forbidden` below a role.
- `client_ip` trusts `X-Forwarded-For` only when the connection comes from one of `AUTH_TRUSTED_PROXIES`, and then takes the nearest hop that is not a proxy, so a client cannot fake its address to get around the per-IP limits. Without a peer address (`None`) per-IP limits do not apply.
- Keep the caller in the request (your framework's request extensions or context) instead of verifying twice.

### Answer Errors

Every service fails with `AuthError`. `status()` is the HTTP status, `public_message()` the message to show (a generic one for server errors), and `code()` the stable code to branch on:

```rust
use std::error::Error as _;

use rsauth::AuthError;
use serde_json::{Value, json};

/// Status, extra headers, and body for an `AuthError`, for your framework's response type.
fn answer(error: &AuthError) -> (u16, Vec<(&'static str, String)>, Value) {
    let status = error.status();
    if status >= 500 {
        // The dotted key and the source go to the log, never to the client.
        tracing::error!(error = %error, source = ?error.source(), "my-app.auth.failed");
    }
    let mut headers = Vec::new();
    if status == 401 {
        headers.push(("WWW-Authenticate", "Bearer".to_owned()));
    }
    if let Some(secs) = error.retry_after_secs() {
        headers.push(("Retry-After", secs.to_string()));
    }
    (status, headers, json!({ "error": error.public_message(), "code": error.code() }))
}
```

To send the same envelope as the axum adapter (which the web package parses), turn on the `contracts` feature and fill `rsauth::contracts::ErrorResponse`: `field` from `AuthError::Validation`, `details.entityName` from `AuthError::NotFound`, and `details.retryAfterSecs` from `retry_after_secs()`. `AuthError` is `#[non_exhaustive]`; `status()` and `code()` already cover variants added later.

### Clean Up

Delete expired sessions, and the sign-in failure records of usernames without an account that no longer count, now and then with `auth.service().purge()`:

```rust
fn purge_hourly(auth: &RsAuth) {
    let service = auth.service().clone();
    tokio::spawn(async move {
        let mut hourly = tokio::time::interval(Duration::from_secs(60 * 60));
        loop {
            hourly.tick().await;
            if let Err(error) = service.purge().await {
                tracing::warn!(error = %error, "my-app.sessions.purge-failed");
            }
        }
    });
}
```

## 6. Mount the axum Adapter (Optional)

With the `axum` feature, the library brings the routes, a guard layer, and extractors on top of the same services and helpers:

```rust
use rsauth::Role;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

let signed_in = OpenApiRouter::new()
    .routes(routes!(list_widgets))
    .layer(auth.guard()); // 401 unless a valid bearer token
let managers = OpenApiRouter::new()
    .routes(routes!(delete_widget))
    .layer(auth.guard().require(Role::Manager)); // and 403 below manager
let (router, openapi) = OpenApiRouter::with_openapi(ApiDoc::openapi())
    .nest("/api", auth.router().merge(signed_in).merge(managers))
    .split_for_parts();
let app = router.with_state(AppState { pool, auth });

// The peer address feeds the per-IP limits and AUTH_TRUSTED_PROXIES.
axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
```

- `auth.router::<S>()` works with any application state `S`: the auth routes carry their own state. Their schemas are named `rsauth.*`, their operation ids `rsauth_*`, and their tags `rsauth.auth` and `rsauth.admin` (`rsauth::AUTH_TAG`, `rsauth::ADMIN_TAG`), so they join the application's OpenAPI document without collisions. The signed-in routes use the `bearerAuth` security scheme (`rsauth::SECURITY_SCHEME`); list it on the application's guarded routes too: `security(("bearerAuth" = []))`.
- `auth.guard()` loads the session and user on every request, so a disabled account or a revoked session loses access at once. `auth.guard().optional()` also lets anonymous requests through, for routes that read the caller with `OptionalAuthUser`.
- Without `into_make_service_with_connect_info`, per-IP limits are off and `rsauth.client.peer-unknown` is logged once.
- Error bodies echo the `X-Request-Id` request header as `requestId`, and `rsauth.http.*` logs carry it as `request_id`. An application middleware that generates ids for requests without one must write the id into that request header (not only into a request extension or its own task-local) and run outside the auth router and the guard, for example as the outermost layer.
- A web app on another origin needs CORS that allows the `Authorization` and `Content-Type` request headers. Bodies of `429` responses repeat `Retry-After` as `details.retryAfterSecs`, so the header need not be exposed.

## 7. Map `AuthError` Into Your Error Type

Services and `AuthUser::require` fail with `AuthError`. It is `#[non_exhaustive]`: match with a wildcard arm and fall back on `error.code()`. Without the axum feature, map it with `status()`, `public_message()`, and `code()` as in step 5; the rest of this step uses the axum adapter's `HttpError`.

The simplest mapping wraps `HttpError`, which answers like the auth routes (status, error body, `Retry-After`, `WWW-Authenticate: Bearer`, and the `rsauth.http.*` log line). Its body echoes the request id as `requestId` in handlers behind `auth.guard()`; for application routes without a guard, add `.layer(axum::middleware::from_fn(rsauth::request_scope))` (see the request id note in step 6):

```rust
//! The application's rsauth adapter module.

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use rsauth::{AuthError, AuthUser, HttpError, Role};
use uuid::Uuid;

pub enum AppError {
    /// A rsauth failure, answered exactly like the auth routes answer it.
    Auth(HttpError),
    Database(sqlx::Error),
}

impl From<AuthError> for AppError {
    fn from(error: AuthError) -> Self {
        Self::Auth(HttpError::from(error))
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::Auth(error) => error.into_response(),
            Self::Database(error) => {
                tracing::error!(error = %error, "my-app.database.failed");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }
}
```

An application with its own error body takes the status and body from `HttpError` and adds the headers itself. The body is already the shared envelope (`error`, `code`, `field`, `details`, `requestId`), and internal errors carry only a generic message, so log their key and source:

```rust
use std::error::Error as _;

use rsauth::contracts::ErrorResponse;

impl From<AuthError> for ApiError {
    fn from(error: AuthError) -> Self {
        let retry_after = error.retry_after_secs(); // send as `Retry-After` on 429
        let http = HttpError::from(error);
        let status = http.status(); // 401 also needs `WWW-Authenticate: Bearer`
        if let Some(error) = http.error().filter(|_| status.is_server_error()) {
            tracing::error!(error = %error, source = ?error.source(), "my-app.auth.failed");
        }
        Self { status, body: http.body(), retry_after }
    }
}
```

## 8. Read the Caller in axum Handlers

`AuthUser` derefs to `Principal`: `user_id` (`UserId`, `.as_uuid()` for the raw `Uuid`), `username`, `role`, `session_id`, and `assurance`. It is rebuilt from the database on every request. `user.require(Role::Manager)?` answers `403` below a role.

The adapter module turns it into the application's own actor type, so handlers and services never name rsauth types:

```rust
/// The application's own view of the caller.
pub struct Actor {
    pub user_id: Uuid,
    pub role: Role,
}

impl From<&AuthUser> for Actor {
    fn from(user: &AuthUser) -> Self {
        Self { user_id: user.user_id.as_uuid(), role: user.role }
    }
}

/// Extractor for handlers: the signed-in caller as an `Actor`. Needs `auth.guard()` in front.
pub struct Caller(pub Actor);

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state).await.map_err(AppError::Auth)?;
        Ok(Self(Actor::from(&user)))
    }
}
```

`AuthUser`, `OptionalAuthUser`, and therefore `Caller` answer `500` and log `rsauth.guard.missing` on a route without a guard in front, so a wiring mistake shows at once instead of exposing the route.

## 9. Test the Application

The `testing` feature builds the real services (and, with axum, the real router and guard) on in-memory fakes, so tests need no database:

```rust
use rsauth::testing::Fakes;

let config = AuthConfig::builder()
    .setup_token("a-long-enough-setup-token")
    .opaque_setup(Fakes::SETUP) // password sign-in needs an OPAQUE setup
    .build()?;
let auth = RsAuth::builder().ports(Fakes::new().ports()).config(config).build().await?;
// Register the first account with that setup token over OPAQUE (`auth.opaque()` with
// `register_start` and `register_finish`, or with axum POST /api/auth/opaque/register/start and
// /finish), with `FakeOpaque::request()` and `FakeOpaque::upload(password)` as the client's
// messages; then send its token as `Authorization: Bearer <token>`.
```

Axum handler tests that skip the guard insert a caller directly: `request.extensions_mut().insert(AuthUser::new(Principal::new(user_id, username, Role::Manager, session_id)))`. `Principal` and `Ports` are built with their constructors (`Principal::new`, `Ports::new`), never struct literals, so fields added later do not break the application.

The fakes run a transparent stand-in for OPAQUE and issue tokens insecurely on purpose: never use them outside tests. Tests that touch the application's tables use `#[sqlx::test(migrations = false)]` and the migrate function from step 2, then build `RsAuth` on the test pool.

Tests and Rust clients that run the real OPAQUE client (`rsauth::opaque`) stretch the password with Argon2id at its production costs, which runs about 17 times slower unoptimised; so does the vault's passphrase slot. Cargo ignores a dependency's profiles, so the application compiles the hashing crates optimised in its own root `Cargo.toml`:

```toml
[profile.dev.package.argon2]
opt-level = 3

[profile.dev.package.blake2]
opt-level = 3
```

## 10. Use the Web Client Package

`@rsauth/contracts` holds the TypeScript types generated from the Rust DTOs, Zod schemas that `satisfies` them, route paths, error codes, and small helpers. The route paths and bodies are those of the axum adapter (step 6); an application that writes its own endpoints can still use the types and schemas, and the route paths too if it keeps the same paths and bodies (the `contracts` feature gives the Rust DTOs). Install it from the same commit or tag as the Rust crate:

```sh
pnpm add "@rsauth/contracts@github:host39/rsauth#<commit-or-tag>&path:packages/contracts"
```

```json
"dependencies": {
  "@rsauth/contracts": "github:host39/rsauth#<commit-or-tag>&path:packages/contracts",
  "zod": "^4.6.7"
}
```

`zod` 4 is a peer dependency, so the schemas use the application's copy.

### Compile the Sources

The package ships TypeScript sources, not JavaScript, so the application compiles them:

- `tsconfig.json` needs `"moduleResolution": "bundler"` (the package uses `exports` and `#generated/*` subpath imports). `strict`, `verbatimModuleSyntax`, `noUnusedLocals`, `noUnusedParameters`, `noUncheckedIndexedAccess`, and `noPropertyAccessFromIndexSignature` are fine; `exactOptionalPropertyTypes` is not supported.
- Rsbuild compiles TypeScript under `node_modules` by default (checked with Rsbuild 2.3). If the application's `source.exclude` covers it, or with another bundler, include the package explicitly:

```ts
// rsbuild.config.ts
import { defineConfig } from "@rsbuild/core";

export default defineConfig({
  source: {
    include: [/[\\/]node_modules[\\/]@rsauth[\\/]contracts[\\/]/],
  },
});
```

- Node cannot run the package from `node_modules` directly (it does not strip types there); scripts that need it go through the bundler.

An application with its own contracts package can re-export the auth types and schemas from it, so its web code imports one package.

### Call the Routes

The routes are relative to where the application mounts the auth router, `/api` in these examples. A small client parses every success body with the matching schema and turns failures into an error that carries the server's body:

```ts
import { type ErrorResponse, errorResponseSchema } from "@rsauth/contracts";
import type { z } from "zod";

const API = "/api";

export class ApiError extends Error {
  readonly status: number;
  readonly body: ErrorResponse;

  constructor(status: number, body: ErrorResponse) {
    super(body.error);
    this.status = status;
    this.body = body;
  }
}

type Options = { method?: string; body?: unknown; token?: string | null };

/** Sends a request and parses the success body with `schema`; throws `ApiError` otherwise. */
export async function apiFetch<T extends z.ZodType>(
  schema: T,
  path: string,
  { method = "GET", body, token }: Options = {}
): Promise<z.output<T>> {
  const headers = new Headers();
  if (body !== undefined) headers.set("content-type", "application/json");
  if (token) headers.set("authorization", `Bearer ${token}`);
  const response = await fetch(`${API}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json: unknown =
    response.status === 204 ? undefined : await response.json().catch(() => undefined);
  if (!response.ok) {
    const error = errorResponseSchema.safeParse(json);
    throw new ApiError(response.status, error.success ? error.data : { error: response.statusText });
  }
  return schema.parse(json);
}
```

```ts
import * as opaque from "@serenity-kit/opaque";
import {
  authRoutes,
  hasRole,
  opaqueLoginStartBodySchema,
  retryAfterSecs,
  sessionListBodySchema,
  setupStatusBodySchema,
  signInBodySchema,
  type UserResponse,
} from "@rsauth/contracts";
import { z } from "zod";

let token: string | null = null;

export async function needsSetup(): Promise<boolean> {
  const { data } = await apiFetch(setupStatusBodySchema, authRoutes.setup);
  return data.needsSetup;
}

/** OPAQUE sign-in (step 16): the password never leaves the browser. */
export async function signIn(username: string, password: string): Promise<UserResponse> {
  await opaque.ready;
  const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password });
  const started = await apiFetch(opaqueLoginStartBodySchema, authRoutes.opaqueLoginStart, {
    method: "POST",
    body: { username, credentialRequest: startLoginRequest },
  });
  const login = opaque.client.finishLogin({
    clientLoginState,
    loginResponse: started.data.credentialResponse,
    password,
  });
  if (!login) throw new Error("Invalid username or password.");
  const { data } = await apiFetch(signInBodySchema, authRoutes.opaqueLoginFinish, {
    method: "POST",
    body: { login: started.data.login, credentialFinalization: login.finishLoginRequest },
  });
  token = data.token;
  return data.user;
}

export async function signOut(): Promise<void> {
  await apiFetch(z.undefined(), authRoutes.logout, { method: "POST", token }); // 204
  token = null;
}

export async function devices() {
  return (await apiFetch(sessionListBodySchema, authRoutes.sessions, { token })).items;
}

export function canManageUsers(user: UserResponse): boolean {
  return hasRole(user.role, "administrator"); // UI only: the server checks every request
}

/** What a form shows for a failure. */
export function describe(error: unknown): { message: string; field?: string; wait?: number } {
  if (!(error instanceof ApiError)) return { message: "The server cannot be reached." };
  if (error.status === 401 && error.body.code === "UNAUTHORIZED") token = null; // sign in again
  return { message: error.body.error, field: error.body.field, wait: retryAfterSecs(error.body) };
}
```

### Screens and Errors

- **First run.** `GET /auth/setup` answers `needsSetup`. While it is true, show a registration form with a setup token field; the first account becomes the administrator. Afterwards, `registration` says whether to offer sign-up at all (`off`, `pending`, `open`); after a `pending` sign-up the session is pending, so show a "waiting for approval" screen instead of the application.
- **Forms.** The request schemas (`inviteUserRequestSchema`, `updateUserRequestSchema`, and the others) repeat the server's rules and messages, so forms can validate before sending, and `newPasswordSchema` holds the password policy, which only the client can check under OPAQUE. The server stays the authority: a `400 VALIDATION_ERROR` names the failing request field in `field` (the same camelCase names, `current` for a wrong current password in a change, `body` for malformed JSON).
- **Messages.** Every error body has a human-readable `error` that can be shown as is, for example "Too many failed sign-in attempts. Try again in 15 minutes." Branch on `code` (`AUTH_ERROR_CODES`), never on the message, and handle unknown codes like a generic failure.
- **Waiting.** On `429` (`RATE_LIMITED` or `ACCOUNT_LOCKED`), `retryAfterSecs(body)` says how long to keep the submit button disabled.
- **Signed out.** A `401` with `UNAUTHORIZED` on any route means the session expired or was revoked: clear the token and show the sign-in screen. A wrong password answers `INVALID_CREDENTIALS` instead.
- **Devices.** `GET /auth/sessions` lists the caller's sessions with the current one flagged; `DELETE /auth/sessions/{id}` and `POST /auth/sessions/revoke-others` revoke them.
- **Roles.** Responses parse an unknown role from a newer server as `user`, and drop unknown fields, so an older web build keeps working after a server upgrade within the same major version.
- **Request ids.** Sending `X-Request-Id` (`REQUEST_ID_HEADER`) makes error bodies echo it as `requestId`, for support and log correlation.

### Storing the Token

The token is a bearer credential: whoever holds it acts as the user until it expires (sliding 30 days, at most 90 by default) or is revoked. Keeping it in memory loses it on reload; `sessionStorage` keeps it per tab; `localStorage` keeps it across restarts. Any script running on the page can read the two storages, so pair them with a strict Content Security Policy and no untrusted scripts. Signing out calls `POST /auth/logout`, which revokes the session on the server, not only in the browser.

## 11. Microsoft Sign-In

With `microsoft` in `AUTH_METHODS`, the web app signs people in with Microsoft Entra ID (for example with MSAL) and sends the Microsoft access token for the API as `Authorization: Bearer` on every request. The guard checks the token each time; there is no sign-in route and no RSAuth session for these callers. Password sign-in can stay on beside it or be turned off (`AUTH_METHODS=microsoft`), in which case none of its routes exist and session tokens are refused without a lookup.

### Register the Application in Entra ID

One single-tenant app registration serves both the web app and the API:

1. **App registrations, New registration**: accounts in this organizational directory only. Note the Application (client) id and the Directory (tenant) id.
2. **Authentication**: add a **Single-page application** redirect URI for each web origin. Leave implicit grant (access and ID tokens) off; MSAL uses the authorization code flow with PKCE.
3. **Expose an API**: Application ID URI `api://<client-id>`, and a scope `access_as_user` (or another name, then set `AUTH_MICROSOFT_SCOPE`).
4. **Manifest**: set `accessTokenAcceptedVersion` (or `api.requestedAccessTokenVersion`) to `2`. RSAuth accepts only v2.0 tokens (`iss` `https://login.microsoftonline.com/<tenant-id>/v2.0`); a v1.0 token is refused.
5. **Token configuration** (optional): add the `email` optional claim if `preferred_username` does not hold an address in your tenant. The username of a new account comes from the email's local part, the display name from `name`.
6. To limit who may sign in, turn on **Assignment required** on the enterprise application and assign users or groups. Everyone else gets no token for the API.
7. Set the scope's **Who can consent** to admins only, so other apps cannot get tokens for the API on a user's consent alone, and list the apps you expect in `AUTH_MICROSOFT_CLIENTS`.

### Configure the Server

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_MICROSOFT_TENANT_ID` | required | Directory (tenant) id, a GUID; `common` and `organizations` are refused |
| `AUTH_MICROSOFT_CLIENT_ID` | required | Application (client) id, a GUID |
| `AUTH_MICROSOFT_CLOUD` | `global` | `global` (`login.microsoftonline.com`), `us-government` (`login.microsoftonline.us`), or `china` |
| `AUTH_MICROSOFT_AUDIENCES` | empty | Extra accepted `aud` values besides the client id and `api://<client-id>` |
| `AUTH_MICROSOFT_CLIENTS` | empty | Application (client) ids of the apps allowed to call the API (the token's `azp`), for example the web app's registration; empty allows every app the tenant consented to |
| `AUTH_MICROSOFT_SCOPE` | `access_as_user` | The scope every token must list in `scp` |
| `AUTH_MICROSOFT_NEW_ACCOUNTS` | `pending` | `pending`: a first sign-in creates an account that waits for approval; `active`: it can use the application at once |

The server fetches the tenant's signing keys from the cloud's sign-in host on the first Microsoft token and refreshes them daily, so it needs outbound HTTPS to that host. It honours `HTTPS_PROXY` and `NO_PROXY` (an `http://` proxy) and the platform's root certificates (or `SSL_CERT_FILE`). If the application must fetch the keys with its own client, pass a `rsauth::microsoft::KeySource` to `RsAuth::builder().microsoft_keys(...)`.

The facade feature `microsoft` (opt-in, like `axum`) holds the verifier: turn it on with `features = ["microsoft", "postgres"]`. The key fetch prefers hybrid post-quantum TLS on rustls's `aws-lc-rs` provider, which needs a C compiler to build; see [TLS and Build Requirements](#tls-and-build-requirements) for that and for applications that also have ring's provider and build rustls configurations themselves. An application that never uses Microsoft sign-in can turn the feature off (`default-features = false, features = ["axum", "postgres"]`).

### Call the API From the Web App

```ts
import { PublicClientApplication } from "@azure/msal-browser";
import { authRoutes, setupStatusBodySchema, userBodySchema } from "@rsauth/contracts";

const msal = new PublicClientApplication({
  auth: {
    clientId: "<client-id>",
    authority: "https://login.microsoftonline.com/<tenant-id>",
    redirectUri: window.location.origin,
  },
});
await msal.initialize();
const scopes = ["api://<client-id>/access_as_user"];

async function accessToken(): Promise<string> {
  const account = msal.getActiveAccount() ?? msal.getAllAccounts()[0];
  if (!account) {
    await msal.loginRedirect({ scopes });
    throw new Error("Redirecting to Microsoft sign-in.");
  }
  return (await msal.acquireTokenSilent({ scopes, account })).accessToken;
}

const status = setupStatusBodySchema.parse(await (await fetch(`/api${authRoutes.setup}`)).json());
// status.data.methods lists the enabled methods: offer "Sign in with Microsoft" when it holds "microsoft".
const me = await fetch(`/api${authRoutes.me}`, {
  headers: { authorization: `Bearer ${await accessToken()}` },
});
const user = userBodySchema.parse(await me.json()).data;
// user.pending: the account waits for approval.
```

Get a fresh token from MSAL for each request (it caches and renews them); never store the Microsoft token in `localStorage` yourself.

### New People and Pending Accounts

The first request of someone without an account creates one (role `user`), linked to their tenant and object id, so a changed email or name never moves them to another account. With `AUTH_MICROSOFT_NEW_ACCOUNTS=pending` (the default), the account waits for approval, and the application decides what happens:

- Every route behind `auth.guard()` answers `403 ACCOUNT_PENDING`. `GET /auth/me` answers, with `pending: true`, so the web app can show "Your account is waiting for approval" (or "No account exists for you").
- Routes the application mounts behind `auth.guard().admit_pending()` answer pending accounts too (`user.pending` tells). Use them for a form that collects details the application needs, stored in its own tables that reference `auth.users (id)`, then approve in code:

  ```rust,ignore
  async fn complete_registration(user: AuthUser, /* the application's own form */) -> Result<(), AppError> {
      // ... store the extra details in the application's tables ...
      auth.service().approve(user.user_id).await?;
      Ok(())
  }
  ```

- Or an administrator approves in the admin screens: `GET /admin/users` lists accounts with `pending`, and `POST /admin/users/{id}/approve` (`authRoutes.approveUser(id)`) approves one; `POST /admin/users/{id}/reject` (`authRoutes.rejectUser(id)`) deletes one.
- With `AUTH_MICROSOFT_NEW_ACCOUNTS=active`, new accounts can use the application at once; restrict who may sign in in Entra ID instead.

#### Self-Signup With Approval

With `AUTH_SIGNUP_LINK_URL` set and a mailer ([ADR-014](./adr/014-self-signup.md)), pending accounts of every method (password registration with `AUTH_REGISTRATION=pending`, OpenID Connect, Microsoft, and email sign-in that create pending accounts) can ask the administrators themselves:

1. After a pending sign-up, show a "waiting for approval" form. `POST authRoutes.signup` with the pending session and `{ email?, note? }` answers `202` and mails the administrators (or `AUTH_SIGNUP_NOTIFY`) the request with Approve and Reject links. Nothing is mailed until the account asks.
2. Host the decision page at `AUTH_SIGNUP_LINK_URL`. Read the token from `location.hash`, remove it from the address bar, and `POST authRoutes.signupReview` with `{ token }` to show the request and what the link does. Only when the administrator presses the button, `POST authRoutes.signupDecide` with `{ token }`. Send the administrator's session with both (the link alone is never enough); the link works once and expires after `AUTH_SIGNUP_TTL_DAYS`.
3. The person is told the decision by mail. Approved accounts sign in as usual; rejected ones are deleted.

Without axum, call `auth.signup()` (`request`, `review`, `decide`, `approve`, `reject`) and run the returned `Notice::send` after answering.

With Authelia as the only identity provider, new people cannot create the Authelia user they need, since Authelia has no self-registration. Turn on `email` with `AUTH_EMAIL_NEW_ACCOUNTS=pending` next to `oidc`: new people sign up with a magic link and ask for approval, existing Authelia users keep signing in through Authelia.

Disabling an account (`PATCH /admin/users/{id}` with `disabled: true`) refuses its next request with `403`, even while its Microsoft token is still valid. Deleting it does not keep the person out: their next token creates a new account (pending by default), so disable instead, or remove them in Entra ID.

With password sign-in on as well and registration open, usernames are first come, first served: someone may register the username a Microsoft account would get, which then gets a suffix (`jane_doe_2`). Accounts are never matched by username, but do not identify people by username alone.

Code that authenticates a request outside the guard (a WebSocket upgrade, for example) calls `auth.service().verify(token)`, which refuses pending accounts with `ACCOUNT_PENDING`; `identify(token)` returns them for code that decides itself.

### First Administrator

While no active administrator exists, `GET /auth/setup` answers `needsSetup: true`. With Microsoft sign-in only, the operator signs in with Microsoft and calls `POST /auth/microsoft/setup` (`authRoutes.microsoftSetup`) with `{ "setupToken": "..." }` (the configured `AUTH_SETUP_TOKEN`, or the one logged at startup): their account becomes an approved administrator. With password sign-in on as well, password registration with the setup token works the same way; whichever comes first ends setup.

### Test Without Microsoft

The `testing` feature has `FakeVerifier`, which accepts tokens a test registers (give them a `.`, like real ones):

```rust,ignore
use rsauth::testing::{FAKE_TENANT, FakeVerifier, Fakes};
use rsauth::{AuthConfig, AuthMethod, MicrosoftConfig, RsAuth};

let fakes = Fakes::new();
fakes.verifier.accept("jwt.jane", FakeVerifier::identity("oid-jane", Some("jane@example.com"), None));
let config = AuthConfig::builder()
    .methods(vec![AuthMethod::Microsoft])
    .microsoft(MicrosoftConfig::builder(FAKE_TENANT, "<any client GUID>").build()?)
    .build()?;
let auth = RsAuth::builder().ports(fakes.ports()).config(config).build().await?;
// Requests with `Authorization: Bearer jwt.jane` now sign in as jane.
```

Against a real database, pass a verifier of your own to `RsAuth::builder().pool(pool).microsoft_verifier(...)`, available with the `testing` feature (enable it in `[dev-dependencies]` only), so production builds cannot skip signature checks this way.

## 12. OpenID Connect Sign-In

With `oidc` in `AUTH_METHODS`, people sign in at a standard OpenID Connect provider (Authelia, Keycloak, authentik, and others), configured by its issuer URL. The web app runs the authorization code flow with PKCE against the provider itself, then exchanges the ID token it gets for an RSAuth session at `POST /auth/oidc/session`. From then on it sends the session token as `Authorization: Bearer`, exactly like a password session: the sessions can be listed, revoked, and signed out, and the provider's tokens never reach the API again. The reasons are in [ADR-005](./adr/005-openid-connect.md).

### Register the Client at the Provider

Register a public client (no client secret) that uses the authorization code flow with PKCE `S256`, the scopes `openid profile email`, and ID tokens signed with an asymmetric algorithm. For Authelia (verify the keys against the documentation of your Authelia version):

```yaml
identity_providers:
  oidc:
    cors:
      endpoints: ['token']
      allowed_origins_from_client_redirect_uris: true
    clients:
      - client_id: 'my-app'
        client_name: 'My App'
        public: true
        token_endpoint_auth_method: 'none'
        authorization_policy: 'two_factor'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://my-app.example.com/auth/callback'
        scopes: ['openid', 'profile', 'email']
        response_types: ['code']
        grant_types: ['authorization_code']
        id_token_signed_response_alg: 'RS256'
```

The `cors` block lets the browser call the token endpoint from the web app's origin. The issuer is Authelia's own URL, for example `https://auth.example.com`. Who may sign in is decided at the provider (`authorization_policy`, access control rules) and by `AUTH_OIDC_NEW_ACCOUNTS`.

### Configure the Server

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_OIDC_ISSUER` | required | The provider's issuer URL, exactly as its discovery document and tokens state it (`https`; `http` only to `localhost`, `127.0.0.1`, or `[::1]`) |
| `AUTH_OIDC_CLIENT_ID` | required | The client id registered at the provider; every ID token must name it in `aud` |
| `AUTH_OIDC_NAME` | `OpenID Connect` | The provider's name for sign-in buttons, returned by `GET /auth/setup` |
| `AUTH_OIDC_ALGORITHMS` | `RS256,ES256` | Accepted signature algorithms: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`. `none` and `HS*` are always refused |
| `AUTH_OIDC_CLOCK_SKEW_SECS` | `60` | Allowed clock difference for `exp`, `nbf`, and `iat` (0 to 600) |
| `AUTH_OIDC_KEYS_URL` | empty | Only for providers that publish their keys on another origin than the issuer: the exact `jwks_uri` to trust |
| `AUTH_OIDC_NEW_ACCOUNTS` | `pending` | `pending`: a first sign-in creates an account that waits for approval; `active`: it can use the application at once |
| `AUTH_OIDC_ISSUER_ALIASES` | empty | Other `iss` values to accept, for providers that write their issuer in more than one form (at most 4); accounts stay linked under `AUTH_OIDC_ISSUER` |
| `AUTH_OIDC_HOSTED_DOMAINS` | empty | Domains the ID token's `hd` claim must name (at most 32, any letter case); set, a token without `hd` or with another domain is refused |

The server reads `<issuer>/.well-known/openid-configuration` on the first sign-in, requires its `issuer` to equal `AUTH_OIDC_ISSUER` exactly (a trailing slash counts), and fetches the signing keys from its `jwks_uri`, which must have the issuer's origin unless `AUTH_OIDC_KEYS_URL` names it. Keys refresh daily and when a token names an unknown key. The server needs outbound HTTPS to the provider and honours `HTTPS_PROXY` and `NO_PROXY` like Microsoft sign-in; to fetch with the application's own client, pass a `rsauth::oidc::DocumentSource` to `RsAuth::builder().oidc_documents(...)`. Configuration in code: `OidcConfig::builder(issuer, client_id)` and `AuthConfig::builder().oidc(...)`; the builder also sets `max_age`, how old an ID token may be at the exchange (default ten minutes).

The facade feature `oidc` (opt-in) holds the verifier: `features = ["axum", "oidc", "postgres"]`. Like `microsoft`, it fetches over hybrid post-quantum TLS on rustls's `aws-lc-rs` provider ([TLS and Build Requirements](#tls-and-build-requirements)).

### Sign In With Google

Google is a standard OpenID Connect provider, so it uses the `oidc` method; there is no separate `google` method. Create an OAuth client of type "Web application" in the Google Cloud console with the web app's origin and callback URL, then:

```sh
AUTH_METHODS=oidc
AUTH_OIDC_ISSUER=https://accounts.google.com
AUTH_OIDC_CLIENT_ID=<client id>.apps.googleusercontent.com
AUTH_OIDC_NAME=Google
AUTH_OIDC_KEYS_URL=https://www.googleapis.com/oauth2/v3/certs
AUTH_OIDC_ISSUER_ALIASES=accounts.google.com
# Only Google Workspace accounts of these domains; leave empty to allow every Google account.
AUTH_OIDC_HOSTED_DOMAINS=example.com
```

Google publishes its keys on another origin than the issuer, hence `AUTH_OIDC_KEYS_URL`, and its ID tokens state the issuer with or without `https://`, hence the alias. `AUTH_OIDC_HOSTED_DOMAINS` checks the `hd` claim, which Google sets for Workspace and Cloud Identity accounts only; consumer accounts have no `hd` and are refused while it is set. The `hd` request parameter of Google's authorization URL only preselects an account and is no check: the server's `hd` check is. Google requires a client secret at its token endpoint even with PKCE for "Web application" clients, so a web app without a back end of its own may need a library or a small token proxy for the code exchange; RSAuth needs only the resulting ID token and nonce.

### Sign In From the Web App

The web app starts the flow with a fresh `state`, `nonce`, and PKCE verifier, keeps them until the callback, and sends the nonce with the ID token. A certified OpenID Connect client library can run the redirect and token steps instead, as long as it lets the app read the nonce it sent. Without a library:

```ts
import { authRoutes, oidcSessionRequestSchema, setupStatusBodySchema, signInBodySchema } from "@rsauth/contracts";

const status = setupStatusBodySchema.parse(await (await fetch(`/api${authRoutes.setup}`)).json()).data;
// status.oidc: { name, issuer, clientId } while the server enables "oidc".
const provider = status.oidc;
if (!provider) throw new Error("OpenID Connect sign-in is off.");
const discovery = await (await fetch(`${provider.issuer}/.well-known/openid-configuration`)).json();
const redirectUri = `${window.location.origin}/auth/callback`;

function random(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function challenge(verifier: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  return btoa(String.fromCharCode(...digest)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// 1. Send the person to the provider.
export async function signIn(): Promise<void> {
  const flow = { state: random(), nonce: random(), verifier: random() };
  sessionStorage.setItem("oidc-flow", JSON.stringify(flow));
  const query = new URLSearchParams({
    response_type: "code",
    client_id: provider.clientId,
    redirect_uri: redirectUri,
    scope: "openid profile email",
    state: flow.state,
    nonce: flow.nonce,
    code_challenge: await challenge(flow.verifier),
    code_challenge_method: "S256",
  });
  window.location.assign(`${discovery.authorization_endpoint}?${query}`);
}

// 2. On the redirect URI: redeem the code, then exchange the ID token for a session.
export async function callback(): Promise<string> {
  const params = new URLSearchParams(window.location.search);
  const flow = JSON.parse(sessionStorage.getItem("oidc-flow") ?? "null");
  sessionStorage.removeItem("oidc-flow");
  if (!flow || params.get("state") !== flow.state) throw new Error("Unexpected sign-in response.");
  const tokens = await (
    await fetch(discovery.token_endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: params.get("code") ?? "",
        redirect_uri: redirectUri,
        client_id: provider.clientId,
        code_verifier: flow.verifier,
      }),
    })
  ).json();
  const response = await fetch(`/api${authRoutes.oidcSession}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(oidcSessionRequestSchema.parse({ idToken: tokens.id_token, nonce: flow.nonce })),
  });
  const { data } = signInBodySchema.parse(await response.json());
  // data.token: the RsAuth session token; data.user.pending: the account waits for approval.
  return data.token;
}
```

The exchange answers `401 UNAUTHORIZED` for any token that fails a check (signature, issuer, audience, `azp`, expiry, a nonce that differs, a token older than `max_age`, a token already exchanged) and `403 FORBIDDEN` for a disabled account; the reason is logged at debug level as `rsauth.oidc.token-rejected`, never the token. Store the session token as in [Storing the Token](#storing-the-token); the provider's tokens can be dropped right after the exchange (each ID token is exchanged once across every instance, recorded in `auth.oidc_exchanges`, so a retry after a lost response needs a new sign-in at the provider; an exchange that fails on the server's side, such as a disabled account, releases the token for another try). Custom ports need `Ports::replays` for this record.

Applications without axum call the service with the same values: `auth.oidc().expect("oidc enabled").sign_in(&id_token, &nonce, &client).await?` returns the session token, its expiry, and the user.

### Accounts and First Administrator

The first sign-in of someone without an account creates one (role `user`), linked to the issuer and the token's `sub`, never to the email or username. The username comes from `preferred_username` (the part before an `@`, reduced to lowercase letters, digits, and underscores, with a numbered suffix while taken), then the email, then the subject; the display name from `name`. With `AUTH_OIDC_NEW_ACCOUNTS=pending` (the default) the account waits for approval, and everything in [New People and Pending Accounts](#new-people-and-pending-accounts) applies: `ACCOUNT_PENDING`, `admit_pending()`, `AuthService::approve`, and the admin approve route.

While no active administrator exists, the operator signs in with OpenID Connect and calls `POST /auth/oidc/setup` (`authRoutes.oidcSetup`) with the session token and `{ "setupToken": "..." }`: their account becomes an approved administrator.

Changing `AUTH_OIDC_ISSUER` changes every account link: people get new accounts on their next sign-in. Revoking someone at the provider does not end their RSAuth sessions; disable the account in RSAuth as well.

### Test Without a Provider

With the `testing` feature, `Fakes::oidc` accepts ID tokens a test registers:

```rust,ignore
use rsauth::testing::{FAKE_ISSUER, FakeVerifier, Fakes};
use rsauth::{AuthConfig, AuthMethod, OidcConfig, RsAuth};

let fakes = Fakes::new();
fakes.oidc.accept("id.jane", FakeVerifier::openid("sub-jane", Some("jane"), Some("Jane Doe"), "nonce-1"));
let config = AuthConfig::builder()
    .methods(vec![AuthMethod::Oidc])
    .oidc(OidcConfig::builder(FAKE_ISSUER, "my-app").build()?)
    .build()?;
let auth = RsAuth::builder().ports(fakes.ports()).config(config).build().await?;
// POST /auth/oidc/session with { "idToken": "id.jane", "nonce": "nonce-1" } signs in as jane.
```

Against a real database, pass a verifier of your own to `RsAuth::builder().pool(pool).oidc_verifier(...)` (with the `testing` feature, in `[dev-dependencies]` only).

## 13. Email Sign-In

With `email` in `AUTH_METHODS`, people sign in without a password: they enter their email address, and RSAuth mails them one challenge that they redeem in either of two ways, by typing the **code** (`ABCD-EFGH`, on any device) or by opening the **link** (one click, on the device that opens it). Either one ends in a normal RSAuth session, the same as a password sign-in. RSAuth never sends mail itself: the application implements the `Mailer` port with whatever it already uses. The reasons are in [ADR-006](./adr/006-email-sign-in.md).

### Implement the Mailer

`Mailer` has one method. `Mail` carries the recipient (`to()`), `subject()`, plain `text()`, and `html()` ready to send, and the `code()` and `link()` on their own for applications that render their own template (`link()` is `None` for an address change, whose mail holds a code only). `purpose()` tells the kinds apart: `SignIn`, `Change`, and `Changed`, the notice to an account's previous address after its address changed, which has no code (`code()` is empty) and no link. A failure is logged as `rsauth.email.delivery-failed`; the person sees the same answer either way and can ask again.

With SMTP through [`lettre`](https://crates.io/crates/lettre), in the application's own crate (RSAuth does not depend on it; check the `lettre` documentation of your version for the exact builder calls):

```rust,ignore
use async_trait::async_trait;
use lettre::message::{Mailbox, MultiPart};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rsauth::{AuthError, AuthResult, Mail, Mailer};

pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, mail: &Mail) -> AuthResult<()> {
        let to = mail.to().parse().map_err(|error| AuthError::internal("my-app.mail.address", error))?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(mail.subject())
            .multipart(MultiPart::alternative_plain_html(mail.text().to_owned(), mail.html().to_owned()))
            .map_err(|error| AuthError::internal("my-app.mail.build", error))?;
        self.transport
            .send(message)
            .await
            .map_err(|error| AuthError::internal("my-app.mail.send", error))?;
        Ok(())
    }
}
```

Pass it to the builder; without a mailer, `build()` fails with `BuildError::MethodUnavailable` while `email` is on:

```rust,ignore
let auth = RsAuth::builder()
    .pool(pool)
    .config(config)
    .mailer(Arc::new(SmtpMailer::new(/* ... */)))
    .build()
    .await?;
```

Never log `Mail` bodies, codes, or links in production: whoever reads them can sign in. The example server's `LogMailer` logs only the masked recipient and the subject; it writes codes and links to the log only with the explicit development flag `EXAMPLE_DEV_MAIL_LOG=true`.

### Send Mail With the Built-In Mailer

Applications that do not need their own mailer turn on the `smtp` feature ([ADR-013](./adr/013-smtp-mailer.md)) instead of writing one. `SmtpMailer` implements `Mailer` with lettre over TLS or STARTTLS (rustls on aws-lc-rs, hybrid post-quantum key exchange first), sends the text and HTML alternatives, and keeps the URL's credentials and the mailed codes out of the logs.

```toml
rsauth = { workspace = true, features = ["postgres", "smtp"] }
```

```rust,ignore
use std::sync::Arc;
use rsauth::smtp::{SmtpConfig, SmtpMailer};

let env: std::collections::HashMap<String, String> = std::env::vars().collect();
let mailer = match SmtpConfig::parse(&env)? {
    // Ok(None) while neither AUTH_SMTP_URL nor AUTH_SMTP_LOG is set.
    Some(config) => Some(Arc::new(SmtpMailer::start(&config).await?)),
    None => None,
};

let mut builder = RsAuth::builder().pool(pool).config(config);
if let Some(mailer) = mailer {
    builder = builder.mailer(mailer);
}
let auth = builder.build().await?;
```

`SmtpConfig::parse` reports every invalid variable in one `ConfigError`. `SmtpMailer::start` connects once when `AUTH_SMTP_CHECK` is on, so a wrong host or wrong credentials stop the application at startup; `SmtpMailer::new` skips that check. Build a config in code with `SmtpConfig::builder(url, from)` (then `reply_to`, `timeout`, `check`, `allow_plain`, `build`).

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_SMTP_URL` | none | `smtps://user:password@mail.example.com` (TLS from the first byte, port 465) or `smtp://user:password@mail.example.com:587?tls=required` (STARTTLS, refused when the server does not offer it). Percent-encode reserved characters of the user and password (`#` as `%23`). A URL that sends in the clear is refused unless `AUTH_SMTP_ALLOW_PLAIN` is set |
| `AUTH_SMTP_FROM` | required | The sender, `My App <no-reply@example.com>` or an address |
| `AUTH_SMTP_REPLY_TO` | none | The reply address |
| `AUTH_SMTP_TIMEOUT_SECONDS` | `10` | Connect and command timeout, 1 to 120 |
| `AUTH_SMTP_CHECK` | `false` | Connect once at startup, in `SmtpMailer::start` |
| `AUTH_SMTP_ALLOW_PLAIN` | `false` | Accept a URL without TLS, for a mail catcher on the local host; credentials and codes then cross the network unencrypted |
| `AUTH_SMTP_LOG` | `false` | Development only: log the recipient, purpose, and subject of each mail instead of sending it, never its code or link; no `AUTH_SMTP_URL` then; it warns at startup |

The mails name the product from `AUTH_PRODUCT_NAME`. The mailer installs no rustls provider: lettre builds its TLS configuration on the process's default provider when the application installed one, and on aws-lc-rs otherwise. `AUTH_SMTP_LOG` never logs codes or links, so nobody can sign in with it: use your own `Mailer` when you need them in development.

### Configure the Server

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_EMAIL_LINK_URL` | required | The application's page that the link opens; RSAuth appends `#token=<token>` as a fragment, so the token stays out of server and proxy logs (`https`; `http` only to `localhost`, `127.0.0.1`, or `[::1]`; no fragment) |
| `AUTH_EMAIL_SECRET` | required | Server secret that keys the HMAC-SHA256 hashes codes and link tokens are stored as, so a copy of the database alone does not reveal codes. At least 32 bytes of random text (`openssl rand -base64 32`), the same on every instance, kept in the secret store with the database password, never in the database. Weak values (short, few distinct characters, whitespace, placeholder words such as `changeme` or `secret`) fail at startup |
| `AUTH_EMAIL_SECRET_PREVIOUS` | empty | The secret before a rotation: challenges issued under it still verify, new ones use `AUTH_EMAIL_SECRET`. To rotate, move the old value here and set a new `AUTH_EMAIL_SECRET` on every instance; remove this one after `AUTH_EMAIL_TTL_MINUTES` |
| `AUTH_PRODUCT_NAME` | empty | Named in the subject and text of the mails ("Your sign-in code for My App"); without it the mails name no product |
| `AUTH_EMAIL_NEW_ACCOUNTS` | `off` | `off`: only addresses of existing accounts get mail; `pending`: the first sign-in creates an account that waits for approval; `open`: it creates an active account |
| `AUTH_EMAIL_TTL_MINUTES` | `15` | How long a code and its link work (1 to 60) |
| `AUTH_EMAIL_PER_HOUR` | `5` | Challenges per address per hour, counted in the database; over it, no mail (1 to 100). Plus-addressed variants (`jane+tag@example.com`) count against their mailbox (`jane@example.com`); they stay separate addresses otherwise. The same number bounds address changes per account per hour |
| `AUTH_EMAIL_IP_PER_HOUR` | `30` | Starts per client IP per hour on this instance, `429` over it |
| `AUTH_RECENT_SIGNIN_MINUTES` | `10` | How recent the sign-in must be to start an address change (1 to 1440) |

Configuration in code: `EmailConfig::builder(link_url, secret)` (and `previous_secret` during a rotation) and `AuthConfig::builder().email(...)`; the builder also sets `max_attempts`, the wrong codes that end a challenge (default 5). Failed redemptions also count toward `AUTH_IP_FAILURE_LIMIT`, as wrong passwords do.

### Sign In From the Web App

```ts
import { authRoutes, emailStartRequestSchema, emailVerifyRequestSchema, signInBodySchema } from "@rsauth/contracts";

// 1. Ask for a mail. The answer is 202 with the same body for every address.
await fetch(`/api${authRoutes.emailStart}`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(emailStartRequestSchema.parse({ email })),
});
// Show: "If an account exists for this address, a code is on its way."

// 2a. The person types the code from the mail.
const body = emailVerifyRequestSchema.parse({ email, code });
// 2b. Or, on the link's page, after the person presses a button: { token }.
const response = await fetch(`/api${authRoutes.emailVerify}`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});
const { data } = signInBodySchema.parse(await response.json());
// data.token: the session token; data.user.pending: the account waits for approval.
```

Every failed redemption answers `401 INVALID_CODE` ("The code or link is invalid or has expired. Request a new one."), whatever the reason, so the answer never tells whether an address has an account. After a valid code, `AUTH_EMAIL_NEW_ACCOUNTS=off` answers `403 REGISTRATION_CLOSED` for an address without an account, and a disabled account answers `403 FORBIDDEN`.

### Host the Link Page

RSAuth serves no HTML, so `AUTH_EMAIL_LINK_URL` points at a page of the web app. Mail security scanners open links before people do, so the page must not redeem the token on load:

- Show a button ("Continue signing in"), and POST `{ token }` to `/auth/email/verify` only when it is pressed. Never on load, not even from script.
- Send `Referrer-Policy: no-referrer` with the page, and remove the token from the address bar right away (`history.replaceState(null, "", location.pathname)`).
- Opening the link signs in the device that opens it and uses up the challenge, also its code. People who read mail on another device type the code there instead.

### Add an Address to an Account

Password, Microsoft, and OpenID Connect accounts have no email until the person confirms one. Signed in, they call `POST /auth/email/change` with `{ email }` (`202`, a mail with a code only) and then `POST /auth/email/confirm` with `{ code }`, which answers the updated user.

Because a confirmed address can then sign in, `change` needs a recent sign-in: the session must have been created within `AUTH_RECENT_SIGNIN_MINUTES` (10 by default). Otherwise it answers `401 REAUTH_REQUIRED` ("Sign in again to continue."); the web app asks the person to sign in again (the old session keeps working for everything else) and retries with the new session. Callers without a session (Microsoft sign-in checks a token on every request, so RSAuth does not know when the person signed in) always get `REAUTH_REQUIRED` here; pending accounts get `403 ACCOUNT_PENDING`. `change` also works while `AUTH_EMAIL_NEW_ACCOUNTS=off`, since it confirms an address for an existing account, but it cannot be used to mail arbitrary addresses at volume: the per-IP start limit, the per-mailbox limit, and a per-account limit (`AUTH_EMAIL_PER_HOUR` changes an hour) all apply. From then on they can also sign in by email; an account is only ever found by an address it confirmed. An address that another account confirmed fails at `confirm` with `409 EMAIL_TAKEN`. When the account had a verified address before, that address gets a notice of the change (the new address masked), so a change made from a stolen session does not go unnoticed. Without axum: `email.change(&principal, address, &client)` and `email.confirm(&principal, code, &client)`.

### First Administrator

No email sign-in creates an administrator. While no active administrator exists, the operator signs in by email (with `AUTH_EMAIL_NEW_ACCOUNTS` `pending` or `open`, so the first sign-in creates their account) and calls `POST /auth/email/setup` (`authRoutes.emailSetup`) with the session token and `{ "setupToken": "..." }`.

### Recover a Forgotten Password

With password sign-in on, the same mail setup recovers a forgotten password without an administrator ([ADR-013](./adr/013-smtp-mailer.md)). Recovery is on while `password` and `email` are in `AUTH_METHODS` and `AUTH_PASSWORD_RECOVERY_URL` names the web app's recovery page (`https`, or `http` to the loopback host; no fragment); with the variable set and `password` off, startup fails. `GET /auth/setup` then answers `passwordRecovery: true`, so a sign-in screen can offer "Forgot password" (`SetupStatusResponse.passwordRecovery`).

1. The person enters their address. `POST authRoutes.passwordForgot` with `{ email }` answers `202` `{ expiresInSecs }` for every address. Only an enabled account with a password whose verified address it is gets a mail with a code (`ABCD-EFGH`) and a link (`AUTH_PASSWORD_RECOVERY_URL` with `#token=<token>` appended). Accounts get a verified address through email sign-in or an address change, so recovery does not reach an account without one.
2. The person redeems the mail. `POST authRoutes.passwordReset` with `{ email, code }` or with `{ token }` (the fragment of the link, read from `location.hash` and removed from the address bar) answers `200` with an `EnrollmentResponse` (`user`, `enrollment`, `expiresAt`). Every session of the account is signed out and its lockout is cleared; the old password keeps working until the new one is registered, so a recovery left unfinished changes nothing. Second factors stay, so the next sign-in still asks for one. A wrong, expired, used, or superseded code or link answers `401 INVALID_CODE`, and failed attempts count against the client's IP.
3. The page registers the new password with OPAQUE in the browser, exactly as the enrollment of an invitation ([Invitations and Password Resets](#invitations-and-password-resets)): `POST authRoutes.opaqueEnrollStart` with `{ enrollment, registrationRequest }`, then `POST authRoutes.opaqueEnrollFinish` with `{ registration, registrationRecord }` (`204`). The server never sees the new password. The enrollment works for `AUTH_EMAIL_TTL_MINUTES`; a person who loses it asks for another mail.

```ts
import { authRoutes, enrollmentBodySchema, passwordResetRequestSchema } from "@rsauth/contracts";

await post(authRoutes.passwordForgot, { email });                 // 202, whatever the address
// On the recovery page, from the mailed link:
const token = new URLSearchParams(location.hash.slice(1)).get("token");
history.replaceState(null, "", location.pathname);
const body = passwordResetRequestSchema.parse({ token });         // or { email, code }
const reset = enrollmentBodySchema.parse(await (await post(authRoutes.passwordReset, body)).json());
const enrollment = reset.data.enrollment;                         // then the OPAQUE enrollment calls
```

A reset cannot recover an end-to-end encrypted vault: its data key needs a recovery key or another slot ([ADR-007](./adr/007-e2ee-vault.md)), and a vault password slot reads `stale` from then on until the person unlocks with another slot and replaces it ([Unlock With the Sign-In Password](#unlock-with-the-sign-in-password)). Without axum, `auth.recovery()` is `Some` while recovery is on: `forgot(&address, &client)?` returns a `Delivery` to spawn after answering, as `EmailService::start` does, and `reset_token(&token, &client).await?` or `reset_code(&address, &code, &client).await?` returns the `Enrollment` to answer as `EnrollmentResponse`. Custom `EmailRepository` implementations must implement `redeem_link(purpose, ...)`, which replaced `redeem_token`.

### Call It Without axum

`start` checks the input and the client's limit and returns a `Delivery` without touching accounts; answer the client first, then send, so the answer and its timing never depend on the address:

```rust,ignore
let email = auth.email().expect("email enabled");
let delivery = email.start(&address, &client)?; // Validation or RateLimited only
tokio::spawn(delivery.send()); // looks the address up, stores the challenge, calls the Mailer
// answer 202 { "data": { "expiresInSecs": ... } } (delivery.lifetime(), read before spawning)

let signed_in = email.verify_code(&address, &code, &client).await?; // or verify_token(&token, &client)
```

`auth.service().purge()` also deletes old challenges (and, with OpenID Connect sign-in, the records of exchanged ID tokens).

### Test Without a Mail Server

With the `testing` feature, `Fakes::new().mailer` is a `FakeMailer`: `fakes.ports()` wires it, `fakes.mailer.last("jane@example.com")` returns the last mail to an address (with its `code()` and `link()`), and `FakeMailer::token(&mail)` reads the token out of the link. Against a real database, pass it to `RsAuth::builder().pool(pool).mailer(...)`.

## 14. Encrypting Application Data

With `AUTH_VAULT=true`, RSAuth stores a per-account key vault so the application's clients can encrypt records before upload and the server keeps only ciphertext it cannot read. RSAuth stores keys, never records: the application keeps its encrypted records in its own tables (here `widgets`, referencing `auth.users (id)`) and asks RSAuth which key is current. The design, byte formats, and limits are in [ADR-007](./adr/007-e2ee-vault.md).

### Turn It On

1. Set `AUTH_VAULT=true` on every instance (default `false`: no service, no routes, no table access). The `auth` migrations run with `rsauth::migrate`, whether or not the vault is on.
2. With the default `postgres` feature nothing else is needed: `RsAuth::builder().pool(pool)` wires the vault storage and the SHA-256 digest. With custom ports, set `Ports::vaults` and `Ports::digest`, or `build()` fails with `BuildError::VaultUnavailable`.
3. With the `axum` feature, `auth.router()` mounts the vault routes (relative to the mount point, behind the auth guard): `GET`, `POST`, and `PATCH /auth/vault`, `POST /auth/vault/rotate`, `POST /auth/vault/disable`, and `POST /auth/vault/slots/{id}/used`. Without axum, call `auth.vault()` (an `Option<&Arc<VaultService>>`, `None` while the vault is off): `get`, `create`, `change`, `rotate`, `disable`, `used`, and `status`.
4. In clients, depend on the facade with the `vault` feature:

```toml
# crates/client/Cargo.toml: a native, Tauri, or WebAssembly client. No HTTP, database, or async crates.
rsauth = { workspace = true, default-features = false, features = ["vault"] }
getrandom = "0.4.3" # or any source of secure randomness
```

Creating a vault needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` (`401 REAUTH_REQUIRED` otherwise; Microsoft callers, whose sign-in time RSAuth does not know, cannot create one). Every later write needs the proof of key possession, so a stolen session token cannot remove slots, add its own, rotate, or turn encryption off. A slot unlocked by the sign-in password is not offered: people pick an encryption passphrase (at least 12 characters), a recovery key, or a security key.

### Create a Vault

`rsauth::vault` does everything on the client. Randomness is passed in as a closure or any `Random`; the library does no IO. Slot ids are UUIDs that the client chooses with `new_id`, so it can seal the header before sending it.

```rust
use rsauth::vault::{Keys, NewVault, RecoveryKey, new_id};

let mut random = rsauth::vault::OsRandom; // feature `vault-os`: the operating system's generator; never a fixed stream

// A new data key (32 bytes) and key id (16 bytes), made on this device.
let keys = Keys::generate(&mut random);

// One slot per secret. Labels are sent trimmed (the server refuses surrounding whitespace).
let recovery = RecoveryKey::generate(&mut random);
let id = new_id(&mut random);
let passphrase_slot = keys.passphrase(&mut random, &id, "Passphrase", &passphrase)?;
let id = new_id(&mut random);
let recovery_slot = keys.recovery(&mut random, &id, "Recovery key", &recovery)?;

// Show `recovery.format()` once, and ask the person to store it. It cannot be shown again.
// The body of POST /auth/vault (JSON, camelCase), sealed for the start epoch: the higher of
// `epoch` from GET /auth/vault/next (`VaultService::next`) and one above the highest epoch
// this device stored for the account (so its rollback check carries over to the new vault).
let start = next.max(seen.map_or(1, |seen| seen + 1));
let request: NewVault = keys.create(vec![passphrase_slot, recovery_slot], start)?;
let body = serde_json::to_string(&request)?;

// Keep the keys on this device if it should stay unlocked: `kid.key` in base64url, for the secret store.
let exported = keys.export(); // Keys::import(&text) reads it back
```

A passphrase slot uses Argon2id with the library's defaults (64 MiB, 10 passes, one lane, about a second in a laptop browser) and a fresh salt. Encourage at least two slots of different kinds: losing every secret makes the data unreadable for everyone, and RSAuth cannot recover it. Security keys add a slot with the credential's WebAuthn PRF output, bound to the credential's relying party id: `keys.security_key(&mut random, &id, "Blue key", &prf::Target::new(&credential_id, &prf_salt)?, &output, "example.com")`, with `prf_salt` from `rsauth::vault::new_prf_salt` (see "Security Keys and Passkeys" below).

### Unlock It

```rust
use rsauth::vault::{Header, RecoveryKey, Secret, SlotKind, unlock};

#[derive(serde::Deserialize)]
struct Envelope {
    data: Header, // GET /auth/vault answers { "data": { scheme, kid, epoch, verifier, seal, slots, ... } }
}
let header = serde_json::from_str::<Envelope>(&response_text)?.data;

// Pick the slot the person chose (or the only one of its kind), then open it.
let slot = header.slots.iter().find(|slot| slot.kind == SlotKind::Passphrase).ok_or("no passphrase slot")?;
// `seen` is the highest epoch this device stored for the account (`None` only on its first
// read): a server that serves an older, genuinely sealed copy fails with VaultError::Rollback.
// Store `header.epoch` after each successful unlock or check.
let keys = unlock(&header, &slot.id, &Secret::Passphrase(&typed), seen)?;

// With a recovery key (`RecoveryKey::parse` reports a typo before any decryption):
//   let key = RecoveryKey::parse(&typed)?;
//   let keys = unlock(&header, &slot.id, &Secret::RecoveryKey(&key), seen)?;

// A device that already holds the keys checks each header it reads the same way:
keys.verify(&header, seen)?;
```

`unlock` checks the seal with the key it opened, so a vault whose slots the server changed, dropped, or relabeled never unlocks (`VaultError::Seal`). The seal cannot tell an old copy from the current one: the server cannot be trusted with epochs, so each client must remember the highest epoch it has seen. A device with no memory (new, or wiped) cannot detect a rollback. Afterwards, `POST /auth/vault/slots/{id}/used` records that the slot was used, so a settings page can show stale keys; it needs no proof.

### Add, Replace, or Remove a Slot

```rust
let recovery = RecoveryKey::generate(&mut random);
let id = new_id(&mut random);
let spare = keys.recovery(&mut random, &id, "Spare recovery key", &recovery)?;

// `change` checks the header first. `finish` returns the PATCH body and the header the server
// will store when it accepts it.
let (change, next) = keys.change(&header, seen).insert(spare).remove(old_slot_id).finish()?;
let body = serde_json::to_string(&change)?;
// After 200, remember `next.epoch`. On 409 VAULT_CONFLICT (another device changed it), read the vault again.
```

`Changes::replace` rewraps or relabels a slot (a slot keeps its kind), and the whole change is atomic under one new seal. The last slot cannot be removed (`422 LAST_SLOT`). Removing a slot does not revoke a copy of its wrap that someone already holds: with the old secret, that copy still opens the same data key. To revoke, rotate.

### Rotate the Key

Rotation makes a new data key and key id, and wraps it into a full new slot set, with the old proof:

```rust
let fresh = Keys::generate(&mut random);
let id = new_id(&mut random);
let slot = fresh.passphrase(&mut random, &id, "Passphrase", &passphrase)?;
let rotation = fresh.rotate(&keys, &header, vec![slot], seen)?; // body of POST /auth/vault/rotate
```

Then the application re-encrypts its records under `fresh` and drops the old key. To turn encryption off, `keys.disable(&header, seen)?` builds the body of `POST /auth/vault/disable`; usually the client rewrites its records in plaintext first.

### Encrypt Records

`Keys::seal_record` seals a record with XChaCha20-Poly1305 under the data key, bound to a label of the application's choosing, the key id, the record's kind, and its id, so a ciphertext never opens under another label, key, kind, or record (a server cannot swap two rows):

```rust
use rsauth::vault::encoding::encode;

let sealed = keys.seal_record(&mut random, "my-app/record/v1", "widgets", &widget_id, widget_json.as_bytes())?;
// Store encode(&sealed) and the key id (keys.kid().to_string()) in the widgets row.

let plain = keys.open_record("my-app/record/v1", "widgets", &widget_id, &sealed)?; // VaultError::Damaged if anything differs
```

The sealed value starts with its algorithm id (one byte, `rsauth::vault::RECORD_ALGORITHM`, XChaCha20-Poly1305), then the 24-byte nonce and the ciphertext: store it whole. Opening refuses another algorithm id (`VaultError::UnknownAlgorithm`), so a later algorithm can run beside this one ([ADR-018](./adr/018-crypto-baseline.md)). `Keys::encrypt` and `Keys::decrypt` take the fields themselves; put everything that names the data in them, at least its kind and id.

On the application's server, ask RSAuth which key is current and refuse everything else while a vault exists:

```rust
if let Some(vault) = auth.vault() {
    if let Some(status) = vault.status(principal.user_id).await? {
        // The account is encrypted: reject plaintext widgets and envelopes whose key id is not
        // status.kid.as_str(), and read status.epoch if the application wants it.
    }
}
```

Rollback of records, deletion, and metadata are outside the vault's protection: put a version and the record id into the associated data fields, and keep them in the application's format.

### Web Clients

`@rsauth/contracts` has the vault types and Zod schemas (`vaultBodySchema`, `createVaultRequestSchema`, `changeVaultRequestSchema`, `rotateVaultRequestSchema`, `disableVaultRequestSchema`), the routes (`authRoutes.vault`, `rotateVault`, `disableVault`, `vaultSlotUsed`), and the error codes `VAULT_EXISTS`, `VAULT_MISSING`, `VAULT_CONFLICT`, `PROOF_INVALID`, and `LAST_SLOT`. The cryptography is the package `@rsauth/vault` ([packages/vault](../packages/vault/README.md)): `rsauth-vault` compiled to WebAssembly with a typed wrapper (`generateKeys`, `passphraseSlot`, `recoverySlot`, `securityKeySlot`, `createVault`, `open`, `check`, `change`, `rotate`, `disable`, `encrypt`, `decrypt`, and the security key helpers below), taking randomness from `crypto.getRandomValues`. It installs from git like `@rsauth/contracts` and needs `make vault` (the wasm32 target and the matching `wasm-bindgen` CLI) to build its module. An application that already ships its own WebAssembly module can call `rsauth-vault` from it instead. Request bodies refuse unknown fields, so a body that carries a passphrase or recovery key fails validation instead of reaching storage.

Handle `VAULT_CONFLICT` (read the vault again and retry), `PROOF_INVALID` (the client's key does not match: unlock again), and `REAUTH_REQUIRED` on creation (ask the person to sign in again).

### Security Keys and Passkeys

A hardware security key or a platform passkey can be a slot of its own, through the WebAuthn PRF extension ([ADR-012](./adr/012-vault-security-keys.md)). The server verifies no ceremony for this and never sees the PRF output: the client creates the credential, reads the output, wraps the data key, and sends the slot with `PATCH /auth/vault`. The slot stores the credential's relying party id (`rpId`, sealed), so a client offers only the slots it can use. Nothing changes on the server beyond running the migration `20261213120000_add_vault_rp_ids`.

In the browser, `@rsauth/vault` builds every option and reads every result:

1. **Add a key.** `newPrfSalt()`, then `securityKeyCreationOptions({ rpId, rpName, account, name }, salt, header.slots)` into `PublicKeyCredential.parseCreationOptionsFromJSON` and `navigator.credentials.create`. `readCreated(credential)` throws `NoPrf` for a browser or key without PRF: refuse it and offer another. When it has no `output`, evaluate one with `securityKeyEvaluationOptions(rpId, credentialId, salt)` and `navigator.credentials.get`, read with `readAsserted`.
2. **Unwrap before save.** `securityKeySlot(keys, id, label, credentialId, salt, output, rpId)`, then `confirmSlot(keys, slot, { kind: "security_key", output })` with the output of a fresh assertion; some platforms give another output later than at creation. Only then `change(keys, header, { insert: [slot] }, seen)`.
3. **Unlock.** `securityKeyRequestOptions(rpId, header.slots)` allows every key with a slot for this relying party and evaluates each on its own salt; `openWithSecurityKey(header, credential, seen)` returns the keys and the slot id (for `POST /auth/vault/slots/{id}/used`).

The package README has the full snippet. Options require user verification (a PIN or biometric): CTAP2 `hmac-secret` gives another output without it, and a lost key alone then opens nothing. The vault credential's user handle is derived from the account id but differs from the second factor's, so it never replaces a sign-in passkey on the device.

**One touch for sign-in and unlock.** With security keys as a second factor (`AUTH_MFA_WEBAUTHN`) and a vault slot on the same credential, with the slot's `rpId` equal to `AUTH_WEBAUTHN_RP_ID`, the second step (or a step-up) also unlocks. At the second step there is no session, so the slots come from the header the device cached at its last unlock; nothing read from it is trusted. After sign-in, fetch the vault and open the fresh header, which checks the seal and the rollback epoch on what the server serves now:

```ts
// `server`: the `data` of POST /auth/mfa/webauthn/begin; `cached`: this device's last header.
const { options, count } = extendRequestOptions(server, cached.slots);
const answer = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options),
});
const { body, prf } = splitCredential(answer); // `body` carries no PRF result
await api.post("/auth/mfa/webauthn/finish", { challenge, credential: body });
if (count > 0) {
  const fresh = await api.get("/auth/vault"); // with the new session
  const { keys, slot } = openWithSecurityKey(fresh, prf, seenEpoch); // seal and rollback checked
}
```

`extendRequestOptions` removes any `extensions.prf` the server set, whatever `count` is, so a key only evaluates the vault's own salts; `extendCreationOptions(options, salt)` replaces the whole `prf` object at the factor's registration, so one ceremony makes both the factor and a slot's credential (post `splitCredential(made).body`, make the slot from its `prf`). Never post `credential.toJSON()` itself: the PRF output is the slot's secret, and the server answers `400 VALIDATION_ERROR` on `credential.clientExtensionResults.prf` to a body that carries it (`rsauth::check_prf` for applications that read the JSON themselves), so a leak shows in development.

Native Rust clients use the same policy through `rsauth::vault::prf` (`Setup::options`, `request_options`, `extend_request`, `extend_creation`, `split`, `Credential::created` and `asserted`, `open`) and `Keys::confirm` with a fresh assertion, passing the JSON to the platform's WebAuthn API. A client that talks CTAP2 directly must hash the salt as browsers do (`SHA-256("WebAuthn PRF" || 0x00 || salt)`).

### Unlock With the Sign-In Password

With password sign-in on (OPAQUE, see [OPAQUE Password Authentication](#16-opaque-password-authentication)), the sign-in password can be a slot of its own ([ADR-016](./adr/016-vault-password-slots.md)). Every OPAQUE registration and sign-in gives the client a 64-byte export key that the server never sees; a `password` slot wraps the data key under `HKDF-SHA256(export_key, salt, "rsauth/vault/kek/password/v1")`. Nothing changes on the server beyond running the migration `20261218120000_add_vault_password_slots`. While password sign-in is off, the server refuses the kind (`400 VALIDATION_ERROR` on the slot's `kind`).

A password slot is only as strong as the sign-in password against a compromise of the server: whoever holds the database and `AUTH_OPAQUE_SETUP` (or `AUTH_OPAQUE_SETUP_PREVIOUS` during a rotation) can test password guesses offline, each at the cost of an Argon2id run, and a right guess unwraps the slot. The database alone is not enough. Tell people who need more to keep a passphrase, recovery key, or security key slot and leave the password slot out.

- **Add it.** After a sign-in, `passwordSlot(keys, newSlotId(), label, exportKey)` (`Keys::password` in Rust) and `change(keys, header, { insert: [slot] }, seen)`. `exportKey` is the `exportKey` of `@serenity-kit/opaque`'s `finishLogin` or `finishRegistration` (`LoggedIn::export_key` and `Registered::export_key` in `rsauth::opaque`). A vault needs another slot beside it: the server refuses a vault whose only slot is a password slot (`400 VALIDATION_ERROR` on `slots`), because a reset would lose the data for good.
- **Unlock.** After each sign-in, `findPasswordSlot(header)` and `open(header, slot.id, { kind: "password", exportKey }, seen)`. No second prompt.
- **Change the password.** The change's finish gives the new export key. Right after it, rewrap the slot under the same id: `change(keys, header, { replace: [passwordSlot(keys, slot.id, slot.label, newExportKey)] }, seen)`. The change revokes the other sessions, but the device that changed the password keeps its session and its keys.
- **Rekey.** A rekey after a sign-in under the previous setup ([Rotate the Setup](#rotate-the-setup)) gives a new export key, as a password change does: rewrap the slot under the same id in the same step, with `finishRegistration`'s `exportKey`. A rekey without the rewrap leaves the slot stale.
- **Stale slots.** `GET /auth/vault` marks a password slot `stale: true` when its wrap no longer matches the account's password: the rewrap after a change or a rekey was lost, an administrator enrolled the account again, or the person recovered the password by email. Do not offer a stale slot; unlock with another slot, then replace it with a new wrap from the current export key. The flag is a hint (not sealed); an unwrap that fails throws `StalePassword` (`VaultError::StalePassword`), and the client handles it the same way.

```ts
// `login` is the result of `opaque.client.finishLogin` (see Browsers under OPAQUE Password Authentication).
const { exportKey } = login;
const header = (await api.get("/auth/vault")).data;
const slot = findPasswordSlot(header);
if (slot && !slot.stale) {
  try {
    const keys = open(header, slot.id, { kind: "password", exportKey }, seenEpoch);
  } catch (error) {
    if (!isVaultError(error, "StalePassword")) throw error;
    // Ask for another slot, then replace this one with passwordSlot(keys, slot.id, slot.label, exportKey).
  }
}
```

## 15. Two-Factor Authentication

With `AUTH_MFA=true`, password and email sign-in take a second step: a six-digit code from an authenticator app (TOTP), a security key or passkey (with `AUTH_MFA_WEBAUTHN=true`, see [Security Keys and Passkeys](#security-keys-and-passkeys)), or a single-use recovery code. Microsoft and OpenID Connect sign-in are not affected; their providers enforce their own factors. The design is in [ADR-008](./adr/008-two-factor-authentication.md) and [ADR-009](./adr/009-security-keys.md).

### Turn It On

1. Set `AUTH_MFA=true` and `AUTH_MFA_KEY` (32 random bytes as base64url, `openssl rand -base64 32 | tr '+/' '-_'`) on every instance, from the secret store. The key encrypts authenticator secrets and keys the recovery code hashes: losing it makes every authenticator unusable. To rotate it, see [Rotate the Key](#rotate-the-key).
2. Optional: `AUTH_MFA_ISSUER` (the name authenticator apps show, default `RsAuth`), `AUTH_MFA_REQUIRED_ROLES` (for example `administrator,manager`: these roles must enroll before they get a session or make a sensitive change), `AUTH_MFA_CHALLENGE_MINUTES` (5), `AUTH_MFA_TOTP_SKEW` (1, at most 2), `AUTH_MFA_MAX_FAILURES` (5, from 3 to 10), and `AUTH_MFA_LOCK_MINUTES` (15, at least 5; each consecutive lock doubles it, up to a day). Values outside those ranges fail at startup.
3. The `auth` migrations run with `rsauth::migrate`, whether or not two-factor authentication is on. With the default `postgres` and `crypto` features nothing else is needed; with custom ports, set `Ports::mfa` and `Ports::mfa_crypto`, or `build()` fails with `BuildError::MfaUnavailable`.

While `AUTH_MFA` is off (the default), `auth.mfa()` is `None`, no MFA route exists, and every sign-in answers as before.

### Sign In in Two Steps

`OpaqueService::login_finish` (its `outcome`) and `EmailService::redeem_code` / `redeem_token` return a `SignIn` outcome instead of a session:

```rust,ignore
use rsauth::SignIn;

// `login` and `finalization` come from the request body of the second OPAQUE round trip.
match auth.opaque().expect("password enabled").login_finish(&login, &finalization, &client).await?.outcome {
    SignIn::Session(signed) => { /* no second step: answer the token as before */ }
    SignIn::MfaRequired(step) => {
        // answer step.challenge.expose(), step.factors, and step.expires_at; then:
        let signed = auth.mfa().expect("mfa on").verify(&challenge, &code, &client).await?;
    }
    SignIn::EnrollmentRequired(step) => {
        // the role requires a factor and none is enrolled: show a QR code, then confirm
        let mfa = auth.mfa().expect("mfa on");
        let setup = mfa.enroll(&challenge, &client).await?; // setup.uri as a QR code, setup.secret to type
        let signed = mfa.finish(&challenge, &code, &client).await?;
    }
    _ => { /* a later release may add outcomes */ }
}
```

The older email calls `verify_code` and `verify_token` keep returning `SignedIn` and fail with `MFA_REQUIRED` or `MFA_ENROLLMENT_REQUIRED` where a second step is due, so code that has not moved yet refuses those accounts instead of skipping the factor. A challenge is single use and lasts `AUTH_MFA_CHALLENGE_MINUTES`; wrong codes count toward a lockout of their own (`429 MFA_LOCKED` with `Retry-After`) and the per-IP failure limit.

### Manage Factors

| Operation | Method | Route (axum) |
| --- | --- | --- |
| Start an authenticator | `mfa().begin(&principal)`, returns `TotpSetup` (`secret`, `uri`) | `POST /auth/mfa/totp/begin` |
| Confirm it with a code | `mfa().confirm(&principal, code, &client)`; revokes the other sessions | `POST /auth/mfa/totp/confirm` |
| Raise the session for sensitive changes | `mfa().step_up(&principal, code, &client)` | `POST /auth/mfa/step-up` |
| Remove the authenticator | `mfa().remove(&principal, code, &client)`; `LAST_FACTOR` while the role requires it | `DELETE /auth/mfa/totp` |
| New recovery codes (10, shown once) | `mfa().generate(&principal, code, &client)` | `POST /auth/mfa/recovery-codes` |
| Delete recovery codes | `mfa().clear(&principal, code, &client)` | `DELETE /auth/mfa/recovery-codes` |
| Current state | `mfa().summary(&user, principal.method)`; `required` is `false` for Microsoft and OpenID Connect callers | `mfa` in `GET /auth/me` |

`begin` needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` (`401 REAUTH_REQUIRED`), or, while the account has a security key, a step-up (`401 STEP_UP_REQUIRED`: step up with the key, then retry). Removing the authenticator and both recovery code operations need a step-up and a fresh code in the request (or, with security keys on, a key's assertion: the `code` parameter takes anything that converts into `MfaProof`, and the routes take `{ "credential": ... }` instead of `{ "code": ... }`). While an account has a factor, changing the password, starting an address change, administrator writes, and vault writes answer `401 STEP_UP_REQUIRED` unless the session signed in with two factors or stepped up within `AUTH_RECENT_SIGNIN_MINUTES`: ask for a code, call step-up, and retry. An account whose role is in `AUTH_MFA_REQUIRED_ROLES` and has no factor yet (it registered, or signed in before MFA was turned on) gets `401 MFA_ENROLLMENT_REQUIRED` for those operations instead: send the person to enrollment (`begin` and `confirm` stay open to it), then retry. Administrator reads (`AdminService::list` and `get`) answer the same two codes to a session that does not meet the sign-in policy (a one-factor session of an administrator with a factor, or of a required role without one), but accept an `aal2` session of any age.

A password change, an administrator's change to the account (a reset, disabling it, a role change), and signing out the other sessions also delete the account's open challenges, so a first step that passed before cannot finish after.

Right after enrollment, generate recovery codes and ask the person to store them, and make sure the account has a confirmed email address: losing the authenticator and every recovery code locks the person out, since there is no administrator reset yet.

### Security Keys and Passkeys

With `AUTH_MFA_WEBAUTHN=true`, security keys and passkeys (WebAuthn) are a second factor beside the authenticator app, up to 10 per account. They resist phishing: the browser binds every answer to your origin.

1. Turn on the facade's `webauthn` feature (`rsauth = { ..., features = ["webauthn"] }`); it brings the verifier (`rsauth-webauthn`, on ring, without OpenSSL). Without it, `build()` fails with `BuildError::MfaUnavailable` while keys are on.
2. Set `AUTH_MFA_WEBAUTHN=true`, `AUTH_WEBAUTHN_RP_ID` (your site's domain, for example `example.com`; keys work on it and its subdomains, and changing it later makes every key unusable), and `AUTH_WEBAUTHN_ORIGINS` (the exact origins the web app runs on, for example `https://app.example.com`; `http://localhost:4000` works for development). `AUTH_WEBAUTHN_RP_NAME` defaults to `AUTH_MFA_ISSUER`.
3. The `auth` migrations run with `rsauth::migrate`. With custom ports, also set `Ports::passkeys`.

A key is a primary factor like the authenticator app: recovery codes stay valid while either exists, `LAST_FACTOR` protects the last one of a required role, and a role in `AUTH_MFA_REQUIRED_ROLES` can enroll a key instead of an authenticator. Registering or removing a key signs out the other sessions; removing one needs a step-up and a fresh factor, renaming a step-up. Failed assertions count toward the same lockout as wrong codes. Turning `AUTH_MFA_WEBAUTHN` off again removes the routes, but accounts that hold keys still need their second step (fail closed): they finish it with the authenticator or a recovery code when they have one, and an account whose only factor is a key and that has no recovery codes is locked out until keys are turned back on. While keys are off, a stored key does not count as the factor that stays, so a required role cannot remove its authenticator (`LAST_FACTOR`).

Generate recovery codes right after the first key is registered (`mfa().generate(&principal, &assertion, &client)` with a fresh assertion, or `POST /auth/mfa/recovery-codes` with `{ "credential": ... }`) and ask the person to store them: they are the way back when the keys are lost or turned off.

| Operation | Method | Route (axum) |
| --- | --- | --- |
| Start registering a key | `mfa().register_options(&principal, passkey)`, returns `CreationOptions` (`passkey`: a sign-in passkey, see below) | `POST /auth/mfa/webauthn/register/begin` |
| Finish registering | `mfa().register(&principal, &attestation, label, passkey)`, returns `Passkey` | `POST /auth/mfa/webauthn/register/finish` (`201`) |
| Enroll a key through an enrollment challenge | `mfa().enroll_options(&challenge, &client)` and `mfa().enroll_key(&challenge, &attestation, label, &client)` | the same routes with `challenge` |
| Second step of sign-in | `mfa().sign_in_options(&challenge, &client)`, then `mfa().verify(&challenge, &assertion, &client)` | `POST /auth/mfa/webauthn/begin` and `/finish` |
| Step-up, or the fresh factor of a change | `mfa().step_up_options(&principal)`, then `mfa().step_up(&principal, &assertion, &client)` or the change with `&assertion` | `POST /auth/mfa/step-up/webauthn/begin` and `/finish`, or `credential` in the change's body |
| List, rename, remove | `mfa().passkeys(&principal)`, `mfa().rename(&principal, id, label)`, `mfa().remove_key(&principal, id, proof, &client)` | `GET /auth/mfa/webauthn`, `PATCH` and `DELETE /auth/mfa/webauthn/{id}` |

**From the browser.** The begin routes answer WebAuthn Level 3 options JSON and the finish routes read what `credential.toJSON()` returns, so no base64 handling is needed in browsers with the Level 3 helpers (use a small polyfill for older ones). `post` is your fetch helper that sends JSON with the bearer token:

```ts
import {
  authRoutes,
  passkeyBodySchema,
  signInBodySchema,
  webauthnCreationBodySchema,
  webauthnRequestBodySchema,
} from "@rsauth/contracts";

// Register a key while signed in.
const creation = webauthnCreationBodySchema.parse(await post(authRoutes.webauthnRegisterBegin, {}));
const created = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(creation.data),
});
if (!(created instanceof PublicKeyCredential)) throw new Error("No key was registered.");
const key = passkeyBodySchema.parse(
  await post(authRoutes.webauthnRegisterFinish, { credential: created.toJSON(), label: "Laptop" })
);

// The second step of a sign-in that answered `202` with `mfa_required` and `webauthn` in `factors`.
const request = webauthnRequestBodySchema.parse(await post(authRoutes.webauthnBegin, { challenge }));
const asserted = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(request.data),
});
if (!(asserted instanceof PublicKeyCredential)) throw new Error("No key answered.");
const session = signInBodySchema.parse(
  await post(authRoutes.webauthnFinish, { challenge, credential: asserted.toJSON() })
);
```

For a step-up or a change, POST to `authRoutes.webauthnStepUpBegin`, run `navigator.credentials.get` the same way, and send `{ credential }` to `authRoutes.webauthnStepUpFinish` or as the body of the change (for example `DELETE authRoutes.passkey(id)`). Each begin call opens one ceremony for 5 minutes; a newer begin of the same kind replaces it, and a finish without an open ceremony answers `INVALID_CODE`. When the options were extended with the vault's PRF inputs ("One touch for sign-in and unlock" above), send `splitCredential(credential).body` instead of `toJSON()`: a credential that carries PRF results answers `VALIDATION_ERROR`.

**Without axum.** Turn on the facade's `contracts` feature: it converts the core's options into the WebAuthn Level 3 JSON the browser expects (`WebAuthnCreationOptions::from(&options)`, `WebAuthnRequestOptions::from(&options)`, with the core's policy: `attestation: "none"`, `residentKey: "preferred"` (`"required"` for a sign-in passkey), the `credProps` extension, `userVerification: "preferred"`), and the browser's JSON back into core types with `Attestation::try_from(&credential)` and `Assertion::try_from(&credential)`. Those run the same shape checks as the axum routes (`type` is `public-key`, `id` equals `rawId`, no PRF results: `check_credential` and `check_prf`) and decode the base64url fields with their size limits, failing with `VALIDATION_ERROR` on the field. `PasskeyResponse::from(&key)` lists a key.

```rust,ignore
use rsauth::contracts::{
    PasskeyResponse, WebAuthnCreationOptions, WebAuthnRegisterRequest, WebAuthnRequestOptions,
    WebAuthnVerifyRequest,
};
use rsauth::{Assertion, Attestation};

let mfa = auth.mfa().expect("mfa on");
// Registration: answer the begin request with the options JSON.
let options = mfa.register_options(&principal, false).await?;
let json = serde_json::to_value(WebAuthnCreationOptions::from(&options))?;
// The finish request: `{ "credential": credential.toJSON(), "label": "..." }`.
let body: WebAuthnRegisterRequest = serde_json::from_slice(&request_body)?;
let response = Attestation::try_from(&body.credential)?;
let passkey = body.passkey.unwrap_or(false);
let key = mfa.register(&principal, &response, body.label.as_deref(), passkey).await?;
let listed = PasskeyResponse::from(&key);

// Second step of sign-in.
let options = mfa.sign_in_options(&challenge, &client).await?;
let json = serde_json::to_value(WebAuthnRequestOptions::from(&options))?;
let body: WebAuthnVerifyRequest = serde_json::from_slice(&request_body)?;
let assertion = Assertion::try_from(&body.credential)?;
let signed = mfa.verify(&body.challenge, &assertion, &client).await?;
```

Without the `contracts` feature, read the JSON yourself, call `rsauth::check_credential(kind, id, raw_id)` first, then `Attestation::decode` or `Assertion::decode` with the base64url text fields, and build the options JSON from `CreationOptions` and `RequestOptions` with `rsauth::base64url::encode` for the binary fields and the policy constants `CreationOptions::ATTESTATION`, `CreationOptions::CRED_PROPS`, `options.resident()`, `options.resident_key`, and `options.verification()`.

In tests, `rsauth::testing::FakeKeys` stands in for the verifier (it is what `Fakes::new().ports()` wires): `FakeKeys::attestation` and `FakeKeys::assertion` build responses for a challenge, and `RsAuthBuilder::webauthn_verifier` (feature `testing`) uses it against a real database.

### Passkey Sign-In

With `passkey` in `AUTH_METHODS`, a passkey that verifies the user signs in on its own, without a username, for a session with `methods` `{passkey}` at `aal2` (no second step) ([ADR-015](./adr/015-passkey-sign-in.md)). It needs the security keys above (`AUTH_MFA=true`, `AUTH_MFA_WEBAUTHN=true`); configuration names `AUTH_MFA_WEBAUTHN` otherwise. The `auth` migrations run with `rsauth::migrate`.

```sh
AUTH_METHODS=password,passkey
AUTH_MFA=true
AUTH_MFA_WEBAUTHN=true
```

1. **Register.** While signed in, register a key with `passkey: true` (`mfa().register_options(&principal, true)` and `mfa().register(&principal, &attestation, label, true)`, or `{ "passkey": true }` in both register bodies). The options then require a discoverable credential and user verification. The key is also a second factor for password sign-in. Keys registered without the flag stay second factors; to sign in with one, remove it and register it again with the flag.
2. **Sign in.** `passkey().begin(&client)` (`POST /auth/passkey/begin`) returns a token and request options without `allowCredentials`; pass them to `navigator.credentials.get` with `mediation: "conditional"` for autofill. `passkey().finish(&token, &assertion, &client)` (`POST /auth/passkey/finish` with `{ token, credential }`) answers like a sign-in, or `401 PASSKEY_REJECTED`. A ceremony lasts 5 minutes and is used once.

```ts
import { authRoutes, passkeyBeginBodySchema, signInBodySchema } from "@rsauth/contracts";

const begin = passkeyBeginBodySchema.parse(await post(authRoutes.passkeyBegin, {}));
const asserted = await navigator.credentials.get({
  mediation: "conditional",
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(begin.data.options),
});
if (!(asserted instanceof PublicKeyCredential)) throw new Error("No passkey answered.");
const session = signInBodySchema.parse(
  await post(authRoutes.passkeyFinish, { token: begin.data.token, credential: asserted.toJSON() })
);
```

**Without axum** (facade features `contracts` and `webauthn`): rate limit both calls with `auth.limiter().check` first, as for every public operation.

```rust,ignore
use rsauth::contracts::{PasskeyBeginResponse, PasskeyFinishRequest};
use rsauth::Assertion;

let passkey = auth.passkey().expect("passkey sign-in on");
// POST begin: answer with the token and the options JSON.
let start = passkey.begin(&client).await?;
let json = serde_json::to_value(PasskeyBeginResponse::from(&start))?;
// POST finish: `{ "token": ..., "credential": credential.toJSON() }`.
let body: PasskeyFinishRequest = serde_json::from_slice(&request_body)?;
let assertion = Assertion::try_from(&body.credential)?;
let signed = passkey.finish(&body.token, &assertion, &client).await?;
// `signed.token` is a session token like a password sign-in's.
```

Every failure answers `PASSKEY_REJECTED` (never `MFA_LOCKED`) and counts against the client IP. Only an assertion whose signature verifies but that breaks a rule (user verification, the user handle, a counter that does not rise, a changed backup eligibility) also counts toward the account's second-step lockout; a forged signature or an unknown credential does not, and the lockout never refuses a passkey that passes. Registration requires user verification from the authenticator's signed flags, but "resident key required" rests on the browser's unsigned `credProps.rk` report (a missing report passes), so a key that is not discoverable can be registered and then is never offered for sign-in; it stays a second factor. A disabled account is refused with `FORBIDDEN`, a pending one signs in pending. The vault's PRF results are refused here as everywhere: a client that adds `extensions.prf.eval` to the options must send `splitCredential(credential).body`. `auth.service().purge()` deletes expired ceremonies.

### Know the Trade-Offs

- **Enrollment-required sign-in trusts the first factor once.** For a role in `AUTH_MFA_REQUIRED_ROLES`, the first sign-in after MFA is on answers an enrollment challenge to whoever knows the password. Someone who stole the password before the owner enrolled can enroll their own authenticator first. Have those accounts enroll soon after you turn MFA on, and watch `rsauth.mfa.enrolled`.
- **First enrollment from a fresh session needs only a recent sign-in.** An account without a factor enrolls with any session that signed in within `AUTH_RECENT_SIGNIN_MINUTES`; a freshly stolen token, or script injected into the web app, can enroll. Keep the window short and the web app free of injection.
- **Anyone with a session can hold the second step locked.** Wrong step-up codes count toward the account's lockout like wrong sign-in codes, so whoever holds any session of the account (or knows its password, and so gets challenges) can keep the owner's second step locked, each lock longer than the one before. The owner cannot step up while it lasts, so an administrator's password reset (which revokes every session and challenge of the account) is the way out; the last lock then runs out.
- **Administrator reset is opt-in.** With `AUTH_MFA_ADMIN_RESET=true`, an administrator with step-up clears another account's second factors (`mfa().reset(&actor, id)`, `DELETE /admin/users/{id}/mfa` with `authRoutes.resetUserMfa(id)`, `204`): its authenticator, keys and passkeys, recovery codes, and open challenges go, every session of the account is revoked, and the server logs `rsauth.mfa.admin-reset` with both account ids. Vault slots stay. Off (the default), recovery codes are the only way back for a person who loses every factor. Confirm who is asking before a reset: afterwards the account is only as strong as its password.

### Rotate the Key

1. Move the current value to `AUTH_MFA_KEY_PREVIOUS` and set a new `AUTH_MFA_KEY`, on every instance. New secrets and recovery codes use the new key; the previous one still opens secrets and verifies recovery codes.
2. Each authenticator secret is sealed again under the new key the next time it accepts a code. Keep the previous key until every secret has been: this query counts the authenticators that still need it (replace the time with the moment of the rotation): `SELECT count(*) FROM auth.totp_factors WHERE confirmed_at IS NOT NULL AND last_step < floor(extract(epoch FROM TIMESTAMPTZ '2026-12-01 00:00:00Z') / 30)`. Unconfirmed secrets expire within a day.
3. Recovery codes are not hashed again on use: codes generated before the rotation (`SELECT count(*) FROM auth.recovery_codes WHERE used_at IS NULL AND created_at < '2026-12-01 00:00:00Z'`) stop working once the previous key is gone. Ask those people to generate new ones first.
4. Then remove `AUTH_MFA_KEY_PREVIOUS`. If it was removed too early, the affected people's codes answer `500` and the server logs `rsauth.mfa.secret-key-unknown` with their `user_id` (each stored secret names the key that sealed it); such a request does not count as a wrong code. Put the previous key back and they sign in again at once.

### Web Clients

`POST /auth/opaque/login/finish` and `POST /auth/email/verify` answer `202` with `{ status, challenge, factors, expiresAt }` while a second step is due; parse it with `mfaChallengeBodySchema` (or tell the two answers apart with `isMfaChallenge(body.data)`) and keep the challenge in memory only. For `mfa_required`, POST `{ challenge, code }` to `authRoutes.mfaVerify`; for `mfa_enrollment_required`, POST `{ challenge }` to `authRoutes.totpBegin`, show the `uri` as a QR code, then POST `{ challenge, code }` to `authRoutes.totpConfirm`. Both answer like a sign-in (`signInBodySchema`). Handle `INVALID_CODE` (a wrong code or a spent challenge: start over after the challenge expires), `MFA_LOCKED` (`retryAfterSecs`), `STEP_UP_REQUIRED`, and `MFA_ENROLLMENT_REQUIRED` (send the person to enrollment).

### Clean Up and Test

`auth.service().purge()` also deletes expired challenges, unconfirmed authenticators older than a day, and second-step failures that never locked and no longer count. With the `testing` feature, `Fakes::new()` wires an in-memory MFA store and a deterministic cipher, and `fakes.tokens` implements `MfaCrypto` with real HMAC-SHA1, so tests compute current codes from the secret `begin` returns (or use `rsauth::ports::MfaCipher` against a real database).

## 16. OPAQUE Password Authentication

Password sign-in is OPAQUE only (RFC 9807, [ADR-011](./adr/011-opaque-password-authentication.md)); there is no classic sign-in with the password in the request. The password never leaves the client: the client proves it through an oblivious PRF and a key exchange, and the server stores a record it cannot open. Sign-in, registration, and a password change each take two round trips (`start`, then `finish`), and everything else (sessions, lockouts, rate limits, roles, two-factor authentication) stays as it is.

### Set It Up

The facade's `opaque` feature is on by default. Password sign-in (the default `AUTH_METHODS`) needs one more variable:

```sh
AUTH_OPAQUE_SETUP=opaque-v1:...  # cargo run -p rsauth --example opaque-setup
```

Without it, a server with password sign-in on does not start (`build()` fails with `rsauth.opaque.setup-missing`). Administrators invite and enroll instead of choosing passwords (see below); unlock clears a lockout.

`AUTH_OPAQUE_SETUP` holds the OPRF seed, the server's private key, and the public key of fake records (128 bytes, base64url), after the name of the suite it is for and a colon: `opaque-v1:...`. A value without the suite is refused, and one of another suite stops the server at startup (`rsauth.opaque.suite-mismatch`), so a later suite never reads this one's setup. Generate it once with the example above or `rsauth::opaque::generate_setup()` (both write the prefix), or with `npx @serenity-kit/opaque create-server-setup` and `opaque-v1:` in front, keep it in the secret store, give every instance the same value, and back it up: every OPAQUE record depends on it, and replacing it outright makes every OPAQUE password fail; to replace it, see [Rotate the Setup](#rotate-the-setup). The `auth` migrations run with `rsauth::migrate`. With custom ports, also set `Ports::opaque_records`.

### Browsers

Use [`@serenity-kit/opaque`](https://github.com/serenity-kit/opaque) 1.x with its **defaults**: no custom identifiers, and the default `keyStretching` (`"memory-constrained"`: Argon2id with `t = 3`, `m = 64 MiB`, `p = 4`). These match RSAuth's suite exactly (ristretto255, 3DH, SHA-512; base64url messages), and a test opens a record the package made. Other key stretching settings or identifiers make records the server cannot open. The server never sees the password, so check it in the client (12 to 256 bytes in UTF-8, `newPasswordSchema` in `@rsauth/contracts`) before registering.

```ts
import * as opaque from "@serenity-kit/opaque";
import { authRoutes, opaqueLoginStartBodySchema } from "@rsauth/contracts";

await opaque.ready;
const post = (route: string, body: unknown) =>
  fetch(`/api${route}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

// Sign in.
const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password });
const started = opaqueLoginStartBodySchema.parse(
  await (await post(authRoutes.opaqueLoginStart, { username, credentialRequest: startLoginRequest })).json()
);
const login = opaque.client.finishLogin({
  clientLoginState,
  loginResponse: started.data.credentialResponse,
  password,
});
if (!login) throw new Error("Invalid username or password."); // wrong password: stop here
const response = await post(authRoutes.opaqueLoginFinish, {
  login: started.data.login,
  credentialFinalization: login.finishLoginRequest,
});
// 200: signInBodySchema; 202: a second step (mfaChallengeBodySchema, step 15).
```

`finishLogin` returns `undefined` for a wrong password, and for an unknown username (the server answers those with a fake record). The start already counted as a failed attempt, so a client that stops there loses nothing; the account locks after `AUTH_LOCKOUT_THRESHOLD` starts that are not proven, as with wrong passwords. A finish answers `401 INVALID_CREDENTIALS` for a wrong finalization or a `login` token that expired (after about a minute) or was used.

Registration is the same shape: `opaque.client.startRegistration({ password })`, `POST authRoutes.opaqueRegisterStart` with `{ username, registrationRequest }`, `opaque.client.finishRegistration({ clientRegistrationState, registrationResponse, password })`, then `POST authRoutes.opaqueRegisterFinish` with `{ registration, displayName, setupToken?, registrationRecord }` (`201`, a session; the first account needs the setup token, later ones open registration). A taken username shows at the finish (`409 USERNAME_TAKEN`).

A password change runs a login and a registration at once: `POST authRoutes.opaquePasswordStart` with `{ credentialRequest, registrationRequest }` (from `startLogin` with the current password and `startRegistration` with the new one), then `finishLogin` and `finishRegistration` on the answer's `credentialResponse` and `registrationResponse`, then `POST authRoutes.opaquePasswordFinish` with `{ change, credentialFinalization, registrationRecord }` (`204`; the other sessions end). A wrong current password fails as `400 VALIDATION_ERROR` on `current` and counts toward the lockout; an account without an OPAQUE record (an invited account that has not enrolled) fails at the start with the same error, before anything counts; with a second factor, the change needs a recent step-up (`STEP_UP_REQUIRED`).

`exportKey` from `finishLogin` and `finishRegistration` is a 64-byte key that only this password and this server's record give back. It can unlock the vault ([Unlock With the Sign-In Password](#unlock-with-the-sign-in-password)); never send it to the server. After a password change, rewrap the vault's password slot with the new one right away.

### Invitations and Password Resets

The server never sees an OPAQUE password, so administrators do not choose one. `POST authRoutes.inviteUser` with `{ username, displayName, role }` creates an account without a credential (`201`), and `POST authRoutes.enrollUser(id)` resets an account (`200`): it deletes the account's OPAQUE record and any earlier enrollment in one transaction, unlocks the account, and ends its sessions and open challenges. Both need the administrator role (and a recent step-up while `AUTH_MFA` is on) and answer `enrollmentBodySchema`: `{ user, enrollment, expiresAt }`. `enrollment` is a single-use 256-bit token, stored only as its hash, valid for `AUTH_OPAQUE_ENROLL_HOURS` (default 72); a new one replaces the old one. This is the only way an administrator sets a password.

Show the token once, as a link the administrator hands over on a channel they trust, with the token in the fragment so it never reaches a server log or a `Referer` header: `https://app.example/enroll#<enrollment>`. Do not store it, log it, or put it in a query string. The enrollment page reads `location.hash`, clears it with `history.replaceState`, and registers the person's password:

```ts
import { authRoutes, opaqueEnrollStartBodySchema } from "@rsauth/contracts";

const enrollment = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({ password });
const started = opaqueEnrollStartBodySchema.parse(
  await (await post(authRoutes.opaqueEnrollStart, { enrollment, registrationRequest })).json()
);
// started.data.username: show it, so the person knows which account they set a password for.
const { registrationRecord } = opaque.client.finishRegistration({
  clientRegistrationState,
  registrationResponse: started.data.registrationResponse,
  password,
});
await post(authRoutes.opaqueEnrollFinish, { registration: started.data.registration, registrationRecord });
// 204: the password is set; sign in with OPAQUE as above.
```

An unknown, expired, spent, or replaced token answers `400 VALIDATION_ERROR` on `enrollment`; the token is spent only by the finish, atomically, so a page reload before the finish still works. Both routes are rate limited like registration.

### Rust Clients and Calls Without axum

Rust clients (native apps, tools, tests) use `rsauth::opaque::{Registration, Login}`, the same suite on the same wire format (feature `opaque`):

```rust,ignore
use rsauth::base64url::{decode, encode};
use rsauth::opaque::{ClientError, Login};

let (login, request) = Login::start(password)?;
// POST /auth/opaque/login/start { username, credentialRequest: encode(&request) }
let finished = match login.finish(password, &decode(&credential_response).ok_or("base64url")?) {
    Ok(finished) => finished,
    Err(ClientError::Rejected) => return Err("Invalid username or password.".into()),
    Err(error) => return Err(error.into()),
};
// POST /auth/opaque/login/finish { login, credentialFinalization: encode(&finished.finalization) }
```

On the server without axum, `auth.opaque()` is `Some` while password sign-in is on; `rsauth::contracts::opaque::decode(field, value)` reads a message with the field's name in its error, and the `From` conversions build the answers:

```rust,ignore
let opaque = auth.opaque().expect("password sign-in on");
auth.limiter().check(client.ip())?;
let step = opaque.login_start(&body.username, &decode("credentialRequest", &body.credential_request)?, &client).await?;
// answer { "data": OpaqueLoginStartResponse::from(&step) }
let signed = opaque.login_finish(&body.login, &decode("credentialFinalization", &body.credential_finalization)?, &client).await?;
// signed.outcome: SignIn::Session, or a second step while AUTH_MFA is on (step 15);
// signed.rekey: answer it as `rekey` while the record uses the previous setup
```

The core has no rate limit on `register_start` and `enroll_start` (they prove nothing, so no failure counts): call `auth.limiter().check(client.ip())?` (or your own limit) before them, as before `login_start`. Administrators call `auth.admin().invite(&actor, Invitee::new(username, display_name, role)?)` and `auth.admin().enroll(&actor, id)`; answer the `Enrollment` they return as `EnrollmentResponse` (`user`, `enrollment` from `token.expose()`, `expiresAt`), and never log it.

`auth.service().purge()` also deletes expired OPAQUE states and expired enrollments; run it on a schedule as for sessions. With the `testing` feature, `Fakes::new().ports()` wires `FakeOpaque`, a transparent stand-in (`FakeOpaque::request()`, `upload(password)`, `finalization(password)`); set `ports.opaque` to `rsauth::opaque::Server::new()` to run the real protocol in tests.

### Rotate the Setup

One previous setup can stay readable while records move to a new one ([ADR-017](./adr/017-opaque-setup-rotation.md)). Each record keeps the public key of the setup it was made under: a record under the current setup gets the current setup's answer, one under `AUTH_OPAQUE_SETUP_PREVIOUS` gets the previous setup's answer, and an unknown username or a record under any other setup gets the fake record of the current setup. The answers look alike either way.

1. Generate a new setup (`cargo run -p rsauth --example opaque-setup`).
2. On every instance at once, move the current value of `AUTH_OPAQUE_SETUP` to `AUTH_OPAQUE_SETUP_PREVIOUS` and set the new one as `AUTH_OPAQUE_SETUP`. The server refuses to start while the previous setup is unreadable, names another suite, equals the current one, or is set while password sign-in is off.
3. Watch `GET authRoutes.opaqueRecords` (`auth.admin().opaque_records(&actor)`, administrators, a recent step-up while `AUTH_MFA` is on): `{ current, previous }` counts the records under each setup (`previous` is absent without a previous setup). `previous` falls as people sign in.
4. Remove `AUTH_OPAQUE_SETUP_PREVIOUS` once `previous` reaches `0`, or when the remaining accounts may recover their passwords. Their records then get the fake answer (logged as `rsauth.opaque.setup-changed`) and need a recovery by email or an administrator's enrollment.

After a rotation after a suspected leak of the setup, keep step 3 short: until a record moves, a holder of the old setup and of the record table can still attack it offline.

A sign-in whose record uses the previous setup answers as usual, plus a `rekey` token (`signInBodySchema` and `mfaChallengeBodySchema` both carry it as `data.rekey`; with a second step it is the same token, usable once the step finishes). The client then registers the same password again, with the new session, before it forgets the password. Nothing counts toward the lockout (the sign-in proved the password), and the other sessions stay. The token is single use, belongs to that sign-in's account and session (or a later one of the same account), and expires after `AUTH_RECENT_SIGNIN_MINUTES`:

```ts
import { authRoutes, opaqueRegisterStartBodySchema } from "@rsauth/contracts";

// `signedIn` is the parsed sign-in body; `session` its token; `password` still in memory.
if (signedIn.data.rekey) {
  const authorized = (route: string, body: unknown) =>
    fetch(`/api${route}`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${session}` },
      body: JSON.stringify(body),
    });
  const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({ password });
  const started = opaqueRegisterStartBodySchema.parse(
    await (await authorized(authRoutes.opaqueRekeyStart, { rekey: signedIn.data.rekey, registrationRequest })).json()
  );
  const { registrationRecord, exportKey } = opaque.client.finishRegistration({
    clientRegistrationState,
    registrationResponse: started.data.registrationResponse,
    password,
  });
  await authorized(authRoutes.opaqueRekeyFinish, { registration: started.data.registration, registrationRecord });
  // 204: the record uses the current setup. Rewrap a vault password slot with `exportKey` now.
}
```

Rust clients read `SignInResponse::rekey` (or `MfaChallengeResponse::rekey`) and run `rsauth::opaque::Registration::start(password)` and `finish` the same way; the new record's `Registered::export_key` replaces the old export key. The export key changes with the setup, so a vault password slot must be rewrapped in the same step ([Unlock With the Sign-In Password](#unlock-with-the-sign-in-password)); without it, the slot reads `stale: true`. A client that ignores `rekey` keeps working until the previous setup goes.

A start fails with `400 VALIDATION_ERROR` on `rekey` for an unknown, expired, or spent token, one from another account or an older session, or a record already on the current setup; a finish fails the same way when the record changed meanwhile (a password change, an enrollment). A password change of a record under the previous setup works too and puts the new record under the current setup. Without axum, call `auth.opaque().rekey_start(&principal, &rekey, &request)` and `rekey_finish(&principal, &registration, &record)` behind your session check, and answer `OpaqueSignIn::rekey` (`token.expose()`) beside the sign-in.

## 17. Upgrade

1. Bump the `rev` or `tag` of `rsauth` in `Cargo.toml` and of `@rsauth/contracts` in `package.json` together, in one commit.
2. Read the "Upgrade Notes" of every release in between in [CHANGELOG.md](../CHANGELOG.md), which also spells out deploy and rollback; before `1.0`, a minor release may break and lists the exact steps.
3. Run the migrate step: new auth migrations apply automatically. Until after 1.0.0 there is no backward compatibility: a release may squash or change migrations, and its upgrade notes say when the `auth` schema must be recreated.
4. Run the full test suite, including the database tests.

## Checklist

- [ ] `rsauth` from git, pinned by `rev` or `tag`, with only the needed features (`axum` only for axum applications); one copy of `sqlx` (and of `axum` and `utoipa`) in `cargo tree -d`.
- [ ] Migrate step runs `rsauth::migrate` before the application's migrations, in deployments and in database tests.
- [ ] Application tables reference `auth.users (id)` and never read or write other `auth` tables.
- [ ] `AUTH_*` variables documented; `AUTH_METHODS` lists only the sign-in methods the deployment uses; `AUTH_SETUP_TOKEN` set when several instances run; proxies listed in `AUTH_TRUSTED_PROXIES`.
- [ ] With Microsoft or OpenID Connect sign-in: a C compiler in the build image (aws-lc-rs); one rustls provider installed at startup if the application builds rustls configurations without `builder_with_provider`.
- [ ] The reverse proxy offers `X25519MLKEM768` (Caddy 2.10 or later, nginx with OpenSSL 3.5 or later); the Postgres connection uses `tls-rustls-aws-lc-rs` where TLS is on.
- [ ] With Microsoft sign-in: a single-tenant registration with v2 access tokens and the API scope; "Assignment required" or `AUTH_MICROSOFT_NEW_ACCOUNTS=pending` decides who gets in; outbound HTTPS to the sign-in host; the web app handles `pending` and `ACCOUNT_PENDING`.
- [ ] With email sign-in: a `Mailer` that sends real mail (never the example's `LogMailer`, never `AUTH_SMTP_LOG` outside development), either the `smtp` feature with `AUTH_SMTP_URL` over TLS or STARTTLS, `AUTH_SMTP_FROM`, and `AUTH_SMTP_CHECK=true`, or your own; a random `AUTH_EMAIL_SECRET` from the secret store, the same on every instance; the web app handles `REAUTH_REQUIRED` on address changes; `AUTH_EMAIL_LINK_URL` pointing at a page that redeems the token only when a button is pressed, with `Referrer-Policy: no-referrer`; the sign-in screen says the same thing for every address.
- [ ] With password recovery (`AUTH_PASSWORD_RECOVERY_URL`): OPAQUE on, a recovery page that reads the token from the fragment, removes it from the address bar, and registers the new password with the enrollment; a way back for vault users (a recovery key or another slot).
- [ ] With OpenID Connect sign-in: a public client with PKCE `S256` and an asymmetric ID token algorithm; `AUTH_OIDC_ISSUER` exactly as the provider states it; outbound HTTPS to the provider; the web app checks `state`, sends the nonce with the ID token, and handles `pending` and `ACCOUNT_PENDING`.
- [ ] With the key vault (`AUTH_VAULT=true`): clients use `rsauth::vault` (feature `vault`), remember the highest epoch seen per account and call `Keys::current`, and urge two slots of different kinds; the application's server refuses plaintext and other key ids while `auth.vault().status` is `Some`; `VAULT_CONFLICT`, `PROOF_INVALID`, and `REAUTH_REQUIRED` are handled; removing a slot is not treated as revoking it (rotate instead).
- [ ] With two-factor authentication (`AUTH_MFA=true`): a random `AUTH_MFA_KEY` from the secret store, the same on every instance and backed up; sign-in code handles the `SignIn` outcome (or the `202` answer); the web app handles `MFA_LOCKED`, `STEP_UP_REQUIRED`, and `LAST_FACTOR`, and urges people to keep their recovery codes.
- [ ] With password sign-in (OPAQUE only): the facade's `opaque` feature (default); `AUTH_OPAQUE_SETUP` from the secret store, the same on every instance and backed up; browsers on `@serenity-kit/opaque` with its default key stretching and no custom identifiers; the client checks the password policy (`newPasswordSchema`); invitation and reset links carry the enrollment token in the fragment and are never logged; without axum, `register_start` and `enroll_start` run behind a rate limit. Clients act on `rekey` after a sign-in (register the same password again and rewrap a vault password slot), so a setup rotation moves records without lockouts.
- [ ] With security keys (`AUTH_MFA_WEBAUTHN=true`): the facade's `webauthn` feature; `AUTH_WEBAUTHN_RP_ID` set to the domain you will keep and `AUTH_WEBAUTHN_ORIGINS` to the web app's exact origins; the web app offers `webauthn` when the challenge lists it and sends `credential.toJSON()` back.
- [ ] Without axum: every protected request goes through `bearer` and `verify`; the public operations run `auth.limiter().check` first; the client address comes from `client_ip` with the connection's own peer address; errors answer with `status()`, `public_message()`, `code()`, and the `WWW-Authenticate` and `Retry-After` headers.
- [ ] With axum: `auth.router()` merged into the API router and its OpenAPI document; `auth.guard()` in front of every other protected route; served with `into_make_service_with_connect_info`.
- [ ] One adapter module maps `AuthError` and the caller (`Principal` or `AuthUser`) into the application's own types.
- [ ] Expired sessions and stale failure records purged periodically (`auth.service().purge()`).
- [ ] `argon2` and `blake2` compiled with `opt-level = 3` in the application's `[profile.dev]` (step 9).
- [ ] Web app installs `@rsauth/contracts` at the same ref, compiles its sources, and parses responses with its schemas.

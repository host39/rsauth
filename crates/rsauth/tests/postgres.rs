//! End to end through the facade on a real Postgres: migrate, the startup schema check, and the
//! auth routes plus a guarded application route over HTTP (`tower` oneshot), with the real
//! OPAQUE protocol (the facade's Rust client plays the browser) and random tokens.
//!
//! `#[sqlx::test]` gives each test a throwaway database on the server that `DATABASE_URL` points
//! at. The tests are ignored by default; `make test-db` runs them.

#![cfg(all(feature = "axum", feature = "opaque", feature = "postgres"))]

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rsauth::base64url::{decode, encode};
use rsauth::opaque::{ClientError, Login, Registration, generate_setup};
use rsauth::{AuthConfig, AuthUser, BuildError, Role, RsAuth};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use utoipa_axum::router::OpenApiRouter;

const SETUP: &str = "a-long-enough-setup-token";
const PASSWORD: &str = "correct horse battery staple";

fn config() -> AuthConfig {
    AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .lockout_threshold(2)
        .build()
        .expect("valid config")
}

#[derive(Clone)]
struct AppState {
    label: &'static str,
}

/// The documented integration: auth routes and a guarded application route under `/api`.
fn app(auth: &RsAuth) -> Router {
    let widgets = OpenApiRouter::<AppState>::new()
        .route(
            "/widgets",
            axum::routing::get(|State(app): State<AppState>, user: AuthUser| async move {
                format!("{} of {} ({})", app.label, user.username, user.role)
            }),
        )
        .layer(auth.guard());
    let admin_only = OpenApiRouter::<AppState>::new()
        .route("/reports", axum::routing::get(|| async { "reports" }))
        .layer(auth.guard().require(Role::Administrator));
    let (router, _) = OpenApiRouter::<AppState>::new()
        .nest("/api", auth.router().merge(widgets).merge(admin_only))
        .split_for_parts();
    router.with_state(AppState { label: "widgets" })
}

async fn send(
    router: &Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .extension(ConnectInfo(SocketAddr::from(([198, 51, 100, 4], 40_000))))
        .header("user-agent", "example-agent/1.0");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = match body {
        Some(body) => request
            .header("content-type", "application/json")
            .body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    }
    .expect("valid request");
    let response = router.clone().oneshot(request).await.expect("infallible");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, body)
}

/// The bytes of the base64url field `key` of an answer's `data`.
fn data(body: &Value, key: &str) -> Vec<u8> {
    decode(body["data"][key].as_str().expect(key)).expect(key)
}

/// Registers `username` with [`PASSWORD`] over OPAQUE (two round trips); the finish's answer.
async fn register(router: &Router, username: &str, setup: Option<&str>) -> (StatusCode, Value) {
    let (registration, request) = Registration::start(PASSWORD).expect("starts");
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/opaque/register/start",
        None,
        Some(json!({ "username": username, "registrationRequest": encode(&request) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let registered = registration
        .finish(PASSWORD, &data(&body, "registrationResponse"))
        .expect("finishes");
    send(
        router,
        "POST",
        "/api/auth/opaque/register/finish",
        None,
        Some(json!({
            "registration": body["data"]["registration"],
            "displayName": username,
            "setupToken": setup,
            "registrationRecord": encode(&registered.upload),
        })),
    )
    .await
}

/// Signs in over OPAQUE: the start's answer when it fails, `None` when the client finds the
/// password wrong (it then sends nothing, as a browser would), or the finish's answer.
async fn login(router: &Router, username: &str, password: &str) -> Option<(StatusCode, Value)> {
    let (client, request) = Login::start(password).expect("starts");
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/opaque/login/start",
        None,
        Some(json!({ "username": username, "credentialRequest": encode(&request) })),
    )
    .await;
    if status != StatusCode::OK {
        return Some((status, body));
    }
    match client.finish(password, &data(&body, "credentialResponse")) {
        Ok(logged) => Some(
            send(
                router,
                "POST",
                "/api/auth/opaque/login/finish",
                None,
                Some(json!({
                    "login": body["data"]["login"],
                    "credentialFinalization": encode(&logged.finalization),
                })),
            )
            .await,
        ),
        Err(ClientError::Rejected) => None,
        Err(error) => panic!("client failed: {error}"),
    }
}

/// The session token of a sign-in with `password` that must succeed without a second step.
async fn token(router: &Router, username: &str, password: &str) -> String {
    let (status, body) = login(router, username, password)
        .await
        .expect("the right password");
    assert_eq!(status, StatusCode::OK, "{body}");
    body["data"]["token"].as_str().expect("token").to_owned()
}

/// Sets `password` with an administrator's enrollment (two round trips); the finish's answer.
async fn enroll(router: &Router, enrollment: &Value, password: &str) -> (StatusCode, Value) {
    let (client, request) = Registration::start(password).expect("starts");
    let (status, body) = send(
        router,
        "POST",
        "/api/auth/opaque/enroll/start",
        None,
        Some(json!({ "enrollment": enrollment, "registrationRequest": encode(&request) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let registered = client
        .finish(password, &data(&body, "registrationResponse"))
        .expect("finishes");
    send(
        router,
        "POST",
        "/api/auth/opaque/enroll/finish",
        None,
        Some(json!({
            "registration": body["data"]["registration"],
            "registrationRecord": encode(&registered.upload),
        })),
    )
    .await
}

/// An account the administrator `admin` invites and that enrolls [`PASSWORD`]; its id.
async fn create(router: &Router, admin: &str, username: &str) -> String {
    let (status, body) = send(
        router,
        "POST",
        "/api/admin/users/invite",
        Some(admin),
        Some(json!({ "username": username, "displayName": username, "role": "user" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, finished) = enroll(router, &body["data"]["enrollment"], PASSWORD).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{finished}");
    body["data"]["user"]["id"].as_str().expect("id").to_owned()
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres: run make test-db"]
async fn serves_the_auth_routes_on_postgres(pool: PgPool) {
    let before = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect_err("not migrated yet");
    assert!(
        matches!(before, BuildError::SchemaOutdated { ref pending } if !pending.is_empty()),
        "{before:?}"
    );
    assert_eq!(
        before.to_string(),
        "Auth schema is out of date: run migrations"
    );

    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let router = app(&auth);

    let (status, body) = send(&router, "GET", "/api/auth/setup", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["needsSetup"], true);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["data"]["user"]["role"], "administrator");
    let root = body["data"]["token"].as_str().expect("token").to_owned();
    assert_eq!(root.len(), 43);

    // The token is stored as a hash only, and the session records the client.
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM auth.sessions")
        .fetch_all(&pool)
        .await
        .expect("sessions");
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0], root.as_bytes());
    let (status, body) = send(&router, "GET", "/api/auth/sessions", Some(&root), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"][0]["ip"], "198.51.100.4");
    assert_eq!(body["items"][0]["userAgent"], "example-agent/1.0");
    assert_eq!(body["items"][0]["current"], true);

    let (status, body) = send(&router, "GET", "/api/widgets", Some(&root), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!("widgets of root (administrator)"));
    let (status, _) = send(&router, "GET", "/api/reports", Some(&root), None).await;
    assert_eq!(status, StatusCode::OK);

    // An administrator invites a user, who enrolls a password, signs in, and is kept out of
    // admin-only routes.
    let alice_id = create(&router, &root, "alice").await;
    let alice = token(&router, "Alice", PASSWORD).await;
    let (status, body) = send(&router, "GET", "/api/widgets", Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!("widgets of alice (user)"));
    let (status, body) = send(&router, "GET", "/api/reports", Some(&alice), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "FORBIDDEN");
    let (status, _) = send(&router, "GET", "/api/admin/users", Some(&alice), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Two wrong passwords lock the account, persisted in auth.users: the client finds them
    // wrong, and each start counted as a failure.
    for _ in 0..2 {
        assert!(login(&router, "alice", "a wrong password").await.is_none());
    }
    let (status, body) = login(&router, "alice", PASSWORD).await.expect("refused");
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["code"], "ACCOUNT_LOCKED");
    let (status, body) = send(
        &router,
        "GET",
        &format!("/api/admin/users/{alice_id}"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"]["lockedUntil"].is_string(), "{body}");
    let (status, _) = send(
        &router,
        "POST",
        &format!("/api/admin/users/{alice_id}/unlock"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    token(&router, "alice", PASSWORD).await;

    // Logging out revokes the session at once; deleting the account removes its rows.
    let (status, _) = send(&router, "POST", "/api/auth/logout", Some(&alice), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(&router, "GET", "/api/widgets", Some(&alice), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(
        &router,
        "DELETE",
        &format!("/api/admin/users/{alice_id}"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM auth.users) + (SELECT count(*) FROM auth.sessions)",
    )
    .fetch_one(&pool)
    .await
    .expect("counted");
    // root and root's one session.
    assert_eq!(left, 2);
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres: run make test-db"]
async fn refuses_a_newer_schema_unless_allowed(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    sqlx::query(
        "INSERT INTO auth._sqlx_migrations \
         (version, description, success, checksum, execution_time) \
         VALUES (99990101000000, 'from a newer release', true, '\\x00', 0)",
    )
    .execute(&pool)
    .await
    .expect("recorded a newer migration");
    // The documented startup order of an older version: its migrate step runs first and must
    // not fail, so that `build()` gets to decide.
    rsauth::migrate(&pool)
        .await
        .expect("an older version migrates a newer schema");

    let error = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect_err("newer schema");
    assert!(
        matches!(error, BuildError::SchemaNewer { ref unknown } if unknown == &[99_990_101_000_000]),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "Auth schema is newer than this version of rsauth"
    );
    RsAuth::builder()
        .pool(pool)
        .config(config())
        .allow_newer_schema(true)
        .build()
        .await
        .expect("allowed");
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres: run make test-db"]
async fn refuses_a_changed_migration(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    sqlx::query("UPDATE auth._sqlx_migrations SET checksum = '\\x01'")
        .execute(&pool)
        .await
        .expect("changed checksums");
    let error = RsAuth::builder()
        .pool(pool)
        .config(config())
        .allow_newer_schema(true)
        .build()
        .await
        .expect_err("changed schema");
    assert!(
        matches!(error, BuildError::SchemaChanged { .. }),
        "{error:?}"
    );
}

#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres: run make test-db"]
async fn deleting_a_referenced_account_answers_409(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    sqlx::raw_sql("CREATE TABLE notes (author_id uuid NOT NULL REFERENCES auth.users (id))")
        .execute(&pool)
        .await
        .expect("created the application table");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (_, body) = register(&router, "root", Some(SETUP)).await;
    let root = body["data"]["token"].as_str().expect("token").to_owned();
    let id = create(&router, &root, "author").await;
    sqlx::query("INSERT INTO notes (author_id) VALUES ($1::uuid)")
        .bind(&id)
        .execute(&pool)
        .await
        .expect("inserted");

    let uri = format!("/api/admin/users/{id}");
    let (status, body) = send(&router, "DELETE", &uri, Some(&root), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "USER_IN_USE");
    let (status, _) = send(&router, "GET", &uri, Some(&root), None).await;
    assert_eq!(status, StatusCode::OK, "the account is still there");
}

/// Security keys over HTTP on Postgres: registration, the key as the second step of sign-in,
/// and removal with a fresh assertion, through the facade's Postgres key storage. The verifier
/// is `FakeKeys` (`RsAuthBuilder::webauthn_verifier`), so no authenticator is needed.
#[cfg(feature = "testing")]
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres: run make test-db"]
async fn serves_security_keys_on_postgres(pool: PgPool) {
    use std::sync::Arc;

    use rsauth::testing::FakeKeys;
    use rsauth::{MfaConfig, WebAuthnConfig};

    /// base64url without padding, as browsers write binary fields.
    fn encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let triple = chunk.iter().enumerate().fold(0u32, |acc, (index, byte)| {
                acc | (u32::from(*byte) << (16 - 8 * index))
            });
            for index in 0..=chunk.len() {
                let sextet = (triple >> (18 - 6 * index)) & 0x3f;
                out.push(char::from(
                    ALPHABET[usize::try_from(sextet).expect("small")],
                ));
            }
        }
        out
    }

    fn decode(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
        for symbol in text.bytes() {
            let value = ALPHABET
                .iter()
                .position(|candidate| *candidate == symbol)
                .expect("base64url");
            bits = (bits << 6) | u32::try_from(value).expect("small");
            count += 6;
            if count >= 8 {
                count -= 8;
                bytes.push(u8::try_from((bits >> count) & 0xff).expect("byte"));
            }
        }
        bytes
    }

    let challenge = |options: &Value| decode(options["data"]["challenge"].as_str().expect("set"));
    let assertion = |options: &Value, count: u32| {
        let made = FakeKeys::assertion(b"key-1", b"public-1", &challenge(options), count);
        json!({
            "id": encode(&made.credential_id),
            "rawId": encode(&made.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": encode(&made.client_data),
                "authenticatorData": encode(&made.authenticator_data),
                "signature": encode(&made.signature),
            },
        })
    };

    rsauth::migrate(&pool).await.expect("migrated");
    let relying_party =
        WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
            .build()
            .expect("valid relying party");
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .webauthn(relying_party)
                .build()
                .expect("valid"),
        )
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config)
        .webauthn_verifier(Arc::new(FakeKeys))
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = body["data"]["token"].as_str().expect("token").to_owned();
    let (status, options) = send(
        &router,
        "POST",
        "/api/auth/mfa/webauthn/register/begin",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let made = FakeKeys::attestation(b"key-1", b"public-1", &challenge(&options));
    let credential = json!({
        "id": encode(&made.credential_id),
        "rawId": encode(&made.credential_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": encode(&made.client_data),
            "attestationObject": encode(&made.attestation_object),
            "transports": ["usb"],
        },
        "clientExtensionResults": { "credProps": { "rk": false } },
    });
    let (status, key) = send(
        &router,
        "POST",
        "/api/auth/mfa/webauthn/register/finish",
        Some(&token),
        Some(json!({ "credential": credential })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    assert_eq!(key["data"]["label"], "Security key");
    assert_eq!(key["data"]["discoverable"], false);

    let (status, step) = login(&router, "root", PASSWORD)
        .await
        .expect("the right password");
    assert_eq!(status, StatusCode::ACCEPTED, "{step}");
    let factors = step["data"]["factors"].as_array().expect("factors").clone();
    assert!(factors.contains(&json!("webauthn")), "{factors:?}");
    let step = step["data"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let (status, options) = send(
        &router,
        "POST",
        "/api/auth/mfa/webauthn/begin",
        None,
        Some(json!({ "challenge": step })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    // An authenticator without a counter answers zero, which passes while the stored one is zero.
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/mfa/webauthn/finish",
        None,
        Some(json!({ "challenge": step, "credential": assertion(&options, 0) })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "a zero counter is allowed: {body}");
    let signed = body["data"]["token"].as_str().expect("token").to_owned();

    let (status, options) = send(
        &router,
        "POST",
        "/api/auth/mfa/step-up/webauthn/begin",
        Some(&signed),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let path = format!(
        "/api/auth/mfa/webauthn/{}",
        key["data"]["id"].as_str().expect("id")
    );
    let (status, body) = send(
        &router,
        "DELETE",
        &path,
        Some(&signed),
        Some(json!({ "credential": assertion(&options, 5) })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, list) = send(
        &router,
        "GET",
        "/api/auth/mfa/webauthn",
        Some(&signed),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 0);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.webauthn_challenges")
        .fetch_one(&pool)
        .await
        .expect("counted");
    assert_eq!(left, 0, "every ceremony was single use");
}

/// OPAQUE over HTTP on Postgres with the real protocol: the facade's Rust client registers,
/// signs in, fails with a wrong password, changes the password, and enrolls an invited and then
/// reset account through the routes, as a browser with `@serenity-kit/opaque` would.
#[sqlx::test(migrations = false)]
#[ignore = "requires Postgres: run make test-db"]
async fn serves_opaque_on_postgres(pool: PgPool) {
    rsauth::migrate(&pool).await.expect("migrated");
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let router = app(&auth);
    let (status, body) = register(&router, "root", Some(SETUP)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["data"]["user"]["role"], "administrator");

    let root = token(&router, "root", PASSWORD).await;
    let (status, body) = send(&router, "GET", "/api/widgets", Some(&root), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(login(&router, "root", "a wrong password").await.is_none());

    // Change the password: prove the current one and register the new one in one exchange.
    let new = "another long passphrase";
    let (current, credential_request) = Login::start(PASSWORD).expect("starts");
    let (next, registration_request) = Registration::start(new).expect("starts");
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/opaque/password/start",
        Some(&root),
        Some(json!({
            "credentialRequest": encode(&credential_request),
            "registrationRequest": encode(&registration_request),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let proven = current
        .finish(PASSWORD, &data(&body, "credentialResponse"))
        .expect("the current password");
    let record = next
        .finish(new, &data(&body, "registrationResponse"))
        .expect("finishes");
    let (status, body) = send(
        &router,
        "POST",
        "/api/auth/opaque/password/finish",
        Some(&root),
        Some(json!({
            "change": body["data"]["change"],
            "credentialFinalization": encode(&proven.finalization),
            "registrationRecord": encode(&record.upload),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(login(&router, "root", PASSWORD).await.is_none());
    let root = token(&router, "root", new).await;

    // An administrator invites an account, and the person enrolls with the real client.
    let bob_id = create(&router, &root, "bob").await;
    assert!(
        signs_in(&router, "bob", PASSWORD).await,
        "the enrolled password opens the record"
    );
    // A reset hands out a new enrollment and the old password stops working.
    let (status, body) = send(
        &router,
        "POST",
        &format!("/api/admin/users/{bob_id}/enroll"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!signs_in(&router, "bob", PASSWORD).await);
    let (status, body) = enroll(&router, &body["data"]["enrollment"], new).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(signs_in(&router, "bob", new).await);

    // There is no classic sign-in.
    let (status, _) = send(
        &router,
        "POST",
        "/api/auth/login",
        None,
        Some(json!({ "username": "root", "password": new })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Whether `username` signs in with `password`.
async fn signs_in(router: &Router, username: &str, password: &str) -> bool {
    login(router, username, password)
        .await
        .is_some_and(|(status, _)| status == StatusCode::OK)
}

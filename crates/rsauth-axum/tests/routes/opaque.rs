//! OPAQUE routes (ADR-011) over the transparent `FakeOpaque`: mounted only with the protocol,
//! registration and sign-in in two round trips, malformed messages, the classic routes refusing
//! while only OPAQUE runs, password changes, the move of a classic account under `both` with the
//! hint of the classic sign-in, administrators' invitations and resets to an enrollment, and no
//! route that works under `opaque` taking or logging a password.

use axum::http::StatusCode;
use rsauth_core::testing::FakeOpaque;
use rsauth_core::values::base64;
use rsauth_core::{AuthConfig, AuthMethod, EmailConfig, PasswordProtocol};
use serde_json::{Value, json};

use crate::support::{App, Capture, PASSWORD, SETUP, WRONG, get, patch, post};

const NEW_PASSWORD: &str = "another long passphrase";
const EMAIL_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

async fn app(protocol: PasswordProtocol) -> App {
    App::with(
        AuthConfig::builder()
            .password_protocol(protocol)
            .opaque_setup(base64::encode(&[5; 128])),
    )
    .await
}

fn request() -> String {
    base64::encode(&FakeOpaque::request())
}

fn upload(password: &str) -> String {
    base64::encode(&FakeOpaque::upload(password))
}

fn finalization(password: &str) -> String {
    base64::encode(&FakeOpaque::finalization(password))
}

/// Registers `username` with OPAQUE (the setup token makes the first one the administrator)
/// and returns the session token.
async fn register(app: &App, username: &str, password: &str) -> String {
    let start = app
        .send(post("/auth/opaque/register/start").json(json!({
            "username": username,
            "registrationRequest": request(),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    assert!(start.body["data"]["registrationResponse"].is_string());
    assert!(start.body["data"]["expiresAt"].is_string());
    let finish = app
        .send(post("/auth/opaque/register/finish").json(json!({
            "registration": start.body["data"]["registration"],
            "displayName": username,
            "setupToken": SETUP,
            "registrationRecord": upload(password),
        })))
        .await;
    assert_eq!(finish.status, StatusCode::CREATED, "{}", finish.body);
    finish.token()
}

/// Runs both round trips of a sign-in and returns the finish's reply.
async fn login(app: &App, username: &str, password: &str) -> crate::support::Reply {
    let start = app
        .send(post("/auth/opaque/login/start").json(json!({
            "username": username,
            "credentialRequest": request(),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    assert!(start.body["data"]["credentialResponse"].is_string());
    app.send(post("/auth/opaque/login/finish").json(json!({
        "login": start.body["data"]["login"],
        "credentialFinalization": finalization(password),
    })))
    .await
}

fn unmounted(status: StatusCode, route: &str) {
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED,
        "{route} answered {status}"
    );
}

#[tokio::test]
async fn the_classic_protocol_mounts_no_opaque_route() {
    let app = App::start().await;
    for route in [
        "/auth/opaque/login/start",
        "/auth/opaque/login/finish",
        "/auth/opaque/register/start",
        "/auth/opaque/register/finish",
        "/auth/opaque/password/start",
        "/auth/opaque/password/finish",
        "/auth/opaque/upgrade/start",
        "/auth/opaque/upgrade/finish",
        "/auth/opaque/enroll/start",
        "/auth/opaque/enroll/finish",
    ] {
        let reply = app.send(post(route).json(json!({}))).await;
        unmounted(reply.status, route);
    }
    let token = app.root().await;
    let id = app.create(&token, "bob", "user").await;
    for route in [
        "/admin/users/invite".to_owned(),
        format!("/admin/users/{id}/enroll"),
    ] {
        let reply = app.send(post(&route).token(&token).json(json!({}))).await;
        unmounted(reply.status, &route);
    }
    // Nor any hint to move.
    let reply = app
        .send(post("/auth/login").json(json!({ "username": "root", "password": PASSWORD })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(reply.body["data"].get("passwordUpgrade").is_none());
    let status = app.send(get("/auth/setup")).await;
    assert_eq!(status.body["data"]["passwordProtocol"], "classic");
    // Without password sign-in there is no protocol to report.
    let email = EmailConfig::builder("https://app.example/auth/email", EMAIL_SECRET)
        .build()
        .expect("valid");
    let app = App::with(
        AuthConfig::builder()
            .methods(vec![AuthMethod::Email])
            .email(email)
            // Ignored while password sign-in is off.
            .password_protocol(PasswordProtocol::Opaque),
    )
    .await;
    let status = app.send(get("/auth/setup")).await;
    assert!(status.body["data"].get("passwordProtocol").is_none());
}

#[tokio::test]
async fn registers_and_signs_in_in_two_round_trips() {
    let app = app(PasswordProtocol::Opaque).await;
    let status = app.send(get("/auth/setup")).await;
    assert_eq!(status.body["data"]["passwordProtocol"], "opaque");
    let token = register(&app, "root", PASSWORD).await;
    let me = app.send(get("/auth/me").token(&token)).await;
    assert_eq!(me.body["data"]["role"], "administrator");
    let reply = login(&app, "root", PASSWORD).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(reply.body["data"]["token"].is_string());
    login(&app, "root", WRONG)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    // An unknown username gets a start like any other, and the same failure.
    login(&app, "nobody", PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    // A spent token fails like a wrong password.
    let reply = app
        .send(post("/auth/opaque/login/finish").json(json!({
            "login": "not-a-token",
            "credentialFinalization": finalization(PASSWORD),
        })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
}

#[tokio::test]
async fn malformed_messages_name_their_field() {
    let app = app(PasswordProtocol::Opaque).await;
    let reply = app
        .send(post("/auth/opaque/login/start").json(json!({
            "username": "root",
            "credentialRequest": "not base64!",
        })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "credentialRequest", "{}", reply.body);
    let reply = app
        .send(post("/auth/opaque/register/finish").json(json!({
            "registration": "token",
            "displayName": "Root",
            "registrationRecord": "",
        })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "registrationRecord", "{}", reply.body);
}

#[tokio::test]
async fn opaque_only_refuses_the_classic_routes() {
    let app = app(PasswordProtocol::Opaque).await;
    let token = register(&app, "root", PASSWORD).await;
    let reply = app
        .send(post("/auth/login").json(json!({ "username": "root", "password": PASSWORD })))
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "PROTOCOL_DISABLED");
    let reply = app
        .send(post("/auth/register").json(json!({
            "username": "someone",
            "password": PASSWORD,
            "displayName": "Someone",
        })))
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "PROTOCOL_DISABLED");
    let reply = app
        .send(
            post("/auth/password")
                .token(&token)
                .json(json!({ "current": PASSWORD, "new": NEW_PASSWORD })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "PROTOCOL_DISABLED");
    // The upgrade needs the classic protocol beside OPAQUE.
    let reply = app
        .send(
            post("/auth/opaque/upgrade/start")
                .token(&token)
                .json(json!({})),
        )
        .await;
    unmounted(reply.status, "/auth/opaque/upgrade/start");
}

#[tokio::test]
async fn changes_the_password_after_proving_the_current_one() {
    let app = app(PasswordProtocol::Opaque).await;
    let token = register(&app, "root", PASSWORD).await;
    let start = app
        .send(
            post("/auth/opaque/password/start")
                .token(&token)
                .json(json!({
                    "credentialRequest": request(),
                    "registrationRequest": request(),
                })),
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let data = &start.body["data"];
    assert!(data["credentialResponse"].is_string() && data["registrationResponse"].is_string());
    let finish = app
        .send(
            post("/auth/opaque/password/finish")
                .token(&token)
                .json(json!({
                    "change": data["change"],
                    "credentialFinalization": finalization(PASSWORD),
                    "registrationRecord": upload(NEW_PASSWORD),
                })),
        )
        .await;
    assert_eq!(finish.status, StatusCode::NO_CONTENT, "{}", finish.body);
    login(&app, "root", PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    assert_eq!(
        login(&app, "root", NEW_PASSWORD).await.status,
        StatusCode::OK
    );
    // Signed-in routes need a session.
    let reply = app
        .send(post("/auth/opaque/password/start").json(json!({
            "credentialRequest": request(),
            "registrationRequest": request(),
        })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn a_classic_account_moves_to_opaque_under_both() {
    let app = app(PasswordProtocol::Both).await;
    let token = app.root().await;
    let reply = app
        .send(
            post("/auth/opaque/upgrade/start")
                .token(&token)
                .json(json!({
                    "current": WRONG,
                    "registrationRequest": request(),
                })),
        )
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "current", "{}", reply.body);
    let start = app
        .send(
            post("/auth/opaque/upgrade/start")
                .token(&token)
                .json(json!({
                    "current": PASSWORD,
                    "registrationRequest": request(),
                })),
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    let finish = app
        .send(
            post("/auth/opaque/upgrade/finish")
                .token(&token)
                .json(json!({
                    "registration": start.body["data"]["registration"],
                    "registrationRecord": upload(PASSWORD),
                })),
        )
        .await;
    assert_eq!(finish.status, StatusCode::NO_CONTENT, "{}", finish.body);
    assert_eq!(login(&app, "root", PASSWORD).await.status, StatusCode::OK);
    let reply = app
        .send(post("/auth/login").json(json!({ "username": "root", "password": PASSWORD })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
}

#[tokio::test]
async fn a_classic_sign_in_under_both_hints_the_move() {
    let app = app(PasswordProtocol::Both).await;
    app.root().await;
    let reply = app
        .send(post("/auth/login").json(json!({ "username": "root", "password": PASSWORD })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["passwordUpgrade"], true);
    // An OPAQUE sign-in has nothing to move.
    let token = register_more(&app).await;
    let reply = login(&app, "opaque_user", PASSWORD).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(reply.body["data"].get("passwordUpgrade").is_none());
    assert!(!token.is_empty());
}

/// Invites `opaque_user` as `root` (registration is closed), enrolls it with OPAQUE, and
/// returns its session token.
async fn register_more(app: &App) -> String {
    let admin = app.login("root").await;
    let invited = app
        .send(post("/admin/users/invite").token(&admin).json(json!({
            "username": "opaque_user",
            "displayName": "Opaque User",
            "role": "user",
        })))
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{}", invited.body);
    enroll(app, &invited.body["data"]["enrollment"], PASSWORD).await;
    login(app, "opaque_user", PASSWORD).await.token()
}

/// Runs both round trips of an enrollment and asserts it worked.
async fn enroll(app: &App, enrollment: &Value, password: &str) {
    let start = app
        .send(post("/auth/opaque/enroll/start").json(json!({
            "enrollment": enrollment,
            "registrationRequest": request(),
        })))
        .await;
    assert_eq!(start.status, StatusCode::OK, "{}", start.body);
    assert!(start.body["data"]["registrationResponse"].is_string());
    assert!(start.body["data"]["username"].is_string());
    let finish = app
        .send(post("/auth/opaque/enroll/finish").json(json!({
            "registration": start.body["data"]["registration"],
            "registrationRecord": upload(password),
        })))
        .await;
    assert_eq!(finish.status, StatusCode::NO_CONTENT, "{}", finish.body);
}

#[tokio::test]
async fn an_invited_account_enrolls_and_signs_in() {
    let app = app(PasswordProtocol::Opaque).await;
    let admin = register(&app, "root", PASSWORD).await;
    let invited = app
        .send(post("/admin/users/invite").token(&admin).json(json!({
            "username": "bob",
            "displayName": "Bob",
            "role": "manager",
        })))
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{}", invited.body);
    let data = &invited.body["data"];
    assert_eq!(data["user"]["username"], "bob");
    assert_eq!(data["user"]["role"], "manager");
    assert!(data["expiresAt"].is_string());
    let enrollment = data["enrollment"].clone();
    login(&app, "bob", PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    let start = app
        .send(post("/auth/opaque/enroll/start").json(json!({
            "enrollment": enrollment,
            "registrationRequest": request(),
        })))
        .await;
    assert_eq!(start.body["data"]["username"], "bob", "{}", start.body);
    enroll(&app, &enrollment, PASSWORD).await;
    assert_eq!(login(&app, "bob", PASSWORD).await.status, StatusCode::OK);
    let reply = app
        .send(post("/auth/opaque/enroll/start").json(json!({
            "enrollment": enrollment,
            "registrationRequest": request(),
        })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "enrollment", "{}", reply.body);
    // Administrators only.
    let bob = login(&app, "bob", PASSWORD).await.token();
    let reply = app
        .send(post("/admin/users/invite").token(&bob).json(json!({
            "username": "carol",
            "displayName": "Carol",
            "role": "user",
        })))
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
}

#[tokio::test]
async fn an_administrator_resets_a_password_to_an_enrollment() {
    let app = app(PasswordProtocol::Opaque).await;
    let admin = register(&app, "root", PASSWORD).await;
    let invited = app
        .send(post("/admin/users/invite").token(&admin).json(json!({
            "username": "bob",
            "displayName": "Bob",
            "role": "user",
        })))
        .await;
    let id = invited.body["data"]["user"]["id"]
        .as_str()
        .expect("user id")
        .to_owned();
    enroll(&app, &invited.body["data"]["enrollment"], PASSWORD).await;
    let session = login(&app, "bob", PASSWORD).await.token();
    let reset = app
        .send(post(&format!("/admin/users/{id}/enroll")).token(&admin))
        .await;
    assert_eq!(reset.status, StatusCode::OK, "{}", reset.body);
    assert_eq!(reset.body["data"]["user"]["id"], id.as_str());
    let reply = app.send(get("/auth/me").token(&session)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    login(&app, "bob", PASSWORD)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    enroll(&app, &reset.body["data"]["enrollment"], NEW_PASSWORD).await;
    assert_eq!(
        login(&app, "bob", NEW_PASSWORD).await.status,
        StatusCode::OK
    );
    let missing = app
        .send(post("/admin/users/00000000-0000-0000-0000-000000000000/enroll").token(&admin))
        .await;
    missing.assert_error(StatusCode::NOT_FOUND, "ENTITY_NOT_FOUND");
}

#[tokio::test]
async fn opaque_only_refuses_temporary_passwords() {
    let app = app(PasswordProtocol::Opaque).await;
    let admin = register(&app, "root", PASSWORD).await;
    let reply = app
        .send(post("/admin/users").token(&admin).json(json!({
            "username": "bob",
            "displayName": "Bob",
            "temporaryPassword": PASSWORD,
            "role": "user",
        })))
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "PROTOCOL_DISABLED");
    let me = app.send(get("/auth/me").token(&admin)).await;
    let id = me.body["data"]["id"].as_str().expect("id").to_owned();
    let reply = app
        .send(
            patch(&format!("/admin/users/{id}"))
                .token(&admin)
                .json(json!({ "password": NEW_PASSWORD })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "PROTOCOL_DISABLED");
}

#[tokio::test]
async fn the_enrollment_routes_are_rate_limited() {
    let app = App::with(
        AuthConfig::builder()
            .password_protocol(PasswordProtocol::Opaque)
            .opaque_setup(base64::encode(&[5; 128]))
            .rate_limit_per_minute(2),
    )
    .await;
    for _ in 0..2 {
        let reply = app
            .send(post("/auth/opaque/enroll/start").json(json!({
                "enrollment": "unknown",
                "registrationRequest": request(),
            })))
            .await;
        reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    }
    let reply = app
        .send(post("/auth/opaque/enroll/finish").json(json!({
            "registration": "unknown",
            "registrationRecord": upload(PASSWORD),
        })))
        .await;
    reply.assert_error(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED");
}

/// Field names that would carry a password in a request body.
fn is_password_field(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("password") || name == "current" || name == "new" || name == "passphrase"
}

/// The password fields a request body schema accepts, following `$ref`s.
fn password_fields(document: &Value, schema: &Value) -> Vec<String> {
    let schema = match schema["$ref"].as_str() {
        Some(reference) => {
            let name = reference.trim_start_matches("#/components/schemas/");
            &document["components"]["schemas"][name]
        }
        None => schema,
    };
    schema["properties"]
        .as_object()
        .map(|properties| {
            properties
                .keys()
                .filter(|name| is_password_field(name))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// The issue's acceptance criterion: while the protocol is `opaque`, no route that works takes
/// a password in its body (the classic routes that do refuse with `PROTOCOL_DISABLED` before
/// any password code runs), and nothing is logged with one.
#[tokio::test]
async fn no_route_takes_or_logs_a_password_under_opaque() {
    let app = app(PasswordProtocol::Opaque).await;
    let (_, document) = rsauth_axum::router::<()>(app.state.clone()).split_for_parts();
    let document = serde_json::to_value(&document).expect("serializes");
    let mut refusing = Vec::new();
    for (path, operations) in document["paths"].as_object().expect("paths") {
        for (method, operation) in operations.as_object().expect("operations") {
            let Some(schema) =
                operation["requestBody"]["content"]["application/json"].get("schema")
            else {
                continue;
            };
            let fields = password_fields(&document, schema);
            if !fields.is_empty() {
                refusing.push((method.clone(), path.clone(), fields));
            }
        }
    }
    let mut routes: Vec<String> = refusing
        .iter()
        .map(|(method, path, _)| format!("{method} {path}"))
        .collect();
    routes.sort();
    assert_eq!(
        routes,
        [
            "patch /admin/users/{id}",
            "post /admin/users",
            "post /auth/login",
            "post /auth/password",
            "post /auth/register",
        ],
        "only the classic routes take a password: {refusing:?}"
    );

    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let admin = register(&app, "root", PASSWORD).await;
    let id = app.send(get("/auth/me").token(&admin)).await.body["data"]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    // Each classic route refuses, whatever password it is sent.
    let attempts = [
        post("/auth/login").json(json!({ "username": "root", "password": PASSWORD })),
        post("/auth/register").json(json!({
            "username": "someone",
            "password": PASSWORD,
            "displayName": "Someone",
        })),
        post("/auth/password")
            .token(&admin)
            .json(json!({ "current": PASSWORD, "new": NEW_PASSWORD })),
        post("/admin/users").token(&admin).json(json!({
            "username": "bob",
            "displayName": "Bob",
            "temporaryPassword": NEW_PASSWORD,
            "role": "user",
        })),
        patch(&format!("/admin/users/{id}"))
            .token(&admin)
            .json(json!({ "password": NEW_PASSWORD })),
    ];
    for attempt in attempts {
        let route = attempt.describe();
        let reply = app.send(attempt).await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{route}: {}",
            reply.body
        );
        assert_eq!(reply.code(), "PROTOCOL_DISABLED", "{route}");
    }
    // The OPAQUE flows with a wrong password, a right one, and a change.
    login(&app, "root", WRONG)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "INVALID_CREDENTIALS");
    assert_eq!(login(&app, "root", PASSWORD).await.status, StatusCode::OK);
    let logs = capture.text();
    assert!(logs.contains("rsauth.login.succeeded"), "{logs}");
    for secret in [PASSWORD, WRONG, NEW_PASSWORD] {
        assert!(!logs.contains(secret), "a password in the logs: {logs}");
        let encoded = base64::encode(secret.as_bytes());
        assert!(!logs.contains(&encoded), "an encoded password in the logs");
    }
}

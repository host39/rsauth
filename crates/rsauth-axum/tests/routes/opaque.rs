//! OPAQUE routes (ADR-011) over the transparent `FakeOpaque`: mounted only with the protocol,
//! registration and sign-in in two round trips, malformed messages, the classic routes refusing
//! while only OPAQUE runs, password changes, and the move of a classic account under `both`.

use axum::http::StatusCode;
use rsauth_core::testing::FakeOpaque;
use rsauth_core::values::base64;
use rsauth_core::{AuthConfig, AuthMethod, EmailConfig, PasswordProtocol};
use serde_json::json;

use crate::support::{App, PASSWORD, SETUP, WRONG, get, post};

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
    ] {
        let reply = app.send(post(route).json(json!({}))).await;
        unmounted(reply.status, route);
    }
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

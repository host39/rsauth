//! OpenID Connect sign-in over HTTP: the ID token is exchanged for a session that works like a
//! password session, pending accounts reach only the routes that admit them, the setup route
//! makes the first administrator, and with `oidc` off none of its routes exist.

use axum::http::StatusCode;
use rsauth_core::testing::{FAKE_ISSUER, FakeVerifier};
use rsauth_core::{AuthConfig, AuthMethod, NewAccounts, OidcConfig};
use serde_json::json;

use crate::support::{App, SETUP, get, post};

const NONCE: &str = "n-0S6_WzA2Mj";

async fn app(methods: &[AuthMethod]) -> App {
    let oidc = OidcConfig::builder(FAKE_ISSUER, "my-app")
        .name("Example SSO")
        .new_accounts(NewAccounts::Pending)
        .build()
        .expect("valid");
    let app = App::with(AuthConfig::builder().methods(methods.to_vec()).oidc(oidc)).await;
    for (token, subject, username) in [
        ("id.jane", "sub-jane", "jane"),
        ("id.sam", "sub-sam", "sam"),
    ] {
        app.fakes.oidc.accept(
            token,
            FakeVerifier::openid(subject, Some(username), None, NONCE),
        );
    }
    app
}

async fn sign_in(app: &App, token: &str) -> String {
    let reply = app
        .send(post("/auth/oidc/session").json(json!({ "idToken": token, "nonce": NONCE })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply.token()
}

#[tokio::test]
async fn exchanges_an_id_token_for_a_session() {
    let app = app(&[AuthMethod::Oidc]).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["methods"], json!(["oidc"]));
    assert_eq!(
        reply.body["data"]["oidc"],
        json!({ "name": "Example SSO", "issuer": FAKE_ISSUER, "clientId": "my-app" })
    );
    let reply = app
        .send(post("/auth/oidc/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["username"], "jane");
    assert_eq!(reply.body["data"]["user"]["pending"], true);
    let session = reply.token();
    // Pending: `GET /auth/me` answers, other signed-in routes do not.
    let reply = app.send(get("/auth/me").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK);
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    reply.assert_error(StatusCode::FORBIDDEN, "ACCOUNT_PENDING");
    // The first administrator claims setup with the token.
    let reply = app
        .send(
            post("/auth/oidc/setup")
                .token(&session)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["role"], "administrator");
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["items"][0]["methods"], json!(["oidc"]));
    assert_eq!(reply.body["items"][0]["current"], true);
    let reply = app.send(get("/admin/users").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK);
    let reply = app.send(post("/auth/logout").token(&session)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let reply = app.send(get("/auth/me").token(&session)).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn refuses_bad_tokens_nonces_and_bodies() {
    let app = app(&[AuthMethod::Oidc]).await;
    let cases = [
        (
            json!({ "idToken": "id.jane", "nonce": "other" }),
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
        ),
        (
            json!({ "idToken": "id.forged", "nonce": NONCE }),
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
        ),
        (
            json!({ "idToken": "", "nonce": NONCE }),
            StatusCode::BAD_REQUEST,
            "VALIDATION_ERROR",
        ),
        (
            json!({ "idToken": "id.jane" }),
            StatusCode::BAD_REQUEST,
            "VALIDATION_ERROR",
        ),
    ];
    for (body, status, code) in cases {
        let reply = app
            .send(post("/auth/oidc/session").json(body.clone()))
            .await;
        reply.assert_error(status, code);
    }
    // An ID token is never a bearer token.
    let reply = app.send(get("/auth/me").token("id.jane")).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    assert!(app.fakes.store.all_users().is_empty());
}

#[tokio::test]
async fn setup_needs_an_oidc_session_and_happens_once() {
    let app = app(&[AuthMethod::Password, AuthMethod::Oidc]).await;
    let jane = sign_in(&app, "id.jane").await;
    let reply = app
        .send(
            post("/auth/oidc/setup")
                .token(&jane)
                .json(json!({ "setupToken": "wrong-setup-token" })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "SETUP_REQUIRED");
    let root = app.root().await;
    let reply = app
        .send(
            post("/auth/oidc/setup")
                .token(&root)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
    let reply = app
        .send(
            post("/auth/oidc/setup")
                .token(&jane)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
}

#[tokio::test]
async fn without_oidc_its_routes_do_not_exist() {
    let app = app(&[AuthMethod::Password]).await;
    for call in [
        post("/auth/oidc/session").json(json!({ "idToken": "id.jane", "nonce": NONCE })),
        post("/auth/oidc/setup").json(json!({ "setupToken": SETUP })),
    ] {
        let reply = app.send(call).await;
        assert!(
            matches!(
                reply.status,
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ),
            "{}",
            reply.status
        );
    }
    assert_eq!(app.fakes.oidc.calls(), 0);
    let reply = app.send(get("/auth/setup")).await;
    assert!(reply.body["data"].get("oidc").is_none());
}

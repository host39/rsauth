//! Email sign-in over HTTP: `start` answers alike for every address and mails after the answer,
//! `verify` takes the code or the token once for a session, the setup route makes the first
//! administrator, an address is added by code, and with `email` off none of its routes exist.

use axum::http::StatusCode;
use rsauth_core::testing::FakeMailer;
use rsauth_core::{AuthConfig, AuthMethod, EmailAccounts, EmailConfig, Mail};
use serde_json::json;

use crate::support::{App, SETUP, get, post};

const JANE: &str = "jane@example.com";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

async fn app(methods: &[AuthMethod], new_accounts: EmailAccounts) -> App {
    let email = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .product("Example")
        .new_accounts(new_accounts)
        .build()
        .expect("valid");
    App::with(AuthConfig::builder().methods(methods.to_vec()).email(email)).await
}

/// Waits for the spawned delivery to mail `count` messages in all.
async fn mailed(app: &App, count: usize) -> Vec<Mail> {
    for _ in 0..1000 {
        let sent = app.fakes.mailer.sent();
        if sent.len() >= count {
            return sent;
        }
        tokio::task::yield_now().await;
    }
    panic!(
        "expected {count} mails, got {}",
        app.fakes.mailer.sent().len()
    );
}

/// Lets spawned deliveries run to the end.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

async fn start(app: &App, email: &str) -> serde_json::Value {
    let reply = app
        .send(post("/auth/email/start").json(json!({ "email": email })))
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    reply.body
}

#[tokio::test]
async fn signs_in_with_the_mailed_code() {
    let app = app(&[AuthMethod::Email], EmailAccounts::Pending).await;
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["methods"], json!(["email"]));
    let body = start(&app, "Jane@Example.com").await;
    assert_eq!(body, json!({ "data": { "expiresInSecs": 900 } }));
    let mail = mailed(&app, 1).await.remove(0);
    assert_eq!(mail.to(), JANE);
    assert_eq!(mail.subject(), "Your sign-in code for Example");
    let reply = app
        .send(post("/auth/email/verify").json(json!({ "email": JANE, "code": mail.code() })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["pending"], true);
    assert_eq!(reply.body["data"]["user"]["email"], JANE);
    let session = reply.token();
    // Pending: the setup route admits the account and makes it the first administrator.
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    reply.assert_error(StatusCode::FORBIDDEN, "ACCOUNT_PENDING");
    let reply = app
        .send(
            post("/auth/email/setup")
                .token(&session)
                .json(json!({ "setupToken": "wrong-setup-token-123" })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "SETUP_REQUIRED");
    let reply = app
        .send(
            post("/auth/email/setup")
                .token(&session)
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["role"], "administrator");
    let reply = app.send(get("/auth/sessions").token(&session)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["items"][0]["methods"], json!(["email"]));
    // The code works once.
    let reply = app
        .send(post("/auth/email/verify").json(json!({ "email": JANE, "code": mail.code() })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    assert_eq!(
        reply.body["error"],
        "The code or link is invalid or has expired. Request a new one."
    );
}

#[tokio::test]
async fn signs_in_with_the_link_token_once() {
    let app = app(&[AuthMethod::Email], EmailAccounts::Open).await;
    start(&app, JANE).await;
    let mail = mailed(&app, 1).await.remove(0);
    let token = FakeMailer::token(&mail).expect("a link");
    let reply = app
        .send(post("/auth/email/verify").json(json!({ "token": token })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["pending"], false);
    let reply = app
        .send(post("/auth/email/verify").json(json!({ "token": token })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    // A GET never redeems anything: there is no such route.
    let reply = app
        .send(get(&format!("/auth/email/verify?token={token}")))
        .await;
    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn start_answers_alike_for_every_address() {
    let app = app(&[AuthMethod::Email], EmailAccounts::Off).await;
    let unknown = start(&app, "nobody@example.com").await;
    let other = start(&app, "someone.else@example.org").await;
    assert_eq!(unknown, other);
    settle().await;
    assert!(app.fakes.mailer.sent().is_empty(), "no account, no mail");
    // Redeeming fails the same way for an address that got nothing.
    let reply = app
        .send(
            post("/auth/email/verify")
                .json(json!({ "email": "nobody@example.com", "code": "ABCD-EFGH" })),
        )
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    let reply = app
        .send(post("/auth/email/start").json(json!({ "email": "not an address" })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "email");
}

#[tokio::test]
async fn verify_takes_exactly_one_form() {
    let app = app(&[AuthMethod::Email], EmailAccounts::Open).await;
    for (body, field) in [
        (json!({}), "email"),
        (json!({ "email": JANE }), "code"),
        (
            json!({ "email": JANE, "code": "ABCD", "token": "t" }),
            "token",
        ),
        (json!({ "code": "ABCD", "token": "t" }), "token"),
    ] {
        let reply = app.send(post("/auth/email/verify").json(body)).await;
        reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
        assert_eq!(reply.body["field"], field);
    }
}

#[tokio::test]
async fn adds_an_address_to_a_password_account() {
    let app = app(
        &[AuthMethod::Password, AuthMethod::Email],
        EmailAccounts::Off,
    )
    .await;
    let root = app.root().await;
    let reply = app
        .send(
            post("/auth/email/change")
                .token(&root)
                .json(json!({ "email": JANE })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    let mail = mailed(&app, 1).await.remove(0);
    assert_eq!(mail.link(), None);
    let reply = app
        .send(
            post("/auth/email/confirm")
                .token(&root)
                .json(json!({ "code": mail.code() })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["email"], JANE);
    // Now the password account signs in by email too.
    start(&app, JANE).await;
    let mail = mailed(&app, 2).await.remove(1);
    let reply = app
        .send(post("/auth/email/verify").json(json!({ "email": JANE, "code": mail.code() })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["user"]["username"], "root");
    // Signed-in routes need a session.
    let reply = app
        .send(post("/auth/email/change").json(json!({ "email": JANE })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn an_address_change_needs_a_recent_sign_in() {
    let app = app(
        &[AuthMethod::Password, AuthMethod::Email],
        EmailAccounts::Off,
    )
    .await;
    let root = app.root().await;
    app.fakes.clock.advance(chrono::TimeDelta::minutes(11));
    let reply = app
        .send(
            post("/auth/email/change")
                .token(&root)
                .json(json!({ "email": JANE })),
        )
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "REAUTH_REQUIRED");
    settle().await;
    assert!(app.fakes.mailer.sent().is_empty());
    // The session itself still works; a fresh sign-in may change the address.
    let reply = app.send(get("/auth/me").token(&root)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let fresh = app.login("root").await;
    let reply = app
        .send(
            post("/auth/email/change")
                .token(&fresh)
                .json(json!({ "email": JANE })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    mailed(&app, 1).await;
}

#[tokio::test]
async fn routes_exist_only_while_email_is_on() {
    let app = App::start().await;
    for path in [
        "/auth/email/start",
        "/auth/email/verify",
        "/auth/email/change",
        "/auth/email/confirm",
        "/auth/email/setup",
    ] {
        let reply = app.send(post(path).json(json!({}))).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn verify_answers_as_before_while_mfa_is_off() {
    let email = || {
        EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .product("Example")
            .new_accounts(EmailAccounts::Open)
            .build()
            .expect("valid")
    };
    let off = App::with(
        AuthConfig::builder()
            .methods(vec![AuthMethod::Email])
            .email(email()),
    )
    .await;
    let on = App::with(
        AuthConfig::builder()
            .methods(vec![AuthMethod::Email])
            .email(email())
            .mfa(
                rsauth_core::MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                    .build()
                    .expect("valid"),
            ),
    )
    .await;
    let without_id = |body: &serde_json::Value| {
        let mut body = body.clone();
        body["data"]["user"]["id"] = serde_json::Value::Null;
        body
    };
    let mut answers = Vec::new();
    for app in [&off, &on] {
        start(app, JANE).await;
        let mail = mailed(app, 1).await.remove(0);
        let reply = app
            .send(post("/auth/email/verify").json(json!({ "email": JANE, "code": mail.code() })))
            .await;
        answers.push(reply);
    }
    let (before, after) = (&answers[0], &answers[1]);
    // While off: a `200` session body with exactly the fields it always had, never a `202`.
    assert_eq!(before.status, StatusCode::OK, "{}", before.body);
    let mut keys: Vec<&str> = before.body["data"]
        .as_object()
        .expect("data")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["expiresAt", "token", "user"]);
    assert!(before.body["data"]["user"].get("mfa").is_none());
    assert!(before.body["data"].get("status").is_none());
    // An account without a factor gets the very same answer while MFA is on.
    assert_eq!(after.status, before.status);
    assert_eq!(without_id(&after.body), without_id(&before.body));
}

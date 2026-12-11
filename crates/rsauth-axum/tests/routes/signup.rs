//! Self-signup over HTTP: a pending registration sends its request, the administrator gets both
//! links, the decision page reviews and decides with a signed-in administrator (never with the
//! token alone), the person is told, and the routes exist only while signup is on.

use axum::http::StatusCode;
use rsauth_core::testing::FakeMailer;
use rsauth_core::{AuthConfig, Email, Mail, Purpose, SignupConfig, Signups};
use serde_json::json;

use crate::support::{App, post};

const ADMIN_MAIL: &str = "admin@example.com";
const JANE: &str = "jane@example.com";

async fn app() -> App {
    let signup = SignupConfig::builder("https://app.example/admin/signup")
        .notify(vec![Email::new(ADMIN_MAIL).expect("valid")])
        .build()
        .expect("valid");
    App::with(
        AuthConfig::builder()
            .registration(Signups::Pending)
            .signup(signup),
    )
    .await
}

async fn mail(app: &App, to: &str, purpose: Purpose) -> Mail {
    for _ in 0..100 {
        if let Some(mail) = app
            .fakes
            .mailer
            .sent()
            .into_iter()
            .rev()
            .find(|mail| mail.to() == to && mail.purpose() == purpose)
        {
            return mail;
        }
        tokio::task::yield_now().await;
    }
    panic!("no {purpose} mail to {to}");
}

/// Registers `jane` pending and sends her request; returns her token and the approve and reject
/// tokens.
async fn requested(app: &App) -> (String, String, String) {
    let reply = app.register("jane", None).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let jane = reply.token();
    let reply = app
        .send(
            post("/auth/signup")
                .token(&jane)
                .json(json!({ "email": JANE, "note": "From accounting" })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    let mail = mail(app, ADMIN_MAIL, Purpose::Signup).await;
    let approve = FakeMailer::token(&mail).expect("approve");
    let reject = mail
        .reject_link()
        .and_then(|link| link.split_once("#token="))
        .map(|(_, token)| token.to_owned())
        .expect("reject");
    (jane, approve, reject)
}

#[tokio::test]
async fn an_administrator_reviews_and_approves_from_the_mail() {
    let app = app().await;
    let root = app.root().await;
    let (jane, approve, _) = requested(&app).await;
    let anonymous = app
        .send(post("/auth/signup/review").json(json!({ "token": approve })))
        .await;
    anonymous.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let pending = app
        .send(
            post("/auth/signup/decide")
                .token(&jane)
                .json(json!({ "token": approve })),
        )
        .await;
    // A pending caller counts as nobody here.
    pending.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let review = app
        .send(
            post("/auth/signup/review")
                .token(&root)
                .json(json!({ "token": approve })),
        )
        .await;
    assert_eq!(review.status, StatusCode::OK, "{}", review.body);
    assert_eq!(review.body["data"]["verdict"], "approve");
    assert_eq!(review.body["data"]["user"]["username"], "jane");
    assert_eq!(review.body["data"]["note"], "From accounting");
    assert_eq!(review.body["data"]["emailVerified"], false);
    let decided = app
        .send(
            post("/auth/signup/decide")
                .token(&root)
                .json(json!({ "token": approve })),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{}", decided.body);
    assert_eq!(decided.body["data"]["user"]["pending"], false);
    mail(&app, JANE, Purpose::Approved).await;
    let again = app
        .send(
            post("/auth/signup/decide")
                .token(&root)
                .json(json!({ "token": approve })),
        )
        .await;
    again.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
}

#[tokio::test]
async fn the_token_alone_never_decides() {
    let app = app().await;
    let root = app.root().await;
    let (_, _, reject) = requested(&app).await;
    let anonymous = app
        .send(post("/auth/signup/decide").json(json!({ "token": reject })))
        .await;
    anonymous.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let decided = app
        .send(
            post("/auth/signup/decide")
                .token(&root)
                .json(json!({ "token": reject })),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{}", decided.body);
    assert_eq!(decided.body["data"]["verdict"], "reject");
    mail(&app, JANE, Purpose::Rejected).await;
}

#[tokio::test]
async fn administrators_reject_pending_accounts_only() {
    let app = app().await;
    let root = app.root().await;
    let (_, _, _) = requested(&app).await;
    let users = app
        .send(crate::support::get("/admin/users").token(&root))
        .await;
    let id = users.body["items"]
        .as_array()
        .expect("list")
        .iter()
        .find(|user| user["username"] == "jane")
        .and_then(|user| user["id"].as_str())
        .expect("jane")
        .to_owned();
    let root_id = users.body["items"]
        .as_array()
        .expect("list")
        .iter()
        .find(|user| user["username"] == "root")
        .and_then(|user| user["id"].as_str())
        .expect("root")
        .to_owned();
    let active = app
        .send(post(&format!("/admin/users/{root_id}/reject")).token(&root))
        .await;
    active.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
    let rejected = app
        .send(post(&format!("/admin/users/{id}/reject")).token(&root))
        .await;
    assert_eq!(rejected.status, StatusCode::NO_CONTENT, "{}", rejected.body);
    mail(&app, JANE, Purpose::Rejected).await;
}

#[tokio::test]
async fn the_routes_exist_only_while_signup_is_on() {
    let app = App::with(AuthConfig::builder().registration(Signups::Pending)).await;
    app.root().await;
    let reply = app
        .send(post("/auth/signup/review").json(json!({ "token": "x" })))
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

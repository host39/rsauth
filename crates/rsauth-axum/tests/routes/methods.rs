//! Sign-in methods chosen at startup: a method that is off has no routes and its tokens are
//! refused unread; Microsoft sign-in creates pending accounts that only the routes admitting
//! them answer, and its setup route makes the first administrator.

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get as get_route;
use rsauth_axum::{AuthUser, OptionalAuthUser};
use rsauth_core::testing::{FAKE_TENANT, FakeVerifier};
use rsauth_core::{
    AuthConfig, AuthMethod, MicrosoftConfig, NewAccounts, Principal, Role, Signups, UserChanges,
    Username,
};
use serde_json::json;

use crate::support::{App, SETUP, delete, get, patch, post, send};

const CLIENT_ID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

async fn app(methods: &[AuthMethod], new_accounts: NewAccounts) -> App {
    let microsoft = MicrosoftConfig::builder(FAKE_TENANT, CLIENT_ID)
        .new_accounts(new_accounts)
        .build()
        .expect("valid");
    let app = App::with(
        AuthConfig::builder()
            .methods(methods.to_vec())
            .microsoft(microsoft)
            .registration(Signups::Open),
    )
    .await;
    for (token, subject, email) in [
        ("jwt.jane", "oid-jane", "jane@example.com"),
        ("jwt.sam", "oid-sam", "sam@example.com"),
    ] {
        app.fakes
            .verifier
            .accept(token, FakeVerifier::identity(subject, Some(email), None));
    }
    app
}

/// Asserts that no route answers `method path`: axum's `404`, or `405` where another method of
/// the path is mounted.
fn unmounted(status: StatusCode, route: &str) {
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED,
        "{route} answered {status}"
    );
}

#[tokio::test]
async fn password_only_mounts_no_microsoft_route_and_refuses_web_tokens_unread() {
    let app = app(&[AuthMethod::Password], NewAccounts::Pending).await;
    let reply = app
        .send(
            post("/auth/microsoft/setup")
                .token("jwt.jane")
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    unmounted(reply.status, "POST /auth/microsoft/setup");
    let reply = app.send(get("/auth/me").token("jwt.jane")).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    assert_eq!(app.fakes.verifier.calls(), 0, "the token was never read");
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(reply.body["data"]["methods"], json!(["password"]));
}

#[tokio::test]
async fn microsoft_only_mounts_no_password_route() {
    let app = app(&[AuthMethod::Microsoft], NewAccounts::Pending).await;
    // An administrator, so the guards in front of shared paths let the calls through.
    let reply = app
        .send(
            post("/auth/microsoft/setup")
                .token("jwt.jane")
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let id = "00000000-0000-0000-0000-000000000000";
    let calls = [
        post("/auth/opaque/register/start").json(json!({})),
        post("/auth/opaque/register/finish").json(json!({})),
        post("/auth/opaque/login/start").json(json!({})),
        post("/auth/opaque/login/finish").json(json!({})),
        post("/auth/opaque/password/start")
            .token("jwt.jane")
            .json(json!({})),
        post("/auth/opaque/password/finish")
            .token("jwt.jane")
            .json(json!({})),
        post("/auth/opaque/enroll/start").json(json!({})),
        post("/auth/opaque/enroll/finish").json(json!({})),
        post("/auth/logout").token("jwt.jane"),
        get("/auth/sessions").token("jwt.jane"),
        delete(&format!("/auth/sessions/{id}")).token("jwt.jane"),
        post("/auth/sessions/revoke-others").token("jwt.jane"),
        post("/admin/users/invite")
            .token("jwt.jane")
            .json(json!({})),
        post(&format!("/admin/users/{id}/enroll")).token("jwt.jane"),
        post(&format!("/admin/users/{id}/unlock")).token("jwt.jane"),
    ];
    for call in calls {
        let route = call.describe();
        let reply = app.send(call).await;
        unmounted(reply.status, &route);
    }
    assert_eq!(app.fakes.opaque.starts(), 0, "no password was checked");
    // Session-shaped tokens are refused without a session lookup.
    let reply = app.send(get("/auth/me").token("token-1")).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    assert!(app.fakes.store.all_sessions().is_empty());
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(
        reply.body["data"],
        json!({
            "needsSetup": false,
            "registration": "off",
            "methods": ["microsoft"],
            "passwordRecovery": false,
        })
    );
}

#[tokio::test]
async fn first_microsoft_sign_in_creates_a_pending_account() {
    let app = app(&[AuthMethod::Microsoft], NewAccounts::Pending).await;
    let reply = app.send(get("/auth/me").token("jwt.jane")).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["username"], "jane");
    assert_eq!(reply.body["data"]["pending"], true);
    assert_eq!(reply.body["data"]["role"], "user");
    let reply = app
        .send(
            patch("/auth/me")
                .token("jwt.jane")
                .json(json!({ "displayName": "Jane Doe" })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "ACCOUNT_PENDING");
    let reply = app.send(get("/admin/users").token("jwt.jane")).await;
    reply.assert_error(StatusCode::FORBIDDEN, "ACCOUNT_PENDING");
    // A token Microsoft did not sign for this registration is refused.
    let reply = app.send(get("/auth/me").token("jwt.forged")).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn setup_route_makes_the_first_administrator_who_approves_others() {
    let app = app(&[AuthMethod::Microsoft], NewAccounts::Pending).await;
    let reply = app
        .send(
            post("/auth/microsoft/setup")
                .token("jwt.jane")
                .json(json!({ "setupToken": "wrong-token-value" })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "SETUP_REQUIRED");
    let reply = app
        .send(
            post("/auth/microsoft/setup")
                .token("jwt.jane")
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["role"], "administrator");
    assert_eq!(reply.body["data"]["pending"], false);
    let reply = app
        .send(
            post("/auth/microsoft/setup")
                .token("jwt.sam")
                .json(json!({ "setupToken": SETUP })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
    // Sam's request above created his pending account; Jane approves it.
    let reply = app.send(get("/admin/users").token("jwt.jane")).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let sam = reply.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|user| user["username"] == "sam")
        .expect("sam listed")
        .clone();
    assert_eq!(sam["pending"], true);
    let id = sam["id"].as_str().expect("id");
    let reply = app
        .send(post(&format!("/admin/users/{id}/approve")).token("jwt.sam"))
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "ACCOUNT_PENDING");
    let reply = app
        .send(post(&format!("/admin/users/{id}/approve")).token("jwt.jane"))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["pending"], false);
    let reply = app.send(get("/auth/me").token("jwt.sam")).await;
    assert_eq!(reply.body["data"]["pending"], false);
    // No password can be enrolled while password sign-in is off.
    let reply = app
        .send(post(&format!("/admin/users/{id}/enroll")).token("jwt.jane"))
        .await;
    unmounted(reply.status, "POST /admin/users/{id}/enroll");
    assert_eq!(app.fakes.opaque.starts(), 0);
}

#[tokio::test]
async fn active_mode_lets_new_accounts_in_at_once() {
    let app = app(&[AuthMethod::Microsoft], NewAccounts::Active).await;
    let reply = app.send(get("/auth/me").token("jwt.jane")).await;
    assert_eq!(reply.body["data"]["pending"], false);
}

#[tokio::test]
async fn both_methods_work_side_by_side() {
    let app = app(
        &[AuthMethod::Password, AuthMethod::Microsoft],
        NewAccounts::Active,
    )
    .await;
    let root = app.root().await;
    let reply = app.send(get("/auth/me").token(&root)).await;
    assert_eq!(reply.body["data"]["username"], "root");
    let reply = app.send(get("/auth/me").token("jwt.jane")).await;
    assert_eq!(reply.body["data"]["username"], "jane");
    // Microsoft callers have no session to end; their session list is empty.
    let reply = app.send(post("/auth/logout").token("jwt.jane")).await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
    let reply = app.send(get("/auth/sessions").token("jwt.jane")).await;
    assert_eq!(reply.body["total"], 0);
    let reply = app.send(get("/auth/setup")).await;
    assert_eq!(
        reply.body["data"]["methods"],
        json!(["password", "microsoft"])
    );
    assert_eq!(reply.body["data"]["registration"], "open");
}

#[tokio::test]
async fn application_routes_choose_whether_pending_accounts_get_in() {
    let app = app(&[AuthMethod::Microsoft], NewAccounts::Pending).await;
    let guard = app.state.guard();
    let routes: Router = Router::new()
        .route(
            "/widgets",
            get_route(|user: AuthUser| async move { user.username.to_string() }),
        )
        .layer(guard.clone())
        .merge(
            Router::new()
                .route(
                    "/welcome",
                    get_route(|user: AuthUser| async move { format!("pending={}", user.pending) }),
                )
                .layer(guard.clone().admit_pending()),
        )
        .merge(
            Router::new()
                .route(
                    "/feed",
                    get_route(|OptionalAuthUser(user): OptionalAuthUser| async move {
                        user.map_or_else(
                            || "anonymous".to_owned(),
                            |user| user.username.to_string(),
                        )
                    }),
                )
                .layer(guard.optional()),
        );
    let reply = send(&routes, get("/widgets").token("jwt.jane")).await;
    reply.assert_error(StatusCode::FORBIDDEN, "ACCOUNT_PENDING");
    let reply = send(&routes, get("/welcome").token("jwt.jane")).await;
    assert_eq!(reply.body, "pending=true");
    let reply = send(&routes, get("/feed").token("jwt.jane")).await;
    assert_eq!(reply.body, "anonymous");
    let id = app
        .fakes
        .store
        .all_users()
        .into_iter()
        .find(|user| user.username.as_str() == "jane")
        .expect("created")
        .id;
    app.state.auth().approve(id).await.expect("approved");
    let reply = send(&routes, get("/widgets").token("jwt.jane")).await;
    assert_eq!(reply.body, "jane");
    let reply = send(&routes, get("/feed").token("jwt.jane")).await;
    assert_eq!(reply.body, "jane");
    // A disabled account is refused, and anonymous where anonymous callers are welcome.
    let disable = UserChanges::new().disabled(true);
    let admin = Principal::external(
        id,
        Username::new("root").expect("valid"),
        Role::Administrator,
        AuthMethod::Microsoft,
    );
    app.state
        .admin()
        .update(&admin, id, disable)
        .await
        .expect("disabled");
    let reply = send(&routes, get("/widgets").token("jwt.jane")).await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
    let reply = send(&routes, get("/feed").token("jwt.jane")).await;
    assert_eq!(reply.body, "anonymous");
}

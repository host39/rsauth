//! The vault routes: mounted only while `AUTH_VAULT` is on, signed in, with the proof, epoch,
//! and plaintext-secret rules of ADR-007.

use axum::http::StatusCode;
use rsauth_core::AuthConfig;
use rsauth_core::ports::Digest;
use rsauth_core::values::base64::encode;
use serde_json::{Value, json};

use crate::support::{App, PASSWORD, get, patch, post};

const PASSPHRASE: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000001";
const RECOVERY: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000002";
const PASSWORD_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000004";

fn wrap(byte: u8) -> String {
    format!("{}.{}", encode(&[byte; 24]), encode(&[byte; 48]))
}

fn proof(byte: u8) -> String {
    encode(&[byte; 32])
}

fn body(app: &App) -> Value {
    json!({
        "scheme": "rsauth/v1",
        "kid": encode(&[1; 16]),
        "verifier": encode(&app.fakes.tokens.sha256(&[1; 32])),
        "seal": encode(&[5; 32]),
        "slots": [
            {
                "id": PASSPHRASE,
                "kind": "passphrase",
                "scheme": "rsauth/v1",
                "label": "Passphrase",
                "wrap": wrap(1),
                "kdf": { "alg": "argon2id", "m": 65536, "t": 10, "p": 1, "salt": encode(&[1; 16]) },
            },
            { "id": RECOVERY, "kind": "recovery_key", "scheme": "rsauth/v1", "wrap": wrap(2) },
        ],
    })
}

async fn vault_app() -> (App, String) {
    let app = App::with(AuthConfig::builder().vault(true)).await;
    let token = app.root().await;
    (app, token)
}

#[tokio::test]
async fn an_off_vault_has_no_routes() {
    let app = App::start().await;
    let token = app.root().await;
    let reply = app.send(get("/auth/vault").token(&token)).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_ne!(reply.code(), "VAULT_MISSING");
}

#[tokio::test]
async fn vault_routes_need_a_sign_in() {
    let (app, _) = vault_app().await;
    let reply = app.send(get("/auth/vault")).await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
}

#[tokio::test]
async fn creates_reads_changes_and_disables() {
    let (app, token) = vault_app().await;
    let reply = app.send(get("/auth/vault").token(&token)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");

    let reply = app
        .send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["data"]["epoch"], 1);
    assert_eq!(reply.body["data"]["slots"][0]["kdf"]["m"], 65536);
    assert_eq!(reply.body["data"]["slots"][1]["label"], "");
    assert!(reply.body["data"]["slots"][1].get("kdf").is_none());

    let reply = app
        .send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    reply.assert_error(StatusCode::CONFLICT, "VAULT_EXISTS");

    let used = format!("/auth/vault/slots/{RECOVERY}/used");
    let reply = app.send(post(&used).token(&token)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);

    let change =
        json!({ "epoch": 1, "proof": proof(1), "seal": encode(&[6; 32]), "remove": [RECOVERY] });
    let reply = app
        .send(patch("/auth/vault").token(&token).json(change.clone()))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["epoch"], 2);
    assert_eq!(
        reply.body["data"]["slots"].as_array().map(Vec::len),
        Some(1)
    );

    // The same change again is stale.
    let reply = app
        .send(patch("/auth/vault").token(&token).json(change))
        .await;
    reply.assert_error(StatusCode::CONFLICT, "VAULT_CONFLICT");

    let last =
        json!({ "epoch": 2, "proof": proof(1), "seal": encode(&[7; 32]), "remove": [PASSPHRASE] });
    let reply = app
        .send(patch("/auth/vault").token(&token).json(last))
        .await;
    reply.assert_error(StatusCode::UNPROCESSABLE_ENTITY, "LAST_SLOT");

    let wrong = json!({ "epoch": 2, "proof": proof(9) });
    let reply = app
        .send(post("/auth/vault/disable").token(&token).json(wrong))
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "PROOF_INVALID");

    let disable = json!({ "epoch": 2, "proof": proof(1) });
    let reply = app
        .send(post("/auth/vault/disable").token(&token).json(disable))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let reply = app.send(get("/auth/vault").token(&token)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");
}

#[tokio::test]
async fn a_vault_created_again_starts_above_the_old_epoch() {
    let (app, token) = vault_app().await;
    let reply = app.send(get("/auth/vault/next").token(&token)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["epoch"], 1);
    let reply = app
        .send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let disable = json!({ "epoch": 1, "proof": proof(1) });
    let reply = app
        .send(post("/auth/vault/disable").token(&token).json(disable))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let reply = app.send(get("/auth/vault/next").token(&token)).await;
    assert_eq!(reply.body["data"]["epoch"], 2);
    let mut again = body(&app);
    again["epoch"] = json!(1);
    let reply = app
        .send(post("/auth/vault").token(&token).json(again.clone()))
        .await;
    reply.assert_error(StatusCode::CONFLICT, "VAULT_CONFLICT");
    again["epoch"] = json!(2);
    let reply = app
        .send(post("/auth/vault").token(&token).json(again))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["data"]["epoch"], 2);
}

#[tokio::test]
async fn rotation_swaps_the_key() {
    let (app, token) = vault_app().await;
    app.send(post("/auth/vault").token(&token).json(body(&app)))
        .await;
    let rotate = json!({
        "epoch": 1,
        "proof": proof(1),
        "scheme": "rsauth/v1",
        "kid": encode(&[2; 16]),
        "verifier": encode(&app.fakes.tokens.sha256(&[2; 32])),
        "seal": encode(&[8; 32]),
        "slots": [{ "id": RECOVERY, "kind": "recovery_key", "scheme": "rsauth/v1", "wrap": wrap(3) }],
    });
    let reply = app
        .send(post("/auth/vault/rotate").token(&token).json(rotate))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.body["data"]["kid"], encode(&[2; 16]));
    assert_eq!(reply.body["data"]["scheme"], "rsauth/v1");
    assert_eq!(reply.body["data"]["epoch"], 2);
}

#[tokio::test]
async fn plaintext_secrets_are_refused() {
    let (app, token) = vault_app().await;
    let mut sent = body(&app);
    sent["slots"][0]["passphrase"] = json!("correct horse battery staple");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    let mut sent = body(&app);
    sent["recoveryKey"] = json!("ABCDE-FGHJK");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
}

#[tokio::test]
async fn invalid_values_name_their_field() {
    let (app, token) = vault_app().await;
    let mut sent = body(&app);
    sent["slots"][1]["wrap"] = json!("not-a-wrap");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "slots[1].wrap", "{}", reply.body);
}

/// The header names its scheme (ADR-018): an unknown one is refused by name, and a body
/// without one does not read.
#[tokio::test]
async fn unknown_vault_schemes_are_refused() {
    let (app, token) = vault_app().await;
    let mut sent = body(&app);
    sent["scheme"] = json!("rsauth/v2");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "scheme", "{}", reply.body);
    let mut sent = body(&app);
    sent.as_object_mut().expect("object").remove("scheme");
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    let reply = app.send(get("/auth/vault").token(&token)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");
}

/// A security key slot carries its relying party id there and back; one on another kind is
/// refused by name.
#[tokio::test]
async fn security_key_slots_carry_their_relying_party() {
    let (app, token) = vault_app().await;
    let key = json!({
        "id": "0195a2b4-7c1d-7e3f-8a9b-000000000003",
        "kind": "security_key",
        "scheme": "rsauth/v1",
        "label": "Blue key",
        "wrap": wrap(3),
        "prfSalt": encode(&[3; 32]),
        "credentialId": encode(&[4; 48]),
        "rpId": "vault.example.com",
    });
    let mut wrong = body(&app);
    wrong["slots"][1]["rpId"] = json!("vault.example.com");
    let reply = app
        .send(post("/auth/vault").token(&token).json(wrong))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "slots[1].rpId", "{}", reply.body);

    let mut sent = body(&app);
    sent["slots"]
        .as_array_mut()
        .expect("slots")
        .push(key.clone());
    let reply = app.send(post("/auth/vault").token(&token).json(sent)).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let reply = app.send(get("/auth/vault").token(&token)).await;
    let slot = &reply.body["data"]["slots"][2];
    assert_eq!(slot["rpId"], "vault.example.com", "{}", reply.body);
    assert_eq!(slot["credentialId"], key["credentialId"]);
    assert!(reply.body["data"]["slots"][0].get("rpId").is_none());
}

/// Every vault route works on the caller's own vault only: another account sees no vault, and
/// the first account's proof, epoch, and slot ids get it nothing.
#[tokio::test]
async fn each_account_reaches_only_its_own_vault() {
    let (app, root) = vault_app().await;
    let reply = app
        .send(post("/auth/vault").token(&root).json(body(&app)))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    app.create(&root, "bob", "user").await;
    let bob = app.login("bob").await;

    let reply = app.send(get("/auth/vault").token(&bob)).await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");
    let used = format!("/auth/vault/slots/{RECOVERY}/used");
    let reply = app.send(post(&used).token(&bob)).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND, "{}", reply.body);
    let change =
        json!({ "epoch": 1, "proof": proof(1), "seal": encode(&[6; 32]), "remove": [RECOVERY] });
    let reply = app
        .send(patch("/auth/vault").token(&bob).json(change))
        .await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");
    let disable = json!({ "epoch": 1, "proof": proof(1) });
    let reply = app
        .send(post("/auth/vault/disable").token(&bob).json(disable))
        .await;
    reply.assert_error(StatusCode::NOT_FOUND, "VAULT_MISSING");

    // Bob's own vault may reuse the same slot ids; root's stays as it was.
    let reply = app
        .send(post("/auth/vault").token(&bob).json(body(&app)))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let reply = app.send(get("/auth/vault").token(&root)).await;
    assert_eq!(reply.body["data"]["epoch"], 1);
    assert_eq!(
        reply.body["data"]["slots"].as_array().map(Vec::len),
        Some(2)
    );
}

fn password_slot(byte: u8) -> Value {
    json!({
        "id": PASSWORD_SLOT,
        "kind": "password",
        "scheme": "rsauth/v1",
        "label": "Password",
        "wrap": wrap(byte),
        "salt": encode(&[byte; 32]),
    })
}

/// The `stale` flag of the password slot in a vault reply.
fn stale(reply: &Value) -> Value {
    reply["data"]["slots"]
        .as_array()
        .and_then(|slots| slots.iter().find(|slot| slot["kind"] == "password"))
        .map(|slot| slot["stale"].clone())
        .unwrap_or(Value::Null)
}

#[tokio::test]
async fn password_slots_turn_stale_when_the_password_changes() {
    let (app, token) = vault_app().await;
    let mut create = body(&app);
    create["slots"] = json!([
        { "id": RECOVERY, "kind": "recovery_key", "scheme": "rsauth/v1", "wrap": wrap(2) },
        password_slot(4),
    ]);
    let reply = app
        .send(post("/auth/vault").token(&token).json(create))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(stale(&reply.body), json!(false));
    assert_eq!(reply.body["data"]["slots"][1]["salt"], encode(&[4; 32]));
    assert_eq!(reply.body["data"]["slots"][0]["stale"], json!(false));
    assert!(reply.body["data"]["slots"][0].get("salt").is_none());

    app.fakes.clock.advance(chrono::TimeDelta::seconds(1));
    let reply = app.change(&token, PASSWORD, "a brand new password").await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let reply = app.send(get("/auth/vault").token(&token)).await;
    assert_eq!(stale(&reply.body), json!(true), "{}", reply.body);

    let rewrap = json!({
        "epoch": 1,
        "proof": proof(1),
        "seal": encode(&[6; 32]),
        "replace": [password_slot(5)],
    });
    let reply = app
        .send(patch("/auth/vault").token(&token).json(rewrap))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(stale(&reply.body), json!(false));
}

#[tokio::test]
async fn a_password_slot_is_never_alone() {
    let (app, token) = vault_app().await;
    let mut create = body(&app);
    create["slots"] = json!([password_slot(4)]);
    let reply = app
        .send(post("/auth/vault").token(&token).json(create))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    assert_eq!(reply.body["field"], "slots", "{}", reply.body);

    let mut create = body(&app);
    create["slots"] = json!([
        { "id": RECOVERY, "kind": "recovery_key", "scheme": "rsauth/v1", "wrap": wrap(2) },
        password_slot(4),
    ]);
    let reply = app
        .send(post("/auth/vault").token(&token).json(create))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let alone =
        json!({ "epoch": 1, "proof": proof(1), "seal": encode(&[6; 32]), "remove": [RECOVERY] });
    let reply = app
        .send(patch("/auth/vault").token(&token).json(alone))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
}

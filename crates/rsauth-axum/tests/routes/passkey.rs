//! Passkey sign-in routes (ADR-015): mounted only while `passkey` is enabled, a sign-in passkey
//! registered through the security key routes with `passkey: true`, the usernameless ceremony
//! in WebAuthn Level 3 JSON, refusals, PRF results refused, and the administrator reset of second
//! factors behind `AUTH_MFA_ADMIN_RESET`. The verifier is core's `FakeKeys`.

use axum::http::StatusCode;
use rsauth_core::testing::{FAKE_PRESENT, FakeKeys};
use rsauth_core::values::base64;
use rsauth_core::{AuthConfig, AuthConfigBuilder, AuthMethod, MfaConfig, WebAuthnConfig};
use serde_json::{Value, json};

use crate::support::{App, PASSWORD, delete, get, post};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn settings(methods: Vec<AuthMethod>, reset: bool) -> AuthConfigBuilder {
    let relying_party =
        WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
            .build()
            .expect("valid relying party");
    AuthConfig::builder().methods(methods).mfa(
        MfaConfig::builder(KEY)
            .webauthn(relying_party)
            .admin_reset(reset)
            .build()
            .expect("valid settings"),
    )
}

fn on() -> AuthConfigBuilder {
    settings(vec![AuthMethod::Password, AuthMethod::Passkey], false)
}

fn challenge(options: &Value) -> Vec<u8> {
    let text = options["challenge"].as_str().expect("challenge");
    base64::decode(text).expect("base64url")
}

/// A fake authenticator with the user handle it stored at registration.
struct SoftKey {
    id: Vec<u8>,
    public: Vec<u8>,
    handle: String,
}

impl SoftKey {
    fn new(name: &str) -> Self {
        Self {
            id: format!("id-{name}").into_bytes(),
            public: format!("public-{name}").into_bytes(),
            handle: String::new(),
        }
    }

    fn credential_id(&self) -> String {
        base64::encode(&self.id)
    }

    /// `AuthenticationResponseJSON` with the user verified, for `options`.
    fn assertion(&self, options: &Value, count: u32, flags: u8) -> Value {
        let assertion =
            FakeKeys::flagged(&self.id, &self.public, &challenge(options), count, flags);
        json!({
            "id": self.credential_id(),
            "rawId": self.credential_id(),
            "type": "public-key",
            "response": {
                "clientDataJSON": base64::encode(&assertion.client_data),
                "authenticatorData": base64::encode(&assertion.authenticator_data),
                "signature": base64::encode(&assertion.signature),
                "userHandle": self.handle,
            },
            "clientExtensionResults": {},
        })
    }
}

/// Registers `key` as a sign-in passkey for the caller with `token`; returns the stored key.
async fn register(app: &App, token: &str, key: &mut SoftKey) -> Value {
    let options = app
        .send(
            post("/auth/mfa/webauthn/register/begin")
                .token(token)
                .json(json!({ "passkey": true })),
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let data = &options.body["data"];
    assert_eq!(data["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(data["authenticatorSelection"]["requireResidentKey"], true);
    assert_eq!(
        data["authenticatorSelection"]["userVerification"],
        "required"
    );
    key.handle = data["user"]["id"].as_str().expect("handle").to_owned();
    let attestation = FakeKeys::attestation(&key.id, &key.public, &challenge(data));
    let credential = json!({
        "id": key.credential_id(),
        "rawId": key.credential_id(),
        "type": "public-key",
        "response": {
            "clientDataJSON": base64::encode(&attestation.client_data),
            "attestationObject": base64::encode(&attestation.attestation_object),
            "transports": ["internal", "hybrid"],
        },
        "clientExtensionResults": { "credProps": { "rk": true } },
    });
    let reply = app
        .send(
            post("/auth/mfa/webauthn/register/finish")
                .token(token)
                .json(json!({ "credential": credential, "passkey": true })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    reply.body["data"].clone()
}

/// A whole passkey sign-in; the finish reply.
async fn sign_in(app: &App, key: &SoftKey, count: u32) -> crate::support::Reply {
    let begin = app.send(post("/auth/passkey/begin")).await;
    assert_eq!(begin.status, StatusCode::OK, "{}", begin.body);
    let data = &begin.body["data"];
    app.send(post("/auth/passkey/finish").json(json!({
        "token": data["token"],
        "credential": key.assertion(&data["options"], count, FAKE_PRESENT | 4),
    })))
    .await
}

#[tokio::test]
async fn while_passkey_is_off_there_are_no_routes() {
    let app = App::with(settings(vec![AuthMethod::Password], false)).await;
    let token = app.root().await;
    for path in ["/auth/passkey/begin", "/auth/passkey/finish"] {
        let reply = app.send(post(path).json(json!({}))).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    let reply = app
        .send(
            post("/auth/mfa/webauthn/register/begin")
                .token(&token)
                .json(json!({ "passkey": true })),
        )
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "METHOD_DISABLED");
    let setup = app.send(get("/auth/setup")).await;
    assert_eq!(setup.body["data"]["methods"], json!(["password"]));
    // The administrator reset is off too.
    let reset = app
        .send(delete("/admin/users/01a21911-ec12-7385-902d-97a55e7cf894/mfa").token(&token))
        .await;
    assert_eq!(reset.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_passkey_signs_in_without_a_username() {
    let app = App::with(on()).await;
    let token = app.root().await;
    let mut key = SoftKey::new("blue");
    let stored = register(&app, &token, &mut key).await;
    assert_eq!(stored["signIn"], true);
    assert_eq!(stored["label"], "Passkey");
    let setup = app.send(get("/auth/setup")).await;
    assert_eq!(
        setup.body["data"]["methods"],
        json!(["password", "passkey"])
    );

    let begin = app.send(post("/auth/passkey/begin")).await;
    assert_eq!(begin.status, StatusCode::OK, "{}", begin.body);
    let data = &begin.body["data"];
    assert_eq!(data["options"]["rpId"], "example.com");
    assert_eq!(data["options"]["allowCredentials"], json!([]));
    assert_eq!(data["options"]["userVerification"], "required");
    assert!(
        data["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );
    let reply = app
        .send(post("/auth/passkey/finish").json(json!({
            "token": data["token"],
            "credential": key.assertion(&data["options"], 1, FAKE_PRESENT | 4),
        })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let session = reply.token();
    let me = app.send(get("/auth/me").token(&session)).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.body);
    assert_eq!(me.body["data"]["username"], "root");
    // Replayed: the ceremony is spent.
    let replay = app
        .send(post("/auth/passkey/finish").json(json!({
            "token": data["token"],
            "credential": key.assertion(&data["options"], 2, FAKE_PRESENT | 4),
        })))
        .await;
    replay.assert_error(StatusCode::UNAUTHORIZED, "PASSKEY_REJECTED");
}

#[tokio::test]
async fn refusals_answer_passkey_rejected() {
    let app = App::with(on()).await;
    let token = app.root().await;
    let mut key = SoftKey::new("blue");
    register(&app, &token, &mut key).await;
    // The user not verified.
    let begin = app.send(post("/auth/passkey/begin")).await;
    let data = &begin.body["data"];
    let reply = app
        .send(post("/auth/passkey/finish").json(json!({
            "token": data["token"],
            "credential": key.assertion(&data["options"], 1, FAKE_PRESENT),
        })))
        .await;
    reply.assert_error(StatusCode::UNAUTHORIZED, "PASSKEY_REJECTED");
    // An unknown credential.
    let stranger = SoftKey::new("stranger");
    sign_in(&app, &stranger, 1)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "PASSKEY_REJECTED");
    // PRF results are a vault secret: refused before anything else.
    let begin = app.send(post("/auth/passkey/begin")).await;
    let data = &begin.body["data"];
    let mut credential = key.assertion(&data["options"], 1, FAKE_PRESENT | 4);
    credential["clientExtensionResults"] =
        json!({ "prf": { "results": { "first": "c2VjcmV0LXByZi1vdXRwdXQ" } } });
    let reply = app
        .send(post("/auth/passkey/finish").json(json!({
            "token": data["token"],
            "credential": credential,
        })))
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    // A sign-in passkey cannot be registered through an enrollment challenge.
    let reply = app
        .send(
            post("/auth/mfa/webauthn/register/begin")
                .json(json!({ "challenge": "anything", "passkey": true })),
        )
        .await;
    reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    // The right one still signs in.
    let reply = sign_in(&app, &key, 1).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn failures_never_answer_mfa_locked() {
    let app = App::with(on()).await;
    let token = app.root().await;
    let mut key = SoftKey::new("blue");
    register(&app, &token, &mut key).await;
    let reply = sign_in(&app, &key, 5).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    // Forged signatures with a known credential id, then signed counters that do not rise
    // (which count toward the account's lockout): past the limit, still `PASSKEY_REJECTED`.
    for _ in 0..6 {
        let begin = app.send(post("/auth/passkey/begin")).await;
        let data = &begin.body["data"];
        let mut credential = key.assertion(&data["options"], 6, FAKE_PRESENT | 4);
        credential["response"]["signature"] = json!(base64::encode(b"forged"));
        let reply = app
            .send(post("/auth/passkey/finish").json(json!({
                "token": data["token"],
                "credential": credential,
            })))
            .await;
        reply.assert_error(StatusCode::UNAUTHORIZED, "PASSKEY_REJECTED");
    }
    for _ in 0..6 {
        sign_in(&app, &key, 5)
            .await
            .assert_error(StatusCode::UNAUTHORIZED, "PASSKEY_REJECTED");
    }
    // The key itself still signs in.
    let reply = sign_in(&app, &key, 6).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn an_administrator_resets_second_factors_when_allowed() {
    let app = App::with(settings(
        vec![AuthMethod::Password, AuthMethod::Passkey],
        true,
    ))
    .await;
    let root = app.root().await;
    let alice = app.create(&root, "alice", "user").await;
    let token = app.login("alice").await;
    let mut key = SoftKey::new("blue");
    register(&app, &token, &mut key).await;
    let session = sign_in(&app, &key, 1).await.token();
    // A user may not; nor may an administrator for their own account.
    let reply = app
        .send(delete(&format!("/admin/users/{alice}/mfa")).token(&session))
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
    let reply = app.send(get("/auth/me").token(&root)).await;
    let own = reply.body["data"]["id"].as_str().expect("id").to_owned();
    let reply = app
        .send(delete(&format!("/admin/users/{own}/mfa")).token(&root))
        .await;
    reply.assert_error(StatusCode::FORBIDDEN, "FORBIDDEN");
    let reply = app
        .send(delete(&format!("/admin/users/{alice}/mfa")).token(&root))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.body);
    let me = app.send(get("/auth/me").token(&session)).await;
    me.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    sign_in(&app, &key, 2)
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "PASSKEY_REJECTED");
    // The password alone signs in again.
    let reply = app.sign_in("alice", PASSWORD).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

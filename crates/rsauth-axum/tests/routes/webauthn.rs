//! Security key routes (ADR-009): mounted only while `AUTH_MFA_WEBAUTHN` is on, options and
//! credentials in WebAuthn Level 3 JSON, registration signed in and through an enrollment
//! challenge, the key as the second step of sign-in and of step-up, changes that need a fresh
//! factor, and failed assertions that lock the second step. The verifier is core's `FakeKeys`.

use axum::http::StatusCode;
use rsauth_core::testing::FakeKeys;
use rsauth_core::values::base64;
use rsauth_core::{AuthConfig, AuthConfigBuilder, MfaBuilder, MfaConfig, Role, WebAuthnConfig};
use serde_json::{Value, json};

use crate::support::{App, PASSWORD, Reply, delete, get, patch, post};

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn relying_party() -> WebAuthnConfig {
    WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
        .name("Example")
        .build()
        .expect("valid relying party")
}

fn keys_on(settings: MfaBuilder) -> AuthConfigBuilder {
    AuthConfig::builder().mfa(
        settings
            .webauthn(relying_party())
            .build()
            .expect("valid settings"),
    )
}

fn on() -> AuthConfigBuilder {
    keys_on(MfaConfig::builder(KEY))
}

fn login_body() -> Value {
    json!({ "username": "root", "password": PASSWORD })
}

/// A fake security key: its credential id and public key.
struct SoftKey {
    id: Vec<u8>,
    public: Vec<u8>,
}

impl SoftKey {
    fn new(name: &str) -> Self {
        Self {
            id: format!("id-{name}").into_bytes(),
            public: format!("public-{name}").into_bytes(),
        }
    }

    fn credential_id(&self) -> String {
        base64::encode(&self.id)
    }

    /// `RegistrationResponseJSON` for the options in `reply`.
    fn registration(&self, options: &Value) -> Value {
        let attestation = FakeKeys::attestation(&self.id, &self.public, &challenge(options));
        json!({
            "id": self.credential_id(),
            "rawId": self.credential_id(),
            "type": "public-key",
            "authenticatorAttachment": "cross-platform",
            "response": {
                "clientDataJSON": base64::encode(&attestation.client_data),
                "attestationObject": base64::encode(&attestation.attestation_object),
                "transports": ["usb", "nfc"],
                "publicKeyAlgorithm": -7,
            },
            "clientExtensionResults": { "credProps": { "rk": true } },
        })
    }

    /// `AuthenticationResponseJSON` for the options in `reply`, with signature counter `count`.
    fn assertion(&self, options: &Value, count: u32) -> Value {
        self.signed(options, count, &self.public)
    }

    /// An assertion signed with `signature` instead of the key's own.
    fn signed(&self, options: &Value, count: u32, signature: &[u8]) -> Value {
        let assertion = FakeKeys::assertion(&self.id, &self.public, &challenge(options), count);
        json!({
            "id": self.credential_id(),
            "rawId": self.credential_id(),
            "type": "public-key",
            "response": {
                "clientDataJSON": base64::encode(&assertion.client_data),
                "authenticatorData": base64::encode(&assertion.authenticator_data),
                "signature": base64::encode(signature),
                "userHandle": null,
            },
            "clientExtensionResults": {},
        })
    }
}

/// The challenge of options in a `{ data }` body.
fn challenge(options: &Value) -> Vec<u8> {
    let text = options["data"]["challenge"].as_str().expect("challenge");
    base64::decode(text).expect("base64url")
}

/// Registers `key` for the caller with `token`; returns the stored key.
async fn register(app: &App, token: &str, key: &SoftKey) -> Value {
    let options = app
        .send(
            post("/auth/mfa/webauthn/register/begin")
                .token(token)
                .json(json!({})),
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let reply = app
        .send(
            post("/auth/mfa/webauthn/register/finish")
                .token(token)
                .json(
                    json!({ "credential": key.registration(&options.body), "label": "Desk key" }),
                ),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    reply.body["data"].clone()
}

/// Signs in with the password and returns the second step's challenge.
async fn first_step(app: &App) -> String {
    let reply = app.send(post("/auth/login").json(login_body())).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    reply.body["data"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned()
}

/// Request options for the second step of sign-in.
async fn sign_in_options(app: &App, challenge: &str) -> Reply {
    let reply = app
        .send(post("/auth/mfa/webauthn/begin").json(json!({ "challenge": challenge })))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply
}

/// Request options for a step-up or a fresh factor.
async fn step_up_options(app: &App, token: &str) -> Reply {
    let reply = app
        .send(post("/auth/mfa/step-up/webauthn/begin").token(token))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply
}

const ROUTES: [&str; 6] = [
    "/auth/mfa/webauthn/begin",
    "/auth/mfa/webauthn/finish",
    "/auth/mfa/step-up/webauthn/begin",
    "/auth/mfa/step-up/webauthn/finish",
    "/auth/mfa/webauthn/register/begin",
    "/auth/mfa/webauthn/register/finish",
];

#[tokio::test]
async fn while_keys_are_off_there_are_no_routes() {
    let mfa_off = App::start().await;
    let keys_off =
        App::with(AuthConfig::builder().mfa(MfaConfig::builder(KEY).build().expect("valid"))).await;
    for app in [&mfa_off, &keys_off] {
        let token = app.root().await;
        for path in ROUTES {
            let reply = app.send(post(path).token(&token).json(json!({}))).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        }
        let list = app.send(get("/auth/mfa/webauthn").token(&token)).await;
        assert_eq!(list.status, StatusCode::NOT_FOUND);
        let id = "01a21911-ec12-7385-902d-97a55e7cf894";
        let path = format!("/auth/mfa/webauthn/{id}");
        let rename = app
            .send(patch(&path).token(&token).json(json!({ "label": "x" })))
            .await;
        assert_eq!(rename.status, StatusCode::NOT_FOUND);
        let remove = app
            .send(delete(&path).token(&token).json(json!({ "code": "1" })))
            .await;
        assert_eq!(remove.status, StatusCode::NOT_FOUND);
    }
    let token = keys_off.login("root").await;
    let me = keys_off.send(get("/auth/me").token(&token)).await;
    assert_eq!(me.body["data"]["mfa"]["factors"], json!([]));
}

#[tokio::test]
async fn a_key_registers_and_signs_in_in_two_steps() {
    let app = App::with(on()).await;
    let token = app.root().await;
    let options = app
        .send(
            post("/auth/mfa/webauthn/register/begin")
                .token(&token)
                .json(json!({})),
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let data = &options.body["data"];
    assert_eq!(
        data["rp"],
        json!({ "id": "example.com", "name": "Example" })
    );
    assert_eq!(data["user"]["name"], "root");
    assert_eq!(
        data["pubKeyCredParams"],
        json!([
            { "type": "public-key", "alg": -7 },
            { "type": "public-key", "alg": -8 },
            { "type": "public-key", "alg": -257 },
        ])
    );
    assert_eq!(data["timeout"], 300_000);
    assert_eq!(data["excludeCredentials"], json!([]));
    assert_eq!(data["attestation"], "none");
    assert_eq!(data["authenticatorSelection"]["residentKey"], "preferred");
    assert_eq!(
        data["authenticatorSelection"]["userVerification"],
        "preferred"
    );
    assert_eq!(data["extensions"], json!({ "credProps": true }));
    let blue = SoftKey::new("blue");
    let reply = app
        .send(
            post("/auth/mfa/webauthn/register/finish")
                .token(&token)
                .json(json!({ "credential": blue.registration(&options.body), "label": " Desk key " })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let key = &reply.body["data"];
    assert_eq!(key["credentialId"], blue.credential_id());
    assert_eq!(key["label"], "Desk key");
    assert_eq!(key["transports"], json!(["usb", "nfc"]));
    assert_eq!(key["discoverable"], true);
    // The ceremony was single use.
    let again = app
        .send(
            post("/auth/mfa/webauthn/register/finish")
                .token(&token)
                .json(json!({ "credential": SoftKey::new("red").registration(&options.body) })),
        )
        .await;
    again.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    let me = app.send(get("/auth/me").token(&token)).await;
    let factors = me.body["data"]["mfa"]["factors"]
        .as_array()
        .expect("factors")
        .clone();
    assert!(factors.contains(&json!("webauthn")), "{factors:?}");
    let list = app.send(get("/auth/mfa/webauthn").token(&token)).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    assert_eq!(list.body["total"], 1);
    assert_eq!(list.body["items"][0]["id"], key["id"]);

    let challenge = first_step(&app).await;
    let options = sign_in_options(&app, &challenge).await;
    let allowed = &options.body["data"]["allowCredentials"];
    assert_eq!(
        allowed,
        &json!([{ "type": "public-key", "id": blue.credential_id(), "transports": ["usb", "nfc"] }])
    );
    assert_eq!(options.body["data"]["rpId"], "example.com");
    let signed = app
        .send(post("/auth/mfa/webauthn/finish").json(
            json!({ "challenge": challenge, "credential": blue.assertion(&options.body, 1) }),
        ))
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    let sessions = app.send(get("/auth/sessions").token(&signed.token())).await;
    let current = sessions.body["items"]
        .as_array()
        .expect("sessions")
        .iter()
        .find(|session| session["current"] == true)
        .expect("current session")
        .clone();
    assert_eq!(current["methods"], json!(["password", "webauthn"]));
    assert_eq!(current["assurance"], "aal2");
    // Registering it again is refused; the list excludes it.
    let options = app
        .send(
            post("/auth/mfa/webauthn/register/begin")
                .token(&signed.token())
                .json(json!({})),
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    assert_eq!(
        options.body["data"]["excludeCredentials"][0]["id"],
        blue.credential_id()
    );
    let twice = app
        .send(
            post("/auth/mfa/webauthn/register/finish")
                .token(&signed.token())
                .json(json!({ "credential": blue.registration(&options.body) })),
        )
        .await;
    twice.assert_error(StatusCode::CONFLICT, "FACTOR_EXISTS");
}

#[tokio::test]
async fn malformed_credentials_fail_validation() {
    let app = App::with(on()).await;
    let token = app.root().await;
    let blue = SoftKey::new("blue");
    register(&app, &token, &blue).await;
    let challenge = first_step(&app).await;
    let options = sign_in_options(&app, &challenge).await;
    let mut other_id = blue.assertion(&options.body, 1);
    other_id["id"] = json!("AQID");
    let mut padded = blue.assertion(&options.body, 1);
    padded["rawId"] = json!(format!("{}==", blue.credential_id()));
    padded["id"] = padded["rawId"].clone();
    let mut kind = blue.assertion(&options.body, 1);
    kind["type"] = json!("password");
    for (credential, field) in [
        (other_id, "credential.id"),
        (padded, "credential.rawId"),
        (kind, "credential.type"),
    ] {
        let reply = app
            .send(
                post("/auth/mfa/webauthn/finish")
                    .json(json!({ "challenge": challenge, "credential": credential })),
            )
            .await;
        reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
        assert_eq!(reply.body["field"], field, "{}", reply.body);
    }
    // A PRF output is a vault secret: a body that carries one fails, so the leak shows in
    // development. `prf.enabled` alone is fine.
    let leak = json!({ "prf": { "results": { "first": base64::encode(&[4; 32]) } } });
    let mut leaked = blue.assertion(&options.body, 1);
    leaked["clientExtensionResults"] = leak.clone();
    let second = app
        .send(
            post("/auth/mfa/webauthn/finish")
                .json(json!({ "challenge": challenge, "credential": leaked })),
        )
        .await;
    let step_up = step_up_options(&app, &token).await;
    let mut leaked = blue.assertion(&step_up.body, 1);
    leaked["clientExtensionResults"] = leak.clone();
    let stepped = app
        .send(
            post("/auth/mfa/step-up/webauthn/finish")
                .token(&token)
                .json(json!({ "credential": leaked.clone() })),
        )
        .await;
    let fresh = app
        .send(
            post("/auth/mfa/step-up")
                .token(&token)
                .json(json!({ "credential": leaked })),
        )
        .await;
    let red = SoftKey::new("red");
    let begin = app
        .send(
            post("/auth/mfa/webauthn/register/begin")
                .token(&token)
                .json(json!({})),
        )
        .await;
    let mut registration = red.registration(&begin.body);
    registration["clientExtensionResults"]["prf"] =
        json!({ "enabled": true, "results": { "first": base64::encode(&[4; 32]) } });
    let registered = app
        .send(
            post("/auth/mfa/webauthn/register/finish")
                .token(&token)
                .json(json!({ "credential": registration })),
        )
        .await;
    for reply in [second, stepped, fresh, registered] {
        reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
        assert_eq!(
            reply.body["field"], "credential.clientExtensionResults.prf",
            "{}",
            reply.body
        );
    }
    let begin = app
        .send(
            post("/auth/mfa/webauthn/register/begin")
                .token(&token)
                .json(json!({})),
        )
        .await;
    let mut enabled = red.registration(&begin.body);
    enabled["clientExtensionResults"]["prf"] = json!({ "enabled": true });
    let registered = app
        .send(
            post("/auth/mfa/webauthn/register/finish")
                .token(&token)
                .json(json!({ "credential": enabled })),
        )
        .await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{}",
        registered.body
    );

    // A fresh factor is a code or a credential, never both or neither.
    let both = json!({ "code": "123456", "credential": blue.assertion(&options.body, 1) });
    for body in [both, json!({})] {
        let reply = app
            .send(post("/auth/mfa/step-up").token(&token).json(body))
            .await;
        reply.assert_error(StatusCode::BAD_REQUEST, "VALIDATION_ERROR");
    }
}

#[tokio::test]
async fn a_key_steps_up_and_proves_changes() {
    let app = App::with(on()).await;
    let token = app.root().await;
    let blue = SoftKey::new("blue");
    let red = SoftKey::new("red");
    let first = register(&app, &token, &blue).await;
    let options = step_up_options(&app, &token).await;
    let stepped = app
        .send(
            post("/auth/mfa/step-up/webauthn/finish")
                .token(&token)
                .json(json!({ "credential": blue.assertion(&options.body, 1) })),
        )
        .await;
    assert_eq!(stepped.status, StatusCode::NO_CONTENT, "{}", stepped.body);
    let second = register(&app, &token, &red).await;
    let path = format!("/auth/mfa/webauthn/{}", second["id"].as_str().expect("id"));
    let renamed = app
        .send(
            patch(&path)
                .token(&token)
                .json(json!({ "label": "Spare key" })),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::NO_CONTENT, "{}", renamed.body);
    let list = app.send(get("/auth/mfa/webauthn").token(&token)).await;
    assert_eq!(list.body["items"][1]["label"], "Spare key");
    // A key's assertion is the fresh factor of a change, here new recovery codes.
    let options = step_up_options(&app, &token).await;
    let codes = app
        .send(
            post("/auth/mfa/recovery-codes")
                .token(&token)
                .json(json!({ "credential": red.assertion(&options.body, 1) })),
        )
        .await;
    assert_eq!(codes.status, StatusCode::OK, "{}", codes.body);
    // A key answering another account's or a spent ceremony does not prove a removal.
    let spent = app
        .send(
            delete(&path)
                .token(&token)
                .json(json!({ "credential": red.assertion(&options.body, 2) })),
        )
        .await;
    spent.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    let options = step_up_options(&app, &token).await;
    let removed = app
        .send(
            delete(&path)
                .token(&token)
                .json(json!({ "credential": blue.assertion(&options.body, 2) })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let list = app.send(get("/auth/mfa/webauthn").token(&token)).await;
    assert_eq!(list.body["total"], 1);
    assert_eq!(list.body["items"][0]["id"], first["id"]);
    let missing = app
        .send(
            delete(&path)
                .token(&token)
                .json(json!({ "code": "123456" })),
        )
        .await;
    missing.assert_error(StatusCode::NOT_FOUND, "ENTITY_NOT_FOUND");
}

#[tokio::test]
async fn a_required_role_enrolls_a_key_through_the_challenge() {
    let app = App::with(keys_on(
        MfaConfig::builder(KEY).required_roles(vec![Role::Administrator]),
    ))
    .await;
    app.root().await;
    let reply = app.send(post("/auth/login").json(login_body())).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{}", reply.body);
    assert_eq!(reply.body["data"]["status"], "mfa_enrollment_required");
    let challenge = reply.body["data"]["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let anonymous = app
        .send(post("/auth/mfa/webauthn/register/begin").json(json!({})))
        .await;
    anonymous.assert_error(StatusCode::UNAUTHORIZED, "UNAUTHORIZED");
    let options = app
        .send(post("/auth/mfa/webauthn/register/begin").json(json!({ "challenge": challenge })))
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let blue = SoftKey::new("blue");
    let signed = app
        .send(post("/auth/mfa/webauthn/register/finish").json(
            json!({ "challenge": challenge, "credential": blue.registration(&options.body) }),
        ))
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    let me = app.send(get("/auth/me").token(&signed.token())).await;
    assert_eq!(me.body["data"]["mfa"]["required"], true);
    // The challenge is spent.
    let again = app
        .send(post("/auth/mfa/webauthn/register/begin").json(json!({ "challenge": challenge })))
        .await;
    again.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    // The only key of a required role stays.
    let options = step_up_options(&app, &signed.token()).await;
    let list = app
        .send(get("/auth/mfa/webauthn").token(&signed.token()))
        .await;
    let path = format!(
        "/auth/mfa/webauthn/{}",
        list.body["items"][0]["id"].as_str().expect("id")
    );
    let last = app
        .send(
            delete(&path)
                .token(&signed.token())
                .json(json!({ "credential": blue.assertion(&options.body, 1) })),
        )
        .await;
    last.assert_error(StatusCode::UNPROCESSABLE_ENTITY, "LAST_FACTOR");
}

#[tokio::test]
async fn failed_assertions_lock_the_second_step() {
    let app = App::with(on()).await;
    let token = app.root().await;
    let blue = SoftKey::new("blue");
    register(&app, &token, &blue).await;
    let challenge = first_step(&app).await;
    for _ in 0..4 {
        let options = sign_in_options(&app, &challenge).await;
        let forged = blue.signed(&options.body, 1, b"forged");
        let reply = app
            .send(
                post("/auth/mfa/webauthn/finish")
                    .json(json!({ "challenge": challenge, "credential": forged })),
            )
            .await;
        reply.assert_error(StatusCode::UNAUTHORIZED, "INVALID_CODE");
    }
    let options = sign_in_options(&app, &challenge).await;
    let forged = blue.signed(&options.body, 1, b"forged");
    let locked = app
        .send(
            post("/auth/mfa/webauthn/finish")
                .json(json!({ "challenge": challenge, "credential": forged })),
        )
        .await;
    locked.assert_error(StatusCode::TOO_MANY_REQUESTS, "MFA_LOCKED");
    assert_eq!(locked.headers["retry-after"], "900");
}

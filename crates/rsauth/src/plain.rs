//! The functions-first flow without any HTTP framework, over core's in-memory fakes: what an
//! application on another framework does by hand. These tests build without the `axum` feature.

use std::net::IpAddr;

use rsauth_core::testing::Fakes;

use crate::fixture::{PASSWORD, SETUP, login, register, sign_in};
use crate::{AuthConfig, AuthError, ClientInfo, IpRange, Role, RsAuth, bearer, client_ip};

const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

async fn build() -> RsAuth {
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .rate_limit_per_minute(1)
        .trusted_proxies(vec!["10.0.0.0/8".parse::<IpRange>().expect("valid range")])
        .build()
        .expect("valid config");
    RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .build()
        .await
        .expect("built")
}

fn ip(value: &str) -> IpAddr {
    value.parse().expect("valid address")
}

#[tokio::test]
async fn registers_signs_in_verifies_and_signs_out_without_a_framework() {
    let auth = build().await;
    // A request through a trusted proxy: the client is the nearest untrusted hop.
    let address = client_ip(
        Some(ip("10.0.0.1")),
        ["198.51.100.7"],
        auth.config().trusted_proxies(),
    );
    assert_eq!(address, Some(ip("198.51.100.7")));
    let client = ClientInfo::new(address, "example-agent/1.0");

    auth.opaque().expect("password sign-in is on by default");
    register(&auth, "root", &client).await;
    let signed = login(&auth, "root", &client).await;

    let header = format!("Bearer {}", signed.token.expose());
    let token = bearer(&header).expect("a bearer token");
    let principal = auth.service().verify(token).await.expect("verified");
    assert_eq!(principal.username.as_str(), "root");
    principal
        .require(Role::Administrator)
        .expect("the first account administers");

    auth.sessions()
        .expect("sessions")
        .logout(&principal)
        .await
        .expect("signed out");
    let error = auth.service().verify(token).await.expect_err("revoked");
    assert!(matches!(error, AuthError::Unauthorized));
    assert_eq!(error.status(), 401);
    assert_eq!(error.code(), "UNAUTHORIZED");
}

#[tokio::test]
async fn the_limiter_answers_429_with_a_wait() {
    let auth = build().await;
    let client = Some(ip("203.0.113.9"));
    auth.limiter().check(client).expect("first request");
    let error = auth.limiter().check(client).expect_err("over the limit");
    assert_eq!(error.status(), 429);
    assert!(error.retry_after_secs().is_some_and(|secs| secs > 0));
    assert_eq!(error.public_message(), error.to_string());
}

/// OpenID Connect sign-in without a framework: the ID token for a session, then the session
/// token on every request. Without the `oidc` feature the builder refuses the method unless the
/// ports bring a verifier.
#[tokio::test]
async fn exchanges_an_oidc_id_token_without_a_framework() {
    use rsauth_core::testing::{FAKE_ISSUER, FakeVerifier};

    use crate::ports::Ports;
    use crate::{AuthMethod, BuildError, OidcConfig};

    let config = || {
        AuthConfig::builder()
            .methods(vec![AuthMethod::Oidc])
            .oidc(
                OidcConfig::builder(FAKE_ISSUER, "my-app")
                    .build()
                    .expect("valid"),
            )
            .setup_token(SETUP)
            .build()
            .expect("valid config")
    };
    let fakes = Fakes::new();
    fakes.oidc.accept(
        "id.jane",
        FakeVerifier::openid("sub-jane", Some("jane"), None, "nonce-1"),
    );
    let auth = RsAuth::builder()
        .ports(fakes.ports())
        .config(config())
        .build()
        .await
        .expect("built");
    assert!(auth.opaque().is_none());
    let client = ClientInfo::new(Some(ip("203.0.113.9")), "example-agent/1.0");
    let signed = auth
        .oidc()
        .expect("oidc sign-in")
        .sign_in("id.jane", "nonce-1", &client)
        .await
        .expect("signed in");
    let header = format!("Bearer {}", signed.token.expose());
    let principal = auth
        .service()
        .identify(bearer(&header).expect("bearer"))
        .await
        .expect("session");
    assert!(principal.pending);
    auth.sessions()
        .expect("sessions")
        .logout(&principal)
        .await
        .expect("signed out");

    // Ports without a verifier: the feature builds the HTTPS one, or the build fails.
    let bare = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .identities(fakes.store.clone());
    // Without a shared record of exchanged ID tokens, the method cannot run.
    let unrecorded = RsAuth::builder()
        .ports(bare.clone())
        .config(config())
        .build()
        .await;
    assert!(matches!(
        unrecorded.err(),
        Some(BuildError::MethodUnavailable { method: "oidc", .. })
    ));
    let bare = bare.replays(fakes.store.clone());
    let built = RsAuth::builder().ports(bare).config(config()).build().await;
    if cfg!(feature = "oidc") {
        assert!(built.expect("built").oidc().is_some());
    } else {
        assert!(matches!(
            built.err(),
            Some(BuildError::MethodUnavailable { method: "oidc", .. })
        ));
    }
}

/// Email sign-in without a framework: start, answer, deliver, then redeem the mailed code for
/// a session. The builder refuses the method without a mailer.
#[tokio::test]
async fn signs_in_by_email_without_a_framework() {
    use std::sync::Arc;

    use crate::ports::Ports;
    use crate::{AuthMethod, BuildError, EmailConfig, Signups};
    use rsauth_core::testing::FakeMailer;

    let config = || {
        AuthConfig::builder()
            .methods(vec![AuthMethod::Email])
            .email(
                EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
                    .new_accounts(Signups::Open)
                    .build()
                    .expect("valid"),
            )
            .setup_token(SETUP)
            .build()
            .expect("valid config")
    };
    let fakes = Fakes::new();
    let bare = || {
        Ports::new(
            fakes.store.clone(),
            fakes.store.clone(),
            fakes.tokens.clone(),
            fakes.clock.clone(),
        )
        .emails(fakes.store.clone())
    };
    let built = RsAuth::builder()
        .ports(bare())
        .config(config())
        .build()
        .await;
    assert!(matches!(
        built.err(),
        Some(BuildError::MethodUnavailable {
            method: "email",
            ..
        })
    ));
    let mailer = Arc::new(FakeMailer::new());
    let auth = RsAuth::builder()
        .ports(bare())
        .mailer(mailer.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let email = auth.email().expect("email sign-in");
    let client = ClientInfo::new(Some(ip("203.0.113.9")), "example-agent/1.0");
    let delivery = email.start("jane@example.com", &client).expect("started");
    // Answer the client here, then deliver (in a server: `tokio::spawn(delivery.send())`).
    delivery.send().await.expect("delivered");
    let mail = mailer.last("jane@example.com").expect("mailed");
    let signed = email
        .verify_code("jane@example.com", mail.code(), &client)
        .await
        .expect("signed in");
    let header = format!("Bearer {}", signed.token.expose());
    let principal = auth
        .service()
        .verify(bearer(&header).expect("bearer"))
        .await
        .expect("session");
    assert_eq!(principal.method, AuthMethod::Email);
}

#[tokio::test]
async fn the_vault_runs_only_while_it_is_on() {
    let auth = build().await;
    assert!(auth.vault().is_none(), "off by default");
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .vault(true)
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config.clone())
        .build()
        .await
        .expect("built");
    let vault = auth.vault().expect("vault on");
    assert_eq!(
        vault.status(crate::UserId::generate()).await.expect("read"),
        None
    );
    let mut ports = Fakes::new().ports();
    ports.vaults = None;
    let error = RsAuth::builder()
        .ports(ports)
        .config(config)
        .build()
        .await
        .expect_err("no storage");
    assert!(matches!(error, crate::BuildError::VaultUnavailable { .. }));
}

/// Two-factor sign-in by hand: the outcome of the first factor tells the application what to
/// answer, and the second step finishes it.
#[tokio::test]
async fn two_factor_sign_in_runs_without_a_framework() {
    use crate::{MfaConfig, SignIn};
    use rsauth_core::{Clock, totp};

    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .build()
                .expect("valid"),
        )
        .build()
        .expect("valid config");
    let fakes = Fakes::new();
    let auth = RsAuth::builder()
        .ports(fakes.ports())
        .config(config.clone())
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("192.0.2.1")), "example-agent/1.0");
    let mfa = auth.mfa().expect("two-factor on");
    let signed = register(&auth, "root", &client).await;
    let root = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    let setup = mfa.begin(&root).await.expect("begins");
    let secret: Vec<u8> = {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
        for char in setup.secret.bytes() {
            let value = ALPHABET
                .iter()
                .position(|symbol| *symbol == char)
                .expect("base32");
            bits = (bits << 5) | u32::try_from(value).expect("small");
            count += 5;
            if count >= 8 {
                count -= 8;
                bytes.push(u8::try_from((bits >> count) & 0xff).expect("byte"));
            }
        }
        bytes
    };
    let code = |offset: i64| {
        let step = totp::step(fakes.clock.now()) + offset;
        totp::format(totp::code(fakes.tokens.as_ref(), &secret, step))
    };
    mfa.confirm(&root, &code(0), &client)
        .await
        .expect("confirms");
    let outcome = sign_in(&auth, "root", PASSWORD, &client)
        .await
        .expect("correct password");
    let SignIn::MfaRequired(step) = outcome else {
        panic!("a second step");
    };
    let signed = mfa
        .verify(step.challenge.expose(), &code(1), &client)
        .await
        .expect("second factor");
    assert_eq!(signed.session.assurance, crate::Assurance::Aal2);
    // Without storage for it, the builder refuses to start.
    let mut ports = Fakes::new().ports();
    ports.mfa = None;
    let error = RsAuth::builder()
        .ports(ports)
        .config(config)
        .build()
        .await
        .expect_err("no storage");
    assert!(matches!(error, crate::BuildError::MfaUnavailable { .. }));
}

/// Security keys by hand: options for the browser, its JSON fields decoded with
/// `Attestation::decode` and `Assertion::decode`, and the key as the second step of sign-in.
/// The verifier is core's `FakeKeys`.
#[tokio::test]
async fn security_keys_run_without_a_framework() {
    use crate::base64url as base64;
    use crate::{
        Assertion, Attestation, MfaConfig, SignIn, WebAuthnConfig, check_credential, check_prf,
    };
    use rsauth_core::testing::FakeKeys;

    let relying_party =
        WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
            .build()
            .expect("valid relying party");
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .webauthn(relying_party)
                .build()
                .expect("valid"),
        )
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config.clone())
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("192.0.2.1")), "example-agent/1.0");
    let mfa = auth.mfa().expect("two-factor on");
    assert!(mfa.webauthn());
    let signed = register(&auth, "root", &client).await;
    let root = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    // What the browser sends back, as base64url text in `credential.toJSON()`.
    let options = mfa.register_options(&root, false).await.expect("options");
    let made = FakeKeys::attestation(b"key-1", b"public-1", &options.challenge);
    let response = Attestation::decode(
        &base64::encode(&made.credential_id),
        &base64::encode(&made.client_data),
        &base64::encode(&made.attestation_object),
        vec!["usb".to_owned()],
        Some(true),
    )
    .expect("valid fields");
    let key = mfa
        .register(&root, &response, Some("Desk key"), false)
        .await
        .expect("registers");
    assert_eq!(key.label, "Desk key");
    let outcome = sign_in(&auth, "root", PASSWORD, &client)
        .await
        .expect("correct password");
    let SignIn::MfaRequired(step) = outcome else {
        panic!("a second step");
    };
    let options = mfa
        .sign_in_options(step.challenge.expose(), &client)
        .await
        .expect("options");
    assert_eq!(options.allow.len(), 1);
    let asserted = FakeKeys::assertion(b"key-1", b"public-1", &options.challenge, 1);
    let assertion = Assertion::decode(
        &base64::encode(&asserted.credential_id),
        &base64::encode(&asserted.client_data),
        &base64::encode(&asserted.authenticator_data),
        &base64::encode(&asserted.signature),
        None,
    )
    .expect("valid fields");
    let signed = mfa
        .verify(step.challenge.expose(), &assertion, &client)
        .await
        .expect("second factor");
    assert_eq!(signed.session.assurance, crate::Assurance::Aal2);
    let error = Assertion::decode("not base64!", "e30", "AAAA", "AAAA", None).expect_err("bad id");
    assert_eq!(error.code(), "VALIDATION_ERROR");
    let error = check_credential("public-key", "AQID", "AQIE").expect_err("id is not rawId");
    assert_eq!(error.code(), "VALIDATION_ERROR");
    // A body carrying PRF results (a vault secret) is refused by any framework.
    check_prf(false).expect("no PRF results");
    let error = check_prf(true).expect_err("PRF results");
    assert_eq!(error.code(), "VALIDATION_ERROR");
    // Without key storage the builder refuses to start; without a verifier only when the
    // `webauthn` feature cannot supply one.
    let mut ports = Fakes::new().ports();
    ports.passkeys = None;
    let error = RsAuth::builder()
        .ports(ports)
        .config(config.clone())
        .build()
        .await
        .expect_err("no storage");
    assert!(matches!(error, crate::BuildError::MfaUnavailable { .. }));
    let mut ports = Fakes::new().ports();
    ports.webauthn = None;
    let built = RsAuth::builder().ports(ports).config(config).build().await;
    if cfg!(feature = "webauthn") {
        let auth = built.expect("the built-in verifier");
        assert!(auth.mfa().expect("two-factor on").webauthn());
    } else {
        let error = built.expect_err("no verifier");
        assert!(matches!(error, crate::BuildError::MfaUnavailable { .. }));
    }
}

/// Security keys through the JSON of the contracts, as an application on another framework
/// sends and reads it: the options with the core's policy, and the browser's credential with
/// the shape checks.
#[cfg(feature = "contracts")]
#[tokio::test]
async fn security_key_json_runs_without_a_framework() {
    use crate::base64url;
    use crate::contracts::{WebAuthnCreationOptions, WebAuthnRegistration, WebAuthnRequestOptions};
    use crate::{Attestation, MfaConfig, WebAuthnConfig};
    use rsauth_core::testing::FakeKeys;

    let relying_party =
        WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
            .build()
            .expect("valid relying party");
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .webauthn(relying_party)
                .build()
                .expect("valid"),
        )
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("192.0.2.1")), "example-agent/1.0");
    let signed = register(&auth, "root", &client).await;
    let root = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    let mfa = auth.mfa().expect("two-factor on");
    let options = mfa.register_options(&root, false).await.expect("options");
    let json = serde_json::to_value(WebAuthnCreationOptions::from(&options)).expect("json");
    assert_eq!(json["attestation"], "none");
    assert_eq!(json["authenticatorSelection"]["residentKey"], "preferred");
    assert_eq!(
        json["authenticatorSelection"]["userVerification"],
        "preferred"
    );
    assert_eq!(json["extensions"]["credProps"], true);
    assert_eq!(json["challenge"], base64url::encode(&options.challenge));
    let made = FakeKeys::attestation(b"key-1", b"public-1", &options.challenge);
    let raw_id = base64url::encode(&made.credential_id);
    let browser = |id: &str, kind: &str| {
        serde_json::from_value::<WebAuthnRegistration>(serde_json::json!({
            "id": id,
            "rawId": raw_id,
            "type": kind,
            "response": {
                "clientDataJSON": base64url::encode(&made.client_data),
                "attestationObject": base64url::encode(&made.attestation_object),
                "transports": ["usb"],
            },
            "clientExtensionResults": { "credProps": { "rk": true } },
        }))
        .expect("valid json")
    };
    for (id, kind) in [("AQID", "public-key"), (raw_id.as_str(), "password")] {
        let error = Attestation::try_from(&browser(id, kind)).expect_err("refused");
        assert_eq!(error.code(), "VALIDATION_ERROR");
    }
    let mut leaked = browser(&raw_id, "public-key");
    leaked.client_extension_results.prf = Some(crate::contracts::WebAuthnPrfOutputs {
        enabled: Some(true),
        results: true,
    });
    let error = Attestation::try_from(&leaked).expect_err("PRF results");
    assert_eq!(error.code(), "VALIDATION_ERROR");
    let response = Attestation::try_from(&browser(&raw_id, "public-key")).expect("valid");
    assert_eq!(response.discoverable, Some(true));
    let key = mfa
        .register(&root, &response, None, false)
        .await
        .expect("registers");
    let options = mfa.step_up_options(&root).await.expect("options");
    let json = serde_json::to_value(WebAuthnRequestOptions::from(&options)).expect("json");
    assert_eq!(
        json["allowCredentials"][0]["id"],
        base64url::encode(&key.credential_id)
    );
    assert_eq!(json["allowCredentials"][0]["type"], "public-key");
    assert_eq!(json["userVerification"], "preferred");
}

/// The client and the server accept the same Argon2id parameters at every edge, so a slot one
/// side makes the other never refuses.
#[cfg(feature = "vault")]
#[test]
fn the_client_and_the_server_agree_on_kdf_bounds() {
    use rsauth_core::values::{MAX_LANES, MAX_MEMORY, MAX_PASSES, MIN_MEMORY};

    let salt = rsauth_core::values::base64::encode(&[1; 16]);
    let memories = [
        MIN_MEMORY - 1,
        MIN_MEMORY,
        65536,
        MAX_MEMORY,
        MAX_MEMORY + 1,
    ];
    let passes = [0, 1, MAX_PASSES, MAX_PASSES + 1];
    let lanes = [0, 1, MAX_LANES, MAX_LANES + 1];
    for &m in &memories {
        for &t in &passes {
            for &p in &lanes {
                let client = crate::vault::KdfParams {
                    alg: "argon2id".to_owned(),
                    m,
                    t,
                    p,
                    salt: salt.clone(),
                }
                .check()
                .is_ok();
                let server =
                    rsauth_core::KdfParams::parse("argon2id", m, t, p, &salt, "kdf").is_ok();
                assert_eq!(client, server, "m {m}, t {t}, p {p}");
            }
        }
    }
    assert_eq!(rsauth_vault::kdf::MIN_MEMORY, MIN_MEMORY);
    assert_eq!(rsauth_vault::kdf::MAX_MEMORY, MAX_MEMORY);
    assert_eq!(rsauth_vault::kdf::MAX_PASSES, MAX_PASSES);
    assert_eq!(rsauth_vault::kdf::MAX_LANES, MAX_LANES);
}

/// The client and the server write the same base64url and refuse the same non-canonical text
/// (padding, standard alphabet, stray bits, whitespace).
#[cfg(feature = "vault")]
#[test]
fn the_client_and_the_server_agree_on_base64() {
    use rsauth_core::values::base64;

    for length in 0..70usize {
        let bytes: Vec<u8> = (0..length)
            .map(|index| (index * 37 + length) as u8)
            .collect();
        let text = crate::vault::encoding::encode(&bytes);
        assert_eq!(text, base64::encode(&bytes));
        assert_eq!(base64::decode(&text).as_deref(), Some(bytes.as_slice()));
        assert_eq!(
            crate::vault::encoding::decode(&text, "x").ok().as_deref(),
            Some(bytes.as_slice())
        );
    }
    for text in [
        "AQ==", "AQ=", "a+b/", "AR", "AB", "A", " AQ", "AQ\n", "A Q", "AQ.", "\u{e9}",
    ] {
        let client = crate::vault::encoding::decode(text, "x").ok();
        let server = base64::decode(text);
        assert_eq!(client, server, "{text:?}");
    }
}

/// What the client library makes, the service accepts, and what the service stores, the client
/// checks: the two halves agree on the formats, the sort order, and the proof.
#[cfg(all(feature = "vault", feature = "crypto"))]
#[tokio::test]
async fn the_client_library_and_the_service_agree() {
    use crate::vault::{Header, Keys, RecoveryKey, Secret, new_id, prf, unlock};
    use crate::{NewVault, SlotInput, VaultChange};

    fn input(slot: &crate::vault::Slot) -> SlotInput {
        let kind = serde_json::to_value(slot.kind).expect("kind");
        let input = SlotInput::new(
            slot.id.clone(),
            kind.as_str().expect("text"),
            slot.scheme.clone(),
            slot.label.clone(),
            slot.wrap.clone(),
        );
        let input = match (&slot.prf_salt, &slot.credential_id) {
            (Some(salt), Some(id)) => input.security_key(salt.clone(), id.clone()),
            _ => input,
        };
        let input = match &slot.salt {
            Some(salt) => input.password(salt.clone()),
            None => input,
        };
        match &slot.rp_id {
            Some(rp_id) => input.rp_id(rp_id.clone()),
            None => input,
        }
    }

    /// The stored vault as the server's response carries it.
    fn header(vault: &crate::Vault) -> Header {
        Header {
            scheme: vault.scheme.as_str().to_owned(),
            kid: vault.kid.as_str().to_owned(),
            epoch: vault.epoch,
            verifier: vault.verifier.as_str().to_owned(),
            seal: vault.seal.as_str().to_owned(),
            slots: vault
                .slots
                .iter()
                .map(|slot| crate::vault::Slot {
                    id: slot.id.to_string(),
                    kind: serde_json::from_value(serde_json::json!(slot.kind.as_str()))
                        .expect("kind"),
                    scheme: slot.scheme.as_str().to_owned(),
                    label: slot.label.as_str().to_owned(),
                    wrap: slot.wrap.as_str().to_owned(),
                    kdf: None,
                    prf_salt: slot.prf_salt.as_ref().map(|salt| salt.as_str().to_owned()),
                    credential_id: slot.credential_id.as_ref().map(|id| id.as_str().to_owned()),
                    rp_id: slot.rp_id.as_ref().map(|id| id.as_str().to_owned()),
                    salt: slot.salt.as_ref().map(|salt| salt.as_str().to_owned()),
                    stale: slot.stale,
                })
                .collect(),
        }
    }

    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .vault(true)
        .build()
        .expect("valid config");
    let fakes = Fakes::new();
    let auth = RsAuth::builder()
        .ports(
            fakes
                .ports()
                .digest(std::sync::Arc::new(crate::ports::ShaDigest)),
        )
        .config(config)
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("192.0.2.1")), "example-agent/1.0");
    let signed = register(&auth, "root", &client).await;
    let caller = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verified");

    let mut counter = 0u8;
    let mut random = move |bytes: &mut [u8]| {
        for byte in bytes {
            counter = counter.wrapping_add(13);
            *byte = counter;
        }
    };
    let keys = Keys::generate(&mut random);
    let recovery = RecoveryKey::generate(&mut random);
    let (first, second) = (new_id(&mut random), new_id(&mut random));
    let slots = vec![
        keys.recovery(&mut random, &first, " Paper ", &recovery)
            .expect("slot"),
        keys.recovery(&mut random, &second, "Safe", &recovery)
            .expect("slot"),
    ];
    let start = auth
        .vault()
        .expect("vault on")
        .next(&caller)
        .await
        .expect("start epoch");
    let request = keys.create(slots, start).expect("request");
    let vault = auth
        .vault()
        .expect("vault on")
        .create(
            &caller,
            NewVault::new(
                request.scheme.clone(),
                request.kid.clone(),
                request.verifier.clone(),
                request.seal.clone(),
                request.slots.iter().map(input).collect(),
            )
            .epoch(request.epoch),
        )
        .await
        .expect("stored");
    let stored = header(&vault);
    keys.check(&stored).expect("the stored header checks");
    let id = stored.slots[0].id.clone();
    let opened = unlock(&stored, &id, &Secret::RecoveryKey(&recovery), None).expect("unlocks");
    assert_eq!(opened.key(), keys.key());

    // A change made by the client is accepted with its proof and checks afterwards.
    let third = new_id(&mut random);
    let added = keys
        .security_key(
            &mut random,
            &third,
            "Key",
            &prf::Target::new(&[4; 32], &[5; 32]).expect("target"),
            &[6; 32],
            "vault.example.com",
        )
        .expect("slot");
    let (change, expected) = keys
        .change(&stored, Some(stored.epoch))
        .remove(id)
        .insert(added.clone())
        .finish()
        .expect("change");
    let mut core = VaultChange::new(change.epoch, change.proof.clone(), change.seal.clone());
    core.add = change.add.iter().map(input).collect();
    core.remove = change.remove.clone();
    let vault = auth
        .vault()
        .expect("vault on")
        .change(&caller, core)
        .await
        .expect("accepted");
    let stored = header(&vault);
    assert_eq!(stored, expected);
    keys.check(&stored).expect("checks");
    // The relying party id comes back as sealed.
    assert!(
        stored
            .slots
            .iter()
            .any(|slot| slot.rp_id.as_deref() == Some("vault.example.com"))
    );
}

/// Passkey sign-in by hand (ADR-015): a sign-in passkey registered through two-factor
/// authentication, then a usernameless ceremony whose JSON fields are decoded with
/// `Assertion::decode`, for an `aal2` session without a second step. The verifier is core's
/// `FakeKeys`.
#[tokio::test]
async fn passkey_sign_in_runs_without_a_framework() {
    use crate::base64url as base64;
    use crate::{Assertion, AuthMethod, MfaConfig, WebAuthnConfig, check_credential, check_prf};
    use rsauth_core::testing::{FAKE_PRESENT, FakeKeys};

    let relying_party =
        WebAuthnConfig::builder("example.com", vec!["https://example.com".to_owned()])
            .build()
            .expect("valid relying party");
    let config = AuthConfig::builder()
        .methods(vec![AuthMethod::Password, AuthMethod::Passkey])
        .setup_token(SETUP)
        .opaque_setup(Fakes::SETUP)
        .mfa(
            MfaConfig::builder("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
                .webauthn(relying_party)
                .build()
                .expect("valid"),
        )
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .build()
        .await
        .expect("built");
    let client = ClientInfo::new(Some(ip("192.0.2.1")), "example-agent/1.0");
    let mfa = auth.mfa().expect("two-factor on");
    let passkey = auth.passkey().expect("passkey sign-in on");
    let signed = register(&auth, "root", &client).await;
    let root = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    let options = mfa.register_options(&root, true).await.expect("options");
    assert_eq!(options.resident(), "required");
    let made = FakeKeys::attestation(b"key-1", b"public-1", &options.challenge);
    let key = mfa
        .register(&root, &made, None, true)
        .await
        .expect("registers");
    assert!(key.sign_in);

    // The sign-in page: begin, then `navigator.credentials.get` with the options, then finish.
    let start = passkey.begin(&client).await.expect("begins");
    assert!(start.options.allow.is_empty());
    let asserted = FakeKeys::flagged(
        b"key-1",
        b"public-1",
        &start.options.challenge,
        1,
        FAKE_PRESENT | 4,
    );
    check_credential("public-key", "a2V5LTE", "a2V5LTE").expect("shape");
    check_prf(false).expect("no PRF results");
    let assertion = Assertion::decode(
        &base64::encode(&asserted.credential_id),
        &base64::encode(&asserted.client_data),
        &base64::encode(&asserted.authenticator_data),
        &base64::encode(&asserted.signature),
        Some(&base64::encode(&options.user_handle)),
    )
    .expect("valid fields");
    let signed = passkey
        .finish(start.token.expose(), &assertion, &client)
        .await
        .expect("signs in");
    let caller = auth
        .service()
        .verify(signed.token.expose())
        .await
        .expect("verifies");
    assert_eq!(caller.method, AuthMethod::Passkey);
    assert_eq!(caller.assurance, crate::Assurance::Aal2);
}

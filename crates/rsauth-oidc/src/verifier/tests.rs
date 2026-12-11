//! `OidcVerifier` against tokens signed with the test keys and a local provider that serves the
//! discovery document and key set: every claim rule, the pinned algorithms, the signature, and
//! the fetch rules (refresh on an unknown key id, size limit, issuer and origin checks).

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use rsauth_core::{AuthError, IdentityVerifier, OidcConfig, Provider};
use serde_json::{Value, json};

use super::*;
use crate::fixture::{
    CLIENT, LocalProvider, NONCE, SUBJECT, claims, discovery, ec_jwk, es256, jwks, rs256, rsa_jwk,
    rsa_public_der, signed,
};

fn config(issuer: &str) -> OidcConfig {
    OidcConfig::builder(issuer, CLIENT).build().expect("valid")
}

fn verifier(provider: &LocalProvider) -> OidcVerifier {
    let source = Arc::new(HttpsDocuments::new().expect("client"));
    OidcVerifier::with_source(&config(&provider.issuer), source)
}

fn now() -> i64 {
    Utc::now().timestamp()
}

fn at(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(seconds, 0).expect("valid time")
}

async fn provider() -> LocalProvider {
    LocalProvider::start(jwks(&[rsa_jwk("rsa-1"), ec_jwk("ec-1")])).await
}

/// Valid claims of `provider` with `change` applied.
fn changed(provider: &LocalProvider, now: i64, change: impl FnOnce(&mut Value)) -> Value {
    let mut claims = claims(&provider.issuer, now);
    change(&mut claims);
    claims
}

/// A change to the claims of a token.
type Change = Box<dyn Fn(&mut Value)>;

async fn refused(verifier: &OidcVerifier, token: &str, now: i64) {
    let error = verifier.verify(token, at(now)).await.expect_err("refused");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
}

#[tokio::test]
async fn accepts_rs256_and_es256_tokens() {
    let provider = provider().await;
    let verifier = verifier(&provider);
    let now = now();
    for token in [
        rs256("rsa-1", &claims(&provider.issuer, now)),
        es256("ec-1", &claims(&provider.issuer, now)),
    ] {
        let identity = verifier.verify(&token, at(now)).await.expect("valid");
        assert_eq!(identity.key.provider, Provider::Oidc);
        assert_eq!(identity.key.tenant, provider.issuer);
        assert_eq!(identity.key.subject, SUBJECT);
        assert_eq!(identity.nonce.as_deref(), Some(NONCE));
        assert_eq!(identity.preferred_username.as_deref(), Some("jane"));
        assert_eq!(identity.name.as_deref(), Some("Jane Doe"));
        assert_eq!(identity.email.as_deref(), Some("Jane.Doe@example.com"));
    }
    assert_eq!(provider.discovery_hits(), 1, "keys are cached");
    assert_eq!(provider.keys_hits(), 1);
}

#[tokio::test]
async fn refuses_tokens_whose_claims_do_not_qualify() {
    let provider = provider().await;
    let verifier = verifier(&provider);
    let now = now();
    let cases: Vec<(&str, Change)> = vec![
        (
            "wrong issuer",
            Box::new(|claims| claims["iss"] = "https://evil.example.com".into()),
        ),
        (
            "issuer with a slash",
            Box::new(|claims| {
                let issuer = format!("{}/", claims["iss"].as_str().expect("set"));
                claims["iss"] = issuer.into();
            }),
        ),
        (
            "wrong audience",
            Box::new(|claims| claims["aud"] = "another-app".into()),
        ),
        (
            "no audience",
            Box::new(|claims| claims["aud"] = Value::Null),
        ),
        (
            "several audiences, no azp",
            Box::new(|claims| claims["aud"] = json!([CLIENT, "another-app"])),
        ),
        (
            "wrong azp",
            Box::new(|claims| claims["azp"] = "another-app".into()),
        ),
        (
            "expired",
            Box::new(move |claims| claims["exp"] = (now - 61).into()),
        ),
        ("no expiry", Box::new(|claims| claims["exp"] = Value::Null)),
        (
            "not yet valid",
            Box::new(move |claims| claims["nbf"] = (now + 120).into()),
        ),
        (
            "issued in the future",
            Box::new(move |claims| claims["iat"] = (now + 120).into()),
        ),
        (
            "issued too long ago",
            Box::new(move |claims| claims["iat"] = (now - 11 * 60 - 61).into()),
        ),
        (
            "no issue time",
            Box::new(|claims| claims["iat"] = Value::Null),
        ),
        ("no subject", Box::new(|claims| claims["sub"] = Value::Null)),
        (
            "empty subject",
            Box::new(|claims| claims["sub"] = "".into()),
        ),
        (
            "long subject",
            Box::new(|claims| claims["sub"] = "s".repeat(256).into()),
        ),
        (
            "subject of the wrong type",
            Box::new(|claims| claims["sub"] = 42.into()),
        ),
    ];
    for (case, change) in cases {
        let claims = changed(&provider, now, change);
        let error = verifier
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect_err(case);
        assert!(
            matches!(error, AuthError::Unauthorized),
            "{case}: {error:?}"
        );
    }
}

#[tokio::test]
async fn accepts_issuer_aliases_and_links_under_the_issuer() {
    let provider = provider().await;
    let alias = provider.issuer.trim_start_matches("http://").to_owned();
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .aliases(vec![alias.clone()])
        .build()
        .expect("valid");
    let source = Arc::new(HttpsDocuments::new().expect("client"));
    let verifier = OidcVerifier::with_source(&config, source);
    let now = now();
    for issuer in [provider.issuer.clone(), alias] {
        let claims = changed(&provider, now, |claims| {
            claims["iss"] = issuer.clone().into()
        });
        let identity = verifier
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect(&issuer);
        assert_eq!(identity.key.tenant, provider.issuer);
    }
    let other = changed(&provider, now, |claims| {
        claims["iss"] = "https://evil.example.com".into();
    });
    refused(&verifier, &rs256("rsa-1", &other), now).await;
    let none = changed(&provider, now, |claims| claims["iss"] = Value::Null);
    refused(&verifier, &rs256("rsa-1", &none), now).await;
}

#[tokio::test]
async fn hosted_domains_require_a_matching_hd_claim() {
    let provider = provider().await;
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .domains(vec!["example.com".to_owned()])
        .build()
        .expect("valid");
    let source = Arc::new(HttpsDocuments::new().expect("client"));
    let checked = OidcVerifier::with_source(&config, source);
    let now = now();
    for domain in ["example.com", "Example.COM"] {
        let claims = changed(&provider, now, |claims| claims["hd"] = domain.into());
        checked
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect(domain);
    }
    let cases: Vec<(&str, Change)> = vec![
        ("no hd", Box::new(|_| {})),
        (
            "other domain",
            Box::new(|claims| claims["hd"] = "example.org".into()),
        ),
        (
            "subdomain",
            Box::new(|claims| claims["hd"] = "mail.example.com".into()),
        ),
        (
            "hd of the wrong type",
            Box::new(|claims| claims["hd"] = 1.into()),
        ),
    ];
    for (case, change) in cases {
        let claims = changed(&provider, now, change);
        let error = checked
            .verify(&rs256("rsa-1", &claims), at(now))
            .await
            .expect_err(case);
        assert!(matches!(error, AuthError::Unauthorized), "{case}");
    }
    // Without hosted domains, `hd` is not read.
    let plain = verifier(&provider);
    let claims = changed(&provider, now, |claims| claims["hd"] = "example.org".into());
    plain
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("hd ignored");
}

#[tokio::test]
async fn tolerates_the_configured_clock_skew() {
    let provider = provider().await;
    let verifier = verifier(&provider);
    let now = now();
    let claims = changed(&provider, now, |claims| {
        claims["exp"] = (now - 30).into();
        claims["nbf"] = (now + 30).into();
        claims["iat"] = (now + 30).into();
    });
    verifier
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("within skew");
    let several = changed(&provider, now, |claims| {
        claims["aud"] = json!([CLIENT, "another-app"]);
        claims["azp"] = CLIENT.into();
    });
    verifier
        .verify(&rs256("rsa-1", &several), at(now))
        .await
        .expect("azp names the client");
}

#[tokio::test]
async fn refuses_unsigned_and_confused_tokens() {
    let provider = provider().await;
    let verifier = verifier(&provider);
    let now = now();
    let claims = claims(&provider.issuer, now);
    // `alg: none` with an empty or made-up signature.
    let none = signed(&json!({ "alg": "none", "kid": "rsa-1" }), &claims);
    refused(&verifier, &none, now).await;
    let (unsigned, _) = none.rsplit_once('.').expect("three parts");
    refused(&verifier, &format!("{unsigned}."), now).await;
    // HS256 with the RSA public key as the HMAC secret.
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","kid":"rsa-1","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("json"));
    let message = format!("{header}.{payload}");
    for secret in [
        rsa_public_der(),
        serde_json::to_vec(&rsa_jwk("rsa-1")).expect("json"),
    ] {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret);
        let tag = ring::hmac::sign(&key, message.as_bytes());
        let token = format!("{message}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()));
        refused(&verifier, &token, now).await;
    }
    // A valid signature by one key, presented under the other key's id or algorithm.
    refused(&verifier, &rs256("ec-1", &claims), now).await;
    refused(&verifier, &es256("rsa-1", &claims), now).await;
    // Tampered claims.
    let token = rs256("rsa-1", &claims);
    let mut parts: Vec<&str> = token.split('.').collect();
    let forged = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&changed(&provider, now, |claims| {
            claims["sub"] = "admin".into()
        }))
        .expect("json"),
    );
    parts[1] = &forged;
    refused(&verifier, &parts.join("."), now).await;
}

#[tokio::test]
async fn only_the_configured_algorithms_are_accepted() {
    let provider = provider().await;
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .algorithms(vec!["RS256".to_owned()])
        .build()
        .expect("valid");
    let verifier =
        OidcVerifier::with_source(&config, Arc::new(HttpsDocuments::new().expect("client")));
    let now = now();
    let claims = claims(&provider.issuer, now);
    verifier
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("RS256");
    refused(&verifier, &es256("ec-1", &claims), now).await;
}

#[tokio::test]
async fn an_unknown_key_id_refreshes_once_per_cooldown() {
    let provider = LocalProvider::start(jwks(&[rsa_jwk("rsa-1")])).await;
    let timing = Timing {
        cooldown: Duration::from_millis(200),
        ..Timing::default()
    };
    let source = Arc::new(HttpsDocuments::new().expect("client"));
    let verifier = Arc::new(OidcVerifier::with_timing(
        &config(&provider.issuer),
        source,
        timing,
    ));
    let now = now();
    let claims = claims(&provider.issuer, now);
    verifier
        .verify(&rs256("rsa-1", &claims), at(now))
        .await
        .expect("valid");
    assert_eq!(provider.keys_hits(), 1);
    // The provider rotates to the EC key; within the cooldown its id is unknown.
    provider.set_keys(jwks(&[rsa_jwk("rsa-1"), ec_jwk("ec-1")]));
    refused(&verifier, &es256("ec-1", &claims), now).await;
    assert_eq!(provider.keys_hits(), 1, "no refresh within the cooldown");
    tokio::time::sleep(Duration::from_millis(250)).await;
    // Many concurrent tokens with new key ids share one refresh.
    let mut running = tokio::task::JoinSet::new();
    for index in 0..8 {
        let verifier = verifier.clone();
        let token = if index == 0 {
            es256("ec-1", &claims)
        } else {
            es256(&format!("made-up-{index}"), &claims)
        };
        running.spawn(async move { verifier.verify(&token, at(now)).await.is_ok() });
    }
    let mut accepted = 0;
    while let Some(result) = running.join_next().await {
        accepted += usize::from(result.expect("no panic"));
    }
    assert_eq!(accepted, 1, "only the rotated key verifies");
    assert_eq!(provider.keys_hits(), 2, "one refresh for every unknown id");
    assert_eq!(
        provider.discovery_hits(),
        2,
        "each refresh reads the discovery document"
    );
    refused(&verifier, &es256("made-up-again", &claims), now).await;
    assert_eq!(provider.keys_hits(), 2);
}

#[tokio::test]
async fn an_oversized_key_set_is_not_read() {
    let padding: Vec<Value> = (0..4000)
        .map(|index| json!({ "kty": "oct", "kid": format!("pad-{index}"), "k": "x".repeat(64) }))
        .collect();
    let mut entries = vec![rsa_jwk("rsa-1")];
    entries.extend(padding);
    let body = jwks(&entries);
    assert!(body.len() > crate::fetch::MAX_BODY_BYTES);
    let provider = LocalProvider::start(body).await;
    let verifier = verifier(&provider);
    let now = now();
    let error = verifier
        .verify(&rs256("rsa-1", &claims(&provider.issuer, now)), at(now))
        .await
        .expect_err("unavailable");
    assert_eq!(error.to_string(), "rsauth.oidc.keys.unavailable");
}

#[tokio::test]
async fn the_discovery_document_must_name_the_issuer_and_its_origin() {
    let provider = provider().await;
    let now = now();
    let token = rs256("rsa-1", &claims(&provider.issuer, now));
    let cases = [
        discovery(
            "https://evil.example.com",
            &format!("{}/jwks", provider.issuer),
        ),
        discovery(&provider.issuer, "https://evil.example.com/jwks"),
        discovery(&provider.issuer, "http://127.0.0.2:1/jwks"),
        b"not json".to_vec(),
    ];
    for document in cases {
        provider.set_discovery(document);
        let verifier = verifier(&provider);
        let error = verifier
            .verify(&token, at(now))
            .await
            .expect_err("unavailable");
        assert_eq!(error.code(), "INTERNAL_ERROR");
    }
    assert_eq!(
        provider.keys_hits(),
        0,
        "no key set fetched from an untrusted document"
    );
}

#[tokio::test]
async fn the_age_limit_follows_the_configuration() {
    let provider = provider().await;
    let config = OidcConfig::builder(provider.issuer.clone(), CLIENT)
        .max_age(TimeDelta::minutes(1))
        .clock_skew(TimeDelta::zero())
        .build()
        .expect("valid");
    let verifier =
        OidcVerifier::with_source(&config, Arc::new(HttpsDocuments::new().expect("client")));
    let now = now();
    let fresh = changed(&provider, now, |claims| claims["iat"] = (now - 60).into());
    verifier
        .verify(&rs256("rsa-1", &fresh), at(now))
        .await
        .expect("one minute old");
    let old = changed(&provider, now, |claims| claims["iat"] = (now - 61).into());
    refused(&verifier, &rs256("rsa-1", &old), now).await;
}

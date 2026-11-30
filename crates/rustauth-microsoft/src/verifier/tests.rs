//! `MicrosoftVerifier` against tokens signed with the test key: every claim rule, the pinned
//! algorithm, and the signature.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::DateTime;
use rustauth_core::{AuthError, IdentityVerifier, MicrosoftConfig, Provider};
use serde_json::{Value, json};

use super::*;
use crate::fixture::{CLIENT, OBJECT, TENANT, claims, fixed, sign, token};

/// A fixed "now" for the tokens (Unix seconds).
const NOW: i64 = 1_800_000_000;

fn verifier() -> MicrosoftVerifier {
    let config = MicrosoftConfig::builder(TENANT, CLIENT)
        .audiences(vec!["api://my-app".to_owned()])
        .build()
        .expect("valid");
    MicrosoftVerifier::with_source(&config, fixed())
}

async fn verify(token: &str) -> Result<Identity, AuthError> {
    verify_at(token, NOW).await
}

async fn verify_at(token: &str, now: i64) -> Result<Identity, AuthError> {
    let now = DateTime::from_timestamp(now, 0).expect("valid time");
    verifier().verify(token, now).await
}

/// A token with `change` applied to valid claims.
fn changed(change: impl FnOnce(&mut Value)) -> String {
    let mut claims = claims(NOW);
    change(&mut claims);
    token(&claims)
}

/// A change to the claims of a token.
type Change = Box<dyn Fn(&mut Value)>;

async fn refused(token: &str) {
    let error = verify(token).await.expect_err("refused");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
}

#[tokio::test]
async fn accepts_a_valid_token() {
    let identity = verify(&token(&claims(NOW))).await.expect("valid");
    assert_eq!(identity.key.provider, Provider::Microsoft);
    assert_eq!(identity.key.tenant, TENANT);
    assert_eq!(identity.key.subject, OBJECT);
    assert_eq!(identity.email.as_deref(), Some("jane.doe@example.com"));
    assert_eq!(identity.name.as_deref(), Some("Jane Doe"));
}

#[tokio::test]
async fn accepts_every_configured_audience() {
    for audience in [
        json!(CLIENT),
        json!(format!("api://{CLIENT}")),
        json!("api://my-app"),
        json!(["other", CLIENT]),
    ] {
        let token = changed(|claims| claims["aud"] = audience.clone());
        assert!(verify(&token).await.is_ok(), "{audience}");
    }
}

#[tokio::test]
async fn refuses_wrong_claims() {
    let cases: Vec<(&str, Change)> = vec![
        ("v1 token", Box::new(|claims| claims["ver"] = "1.0".into())),
        ("no version", Box::new(|claims| claims["ver"] = Value::Null)),
        (
            "v1 issuer",
            Box::new(|claims| claims["iss"] = format!("https://sts.windows.net/{TENANT}/").into()),
        ),
        (
            "other tenant's issuer",
            Box::new(|claims| {
                claims["iss"] =
                    "https://login.microsoftonline.com/00000000-1111-2222-3333-444444444444/v2.0"
                        .into();
            }),
        ),
        (
            "other tenant",
            Box::new(|claims| claims["tid"] = "00000000-1111-2222-3333-444444444444".into()),
        ),
        (
            "other audience",
            Box::new(|claims| claims["aud"] = "api://other".into()),
        ),
        (
            "no audience",
            Box::new(|claims| claims["aud"] = Value::Null),
        ),
        (
            "no scope (app-only)",
            Box::new(|claims| claims["scp"] = Value::Null),
        ),
        (
            "other scope",
            Box::new(|claims| claims["scp"] = "openid User.Read".into()),
        ),
        (
            "scope prefix",
            Box::new(|claims| claims["scp"] = "access_as_user2".into()),
        ),
        (
            "no object id",
            Box::new(|claims| claims["oid"] = Value::Null),
        ),
        (
            "object id not a GUID",
            Box::new(|claims| claims["oid"] = "jane".into()),
        ),
        ("no expiry", Box::new(|claims| claims["exp"] = Value::Null)),
        (
            "expiry of the wrong type",
            Box::new(|claims| claims["exp"] = "later".into()),
        ),
    ];
    for (name, change) in cases {
        let error = verify(&changed(change)).await.expect_err(name);
        assert!(
            matches!(error, AuthError::Unauthorized),
            "{name}: {error:?}"
        );
    }
}

#[tokio::test]
async fn honours_expiry_and_not_before_with_a_minute_of_skew() {
    let token = changed(|claims| {
        claims["exp"] = NOW.into();
        claims["nbf"] = (NOW - 600).into();
    });
    assert!(verify_at(&token, NOW + 59).await.is_ok());
    assert!(verify_at(&token, NOW + 60).await.is_err());
    let early = changed(|claims| claims["nbf"] = (NOW + 60).into());
    assert!(verify_at(&early, NOW).await.is_ok());
    assert!(verify_at(&early, NOW - 1).await.is_err());
}

#[tokio::test]
async fn falls_back_through_the_email_claims() {
    let token = changed(|claims| {
        claims["preferred_username"] = "not an address".into();
        claims["email"] = Value::Null;
        claims["upn"] = "Jane@Example.com".into();
        claims["name"] = "   ".into();
    });
    let identity = verify(&token).await.expect("valid");
    assert_eq!(identity.email.as_deref(), Some("jane@example.com"));
    assert_eq!(identity.name, None);
    let bare = changed(|claims| {
        claims["preferred_username"] = Value::Null;
        claims["name"] = Value::Null;
    });
    let identity = verify(&bare).await.expect("valid");
    assert_eq!(identity.email, None);
}

#[tokio::test]
async fn only_listed_client_apps_get_in_when_a_list_is_set() {
    let web = "bbbbbbbb-0000-4000-8000-000000000001";
    let config = MicrosoftConfig::builder(TENANT, CLIENT)
        .clients(vec![web.to_owned()])
        .build()
        .expect("valid");
    let verifier = MicrosoftVerifier::with_source(&config, fixed());
    let now = DateTime::from_timestamp(NOW, 0).expect("valid time");
    let allowed = changed(|claims| claims["azp"] = web.to_uppercase().into());
    assert!(verifier.verify(&allowed, now).await.is_ok());
    for azp in [
        json!("cccccccc-0000-4000-8000-000000000001"),
        Value::Null,
        json!("web"),
    ] {
        let token = changed(|claims| claims["azp"] = azp.clone());
        let error = verifier.verify(&token, now).await.expect_err("not allowed");
        assert!(matches!(error, AuthError::Unauthorized), "{azp}");
    }
    // Without a list, any app's token passes.
    let other = changed(|claims| claims["azp"] = "cccccccc-0000-4000-8000-000000000001".into());
    assert!(verify(&other).await.is_ok());
}

#[tokio::test]
async fn normalizes_the_object_id() {
    let token = changed(|claims| claims["oid"] = OBJECT.to_uppercase().into());
    assert_eq!(verify(&token).await.expect("valid").key.subject, OBJECT);
}

#[tokio::test]
async fn refuses_a_changed_payload_or_signature() {
    let valid = token(&claims(NOW));
    let parts: Vec<&str> = valid.split('.').collect();
    let mut forged = claims(NOW);
    forged["oid"] = "00000000-0000-0000-0000-000000000001".into();
    let payload = URL_SAFE_NO_PAD.encode(forged.to_string());
    refused(&format!("{}.{payload}.{}", parts[0], parts[2])).await;
    let mut signature = URL_SAFE_NO_PAD.decode(parts[2]).expect("base64");
    signature[10] ^= 1;
    let signature = URL_SAFE_NO_PAD.encode(signature);
    refused(&format!("{}.{}.{signature}", parts[0], parts[1])).await;
}

#[tokio::test]
async fn refuses_other_algorithms_and_unknown_keys() {
    let claims = claims(NOW);
    // An unsigned token, and one "signed" with HMAC under the public key as secret.
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let none = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","kid":"key-1"}"#);
    refused(&format!("{none}.{payload}.c2ln")).await;
    refused(&sign(&json!({ "alg": "HS256", "kid": "key-1" }), &claims)).await;
    refused(&sign(&json!({ "alg": "RS256", "kid": "key-2" }), &claims)).await;
    refused(&sign(&json!({ "alg": "RS256" }), &claims)).await;
    refused("not-a-token").await;
}

#[tokio::test]
async fn keys_that_cannot_be_fetched_are_an_internal_error() {
    struct Down;
    #[async_trait]
    impl KeySource for Down {
        async fn fetch(&self) -> Result<Vec<u8>, rustauth_core::BoxError> {
            Err("unreachable".into())
        }
    }
    let config = MicrosoftConfig::builder(TENANT, CLIENT)
        .build()
        .expect("valid");
    let verifier = MicrosoftVerifier::with_source(&config, Arc::new(Down));
    let now = DateTime::from_timestamp(NOW, 0).expect("valid time");
    let error = verifier
        .verify(&token(&claims(NOW)), now)
        .await
        .expect_err("no keys");
    assert_eq!(error.code(), "INTERNAL_ERROR");
    // A malformed token is refused before any key is needed.
    let error = verifier.verify("a.b", now).await.expect_err("malformed");
    assert!(matches!(error, AuthError::Unauthorized));
}

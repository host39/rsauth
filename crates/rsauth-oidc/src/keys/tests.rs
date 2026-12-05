//! Key set parsing and the key cache with paused time: refresh, cooldown, stale keys, timeouts,
//! and the size limit for custom sources.

use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use serde_json::json;

use super::*;
use crate::fixture::{discovery, ec_jwk, jwks, rsa_jwk};

const ISSUER: &str = "https://auth.example.com";
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);

/// Serves a discovery document for [`ISSUER`] and a key set (or fails), counting key set
/// fetches.
struct Served {
    keys: std::sync::Mutex<Result<Vec<u8>, String>>,
    fetches: AtomicUsize,
}

impl Served {
    fn new(keys: Result<Vec<u8>, String>) -> Arc<Self> {
        Arc::new(Self {
            keys: std::sync::Mutex::new(keys),
            fetches: AtomicUsize::new(0),
        })
    }

    fn set(&self, keys: Result<Vec<u8>, String>) {
        *self.keys.lock().expect("unpoisoned") = keys;
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl DocumentSource for Served {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, BoxError> {
        tokio::task::yield_now().await;
        if url == format!("{ISSUER}/.well-known/openid-configuration") {
            return Ok(discovery(ISSUER, &format!("{ISSUER}/jwks")));
        }
        assert_eq!(
            url,
            format!("{ISSUER}/jwks"),
            "only the named key set is fetched"
        );
        self.fetches.fetch_add(1, Ordering::SeqCst);
        self.keys
            .lock()
            .expect("unpoisoned")
            .clone()
            .map_err(Into::into)
    }
}

fn keys(source: Arc<dyn DocumentSource>) -> Keys {
    let provider = Provider {
        issuer: ISSUER.to_owned(),
        discovery_url: format!("{ISSUER}/.well-known/openid-configuration"),
        keys_url: None,
    };
    Keys::new(source, provider, Timing::default())
}

#[test]
fn keeps_only_usable_signing_keys() {
    let good = rsa_jwk("rsa-1");
    let variant = |kid: &str, change: &dyn Fn(&mut serde_json::Value)| {
        let mut entry = good.clone();
        entry["kid"] = kid.into();
        change(&mut entry);
        entry
    };
    let mut ec_short = ec_jwk("ec-short");
    ec_short["x"] = "AAAA".into();
    let mut ec_curve = ec_jwk("ec-curve");
    ec_curve["crv"] = "P-521".into();
    let entries = [
        good.clone(),
        ec_jwk("ec-1"),
        json!({ "kty": "OKP", "crv": "Ed25519", "kid": "ed-1", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" }),
        variant("enc", &|entry| entry["use"] = "enc".into()),
        variant("no-n", &|entry| entry["n"] = serde_json::Value::Null),
        variant("bad-n", &|entry| entry["n"] = "not base64!".into()),
        variant("", &|_| {}),
        json!({ "kty": "oct", "kid": "hmac", "k": "c2VjcmV0" }),
        ec_short,
        ec_curve,
        json!("not an object"),
    ];
    let parsed = parse(&jwks(&entries)).expect("usable keys");
    let mut ids: Vec<&String> = parsed.keys().collect();
    ids.sort();
    assert_eq!(ids, ["ec-1", "ed-1", "rsa-1"]);
}

#[test]
fn a_set_without_usable_keys_fails() {
    assert!(parse(&jwks(&[])).is_err());
    assert!(parse(b"not json").is_err());
    assert!(parse(br#"{"keys":"none"}"#).is_err());
    assert!(
        parse(&jwks(&[
            json!({ "kty": "oct", "kid": "k", "k": "c2VjcmV0" })
        ]))
        .is_err()
    );
}

#[test]
fn a_key_pinned_to_one_algorithm_verifies_no_other() {
    let parsed = parse(&jwks(&[rsa_jwk("rsa-1")])).expect("valid");
    let key = &parsed["rsa-1"];
    // The entry pins RS256; PS256 with the same key is refused before any check.
    assert!(!key.verify("PS256", b"message", b"signature"));
    assert!(!key.verify("ES256", b"message", b"signature"));
}

/// Lets spawned refresh tasks run (the test runtime has one thread and paused time).
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn fetches_once_and_refreshes_stale_keys_behind_them() {
    let source = Served::new(Ok(jwks(&[rsa_jwk("rsa-1")])));
    let keys = keys(source.clone());
    assert!(keys.get("rsa-1").await.expect("fetched").is_some());
    assert!(keys.get("rsa-1").await.expect("cached").is_some());
    assert_eq!(source.fetches(), 1);
    tokio::time::advance(25 * HOUR).await;
    assert!(keys.get("rsa-1").await.expect("stale").is_some());
    settle().await;
    assert_eq!(source.fetches(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_request_does_not_skip_the_cooldown() {
    let source = Served::new(Ok(jwks(&[rsa_jwk("rsa-1")])));
    let keys = Arc::new(keys(source.clone()));
    keys.get("rsa-1").await.expect("fetched");
    tokio::time::advance(6 * MINUTE).await;
    for _ in 0..20 {
        let request = keys.get("made-up");
        let _ = tokio::time::timeout(Duration::ZERO, request).await;
        settle().await;
    }
    assert_eq!(source.fetches(), 2, "one refresh for all the made-up ids");
}

#[tokio::test(start_paused = true)]
async fn stored_keys_outlive_failed_refreshes_for_a_while() {
    let source = Served::new(Ok(jwks(&[rsa_jwk("rsa-1")])));
    let keys = keys(source.clone());
    keys.get("rsa-1").await.expect("fetched");
    source.set(Err("the provider is down".to_owned()));
    tokio::time::advance(25 * HOUR).await;
    assert!(keys.get("rsa-1").await.expect("stale but usable").is_some());
    settle().await;
    tokio::time::advance(48 * HOUR).await;
    let error = keys.get("rsa-1").await.expect_err("too old");
    assert_eq!(error.to_string(), "rsauth.oidc.keys.unavailable");
}

#[tokio::test(start_paused = true)]
async fn a_slow_or_oversized_source_fails() {
    struct Slow;
    #[async_trait]
    impl DocumentSource for Slow {
        async fn fetch(&self, _url: &str) -> Result<Vec<u8>, BoxError> {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(Vec::new())
        }
    }
    let error = keys(Arc::new(Slow))
        .get("rsa-1")
        .await
        .expect_err("timed out");
    assert_eq!(error.code(), "INTERNAL_ERROR");
    let large = Served::new(Ok(vec![b' '; MAX_BODY_BYTES + 1]));
    let error = keys(large.clone())
        .get("rsa-1")
        .await
        .expect_err("too large");
    assert_eq!(error.code(), "INTERNAL_ERROR");
}

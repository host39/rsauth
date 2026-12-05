//! Test fixtures: a fixed RSA key (generated for these tests only; it signs nothing real), an EC
//! key generated per run, their key set entries, signed tokens, and a local provider that serves
//! a discovery document and a key set over plain HTTP on the loopback interface.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ring::rand::SystemRandom;
use ring::rsa::PublicKeyComponents;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
};
use serde_json::{Value, json};

pub(crate) const CLIENT: &str = "my-app";
pub(crate) const SUBJECT: &str = "0b7a4c1e-jane";
pub(crate) const NONCE: &str = "n-0S6_WzA2Mj";

/// A 2048-bit RSA private key (PKCS#1 DER, base64). Test data only.
const TEST_KEY: [&str; 19] = [
    "MIIEowIBAAKCAQEA1BRcVq/ifka219ba+6fd/cZiUn7fzGdefqS8ao1eYFUP4ZzujJwLRJQFuQB4nNu9z6UfnqKm",
    "35O8q5aJAhtxXRo2+874IvD3VevZDA3sGtaVhZjnqkUgOoxLQUCCxE5rDH7uU13r3avlLvneCXSHm2f/tamKUT/d",
    "N8zNXV1sSQ2c6UxM4Z/VfcyEeOJrRrmHnG/8Lo7GZuqQDRRtUt5tSswHUkd4fK3qS0aKnTzEUBP8TPU+7wCyIukk",
    "h5yPpVf5EUK/zZ6Cnsc/dbZEQyEtFc47UbuyEPJprQuOTKT7TVGEbrZk0E9SdFPU3Omd7Rs66mdqnyL96o6J0g9M",
    "PG+T8QIDAQABAoIBAB43Zm6dcbZPKfb3sEyhvsHNFa4uUIGlirOdkhDWYod0Jyacfup+wyY6ttQEiqrCrjkbDDXE",
    "c+Uv/fYupQetVEoRFZtsAjOsRHkz+ME8bJLoVvZpcjxyy+Q7n+9Emz0P9TWbEibDn3r+ZlF6nVWYikesmiTOapwn",
    "7sNoBSyTxn1j1jtHTurbOFzsqRGgqYv2G6XxG0mM3Vx4tPOujBbnF295n9my+3wuVFNdz+qcNcgFfPW4Ajg2wEuq",
    "lKAVmT+wHUZTQm8xiWiuWDnt/XlfarBRN3zlcVR4siJ1XpSD3CqzXop/3wsQWd7rwLDasJoCwtrjclbiyBeg67ik",
    "wpriuM8CgYEA7JTewv+dFGJB7njhWlU0m62eowkwYe3GkOFSrX6rGLuDWLWX298XffbThN4Kx5/IrTWH4JUYYuui",
    "GCN1tmiCvHGMC4jNaYJv4oDrP1ak8j3rfSeRrt5HGVw5+6UgbNGCYMUYUMd0S2kNGF+QBkHwHfcr6wTH/6TmaBxX",
    "F5hmLuMCgYEA5XylhHMtLNKH8MD+vqZhahn6UM6eiRCWKRRwc9ULospWSQ2XTVm5Ol84W4HciIhza2grT4NLEBQQ",
    "jOoaED2at7mQ/GOGHJKpx3YOHBEhVE6BS/x9izn2Ez3Yr7SDyK/UpLN9YhOznkrg+j3z9hlDMDS8R8mzO7pvr4Fe",
    "WwGEdhsCgYEA2wXjyYGd6d4hjeZJMzkI0EuHPwblzPO1zjFcOpS3T9lhe0H7CipadFqLbkmmjzMlNP4HAmrlvcbK",
    "NTC27J2K020HqzIGgXSponeZ0vSjFkUu+5ojbFIKXrccUxWHlFbOLkqp/Tb6OkpSPktSaginhQZsmVK+2bTPPnlm",
    "Q8jqaOMCgYBzDo2F3KE3qc5SXNDcEVsh8ShZP16o5dIDgqXmzVfqJHwiYFgNhgCiTX9aEb/aDF+h6DZexTrrMsQh",
    "gnXS0rAxkS4p/FQPG1FYGc51L/l/5WRaDpt7JHJFr2pmnaC9C7sXYI5qj+osYOpvTIR2TLAtCSOk8nGUbqL0YW5H",
    "PnmFJQKBgDoVViY4pSHJRBJ631aQIg+LfdfJLMvPQcyDi3w2hxkDzrrvZ6qENRKRRkaumXHEPpt/3OmEN48gHEua",
    "yjH6i9HWD4Sdf2c/cgQI0zAgy5S6RtEfYIZfGYjv5fxNlZLueixm1pRsAwnup9oylFRM8KSAaboRgLyjwOrUbMUw",
    "gocT",
];

fn rsa() -> &'static RsaKeyPair {
    static KEY: OnceLock<RsaKeyPair> = OnceLock::new();
    KEY.get_or_init(|| {
        let der = STANDARD.decode(TEST_KEY.concat()).expect("base64");
        RsaKeyPair::from_der(&der).expect("valid key")
    })
}

/// A P-256 key generated for this test run.
fn ec() -> &'static EcdsaKeyPair {
    static KEY: OnceLock<EcdsaKeyPair> = OnceLock::new();
    KEY.get_or_init(|| {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
            .expect("generated");
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
            .expect("valid key")
    })
}

/// The RSA public key (DER `RSAPublicKey`), for the HMAC confusion test.
pub(crate) fn rsa_public_der() -> Vec<u8> {
    rsa().public().as_ref().to_vec()
}

/// The key set entry of the RSA key under `kid`.
pub(crate) fn rsa_jwk(kid: &str) -> Value {
    let components: PublicKeyComponents<Vec<u8>> = rsa().public().into();
    json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(components.n),
        "e": URL_SAFE_NO_PAD.encode(components.e),
    })
}

/// The key set entry of the EC key under `kid`.
pub(crate) fn ec_jwk(kid: &str) -> Value {
    let point = ec().public_key().as_ref();
    json!({
        "kty": "EC",
        "use": "sig",
        "crv": "P-256",
        "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
    })
}

pub(crate) fn jwks(entries: &[Value]) -> Vec<u8> {
    serde_json::to_vec(&json!({ "keys": entries })).expect("json")
}

/// Valid claims for `issuer` at Unix time `now`.
pub(crate) fn claims(issuer: &str, now: i64) -> Value {
    json!({
        "iss": issuer,
        "sub": SUBJECT,
        "aud": CLIENT,
        "exp": now + 3600,
        "iat": now - 5,
        "auth_time": now - 5,
        "nonce": NONCE,
        "preferred_username": "jane",
        "name": "Jane Doe",
        "email": "Jane.Doe@example.com",
    })
}

/// A compact JWS of `claims` with `header`, signed with the key `alg` names (`RS256` or
/// `ES256`; any other algorithm gets a made-up signature).
pub(crate) fn signed(header: &Value, claims: &Value) -> String {
    let encode = |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("json"));
    let message = format!("{}.{}", encode(header), encode(claims));
    let random = SystemRandom::new();
    let signature = match header["alg"].as_str() {
        Some("RS256") => {
            let mut signature = vec![0; rsa().public().modulus_len()];
            rsa()
                .sign(
                    &RSA_PKCS1_SHA256,
                    &random,
                    message.as_bytes(),
                    &mut signature,
                )
                .expect("signed");
            signature
        }
        Some("ES256") => ec()
            .sign(&random, message.as_bytes())
            .expect("signed")
            .as_ref()
            .to_vec(),
        _ => b"not a signature".to_vec(),
    };
    format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// An RS256 token of `claims` with key id `kid`.
pub(crate) fn rs256(kid: &str, claims: &Value) -> String {
    signed(&json!({ "alg": "RS256", "kid": kid, "typ": "JWT" }), claims)
}

/// An ES256 token of `claims` with key id `kid`.
pub(crate) fn es256(kid: &str, claims: &Value) -> String {
    signed(&json!({ "alg": "ES256", "kid": kid, "typ": "JWT" }), claims)
}

/// What the local provider serves.
struct Served {
    discovery: Vec<u8>,
    keys: Vec<u8>,
}

/// A provider on `http://127.0.0.1:<port>` serving `/.well-known/openid-configuration` and
/// `/jwks`, counting requests. Stops with the test's runtime.
pub(crate) struct LocalProvider {
    pub(crate) issuer: String,
    served: Arc<Mutex<Served>>,
    discovery_hits: Arc<AtomicUsize>,
    keys_hits: Arc<AtomicUsize>,
}

impl LocalProvider {
    /// Starts serving the key set `keys`, with a discovery document that names this issuer and
    /// its `/jwks`.
    pub(crate) async fn start(keys: Vec<u8>) -> Self {
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bound");
        let issuer = format!("http://{}", listener.local_addr().expect("address"));
        let served = Arc::new(Mutex::new(Served {
            discovery: discovery(&issuer, &format!("{issuer}/jwks")),
            keys,
        }));
        let provider = Self {
            issuer,
            served: served.clone(),
            discovery_hits: Arc::new(AtomicUsize::new(0)),
            keys_hits: Arc::new(AtomicUsize::new(0)),
        };
        let (discovery_hits, keys_hits) =
            (provider.discovery_hits.clone(), provider.keys_hits.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let served = served.clone();
                let discovery_hits = discovery_hits.clone();
                let keys_hits = keys_hits.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| {
                        let served = served.lock().unwrap_or_else(PoisonError::into_inner);
                        let body = match request.uri().path() {
                            "/.well-known/openid-configuration" => {
                                discovery_hits.fetch_add(1, Ordering::SeqCst);
                                Some(served.discovery.clone())
                            }
                            "/jwks" => {
                                keys_hits.fetch_add(1, Ordering::SeqCst);
                                Some(served.keys.clone())
                            }
                            _ => None,
                        };
                        let response = match body {
                            Some(body) => Response::new(Full::new(Bytes::from(body))),
                            None => {
                                let mut response = Response::new(Full::new(Bytes::new()));
                                *response.status_mut() = StatusCode::NOT_FOUND;
                                response
                            }
                        };
                        async move { Ok::<_, Infallible>(response) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        provider
    }

    pub(crate) fn set_keys(&self, keys: Vec<u8>) {
        self.served
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys = keys;
    }

    pub(crate) fn set_discovery(&self, discovery: Vec<u8>) {
        self.served
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .discovery = discovery;
    }

    /// Key set fetches so far.
    pub(crate) fn keys_hits(&self) -> usize {
        self.keys_hits.load(Ordering::SeqCst)
    }

    /// Discovery document fetches so far.
    pub(crate) fn discovery_hits(&self) -> usize {
        self.discovery_hits.load(Ordering::SeqCst)
    }
}

/// A discovery document for `issuer` naming `jwks_uri`.
pub(crate) fn discovery(issuer: &str, jwks_uri: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "issuer": issuer,
        "jwks_uri": jwks_uri,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
    }))
    .expect("json")
}

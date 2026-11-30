//! Test fixtures: a fixed RSA key (generated for these tests only; it signs nothing real), its
//! key set entry, and signed tokens with adjustable claims.

use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::rsa::PublicKeyComponents;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use rustauth_core::BoxError;
use serde_json::{Value, json};

use crate::fetch::KeySource;

pub(crate) const TENANT: &str = "11111111-2222-3333-4444-555555555555";
pub(crate) const CLIENT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
pub(crate) const ISSUER: &str =
    "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0";
pub(crate) const OBJECT: &str = "99999999-8888-7777-6666-555555555555";

/// A 2048-bit RSA private key (PKCS#1 DER, base64). Test data only.
const TEST_KEY: [&str; 19] = [
    "MIIEpAIBAAKCAQEAuTm0unFUJ6QDm1/AgVgq+wesq3DT94yBWa+4AMZMP2gC+vHgj3YODro0HrhoPadr4Z8uayo2",
    "Jl7+moWMEhhfxgBqf7rw4QborxMC4SJr2ZSOppdcJiX6CtXOhr02aM62His6+3V+dYARrbXIx9ZLxJ/ety8Meayr",
    "W5+IIKaMMPrTvgpeu2RGkX7EfpENNG8RywoHrAWElVvq87DQaS+LLSn8I8Ja0h+OCC3UaESsC3rjh2Mw8sRtpn7o",
    "ruOwD5gFXZTk7hLIjh7xqLm2kWUf6WqgQ5s57jveJCdJRDfO+F3rK/CesZMyuq0isfqAsJEV26ioNhmZHZJ5HMPI",
    "+pZFaQIDAQABAoIBAAK9Q+fzcfxnbf9tKKnpk4fRWkWNnVI9e2wdGmcch6hZVhRY4Z3AvMcV2QcD8tRQdqeMmSfH",
    "cd60I41XRwLObpvn8ETfqN0w+FVA6PUojMvYAsVGSdnk2QWYmdL0geIOl3/rMDifWlFUWKYNdn69TTugxHNZS65N",
    "p1Wm/YMqGtzea2ea3dMvZamDd4aZYizvlkdF2QbNpHG0L2mNe+DD4oQhTzFT8NRSV8XiCYkhWxguaN1TZ/3QvK45",
    "T8xYcVgBAwAqs4F/TLbeJazMc2z4alP9WicjWih+oB6+MBZTBm/E5teyQkq9pCEGmhP9oYBeJc3QScQ4KfjUsYzW",
    "IYurHjkCgYEA3OLO8cgb13Y3J7H3f/cz/mMJx8X8FlCtCr8wGVKfUW09o47Oo5KzF3f5zQ/xx/N8I2YekjSv81OW",
    "WEZ96RvrjrdM5O2DA/GgsN9I9X7eL+c2yRs3TD5rGG2R+FrRP5c2hFaK90KXACXhEj1VjtLWluFk2bn92Y00CXA0",
    "JGo3qZUCgYEA1qunKeJCMmqUk8rssBBCi/tQnVU+AXilh798rv4vf6j0gqN2GY6CqzSlQ3W9q7OnB+a8kGdOljDS",
    "EoKWi+hEMapZKqiz80O9Qybj6mcLpM9+11GefruJyfTV8tgmYQAc0yJ6QAu3vnikVHGWPmtJhyG39zzMT2iS/Boi",
    "bCxRv4UCgYAegkVLJ/SQggeEOBSTXDWWQV+sdDApdOMxxM6D8OGIgaot2R+5gB20dCHQrQ8cKwlOamB2mUhkN3tg",
    "nfvuIqkagT7hr9yUwt8LDwwovGk7/JeYl2W/5i8spJWw0/pq6hvhk4KGPHBW2OSJfGdA3uY82MzxNbtWPSae1xyc",
    "mv8tMQKBgQC6xBjprboeFvAxLSmDfIIJO5tFZvZNXWPWmNinfupgTOR+DC0hywUQYvstl/BuxBycGTkRAXAz50G9",
    "bPQBwRAjjauKG8CD8vlkxR8hvok42HXoa1BTvmIA3QyO/VNWrTxmzOZDdm5kPp3qAfDPWZRdBw8BAVpX9Al9YFd2",
    "eZCd6QKBgQCrSVz9gh9UORQnIGhp+VlIKsElgLWzTojfHfp9D19UlNwpxLqtUPusYezCMeT3LncwcDXeLzsctSCB",
    "IAEu0L+gLv5qqgQZeY27JTHiOAfKi6sHMfqToEIAb8JZzrQOA0y3BZOjR9AYQCujABgSS7RCBMT3vXdY6c8JMg+r",
    "fJilfA==",
];

pub(crate) struct TestKey(RsaKeyPair);

impl TestKey {
    /// The RS256 signature of `message`.
    pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; self.0.public().modulus_len()];
        self.0
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                message,
                &mut signature,
            )
            .expect("signed");
        signature
    }
}

pub(crate) fn test_key() -> &'static TestKey {
    static KEY: OnceLock<TestKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let der = STANDARD.decode(TEST_KEY.concat()).expect("base64");
        TestKey(RsaKeyPair::from_der(&der).expect("valid key"))
    })
}

/// The key set entry of the test key under `kid`.
pub(crate) fn jwks(kid: &str) -> Value {
    let components: PublicKeyComponents<Vec<u8>> = test_key().0.public().into();
    json!({
        "kty": "RSA",
        "use": "sig",
        "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(components.n),
        "e": URL_SAFE_NO_PAD.encode(components.e),
        "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
    })
}

/// The claims of a valid token at Unix time `now`.
pub(crate) fn claims(now: i64) -> Value {
    json!({
        "ver": "2.0",
        "iss": ISSUER,
        "aud": CLIENT,
        "tid": TENANT,
        "oid": OBJECT,
        "scp": "openid access_as_user",
        "iat": now - 60,
        "nbf": now - 60,
        "exp": now + 3600,
        "preferred_username": "Jane.Doe@Example.com",
        "name": "Jane Doe",
    })
}

/// A token with `header` and `claims`, signed with the test key.
pub(crate) fn sign(header: &Value, claims: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(header.to_string());
    let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signed = format!("{header}.{claims}");
    let signature = URL_SAFE_NO_PAD.encode(test_key().sign(signed.as_bytes()));
    format!("{signed}.{signature}")
}

/// A token with `claims`, signed with the test key under key id `key-1`.
pub(crate) fn token(claims: &Value) -> String {
    sign(
        &json!({ "alg": "RS256", "typ": "JWT", "kid": "key-1" }),
        claims,
    )
}

/// A key source that serves the test key as `key-1`.
pub(crate) struct Fixed;

#[async_trait]
impl KeySource for Fixed {
    async fn fetch(&self) -> Result<Vec<u8>, BoxError> {
        Ok(serde_json::to_vec(&json!({ "keys": [jwks("key-1")] }))?)
    }
}

pub(crate) fn fixed() -> Arc<Fixed> {
    Arc::new(Fixed)
}

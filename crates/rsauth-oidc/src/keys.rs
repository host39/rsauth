//! The provider's signing keys: parsed from the JSON Web Key Set its discovery document names,
//! and cached.
//!
//! Keys are fresh for a day; after that the stored keys keep answering while one refresh runs in
//! the background. A token signed with a key id the cache does not know (providers rotate keys)
//! refreshes the set, at most once per cooldown, so a flood of tokens with made-up key ids cannot
//! make the library hammer the provider. A refresh fetches the discovery document and then the
//! key set, in its own task that holds the refresh lock until it ends, so concurrent requests
//! wait for one fetch and a cancelled request cannot abort it and skip the cooldown. When a
//! refresh fails, the stored keys stay in use for up to three days after their fetch.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, RsaPublicKeyComponents, UnparsedPublicKey,
};
use rsauth_core::{AuthError, AuthResult, BoxError};
use serde::Deserialize;
use tokio::time::Instant;

use crate::discovery;
use crate::fetch::{DocumentSource, MAX_BODY_BYTES};

/// Most keys kept from one set.
const MAX_KEYS: usize = 64;

/// One public signing key of the provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Key {
    kind: Kind,
    /// The algorithm the key set pins it to, if any.
    alg: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Kind {
    /// Big-endian modulus and exponent.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// An uncompressed point (`04 || x || y`) on P-256.
    P256(Vec<u8>),
    /// An uncompressed point on P-384.
    P384(Vec<u8>),
    /// An Ed25519 public key.
    Ed25519(Vec<u8>),
}

impl Key {
    /// Whether `signature` is this key's signature of `message` with `alg`. False when the key
    /// cannot sign with `alg` (another key type or curve, or the key set pins another
    /// algorithm). RSA moduli below 2048 bits are refused.
    pub(crate) fn verify(&self, alg: &str, message: &[u8], signature: &[u8]) -> bool {
        if self.alg.as_deref().is_some_and(|pinned| pinned != alg) {
            return false;
        }
        match (&self.kind, alg) {
            (Kind::Rsa { n, e }, _) => {
                let algorithm = match alg {
                    "RS256" => &RSA_PKCS1_2048_8192_SHA256,
                    "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &RSA_PKCS1_2048_8192_SHA512,
                    "PS256" => &RSA_PSS_2048_8192_SHA256,
                    "PS384" => &RSA_PSS_2048_8192_SHA384,
                    "PS512" => &RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                RsaPublicKeyComponents { n, e }
                    .verify(algorithm, message, signature)
                    .is_ok()
            }
            (Kind::P256(point), "ES256") => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok(),
            (Kind::P384(point), "ES384") => UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
                .verify(message, signature)
                .is_ok(),
            (Kind::Ed25519(public), "EdDSA") => UnparsedPublicKey::new(&ED25519, public)
                .verify(message, signature)
                .is_ok(),
            _ => false,
        }
    }
}

/// One entry of a key set; only the members RsAuth reads.
#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Deserialize)]
struct Set {
    keys: Vec<serde_json::Value>,
}

fn bytes(value: Option<&String>) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value?)
        .ok()
        .filter(|bytes| !bytes.is_empty())
}

/// The key of one entry, or `None` for entries RsAuth cannot use (encryption keys, symmetric
/// keys, unknown types or curves, malformed members).
fn key(jwk: &Jwk) -> Option<Key> {
    if jwk.usage.as_deref().is_some_and(|usage| usage != "sig") {
        return None;
    }
    let kind = match (jwk.kty.as_str(), jwk.crv.as_deref()) {
        ("RSA", _) => Kind::Rsa {
            n: bytes(jwk.n.as_ref())?,
            e: bytes(jwk.e.as_ref())?,
        },
        ("EC", Some(curve @ ("P-256" | "P-384"))) => {
            let size = if curve == "P-256" { 32 } else { 48 };
            let (x, y) = (bytes(jwk.x.as_ref())?, bytes(jwk.y.as_ref())?);
            if x.len() != size || y.len() != size {
                return None;
            }
            let mut point = Vec::with_capacity(1 + 2 * size);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            if curve == "P-256" {
                Kind::P256(point)
            } else {
                Kind::P384(point)
            }
        }
        ("OKP", Some("Ed25519")) => {
            let x = bytes(jwk.x.as_ref())?;
            if x.len() != 32 {
                return None;
            }
            Kind::Ed25519(x)
        }
        _ => return None,
    };
    Some(Key {
        kind,
        alg: jwk.alg.clone(),
    })
}

/// The signing keys of a key set, by key id. Entries without a key id and the ones [`key`]
/// skips are left out; the first entry of a repeated key id wins. Fails when none is left.
pub(crate) fn parse(body: &[u8]) -> Result<HashMap<String, Key>, BoxError> {
    let set: Set = serde_json::from_slice(body)?;
    let mut keys = HashMap::new();
    for value in set.keys {
        if keys.len() == MAX_KEYS {
            break;
        }
        let Ok(jwk) = serde_json::from_value::<Jwk>(value) else {
            continue;
        };
        let Some(kid) = jwk.kid.clone().filter(|kid| !kid.is_empty()) else {
            continue;
        };
        if let Some(key) = key(&jwk) {
            keys.entry(kid).or_insert(key);
        }
    }
    if keys.is_empty() {
        return Err("the key set holds no usable signing key".into());
    }
    Ok(keys)
}

/// How long keys stay fresh, how long stored keys are used while refreshes fail, how often a
/// refresh may be tried, and how long a refresh (both documents) may take.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    pub(crate) fresh: Duration,
    pub(crate) stale: Duration,
    pub(crate) cooldown: Duration,
    pub(crate) timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            fresh: Duration::from_secs(24 * 60 * 60),
            stale: Duration::from_secs(72 * 60 * 60),
            cooldown: Duration::from_secs(5 * 60),
            timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Default)]
struct State {
    keys: Arc<HashMap<String, Key>>,
    /// When the stored keys were fetched.
    fetched: Option<Instant>,
    /// When the last refresh started, whether it worked or not.
    attempted: Option<Instant>,
}

/// What the stored keys say about a key id.
#[derive(Debug, Eq, PartialEq)]
enum Lookup {
    Found(Key),
    /// Usable but no longer fresh, and a refresh may start: answer with it, refresh behind.
    Stale(Key),
    /// The stored keys are usable but do not hold the id.
    Unknown,
    /// No usable keys are stored and no refresh may be tried yet.
    Unavailable,
    /// Wait for a refresh: the id is unknown, or no usable keys are stored.
    Refresh,
}

impl State {
    fn lookup(&self, kid: &str, now: Instant, timing: &Timing, may_refresh: bool) -> Lookup {
        let age = self.fetched.map(|fetched| now.duration_since(fetched));
        let fresh = age.is_some_and(|age| age < timing.fresh);
        let usable = age.is_some_and(|age| age < timing.stale);
        let cooled = may_refresh
            && self
                .attempted
                .is_none_or(|attempted| now.duration_since(attempted) >= timing.cooldown);
        let key = if usable { self.keys.get(kid) } else { None };
        match key {
            Some(key) if fresh || !cooled => Lookup::Found(key.clone()),
            Some(key) => Lookup::Stale(key.clone()),
            None if cooled => Lookup::Refresh,
            None if usable => Lookup::Unknown,
            None => Lookup::Unavailable,
        }
    }
}

/// Where the provider's documents are, and what they must say.
pub(crate) struct Provider {
    /// The configured issuer, compared exactly.
    pub(crate) issuer: String,
    pub(crate) discovery_url: String,
    /// The key set URL the operator pinned for keys on another origin.
    pub(crate) keys_url: Option<String>,
}

/// What a refresh task needs, shared with the cache.
struct Inner {
    source: Arc<dyn DocumentSource>,
    provider: Provider,
    timing: Timing,
    state: RwLock<State>,
    /// Held by the refresh task until it ends, so concurrent requests wait for one fetch.
    refreshing: Arc<tokio::sync::Mutex<()>>,
}

impl Inner {
    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// One document, refused when it is larger than a fetch may read (a custom source might
    /// not limit it).
    async fn document(&self, url: &str) -> Result<Vec<u8>, BoxError> {
        let body = self.source.fetch(url).await?;
        if body.len() > MAX_BODY_BYTES {
            return Err("the provider's document is too large".into());
        }
        Ok(body)
    }

    /// The discovery document, then the key set it names.
    async fn download(&self) -> Result<HashMap<String, Key>, BoxError> {
        let provider = &self.provider;
        let discovery = self.document(&provider.discovery_url).await?;
        let url = discovery::keys_url(&discovery, &provider.issuer, provider.keys_url.as_deref())?;
        parse(&self.document(&url).await?)
    }

    /// Fetches and stores the key set (the caller holds the refresh lock).
    async fn fetch(&self) {
        let started = Instant::now();
        let fetched = match tokio::time::timeout(self.timing.timeout, self.download()).await {
            Ok(result) => result,
            Err(_) => Err("the provider fetch timed out".into()),
        };
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        state.attempted = Some(started);
        match fetched {
            Ok(keys) => {
                tracing::info!(keys = keys.len(), "rsauth.oidc.keys.fetched");
                state.keys = Arc::new(keys);
                state.fetched = Some(started);
            }
            Err(error) => tracing::warn!(error = %error, "rsauth.oidc.keys.fetch-failed"),
        }
    }
}

/// The cached key set of one provider.
pub(crate) struct Keys {
    inner: Arc<Inner>,
}

impl Keys {
    pub(crate) fn new(source: Arc<dyn DocumentSource>, provider: Provider, timing: Timing) -> Self {
        Self {
            inner: Arc::new(Inner {
                source,
                provider,
                timing,
                state: RwLock::new(State::default()),
                refreshing: Arc::new(tokio::sync::Mutex::new(())),
            }),
        }
    }

    /// The key with id `kid`. Stale keys answer at once while a refresh runs behind them; an
    /// unknown id waits for a refresh (at most one per cooldown). `None` for an id the provider
    /// does not use; an internal error when no usable keys could be fetched.
    pub(crate) async fn get(&self, kid: &str) -> AuthResult<Option<Key>> {
        match self.lookup(kid, true) {
            Lookup::Found(key) => return Ok(Some(key)),
            Lookup::Stale(key) => {
                // One background refresh is enough; while it runs, others answer from the cache.
                if self.inner.refreshing.try_lock().is_ok() {
                    drop(self.refresh(kid));
                }
                return Ok(Some(key));
            }
            Lookup::Unknown => return Ok(None),
            Lookup::Unavailable => return Err(unavailable()),
            Lookup::Refresh => {}
        }
        // A failed join means the task panicked; the lookup below then reports what is stored.
        let _ = self.refresh(kid).await;
        match self.lookup(kid, false) {
            Lookup::Found(key) | Lookup::Stale(key) => Ok(Some(key)),
            Lookup::Unknown => Ok(None),
            Lookup::Unavailable | Lookup::Refresh => Err(unavailable()),
        }
    }

    fn lookup(&self, kid: &str, may_refresh: bool) -> Lookup {
        self.inner
            .read()
            .lookup(kid, Instant::now(), &self.inner.timing, may_refresh)
    }

    /// Starts a refresh task for `kid`: it waits for the refresh lock, skips the fetch when a
    /// refresh that ran meanwhile settled the lookup, and otherwise fetches while holding the
    /// lock. The task runs to its end even when nobody awaits the returned handle.
    fn refresh(&self, kid: &str) -> tokio::task::JoinHandle<()> {
        let inner = self.inner.clone();
        let kid = kid.to_owned();
        tokio::spawn(async move {
            let _turn = inner.refreshing.clone().lock_owned().await;
            let now = Instant::now();
            let needed = matches!(
                inner.read().lookup(&kid, now, &inner.timing, true),
                Lookup::Refresh | Lookup::Stale(_)
            );
            if needed {
                inner.fetch().await;
            }
        })
    }
}

fn unavailable() -> AuthError {
    AuthError::internal(
        "rsauth.oidc.keys.unavailable",
        "the provider's signing keys could not be fetched",
    )
}

#[cfg(test)]
mod tests;

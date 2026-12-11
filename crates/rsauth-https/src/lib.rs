//! The HTTPS fetch of the identity provider adapters (`rsauth-microsoft` and `rsauth-oidc`), the
//! only outbound requests the library makes: hyper and rustls on the aws-lc-rs provider with
//! hybrid post-quantum key exchange (`X25519MLKEM768` first), given to the client explicitly and
//! never installed process-wide ([ADR-010](../../docs/adr/010-post-quantum-tls.md)).
//!
//! Internal: applications reach it through the adapters' `HttpsKeys` and `HttpsDocuments`.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::header::{ACCEPT, USER_AGENT};
use hyper::{Request, StatusCode};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::proxy::Tunnel;
use hyper_util::client::legacy::connect::{Connect, HttpConnector};
use hyper_util::client::proxy::matcher::Matcher;
use hyper_util::rt::TokioExecutor;
use rustls::{ClientConfig, RootCertStore};

/// A parsed URL, as [`Fetcher::check`] returns it.
pub use hyper::Uri;

/// The error of a fetch.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Largest body read; discovery documents and key sets take a few KiB.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// Longest wait for a connection (the callers' caches limit the whole fetch).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Fetches JSON documents with hyper and rustls (aws-lc-rs, hybrid post-quantum key exchange).
///
/// - Only `https` URLs, or with [`Fetcher::loopback`] also `http` to the loopback host
///   (`localhost`, `127.0.0.1`, `[::1]`) for a provider on the same machine and for tests.
///   Redirects are not followed, and only a `200` response is read, up to [`MAX_BODY_BYTES`].
/// - Server certificates are checked against the platform's root certificates, or Mozilla's
///   bundled roots when the platform has none.
/// - `HTTPS_PROXY` and `NO_PROXY` (or their lowercase forms) are honored, with an `http://`
///   proxy that tunnels with `CONNECT`. Loopback hosts are always reached directly.
#[derive(Clone)]
pub struct Fetcher {
    tls: Arc<ClientConfig>,
    proxies: Arc<Matcher>,
    loopback: bool,
}

impl Fetcher {
    /// A fetcher with the platform's roots and the proxy settings of the environment. Fails when
    /// no TLS configuration can be built.
    pub fn new() -> Result<Self, BoxError> {
        Ok(Self::with(tls()?, Matcher::from_env()))
    }

    /// A fetcher with the TLS configuration `tls` and the proxy rules `proxies`.
    pub fn with(tls: ClientConfig, proxies: Matcher) -> Self {
        Self {
            tls: Arc::new(tls),
            proxies: Arc::new(proxies),
            loopback: false,
        }
    }

    /// Also fetches `http` URLs of the loopback host.
    #[must_use]
    pub fn loopback(mut self) -> Self {
        self.loopback = true;
        self
    }

    /// `url` parsed, if this fetcher may fetch it.
    pub fn check(&self, url: &str) -> Result<Uri, BoxError> {
        let url: Uri = url.parse()?;
        let loopback = self.loopback && url.host().is_some_and(is_loopback);
        match url.scheme_str() {
            Some("https") if url.host().is_some() => Ok(url),
            Some("http") if loopback => Ok(url),
            _ if self.loopback => {
                Err("only https URLs (or http to the loopback host) are fetched".into())
            }
            _ => Err("only https URLs are fetched".into()),
        }
    }

    /// The body of a `200` answer to `GET url`, at most [`MAX_BODY_BYTES`].
    pub async fn get(&self, url: &str) -> Result<Vec<u8>, BoxError> {
        let url = self.check(url)?;
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let tls = (*self.tls).clone();
        let direct = url.host().is_some_and(is_loopback);
        let intercept = if direct {
            None
        } else {
            self.proxies.intercept(&url)
        };
        match intercept {
            None => {
                let connector = HttpsConnectorBuilder::new()
                    .with_tls_config(tls)
                    .https_or_http()
                    .enable_http1()
                    .wrap_connector(http);
                request(
                    &Client::builder(TokioExecutor::new()).build(connector),
                    &url,
                )
                .await
            }
            Some(intercept) => {
                let proxy = intercept.uri().clone();
                if proxy.scheme_str() != Some("http") {
                    return Err("only http:// proxies are supported".into());
                }
                let mut tunnel = Tunnel::new(proxy, http);
                if let Some(auth) = intercept.basic_auth() {
                    tunnel = tunnel.with_auth(auth.clone());
                }
                tracing::debug!(host = url.host(), "rsauth.https.proxied");
                let connector = HttpsConnectorBuilder::new()
                    .with_tls_config(tls)
                    .https_only()
                    .enable_http1()
                    .wrap_connector(tunnel);
                request(
                    &Client::builder(TokioExecutor::new()).build(connector),
                    &url,
                )
                .await
            }
        }
    }
}

impl std::fmt::Debug for Fetcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Fetcher")
            .field("loopback", &self.loopback)
            .finish_non_exhaustive()
    }
}

/// Whether `host` (as a URI writes it) is the loopback host.
pub fn is_loopback(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "::1"
    )
}

/// `GET url` on `client`: the body of a `200` response, at most [`MAX_BODY_BYTES`].
async fn request<C>(client: &Client<C, Empty<Bytes>>, url: &Uri) -> Result<Vec<u8>, BoxError>
where
    C: Connect + Clone + Send + Sync + 'static,
{
    let request = Request::get(url.clone())
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, concat!("rsauth/", env!("CARGO_PKG_VERSION")))
        .body(Empty::new())?;
    let response = client.request(request).await?;
    if response.status() != StatusCode::OK {
        return Err(format!("the server answered {}", response.status()).into());
    }
    let body = Limited::new(response.into_body(), MAX_BODY_BYTES)
        .collect()
        .await?
        .to_bytes();
    Ok(body.to_vec())
}

/// TLS on aws-lc-rs with the platform's root certificates (Mozilla's when there are none).
pub fn tls() -> Result<ClientConfig, BoxError> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    config(roots)
}

/// A client configuration on aws-lc-rs that trusts `roots`. With rustls's `prefer-post-quantum`
/// feature the provider lists the hybrid post-quantum group `X25519MLKEM768` first, so the client
/// sends its key share in the first hello and falls back to `X25519` for servers without it. The
/// provider is passed in, never installed process-wide, so an application that also links ring's
/// provider keeps working.
pub fn config(roots: RootCertStore) -> Result<ClientConfig, BoxError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

#[cfg(test)]
mod tests;

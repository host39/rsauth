//! `KeySource`: where the tenant's signing keys come from. [`HttpsKeys`] fetches them from
//! Microsoft's key endpoint, the only outbound request the library makes.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::header::{ACCEPT, USER_AGENT};
use hyper::{Request, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::proxy::Tunnel;
use hyper_util::client::legacy::connect::{Connect, HttpConnector};
use hyper_util::client::proxy::matcher::Matcher;
use hyper_util::rt::TokioExecutor;
use rustauth_core::BoxError;
use rustls::{ClientConfig, RootCertStore};

/// Largest key set read; Microsoft's are a few KiB.
const MAX_BODY_BYTES: usize = 256 * 1024;
/// Longest wait for a connection (the whole fetch has its own limit in the key cache).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Where the tenant's signing keys (a JSON Web Key Set) come from. The default is
/// [`HttpsKeys`]; implement it to fetch through a client of the application's own, or to serve
/// fixed keys.
#[async_trait]
pub trait KeySource: Send + Sync {
    /// The key set document.
    async fn fetch(&self) -> Result<Vec<u8>, BoxError>;
}

/// Fetches the key set over HTTPS with hyper and rustls (ring), from one fixed URL.
///
/// - Only `https` URLs; redirects are not followed, and only a `200` response is read, up to
///   256 KiB.
/// - Root certificates: the platform's store (or the PEM files `SSL_CERT_FILE` and
///   `SSL_CERT_DIR` name), and Mozilla's roots when the platform has none.
/// - Proxy: `HTTPS_PROXY` (or `ALL_PROXY`) unless `NO_PROXY` lists the host, as an `http://`
///   proxy that tunnels with `CONNECT`.
pub struct HttpsKeys {
    url: Uri,
    client: Transport,
}

enum Transport {
    Direct(Client<HttpsConnector<HttpConnector>, Empty<Bytes>>),
    Proxied(Client<HttpsConnector<Tunnel<HttpConnector>>, Empty<Bytes>>),
}

impl HttpsKeys {
    /// A client for the key set at `url`. Fails for a URL that is not `https`, a proxy that is
    /// not `http://`, or when no TLS configuration can be built.
    pub fn new(url: &str) -> Result<Self, BoxError> {
        let url: Uri = url.parse()?;
        if url.scheme_str() != Some("https") || url.host().is_none() {
            return Err("the key set URL must be an https URL".into());
        }
        let tls = tls()?;
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let https = || {
            HttpsConnectorBuilder::new()
                .with_tls_config(tls.clone())
                .https_only()
                .enable_http1()
        };
        let client = match Matcher::from_env().intercept(&url) {
            None => Transport::Direct(
                Client::builder(TokioExecutor::new()).build(https().wrap_connector(http)),
            ),
            Some(intercept) => {
                let proxy = intercept.uri().clone();
                if proxy.scheme_str() != Some("http") {
                    return Err("only http:// proxies are supported for the key fetch".into());
                }
                let mut tunnel = Tunnel::new(proxy, http);
                if let Some(auth) = intercept.basic_auth() {
                    tunnel = tunnel.with_auth(auth.clone());
                }
                tracing::debug!(host = url.host(), "rustauth.microsoft.keys.proxied");
                Transport::Proxied(
                    Client::builder(TokioExecutor::new()).build(https().wrap_connector(tunnel)),
                )
            }
        };
        Ok(Self { url, client })
    }
}

#[async_trait]
impl KeySource for HttpsKeys {
    async fn fetch(&self) -> Result<Vec<u8>, BoxError> {
        match &self.client {
            Transport::Direct(client) => get(client, &self.url).await,
            Transport::Proxied(client) => get(client, &self.url).await,
        }
    }
}

/// `GET url` on `client`: the body of a `200` response, at most [`MAX_BODY_BYTES`].
async fn get<C>(client: &Client<C, Empty<Bytes>>, url: &Uri) -> Result<Vec<u8>, BoxError>
where
    C: Connect + Clone + Send + Sync + 'static,
{
    let request = Request::get(url.clone())
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, concat!("rustauth/", env!("CARGO_PKG_VERSION")))
        .body(Empty::new())?;
    let response = client.request(request).await?;
    if response.status() != StatusCode::OK {
        return Err(format!("the key set answered {}", response.status()).into());
    }
    let body = Limited::new(response.into_body(), MAX_BODY_BYTES)
        .collect()
        .await?
        .to_bytes();
    Ok(body.to_vec())
}

/// TLS with ring and the platform's root certificates (Mozilla's when there are none).
fn tls() -> Result<ClientConfig, BoxError> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_urls_that_are_not_https() {
        for url in [
            "http://login.microsoftonline.com/keys",
            "ftp://example.com",
            "/keys",
            "not a url",
        ] {
            assert!(HttpsKeys::new(url).is_err(), "{url}");
        }
        assert!(HttpsKeys::new("https://login.microsoftonline.com/x/discovery/v2.0/keys").is_ok());
    }

    /// Fetches Microsoft's published keys for its own tenant. Needs outbound HTTPS (through
    /// `HTTPS_PROXY` when set): `cargo test -p rustauth-microsoft -- --ignored`.
    #[tokio::test]
    #[ignore = "needs network access to login.microsoftonline.com"]
    async fn fetches_microsoft_keys() {
        let tenant = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let url = format!("https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys");
        let body = HttpsKeys::new(&url)
            .expect("client")
            .fetch()
            .await
            .expect("fetched");
        let issuer = format!("https://login.microsoftonline.com/{tenant}/v2.0");
        let keys = crate::keys::parse(&body, &issuer, tenant).expect("usable keys");
        assert!(!keys.is_empty());
    }
}

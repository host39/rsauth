//! `DocumentSource`: where the provider's discovery document and key set come from.
//! [`HttpsDocuments`] fetches them over HTTPS.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::header::{ACCEPT, USER_AGENT};
use hyper::{Request, StatusCode, Uri};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::proxy::Tunnel;
use hyper_util::client::legacy::connect::{Connect, HttpConnector};
use hyper_util::client::proxy::matcher::Matcher;
use hyper_util::rt::TokioExecutor;
use rsauth_core::BoxError;
use rustls::{ClientConfig, RootCertStore};

/// Largest document read; discovery documents and key sets take a few KiB.
pub(crate) const MAX_BODY_BYTES: usize = 256 * 1024;
/// Longest wait for a connection (the whole refresh has its own limit in the key cache).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Where the provider's documents come from. The default is [`HttpsDocuments`]; implement it to
/// fetch through a client of the application's own, or to serve fixed documents. The verifier
/// only asks for the discovery document URL and the key set URL that passed its origin check.
#[async_trait]
pub trait DocumentSource: Send + Sync {
    /// The body of the document at `url`.
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, BoxError>;
}

/// Fetches documents with hyper and rustls (aws-lc-rs, hybrid post-quantum key exchange).
///
/// - Only `https` URLs, or `http` to the loopback host (`localhost`, `127.0.0.1`, `[::1]`) for
///   a provider on the same machine and for tests. Redirects are not followed, and only a `200`
///   response is read, up to 256 KiB.
/// - Root certificates: the platform's store (or the PEM files `SSL_CERT_FILE` and
///   `SSL_CERT_DIR` name), and Mozilla's roots when the platform has none.
/// - Proxy: `HTTPS_PROXY` (or `ALL_PROXY`) unless `NO_PROXY` lists the host, as an `http://`
///   proxy that tunnels with `CONNECT`. Loopback hosts are always reached directly.
pub struct HttpsDocuments {
    tls: Arc<ClientConfig>,
    proxies: Matcher,
}

impl HttpsDocuments {
    /// Fails when no TLS configuration can be built.
    pub fn new() -> Result<Self, BoxError> {
        Ok(Self {
            tls: Arc::new(tls()?),
            proxies: Matcher::from_env(),
        })
    }
}

#[async_trait]
impl DocumentSource for HttpsDocuments {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, BoxError> {
        let url: Uri = url.parse()?;
        let loopback = url.host().is_some_and(is_loopback);
        match url.scheme_str() {
            Some("https") if url.host().is_some() => {}
            Some("http") if loopback => {}
            _ => return Err("only https URLs (or http to the loopback host) are fetched".into()),
        }
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let tls = (*self.tls).clone();
        let intercept = if loopback {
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
                get(
                    &Client::builder(TokioExecutor::new()).build(connector),
                    &url,
                )
                .await
            }
            Some(intercept) => {
                let proxy = intercept.uri().clone();
                if proxy.scheme_str() != Some("http") {
                    return Err("only http:// proxies are supported for the provider fetch".into());
                }
                let mut tunnel = Tunnel::new(proxy, http);
                if let Some(auth) = intercept.basic_auth() {
                    tunnel = tunnel.with_auth(auth.clone());
                }
                tracing::debug!(host = url.host(), "rsauth.oidc.fetch.proxied");
                let connector = HttpsConnectorBuilder::new()
                    .with_tls_config(tls)
                    .https_only()
                    .enable_http1()
                    .wrap_connector(tunnel);
                get(
                    &Client::builder(TokioExecutor::new()).build(connector),
                    &url,
                )
                .await
            }
        }
    }
}

/// Whether `host` (as a URI writes it) is the loopback host.
pub(crate) fn is_loopback(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "[::1]" | "::1"
    )
}

/// `GET url` on `client`: the body of a `200` response, at most [`MAX_BODY_BYTES`].
async fn get<C>(client: &Client<C, Empty<Bytes>>, url: &Uri) -> Result<Vec<u8>, BoxError>
where
    C: Connect + Clone + Send + Sync + 'static,
{
    let request = Request::get(url.clone())
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, concat!("rsauth/", env!("CARGO_PKG_VERSION")))
        .body(Empty::new())?;
    let response = client.request(request).await?;
    if response.status() != StatusCode::OK {
        return Err(format!("the provider answered {}", response.status()).into());
    }
    let body = Limited::new(response.into_body(), MAX_BODY_BYTES)
        .collect()
        .await?
        .to_bytes();
    Ok(body.to_vec())
}

/// TLS on aws-lc-rs with the platform's root certificates (Mozilla's when there are none).
fn tls() -> Result<ClientConfig, BoxError> {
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
fn config(roots: RootCertStore) -> Result<ClientConfig, BoxError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use rustls::crypto::aws_lc_rs::{self, kx_group};
    use rustls::crypto::{CryptoProvider, SupportedKxGroup};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::version::TLS13;
    use rustls::{NamedGroup, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    /// A one-request HTTPS server on the loopback host with a fresh self-signed certificate,
    /// TLS 1.3 only, that offers just the key exchange `groups` and answers `body`. Returns the
    /// roots that trust it, its port, and the task that yields the group it negotiated.
    async fn serve(
        groups: Vec<&'static dyn SupportedKxGroup>,
        body: &'static str,
    ) -> (RootCertStore, u16, JoinHandle<Option<NamedGroup>>) {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("certificate");
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).expect("root");
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
        let provider = CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        };
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .expect("server configuration");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("address").port();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("connection");
            let mut stream = acceptor.accept(socket).await.expect("handshake");
            let group = stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name());
            let mut request = Vec::new();
            let mut buffer = [0; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).await.expect("request");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..read]);
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            stream
                .write_all(format!("{head}{body}").as_bytes())
                .await
                .expect("response");
            stream.shutdown().await.ok();
            group
        });
        (roots, port, server)
    }

    /// Servers that offer only the hybrid group, and servers that list classical groups first:
    /// rustls servers pick the first group in the client's order that they support, so the
    /// second case checks that the client prefers `X25519MLKEM768`, not only that it offers it.
    fn servers() -> [Vec<&'static dyn SupportedKxGroup>; 2] {
        [
            vec![kx_group::X25519MLKEM768],
            vec![
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::X25519MLKEM768,
            ],
        ]
    }

    #[test]
    fn prefers_hybrid_post_quantum_key_exchange() {
        let tls = config(RootCertStore::empty()).expect("configuration");
        let groups: Vec<NamedGroup> = tls
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
        assert!(groups.contains(&NamedGroup::X25519), "classical fallback");
    }

    #[tokio::test]
    async fn fetches_over_hybrid_post_quantum_tls() {
        for groups in servers() {
            let (roots, port, server) = serve(groups, r#"{"keys":[]}"#).await;
            let documents = HttpsDocuments {
                tls: Arc::new(config(roots).expect("configuration")),
                proxies: Matcher::from_env(),
            };
            let body = documents
                .fetch(&format!("https://127.0.0.1:{port}/keys"))
                .await
                .expect("fetched");
            assert_eq!(body, br#"{"keys":[]}"#);
            let group = server.await.expect("server");
            assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
        }
    }

    #[tokio::test]
    async fn refuses_urls_it_must_not_fetch() {
        let documents = HttpsDocuments::new().expect("client");
        for url in [
            "http://auth.example.com/.well-known/openid-configuration",
            "http://localhost.example.com/keys",
            "ftp://auth.example.com/keys",
            "/keys",
        ] {
            let error = documents.fetch(url).await.expect_err("refused");
            assert!(error.to_string().contains("only https"), "{url}: {error}");
        }
        assert!(documents.fetch("not a url").await.is_err());
    }

    #[test]
    fn knows_the_loopback_hosts() {
        for host in ["localhost", "LOCALHOST", "127.0.0.1", "[::1]"] {
            assert!(is_loopback(host), "{host}");
        }
        for host in ["127.0.0.2", "localhost.example.com", "example.com"] {
            assert!(!is_loopback(host), "{host}");
        }
    }
}

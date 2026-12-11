//! The TLS configuration, the fetch over hybrid post-quantum TLS, and the URL rules.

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
        let fetcher = Fetcher::with(
            config(roots).expect("configuration"),
            Matcher::builder().build(),
        );
        let body = fetcher
            .get(&format!("https://127.0.0.1:{port}/keys"))
            .await
            .expect("fetched");
        assert_eq!(body, br#"{"keys":[]}"#);
        let group = server.await.expect("server");
        assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
    }
}

#[test]
fn refuses_urls_it_must_not_fetch() {
    let fetcher = Fetcher::new().expect("client");
    for url in [
        "http://127.0.0.1/keys",
        "http://auth.example.com/keys",
        "ftp://auth.example.com/keys",
        "/keys",
    ] {
        let error = fetcher.check(url).expect_err("refused");
        assert_eq!(error.to_string(), "only https URLs are fetched", "{url}");
    }
    let loopback = fetcher.loopback();
    for url in [
        "http://auth.example.com/.well-known/openid-configuration",
        "http://localhost.example.com/keys",
        "ftp://auth.example.com/keys",
        "/keys",
    ] {
        let error = loopback.check(url).expect_err("refused");
        assert!(error.to_string().contains("only https"), "{url}: {error}");
    }
    for url in [
        "http://localhost:8080/keys",
        "http://[::1]/keys",
        "https://auth.example.com/keys",
    ] {
        assert!(loopback.check(url).is_ok(), "{url}");
    }
    assert!(loopback.check("not a url").is_err());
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

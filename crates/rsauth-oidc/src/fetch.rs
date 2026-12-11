//! `DocumentSource`: where the provider's discovery document and key set come from.
//! [`HttpsDocuments`] fetches them over HTTPS.

use async_trait::async_trait;
use rsauth_core::BoxError;
use rsauth_https::Fetcher;

pub(crate) use rsauth_https::{MAX_BODY_BYTES, is_loopback};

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
#[derive(Debug)]
pub struct HttpsDocuments {
    fetcher: Fetcher,
}

impl HttpsDocuments {
    /// Fails when no TLS configuration can be built.
    pub fn new() -> Result<Self, BoxError> {
        Ok(Self {
            fetcher: Fetcher::new()?.loopback(),
        })
    }
}

#[async_trait]
impl DocumentSource for HttpsDocuments {
    async fn fetch(&self, url: &str) -> Result<Vec<u8>, BoxError> {
        self.fetcher.get(url).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

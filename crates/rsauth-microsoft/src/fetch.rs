//! `KeySource`: where the tenant's signing keys come from. [`HttpsKeys`] fetches them from
//! Microsoft's key endpoint.

use async_trait::async_trait;
use rsauth_core::BoxError;
use rsauth_https::Fetcher;

/// Where the tenant's signing keys (a JSON Web Key Set) come from. The default is
/// [`HttpsKeys`]; implement it to fetch through a client of the application's own, or to serve
/// fixed keys.
#[async_trait]
pub trait KeySource: Send + Sync {
    /// The key set document.
    async fn fetch(&self) -> Result<Vec<u8>, BoxError>;
}

/// Fetches the key set over HTTPS from one fixed URL, with hyper and rustls (aws-lc-rs, hybrid
/// post-quantum key exchange).
///
/// - Only `https` URLs; redirects are not followed, and only a `200` response is read, up to
///   256 KiB.
/// - Root certificates: the platform's store (or the PEM files `SSL_CERT_FILE` and
///   `SSL_CERT_DIR` name), and Mozilla's roots when the platform has none.
/// - Proxy: `HTTPS_PROXY` (or `ALL_PROXY`) unless `NO_PROXY` lists the host, as an `http://`
///   proxy that tunnels with `CONNECT`.
#[derive(Debug)]
pub struct HttpsKeys {
    url: String,
    fetcher: Fetcher,
}

impl HttpsKeys {
    /// A client for the key set at `url`. Fails for a URL that is not `https`, or when no TLS
    /// configuration can be built.
    pub fn new(url: &str) -> Result<Self, BoxError> {
        let fetcher = Fetcher::new()?;
        fetcher.check(url)?;
        Ok(Self {
            url: url.to_owned(),
            fetcher,
        })
    }
}

#[async_trait]
impl KeySource for HttpsKeys {
    async fn fetch(&self) -> Result<Vec<u8>, BoxError> {
        self.fetcher.get(&self.url).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_urls_that_are_not_https() {
        for url in [
            "http://login.microsoftonline.com/keys",
            "http://127.0.0.1/keys",
            "ftp://example.com",
            "/keys",
            "not a url",
        ] {
            assert!(HttpsKeys::new(url).is_err(), "{url}");
        }
        assert!(HttpsKeys::new("https://login.microsoftonline.com/x/discovery/v2.0/keys").is_ok());
    }

    /// Fetches Microsoft's published keys for its own tenant. Needs outbound HTTPS (through
    /// `HTTPS_PROXY` when set): `cargo test -p rsauth-microsoft -- --ignored`.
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

//! The provider's metadata (OpenID Connect Discovery 1.0): only `issuer` and `jwks_uri` are read.
//! The `issuer` must equal the configured one exactly, and the key set must live on the issuer's
//! origin (or at the key set URL the operator pinned), so a document that names another host
//! cannot make RsAuth fetch keys from it.

use rsauth_core::BoxError;
use rsauth_https::Uri;
use serde::Deserialize;

use crate::fetch::is_loopback;

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    jwks_uri: String,
}

/// The key set URL of a discovery document `body` for `issuer`; `pinned` is the key set URL
/// the operator configured for a provider that publishes its keys on another origin.
pub(crate) fn keys_url(
    body: &[u8],
    issuer: &str,
    pinned: Option<&str>,
) -> Result<String, BoxError> {
    let metadata: Metadata = serde_json::from_slice(body)?;
    if metadata.issuer != issuer {
        return Err("the discovery document names another issuer".into());
    }
    let allowed = match pinned {
        Some(pinned) => metadata.jwks_uri == pinned,
        None => same_origin(&metadata.jwks_uri, issuer),
    };
    if !allowed {
        return Err("the discovery document names a key set on another origin".into());
    }
    Ok(metadata.jwks_uri)
}

/// Whether `url` is fetchable (https, or http to the loopback host) and has the same scheme,
/// host, and port as `issuer`.
pub(crate) fn same_origin(url: &str, issuer: &str) -> bool {
    match (origin(url), origin(issuer)) {
        (Some(url), Some(issuer)) => url == issuer,
        _ => false,
    }
}

/// Scheme, lowercase host, and port (the scheme's default when absent) of a fetchable URL.
fn origin(url: &str) -> Option<(String, String, u16)> {
    let uri: Uri = url.parse().ok()?;
    let scheme = uri.scheme_str()?.to_owned();
    let host = uri.host()?.to_ascii_lowercase();
    if uri.authority()?.as_str().contains('@') {
        return None;
    }
    let port = match scheme.as_str() {
        "https" => uri.port_u16().unwrap_or(443),
        "http" if is_loopback(&host) => uri.port_u16().unwrap_or(80),
        _ => return None,
    };
    Some((scheme, host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://auth.example.com";

    fn document(issuer: &str, jwks_uri: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "issuer": issuer,
            "jwks_uri": jwks_uri,
            "authorization_endpoint": "https://auth.example.com/api/oidc/authorization",
        }))
        .expect("json")
    }

    #[test]
    fn reads_the_key_set_url_of_the_issuer() {
        let body = document(ISSUER, "https://auth.example.com/jwks.json");
        assert_eq!(
            keys_url(&body, ISSUER, None).expect("valid"),
            "https://auth.example.com/jwks.json"
        );
        let body = document(ISSUER, "https://AUTH.example.com:443/jwks.json");
        assert!(keys_url(&body, ISSUER, None).is_ok());
    }

    #[test]
    fn the_issuer_must_match_exactly() {
        for issuer in [
            "https://auth.example.com/",
            "https://evil.example.com",
            "http://auth.example.com",
        ] {
            let body = document(issuer, "https://auth.example.com/jwks.json");
            assert!(keys_url(&body, ISSUER, None).is_err(), "{issuer}");
        }
    }

    #[test]
    fn keys_on_another_origin_need_the_pinned_url() {
        for jwks in [
            "https://evil.example.com/jwks.json",
            "https://auth.example.com:8443/jwks.json",
            "http://auth.example.com/jwks.json",
            "https://user@auth.example.com/jwks.json",
            "/jwks.json",
        ] {
            let body = document(ISSUER, jwks);
            assert!(keys_url(&body, ISSUER, None).is_err(), "{jwks}");
        }
        let pinned = "https://keys.example.com/certs";
        let body = document(ISSUER, pinned);
        assert!(keys_url(&body, ISSUER, Some(pinned)).is_ok());
        let body = document(ISSUER, "https://other.example.com/certs");
        assert!(keys_url(&body, ISSUER, Some(pinned)).is_err());
    }

    #[test]
    fn malformed_documents_fail() {
        assert!(keys_url(b"not json", ISSUER, None).is_err());
        assert!(keys_url(br#"{"issuer":"https://auth.example.com"}"#, ISSUER, None).is_err());
    }

    #[test]
    fn loopback_http_issuers_have_an_origin() {
        assert!(same_origin(
            "http://127.0.0.1:9091/jwks",
            "http://127.0.0.1:9091"
        ));
        assert!(!same_origin(
            "http://127.0.0.1:9092/jwks",
            "http://127.0.0.1:9091"
        ));
    }
}

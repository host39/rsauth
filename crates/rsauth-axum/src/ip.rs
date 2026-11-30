//! Where an axum request came from: the peer address from `ConnectInfo` and the
//! `X-Forwarded-For` values, resolved by `rsauth_core::client_ip` (trusted proxies, hops read
//! from the right), plus the `User-Agent`. Per-IP limits key on the result.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::ConnectInfo;
use axum::http::{Extensions, HeaderMap, HeaderName};
use rsauth_core::{ClientInfo, IpRange, client_ip};

const FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// Whether the missing `ConnectInfo` warning was logged already (once per process).
static WARNED: AtomicBool = AtomicBool::new(false);

/// Where a request came from: [`client_ip`] for the peer in `ConnectInfo<SocketAddr>` and every
/// `X-Forwarded-For` header in order, and the `User-Agent` header.
///
/// The peer is known only when the server runs with
/// `into_make_service_with_connect_info::<SocketAddr>()`. Without it per-IP limits are off, which
/// is logged once (`rsauth.client.peer-unknown`).
pub fn client_info(
    extensions: &Extensions,
    headers: &HeaderMap,
    proxies: &[IpRange],
) -> ClientInfo {
    let peer = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip());
    if peer.is_none() && !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!("rsauth.client.peer-unknown");
    }
    let forwarded = headers
        .get_all(FORWARDED_FOR)
        .iter()
        .filter_map(|value| value.to_str().ok());
    let user_agent = headers
        .get(axum::http::header::USER_AGENT)
        .map(|value| String::from_utf8_lossy(value.as_bytes()))
        .unwrap_or_default();
    ClientInfo::new(client_ip(peer, forwarded, proxies), &user_agent)
}

// The proxy rules themselves are tested with `rsauth_core::client_ip`.
#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use axum::http::HeaderValue;

    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("valid address")
    }

    fn connected(peer: [u8; 4]) -> Extensions {
        let mut extensions = Extensions::new();
        extensions.insert(ConnectInfo(SocketAddr::from((peer, 50_000))));
        extensions
    }

    #[test]
    fn client_info_reads_connect_info_and_the_user_agent() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::USER_AGENT,
            HeaderValue::from_static("example-agent/1.0"),
        );
        let client = client_info(&connected([203, 0, 113, 9]), &headers, &[]);
        assert_eq!(client.ip(), Some(ip("203.0.113.9")));
        assert_eq!(client.user_agent(), "example-agent/1.0");
        assert_eq!(client_info(&Extensions::new(), &headers, &[]).ip(), None);
    }

    #[test]
    fn client_info_reads_every_forwarded_header_in_order_behind_a_trusted_proxy() {
        let mut headers = HeaderMap::new();
        for value in ["192.0.2.66, 198.51.100.7", "10.0.0.5"] {
            headers.append(
                FORWARDED_FOR,
                HeaderValue::from_str(value).expect("valid header"),
            );
        }
        let proxies: Vec<IpRange> = vec!["10.0.0.0/8".parse().expect("valid range")];
        let client = client_info(&connected([10, 0, 0, 1]), &headers, &proxies);
        assert_eq!(client.ip(), Some(ip("198.51.100.7")));
        let direct = client_info(&connected([203, 0, 113, 9]), &headers, &proxies);
        assert_eq!(direct.ip(), Some(ip("203.0.113.9")));
    }
}

//! What any HTTP framework (or none) needs from a request, on plain strings and addresses: the
//! bearer token of an `Authorization` header, and the client address behind trusted proxies.
//!
//! The axum adapter calls these too, so every application reads requests the same way. An
//! application on another framework passes the header values it reads itself:
//!
//! ```
//! use std::net::IpAddr;
//!
//! use rsauth_core::{IpRange, bearer, client_ip};
//!
//! let proxies: Vec<IpRange> = vec!["10.0.0.0/8".parse().expect("valid range")];
//! let peer: Option<IpAddr> = Some("10.0.0.1".parse().expect("valid address"));
//!
//! assert_eq!(bearer("Bearer abc123"), Some("abc123"));
//! assert_eq!(
//!     client_ip(peer, ["198.51.100.7, 10.0.0.5"], &proxies),
//!     Some("198.51.100.7".parse().expect("valid address")),
//! );
//! ```

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::values::IpRange;

/// Longest bearer token read, in bytes: session tokens have 43, Microsoft access tokens a few KiB.
const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// Whether `rsauth.client.peer-unknown` was logged already (once per process).
static WARNED: AtomicBool = AtomicBool::new(false);

/// The token of an `Authorization` header value `Bearer <token>` (scheme in any letter case), or
/// `None` for another scheme or a token that cannot be one the library accepts (empty, longer
/// than 16 KiB, or with whitespace inside). Pass the token to `AuthService::verify`.
pub fn bearer(authorization: &str) -> Option<&str> {
    let (scheme, token) = authorization.trim().split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && token.len() <= MAX_TOKEN_BYTES
        && !token.contains(char::is_whitespace))
    .then_some(token)
}

/// The client address of a request that arrived from `peer` (the socket address of the
/// connection), for `ClientInfo::new` and `RateLimiter::check`.
///
/// When `peer` lies in one of `proxies` (`AuthConfig::trusted_proxies`), the hops of the
/// `X-Forwarded-For` header values in `forwarded_for` (in the order they arrived) are walked
/// from the right while they are trusted proxies as well; the first untrusted hop is the client.
/// If every hop is trusted, the left-most one is. Hops left of the first untrusted one are
/// ignored, because the client could have written them. A malformed hop ends the walk at the
/// last address read. Pass every `X-Forwarded-For` header line: a proxy that adds its own line
/// instead of appending to the client's would otherwise leave only a forged one. Without a peer
/// address the client is unknown (`None`), and per-IP limits do not apply to it (logged once as
/// `rsauth.client.peer-unknown`).
pub fn client_ip<'a>(
    peer: Option<IpAddr>,
    forwarded_for: impl IntoIterator<Item = &'a str>,
    proxies: &[IpRange],
) -> Option<IpAddr> {
    let mut client = peer?.to_canonical();
    if !trusted(client, proxies) {
        return Some(client);
    }
    let hops: Vec<&str> = forwarded_for
        .into_iter()
        .flat_map(|value| value.split(','))
        .collect();
    for hop in hops.into_iter().rev() {
        let Some(ip) = parse(hop) else {
            break;
        };
        client = ip;
        if !trusted(ip, proxies) {
            break;
        }
    }
    Some(client)
}

/// Logs once per process that a request reached a per-IP limit without a client address, so the
/// limit did not apply (`rsauth.client.peer-unknown`): the application passes no peer address.
pub(crate) fn unknown_client() {
    if !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!("rsauth.client.peer-unknown");
    }
}

fn trusted(ip: IpAddr, proxies: &[IpRange]) -> bool {
    proxies.iter().any(|range| range.contains(ip))
}

/// One hop: an address, optionally with a port (`192.0.2.1:443`, `[2001:db8::1]:443`).
fn parse(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim();
    hop.parse::<IpAddr>()
        .or_else(|_| hop.parse::<SocketAddr>().map(|address| address.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("valid address")
    }

    fn proxies(values: &[&str]) -> Vec<IpRange> {
        values
            .iter()
            .map(|value| value.parse().expect("valid range"))
            .collect()
    }

    #[test]
    fn reads_bearer_tokens() {
        assert_eq!(bearer("Bearer abc"), Some("abc"));
        assert_eq!(bearer("bearer  abc "), Some("abc"));
        assert_eq!(bearer("BEARER abc"), Some("abc"));
        assert_eq!(bearer("  Bearer abc"), Some("abc"));
    }

    #[test]
    fn rejects_other_schemes_and_malformed_tokens() {
        assert_eq!(bearer(""), None);
        assert_eq!(bearer("Basic YWxpY2U6c2VjcmV0"), None);
        assert_eq!(bearer("Bearer"), None);
        assert_eq!(bearer("Bearer "), None);
        assert_eq!(bearer("Bearer a b"), None);
        assert_eq!(bearer("Bearer a\tb"), None);
        assert_eq!(bearer("abc"), None);
        assert_eq!(
            bearer(&format!("Bearer {}", "a".repeat(MAX_TOKEN_BYTES + 1))),
            None
        );
        assert!(bearer(&format!("Bearer {}", "a".repeat(MAX_TOKEN_BYTES))).is_some());
    }

    #[test]
    fn uses_an_untrusted_peer_and_ignores_its_header() {
        let resolved = client_ip(
            Some(ip("203.0.113.9")),
            ["198.51.100.1"],
            &proxies(&["10.0.0.0/8"]),
        );
        assert_eq!(resolved, Some(ip("203.0.113.9")));
        assert_eq!(
            client_ip(Some(ip("10.0.0.2")), ["198.51.100.1"], &[]),
            Some(ip("10.0.0.2"))
        );
    }

    #[test]
    fn takes_the_nearest_untrusted_hop_behind_trusted_proxies() {
        // The client forged the first entry; the proxy chain appended the rest.
        let resolved = client_ip(
            Some(ip("10.0.0.1")),
            ["192.0.2.66, 198.51.100.7, 10.0.0.5"],
            &proxies(&["10.0.0.0/8"]),
        );
        assert_eq!(resolved, Some(ip("198.51.100.7")));
    }

    #[test]
    fn reads_repeated_headers_in_order() {
        let resolved = client_ip(
            Some(ip("10.0.0.1")),
            ["192.0.2.66, 198.51.100.7", "10.0.0.5"],
            &proxies(&["10.0.0.0/8"]),
        );
        assert_eq!(resolved, Some(ip("198.51.100.7")));
    }

    #[test]
    fn falls_back_to_the_left_most_hop_when_every_hop_is_trusted() {
        let resolved = client_ip(
            Some(ip("10.0.0.1")),
            ["10.0.0.9, 10.0.0.5"],
            &proxies(&["10.0.0.0/8"]),
        );
        assert_eq!(resolved, Some(ip("10.0.0.9")));
    }

    #[test]
    fn keeps_the_proxy_without_a_header() {
        let resolved = client_ip(Some(ip("10.0.0.1")), [], &proxies(&["10.0.0.0/8"]));
        assert_eq!(resolved, Some(ip("10.0.0.1")));
    }

    #[test]
    fn stops_at_a_malformed_hop() {
        let resolved = client_ip(
            Some(ip("10.0.0.1")),
            ["198.51.100.7, unknown, 10.0.0.5"],
            &proxies(&["10.0.0.0/8"]),
        );
        assert_eq!(resolved, Some(ip("10.0.0.5")));
    }

    #[test]
    fn accepts_ports_and_mapped_addresses() {
        let trusted = proxies(&["10.0.0.0/8", "198.51.100.7"]);
        let peer = IpAddr::V6(std::net::Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped());
        assert_eq!(
            client_ip(
                Some(peer),
                ["[2001:db8::7]:443, 198.51.100.7:8080"],
                &trusted
            ),
            Some(ip("2001:db8::7"))
        );
    }

    #[test]
    fn without_a_peer_the_client_is_unknown() {
        assert_eq!(
            client_ip(None, ["198.51.100.7"], &proxies(&["0.0.0.0/0"])),
            None
        );
    }
}

//! Resolve the client address behind a reverse proxy — `docs/contracts/m0.md` §6.2.
//!
//! `X-Forwarded-For` is attacker-controlled unless the socket peer is a proxy we configured. The
//! trust boundary is [`Config::trusted_proxies`](crate::config::Config::trusted_proxies)
//! (`MONACA_TRUSTED_PROXY_CIDRS`); when the immediate peer is not in that list the header is
//! ignored and the peer address is the client.
//!
//! The list is read right to left. Each hop a trusted proxy appended is skipped; the first
//! untrusted address is the client. A forged value at the left of the list therefore cannot
//! outweigh the address the last trusted proxy saw.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::extract::{ConnectInfo, State};
use axum::http::request::Parts;

use crate::config::{TrustedProxy, unmap};
use crate::error::ApiError;
use crate::state::AppState;

/// The client address for the request.
///
/// `None` means the request did not arrive through a socket (a router exercised directly in a
/// unit test). The gate is skipped in that case only; a real connection always has a peer.
pub struct ClientIp(pub Option<IpAddr>);

impl FromRequestParts<Arc<AppState>> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip());
        let forwarded = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok());
        Ok(ClientIp(peer.map(|peer| {
            resolve(&state.config.trusted_proxies, peer, forwarded)
        })))
    }
}

/// The header the router stamps with the resolved client address.
pub const CLIENT_IP_HEADER: &str = "x-monaca-client-ip";

/// Resolve the client address for a middleware request before it reaches a handler.
pub fn request_client_ip(
    request: &axum::extract::Request,
    trusted_proxies: &[TrustedProxy],
) -> Option<IpAddr> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())?;
    let forwarded = request
        .headers()
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok());
    Some(resolve(trusted_proxies, peer, forwarded))
}

/// Stamp the resolved client address onto the request.
///
/// The peer address lives only in the request extensions, which a handler below the router cannot
/// see: `finish_sign_in` receives headers and nothing else. Stamping it once here is cheaper than
/// threading an address through eleven callers, and the header is *inserted* rather than appended —
/// a client that sends it itself cannot outvote the socket.
pub async fn stamp(
    State(state): State<Arc<AppState>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    if let Some(peer) = peer {
        let forwarded = request
            .headers()
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let resolved = resolve(&state.config.trusted_proxies, peer, forwarded.as_deref());
        if let Ok(value) = axum::http::HeaderValue::from_str(&resolved.to_string()) {
            request.headers_mut().insert(CLIENT_IP_HEADER, value);
        }
    }
    next.run(request).await
}

/// Resolve `peer` and an optional `X-Forwarded-For` value to the client address.
pub fn resolve(proxies: &[TrustedProxy], peer: IpAddr, forwarded: Option<&str>) -> IpAddr {
    let peer = unmap(peer);
    if !proxies.iter().any(|proxy| proxy.contains(peer)) {
        return peer;
    }
    let Some(value) = forwarded else {
        return peer;
    };
    for entry in value.rsplit(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Ok(ip) = entry.parse::<IpAddr>() else {
            continue;
        };
        let ip = unmap(ip);
        if proxies.iter().any(|proxy| proxy.contains(ip)) {
            continue;
        }
        return ip;
    }
    peer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loopback() -> Vec<TrustedProxy> {
        vec![TrustedProxy::parse("127.0.0.1/32").expect("literal")]
    }

    #[test]
    fn the_socket_peer_is_the_client_without_a_trusted_proxy() {
        // A direct client that sets the header must not be able to choose its bucket.
        let peer: IpAddr = "198.51.100.9".parse().expect("ip");
        assert_eq!(resolve(&[], peer, Some("203.0.113.7")), peer);
    }

    #[test]
    fn a_trusted_proxy_may_speak_for_the_client() {
        let peer: IpAddr = "127.0.0.1".parse().expect("ip");
        let client: IpAddr = "203.0.113.7".parse().expect("ip");
        assert_eq!(resolve(&loopback(), peer, Some("203.0.113.7")), client);
    }

    #[test]
    fn the_rightmost_untrusted_hop_wins_over_a_forged_prefix() {
        let peer: IpAddr = "127.0.0.1".parse().expect("ip");
        let client: IpAddr = "203.0.113.7".parse().expect("ip");
        // The client forged the left value; the proxy appended the address it actually saw.
        assert_eq!(
            resolve(&loopback(), peer, Some("1.2.3.4, 203.0.113.7, 127.0.0.1")),
            client
        );
    }

    #[test]
    fn an_unparseable_header_falls_back_to_the_peer() {
        let peer: IpAddr = "127.0.0.1".parse().expect("ip");
        assert_eq!(resolve(&loopback(), peer, Some("not-an-ip")), peer);
        assert_eq!(resolve(&loopback(), peer, None), peer);
    }

    #[test]
    fn ipv4_mapped_peers_match_an_ipv4_network() {
        let peer: IpAddr = "::ffff:127.0.0.1".parse().expect("ip");
        assert!(loopback()[0].contains(peer));
        assert_eq!(
            resolve(&loopback(), peer, Some("203.0.113.7")),
            "203.0.113.7".parse::<IpAddr>().expect("ip")
        );
    }
}

/// The header a TLS terminator sets after it has verified a client certificate (RFC 8705).
pub const CLIENT_CERT_HEADER: &str = "x-client-cert-sha256";

/// Whether a socket peer may speak for a client certificate at all.
///
/// Only a configured proxy can: the certificate is verified during a TLS handshake this process
/// never sees, so the fingerprint arrives as a header, and a header is only worth what its writer
/// is worth. With `MONACA_TRUSTED_PROXY_CIDRS` empty **nothing** is trusted, which makes mTLS
/// client authentication inert rather than forgeable until someone configures the terminator.
pub fn may_vouch_for_certificate(proxies: &[TrustedProxy], peer: IpAddr) -> bool {
    let peer = unmap(peer);
    proxies.iter().any(|proxy| proxy.contains(peer))
}

/// Drop the certificate fingerprint unless the peer is allowed to have written it.
///
/// This runs before every handler, so `protocol.rs` and `internal.rs` keep reading one header and
/// do not each need to know where it came from. A request that arrives directly — bypassing the
/// gateway, or replayed by anything on the network — simply does not carry the header any more.
pub async fn strip_untrusted_cert_header(
    State(state): State<Arc<AppState>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    let trusted =
        peer.is_some_and(|peer| may_vouch_for_certificate(&state.config.trusted_proxies, peer));
    if !trusted {
        request.headers_mut().remove(CLIENT_CERT_HEADER);
    }
    next.run(request).await
}

#[cfg(test)]
mod trust_tests {
    use super::may_vouch_for_certificate;
    use crate::config::TrustedProxy;
    use std::net::IpAddr;

    fn proxy(cidr: &str) -> TrustedProxy {
        TrustedProxy::parse(cidr).expect("a valid CIDR")
    }

    #[test]
    fn nothing_is_trusted_when_no_proxy_is_configured() {
        let peer: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(!may_vouch_for_certificate(&[], peer));
    }

    #[test]
    fn only_the_configured_network_may_vouch() {
        let proxies = vec![proxy("10.1.0.0/16")];
        assert!(may_vouch_for_certificate(
            &proxies,
            "10.1.2.3".parse().unwrap()
        ));
        assert!(!may_vouch_for_certificate(
            &proxies,
            "10.2.2.3".parse().unwrap()
        ));
    }

    #[test]
    fn a_mapped_ipv4_peer_matches_an_ipv4_network() {
        let proxies = vec![proxy("127.0.0.1/32")];
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(may_vouch_for_certificate(&proxies, mapped));
    }
}

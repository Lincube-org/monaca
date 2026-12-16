//! One policy for every URL this server reaches out to on a tenant's behalf.
//!
//! Two things go wrong with an outbound URL a tenant controls. It can point at something internal
//! (a metadata service, a control-plane port, another tenant's sidecar), and it can point at a name
//! that resolves publicly when it is checked and privately when it is fetched — DNS rebinding.
//!
//! `guard` answers both: it resolves once, refuses every address that is not public, and hands back
//! the addresses it checked so the request can be pinned to them. `client` builds that pinned
//! client, with redirects off so a 302 cannot move the request somewhere the screen never saw.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::Url;

/// Why a URL was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundRefusal {
    /// Not http(s), or no host.
    NotHttp,
    /// The name did not resolve.
    Unresolvable,
    /// A production request attempted to use plain HTTP.
    InsecureScheme,
    /// At least one address is not somewhere a tenant may point us.
    NonPublic,
}

impl OutboundRefusal {
    /// The sentence an operator sees. It names the rule, not the address, so a probe cannot use it
    /// to map the internal network.
    pub const fn detail(self) -> &'static str {
        match self {
            Self::NotHttp => "the URL must be absolute http(s) with a host",
            Self::Unresolvable => "the host did not resolve",
            Self::InsecureScheme => "production outbound URLs must use https",
            Self::NonPublic => "the host resolves to an address a tenant may not point us at",
        }
    }
}

/// A URL that passed the screen, together with the addresses that were checked.
pub struct Guarded {
    pub url: Url,
    pub host: String,
    pub addresses: Vec<SocketAddr>,
}

/// Whether an absolute URL uses TLS.
pub fn is_https(raw: &str) -> bool {
    Url::parse(raw.trim()).is_ok_and(|url| url.scheme() == "https")
}

/// Whether an address is somewhere a tenant must not be able to make this server reach.
///
/// The list is deliberately conservative: loopback, private, link-local, carrier-grade NAT,
/// unique-local IPv6, unspecified, multicast and the cloud metadata address. A public address that
/// happens to be in the same datacentre is still public by this rule — the screen is about the
/// classes of address that are never a legitimate webhook target.
pub fn is_public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            // An IPv4-mapped address is the IPv4 address, and must be judged as one: ::ffff:127.0.0.1
            // is loopback however it is spelled.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            is_public_v6(v6)
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // 100.64.0.0/10 — carrier-grade NAT, which several clouds use for their metadata services.
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        // 169.254.169.254 is covered by link-local, but it is worth being explicit: this is the
        // address every cloud metadata service answers on, and the whole point of the screen.
        || ip == Ipv4Addr::new(169, 254, 169, 254))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fc00::/7 unique-local.
        || (segments[0] & 0xfe00) == 0xfc00
        // fe80::/10 link-local.
        || (segments[0] & 0xffc0) == 0xfe80)
}

/// Resolve a URL once, refuse anything non-public, and keep the addresses that were checked.
pub async fn guard(
    raw: &str,
    default_port: u16,
    allow_private: bool,
    require_https: bool,
) -> Result<Guarded, OutboundRefusal> {
    let url = Url::parse(raw.trim()).map_err(|_| OutboundRefusal::NotHttp)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(OutboundRefusal::NotHttp);
    }
    if require_https && url.scheme() != "https" {
        return Err(OutboundRefusal::InsecureScheme);
    }
    let host = url.host_str().ok_or(OutboundRefusal::NotHttp)?.to_owned();
    let port = url.port_or_known_default().unwrap_or(default_port);
    let resolved = resolve_addresses(&host, port, allow_private).await?;
    Ok(Guarded {
        url,
        host,
        addresses: resolved,
    })
}

/// Resolve and screen a TCP endpoint for protocols that do not use HTTP.
///
/// Callers connect directly to one of the returned socket addresses. That keeps a later DNS answer
/// from moving an approved LDAP or SMTP connection to a private address.
pub async fn resolve_addresses(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, OutboundRefusal> {
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| OutboundRefusal::Unresolvable)?
        .collect();
    if resolved.is_empty() {
        return Err(OutboundRefusal::Unresolvable);
    }
    // The switch exists for development and for deployments whose own services live on a private
    // network. It never changes the address set that gets pinned, so a rebinding name still cannot
    // move the request after the screen.
    if !allow_private
        && !resolved
            .iter()
            .all(|address| is_public_address(address.ip()))
    {
        return Err(OutboundRefusal::NonPublic);
    }
    Ok(resolved)
}

/// A client pinned to the addresses `guard` checked, with redirects refused.
pub fn client(guarded: &Guarded, timeout: std::time::Duration) -> reqwest::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);
    for address in &guarded.addresses {
        builder = builder.resolve(&guarded.host, *address);
    }
    builder.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_and_private_addresses_are_refused() {
        for raw in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = raw.parse().expect("a literal address");
            assert!(!is_public_address(ip), "{raw} must not be reachable");
        }
    }

    #[test]
    fn ordinary_public_addresses_pass() {
        for raw in ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"] {
            let ip: IpAddr = raw.parse().expect("a literal address");
            assert!(is_public_address(ip), "{raw} is an ordinary public address");
        }
    }

    #[tokio::test]
    async fn a_url_with_a_private_literal_is_refused() {
        let refusal = guard("http://127.0.0.1:8080/hook", 443, false, false)
            .await
            .err();
        assert_eq!(refusal, Some(OutboundRefusal::NonPublic));
    }

    #[tokio::test]
    async fn tcp_screen_rejects_private_dns_answers_and_returns_approved_addresses() {
        assert_eq!(
            resolve_addresses("localhost", 25, false).await,
            Err(OutboundRefusal::NonPublic)
        );
        let allowed = resolve_addresses("localhost", 25, true)
            .await
            .expect("development may use local relays");
        assert!(!allowed.is_empty());
        assert!(
            allowed
                .iter()
                .all(|address| !is_public_address(address.ip()))
        );
    }

    #[tokio::test]
    async fn production_rejects_plain_http_before_dns_resolution() {
        let refusal = guard("http://example.com/hook", 443, false, true)
            .await
            .err();
        assert_eq!(refusal, Some(OutboundRefusal::InsecureScheme));
    }

    #[tokio::test]
    async fn a_non_http_scheme_is_refused() {
        let refusal = guard("file:///etc/passwd", 443, false, false).await.err();
        assert_eq!(refusal, Some(OutboundRefusal::NotHttp));
    }

    #[tokio::test]
    async fn guarded_client_does_not_follow_redirects() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind local test server");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept request");
            stream
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/private\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("write redirect");
        });
        let guarded = Guarded {
            url: Url::parse(&format!("http://outbound-test.invalid:{}/", address.port()))
                .expect("test URL"),
            host: "outbound-test.invalid".to_owned(),
            addresses: vec![address],
        };
        let response = client(&guarded, std::time::Duration::from_secs(2))
            .expect("build pinned client")
            .get(guarded.url.clone())
            .send()
            .await
            .expect("receive redirect without following it");
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        server.await.expect("server task");
    }
}

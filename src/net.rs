//! Client address handling behind a reverse proxy (DESIGN.md §3).

use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;

/// The real client IP: the peer address, unless the peer is a trusted proxy, in which case
/// the right-most `X-Forwarded-For` entry that isn't itself a trusted proxy.
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
    let peer_ip = peer.ip().to_canonical();
    if !trusted.contains(&peer_ip) {
        return peer_ip;
    }
    let hops: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .collect();
    hops.into_iter()
        .rev()
        .find(|ip| !trusted.contains(ip))
        .unwrap_or(peer_ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(xff: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert("x-forwarded-for", xff.parse().unwrap());
        m
    }

    #[test]
    fn untrusted_peer_ignores_header() {
        let peer: SocketAddr = "203.0.113.9:1".parse().unwrap();
        assert_eq!(client_ip(peer, &h("1.2.3.4"), &[]), peer.ip());
    }

    #[test]
    fn trusted_peer_uses_rightmost_untrusted_hop() {
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        let peer = SocketAddr::new(proxy, 1);
        // Client spoofed 6.6.6.6; the proxy appended the real 1.2.3.4.
        assert_eq!(
            client_ip(peer, &h("6.6.6.6, 1.2.3.4"), &[proxy]),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(client_ip(peer, &HeaderMap::new(), &[proxy]), proxy);
    }
}

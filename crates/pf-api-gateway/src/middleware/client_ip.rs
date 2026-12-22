// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Client address resolution behind trusted proxies.
//!
//! `X-Forwarded-For` is written by whoever sends the request, so it is only
//! believed when the TCP peer is a configured proxy. Otherwise a caller could
//! pick a new address for each request to avoid the rate limit, or write
//! someone else's address into the audit trail.
//!
//! **NIST 800-53 Rev 5:** AU-3 — Content of Audit Records, SC-5 — `DoS` Protection

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request};
use ipnet::IpNet;

const FORWARDED_FOR: &str = "x-forwarded-for";

/// Returns the client address for `req`.
///
/// Yields `0.0.0.0` when the server did not record a peer address, which only
/// happens when the router is driven without a socket, as tests do.
#[must_use]
pub fn client_ip(req: &Request<Body>, trusted_proxies: &[IpNet]) -> IpAddr {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |ConnectInfo(addr)| {
            addr.ip().to_canonical()
        });
    resolve(peer, req.headers(), trusted_proxies)
}

/// Walks `X-Forwarded-For` from the nearest hop outwards and returns the first
/// address that is not a trusted proxy.
fn resolve(peer: IpAddr, headers: &HeaderMap, trusted_proxies: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted_proxies.iter().any(|net| net.contains(ip));

    let hops: Vec<&str> = headers
        .get_all(FORWARDED_FOR)
        .iter()
        .flat_map(|v| v.to_str().unwrap_or_default().split(','))
        .collect();

    let mut current = peer;
    for hop in hops.into_iter().rev() {
        if !is_trusted(&current) {
            break;
        }
        match hop.trim().parse::<IpAddr>() {
            Ok(ip) => current = ip.to_canonical(),
            // Everything beyond an unreadable hop is unreliable.
            Err(_) => break,
        }
    }
    current
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn forwarded(values: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for v in values {
            headers.append(FORWARDED_FOR, HeaderValue::from_static(v));
        }
        headers
    }

    fn proxies() -> Vec<IpNet> {
        vec!["10.0.0.0/8".parse().unwrap()]
    }

    #[test]
    fn nist_sc5_header_from_untrusted_peer_is_ignored() {
        // NIST 800-53 Rev 5: SC-5 — Denial-of-Service Protection
        // Evidence: a direct caller cannot choose its own address.
        let headers = forwarded(&["203.0.113.5"]);
        assert_eq!(
            resolve(ip("198.51.100.7"), &headers, &proxies()),
            ip("198.51.100.7")
        );
        assert_eq!(resolve(ip("10.0.0.1"), &headers, &[]), ip("10.0.0.1"));
    }

    #[test]
    fn header_from_trusted_proxy_is_used() {
        let headers = forwarded(&["203.0.113.5"]);
        assert_eq!(
            resolve(ip("10.0.0.1"), &headers, &proxies()),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn nist_au3_spoofed_leading_entries_are_skipped() {
        // NIST 800-53 Rev 5: AU-3 — Content of Audit Records
        // Evidence: the proxy appends the real client, so entries to its left
        // are the client's own claims and are not recorded.
        let headers = forwarded(&["1.2.3.4, 203.0.113.5"]);
        assert_eq!(
            resolve(ip("10.0.0.1"), &headers, &proxies()),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn proxy_chain_and_repeated_headers_are_followed() {
        let headers = forwarded(&["1.2.3.4, 203.0.113.5", "10.0.0.2"]);
        assert_eq!(
            resolve(ip("10.0.0.1"), &headers, &proxies()),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn malformed_hop_stops_at_the_last_known_address() {
        let headers = forwarded(&["203.0.113.5, not-an-ip"]);
        assert_eq!(
            resolve(ip("10.0.0.1"), &headers, &proxies()),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn missing_header_yields_the_peer() {
        assert_eq!(
            resolve(ip("10.0.0.1"), &HeaderMap::new(), &proxies()),
            ip("10.0.0.1")
        );
    }
}

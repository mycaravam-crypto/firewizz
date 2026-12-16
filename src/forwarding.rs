//! Trusted forwarding contract with the TLS terminator (issue #3).
//!
//! Only a peer listed in `trusted_proxies` may pass forwarding metadata to the
//! backend, and only `X-Forwarded-For`, `X-Forwarded-Proto` and
//! `X-Forwarded-Host`, each at most once and strictly validated. Everything
//! else (`Forwarded`, `X-Real-IP`, `Via`, other `X-Forwarded-*`) is removed,
//! and from any other peer all forwarding metadata is removed.

use crate::gate::Reason;
use http::uri::Authority;
use http::{HeaderMap, HeaderName, HeaderValue};
use std::net::IpAddr;

/// Most trusted networks a configuration may list.
pub const MAX_TRUSTED_PROXIES: usize = 16;
/// Most addresses accepted in one `X-Forwarded-For` value.
const MAX_FORWARDED_FOR: usize = 16;

/// The forwarding headers a trusted peer may set. The policy exempts exactly
/// these from undeclared-header denial; the transport guarantees they come
/// only from a trusted peer.
pub(crate) const TRUSTED_HEADERS: [&str; 3] =
    ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    /// An address, or an address and prefix length with no host bits set.
    fn parse(value: &str) -> Option<Self> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => {
                let address: IpAddr = address.parse().ok()?;
                // Decimal digits only: no sign, whitespace or leading zeros.
                if prefix.is_empty()
                    || !prefix.bytes().all(|b| b.is_ascii_digit())
                    || (prefix.len() > 1 && prefix.starts_with('0'))
                {
                    return None;
                }
                (address, prefix.parse::<u8>().ok()?)
            }
            None => {
                let address: IpAddr = value.parse().ok()?;
                (address, max_prefix(address))
            }
        };
        let network = Self { address, prefix };
        (prefix <= max_prefix(address) && network.masked(address) == Some(address))
            .then_some(network)
    }

    fn masked(self, address: IpAddr) -> Option<IpAddr> {
        match (self.address, address) {
            (IpAddr::V4(_), IpAddr::V4(address)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                Some(IpAddr::V4((u32::from(address) & mask).into()))
            }
            (IpAddr::V6(_), IpAddr::V6(address)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                Some(IpAddr::V6((u128::from(address) & mask).into()))
            }
            _ => None,
        }
    }

    fn contains(self, address: IpAddr) -> bool {
        self.masked(address) == Some(self.address)
    }
}

fn max_prefix(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

/// Peers allowed to supply forwarding metadata. Empty trusts no one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<Network>);

impl TrustedProxies {
    pub fn parse(values: &[String]) -> Result<Self, &'static str> {
        if values.len() > MAX_TRUSTED_PROXIES {
            return Err("trusted_proxies lists at most 16 networks");
        }
        values
            .iter()
            .map(|value| {
                Network::parse(value).ok_or(
                    "trusted_proxies entries must be IP addresses or networks with no host bits",
                )
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// IPv4-mapped IPv6 peers (dual-stack listeners) match IPv4 entries.
    pub fn contains(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.0.iter().any(|network| network.contains(peer))
    }

    /// Stable text for the configuration digest.
    pub(crate) fn canonical(&self) -> String {
        self.0
            .iter()
            .map(|network| format!("{}/{}", network.address, network.prefix))
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, Reason> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Reason::InvalidForwarding);
    }
    value
        .to_str()
        .map(Some)
        .map_err(|_| Reason::InvalidForwarding)
}

/// The canonical `X-Forwarded-For` value: one or more IP addresses.
fn forwarded_for(value: &str) -> Result<HeaderValue, Reason> {
    let addresses = value
        .split(',')
        .map(|entry| entry.trim_matches([' ', '\t']).parse::<IpAddr>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Reason::InvalidForwarding)?;
    if addresses.len() > MAX_FORWARDED_FOR {
        return Err(Reason::InvalidForwarding);
    }
    let canonical = addresses
        .iter()
        .map(IpAddr::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    HeaderValue::from_str(&canonical).map_err(|_| Reason::InvalidForwarding)
}

/// Validate a trusted peer's forwarding headers and remove all other
/// forwarding metadata. With `trusted == false`, remove all of it.
pub(crate) fn apply(headers: &mut HeaderMap, trusted: bool) -> Result<(), Reason> {
    let mut kept: Vec<(&str, HeaderValue)> = Vec::new();
    if trusted {
        if let Some(value) = single(headers, "x-forwarded-for")? {
            kept.push(("x-forwarded-for", forwarded_for(value)?));
        }
        if let Some(value) = single(headers, "x-forwarded-proto")? {
            if !matches!(value, "http" | "https") {
                return Err(Reason::InvalidForwarding);
            }
            let proto = if value == "https" { "https" } else { "http" };
            kept.push(("x-forwarded-proto", HeaderValue::from_static(proto)));
        }
        if let Some(value) = single(headers, "x-forwarded-host")? {
            let authority: Authority = value.parse().map_err(|_| Reason::InvalidForwarding)?;
            if authority.host().is_empty() || value.contains('@') {
                return Err(Reason::InvalidForwarding);
            }
            kept.push((
                "x-forwarded-host",
                HeaderValue::from_str(authority.as_str()).map_err(|_| Reason::InvalidForwarding)?,
            ));
        }
    }
    let names: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            matches!(name.as_str(), "forwarded" | "via" | "x-real-ip")
                || name.as_str().starts_with("x-forwarded-")
        })
        .cloned()
        .collect();
    for name in names {
        headers.remove(name);
    }
    for (name, value) in kept {
        headers.insert(name, value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxies(values: &[&str]) -> Result<TrustedProxies, &'static str> {
        TrustedProxies::parse(&values.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>())
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn trusted_networks_are_strict_and_match_by_prefix() {
        let trusted = proxies(&["172.30.80.0/24", "10.0.0.7", "fd00::/8"]).unwrap();
        assert!(trusted.contains(ip("172.30.80.2")));
        assert!(
            trusted.contains(ip("::ffff:172.30.80.2")),
            "IPv4-mapped peer"
        );
        assert!(!trusted.contains(ip("172.30.81.2")));
        assert!(trusted.contains(ip("10.0.0.7")));
        assert!(!trusted.contains(ip("10.0.0.8")));
        assert!(trusted.contains(ip("fd12::1")));
        assert!(!trusted.contains(ip("fe80::1")));
        assert_eq!(trusted.canonical(), "172.30.80.0/24,10.0.0.7/32,fd00::/8");
        assert!(proxies(&["0.0.0.0/0"]).unwrap().contains(ip("203.0.113.9")));
        assert!(!TrustedProxies::default().contains(ip("127.0.0.1")));
        for invalid in [
            "172.30.80.1/24",
            "172.30.80.0/33",
            "172.30.80.0/",
            "172.30.80.0/+8",
            "172.30.80.0/024",
            "172.30.80.0/ 24",
            "fd00::/129",
            "api",
            "",
        ] {
            assert!(proxies(&[invalid]).is_err(), "{invalid}");
        }
        assert!(proxies(&["10.0.0.1"; 17]).is_err());
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    const SPOOFED: [(&str, &str); 7] = [
        ("x-forwarded-for", "203.0.113.9"),
        ("x-forwarded-proto", "https"),
        ("x-forwarded-host", "public.test"),
        ("x-forwarded-port", "443"),
        ("forwarded", "for=203.0.113.9"),
        ("x-real-ip", "203.0.113.9"),
        ("via", "1.1 caddy"),
    ];

    #[test]
    fn untrusted_peers_cannot_supply_forwarding_metadata() {
        let mut map = headers(&SPOOFED);
        map.insert("authorization", HeaderValue::from_static("keep"));
        apply(&mut map, false).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map["authorization"], "keep");
    }

    #[test]
    fn trusted_peer_passes_only_the_validated_contract_headers() {
        let mut map = headers(&SPOOFED);
        map.insert(
            "x-forwarded-for",
            HeaderValue::from_static(" 203.0.113.9 ,\t2001:DB8::1"),
        );
        apply(&mut map, true).unwrap();
        assert_eq!(map.len(), 3);
        assert_eq!(map["x-forwarded-for"], "203.0.113.9, 2001:db8::1");
        assert_eq!(map["x-forwarded-proto"], "https");
        assert_eq!(map["x-forwarded-host"], "public.test");
        // Absent headers stay absent.
        let mut empty = HeaderMap::new();
        apply(&mut empty, true).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn malformed_trusted_metadata_fails_closed() {
        for pairs in [
            &[("x-forwarded-for", "203.0.113.9:443")][..],
            &[("x-forwarded-for", "unknown")],
            &[("x-forwarded-for", "")],
            &[("x-forwarded-for", "203.0.113.9,")],
            &[("x-forwarded-for", "[2001:db8::1]")],
            &[
                ("x-forwarded-for", "1.1.1.1"),
                ("x-forwarded-for", "2.2.2.2"),
            ],
            &[("x-forwarded-proto", "HTTPS")],
            &[("x-forwarded-proto", "ftp")],
            &[
                ("x-forwarded-proto", "http"),
                ("x-forwarded-proto", "https"),
            ],
            &[("x-forwarded-host", "user@public.test")],
            &[("x-forwarded-host", "public.test/path")],
            &[("x-forwarded-host", "")],
        ] {
            let mut map = headers(pairs);
            assert_eq!(
                apply(&mut map, true),
                Err(Reason::InvalidForwarding),
                "{pairs:?}"
            );
        }
        let long = vec!["10.0.0.1"; MAX_FORWARDED_FOR + 1].join(",");
        let mut map = HeaderMap::new();
        map.insert("x-forwarded-for", HeaderValue::from_str(&long).unwrap());
        assert_eq!(apply(&mut map, true), Err(Reason::InvalidForwarding));
    }
}

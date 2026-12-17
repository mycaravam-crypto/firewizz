//! Trusted proxy setting (#38, part of #26 A4).
//!
//! Firewizz's only client is the reverse proxy. With `trusted_proxy` set, the
//! proxy's `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are
//! validated and forwarded in normalized form, and request events carry the
//! client address in the configured form. All other forwarding metadata
//! (`Forwarded`, `X-Real-IP`, `Via`, other `X-Forwarded-*`) is always removed;
//! without the setting, all of it is removed.

use crate::gate::Reason;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Most addresses accepted in one `X-Forwarded-For` value.
const MAX_FORWARDED_FOR: usize = 16;

/// The forwarding headers the trusted proxy may set. The policy exempts
/// exactly these from undeclared-header denial; the transport removes them
/// unless `trusted_proxy` is set, and validates them when it is.
pub(crate) const TRUSTED_HEADERS: [&str; 3] =
    ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"];

/// The `trusted_proxy` setting: trust the proxy's forwarding headers, and log
/// the client address in full or truncated to its network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientIdentity {
    Full,
    /// IPv4 to /24 and IPv6 to /48, for logs that must not hold full addresses.
    Truncated,
}

impl ClientIdentity {
    /// Stable digest input; must not follow serde renames implicitly.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Truncated => "truncated",
        }
    }

    /// The client identifier for events: the last `X-Forwarded-For` address,
    /// which the trusted proxy itself observed. `None` when the header is
    /// absent or invalid; an invalid header is also denied by `apply`.
    pub(crate) fn client(self, headers: &HeaderMap) -> Option<IpAddr> {
        let value = single(headers, "x-forwarded-for").ok()??;
        let last = *addresses(value).ok()?.last()?;
        Some(match self {
            Self::Full => last,
            Self::Truncated => truncate(last),
        })
    }
}

fn truncate(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & 0xffff_ff00)),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 80))),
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

/// One to 16 comma-separated IP addresses, without ports or brackets.
fn addresses(value: &str) -> Result<Vec<IpAddr>, Reason> {
    let addresses = value
        .split(',')
        .map(|entry| entry.trim_matches([' ', '\t']).parse::<IpAddr>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Reason::InvalidForwarding)?;
    if addresses.len() > MAX_FORWARDED_FOR {
        return Err(Reason::InvalidForwarding);
    }
    Ok(addresses)
}

fn header(value: &str) -> Result<HeaderValue, Reason> {
    HeaderValue::from_str(value).map_err(|_| Reason::InvalidForwarding)
}

/// Validate and normalize the trusted proxy's forwarding headers, and remove
/// all other forwarding metadata. With `trusted == false`, remove all of it.
pub(crate) fn apply(headers: &mut HeaderMap, trusted: bool) -> Result<(), Reason> {
    let mut kept: Vec<(&str, HeaderValue)> = Vec::new();
    if trusted {
        if let Some(value) = single(headers, "x-forwarded-for")? {
            let canonical = addresses(value)?
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            kept.push(("x-forwarded-for", header(&canonical)?));
        }
        if let Some(value) = single(headers, "x-forwarded-proto")? {
            let proto = match value {
                "http" => "http",
                "https" => "https",
                _ => return Err(Reason::InvalidForwarding),
            };
            kept.push(("x-forwarded-proto", HeaderValue::from_static(proto)));
        }
        if let Some(value) = single(headers, "x-forwarded-host")? {
            let authority =
                crate::transport::host_authority(value).ok_or(Reason::InvalidForwarding)?;
            // Host names are case-insensitive; forward one spelling.
            kept.push((
                "x-forwarded-host",
                header(&authority.as_str().to_ascii_lowercase())?,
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
        ("x-forwarded-host", "Public.Test:443"),
        ("x-forwarded-port", "443"),
        ("forwarded", "for=203.0.113.9"),
        ("x-real-ip", "203.0.113.9"),
        ("via", "1.1 caddy"),
    ];

    #[test]
    fn without_the_setting_all_forwarding_metadata_is_removed() {
        let mut map = headers(&SPOOFED);
        map.insert("authorization", HeaderValue::from_static("keep"));
        apply(&mut map, false).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map["authorization"], "keep");
    }

    #[test]
    fn trusted_proxy_headers_are_forwarded_normalized() {
        let mut map = headers(&SPOOFED);
        map.insert(
            "x-forwarded-for",
            HeaderValue::from_static(" 203.0.113.9 ,\t2001:DB8::1"),
        );
        apply(&mut map, true).unwrap();
        assert_eq!(map.len(), 3);
        assert_eq!(map["x-forwarded-for"], "203.0.113.9, 2001:db8::1");
        assert_eq!(map["x-forwarded-proto"], "https");
        assert_eq!(map["x-forwarded-host"], "public.test:443");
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
            &[("x-forwarded-host", "public.test:port")],
            &[("x-forwarded-host", "public.test:65536")],
            &[("x-forwarded-host", "public.test:")],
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

    fn client(form: ClientIdentity, value: &'static str) -> Option<String> {
        form.client(&headers(&[("x-forwarded-for", value)]))
            .map(|ip| ip.to_string())
    }

    #[test]
    fn client_identifier_is_the_proxy_observed_address_in_the_configured_form() {
        use ClientIdentity::{Full, Truncated};
        assert_eq!(client(Full, "203.0.113.9").as_deref(), Some("203.0.113.9"));
        assert_eq!(
            client(Truncated, "203.0.113.9").as_deref(),
            Some("203.0.113.0")
        );
        assert_eq!(
            client(Truncated, "2001:db8:abcd:12:3456::7").as_deref(),
            Some("2001:db8:abcd::")
        );
        assert_eq!(
            client(Truncated, "::ffff:203.0.113.9").as_deref(),
            Some("203.0.113.0")
        );
        // A client-supplied first entry cannot choose the identifier.
        assert_eq!(
            client(Full, "198.51.100.1, 203.0.113.9").as_deref(),
            Some("203.0.113.9")
        );
        assert_eq!(client(Full, "not-an-address"), None);
        assert_eq!(Full.client(&HeaderMap::new()), None);
    }
}

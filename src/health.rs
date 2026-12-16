//! Readiness probe (#31). Serve binds only after the policy validates, so an
//! accepted TCP connection means the policy is loaded. No HTTP request is sent.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

/// Fixed connect deadline; a probe never retries.
pub const TIMEOUT: Duration = Duration::from_secs(1);

/// The address a local probe connects to: an unspecified listen address
/// (all interfaces) is reached through loopback of the same family.
pub fn target(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

/// One bounded connect attempt to the listener; the connection is closed at once.
pub fn probe(listen: SocketAddr) -> io::Result<()> {
    TcpStream::connect_timeout(&target(listen), TIMEOUT).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn unspecified_addresses_map_to_loopback_of_the_same_family() {
        let cases = [
            ("0.0.0.0:8080", "127.0.0.1:8080"),
            ("[::]:8080", "[::1]:8080"),
            ("127.0.0.1:9", "127.0.0.1:9"),
            ("192.0.2.7:8080", "192.0.2.7:8080"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
        ];
        for (listen, expected) in cases {
            assert_eq!(
                target(listen.parse().unwrap()),
                expected.parse::<SocketAddr>().unwrap()
            );
        }
    }

    #[test]
    fn probe_succeeds_only_while_listening() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        probe(address).unwrap();
        let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), address.port());
        probe(unspecified).unwrap();
        drop(listener);
        assert!(probe(address).is_err());
    }
}

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _};
use tokio::io::{AsyncRead, AsyncWrite};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Parse a target into `(host, port)`, defaulting to port 9000.
///
/// Both bracketed and unbracketed IPv6 literals are accepted. An unbracketed
/// IPv6 literal always uses the default port because its final component is
/// ambiguous with a port.
///
/// # Errors
///
/// Returns an error for malformed bracket syntax, empty hosts, or invalid
/// ports.
pub fn parse_host_port(target: &str) -> Result<(&str, u16), String> {
    let target = target.trim();
    if target.is_empty() {
        return Err("address is empty".to_owned());
    }

    if let Some(rest) = target.strip_prefix('[') {
        let bracket_end = rest
            .find(']')
            .ok_or_else(|| "invalid bracketed address".to_owned())?;
        let host = rest
            .get(..bracket_end)
            .filter(|host| !host.is_empty())
            .ok_or_else(|| "address host is empty".to_owned())?;
        let suffix = rest
            .get(bracket_end.saturating_add(1)..)
            .ok_or_else(|| "address is truncated".to_owned())?;
        return match suffix {
            "" => Ok((host, 9000)),
            value if value.starts_with(':') => {
                let port = parse_port(value.get(1..).unwrap_or_default())?;
                Ok((host, port))
            }
            _ => Err("invalid bracketed address suffix".to_owned()),
        };
    }

    if target.parse::<IpAddr>().is_ok() {
        return Ok((target, 9000));
    }

    if let Some((host, port)) = target.rsplit_once(':') {
        if host.is_empty() {
            return Err("address host is empty".to_owned());
        }
        return Ok((host, parse_port(port)?));
    }

    Ok((target, 9000))
}

/// Validate a `DirectLocalOnly` endpoint when importing an authenticated room code.
///
/// DNS names are resolved immediately and every answer must be within the local
/// address set. The connection path repeats the same classification and checks
/// the connected peer, so an address that changes after import still fails
/// closed.
pub fn validate_direct_local_endpoint_import(host: &str, port: u16) -> Result<(), String> {
    validate_destination(host, port)?;
    validate_direct_local_host(host)?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        let endpoint = normalize_socket_addr(SocketAddr::new(ip, port))?;
        return if is_direct_local_ip(endpoint.ip()) {
            Ok(())
        } else {
            Err("direct endpoint is outside the allowed local address ranges".into())
        };
    }

    let mut found = false;
    for endpoint in (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("direct local DNS resolution failed: {error}"))?
    {
        found = true;
        let endpoint = normalize_socket_addr(endpoint)?;
        if !is_direct_local_ip(endpoint.ip()) {
            return Err("direct hostname resolved outside the allowed local address ranges".into());
        }
    }
    if !found {
        return Err("direct hostname resolved to no addresses".into());
    }
    Ok(())
}

pub(super) fn validate_direct_local_host(host: &str) -> Result<(), String> {
    if host.contains('%') {
        return Err("scoped IPv6 endpoints are not supported".into());
    }
    let canonical_name = host.trim_end_matches('.');
    if canonical_name.to_ascii_lowercase().ends_with(".onion") {
        return Err("onion endpoints require Tor".into());
    }
    Ok(())
}

pub(super) fn normalize_socket_addr(endpoint: SocketAddr) -> Result<SocketAddr, String> {
    match endpoint {
        SocketAddr::V4(_) => Ok(endpoint),
        SocketAddr::V6(v6) if v6.scope_id() != 0 => {
            Err("scoped IPv6 endpoints are not supported".into())
        }
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => Ok(SocketAddr::new(IpAddr::V4(v4), v6.port())),
            None => Ok(SocketAddr::new(IpAddr::V6(*v6.ip()), v6.port())),
        },
    }
}

/// Return whether an address is permitted by the `DirectLocalOnly` profile.
///
/// The profile exists so a room code can point at this host or at a peer on the
/// same LAN. That admits exactly two families: loopback (`127.0.0.0/8`, `::1`)
/// and the private-use blocks (`10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`, `fc00::/7`). Every other class below is refused by an
/// explicit rule, because each one fails the "this is the machine or its LAN"
/// test for its own reason:
///
/// - Unspecified (`0.0.0.0`, `::`) carries no destination: the kernel picks a
///   local address at connect time, so the peer that answers is not the address
///   this function approved and the post-connect peer check can never match.
/// - Multicast (`224.0.0.0/4`, `ff00::/8`) and broadcast (`255.255.255.255`)
///   name a group instead of a peer; a TCP connection to them either fails or
///   reaches whichever member won the race, so the validated address says
///   nothing about who was reached.
/// - Link-local (`169.254.0.0/16`, `fe80::/10`) is not part of the LAN a room
///   code is meant to name, and `169.254.169.254` is the instance metadata
///   service on cloud hosts, so admitting the block turns "import this room
///   code" into a request to that host's credentials. IPv6 link-local is
///   unusable here anyway: it needs a scope id to be routable and the wire
///   format carries none (see `validate_direct_local_host`). The cost of this
///   rule is that a machine with no DHCP lease only holds an APIPA
///   `169.254.x.x` address and has to be reached over loopback or RFC 1918
///   instead.
/// - Public, CGNAT (`100.64.0.0/10`), documentation and reserved ranges are
///   simply not local, so the profile does not cover them.
///
/// IPv4-mapped IPv6 input is normalized to IPv4 first, so
/// `::ffff:169.254.169.254` is subject to the IPv4 rules rather than slipping
/// through as an unrelated `::ffff:0:0/96` address.
pub fn is_direct_local_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => is_direct_local_v4(v4),
        IpAddr::V6(v6) => is_direct_local_v6(v6),
    }
}

fn is_direct_local_v4(ip: Ipv4Addr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_link_local() {
        return false;
    }
    ip.is_loopback() || ip.is_private()
}

fn is_direct_local_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() || is_ipv6_link_local(ip) {
        return false;
    }
    ip.is_loopback() || is_ipv6_unique_local(ip)
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

const fn is_ipv6_unique_local(ip: Ipv6Addr) -> bool {
    ip.octets()[0] & 0xfe == 0xfc
}

/// `fe80::/10`: the first ten bits are `1111111010`, i.e. first octet
/// `0xfe` and the top two bits of the second octet `10`.
const fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    ip.octets()[0] == 0xfe && ip.octets()[1] & 0xc0 == 0x80
}

pub(super) fn validate_destination(host: &str, port: u16) -> Result<(), String> {
    if host.is_empty() {
        return Err("destination host is empty".to_owned());
    }
    if host.len() > u8::MAX.into() && host.parse::<IpAddr>().is_err() {
        return Err("destination hostname is too long for SOCKS5".to_owned());
    }
    if host.chars().any(char::is_control) {
        return Err("destination host contains control characters".to_owned());
    }
    if port == 0 {
        return Err("destination port must not be zero".to_owned());
    }
    Ok(())
}

pub(super) fn parse_port(value: &str) -> Result<u16, String> {
    let port = value
        .parse::<u16>()
        .map_err(|_error| "invalid port".to_owned())?;
    if port == 0 {
        return Err("port must not be zero".to_owned());
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(value: &str) -> bool {
        is_direct_local_ip(value.parse().expect("valid IP literal"))
    }

    #[test]
    fn direct_local_allows_loopback_and_rfc1918() {
        for value in ["127.0.0.1", "10.1.2.3", "192.168.1.10", "::1"] {
            assert!(allowed(value), "expected {value} to be allowed");
        }
    }

    #[test]
    fn direct_local_rejects_unspecified_multicast_and_broadcast() {
        for value in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
            "ff02::1",
        ] {
            assert!(!allowed(value), "expected {value} to be rejected");
        }
    }

    #[test]
    fn direct_local_rejects_link_local_and_metadata_endpoint() {
        for value in [
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "::ffff:169.254.169.254",
        ] {
            assert!(!allowed(value), "expected {value} to be rejected");
        }
    }
}

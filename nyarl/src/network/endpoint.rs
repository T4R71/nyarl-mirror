use std::net::{IpAddr, Ipv6Addr, SocketAddr, ToSocketAddrs as _};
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
pub fn is_direct_local_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST || is_ipv6_unique_local(v6),
    }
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

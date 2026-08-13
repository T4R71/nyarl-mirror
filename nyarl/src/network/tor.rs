//! Tor networking through a managed Tor Expert Bundle process.
//!
//! Nyarl never resolves destination hostnames before passing them to SOCKS5.
//! Release packages place Tor and Lyrebird in the `tor` directory next to
//! `nyarl.exe`. Development builds can use `NYARL_TOR_BIN` and
//! `NYARL_LYREBIRD_BIN` to select explicitly installed binaries.

use fast_socks5::client::{Config as SocksConfig, Socks5Stream};
use parking_lot::RwLock;
use rand::RngCore as _;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};

/// Tor mode file size limit (1 MiB).
pub const TOR_MAX_FILE_SIZE: u64 = 1_048_576;

const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(120);
const SOCKS_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const SOCKS_READY_TIMEOUT: Duration = Duration::from_secs(5);
const PROCESS_STOP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BRIDGE_LINE_LEN: usize = 4_096;
const MAX_STARTUP_DIAGNOSTICS: usize = 8;

static TOR_READY: AtomicBool = AtomicBool::new(false);
static TOR_SOCKS_ADDR: LazyLock<RwLock<Option<SocketAddr>>> = LazyLock::new(|| RwLock::new(None));
static TOR_PROCESS: LazyLock<tokio::sync::Mutex<Option<TorProcessControl>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));

#[derive(Debug, Clone)]
struct TorExecutables {
    tor: PathBuf,
    lyrebird: Option<PathBuf>,
}

struct TorProcessControl {
    shutdown: oneshot::Sender<()>,
    done: oneshot::Receiver<()>,
}

#[derive(Debug)]
struct TorOutput {
    source: &'static str,
    line: String,
}

/// Start the bundled Tor process and wait for a complete bootstrap.
///
/// `bridge` accepts one obfs4 bridge line. `data_dir` is persistent so Tor can
/// retain guard and consensus state between launches.
///
/// # Errors
///
/// Returns an error when the bundle is missing, bridge configuration is
/// invalid, Tor exits early, or bootstrap does not complete before timeout.
pub async fn init_tor_client(bridge: Option<&str>, data_dir: &Path) -> Result<(), String> {
    let bridge = bridge
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(validate_obfs4_bridge)
        .transpose()?;

    let mut process_slot = TOR_PROCESS.lock().await;
    if is_tor_ready() {
        return Ok(());
    }

    if let Some(previous) = process_slot.take() {
        stop_process(previous).await;
    }

    set_tor_state(false, None);
    let executables = resolve_executables(bridge.is_some())?;
    let control = launch_tor(&executables, bridge.as_deref(), data_dir).await?;
    *process_slot = Some(control);
    crate::store::config::TOR_FAILED.store(false, Ordering::Release);
    Ok(())
}

/// Stop the managed Tor process and wait for it to exit.
pub async fn shutdown_tor_client() {
    set_tor_state(false, None);
    let control = TOR_PROCESS.lock().await.take();
    if let Some(control) = control {
        stop_process(control).await;
    }
}

/// Connect to a target through the managed Tor SOCKS5 listener.
///
/// A fresh SOCKS username/password pair is generated for every connection so
/// Tor's `IsolateSOCKSAuth` policy can isolate streams. Destination domains are
/// sent as SOCKS domain names and are therefore resolved by Tor, not locally.
///
/// # Errors
///
/// Returns an error when Tor is unavailable or the SOCKS handshake fails.
pub async fn tor_connect(
    host: &str,
    port: u16,
) -> Result<Socks5Stream<tokio::net::TcpStream>, String> {
    let socks_addr = current_socks_addr().ok_or("Tor is not ready")?;
    connect_through_socks(socks_addr, host, port).await
}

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

/// Whether the managed Tor process has completed bootstrap and is still alive.
pub fn is_tor_ready() -> bool {
    TOR_READY.load(Ordering::Acquire)
}

/// Connect directly or through Tor and return the common asynchronous stream
/// interface used by the node and relay layers.
///
/// # Errors
///
/// Returns an error when address validation or connection setup fails.
pub async fn connect_with_tor(
    host: &str,
    port: u16,
    use_tor: bool,
) -> Result<Box<dyn crate::network::node::AsyncStream>, String> {
    validate_destination(host, port)?;
    if use_tor {
        let stream = tor_connect(host, port).await?;
        Ok(Box::new(stream))
    } else {
        let stream = connect_direct_local(host, port).await?;
        Ok(Box::new(stream))
    }
}

async fn connect_direct_local(host: &str, port: u16) -> Result<tokio::net::TcpStream, String> {
    tokio::time::timeout(SOCKS_CONNECT_TIMEOUT, async {
        let endpoints = resolve_direct_local_endpoints(host, port).await?;
        let mut last_error = None;

        for endpoint in &endpoints {
            match tokio::net::TcpStream::connect(endpoint).await {
                Ok(stream) => {
                    let peer = normalize_socket_addr(
                        stream
                            .peer_addr()
                            .map_err(|error| format!("cannot inspect direct peer: {error}"))?,
                    )?;
                    if !endpoints.contains(&peer) || !is_direct_local_ip(peer.ip()) {
                        return Err("direct peer is outside the validated local address set".into());
                    }
                    return Ok(stream);
                }
                Err(error) => last_error = Some(error),
            }
        }

        Err(last_error.map_or_else(
            || "direct local endpoint set is empty".to_owned(),
            |error| format!("direct local connection failed: {error}"),
        ))
    })
    .await
    .map_err(|_elapsed| "direct local connection timed out".to_owned())?
}

async fn resolve_direct_local_endpoints(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    validate_direct_local_host(host)?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        let endpoint = normalize_socket_addr(SocketAddr::new(ip, port))?;
        if !is_direct_local_ip(endpoint.ip()) {
            return Err("direct endpoint is outside the allowed local address ranges".into());
        }
        return Ok(vec![endpoint]);
    }

    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| format!("direct local DNS resolution failed: {error}"))?;
    let mut endpoints = Vec::new();
    for endpoint in resolved {
        let endpoint = normalize_socket_addr(endpoint)?;
        if !is_direct_local_ip(endpoint.ip()) {
            return Err("direct hostname resolved outside the allowed local address ranges".into());
        }
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    if endpoints.is_empty() {
        return Err("direct hostname resolved to no addresses".into());
    }
    Ok(endpoints)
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

fn validate_direct_local_host(host: &str) -> Result<(), String> {
    if host.contains('%') {
        return Err("scoped IPv6 endpoints are not supported".into());
    }
    let canonical_name = host.trim_end_matches('.');
    if canonical_name.to_ascii_lowercase().ends_with(".onion") {
        return Err("onion endpoints require Tor".into());
    }
    Ok(())
}

fn normalize_socket_addr(endpoint: SocketAddr) -> Result<SocketAddr, String> {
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

async fn connect_through_socks(
    socks_addr: SocketAddr,
    host: &str,
    port: u16,
) -> Result<Socks5Stream<tokio::net::TcpStream>, String> {
    validate_destination(host, port)?;

    let mut isolation = [0_u8; 32];
    rand::rng().fill_bytes(&mut isolation);
    let username = hex::encode(&isolation[..16]);
    let password = hex::encode(&isolation[16..]);
    isolation.fill(0);

    let mut config = SocksConfig::default();
    config.set_connect_timeout(SOCKS_CONNECT_TIMEOUT);
    tokio::time::timeout(
        SOCKS_CONNECT_TIMEOUT,
        Socks5Stream::connect_with_password(
            socks_addr,
            host.to_owned(),
            port,
            username,
            password,
            config,
        ),
    )
    .await
    .map_err(|_elapsed| "Tor SOCKS5 connection timed out".to_owned())?
    .map_err(|error| format!("Tor SOCKS5 connection failed: {error}"))
}

fn validate_destination(host: &str, port: u16) -> Result<(), String> {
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

fn parse_port(value: &str) -> Result<u16, String> {
    let port = value
        .parse::<u16>()
        .map_err(|_error| "invalid port".to_owned())?;
    if port == 0 {
        return Err("port must not be zero".to_owned());
    }
    Ok(port)
}

fn validate_obfs4_bridge(line: &str) -> Result<String, String> {
    if line.len() > MAX_BRIDGE_LINE_LEN {
        return Err("obfs4 bridge line is too long".to_owned());
    }
    if line.chars().any(char::is_control) {
        return Err("obfs4 bridge line contains control characters".to_owned());
    }

    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.first().copied() != Some("obfs4") {
        return Err("only obfs4 bridge lines are supported".to_owned());
    }
    let endpoint = fields
        .get(1)
        .ok_or_else(|| "obfs4 bridge endpoint is missing".to_owned())?;
    validate_bridge_endpoint(endpoint)?;

    let fingerprint = fields
        .get(2)
        .ok_or_else(|| "obfs4 bridge fingerprint is missing".to_owned())?;
    if fingerprint.len() != 40 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("obfs4 bridge fingerprint must be 40 hexadecimal characters".to_owned());
    }
    if !fields.iter().skip(3).any(|field| {
        field
            .strip_prefix("cert=")
            .is_some_and(|cert| !cert.is_empty())
    }) {
        return Err("obfs4 bridge cert parameter is missing".to_owned());
    }

    Ok(line.to_owned())
}

fn validate_bridge_endpoint(endpoint: &str) -> Result<(), String> {
    let (host, port) = if let Some(rest) = endpoint.strip_prefix('[') {
        let end = rest
            .find("]:")
            .ok_or_else(|| "invalid obfs4 bridge endpoint".to_owned())?;
        let host = rest
            .get(..end)
            .ok_or_else(|| "invalid obfs4 bridge endpoint".to_owned())?;
        let port = rest
            .get(end.saturating_add(2)..)
            .ok_or_else(|| "invalid obfs4 bridge endpoint".to_owned())?;
        (host, port)
    } else {
        endpoint
            .rsplit_once(':')
            .ok_or_else(|| "invalid obfs4 bridge endpoint".to_owned())?
    };
    if host.is_empty() {
        return Err("obfs4 bridge host is empty".to_owned());
    }
    parse_port(port).map(|_port| ())
}

async fn launch_tor(
    executables: &TorExecutables,
    bridge: Option<&str>,
    data_dir: &Path,
) -> Result<TorProcessControl, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|error| format!("cannot create Tor data directory: {error}"))?;
    let data_dir = data_dir
        .canonicalize()
        .map_err(|error| format!("cannot resolve Tor data directory: {error}"))?;
    let socks_addr = reserve_socks_addr()?;
    let arguments = tor_arguments(executables, bridge, &data_dir, socks_addr)?;

    let mut command = Command::new(&executables.tor);
    command
        .args(arguments)
        .current_dir(
            executables
                .tor
                .parent()
                .ok_or_else(|| "Tor executable has no parent directory".to_owned())?,
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_remove("NYARL_IPC_TOKEN")
        .env_remove("NYARL_ROOM_PROCESS_AUTH");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.as_std_mut().creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = command
        .spawn()
        .map_err(|error| format!("cannot start Tor: {error}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "cannot capture Tor stdout".to_owned())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "cannot capture Tor stderr".to_owned())?;

    let (output_tx, mut output_rx) = mpsc::unbounded_channel();
    tokio::spawn(drain_tor_output("stdout", stdout, output_tx.clone()));
    tokio::spawn(drain_tor_output("stderr", stderr, output_tx));

    if let Err(error) = wait_for_bootstrap(&mut child, &mut output_rx).await {
        terminate_child(&mut child).await;
        return Err(error);
    }
    if let Err(error) = wait_for_socks_listener(socks_addr).await {
        terminate_child(&mut child).await;
        return Err(error);
    }

    set_tor_state(true, Some(socks_addr));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (done_tx, done_rx) = oneshot::channel();
    tokio::spawn(supervise_tor(child, shutdown_rx, done_tx));

    Ok(TorProcessControl {
        shutdown: shutdown_tx,
        done: done_rx,
    })
}

fn tor_arguments(
    executables: &TorExecutables,
    bridge: Option<&str>,
    data_dir: &Path,
    socks_addr: SocketAddr,
) -> Result<Vec<OsString>, String> {
    let mut arguments = vec![
        OsString::from("--ClientOnly"),
        OsString::from("1"),
        OsString::from("--RunAsDaemon"),
        OsString::from("0"),
        OsString::from("--DataDirectory"),
        data_dir.as_os_str().to_owned(),
        OsString::from("--SocksPort"),
        OsString::from(format!("{socks_addr} IsolateSOCKSAuth")),
        OsString::from("--SafeSocks"),
        OsString::from("1"),
        OsString::from("--TestSocks"),
        OsString::from("1"),
        OsString::from("--Log"),
        OsString::from("notice stdout"),
    ];

    if let Some(bridge) = bridge {
        let lyrebird = executables
            .lyrebird
            .as_deref()
            .ok_or_else(|| "Lyrebird is required for an obfs4 bridge".to_owned())?;
        arguments.extend([
            OsString::from("--UseBridges"),
            OsString::from("1"),
            OsString::from("--ClientTransportPlugin"),
            OsString::from(format!("obfs4 exec {}", quote_tor_path(lyrebird))),
            OsString::from("--Bridge"),
            OsString::from(bridge),
        ]);
    }

    Ok(arguments)
}

fn quote_tor_path(path: &Path) -> String {
    let escaped = path
        .to_string_lossy()
        .replace('\\', "/")
        .replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn resolve_executables(require_lyrebird: bool) -> Result<TorExecutables, String> {
    let executable_dir = std::env::current_exe()
        .map_err(|error| format!("cannot locate Nyarl executable: {error}"))?
        .parent()
        .ok_or_else(|| "Nyarl executable has no parent directory".to_owned())?
        .to_path_buf();

    let tor_name = if cfg!(windows) { "tor.exe" } else { "tor" };
    let tor = resolve_binary(
        "Tor",
        "NYARL_TOR_BIN",
        [
            executable_dir.join("tor").join(tor_name),
            executable_dir.join(tor_name),
        ],
    )?;

    let lyrebird = if require_lyrebird {
        let lyrebird_name = if cfg!(windows) {
            "lyrebird.exe"
        } else {
            "lyrebird"
        };
        let tor_dir = tor
            .parent()
            .ok_or_else(|| "Tor executable has no parent directory".to_owned())?;
        Some(resolve_binary(
            "Lyrebird",
            "NYARL_LYREBIRD_BIN",
            [
                tor_dir.join(lyrebird_name),
                tor_dir.join("pluggable_transports").join(lyrebird_name),
                executable_dir.join("tor").join(lyrebird_name),
            ],
        )?)
    } else {
        None
    };

    Ok(TorExecutables { tor, lyrebird })
}

fn resolve_binary<const N: usize>(
    label: &str,
    override_name: &str,
    candidates: [PathBuf; N],
) -> Result<PathBuf, String> {
    if let Some(value) = std::env::var_os(override_name).filter(|value| !value.is_empty()) {
        let path = PathBuf::from(value);
        return canonical_file(label, &path).map_err(|error| {
            format!("{override_name} does not identify a valid {label} executable: {error}")
        });
    }

    for candidate in &candidates {
        if candidate.is_file() {
            return canonical_file(label, candidate);
        }
    }

    let searched = candidates
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "{label} executable is missing; searched {searched}. Set {override_name} for development builds"
    ))
}

fn canonical_file(label: &str, path: &Path) -> Result<PathBuf, String> {
    if !path.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    path.canonicalize()
        .map_err(|error| format!("cannot resolve {label} path {}: {error}", path.display()))
}

fn reserve_socks_addr() -> Result<SocketAddr, String> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| format!("cannot reserve a Tor SOCKS port: {error}"))?;
    listener
        .local_addr()
        .map_err(|error| format!("cannot inspect reserved Tor SOCKS port: {error}"))
}

async fn wait_for_bootstrap(
    child: &mut Child,
    output_rx: &mut mpsc::UnboundedReceiver<TorOutput>,
) -> Result<(), String> {
    let mut diagnostics = Vec::new();
    let bootstrap = async {
        loop {
            tokio::select! {
                output = output_rx.recv() => {
                    let output = output.ok_or_else(|| "Tor closed its output before bootstrap".to_owned())?;
                    let line = sanitize_tor_log(&output.line);
                    if line.contains("Bootstrapped") {
                        crate::debug::debug_log(&format!("[Tor:{}] {line}", output.source));
                    }
                    if line.contains("Bootstrapped 100%") {
                        return Ok(());
                    }
                    if diagnostics.len() == MAX_STARTUP_DIAGNOSTICS {
                        diagnostics.remove(0);
                    }
                    if !line.is_empty() {
                        diagnostics.push(format!("{}: {line}", output.source));
                    }
                }
                status = child.wait() => {
                    let status = status.map_err(|error| format!("cannot wait for Tor: {error}"))?;
                    let detail = diagnostics.join(" | ");
                    return Err(format!("Tor exited before bootstrap ({status}): {detail}"));
                }
            }
        }
    };

    tokio::time::timeout(BOOTSTRAP_TIMEOUT, bootstrap)
        .await
        .map_err(|_elapsed| {
            let detail = diagnostics.join(" | ");
            format!("Tor bootstrap timed out after 120 seconds: {detail}")
        })?
}

async fn wait_for_socks_listener(socks_addr: SocketAddr) -> Result<(), String> {
    tokio::time::timeout(SOCKS_READY_TIMEOUT, async {
        loop {
            match tokio::net::TcpStream::connect(socks_addr).await {
                Ok(stream) => {
                    drop(stream);
                    return;
                }
                Err(_error) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
    .map_err(|_elapsed| "Tor reported bootstrap but its SOCKS listener is unavailable".to_owned())
}

async fn drain_tor_output<R>(
    source: &'static str,
    reader: R,
    output_tx: mpsc::UnboundedSender<TorOutput>,
) where
    R: AsyncRead + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => {
                let _send_result = output_tx.send(TorOutput { source, line });
            }
            Ok(None) => break,
            Err(error) => {
                crate::debug::debug_log(&format!("[Tor:{source}] output error: {error}"));
                break;
            }
        }
    }
}

fn sanitize_tor_log(line: &str) -> String {
    line.split_whitespace()
        .map(|field| {
            if field.starts_with("cert=") {
                "cert=<redacted>"
            } else {
                field
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

async fn supervise_tor(
    mut child: Child,
    shutdown: oneshot::Receiver<()>,
    done: oneshot::Sender<()>,
) {
    let requested_shutdown = tokio::select! {
        _result = shutdown => {
            terminate_child(&mut child).await;
            true
        }
        status = child.wait() => {
            match status {
                Ok(status) => crate::debug::debug_log(&format!("[Tor] process exited: {status}")),
                Err(error) => crate::debug::debug_log(&format!("[Tor] process wait failed: {error}")),
            }
            false
        }
    };

    set_tor_state(false, None);
    if !requested_shutdown {
        crate::store::config::TOR_FAILED.store(true, Ordering::Release);
    }
    let _send_result = done.send(());
}

async fn terminate_child(child: &mut Child) {
    let _kill_result = child.start_kill();
    let _wait_result = tokio::time::timeout(PROCESS_STOP_TIMEOUT, child.wait()).await;
}

async fn stop_process(control: TorProcessControl) {
    let _send_result = control.shutdown.send(());
    let _done_result = tokio::time::timeout(PROCESS_STOP_TIMEOUT, control.done).await;
}

fn set_tor_state(ready: bool, socks_addr: Option<SocketAddr>) {
    *TOR_SOCKS_ADDR.write() = socks_addr;
    TOR_READY.store(ready, Ordering::Release);
    crate::store::config::TOR_ENABLED.store(ready, Ordering::Release);
}

fn current_socks_addr() -> Option<SocketAddr> {
    if !is_tor_ready() {
        return None;
    }
    *TOR_SOCKS_ADDR.read()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[test]
    fn parses_hostname_and_ipv6_targets() {
        assert_eq!(parse_host_port("example.com:443"), Ok(("example.com", 443)));
        assert_eq!(parse_host_port("example.com"), Ok(("example.com", 9000)));
        assert_eq!(parse_host_port("[::1]:9443"), Ok(("::1", 9443)));
        assert_eq!(parse_host_port("::1"), Ok(("::1", 9000)));
        assert!(parse_host_port("[::1").is_err());
        assert!(parse_host_port("host:0").is_err());
    }

    #[test]
    fn direct_local_ip_policy_matches_profile() {
        for allowed in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "::1",
            "fc00::1",
            "fdff::1",
            "::ffff:192.168.1.10",
        ] {
            assert!(
                is_direct_local_ip(allowed.parse().expect("valid allowed IP")),
                "expected {allowed} to be allowed"
            );
        }

        for rejected in [
            "0.0.0.0",
            "8.8.8.8",
            "100.64.0.1",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "2001:4860:4860::8888",
            "fe80::1",
            "ff02::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(
                !is_direct_local_ip(rejected.parse().expect("valid rejected IP")),
                "expected {rejected} to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn direct_mode_rejects_public_and_onion_endpoints_before_connecting() {
        let public_error = connect_with_tor("8.8.8.8", 53, false)
            .await
            .err()
            .expect("public direct endpoint must fail");
        assert!(public_error.contains("outside the allowed local address ranges"));

        let onion_error = connect_with_tor("example.onion", 443, false)
            .await
            .err()
            .expect("onion direct endpoint must fail");
        assert!(onion_error.contains("require Tor"));
    }

    #[tokio::test]
    async fn direct_mode_connects_to_validated_loopback_peer() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().expect("listener address").port();
        let accept = tokio::spawn(async move {
            let (_stream, peer) = listener.accept().await.expect("accept loopback peer");
            assert!(peer.ip().is_loopback());
        });

        let _stream = connect_with_tor("127.0.0.1", port, false)
            .await
            .expect("connect to validated loopback peer");
        accept.await.expect("loopback accept task");
    }

    #[test]
    fn validates_obfs4_bridge_without_exposing_secret() {
        let valid =
            "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=secret iat-mode=0";
        assert_eq!(validate_obfs4_bridge(valid), Ok(valid.to_owned()));
        assert!(validate_obfs4_bridge("snowflake 192.0.2.1:443").is_err());
        assert!(validate_obfs4_bridge(
            "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567"
        )
        .is_err());
        assert_eq!(
            sanitize_tor_log(valid),
            "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=<redacted> iat-mode=0"
        );
    }

    #[test]
    fn tor_arguments_enable_safety_and_bridge_transport() {
        let executables = TorExecutables {
            tor: PathBuf::from("tor.exe"),
            lyrebird: Some(PathBuf::from("C:\\Program Files\\Tor\\lyrebird.exe")),
        };
        let bridge =
            "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=secret iat-mode=0";
        let args = tor_arguments(
            &executables,
            Some(bridge),
            Path::new("tor-data"),
            "127.0.0.1:19050".parse().expect("valid socket address"),
        )
        .expect("valid arguments");
        let args = args
            .iter()
            .map(|value| value.to_string_lossy().into_owned())
            .collect::<Vec<_>>();

        assert!(args.windows(2).any(|pair| pair == ["--SafeSocks", "1"]));
        assert!(args.windows(2).any(|pair| pair == ["--UseBridges", "1"]));
        assert!(args.iter().any(|value| value.contains("IsolateSOCKSAuth")));
        assert!(args
            .iter()
            .any(|value| value == "obfs4 exec \"C:/Program Files/Tor/lyrebird.exe\""));
    }

    #[tokio::test]
    async fn socks_client_sends_domain_to_proxy_and_uses_auth_isolation() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind mock SOCKS server");
        let proxy_addr = listener.local_addr().expect("mock SOCKS address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept SOCKS client");

            let mut greeting = [0_u8; 2];
            stream
                .read_exact(&mut greeting)
                .await
                .expect("read greeting");
            assert_eq!(greeting[0], 5);
            let mut methods = vec![0_u8; usize::from(greeting[1])];
            stream.read_exact(&mut methods).await.expect("read methods");
            assert!(methods.contains(&2));
            stream
                .write_all(&[5, 2])
                .await
                .expect("select password auth");

            let mut auth_header = [0_u8; 2];
            stream
                .read_exact(&mut auth_header)
                .await
                .expect("read auth header");
            assert_eq!(auth_header[0], 1);
            let mut username = vec![0_u8; usize::from(auth_header[1])];
            stream
                .read_exact(&mut username)
                .await
                .expect("read username");
            let password_len = stream.read_u8().await.expect("read password length");
            let mut password = vec![0_u8; usize::from(password_len)];
            stream
                .read_exact(&mut password)
                .await
                .expect("read password");
            assert!(!username.is_empty());
            assert!(!password.is_empty());
            stream.write_all(&[1, 0]).await.expect("accept auth");

            let mut request = [0_u8; 5];
            stream
                .read_exact(&mut request)
                .await
                .expect("read connect request");
            assert_eq!(&request[..4], &[5, 1, 0, 3]);
            let domain_len = usize::from(request[4]);
            let mut domain = vec![0_u8; domain_len];
            stream.read_exact(&mut domain).await.expect("read domain");
            let port = stream.read_u16().await.expect("read target port");
            assert_eq!(domain, b"example.invalid");
            assert_eq!(port, 443);

            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .expect("accept connect request");
            stream.write_all(&[0xA5]).await.expect("write marker");
        });

        let mut client = connect_through_socks(proxy_addr, "example.invalid", 443)
            .await
            .expect("SOCKS connection");
        assert_eq!(client.read_u8().await.expect("read marker"), 0xA5);
        server.await.expect("mock SOCKS task");
    }
}

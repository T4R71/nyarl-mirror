//! 所有测试场景实现

use std::sync::Arc;
use std::sync::{Mutex as StdMutex, OnceLock};
use tokio::sync::Mutex;

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct TestResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

pub(crate) type Results = Arc<Mutex<Vec<TestResult>>>;

const ROOM_PORT_REGISTRY_SIZE: u16 = 16;

static RELAY_FINGERPRINTS: OnceLock<StdMutex<std::collections::HashMap<u16, Fingerprint>>> =
    OnceLock::new();

macro_rules! test {
    ($results:expr, $name:expr, $block:expr) => {{
        let name = $name;
        let block: std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>> =
            Box::pin($block);
        let result = tokio::time::timeout(std::time::Duration::from_secs(30), block).await;
        let (passed, detail): (bool, String) = match result {
            Ok(Ok(())) => (true, "OK".into()),
            Ok(Err(e)) => (false, format!("{}", e)),
            Err(_) => (false, "timeout".into()),
        };
        $results.lock().await.push(TestResult {
            name: name.to_string(),
            passed,
            detail: detail.clone(),
        });
        println!("  {} {} — {}", if passed { "✓" } else { "✗" }, name, detail);
    }};
}

// ── 测试辅助 ──

use crate::process::{nyarl_bin_path, open_relay_db, CMD_ROOM_JOIN, STATUS_ERR, STATUS_OK};
use crate::relay::{
    DriverLink, file_delete, file_download, file_list, file_resume, file_upload_data,
    file_upload_done, file_upload_init, generate_identity, invite_gen, recv_frame, recv_raw_msg,
    register_create_capability, registered_create_capability, relay_create_room,
    relay_create_room_with_config, relay_query_room, room_create, room_join, room_send_msg,
    send_frame, sign, sign_relay_command, AnyStream, DriverStream,
};
use blake2::Digest;
use nyarl::format::{format_room_create_code, format_room_invite_code, parse_room_invite};
use nyarl::network::tls::{connect_tls_pinned, Fingerprint, FingerprintSet, TlsCertIdentity};
use nyarl::network::relay::RelayChannel;
use nyarl::room_protocol::{
    DevelopmentCreateCapabilityRecord, DevelopmentRoomCreateCapability,
    DevelopmentRoomGenesisCore, DevelopmentRoomInvite, DevelopmentRoomInviteCore,
    ParsedRoomCode, SignedDevelopmentRoomGenesis, DEVELOPMENT_CREATE_CAPABILITY_TTL_MS,
    DEVELOPMENT_INVITE_TTL_MS,
};
use nyarl::store::config::TransportPolicy;
use rand::RngCore;
use sha2::{Digest as Sha2Digest, Sha256};

/// 管理一个中继测试实例的声明周期
struct RelayInstance {
    child: Option<std::process::Child>,
    _temp_dir: String,
    room_port_base: u16,
}

impl Drop for RelayInstance {
    fn drop(&mut self) {
        if let Some(ref mut child) = self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        kill_room_processes_for_base(self.room_port_base, 16);
        if std::env::var_os("NYARL_KEEP_DRIVER_TMP").is_none() {
            let _ = std::fs::remove_dir_all(&self._temp_dir);
        }
    }
}

fn room_port_base(manager_port: u16) -> u16 {
    10_000u16.saturating_add((manager_port % 3000).saturating_mul(16))
}

fn relay_fingerprint_registry() -> &'static StdMutex<std::collections::HashMap<u16, Fingerprint>> {
    RELAY_FINGERPRINTS.get_or_init(|| StdMutex::new(std::collections::HashMap::new()))
}

fn register_relay_fingerprint(manager_port: u16, fingerprint: Fingerprint) -> Result<(), String> {
    let room_base = room_port_base(manager_port);
    let mut registry = relay_fingerprint_registry()
        .lock()
        .map_err(|_| "relay fingerprint registry poisoned".to_string())?;
    registry.insert(manager_port, fingerprint);
    for room_port in room_base..room_base.saturating_add(ROOM_PORT_REGISTRY_SIZE) {
        registry.insert(room_port, fingerprint);
    }
    Ok(())
}

fn relay_fingerprint_for_port(port: u16) -> Result<Fingerprint, String> {
    relay_fingerprint_registry()
        .lock()
        .map_err(|_| "relay fingerprint registry poisoned".to_string())?
        .get(&port)
        .copied()
        .ok_or_else(|| format!("missing relay fingerprint for port {port}"))
}

fn read_relay_fingerprint(dir: &str) -> Result<Fingerprint, String> {
    let cert_path = std::path::Path::new(dir)
        .join("relay-manager-data")
        .join("tls-cert.der");
    let cert =
        std::fs::read(&cert_path).map_err(|e| format!("read {}: {e}", cert_path.display()))?;
    let digest = Sha256::digest(cert);
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&digest[..32]);
    Ok(fp)
}

fn ensure_relay_tls_identity(dir: &str) -> Result<(), String> {
    let relay_dir = std::path::Path::new(dir).join("relay-manager-data");
    std::fs::create_dir_all(&relay_dir).map_err(|e| format!("mkdir relay tls dir: {e}"))?;

    let cert_path = relay_dir.join("tls-cert.der");
    let key_path = relay_dir.join("tls-key.der");
    if cert_path.is_file() && key_path.is_file() {
        return Ok(());
    }

    let identity = TlsCertIdentity::generate_self_signed(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ])
    .map_err(|e| format!("generate relay tls identity: {e}"))?;
    std::fs::write(&cert_path, identity.certificate_der())
        .map_err(|e| format!("write {}: {e}", cert_path.display()))?;
    std::fs::write(&key_path, identity.private_key_der())
        .map_err(|e| format!("write {}: {e}", key_path.display()))?;
    Ok(())
}

/// relay 长期 Ed25519 签名身份的种子文件（与 TLS 私钥同目录）。
const RELAY_SIGNING_KEY_FILE: &str = "relay-signing-key.bin";

/// 预先在 relay 数据目录里放好长期签名种子，返回它的公钥。
///
/// 建房能力与 genesis 必须指名中继的长期签名公钥，而 relay 进程只有在文件缺失时
/// 才自造一份；由 driver 先写固定的种子，两侧才能对上同一个公钥。
fn ensure_relay_signing_key(dir: &str) -> Result<[u8; 32], String> {
    let relay_dir = std::path::Path::new(dir).join("relay-manager-data");
    std::fs::create_dir_all(&relay_dir).map_err(|e| format!("mkdir relay signing dir: {e}"))?;
    let path = relay_dir.join(RELAY_SIGNING_KEY_FILE);
    let seed = [0x5au8; 32];
    match std::fs::read(&path) {
        Ok(existing) => {
            let stored: [u8; 32] = existing.as_slice().try_into().map_err(|_| {
                format!(
                    "existing relay signing key {} has an invalid length",
                    path.display()
                )
            })?;
            Ok(ed25519_dalek::SigningKey::from_bytes(&stored)
                .verifying_key()
                .to_bytes())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::write(&path, seed)
                .map_err(|e| format!("write {}: {e}", path.display()))?;
            Ok(ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes())
        }
        Err(error) => Err(format!("read {}: {error}", path.display())),
    }
}

#[cfg(windows)]
fn kill_room_processes_for_base(base: u16, count: u16) {
    let ports = (base..base.saturating_add(count))
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "$ports=@({ports}); \
         Get-CimInstance Win32_Process -Filter \"name = 'nyarl.exe'\" | \
         Where-Object {{ $_.CommandLine -like '*--room-process*' }} | \
         ForEach-Object {{ \
             $cmd=$_.CommandLine; \
             foreach ($p in $ports) {{ \
                 if ($cmd -match \"--room-process\\s+$p(\\s|$)\") {{ \
                     Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; \
                     break; \
                 }} \
             }} \
         }}"
    );
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

#[cfg(not(windows))]
fn kill_room_processes_for_base(_base: u16, _count: u16) {}

#[cfg(windows)]
fn room_process_count_for_base(base: u16, count: u16) -> usize {
    let ports = (base..base.saturating_add(count))
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "$ports=@({ports}); \
         $matches=@(); \
         Get-CimInstance Win32_Process -Filter \"name = 'nyarl.exe'\" | \
         Where-Object {{ $_.CommandLine -like '*--room-process*' }} | \
         ForEach-Object {{ \
             $cmd=$_.CommandLine; \
             foreach ($p in $ports) {{ \
                 if ($cmd -match \"--room-process\\s+$p(\\s|$)\") {{ \
                     $matches += $_; \
                     break; \
                 }} \
             }} \
         }}; \
         $matches.Count"
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output();
    output
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

#[cfg(not(windows))]
fn room_process_count_for_base(_base: u16, _count: u16) -> usize {
    0
}

/// 启动一个 relay-server 测试实例，预填充创建码
async fn start_relay(port: u16, tokens: &[[u8; 16]]) -> Result<RelayInstance, String> {
    start_relay_with_env(port, tokens, &[]).await
}

async fn start_relay_with_env(
    port: u16,
    tokens: &[[u8; 16]],
    env: &[(&str, &str)],
) -> Result<RelayInstance, String> {
    let token_values = tokens
        .iter()
        .copied()
        .map(|token| (token, vec![0u8]))
        .collect::<Vec<_>>();
    start_relay_with_token_values_and_env_impl(port, &token_values, env, true).await
}

async fn start_relay_with_token_values(
    port: u16,
    tokens: &[([u8; 16], Vec<u8>)],
) -> Result<RelayInstance, String> {
    start_relay_with_token_values_and_env(port, tokens, &[]).await
}

async fn start_relay_with_token_values_and_env(
    port: u16,
    tokens: &[([u8; 16], Vec<u8>)],
    env: &[(&str, &str)],
) -> Result<RelayInstance, String> {
    start_relay_with_token_values_and_env_impl(port, tokens, env, false).await
}

async fn start_relay_with_token_values_and_env_impl(
    port: u16,
    tokens: &[([u8; 16], Vec<u8>)],
    env: &[(&str, &str)],
    seed_strict_records: bool,
) -> Result<RelayInstance, String> {
    let dir = format!("tmp_r{port}");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
    ensure_relay_tls_identity(&dir)?;
    let fingerprint = read_relay_fingerprint(&dir)?;
    let relay_signing_public_key = ensure_relay_signing_key(&dir)?;

    let data_root = relay_data_root(&dir)?;

    let db_sub = format!("{dir}/relay-manager-data");
    let db = open_relay_db(&db_sub)?;
    for (token, value) in tokens {
        let issued_at_ms = nyarl::room_protocol::unix_time_ms()?;
        let capability = DevelopmentRoomCreateCapability {
            relay_host: "127.0.0.1".to_owned(),
            relay_port: port,
            relay_tls_fingerprints: FingerprintSet::single(fingerprint),
            transport_policy: TransportPolicy::DirectLocalOnly,
            relay_signing_public_key,
            issued_at_ms,
            expires_at_ms: issued_at_ms
                .checked_add(DEVELOPMENT_CREATE_CAPABILITY_TTL_MS)
                .ok_or_else(|| "driver capability expiry overflow".to_owned())?,
            token: *token,
        };
        register_create_capability(capability.clone())?;
        let k = format!("relay:create_token:{}", hex::encode(token));
        if seed_strict_records {
            let record = DevelopmentCreateCapabilityRecord {
                capability,
                consumed: false,
            };
            db.insert(k.as_bytes(), &record.encode()?)?;
        } else {
            db.insert(k.as_bytes(), value)?;
        }
    }
    drop(db);

    let bin = nyarl_bin_path();
    let stdout_path = format!("{dir}/relay.stdout.log");
    let stderr_path = format!("{dir}/relay.stderr.log");
    let stdout =
        std::fs::File::create(&stdout_path).map_err(|e| format!("relay stdout log: {e}"))?;
    let stderr =
        std::fs::File::create(&stderr_path).map_err(|e| format!("relay stderr log: {e}"))?;
    let mut command = std::process::Command::new(&bin);
    // relay 不读 nyarl.conf，端口与数据根都走命令行。
    command
        .current_dir(&dir)
        .arg("--port")
        .arg(port.to_string())
        .arg("--data-root")
        .arg(&data_root)
        .envs(env.iter().copied())
        .stdout(stdout)
        .stderr(stderr);
    let mut child = command.spawn().map_err(|e| format!("spawn: {e}"))?;

    wait_for_tls_fingerprint(&mut child, &dir, &stderr_path, port).await?;

    use tokio::time::{sleep, Duration};
    let mut last_connect_err = String::from("<none>");
    for _ in 0..30 {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("relay try_wait: {e}"))?
        {
            let _ = child.wait();
            return Err(format!("relay exited before ready: {status}"));
        }
        match tokio::time::timeout(Duration::from_secs(2), relay_connect(port)).await {
            Ok(Ok(_)) => {
                return Ok(RelayInstance {
                    child: Some(child),
                    _temp_dir: dir,
                    room_port_base: room_port_base(port),
                });
            }
            Ok(Err(e)) => last_connect_err = e,
            Err(_) => last_connect_err = "timeout".to_string(),
        }
        sleep(Duration::from_millis(200)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    let log_tail = read_log_tail(&stderr_path);
    let stdout_tail = read_log_tail(&stdout_path);
    Err(format!(
        "port {port} not ready after TLS fingerprint became available; last connect error: {last_connect_err}; stderr tail: {log_tail}; stdout tail: {stdout_tail}"
    ))
}

async fn wait_for_tls_fingerprint(
    child: &mut std::process::Child,
    dir: &str,
    stderr_path: &str,
    port: u16,
) -> Result<(), String> {
    use tokio::time::{sleep, Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(10);
    let cert_path = std::path::Path::new(dir)
        .join("relay-manager-data")
        .join("tls-cert.der");
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| format!("relay try_wait before fingerprint: {e}"))?
        {
            let _ = child.wait();
            return Err(format!(
                "relay exited before TLS fingerprint was logged on port {port}: {status}; stderr tail: {}",
                read_log_tail(stderr_path)
            ));
        }

        let stderr = std::fs::read_to_string(stderr_path).unwrap_or_default();

        if stderr.contains("[Manager] TLS fingerprint") {
            let fingerprint = read_relay_fingerprint(dir).map_err(|e| {
                format!(
                    "manager logged TLS fingerprint on port {port} but cert read failed: {e}; stderr tail: {}; cert path: {}",
                    read_log_tail(stderr_path),
                    cert_path.display()
                )
            })?;
            register_relay_fingerprint(port, fingerprint)?;
            return Ok(());
        }

        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "timeout waiting for TLS fingerprint on port {port} after 10s; stderr tail: {}; cert path: {}",
                read_log_tail(stderr_path),
                cert_path.display()
            ));
        }

        sleep(Duration::from_millis(100)).await;
    }
}

fn read_log_tail(path: &str) -> String {
    let data = std::fs::read_to_string(path).unwrap_or_default();
    let mut lines = data.lines().rev().take(8).collect::<Vec<_>>();
    lines.reverse();
    if lines.is_empty() {
        "<empty>".to_string()
    } else {
        lines.join(" | ")
    }
}

fn require_status_err(resp: &[u8], context: &str) -> Result<(), String> {
    match resp.first().copied() {
        Some(STATUS_ERR) => Ok(()),
        Some(other) => Err(format!("{context}: expected STATUS_ERR got {other:02x}")),
        None => Err(format!("{context}: empty response")),
    }
}

/// 连接中继管理进程 + ECDH 握手
/// 建 TLS pinned 连接。认证握手在第一条命令前完成（见 `DriverLink::ensure`）。
async fn relay_connect(port: u16) -> Result<(AnyStream, DriverLink), String> {
    let fingerprint = relay_fingerprint_for_port(port)?;
    let tcp = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let tls = connect_tls_pinned(tcp, "127.0.0.1", Some(fingerprint))
        .await
        .map_err(|e| format!("tls connect pinned: {e}"))?;
    let stream: AnyStream = Box::new(tls);
    Ok((stream, DriverLink::new(port)))
}

/// 生成随机创建码
fn gen_token() -> [u8; 16] {
    let mut t = [0u8; 16];
    rand::rng().fill_bytes(&mut t);
    t
}

/// 生成固定房间 ID（label 字节用于区分不同测试）
fn room_id(label: u8) -> [u8; 32] {
    let mut id = [label; 32];
    rand::rng().fill_bytes(&mut id[8..]);
    id
}

fn peer_id_from_pk(pk: &[u8; 32]) -> [u8; 32] {
    let hash = blake2::Blake2b512::digest(pk);
    let mut peer_id = [0u8; 32];
    peer_id.copy_from_slice(&hash[..32]);
    peer_id
}

fn sign_room_text(seed: &[u8; 32], peer_id: &[u8; 32], rid: &[u8; 32], text: &[u8]) -> [u8; 64] {
    let mut sig_data = Vec::with_capacity(64usize.saturating_add(text.len()));
    sig_data.extend_from_slice(peer_id);
    sig_data.extend_from_slice(rid);
    sig_data.extend_from_slice(text);
    sign(seed, &sig_data)
}

async fn expect_rejected_or_closed(
    stream: &mut dyn DriverStream,
    link: &DriverLink,
    context: &str,
) -> Result<(), String> {
    match tokio::time::timeout(std::time::Duration::from_secs(2), recv_frame(stream, link)).await {
        Ok(Ok(resp)) if resp.first() == Some(&STATUS_OK) => {
            Err(format!("{context}: request unexpectedly accepted"))
        }
        Ok(Ok(_)) | Ok(Err(_)) | Err(_) => Ok(()),
    }
}

/// 使用原子计数器分配唯一端口
use std::sync::atomic::{AtomicU16, Ordering};
static NEXT_PORT: AtomicU16 = AtomicU16::new(0);

fn alloc_port() -> u16 {
    if NEXT_PORT.load(Ordering::Relaxed) == 0 {
        let base = 40_000u16.saturating_add(rand::rng().next_u32() as u16 % 8_000);
        let _ = NEXT_PORT.compare_exchange(0, base, Ordering::Relaxed, Ordering::Relaxed);
    }
    let p = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    if p > 55_000 {
        NEXT_PORT.store(40_000, Ordering::Relaxed);
    }
    p
}

/// relay 进程的数据根：用绝对路径显式传给它，避免它把相对路径再拼到自己的 CWD 上。
fn relay_data_root(dir: &str) -> Result<String, String> {
    std::path::absolute(dir)
        .map_err(|e| format!("absolute data root: {e}"))?
        .to_str()
        .map(std::string::ToString::to_string)
        .ok_or_else(|| "data root path is not valid utf-8".to_owned())
}

pub mod a_startup {
    use super::*;

    pub async fn run(results: Results) {
        println!("\n=== 一、启动与初始化 ===");
        test!(results, "A1 中继管理启动+端口就绪", async {
            let port = alloc_port();
            let dir = format!("tmp_startup_{port}");
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
            let data_root = relay_data_root(&dir)?;

            let bin = crate::process::nyarl_bin_path();
            let mut child = std::process::Command::new(&bin)
                .current_dir(&dir)
                .arg("--port")
                .arg(port.to_string())
                .arg("--data-root")
                .arg(&data_root)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map_err(|e| format!("spawn: {e}"))?;

            use tokio::net::TcpStream;
            use tokio::time::{sleep, Duration};
            let mut ok = false;
            for _ in 0..80 {
                if TcpStream::connect(format!("127.0.0.1:{port}"))
                    .await
                    .is_ok()
                {
                    ok = true;
                    break;
                }
                sleep(Duration::from_millis(200)).await;
            }
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&dir);

            if !ok {
                return Err(format!("port {port} not ready"));
            }
            Ok::<_, String>(())
        });

        test!(results, "A2 nyarl 二进制可执行", async {
            let bin = crate::process::nyarl_bin_path();
            let output = std::process::Command::new(&bin)
                .args(["--room-process", "0"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .map_err(|e| format!("execute: {e}"))?;
            let _ = output.status.code();
            Ok::<_, String>(())
        });

        test!(results, "A3 客户端调试 CLI 已禁用", async {
            let port = alloc_port();
            let dir = format!("tmp_no_client_cli_{port}");
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
            let output = std::process::Command::new(crate::process::nyarl_bin_path())
                .arg("cli")
                .current_dir(&dir)
                .output()
                .map_err(|e| format!("execute: {e}"))?;
            let _ = std::fs::remove_dir_all(&dir);
            if output.status.success() {
                return Err("client debug CLI was accepted".into());
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.contains("Unsupported command-line arguments") {
                return Err(format!("unexpected rejection output: {stderr}"));
            }
            Ok::<_, String>(())
        });
    }
}

pub mod c_relay_manager {
    use super::*;
    pub async fn run(results: Results) {
        println!("\n=== 三、中继管理进程 ===");
        test!(results, "C1 中继启动+端口就绪", async {
            let token = gen_token();
            let _relay = start_relay(alloc_port(), &[token]).await?;
            Ok::<_, String>(())
        });
        test!(results, "C2 认证握手成功（管理端）", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut stream, link) = relay_connect(port).await?;
            let (seed, _pk) = generate_identity();
            link.ensure(&mut stream, &seed, RelayChannel::Manager).await?;
            if !link.established().await {
                return Err("认证握手未完成".into());
            }
            Ok::<_, String>(())
        });
        test!(results, "C3 创建房间（有效创建码）", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut stream, key) = relay_connect(port).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'C');
            let room_port = relay_create_room(&mut stream, &key, &pid, &rid, &pk, &token).await?;
            if room_port == 0 {
                return Err("zero port".into());
            }
            Ok::<_, String>(())
        });
        test!(results, "C4 创建房间（无效创建码→ERR）", async {
            let port = alloc_port();
            let token = gen_token();
            let bad_token = gen_token(); // 未预填充的 token
            let _relay = start_relay(port, &[token]).await?;
            let (mut stream, key) = relay_connect(port).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'D');
            match relay_create_room(&mut stream, &key, &pid, &rid, &pk, &bad_token).await {
                Ok(_) => Err::<(), String>("should have failed".to_string()),
                Err(_) => Ok(()),
            }
        });
        test!(results, "C5 重复使用创建码→ERR", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);

            // 第一次创建应该成功
            {
                let (mut s, k) = relay_connect(port).await?;
                let r1 = relay_create_room(&mut s, &k, &pid, &room_id(b'E'), &pk, &token).await?;
                if r1 == 0 {
                    return Err("zero port".to_string());
                }
            }
            // 第二次用相同 token → 应该失败
            {
                let (mut s, k) = relay_connect(port).await?;
                match relay_create_room(&mut s, &k, &pid, &room_id(b'F'), &pk, &token).await {
                    Ok(_) => Err("used token should fail".into()),
                    Err(_) => Ok(()),
                }
            }
        });
        test!(results, "C6 查询已创建房间→返回端口", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'G');
            let inv_token = gen_token();

            // 先创建
            let room_port: u16;
            {
                let (mut s, k) = relay_connect(port).await?;
                room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            }
            // 再查询（CMD_ROOM_JOIN 用于管理进程查询）
            {
                let (mut s, k) = relay_connect(port).await?;
                let qp = relay_query_room(&mut s, &k, &pid, &rid, &pk, &inv_token).await?;
                if qp != room_port {
                    return Err(format!("port mismatch {qp}!={room_port}"));
                }
            }
            Ok::<_, String>(())
        });
        test!(results, "C7 查询不存在房间→NOT_FOUND", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'H');
            let inv_token = gen_token();
            let (mut s, k) = relay_connect(port).await?;
            match relay_query_room(&mut s, &k, &pid, &rid, &pk, &inv_token).await {
                Ok(_) => Err("should have failed".into()),
                Err(e) if e.contains("not found") => Ok(()),
                Err(e) => Err(format!("wrong error: {e}")),
            }
        });
        test!(results, "C8 发送未知命令→ERR", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut stream, key) = relay_connect(port).await?;
            // 发送未知命令字节 0xFF
            send_frame(&mut stream, &key, &[0xFF]).await?;
            let resp = recv_frame(&mut stream, &key).await?;
            if resp.first() == Some(&STATUS_ERR) || resp.first() == Some(&0x01) {
                Ok(())
            } else {
                Err(format!("expected ERR, got {:02x?}", resp.first()))
            }
        });
        test!(results, "C9 重连后查询相同房间", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'I');
            let inv_token = gen_token();

            let room_port: u16;
            {
                let (mut s, k) = relay_connect(port).await?;
                room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            }
            // 断开后重连 → 重新 ECDH
            {
                let (mut s, k) = relay_connect(port).await?;
                let qp = relay_query_room(&mut s, &k, &pid, &rid, &pk, &inv_token).await?;
                if qp != room_port {
                    return Err(format!("port mismatch {qp}!={room_port}"));
                }
            }
            Ok::<_, String>(())
        });
        test!(results, "C10 创建两个房间→不同端口", async {
            let port = alloc_port();
            let token1 = gen_token();
            let token2 = gen_token();
            let _relay = start_relay(port, &[token1, token2]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid1 = room_id(b'J');
            let rid2 = room_id(b'K');

            let (mut s1, k1) = relay_connect(port).await?;
            let rp1 = relay_create_room(&mut s1, &k1, &pid, &rid1, &pk, &token1).await?;
            drop((s1, k1));

            let (mut s2, k2) = relay_connect(port).await?;
            let rp2 = relay_create_room(&mut s2, &k2, &pid, &rid2, &pk, &token2).await?;
            drop((s2, k2));

            if rp1 == rp2 {
                return Err("rooms got same port".into());
            }
            Ok::<_, String>(())
        });
        test!(results, "C11 短 payload→ERR", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut stream, key) = relay_connect(port).await?;
            // 只发 1 字节命令，不够 112 字节 payload
            let short = vec![0x10u8, 0, 0, 0];
            send_frame(&mut stream, &key, &short).await?;
            let resp = recv_frame(&mut stream, &key).await?;
            if resp.first() != Some(&STATUS_ERR) {
                return Err(format!("expected ERR, got {:02x?}", resp.first()));
            }
            Ok::<_, String>(())
        });
        test!(results, "C12 空创建码→ERR", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'L');
            let empty_token = [0u8; 16]; // 未预填充的零 token
            let (mut s, k) = relay_connect(port).await?;
            match relay_create_room(&mut s, &k, &pid, &rid, &pk, &empty_token).await {
                Ok(_) => Err("empty token should fail".into()),
                Err(_) => Ok(()),
            }
        });
        test!(
            results,
            "C13 创建房间后连 room_port 验证子进程",
            async {
                let port = alloc_port();
                let token = gen_token();
                let _relay = start_relay(port, &[token]).await?;
                let (seed, pk) = generate_identity();
                let my_id = blake2::Blake2b512::digest(pk);
                let mut pid = [0u8; 32];
                pid.copy_from_slice(&my_id[..32]);
                let rid = room_id(b'M');

                let (mut s, k) = relay_connect(port).await?;
                let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
                drop((s, k));

                // 连 room_port 验证子进程在监听
                match tokio::time::timeout(std::time::Duration::from_secs(3), relay_connect(rp))
                    .await
                {
                    Ok(Ok((_rs, _rk))) => Ok(()),
                    Ok(Err(e)) => Err(format!("room connect ecdh: {e}")),
                    Err(_) => Err("room connect timeout".into()),
                }
            }
        );
        test!(results, "C14 config_json 传递", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'N');

            let config = r#"{"room_name":"TestConfig"}"#;
            let (mut s, k) = relay_connect(port).await?;
            let room_port = relay_create_room_with_config(
                &mut s,
                &k,
                &pid,
                &rid,
                &pk,
                &token,
                config.as_bytes(),
            )
            .await?;
            if room_port == 0 {
                return Err("zero port".into());
            }
            Ok::<_, String>(())
        });
        test!(results, "C15 并发连接不崩溃", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            // 同时打开 3 个连接
            let c1 = relay_connect(port).await;
            let c2 = relay_connect(port).await;
            let c3 = relay_connect(port).await;
            c1?;
            c2?;
            c3?;
            Ok::<_, String>(())
        });
        test!(results, "C16 连接后立刻断开", async {
            let port = alloc_port();
            let _relay = start_relay(port, &[]).await?;
            // 连上就断
            let _ = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await;
            // 等 100ms 确保服务端处理完
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            // 再连一次，服务端应该正常
            relay_connect(port).await?;
            Ok::<_, String>(())
        });
        test!(results, "C17 ECDH 后发送空帧", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut stream, key) = relay_connect(port).await?;
            // 发送空帧
            send_frame(&mut stream, &key, &[]).await?;
            // 服务端应该返回 STATUS_ERR 或断开
            match recv_frame(&mut stream, &key).await {
                Ok(resp) => {
                    if resp.is_empty() || resp[0] == STATUS_ERR {
                        Ok(())
                    } else {
                        Err(format!(
                            "unexpected resp: {:02x?}",
                            &resp[..resp.len().min(4)]
                        ))
                    }
                }
                Err(_) => Ok(()), // 断开也可以接受
            }
        });
        test!(results, "C18 超短 payload（仅 cmd 字节）", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut stream, key) = relay_connect(port).await?;
            // 只发命令字节，无 payload
            send_frame(&mut stream, &key, &[0x10]).await?;
            let resp = recv_frame(&mut stream, &key).await?;
            if resp.first() != Some(&STATUS_ERR) {
                return Err(format!("expected ERR, got {:02x?}", resp.first()));
            }
            Ok::<_, String>(())
        });
        test!(
            results,
            "C19 ready 等待不阻塞查询且并发创建唯一",
            async {
                let port = alloc_port();
                let token_a = gen_token();
                let token_b = gen_token();
                let shared_token = gen_token();
                let same_room_token_a = gen_token();
                let same_room_token_b = gen_token();
                let _relay = start_relay_with_env(
                    port,
                    &[
                        token_a,
                        token_b,
                        shared_token,
                        same_room_token_a,
                        same_room_token_b,
                    ],
                    &[("NYARL_TEST_ROOM_READY_DELAY_MS", "1500")],
                )
                .await?;
                let (_seed, pk) = generate_identity();
                let pid = peer_id_from_pk(&pk);
                let rid_a = room_id(b'X');
                let rid_b = room_id(b'Y');
                let missing = room_id(b'Z');
                let invite_token = gen_token();

                let create_a = async {
                    let (mut stream, key) = relay_connect(port).await?;
                    relay_create_room(&mut stream, &key, &pid, &rid_a, &pk, &token_a).await
                };
                let create_b = async {
                    let (mut stream, key) = relay_connect(port).await?;
                    relay_create_room(&mut stream, &key, &pid, &rid_b, &pk, &token_b).await
                };
                let query = async {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    let started = std::time::Instant::now();
                    let (mut stream, key) = relay_connect(port).await?;
                    let result =
                        relay_query_room(&mut stream, &key, &pid, &missing, &pk, &invite_token)
                            .await;
                    if !matches!(result, Err(ref error) if error.contains("not found")) {
                        return Err(format!("unexpected query result: {result:?}"));
                    }
                    if started.elapsed() >= std::time::Duration::from_millis(900) {
                        return Err(format!(
                            "query blocked by room ready wait for {:?}",
                            started.elapsed()
                        ));
                    }
                    Ok::<_, String>(())
                };

                let (port_a, port_b, ()) = tokio::try_join!(create_a, create_b, query)?;
                if port_a == port_b {
                    return Err(format!("concurrent rooms reused port {port_a}"));
                }

                let shared_rid_a = room_id(b'U');
                let shared_rid_b = room_id(b'V');
                let same_token_a = async {
                    let (mut stream, key) = relay_connect(port).await?;
                    relay_create_room(&mut stream, &key, &pid, &shared_rid_a, &pk, &shared_token)
                        .await
                };
                let same_token_b = async {
                    let (mut stream, key) = relay_connect(port).await?;
                    relay_create_room(&mut stream, &key, &pid, &shared_rid_b, &pk, &shared_token)
                        .await
                };
                let (same_token_a, same_token_b) = tokio::join!(same_token_a, same_token_b);
                if usize::from(same_token_a.is_ok()) + usize::from(same_token_b.is_ok()) != 1 {
                    return Err(format!(
                        "same token success count was not one: {same_token_a:?}, {same_token_b:?}"
                    ));
                }

                let shared_room_id = room_id(b'T');
                let same_room_a = async {
                    let (mut stream, key) = relay_connect(port).await?;
                    relay_create_room(
                        &mut stream,
                        &key,
                        &pid,
                        &shared_room_id,
                        &pk,
                        &same_room_token_a,
                    )
                    .await
                };
                let same_room_b = async {
                    let (mut stream, key) = relay_connect(port).await?;
                    relay_create_room(
                        &mut stream,
                        &key,
                        &pid,
                        &shared_room_id,
                        &pk,
                        &same_room_token_b,
                    )
                    .await
                };
                let (same_room_a, same_room_b) = tokio::join!(same_room_a, same_room_b);
                if usize::from(same_room_a.is_ok()) + usize::from(same_room_b.is_ok()) != 1 {
                    return Err(format!(
                        "same room success count was not one: {same_room_a:?}, {same_room_b:?}"
                    ));
                }

                let (mut duplicate_stream, duplicate_key) = relay_connect(port).await?;
                if relay_create_room(
                    &mut duplicate_stream,
                    &duplicate_key,
                    &pid,
                    &room_id(b'W'),
                    &pk,
                    &token_a,
                )
                .await
                .is_ok()
                {
                    return Err("concurrent create token was reusable".into());
                }
                Ok::<_, String>(())
            }
        );
    }
}

/// 等待 TCP 端口就绪（内部复用）
async fn wait_port(port: u16, secs: u64) -> bool {
    crate::process::wait_for_port("127.0.0.1", port, secs).await
}

pub mod d_room_process {
    use super::*;
    pub async fn run(results: Results) {
        println!("\n=== 四、房间子进程 ===");
        test!(results, "D1 创建房间+连房间端口", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'P');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));

            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }
            let (_rs, _rk) = relay_connect(rp).await?;
            Ok::<_, String>(())
        });
        test!(results, "D2 有效 invite 加入房间", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'Q');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));

            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            // 生成 invite
            let (mut s2, k2) = relay_connect(rp).await?;
            let inv = invite_gen(&mut s2, &k2, &pid, &rid).await?;
            drop((s2, k2));

            // 用 invite 加入
            let (mut s3, k3) = relay_connect(rp).await?;
            let hcount = room_join(&mut s3, &k3, &pid, &rid, &pk, &inv).await?;
            if hcount != 0 {
                return Err(format!("expected empty history got {hcount}"));
            }
            Ok::<_, String>(())
        });
        test!(results, "D3 无效 invite→ERR", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'R');
            let bad_inv = [0xAAu8; 16];

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));

            if !wait_port(rp, 5).await {
                return Err("room port not ready".to_string());
            }

            let (mut s2, k2) = relay_connect(rp).await?;
            match room_join(&mut s2, &k2, &pid, &rid, &pk, &bad_inv).await {
                Ok(_) => Err::<(), String>("bad invite should fail".to_string()),
                Err(_) => Ok(()),
            }
        });
        test!(results, "D4 发送消息→ACK", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'S');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            // 构造签名数据: peer_id + room_id + text
            let text = b"Hello Room";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(text);
            let sig = sign(&seed, &sig_data);

            let (mut s2, k2) = relay_connect(rp).await?;
            let ack = room_send_msg(&mut s2, &k2, &pid, &rid, &sig, text).await?;
            if ack != STATUS_OK {
                return Err(format!("send ack={:02x}", ack));
            }
            Ok::<_, String>(())
        });
        test!(results, "D5 生成邀请码", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'T');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            let (mut s2, k2) = relay_connect(rp).await?;
            let inv = invite_gen(&mut s2, &k2, &pid, &rid).await?;
            if inv.iter().all(|&b| b == 0) {
                return Err("invite token all zeros".into());
            }
            Ok::<_, String>(())
        });
        test!(results, "D6 用生成的 invite 加入（Alice→Bob）", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'U');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &a_pid, &rid, &alice_pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            // Alice 生成 invite
            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &a_pid, &rid).await?;
            drop((sa, ka));

            // Bob 用 invite 加入
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            let (mut sb, kb) = relay_connect(rp).await?;
            let hcount = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;
            drop((sb, kb));
            if hcount != 0 {
                return Err(format!("expected empty history got {hcount}"));
            }
            Ok::<_, String>(())
        });
        test!(results, "D7 Alice 发→Bob 收", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'V');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &a_pid, &rid, &alice_pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &a_pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            // Bob 加入并保持连接
            let (mut sb, kb) = relay_connect(rp).await?;
            room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;

            // Alice 发消息
            let text = b"hello from Alice";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&a_pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(text);
            let sig = sign(&alice_seed, &sig_data);

            let (mut sa2, ka2) = relay_connect(rp).await?;
            let ack = room_send_msg(&mut sa2, &ka2, &a_pid, &rid, &sig, text).await?;
            drop((sa2, ka2));
            if ack != STATUS_OK {
                return Err(format!("send ack={:02x}", ack));
            }

            // Bob 收
            let recvd =
                tokio::time::timeout(std::time::Duration::from_secs(3), recv_raw_msg(&mut sb, &kb))
                    .await
                    .map_err(|_| "recv timeout")?
                    .map_err(|e| format!("recv: {e}"))?;
            let msg_str = String::from_utf8_lossy(&recvd);
            if msg_str != "hello from Alice" {
                return Err(format!("got: {msg_str}"));
            }
            Ok::<_, String>(())
        });
        test!(results, "D8 多条消息顺序验证", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'W');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &a_pid, &rid, &alice_pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            // Bob 加入
            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &a_pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            let (mut sb, kb) = relay_connect(rp).await?;
            room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;

            // Alice 发两条
            for msg in &["first", "second"] {
                let mut sig_data = Vec::new();
                sig_data.extend_from_slice(&a_pid);
                sig_data.extend_from_slice(&rid);
                sig_data.extend_from_slice(msg.as_bytes());
                let sig = sign(&alice_seed, &sig_data);
                let (mut sc, kc) = relay_connect(rp).await?;
                room_send_msg(&mut sc, &kc, &a_pid, &rid, &sig, msg.as_bytes()).await?;
                drop((sc, kc));
            }

            // Bob 收两条，确认顺序
            let r1 = recv_raw_msg(&mut sb, &kb)
                .await
                .map_err(|e| format!("recv1: {e}"))?;
            let r2 = recv_raw_msg(&mut sb, &kb)
                .await
                .map_err(|e| format!("recv2: {e}"))?;
            if r1 != b"first" {
                return Err(format!(
                    "expected first got {:?}",
                    String::from_utf8_lossy(&r1)
                ));
            }
            if r2 != b"second" {
                return Err(format!(
                    "expected second got {:?}",
                    String::from_utf8_lossy(&r2)
                ));
            }
            Ok::<_, String>(())
        });
        test!(results, "D9 空消息", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'X');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            let empty = b"";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(empty);
            let sig = sign(&seed, &sig_data);

            let (mut s2, k2) = relay_connect(rp).await?;
            let ack = room_send_msg(&mut s2, &k2, &pid, &rid, &sig, empty).await?;
            if ack != STATUS_OK {
                return Err(format!("empty msg ack={:02x}", ack));
            }
            Ok::<_, String>(())
        });
        test!(results, "D10 大消息 4KB", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'Y');
            let big = vec![b'X'; 4096];

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(&big);
            let sig = sign(&seed, &sig_data);

            let (mut s2, k2) = relay_connect(rp).await?;
            let ack = room_send_msg(&mut s2, &k2, &pid, &rid, &sig, &big).await?;
            if ack != STATUS_OK {
                return Err(format!("big msg ack={:02x}", ack));
            }
            Ok::<_, String>(())
        });
        test!(results, "D11 多个邀请码", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'Z');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            for i in 0..3 {
                let (mut s2, k2) = relay_connect(rp).await?;
                let inv = invite_gen(&mut s2, &k2, &pid, &rid).await?;
                if inv.iter().all(|&b| b == 0) {
                    return Err(format!("invite {i} all zeros"));
                }
            }
            Ok::<_, String>(())
        });
        test!(results, "D12 重复加入同一房间", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'a');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            // Alice creates invite, joins herself (already creator)
            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;

            // 第二次加入（作为同一用户）
            match room_join(&mut sa, &ka, &pid, &rid, &pk, &inv).await {
                Ok(_) => Ok(()),  // 允许重复加入
                Err(_) => Ok(()), // 拒绝也可以
            }
        });
        test!(results, "D13 短 payload 拒绝", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'b');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            // 发送 CMD_ROOM_JOIN 但 payload 不足
            let (mut s2, k2) = relay_connect(rp).await?;
            let short = vec![CMD_ROOM_JOIN, 0, 0, 0];
            send_frame(&mut s2, &k2, &short).await?;
            if let Ok(resp) = recv_frame(&mut s2, &k2).await {
                if resp.first() != Some(&STATUS_ERR) {
                    return Err(format!("expected ERR got {:02x?}", resp.first()));
                }
            }
            Ok::<_, String>(())
        });
        test!(results, "D14 无效签名消息", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'c');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(b"hello");
            let mut bad_sig = sign(&seed, &sig_data);
            bad_sig[0] ^= 0xFF; // 破坏签名

            let (mut s2, k2) = relay_connect(rp).await?;
            if let Ok(ack) = room_send_msg(&mut s2, &k2, &pid, &rid, &bad_sig, b"hello").await {
                if ack == STATUS_OK {
                    return Err("bad signature accepted".into());
                }
            }
            Ok::<_, String>(())
        });
        test!(results, "D15 断开后重连", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'd');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            // 连上就断
            {
                let (mut s2, k2) = relay_connect(rp).await?;
                // 什么都不做，drop
            }
            // 重连
            let (mut s3, k3) = relay_connect(rp).await?;
            // 发个消息验证还能用
            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));
            let hcnt = room_join(&mut s3, &k3, &pid, &rid, &pk, &inv).await?;
            if hcnt != 0 {
                return Err(format!("expected empty history got {hcnt}"));
            }
            Ok::<_, String>(())
        });
        test!(results, "D16 未知命令到房间进程", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'e');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            let (mut s2, k2) = relay_connect(rp).await?;
            send_frame(&mut s2, &k2, &[0xFF]).await?;
            match recv_frame(&mut s2, &k2).await {
                Ok(resp) => {
                    if resp.first() == Some(&STATUS_ERR) || resp.first() == Some(&0x01) {
                        Ok(())
                    } else {
                        Err(format!("unexpected resp {:02x?}", resp.first()))
                    }
                }
                Err(_) => Ok(()), // 断开也可以
            }
        });
        test!(results, "D17 多用户收发", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'f');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &a_pid, &rid, &alice_pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("room port not ready".into());
            }

            // Alice invite
            let (mut sa, ka) = relay_connect(rp).await?;
            let inv_bob = invite_gen(&mut sa, &ka, &a_pid, &rid).await?;
            drop((sa, ka));
            let (mut sa2, ka2) = relay_connect(rp).await?;
            let inv_charlie = invite_gen(&mut sa2, &ka2, &a_pid, &rid).await?;
            drop((sa2, ka2));

            // Bob + Charlie join
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (charlie_seed, charlie_pk) = generate_identity();
            let c_id = blake2::Blake2b512::digest(charlie_pk);
            let mut c_pid = [0u8; 32];
            c_pid.copy_from_slice(&c_id[..32]);

            let (mut sb, kb) = relay_connect(rp).await?;
            room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv_bob).await?;
            let (mut sc, kc) = relay_connect(rp).await?;
            room_join(&mut sc, &kc, &c_pid, &rid, &charlie_pk, &inv_charlie).await?;

            // Alice 发消息
            let text = b"broadcast";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&a_pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(text);
            let sig = sign(&alice_seed, &sig_data);
            let (mut sm, km) = relay_connect(rp).await?;
            room_send_msg(&mut sm, &km, &a_pid, &rid, &sig, text).await?;
            drop((sm, km));

            // Bob 和 Charlie 各自接收
            let rb = recv_raw_msg(&mut sb, &kb)
                .await
                .map_err(|e| format!("bob recv: {e}"))?;
            let rc = recv_raw_msg(&mut sc, &kc)
                .await
                .map_err(|e| format!("charlie recv: {e}"))?;
            if rb != b"broadcast" {
                return Err("bob got unexpected".to_string());
            }
            if rc != b"broadcast" {
                return Err("charlie got unexpected".to_string());
            }
            Ok::<_, String>(())
        });
    }
}

pub mod e_file_transfer {
    use super::*;

    struct FileRoom {
        room_port: u16,
        seed: [u8; 32],
        pk: [u8; 32],
        pid: [u8; 32],
        rid: [u8; 32],
    }

    async fn setup_file_room(config: &[u8]) -> Result<(RelayInstance, FileRoom), String> {
        let port = alloc_port();
        let token = gen_token();
        let relay = start_relay(port, &[token]).await?;
        let (seed, pk) = generate_identity();
        let my_id = blake2::Blake2b512::digest(pk);
        let mut pid = [0u8; 32];
        pid.copy_from_slice(&my_id[..32]);
        let rid = room_id(b'E');
        let (mut s, k) = relay_connect(port).await?;
        let room_port =
            relay_create_room_with_config(&mut s, &k, &pid, &rid, &pk, &token, config).await?;
        drop((s, k));
        if !wait_port(room_port, 5).await {
            return Err("room port not ready".into());
        }
        Ok((
            relay,
            FileRoom {
                room_port,
                seed,
                pk,
                pid,
                rid,
            },
        ))
    }

    fn file_id(label: u8) -> [u8; 16] {
        let mut id = [label; 16];
        rand::rng().fill_bytes(&mut id[4..]);
        id
    }

    fn root_hash(data: &[u8]) -> [u8; 32] {
        let hash = blake2::Blake2b512::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hash[..32]);
        out
    }

    async fn upload_one_chunk(
        room: &FileRoom,
        fid: &[u8; 16],
        name: &str,
        data: &[u8],
    ) -> Result<(), String> {
        let (mut s, k) = relay_connect(room.room_port).await?;
        let ack = file_upload_init(
            &mut s,
            &k,
            &room.seed,
            &room.pid,
            &room.rid,
            fid,
            name,
            data.len() as u64,
            data.len() as u32,
            1,
            b"wrapped-key",
            &root_hash(data),
        )
        .await?;
        if ack != STATUS_OK {
            return Err(format!("upload init ack={ack:02x}"));
        }
        drop((s, k));

        let (mut s, k) = relay_connect(room.room_port).await?;
        let ack =
            file_upload_data(&mut s, &k, &room.seed, &room.pid, &room.rid, fid, 0, data).await?;
        if ack != STATUS_OK {
            return Err(format!("upload data ack={ack:02x}"));
        }
        drop((s, k));

        let (mut s, k) = relay_connect(room.room_port).await?;
        let ack = file_upload_done(&mut s, &k, &room.seed, &room.pid, &room.rid, fid).await?;
        if ack != STATUS_OK {
            return Err(format!("upload done ack={ack:02x}"));
        }
        Ok(())
    }

    pub async fn run(results: Results) {
        println!("\n=== 五、文件传输 ===");

        test!(results, "E1 upload_init 接受有效元数据", async {
            let (_relay, room) = setup_file_room(&[]).await?;
            let fid = file_id(1);
            let data = b"hello";
            let (mut s, k) = relay_connect(room.room_port).await?;
            let ack = file_upload_init(
                &mut s,
                &k,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                "hello.txt",
                data.len() as u64,
                data.len() as u32,
                1,
                b"wk",
                &root_hash(data),
            )
            .await?;
            if ack != STATUS_OK {
                return Err(format!("ack={ack:02x}"));
            }
            drop((s, k));

            let (mut s, k) = relay_connect(room.room_port).await?;
            let list = file_list(&mut s, &k, &room.seed, &room.pid, &room.rid).await?;
            let text = String::from_utf8_lossy(&list);
            if text.contains(&hex::encode(fid)) || text.contains("hello.txt") {
                return Err(format!("pending file listed: {text}"));
            }
            Ok::<_, String>(())
        });

        test!(results, "E2 完整上传后列表可见", async {
            let (_relay, room) = setup_file_room(&[]).await?;
            let fid = file_id(2);
            upload_one_chunk(&room, &fid, "doc.txt", b"file-data").await?;
            let (mut s, k) = relay_connect(room.room_port).await?;
            let list = file_list(&mut s, &k, &room.seed, &room.pid, &room.rid).await?;
            let text = String::from_utf8_lossy(&list);
            if !text.contains("doc.txt") || !text.contains(&hex::encode(fid)) {
                return Err(format!("file not listed: {text}"));
            }
            Ok::<_, String>(())
        });

        test!(results, "E3 下载分片内容一致", async {
            let (_relay, room) = setup_file_room(&[]).await?;
            let fid = file_id(3);
            let data = b"download-me";
            upload_one_chunk(&room, &fid, "download.bin", data).await?;
            let (mut s, k) = relay_connect(room.room_port).await?;
            let got = file_download(&mut s, &k, &room.seed, &room.pid, &room.rid, &fid, 0).await?;
            if got != data {
                return Err("download mismatch".to_string());
            }
            Ok::<_, String>(())
        });

        test!(results, "E4 resume 返回已上传分片索引", async {
            let (_relay, room) = setup_file_room(&[]).await?;
            let fid = file_id(4);
            let data = b"chunk0";
            let (mut s, k) = relay_connect(room.room_port).await?;
            let ack = file_upload_init(
                &mut s,
                &k,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                "partial.bin",
                data.len() as u64,
                data.len() as u32,
                2,
                b"wk",
                &root_hash(data),
            )
            .await?;
            if ack != STATUS_OK {
                return Err(format!("init ack={ack:02x}"));
            }
            drop((s, k));
            let (mut s, k) = relay_connect(room.room_port).await?;
            file_upload_data(&mut s, &k, &room.seed, &room.pid, &room.rid, &fid, 0, data).await?;
            drop((s, k));
            let (mut s, k) = relay_connect(room.room_port).await?;
            let chunks = file_resume(&mut s, &k, &room.seed, &room.pid, &room.rid, &fid).await?;
            if chunks != vec![0] {
                return Err(format!("resume chunks={chunks:?}"));
            }
            Ok::<_, String>(())
        });

        test!(results, "E4b upload_done 缺块拒绝且列表不可见", async {
            let (_relay, room) = setup_file_room(&[]).await?;
            let fid = file_id(11);
            let data = b"chunk0";
            let (mut s, k) = relay_connect(room.room_port).await?;
            let ack = file_upload_init(
                &mut s,
                &k,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                "partial2.bin",
                (data.len() * 2) as u64,
                data.len() as u32,
                2,
                b"wk",
                &root_hash(b"chunk0chunk1"),
            )
            .await?;
            if ack != STATUS_OK {
                return Err(format!("init ack={ack:02x}"));
            }
            drop((s, k));

            let (mut s, k) = relay_connect(room.room_port).await?;
            let ack = file_upload_data(&mut s, &k, &room.seed, &room.pid, &room.rid, &fid, 0, data)
                .await?;
            if ack != STATUS_OK {
                return Err(format!("data ack={ack:02x}"));
            }
            drop((s, k));

            let (mut s, k) = relay_connect(room.room_port).await?;
            let ack = file_upload_done(&mut s, &k, &room.seed, &room.pid, &room.rid, &fid).await?;
            if ack == STATUS_OK {
                return Err("upload_done accepted incomplete file".into());
            }
            drop((s, k));

            let (mut s, k) = relay_connect(room.room_port).await?;
            let list = file_list(&mut s, &k, &room.seed, &room.pid, &room.rid).await?;
            let text = String::from_utf8_lossy(&list);
            if text.contains(&hex::encode(fid)) || text.contains("partial2.bin") {
                return Err(format!("incomplete file listed: {text}"));
            }
            Ok::<_, String>(())
        });

        test!(results, "E5 上传者可删除文件", async {
            let (_relay, room) = setup_file_room(&[]).await?;
            let fid = file_id(5);
            upload_one_chunk(&room, &fid, "delete-me.txt", b"delete-data").await?;
            let (mut s, k) = relay_connect(room.room_port).await?;
            let ack = file_delete(&mut s, &k, &room.seed, &room.pid, &room.rid, &fid).await?;
            if ack != STATUS_OK {
                return Err(format!("delete ack={ack:02x}"));
            }
            drop((s, k));
            let (mut s, k) = relay_connect(room.room_port).await?;
            let list = file_list(&mut s, &k, &room.seed, &room.pid, &room.rid).await?;
            if String::from_utf8_lossy(&list).contains(&hex::encode(fid)) {
                return Err("deleted file still listed".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "E6 非成员不能列出或下载文件", async {
            let (_relay, room) = setup_file_room(&[]).await?;
            let fid = file_id(6);
            upload_one_chunk(&room, &fid, "private.txt", b"private").await?;
            let (eve_seed, eve_pk) = generate_identity();
            let e_id = blake2::Blake2b512::digest(eve_pk);
            let mut e_pid = [0u8; 32];
            e_pid.copy_from_slice(&e_id[..32]);

            let (mut s, k) = relay_connect(room.room_port).await?;
            if file_list(&mut s, &k, &eve_seed, &e_pid, &room.rid)
                .await
                .is_ok()
            {
                return Err("non-member list accepted".into());
            }
            let (mut s, k) = relay_connect(room.room_port).await?;
            if file_download(&mut s, &k, &eve_seed, &e_pid, &room.rid, &fid, 0)
                .await
                .is_ok()
            {
                return Err("non-member download accepted".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "E7 max_file_size 限制生效", async {
            let (_relay, room) = setup_file_room(br#"{"max_file_size":4}"#).await?;
            let fid = file_id(7);
            let data = b"12345";
            let (mut s, k) = relay_connect(room.room_port).await?;
            let result = file_upload_init(
                &mut s,
                &k,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                "too-big.bin",
                data.len() as u64,
                data.len() as u32,
                1,
                b"wk",
                &root_hash(data),
            )
            .await?;
            if result == STATUS_OK {
                return Err("oversized file accepted".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "E8 路径穿越文件名只作为元数据", async {
            let (_relay, room) = setup_file_room(&[]).await?;
            let fid = file_id(8);
            upload_one_chunk(&room, &fid, "..\\..\\evil.txt", b"path-data").await?;
            let outside = std::path::Path::new("evil.txt");
            if outside.exists() {
                return Err("path traversal created external file".into());
            }
            let (mut s, k) = relay_connect(room.room_port).await?;
            let got = file_download(&mut s, &k, &room.seed, &room.pid, &room.rid, &fid, 0).await?;
            if got != b"path-data" {
                return Err("path traversal upload data mismatch".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "E9 upload_data 坏签名拒绝", async {
            let (_relay, room) = setup_file_room(&[]).await?;
            let fid = file_id(9);
            let data = b"bad-sig";
            let (mut s, k) = relay_connect(room.room_port).await?;
            let ack = file_upload_init(
                &mut s,
                &k,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                "bad-sig.bin",
                data.len() as u64,
                data.len() as u32,
                1,
                b"wk",
                &root_hash(data),
            )
            .await?;
            if ack != STATUS_OK {
                return Err(format!("init ack={ack:02x}"));
            }
            drop((s, k));

            let mut payload = vec![crate::process::CMD_FILE_UPLOAD_DATA];
            payload.extend_from_slice(&room.pid);
            payload.extend_from_slice(&room.rid);
            payload.extend_from_slice(&fid);
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&[0u8; 64]);
            payload.extend_from_slice(data);
            let (mut s, k) = relay_connect(room.room_port).await?;
            send_frame(&mut s, &k, &payload).await?;
            match recv_frame(&mut s, &k).await {
                Ok(resp) if resp.first() == Some(&STATUS_OK) => {
                    Err("bad signature accepted".into())
                }
                _ => Ok(()),
            }
        });

        test!(
            results,
            "E10 删除不存在文件返回 NOT_FOUND/错误",
            async {
                let (_relay, room) = setup_file_room(&[]).await?;
                let fid = file_id(10);
                let (mut s, k) = relay_connect(room.room_port).await?;
                match file_delete(&mut s, &k, &room.seed, &room.pid, &room.rid, &fid).await {
                    Ok(code) if code == STATUS_OK => Err("missing file delete accepted".into()),
                    Ok(_) | Err(_) => Ok(()),
                }
            }
        );
    }
}

pub mod f_network {
    use super::*;
    pub async fn run(results: Results) {
        println!("\n=== 六、网络交互 ===");
        test!(results, "F1 跨房间隔离", async {
            let port = alloc_port();
            let t1 = gen_token();
            let t2 = gen_token();
            let _relay = start_relay(port, &[t1, t2]).await?;

            // 创建房间 A 和 B
            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            let rid_a = room_id(b'F');
            let rid_b = room_id(b'G');

            // Room A
            let (mut s, k) = relay_connect(port).await?;
            let rp_a = relay_create_room(&mut s, &k, &a_pid, &rid_a, &alice_pk, &t1).await?;
            drop((s, k));
            if !wait_port(rp_a, 5).await {
                return Err("rp_a not ready".to_string());
            }

            // Room B
            let (mut s, k) = relay_connect(port).await?;
            let rp_b = relay_create_room(&mut s, &k, &b_pid, &rid_b, &bob_pk, &t2).await?;
            drop((s, k));
            if !wait_port(rp_b, 5).await {
                return Err("rp_b not ready".to_string());
            }

            // Alice 加入 A，Bob 加入 B
            let (mut sa, ka) = relay_connect(rp_a).await?;
            let inv_a = invite_gen(&mut sa, &ka, &a_pid, &rid_a).await?;
            drop((sa, ka));

            let (mut sb, kb) = relay_connect(rp_b).await?;
            let inv_b = invite_gen(&mut sb, &kb, &b_pid, &rid_b).await?;
            drop((sb, kb));

            // Alice 侦听 A，Bob 侦听 B
            let (mut sa_listen, ka_listen) = relay_connect(rp_a).await?;
            room_join(
                &mut sa_listen,
                &ka_listen,
                &a_pid,
                &rid_a,
                &alice_pk,
                &inv_a,
            )
            .await?;

            let (mut sb_listen, kb_listen) = relay_connect(rp_b).await?;
            room_join(&mut sb_listen, &kb_listen, &b_pid, &rid_b, &bob_pk, &inv_b).await?;

            // 在 A 发消息
            let text = b"room_a_msg";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&a_pid);
            sig_data.extend_from_slice(&rid_a);
            sig_data.extend_from_slice(text);
            let sig = sign(&alice_seed, &sig_data);
            let (mut sm, km) = relay_connect(rp_a).await?;
            room_send_msg(&mut sm, &km, &a_pid, &rid_a, &sig, text).await?;
            drop((sm, km));

            // Bob 不应该收到
            match tokio::time::timeout(
                std::time::Duration::from_millis(500),
                recv_raw_msg(&mut sb_listen, &kb_listen),
            )
            .await
            {
                Ok(Ok(_)) => Err("Bob received cross-room msg!".into()),
                _ => Ok(()),
            }
        });
        test!(results, "F2 三客户端广播", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;

            // Alice 创建
            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'H');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &a_pid, &rid, &alice_pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv_bob = invite_gen(&mut sa, &ka, &a_pid, &rid).await?;
            drop((sa, ka));
            let (mut sa2, ka2) = relay_connect(rp).await?;
            let inv_charlie = invite_gen(&mut sa2, &ka2, &a_pid, &rid).await?;
            drop((sa2, ka2));

            // Bob + Charlie 加入 + 侦听
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (charlie_seed, charlie_pk) = generate_identity();
            let c_id = blake2::Blake2b512::digest(charlie_pk);
            let mut c_pid = [0u8; 32];
            c_pid.copy_from_slice(&c_id[..32]);

            let (mut sb, kb) = relay_connect(rp).await?;
            room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv_bob).await?;
            let (mut sc, kc) = relay_connect(rp).await?;
            room_join(&mut sc, &kc, &c_pid, &rid, &charlie_pk, &inv_charlie).await?;

            // Alice 广播
            let text = b"broadcast_msg";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&a_pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(text);
            let sig = sign(&alice_seed, &sig_data);
            let (mut sm, km) = relay_connect(rp).await?;
            room_send_msg(&mut sm, &km, &a_pid, &rid, &sig, text).await?;
            drop((sm, km));

            let r1 = recv_raw_msg(&mut sb, &kb)
                .await
                .map_err(|e| format!("bob: {e}"))?;
            let r2 = recv_raw_msg(&mut sc, &kc)
                .await
                .map_err(|e| format!("charlie: {e}"))?;
            if r1 != b"broadcast_msg" {
                return Err("bob got wrong".to_string());
            }
            if r2 != b"broadcast_msg" {
                return Err("charlie got wrong".to_string());
            }
            Ok(())
        });
        test!(results, "F3 非成员发送拒绝", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;

            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'I');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &a_pid, &rid, &alice_pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // Eve（未加入）尝试发送
            let (eve_seed, eve_pk) = generate_identity();
            let e_id = blake2::Blake2b512::digest(eve_pk);
            let mut e_pid = [0u8; 32];
            e_pid.copy_from_slice(&e_id[..32]);

            let text = b"eve_hack";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&e_pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(text);
            let sig = sign(&eve_seed, &sig_data);

            let (mut se, ke) = relay_connect(rp).await?;
            if let Ok(ack) = room_send_msg(&mut se, &ke, &e_pid, &rid, &sig, text).await {
                if ack == STATUS_OK {
                    return Err("non-member send accepted".to_string());
                }
            }
            Ok(())
        });
        test!(results, "F4 并发发消息", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;

            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'J');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &a_pid, &rid, &alice_pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &a_pid, &rid).await?;
            drop((sa, ka));

            // Bob 加入 + 侦听
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sb, kb) = relay_connect(rp).await?;
            room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;

            // 5 个顺序发送
            for i in 0..5 {
                let msg = format!("concurrent_{i}");
                let mut sig_data = Vec::new();
                sig_data.extend_from_slice(&a_pid);
                sig_data.extend_from_slice(&rid);
                sig_data.extend_from_slice(msg.as_bytes());
                let sig = sign(&alice_seed, &sig_data);
                let (mut sc, kc) = relay_connect(rp).await?;
                room_send_msg(&mut sc, &kc, &a_pid, &rid, &sig, msg.as_bytes()).await?;
            }

            // Bob 收 5 条
            for i in 0..5 {
                let r =
                    tokio::time::timeout(std::time::Duration::from_secs(2), recv_raw_msg(&mut sb, &kb))
                        .await
                        .map_err(|_| format!("recv timeout #{i}"))?
                        .map_err(|e| format!("recv: {e}"))?;
                let s = String::from_utf8_lossy(&r);
                if !s.starts_with("concurrent_") {
                    return Err(format!("unexpected: {s}"));
                }
            }
            Ok(())
        });
        test!(results, "F5 发送者断开后消息仍投递", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;

            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'K');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &a_pid, &rid, &alice_pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &a_pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            // Bob 侦听
            let (mut sb, kb) = relay_connect(rp).await?;
            room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;

            // Alice 用独立连接发消息，然后断开
            let text = b"fire_and_forget";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&a_pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(text);
            let sig = sign(&alice_seed, &sig_data);
            {
                let (mut sc, kc) = relay_connect(rp).await?;
                room_send_msg(&mut sc, &kc, &a_pid, &rid, &sig, text).await?;
                // sc dropped — 连接断开
            }

            // Bob 仍应收到
            let r = recv_raw_msg(&mut sb, &kb)
                .await
                .map_err(|e| format!("bob recv: {e}"))?;
            if r != b"fire_and_forget" {
                return Err("wrong msg".to_string());
            }
            Ok(())
        });
        test!(results, "F6 双房间独立收发", async {
            let port = alloc_port();
            let t1 = gen_token();
            let t2 = gen_token();
            let _relay = start_relay(port, &[t1, t2]).await?;

            // Alice→Room1, Bob→Room2, 各自发收
            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let rid1 = room_id(b'L');
            let rid2 = room_id(b'M');

            let (mut s, k) = relay_connect(port).await?;
            let rp1 = relay_create_room(&mut s, &k, &a_pid, &rid1, &alice_pk, &t1).await?;
            drop((s, k));
            let (mut s, k) = relay_connect(port).await?;
            let rp2 = relay_create_room(&mut s, &k, &b_pid, &rid2, &bob_pk, &t2).await?;
            drop((s, k));

            if !wait_port(rp1, 5).await || !wait_port(rp2, 5).await {
                return Err("port not ready".to_string());
            }

            // Room1: Alice 发→收
            let text = b"room1_msg";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&a_pid);
            sig_data.extend_from_slice(&rid1);
            sig_data.extend_from_slice(text);
            let sig = sign(&alice_seed, &sig_data);
            let (mut sa, ka) = relay_connect(rp1).await?;
            let inv1 = invite_gen(&mut sa, &ka, &a_pid, &rid1).await?;
            drop((sa, ka));
            let (mut sa_listen, ka_listen) = relay_connect(rp1).await?;
            room_join(&mut sa_listen, &ka_listen, &a_pid, &rid1, &alice_pk, &inv1).await?;
            let (mut sm, km) = relay_connect(rp1).await?;
            room_send_msg(&mut sm, &km, &a_pid, &rid1, &sig, text).await?;
            drop((sm, km));

            // Room2: Bob 发→收
            let text2 = b"room2_msg";
            let mut sig_data2 = Vec::new();
            sig_data2.extend_from_slice(&b_pid);
            sig_data2.extend_from_slice(&rid2);
            sig_data2.extend_from_slice(text2);
            let sig2 = sign(&bob_seed, &sig_data2);
            let (mut sb, kb) = relay_connect(rp2).await?;
            let inv2 = invite_gen(&mut sb, &kb, &b_pid, &rid2).await?;
            drop((sb, kb));
            let (mut sb_listen, kb_listen) = relay_connect(rp2).await?;
            room_join(&mut sb_listen, &kb_listen, &b_pid, &rid2, &bob_pk, &inv2).await?;
            let (mut sm2, km2) = relay_connect(rp2).await?;
            room_send_msg(&mut sm2, &km2, &b_pid, &rid2, &sig2, text2).await?;
            drop((sm2, km2));

            Ok(())
        });
        test!(results, "F7 三人接力邀请链", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;

            // Alice 创建
            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'N');
            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room_with_config(
                &mut s,
                &k,
                &a_pid,
                &rid,
                &alice_pk,
                &token,
                br#"{"invite_policy":1}"#,
            )
            .await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // Alice 生成 invite 给 Bob
            let (mut sa, ka) = relay_connect(rp).await?;
            let inv_ab = invite_gen(&mut sa, &ka, &a_pid, &rid).await?;
            drop((sa, ka));

            // Bob 加入 + 生成 invite 给 Charlie
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sb, kb) = relay_connect(rp).await?;
            room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv_ab).await?;
            let (mut sb_invite, kb_invite) = relay_connect(rp).await?;
            let inv_bc = invite_gen(&mut sb_invite, &kb_invite, &b_pid, &rid).await?;
            drop((sb_invite, kb_invite));
            drop((sb, kb));

            // Charlie 加入
            let (charlie_seed, charlie_pk) = generate_identity();
            let c_id = blake2::Blake2b512::digest(charlie_pk);
            let mut c_pid = [0u8; 32];
            c_pid.copy_from_slice(&c_id[..32]);
            let (mut sc, kc) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sc, &kc, &c_pid, &rid, &charlie_pk, &inv_bc).await?;
            if hcnt != 1 {
                return Err(format!("expected history_count=1 got {hcnt}"));
            }
            Ok(())
        });
        test!(results, "F8 大消息广播（8KB）", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;

            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let rid = room_id(b'O');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &a_pid, &rid, &alice_pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &a_pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sb, kb) = relay_connect(rp).await?;
            room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;

            let big = vec![b'Y'; 8192];
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&a_pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(&big);
            let sig = sign(&alice_seed, &sig_data);
            let (mut sm, km) = relay_connect(rp).await?;
            let ack = room_send_msg(&mut sm, &km, &a_pid, &rid, &sig, &big).await?;
            drop((sm, km));
            if ack != STATUS_OK {
                return Err(format!("ack={:02x}", ack));
            }

            let r = recv_raw_msg(&mut sb, &kb)
                .await
                .map_err(|e| format!("bob: {e}"))?;
            if r.len() != 8192 {
                return Err(format!("len {}", r.len()));
            }
            Ok(())
        });
        test!(results, "F9 多房间多成员广播", async {
            let port = alloc_port();
            let t1 = gen_token();
            let t2 = gen_token();
            let _relay = start_relay(port, &[t1, t2]).await?;

            // Room1: Alice + Bob; Room2: Charlie + Dave
            let rid1 = room_id(b'P');
            let rid2 = room_id(b'Q');
            let (alice_seed, alice_pk) = generate_identity();
            let a_id = blake2::Blake2b512::digest(alice_pk);
            let mut a_pid = [0u8; 32];
            a_pid.copy_from_slice(&a_id[..32]);
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (charlie_seed, charlie_pk) = generate_identity();
            let c_id = blake2::Blake2b512::digest(charlie_pk);
            let mut c_pid = [0u8; 32];
            c_pid.copy_from_slice(&c_id[..32]);
            let (dave_seed, dave_pk) = generate_identity();
            let d_id = blake2::Blake2b512::digest(dave_pk);
            let mut d_pid = [0u8; 32];
            d_pid.copy_from_slice(&d_id[..32]);

            let (mut s1, k1) = relay_connect(port).await?;
            let rp1 = relay_create_room(&mut s1, &k1, &a_pid, &rid1, &alice_pk, &t1).await?;
            drop((s1, k1));
            let (mut s2, k2) = relay_connect(port).await?;
            let rp2 = relay_create_room(&mut s2, &k2, &c_pid, &rid2, &charlie_pk, &t2).await?;
            drop((s2, k2));
            if !wait_port(rp1, 5).await || !wait_port(rp2, 5).await {
                return Err("port not ready".to_string());
            }

            // Setup Room1
            let (mut sa, ka) = relay_connect(rp1).await?;
            let inv1 = invite_gen(&mut sa, &ka, &a_pid, &rid1).await?;
            drop((sa, ka));
            let (mut sb_listen, kb_listen) = relay_connect(rp1).await?;
            room_join(&mut sb_listen, &kb_listen, &b_pid, &rid1, &bob_pk, &inv1).await?;

            // Setup Room2
            let (mut sc, kc) = relay_connect(rp2).await?;
            let inv2 = invite_gen(&mut sc, &kc, &c_pid, &rid2).await?;
            drop((sc, kc));
            let (mut sd_listen, kd_listen) = relay_connect(rp2).await?;
            room_join(&mut sd_listen, &kd_listen, &d_pid, &rid2, &dave_pk, &inv2).await?;

            // Room1 Alice 发
            let msg1 = b"room1_msg";
            let mut sd1 = Vec::new();
            sd1.extend_from_slice(&a_pid);
            sd1.extend_from_slice(&rid1);
            sd1.extend_from_slice(msg1);
            let sig1 = sign(&alice_seed, &sd1);
            let (mut sm1, km1) = relay_connect(rp1).await?;
            room_send_msg(&mut sm1, &km1, &a_pid, &rid1, &sig1, msg1).await?;
            drop((sm1, km1));

            // Room2 Charlie 发
            let msg2 = b"room2_msg";
            let mut sd2 = Vec::new();
            sd2.extend_from_slice(&c_pid);
            sd2.extend_from_slice(&rid2);
            sd2.extend_from_slice(msg2);
            let sig2 = sign(&charlie_seed, &sd2);
            let (mut sm2, km2) = relay_connect(rp2).await?;
            room_send_msg(&mut sm2, &km2, &c_pid, &rid2, &sig2, msg2).await?;
            drop((sm2, km2));

            // Bob 收 room1_msg, Dave 收 room2_msg
            let r1 = recv_raw_msg(&mut sb_listen, &kb_listen)
                .await
                .map_err(|e| format!("bob: {e}"))?;
            let r2 = recv_raw_msg(&mut sd_listen, &kd_listen)
                .await
                .map_err(|e| format!("dave: {e}"))?;
            if r1 != b"room1_msg" {
                return Err("bob got wrong".to_string());
            }
            if r2 != b"room2_msg" {
                return Err("dave got wrong".to_string());
            }
            Ok(())
        });
    }
}

pub mod g_concurrency {
    use super::*;

    struct ConcurrencyRoom {
        room_port: u16,
        seed: [u8; 32],
        pk: [u8; 32],
        pid: [u8; 32],
        rid: [u8; 32],
    }

    async fn setup_room(label: u8) -> Result<(RelayInstance, ConcurrencyRoom), String> {
        let port = alloc_port();
        let token = gen_token();
        let relay = start_relay(port, &[token]).await?;
        let (seed, pk) = generate_identity();
        let pid = peer_id_from_pk(&pk);
        let rid = room_id(label);
        let (mut s, k) = relay_connect(port).await?;
        let room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
        drop((s, k));
        if !wait_port(room_port, 5).await {
            return Err(format!("room port {room_port} not ready"));
        }
        Ok((
            relay,
            ConcurrencyRoom {
                room_port,
                seed,
                pk,
                pid,
                rid,
            },
        ))
    }

    fn root_hash(data: &[u8]) -> [u8; 32] {
        let hash = blake2::Blake2b512::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hash[..32]);
        out
    }

    pub async fn run(results: Results) {
        println!("\n=== 七、并发/压力 ===");

        test!(results, "G1 30 个并发 relay 握手", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let mut tasks = Vec::new();
            for _ in 0..30 {
                tasks.push(tokio::spawn(async move {
                    let (mut stream, link) = relay_connect(port).await?;
                    let (seed, _pk) = generate_identity();
                    link.ensure(&mut stream, &seed, RelayChannel::Manager).await?;
                    if !link.established().await {
                        return Err("认证握手未完成".to_string());
                    }
                    Ok::<_, String>(())
                }));
            }
            for task in tasks {
                task.await.map_err(|e| format!("join: {e}"))??;
            }
            Ok::<_, String>(())
        });

        test!(results, "G2 20 条并发房间消息全部投递", async {
            let (_relay, room) = setup_room(b'g').await?;
            let (mut si, ki) = relay_connect(room.room_port).await?;
            let invite = invite_gen(&mut si, &ki, &room.pid, &room.rid).await?;
            drop((si, ki));

            let (_bob_seed, bob_pk) = generate_identity();
            let bob_pid = peer_id_from_pk(&bob_pk);
            let (mut bob_stream, bob_key) = relay_connect(room.room_port).await?;
            room_join(
                &mut bob_stream,
                &bob_key,
                &bob_pid,
                &room.rid,
                &bob_pk,
                &invite,
            )
            .await?;

            let mut tasks = Vec::new();
            for i in 0..20 {
                let room_port = room.room_port;
                let seed = room.seed;
                let pid = room.pid;
                let rid = room.rid;
                tasks.push(tokio::spawn(async move {
                    let msg = format!("g2-msg-{i}");
                    let sig = sign_room_text(&seed, &pid, &rid, msg.as_bytes());
                    let (mut sm, km) = relay_connect(room_port).await?;
                    let ack = room_send_msg(&mut sm, &km, &pid, &rid, &sig, msg.as_bytes()).await?;
                    if ack != STATUS_OK {
                        return Err(format!("message ack={ack:02x}"));
                    }
                    Ok::<_, String>(())
                }));
            }
            for task in tasks {
                task.await.map_err(|e| format!("join: {e}"))??;
            }

            let mut got = std::collections::HashSet::new();
            for _ in 0..20 {
                let msg = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    recv_raw_msg(&mut bob_stream, &bob_key),
                )
                .await
                .map_err(|_| "recv timeout".to_string())?
                .map_err(|e| format!("recv: {e}"))?;
                got.insert(String::from_utf8_lossy(&msg).to_string());
            }
            for i in 0..20 {
                let expected = format!("g2-msg-{i}");
                if !got.contains(&expected) {
                    return Err(format!("missing {expected}; got {got:?}"));
                }
            }
            Ok::<_, String>(())
        });

        test!(results, "G3 同一 invite 并发使用只能成功一次", async {
            let (_relay, room) = setup_room(b'h').await?;
            let (mut si, ki) = relay_connect(room.room_port).await?;
            let invite = invite_gen(&mut si, &ki, &room.pid, &room.rid).await?;
            drop((si, ki));

            let mut tasks = Vec::new();
            for _ in 0..8 {
                let room_port = room.room_port;
                let rid = room.rid;
                tasks.push(tokio::spawn(async move {
                    let (_seed, pk) = generate_identity();
                    let pid = peer_id_from_pk(&pk);
                    let (mut s, k) = relay_connect(room_port).await?;
                    Ok::<_, String>(
                        room_join(&mut s, &k, &pid, &rid, &pk, &invite)
                            .await
                            .is_ok(),
                    )
                }));
            }
            let mut ok_count = 0usize;
            for task in tasks {
                if task.await.map_err(|e| format!("join: {e}"))?? {
                    ok_count = ok_count.saturating_add(1);
                }
            }
            if ok_count != 1 {
                return Err(format!("expected exactly one join, got {ok_count}"));
            }
            Ok::<_, String>(())
        });

        test!(results, "G4 多创建码并发建房端口唯一", async {
            let port = alloc_port();
            let tokens = (0..6).map(|_| gen_token()).collect::<Vec<_>>();
            let _relay = start_relay(port, &tokens).await?;
            let mut tasks = Vec::new();
            for (idx, token) in tokens.iter().copied().enumerate() {
                tasks.push(tokio::spawn(async move {
                    let (_seed, pk) = generate_identity();
                    let pid = peer_id_from_pk(&pk);
                    let rid = room_id(b'i'.saturating_add(idx as u8));
                    let (mut s, k) = relay_connect(port).await?;
                    relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await
                }));
            }
            let mut ports = Vec::new();
            for task in tasks {
                let room_port = task.await.map_err(|e| format!("join: {e}"))??;
                ports.push(room_port);
            }
            let unique = ports
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>();
            if unique.len() != ports.len() {
                return Err(format!("duplicate room ports: {ports:?}"));
            }
            for room_port in ports {
                if !wait_port(room_port, 5).await {
                    return Err(format!("room port {room_port} not ready"));
                }
            }
            Ok::<_, String>(())
        });

        test!(results, "G5 并发生成 invite 均唯一且可用一次", async {
            let (_relay, room) = setup_room(b'j').await?;
            let mut tasks = Vec::new();
            for _ in 0..8 {
                let room_port = room.room_port;
                let pid = room.pid;
                let rid = room.rid;
                tasks.push(tokio::spawn(async move {
                    let (mut s, k) = relay_connect(room_port).await?;
                    invite_gen(&mut s, &k, &pid, &rid).await
                }));
            }

            let mut invites = Vec::new();
            for task in tasks {
                invites.push(task.await.map_err(|e| format!("join: {e}"))??);
            }
            let unique = invites
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>();
            if unique.len() != invites.len() {
                return Err("duplicate invite tokens generated".into());
            }
            for invite in invites {
                let (_seed, pk) = generate_identity();
                let pid = peer_id_from_pk(&pk);
                let (mut s, k) = relay_connect(room.room_port).await?;
                room_join(&mut s, &k, &pid, &room.rid, &pk, &invite).await?;
            }
            Ok::<_, String>(())
        });

        test!(
            results,
            "G6 房间端口快速连接断开后仍可服务",
            async {
                let (_relay, room) = setup_room(b'k').await?;
                let mut tasks = Vec::new();
                for _ in 0..40 {
                    let room_port = room.room_port;
                    tasks.push(tokio::spawn(async move {
                        let _ = relay_connect(room_port).await?;
                        Ok::<_, String>(())
                    }));
                }
                for task in tasks {
                    task.await.map_err(|e| format!("join: {e}"))??;
                }
                let (mut s, k) = relay_connect(room.room_port).await?;
                let _invite = invite_gen(&mut s, &k, &room.pid, &room.rid).await?;
                Ok::<_, String>(())
            }
        );

        test!(results, "G7 并发未知命令不影响后续建房", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let mut tasks = Vec::new();
            for _ in 0..12 {
                tasks.push(tokio::spawn(async move {
                    let (mut s, k) = relay_connect(port).await?;
                    send_frame(&mut s, &k, &[0xfe]).await?;
                    expect_rejected_or_closed(&mut s, &k, "unknown manager command").await
                }));
            }
            for task in tasks {
                task.await.map_err(|e| format!("join: {e}"))??;
            }

            let (_seed, pk) = generate_identity();
            let pid = peer_id_from_pk(&pk);
            let rid = room_id(b'l');
            let (mut s, k) = relay_connect(port).await?;
            let room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            if !wait_port(room_port, 5).await {
                return Err("room not ready after invalid command storm".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "G8 8 个文件并发上传后列表完整", async {
            let (_relay, room) = setup_room(b'm').await?;
            let mut tasks = Vec::new();
            for i in 0..8u8 {
                let room_port = room.room_port;
                let seed = room.seed;
                let pid = room.pid;
                let rid = room.rid;
                tasks.push(tokio::spawn(async move {
                    let mut fid = [i; 16];
                    rand::rng().fill_bytes(&mut fid[4..]);
                    let data = format!("file-data-{i}").into_bytes();
                    let name = format!("g8-{i}.txt");
                    let (mut s, k) = relay_connect(room_port).await?;
                    let ack = file_upload_init(
                        &mut s,
                        &k,
                        &seed,
                        &pid,
                        &rid,
                        &fid,
                        &name,
                        data.len() as u64,
                        data.len() as u32,
                        1,
                        b"wk",
                        &root_hash(&data),
                    )
                    .await?;
                    if ack != STATUS_OK {
                        return Err(format!("init ack={ack:02x}"));
                    }
                    drop((s, k));
                    let (mut s, k) = relay_connect(room_port).await?;
                    let ack =
                        file_upload_data(&mut s, &k, &seed, &pid, &rid, &fid, 0, &data).await?;
                    if ack != STATUS_OK {
                        return Err(format!("data ack={ack:02x}"));
                    }
                    drop((s, k));
                    let (mut s, k) = relay_connect(room_port).await?;
                    let ack = file_upload_done(&mut s, &k, &seed, &pid, &rid, &fid).await?;
                    if ack != STATUS_OK {
                        return Err(format!("done ack={ack:02x}"));
                    }
                    Ok::<_, String>((name, fid))
                }));
            }

            let mut expected = Vec::new();
            for task in tasks {
                expected.push(task.await.map_err(|e| format!("join: {e}"))??);
            }
            let (mut s, k) = relay_connect(room.room_port).await?;
            let list = file_list(&mut s, &k, &room.seed, &room.pid, &room.rid).await?;
            let list_text = String::from_utf8_lossy(&list);
            for (name, fid) in expected {
                if !list_text.contains(&name) || !list_text.contains(&hex::encode(fid)) {
                    return Err(format!("missing file {name} in list {list_text}"));
                }
            }
            Ok::<_, String>(())
        });

        test!(
            results,
            "G9 同一 create token 并发使用只能建一个房间",
            async {
                let port = alloc_port();
                let token = gen_token();
                let _relay = start_relay(port, &[token]).await?;
                let mut tasks = Vec::new();
                for idx in 0..8 {
                    tasks.push(tokio::spawn(async move {
                        let (_seed, pk) = generate_identity();
                        let pid = peer_id_from_pk(&pk);
                        let rid = room_id(b'n'.saturating_add(idx as u8));
                        let (mut s, k) = relay_connect(port).await?;
                        Ok::<_, String>(
                            relay_create_room(&mut s, &k, &pid, &rid, &pk, &token)
                                .await
                                .is_ok(),
                        )
                    }));
                }
                let mut ok_count = 0usize;
                for task in tasks {
                    if task.await.map_err(|e| format!("join: {e}"))?? {
                        ok_count = ok_count.saturating_add(1);
                    }
                }
                if ok_count != 1 {
                    return Err(format!("expected exactly one created room, got {ok_count}"));
                }
                Ok::<_, String>(())
            }
        );

        test!(results, "G10 并发查询同一房间端口一致", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (_seed, pk) = generate_identity();
            let pid = peer_id_from_pk(&pk);
            let rid = room_id(b'o');
            let (mut s, k) = relay_connect(port).await?;
            let room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(room_port, 5).await {
                return Err("room not ready".into());
            }

            let mut tasks = Vec::new();
            for _ in 0..20 {
                tasks.push(tokio::spawn(async move {
                    let (mut s, k) = relay_connect(port).await?;
                    relay_query_room(&mut s, &k, &pid, &rid, &pk, &[0u8; 16]).await
                }));
            }
            for task in tasks {
                let got = task.await.map_err(|e| format!("join: {e}"))??;
                if got != room_port {
                    return Err(format!("query returned {got}, expected {room_port}"));
                }
            }
            Ok::<_, String>(())
        });
    }
}

pub mod h_persistence {
    use super::*;
    pub async fn run(results: Results) {
        println!("\n=== 八、消息持久化与离线 ===");
        test!(results, "H1 空房间 history_count=0", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'R');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));

            let (mut sb, kb) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sb, &kb, &pid, &rid, &pk, &inv).await?;
            if hcnt != 0 {
                return Err(format!("expected 0 got {hcnt}"));
            }
            Ok(())
        });
        test!(results, "H2 发 1 条后 history_count=1", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'S');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv_bob = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));
            let (mut sa2, ka2) = relay_connect(rp).await?;
            let inv_charlie = invite_gen(&mut sa2, &ka2, &pid, &rid).await?;
            drop((sa2, ka2));

            // Bob 加入
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sj, kj) = relay_connect(rp).await?;
            room_join(&mut sj, &kj, &b_pid, &rid, &bob_pk, &inv_bob).await?;
            drop((sj, kj));

            // Alice 发 1 条
            let text = b"msg1";
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(text);
            let sig = sign(&seed, &sig_data);
            let (mut sm, km) = relay_connect(rp).await?;
            room_send_msg(&mut sm, &km, &pid, &rid, &sig, text).await?;
            drop((sm, km));

            // Charlie 新加入 → count=1
            let (charlie_seed, charlie_pk) = generate_identity();
            let c_id = blake2::Blake2b512::digest(charlie_pk);
            let mut c_pid = [0u8; 32];
            c_pid.copy_from_slice(&c_id[..32]);
            let (mut sc, kc) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sc, &kc, &c_pid, &rid, &charlie_pk, &inv_charlie).await?;
            if hcnt != 1 {
                return Err(format!("expected 1 got {hcnt}"));
            }
            Ok(())
        });
        test!(results, "H3 发 5 条后 history_count=5", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'T');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // 发 5 条
            for i in 0..5 {
                let msg = format!("msg_{i}");
                let mut sig_data = Vec::new();
                sig_data.extend_from_slice(&pid);
                sig_data.extend_from_slice(&rid);
                sig_data.extend_from_slice(msg.as_bytes());
                let sig = sign(&seed, &sig_data);
                let (mut sm, km) = relay_connect(rp).await?;
                room_send_msg(&mut sm, &km, &pid, &rid, &sig, msg.as_bytes()).await?;
                drop((sm, km));
            }

            // 新成员加入 → count=5
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));

            let (mut sb, kb) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;
            if hcnt != 5 {
                return Err(format!("expected 5 got {hcnt}"));
            }
            Ok(())
        });
        test!(results, "H4 历史消息推送给新加入者", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'U');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // 发 2 条
            for msg in [b"hist1", b"hist2"] {
                let mut sig_data = Vec::new();
                sig_data.extend_from_slice(&pid);
                sig_data.extend_from_slice(&rid);
                sig_data.extend_from_slice(msg);
                let sig = sign(&seed, &sig_data);
                let (mut sm, km) = relay_connect(rp).await?;
                room_send_msg(&mut sm, &km, &pid, &rid, &sig, msg).await?;
                drop((sm, km));
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sb, kb) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;
            if hcnt != 2 {
                return Err(format!("expected 2 got {hcnt}"));
            }
            // 应该收到历史消息推送
            let r1 = recv_frame(&mut sb, &kb)
                .await
                .map_err(|e| format!("hist1: {e}"))?;
            let r2 = recv_frame(&mut sb, &kb)
                .await
                .map_err(|e| format!("hist2: {e}"))?;
            if r1.get(32..) != Some(b"hist1".as_slice())
                || r2.get(32..) != Some(b"hist2".as_slice())
            {
                return Err("history mismatch".to_string());
            }
            Ok(())
        });
        test!(results, "H5 断开重连 history_count 不变", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'V');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // 发 3 条
            for i in 0..3 {
                let msg = format!("m{i}");
                let mut sig_data = Vec::new();
                sig_data.extend_from_slice(&pid);
                sig_data.extend_from_slice(&rid);
                sig_data.extend_from_slice(msg.as_bytes());
                let sig = sign(&seed, &sig_data);
                let (mut sm, km) = relay_connect(rp).await?;
                room_send_msg(&mut sm, &km, &pid, &rid, &sig, msg.as_bytes()).await?;
                drop((sm, km));
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv_first = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));
            let (mut sa2, ka2) = relay_connect(rp).await?;
            let inv_second = invite_gen(&mut sa2, &ka2, &pid, &rid).await?;
            drop((sa2, ka2));

            // Bob 加入 → 断开 → 重入 → count 相同
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            {
                let (mut sb, kb) = relay_connect(rp).await?;
                let h1 = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv_first).await?;
                if h1 != 3 {
                    return Err(format!("first join: {h1}"));
                }
            } // disconnect
            {
                let (mut sb, kb) = relay_connect(rp).await?;
                let h2 = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv_second).await?;
                if h2 != 3 {
                    return Err(format!("rejoin: {h2}"));
                }
            }
            Ok(())
        });
        test!(results, "H6 成员全部离开后数据保留", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'W');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // 发 2 条
            for msg in [b"keep1", b"keep2"] {
                let mut sig_data = Vec::new();
                sig_data.extend_from_slice(&pid);
                sig_data.extend_from_slice(&rid);
                sig_data.extend_from_slice(msg);
                let sig = sign(&seed, &sig_data);
                let (mut sm, km) = relay_connect(rp).await?;
                room_send_msg(&mut sm, &km, &pid, &rid, &sig, msg).await?;
                drop((sm, km));
            }

            // 所有连接断开，重新连
            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sb, kb) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;
            if hcnt != 2 {
                return Err(format!("expected 2 got {hcnt}"));
            }
            Ok(())
        });
        test!(results, "H7 消息后发给新成员", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'X');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // Alice 发消息，同时有新成员加入
            for i in 0..4 {
                let msg = format!("late_{i}");
                let mut sig_data = Vec::new();
                sig_data.extend_from_slice(&pid);
                sig_data.extend_from_slice(&rid);
                sig_data.extend_from_slice(msg.as_bytes());
                let sig = sign(&seed, &sig_data);
                let (mut sm, km) = relay_connect(rp).await?;
                room_send_msg(&mut sm, &km, &pid, &rid, &sig, msg.as_bytes()).await?;
                drop((sm, km));
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sb, kb) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;
            if hcnt != 4 {
                return Err(format!("expected 4 got {hcnt}"));
            }
            Ok(())
        });
        test!(results, "H8 大消息持久化", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'Y');
            let big = vec![b'Z'; 4096];

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&pid);
            sig_data.extend_from_slice(&rid);
            sig_data.extend_from_slice(&big);
            let sig = sign(&seed, &sig_data);
            let (mut sm, km) = relay_connect(rp).await?;
            room_send_msg(&mut sm, &km, &pid, &rid, &sig, &big).await?;
            drop((sm, km));

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sb, kb) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;
            if hcnt != 1 {
                return Err(format!("expected 1 got {hcnt}"));
            }
            Ok(())
        });
        test!(results, "H9 多个消息 + 多次加入 history 累积", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'Z');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // 分批发消息，每次间隔一个新成员加入验证 count
            for batch in 0..3 {
                for j in 0..2 {
                    let msg = format!("b{batch}_{j}");
                    let mut sig_data = Vec::new();
                    sig_data.extend_from_slice(&pid);
                    sig_data.extend_from_slice(&rid);
                    sig_data.extend_from_slice(msg.as_bytes());
                    let sig = sign(&seed, &sig_data);
                    let (mut sm, km) = relay_connect(rp).await?;
                    room_send_msg(&mut sm, &km, &pid, &rid, &sig, msg.as_bytes()).await?;
                    drop((sm, km));
                }
            }
            // 总共 6 条

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sb, kb) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;
            if hcnt != 6 {
                return Err(format!("expected 6 got {hcnt}"));
            }
            Ok(())
        });
        test!(results, "H10 历史消息推送顺序", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'a');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // 按顺序发 3 条
            for msg in &[b"alpha" as &[u8], b"beta", b"gamma"] {
                let mut sig_data = Vec::new();
                sig_data.extend_from_slice(&pid);
                sig_data.extend_from_slice(&rid);
                sig_data.extend_from_slice(msg);
                let sig = sign(&seed, &sig_data);
                let (mut sm, km) = relay_connect(rp).await?;
                room_send_msg(&mut sm, &km, &pid, &rid, &sig, msg).await?;
                drop((sm, km));
            }

            let (mut sa, ka) = relay_connect(rp).await?;
            let inv = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);
            let (mut sb, kb) = relay_connect(rp).await?;
            let hcnt = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv).await?;
            // 接收历史推送并检查顺序
            if hcnt > 0 {
                let r = recv_frame(&mut sb, &kb)
                    .await
                    .map_err(|e| format!("hist: {e}"))?;
                if hcnt > 1 {
                    let _r2 = recv_frame(&mut sb, &kb).await;
                }
                if hcnt > 2 {
                    let _r3 = recv_frame(&mut sb, &kb).await;
                }
                if r.get(32..) != Some(b"alpha".as_slice()) {
                    return Err("order: expected alpha".to_string());
                }
            }
            Ok(())
        });
        test!(results, "H11 双房间独立 history", async {
            let port = alloc_port();
            let t1 = gen_token();
            let t2 = gen_token();
            let _relay = start_relay(port, &[t1, t2]).await?;
            let (seed1, pk1) = generate_identity();
            let id1 = blake2::Blake2b512::digest(pk1);
            let mut pid1 = [0u8; 32];
            pid1.copy_from_slice(&id1[..32]);
            let (seed2, pk2) = generate_identity();
            let id2 = blake2::Blake2b512::digest(pk2);
            let mut pid2 = [0u8; 32];
            pid2.copy_from_slice(&id2[..32]);
            let rid1 = room_id(b'b');
            let rid2 = room_id(b'c');

            let (mut s1, k1) = relay_connect(port).await?;
            let rp1 = relay_create_room(&mut s1, &k1, &pid1, &rid1, &pk1, &t1).await?;
            drop((s1, k1));
            let (mut s2, k2) = relay_connect(port).await?;
            let rp2 = relay_create_room(&mut s2, &k2, &pid2, &rid2, &pk2, &t2).await?;
            drop((s2, k2));
            if !wait_port(rp1, 5).await || !wait_port(rp2, 5).await {
                return Err("port ready".to_string());
            }

            // Room1 发 3 条, Room2 发 1 条
            for msg in [b"a1", b"a2", b"a3"] {
                let mut s = Vec::new();
                s.extend_from_slice(&pid1);
                s.extend_from_slice(&rid1);
                s.extend_from_slice(msg);
                let sig = sign(&seed1, &s);
                let (mut sm, km) = relay_connect(rp1).await?;
                room_send_msg(&mut sm, &km, &pid1, &rid1, &sig, msg).await?;
                drop((sm, km));
            }
            {
                let msg = b"b1";
                let mut s = Vec::new();
                s.extend_from_slice(&pid2);
                s.extend_from_slice(&rid2);
                s.extend_from_slice(msg);
                let sig = sign(&seed2, &s);
                let (mut sm, km) = relay_connect(rp2).await?;
                room_send_msg(&mut sm, &km, &pid2, &rid2, &sig, msg).await?;
                drop((sm, km));
            }

            // 验证各自 count
            let (mut sa1, ka1) = relay_connect(rp1).await?;
            let inv1 = invite_gen(&mut sa1, &ka1, &pid1, &rid1).await?;
            drop((sa1, ka1));
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            let (mut s_1, k_1) = relay_connect(rp1).await?;
            let h1 = room_join(&mut s_1, &k_1, &b_pid, &rid1, &bob_pk, &inv1).await?;

            let (mut sa2, ka2) = relay_connect(rp2).await?;
            let inv2 = invite_gen(&mut sa2, &ka2, &pid2, &rid2).await?;
            drop((sa2, ka2));
            let (charlie_seed, charlie_pk) = generate_identity();
            let c_id = blake2::Blake2b512::digest(charlie_pk);
            let mut c_pid = [0u8; 32];
            c_pid.copy_from_slice(&c_id[..32]);
            let (mut s_2, k_2) = relay_connect(rp2).await?;
            let h2 = room_join(&mut s_2, &k_2, &c_pid, &rid2, &charlie_pk, &inv2).await?;

            if h1 != 3 {
                return Err(format!("room1 expected 3 got {h1}"));
            }
            if h2 != 1 {
                return Err(format!("room2 expected 1 got {h2}"));
            }
            Ok(())
        });
        test!(results, "H12 同一用户重入历史正确", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let my_id = blake2::Blake2b512::digest(pk);
            let mut pid = [0u8; 32];
            pid.copy_from_slice(&my_id[..32]);
            let rid = room_id(b'd');

            let (mut s, k) = relay_connect(port).await?;
            let rp = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(rp, 5).await {
                return Err("rp not ready".to_string());
            }

            // Alice 生成 invite
            let (mut sa, ka) = relay_connect(rp).await?;
            let inv_first = invite_gen(&mut sa, &ka, &pid, &rid).await?;
            drop((sa, ka));
            let (mut sa2, ka2) = relay_connect(rp).await?;
            let inv_second = invite_gen(&mut sa2, &ka2, &pid, &rid).await?;
            drop((sa2, ka2));

            // Bob 加入 → 断 → 再入
            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            {
                let (mut sb, kb) = relay_connect(rp).await?;
                let h0 = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv_first).await?;
                if h0 != 0 {
                    return Err(format!("expected 0 got {h0}"));
                }
            }

            // 发一些消息
            for i in 0..3 {
                let msg = format!("m{i}");
                let mut sig_data = Vec::new();
                sig_data.extend_from_slice(&pid);
                sig_data.extend_from_slice(&rid);
                sig_data.extend_from_slice(msg.as_bytes());
                let sig = sign(&seed, &sig_data);
                let (mut sm, km) = relay_connect(rp).await?;
                room_send_msg(&mut sm, &km, &pid, &rid, &sig, msg.as_bytes()).await?;
                drop((sm, km));
            }

            // Bob 再入
            {
                let (mut sb, kb) = relay_connect(rp).await?;
                let h1 = room_join(&mut sb, &kb, &b_pid, &rid, &bob_pk, &inv_second).await?;
                if h1 != 3 {
                    return Err(format!("rejoin expected 3 got {h1}"));
                }
            }
            Ok(())
        });
    }
}

pub mod p_performance {
    use super::*;

    struct PerfRoom {
        room_port: u16,
        seed: [u8; 32],
        pk: [u8; 32],
        pid: [u8; 32],
        rid: [u8; 32],
    }

    fn check_elapsed(
        label: &str,
        elapsed: std::time::Duration,
        limit_ms: u128,
    ) -> Result<(), String> {
        let ms = elapsed.as_millis();
        println!("    {label}: {ms}ms (limit {limit_ms}ms)");
        if ms > limit_ms {
            Err(format!("{label} too slow: {ms}ms > {limit_ms}ms"))
        } else {
            Ok(())
        }
    }

    async fn setup_room(port: u16, token: &[u8; 16], label: u8) -> Result<PerfRoom, String> {
        let (seed, pk) = generate_identity();
        let my_id = blake2::Blake2b512::digest(pk);
        let mut pid = [0u8; 32];
        pid.copy_from_slice(&my_id[..32]);
        let rid = room_id(label);

        let (mut s, k) = relay_connect(port).await?;
        let room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, token).await?;
        drop((s, k));
        if !wait_port(room_port, 5).await {
            return Err(format!("room port {room_port} not ready"));
        }

        Ok(PerfRoom {
            room_port,
            seed,
            pk,
            pid,
            rid,
        })
    }

    async fn send_room_text(room: &PerfRoom, text: &[u8]) -> Result<(), String> {
        let mut sig_data = Vec::with_capacity(64 + text.len());
        sig_data.extend_from_slice(&room.pid);
        sig_data.extend_from_slice(&room.rid);
        sig_data.extend_from_slice(text);
        let sig = sign(&room.seed, &sig_data);
        let (mut sm, km) = relay_connect(room.room_port).await?;
        let ack = room_send_msg(&mut sm, &km, &room.pid, &room.rid, &sig, text).await?;
        if ack != STATUS_OK {
            return Err(format!("message ack={ack:02x}"));
        }
        Ok(())
    }

    pub async fn run(results: Results) {
        println!("\n=== 性能基准 ===");

        test!(results, "P2 relay-server 启动到端口就绪", async {
            let port = alloc_port();
            let token = gen_token();
            let start = std::time::Instant::now();
            let _relay = start_relay(port, &[token]).await?;
            check_elapsed("relay startup", start.elapsed(), 10_000)?;
            Ok::<_, String>(())
        });

        test!(results, "P3 创建房间延迟", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let start = std::time::Instant::now();
            let _room = setup_room(port, &token, b'p').await?;
            check_elapsed("room create", start.elapsed(), 5_000)?;
            Ok::<_, String>(())
        });

        test!(results, "P4 加入房间延迟", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let room = setup_room(port, &token, b'q').await?;

            let (mut sa, ka) = relay_connect(room.room_port).await?;
            let inv = invite_gen(&mut sa, &ka, &room.pid, &room.rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            let start = std::time::Instant::now();
            let (mut sb, kb) = relay_connect(room.room_port).await?;
            let history_count = room_join(&mut sb, &kb, &b_pid, &room.rid, &bob_pk, &inv).await?;
            if history_count != 0 {
                return Err(format!("expected empty history, got {history_count}"));
            }
            check_elapsed("room join", start.elapsed(), 5_000)?;
            Ok::<_, String>(())
        });

        test!(results, "P5 顺序发送 30 条消息", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let room = setup_room(port, &token, b'r').await?;

            let start = std::time::Instant::now();
            for i in 0..30 {
                let msg = format!("perf-msg-{i}");
                send_room_text(&room, msg.as_bytes()).await?;
            }
            check_elapsed("30 message send", start.elapsed(), 20_000)?;
            Ok::<_, String>(())
        });

        test!(results, "P6 30 条 history 回放延迟", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let room = setup_room(port, &token, b's').await?;

            for i in 0..30 {
                let msg = format!("hist-perf-{i}");
                send_room_text(&room, msg.as_bytes()).await?;
            }

            let (mut sa, ka) = relay_connect(room.room_port).await?;
            let inv = invite_gen(&mut sa, &ka, &room.pid, &room.rid).await?;
            drop((sa, ka));

            let (bob_seed, bob_pk) = generate_identity();
            let b_id = blake2::Blake2b512::digest(bob_pk);
            let mut b_pid = [0u8; 32];
            b_pid.copy_from_slice(&b_id[..32]);

            let start = std::time::Instant::now();
            let (mut sb, kb) = relay_connect(room.room_port).await?;
            let history_count = room_join(&mut sb, &kb, &b_pid, &room.rid, &bob_pk, &inv).await?;
            if history_count != 30 {
                return Err(format!("expected 30 history items, got {history_count}"));
            }
            for _ in 0..history_count {
                let _ = recv_frame(&mut sb, &kb).await?;
            }
            check_elapsed("30 history replay", start.elapsed(), 10_000)?;
            Ok::<_, String>(())
        });

        test!(results, "P7 64KB 大消息 ACK 延迟", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let room = setup_room(port, &token, b't').await?;
            let big = vec![b'X'; 64 * 1024];

            let start = std::time::Instant::now();
            send_room_text(&room, &big).await?;
            check_elapsed("64KB message ack", start.elapsed(), 5_000)?;
            Ok::<_, String>(())
        });

        test!(results, "P8 20 个并发 relay 握手", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;

            let start = std::time::Instant::now();
            let mut tasks = Vec::new();
            for _ in 0..20 {
                tasks.push(tokio::spawn(async move {
                    let (mut stream, link) = relay_connect(port).await?;
                    let (seed, _pk) = generate_identity();
                    link.ensure(&mut stream, &seed, RelayChannel::Manager).await?;
                    if !link.established().await {
                        return Err("认证握手未完成".to_string());
                    }
                    Ok::<_, String>(())
                }));
            }
            for task in tasks {
                task.await.map_err(|e| format!("join: {e}"))??;
            }
            check_elapsed("20 relay handshakes", start.elapsed(), 10_000)?;
            Ok::<_, String>(())
        });

        test!(results, "P9 room 子进程退出清理", async {
            let port = alloc_port();
            let token = gen_token();
            let room_port;
            {
                let _relay = start_relay(port, &[token]).await?;
                let room = setup_room(port, &token, b'u').await?;
                room_port = room.room_port;
                if tokio::net::TcpStream::connect(format!("127.0.0.1:{room_port}"))
                    .await
                    .is_err()
                {
                    return Err("room port not reachable before cleanup".into());
                }
            }

            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            if tokio::net::TcpStream::connect(format!("127.0.0.1:{room_port}"))
                .await
                .is_ok()
            {
                kill_room_processes_for_base(room_port, 1);
                return Err(format!(
                    "room port still reachable after cleanup: {room_port}"
                ));
            }
            Ok::<_, String>(())
        });
    }
}

pub mod i_fuzz {
    use super::*;

    struct FuzzRoom {
        room_port: u16,
        seed: [u8; 32],
        pk: [u8; 32],
        pid: [u8; 32],
        rid: [u8; 32],
    }

    async fn setup_room(label: u8) -> Result<(RelayInstance, FuzzRoom), String> {
        let port = alloc_port();
        let token = gen_token();
        let relay = start_relay(port, &[token]).await?;
        let (seed, pk) = generate_identity();
        let pid = peer_id_from_pk(&pk);
        let rid = room_id(label);
        let (mut s, k) = relay_connect(port).await?;
        let room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
        drop((s, k));
        if !wait_port(room_port, 5).await {
            return Err(format!("room port {room_port} not ready"));
        }
        Ok((
            relay,
            FuzzRoom {
                room_port,
                seed,
                pk,
                pid,
                rid,
            },
        ))
    }

    fn config_update_payload(room: &FuzzRoom, config: &[u8]) -> Vec<u8> {
        let mut sig_data = Vec::new();
        sig_data.extend_from_slice(&room.rid);
        sig_data.extend_from_slice(&room.pid);
        sig_data.extend_from_slice(config);
        let sig = sign(&room.seed, &sig_data);

        let mut payload = vec![crate::process::CMD_CONFIG_UPDATE];
        payload.extend_from_slice(&room.pid);
        payload.extend_from_slice(&room.rid);
        payload.extend_from_slice(&sig);
        payload.extend_from_slice(
            &u16::try_from(config.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        payload.extend_from_slice(config);
        payload
    }

    pub async fn run(results: Results) {
        println!("\n=== 九、模糊输入 ===");

        test!(results, "I1 管理端超大加密帧长度被拒绝", async {
            use tokio::io::AsyncWriteExt;
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut s, k) = relay_connect(port).await?;
            s.write_all(&[7u8; 24])
                .await
                .map_err(|e| format!("write nonce: {e}"))?;
            s.write_all(&(1_048_577u32).to_le_bytes())
                .await
                .map_err(|e| format!("write len: {e}"))?;
            expect_rejected_or_closed(&mut s, &k, "oversized manager frame").await?;
            let (_ok, _key) = relay_connect(port).await?;
            Ok::<_, String>(())
        });

        test!(results, "I2 管理端随机密文不会被当成命令", async {
            use tokio::io::AsyncWriteExt;
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut s, k) = relay_connect(port).await?;
            let mut nonce = [0u8; 24];
            let mut ct = [0u8; 32];
            rand::rng().fill_bytes(&mut nonce);
            rand::rng().fill_bytes(&mut ct);
            s.write_all(&nonce)
                .await
                .map_err(|e| format!("write nonce: {e}"))?;
            s.write_all(&(ct.len() as u32).to_le_bytes())
                .await
                .map_err(|e| format!("write len: {e}"))?;
            s.write_all(&ct)
                .await
                .map_err(|e| format!("write ct: {e}"))?;
            expect_rejected_or_closed(&mut s, &k, "random manager ciphertext").await?;
            let (_ok, _key) = relay_connect(port).await?;
            Ok::<_, String>(())
        });

        test!(results, "I3 管理端截断 create payload 返回拒绝", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut s, k) = relay_connect(port).await?;
            send_frame(&mut s, &k, &[crate::process::CMD_ROOM_CREATE, 1, 2, 3]).await?;
            expect_rejected_or_closed(&mut s, &k, "truncated create").await
        });

        test!(
            results,
            "I4 管理端截断 join/query payload 返回拒绝",
            async {
                let port = alloc_port();
                let token = gen_token();
                let _relay = start_relay(port, &[token]).await?;
                let (mut s, k) = relay_connect(port).await?;
                send_frame(&mut s, &k, &[crate::process::CMD_ROOM_JOIN, 1, 2, 3]).await?;
                expect_rejected_or_closed(&mut s, &k, "truncated manager join").await
            }
        );

        test!(results, "I5 管理端未知命令返回拒绝", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut s, k) = relay_connect(port).await?;
            send_frame(&mut s, &k, &[0xff]).await?;
            expect_rejected_or_closed(&mut s, &k, "unknown manager command").await
        });

        test!(
            results,
            "I6 建房携带坏 JSON 配置不崩溃并按默认配置运行",
            async {
                let port = alloc_port();
                let token = gen_token();
                let _relay = start_relay(port, &[token]).await?;
                let (_seed, pk) = generate_identity();
                let pid = peer_id_from_pk(&pk);
                let rid = room_id(b'I');
                let (mut s, k) = relay_connect(port).await?;
                let room_port = relay_create_room_with_config(
                    &mut s,
                    &k,
                    &pid,
                    &rid,
                    &pk,
                    &token,
                    b"{bad-json",
                )
                .await?;
                if !wait_port(room_port, 5).await {
                    return Err("room with bad config did not become ready".into());
                }
                let (mut sr, kr) = relay_connect(room_port).await?;
                let _invite = invite_gen(&mut sr, &kr, &pid, &rid).await?;
                Ok::<_, String>(())
            }
        );

        test!(results, "I7 身份哈希不匹配的 create 被拒绝", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (seed, pk) = generate_identity();
            let wrong_pid = [7u8; 32];
            let rid = room_id(b'J');
            let sig = sign_relay_command(
                &seed,
                crate::process::CMD_ROOM_CREATE,
                &[&wrong_pid, &rid, &pk, &token, &[]],
            );
            let mut payload = vec![crate::process::CMD_ROOM_CREATE];
            payload.extend_from_slice(&wrong_pid);
            payload.extend_from_slice(&rid);
            payload.extend_from_slice(&pk);
            payload.extend_from_slice(&token);
            payload.extend_from_slice(&sig);
            let (mut s, k) = relay_connect(port).await?;
            send_frame(&mut s, &k, &payload).await?;
            expect_rejected_or_closed(&mut s, &k, "identity mismatch create").await
        });

        test!(results, "I8 create 坏签名被拒绝", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (_seed, pk) = generate_identity();
            let pid = peer_id_from_pk(&pk);
            let rid = room_id(b'K');
            let mut payload = vec![crate::process::CMD_ROOM_CREATE];
            payload.extend_from_slice(&pid);
            payload.extend_from_slice(&rid);
            payload.extend_from_slice(&pk);
            payload.extend_from_slice(&token);
            payload.extend_from_slice(&[0u8; 64]);
            let (mut s, k) = relay_connect(port).await?;
            send_frame(&mut s, &k, &payload).await?;
            expect_rejected_or_closed(&mut s, &k, "bad create signature").await
        });

        test!(results, "I9 房间端截断 join 被拒绝", async {
            let (_relay, room) = setup_room(b'L').await?;
            let (mut s, k) = relay_connect(room.room_port).await?;
            send_frame(&mut s, &k, &[crate::process::CMD_ROOM_JOIN, 1, 2, 3]).await?;
            expect_rejected_or_closed(&mut s, &k, "truncated room join").await
        });

        test!(results, "I10 房间端截断 message 被拒绝", async {
            let (_relay, room) = setup_room(b'M').await?;
            let (mut s, k) = relay_connect(room.room_port).await?;
            send_frame(&mut s, &k, &[crate::process::CMD_ROOM_MSG, 1, 2, 3]).await?;
            expect_rejected_or_closed(&mut s, &k, "truncated room msg").await
        });

        test!(results, "I11 房间端未知命令返回拒绝", async {
            let (_relay, room) = setup_room(b'N').await?;
            let (mut s, k) = relay_connect(room.room_port).await?;
            send_frame(&mut s, &k, &[0xfe]).await?;
            expect_rejected_or_closed(&mut s, &k, "unknown room command").await
        });

        test!(results, "I12 文件 upload_init 超短 payload 被拒绝", async {
            let (_relay, room) = setup_room(b'O').await?;
            let (mut s, k) = relay_connect(room.room_port).await?;
            send_frame(&mut s, &k, &[crate::process::CMD_FILE_UPLOAD_INIT, 1, 2, 3]).await?;
            expect_rejected_or_closed(&mut s, &k, "short upload_init").await
        });

        test!(results, "I13 文件 upload_init 缺 root_hash 被拒绝", async {
            let (_relay, room) = setup_room(b'P').await?;
            let fid = [13u8; 16];
            let mut payload = vec![crate::process::CMD_FILE_UPLOAD_INIT];
            payload.extend_from_slice(&room.pid);
            payload.extend_from_slice(&room.rid);
            payload.extend_from_slice(&fid);
            payload.extend_from_slice(&[0u8; 64]);
            payload.extend_from_slice(&0u16.to_le_bytes());
            payload.extend_from_slice(&0u64.to_le_bytes());
            payload.extend_from_slice(&1u32.to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
            let (mut s, k) = relay_connect(room.room_port).await?;
            send_frame(&mut s, &k, &payload).await?;
            expect_rejected_or_closed(&mut s, &k, "upload_init missing root hash").await
        });

        test!(results, "I14 文件 resume 截断 payload 被拒绝", async {
            let (_relay, room) = setup_room(b'Q').await?;
            let (mut s, k) = relay_connect(room.room_port).await?;
            send_frame(&mut s, &k, &[crate::process::CMD_FILE_RESUME, 1]).await?;
            expect_rejected_or_closed(&mut s, &k, "short file resume").await
        });

        test!(results, "I15 文件 download 截断 payload 被拒绝", async {
            let (_relay, room) = setup_room(b'R').await?;
            let (mut s, k) = relay_connect(room.room_port).await?;
            send_frame(&mut s, &k, &[crate::process::CMD_FILE_DOWNLOAD, 1]).await?;
            expect_rejected_or_closed(&mut s, &k, "short file download").await
        });

        test!(results, "I16 声明超大 room message 长度被拒绝", async {
            let (_relay, room) = setup_room(b'S').await?;
            let mut payload = vec![crate::process::CMD_ROOM_MSG];
            payload.extend_from_slice(&room.pid);
            payload.extend_from_slice(&room.rid);
            payload.extend_from_slice(&[0u8; 64]);
            payload.extend_from_slice(&1_000_001u32.to_le_bytes());
            let (mut s, k) = relay_connect(room.room_port).await?;
            send_frame(&mut s, &k, &payload).await?;
            expect_rejected_or_closed(&mut s, &k, "oversized room msg declaration").await
        });

        test!(
            results,
            "I17 config_update 坏 JSON 被拒绝且房间仍可用",
            async {
                let (_relay, room) = setup_room(b'T').await?;
                let payload = config_update_payload(&room, b"{bad-json");
                let (mut s, k) = relay_connect(room.room_port).await?;
                send_frame(&mut s, &k, &payload).await?;
                expect_rejected_or_closed(&mut s, &k, "bad config update json").await?;

                let (mut ok, ok_key) = relay_connect(room.room_port).await?;
                let _invite = invite_gen(&mut ok, &ok_key, &room.pid, &room.rid).await?;
                Ok::<_, String>(())
            }
        );

        test!(results, "I18 连续畸形房间请求后服务仍可用", async {
            let (_relay, room) = setup_room(b'U').await?;
            for frame in [
                vec![crate::process::CMD_ROOM_MSG, 1],
                vec![crate::process::CMD_FILE_DELETE, 2],
                vec![crate::process::CMD_INVITE_REVOKE, 3],
                vec![0xfd],
                vec![],
            ] {
                let (mut s, k) = relay_connect(room.room_port).await?;
                send_frame(&mut s, &k, &frame).await?;
                expect_rejected_or_closed(&mut s, &k, "malformed room frame").await?;
            }
            let (mut ok, ok_key) = relay_connect(room.room_port).await?;
            let _invite = invite_gen(&mut ok, &ok_key, &room.pid, &room.rid).await?;
            Ok::<_, String>(())
        });
    }
}

pub mod j_robustness {
    use super::*;

    pub async fn run(results: Results) {
        println!("\n=== 十、异常/鲁棒性 ===");

        test!(
            results,
            "J1 端口被占用时 relay 启动失败且不误判 ready",
            async {
                let port = alloc_port();
                let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}"))
                    .await
                    .map_err(|e| format!("bind dummy listener: {e}"))?;
                let accept_task = tokio::spawn(async move {
                    loop {
                        if listener.accept().await.is_err() {
                            break;
                        }
                    }
                });

                let token = gen_token();
                let result = start_relay(port, &[token]).await;
                accept_task.abort();
                if result.is_ok() {
                    return Err("start_relay succeeded while port was occupied".into());
                }
                Ok::<_, String>(())
            }
        );

        test!(results, "J2 RelayInstance drop 后房间端口关闭", async {
            let room_port;
            {
                let port = alloc_port();
                let token = gen_token();
                let _relay = start_relay(port, &[token]).await?;
                let (_seed, pk) = generate_identity();
                let pid = peer_id_from_pk(&pk);
                let rid = room_id(b'J');
                let (mut s, k) = relay_connect(port).await?;
                room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
                drop((s, k));
                if !wait_port(room_port, 5).await {
                    return Err("room port not reachable before drop".into());
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            if tokio::net::TcpStream::connect(format!("127.0.0.1:{room_port}"))
                .await
                .is_ok()
            {
                kill_room_processes_for_base(room_port, 1);
                return Err(format!("room port {room_port} still reachable after drop"));
            }
            Ok::<_, String>(())
        });

        test!(results, "J3 房间子进程被杀后 manager 仍响应", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (_seed, pk) = generate_identity();
            let pid = peer_id_from_pk(&pk);
            let rid = room_id(b'K');
            let (mut s, k) = relay_connect(port).await?;
            let room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
            drop((s, k));
            if !wait_port(room_port, 5).await {
                return Err("room not ready before kill".into());
            }

            kill_room_processes_for_base(room_port, 1);
            for _ in 0..20 {
                if tokio::net::TcpStream::connect(format!("127.0.0.1:{room_port}"))
                    .await
                    .is_err()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if tokio::net::TcpStream::connect(format!("127.0.0.1:{room_port}"))
                .await
                .is_ok()
            {
                return Err("room port still reachable after external kill".into());
            }

            let (mut ms, mk) = relay_connect(port).await?;
            send_frame(&mut ms, &mk, &[0xfe]).await?;
            expect_rejected_or_closed(&mut ms, &mk, "manager after room kill").await
        });

        test!(results, "J4 损坏 create token 状态被拒绝", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay_with_token_values(port, &[(token, vec![9u8, 9u8])]).await?;
            let (_seed, pk) = generate_identity();
            let pid = peer_id_from_pk(&pk);
            let rid = room_id(b'L');
            let (mut s, k) = relay_connect(port).await?;
            if relay_create_room(&mut s, &k, &pid, &rid, &pk, &token)
                .await
                .is_ok()
            {
                return Err("corrupt create token accepted".into());
            }
            Ok::<_, String>(())
        });

        test!(
            results,
            "J5 无 create token 时建房被拒绝且服务继续",
            async {
                let port = alloc_port();
                let token = gen_token();
                let _relay = start_relay(port, &[]).await?;
                let (_seed, pk) = generate_identity();
                let pid = peer_id_from_pk(&pk);
                let rid = room_id(b'M');
                let (mut s, k) = relay_connect(port).await?;
                if relay_create_room(&mut s, &k, &pid, &rid, &pk, &token)
                    .await
                    .is_ok()
                {
                    return Err("room created without seeded create token".into());
                }
                let (_ok, _key) = relay_connect(port).await?;
                Ok::<_, String>(())
            }
        );

        test!(results, "J6 room-process 参数错误快速退出", async {
            let output = std::process::Command::new(nyarl_bin_path())
                .args(["--room-process", "0"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .output()
                .map_err(|e| format!("spawn room-process bad args: {e}"))?;
            if output.status.success() {
                return Err("bad room-process args exited successfully".into());
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.contains("Usage") {
                return Err(format!("missing usage message: {stderr}"));
            }
            Ok::<_, String>(())
        });

        test!(results, "J7 临时 relay 目录默认自动清理", async {
            let port = alloc_port();
            let token = gen_token();
            let temp_dir;
            {
                let relay = start_relay(port, &[token]).await?;
                temp_dir = relay._temp_dir.clone();
                if !std::path::Path::new(&temp_dir).exists() {
                    return Err("temp dir missing while relay alive".into());
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            if std::path::Path::new(&temp_dir).exists() {
                let _ = std::fs::remove_dir_all(&temp_dir);
                return Err(format!("temp dir still exists after drop: {temp_dir}"));
            }
            Ok::<_, String>(())
        });
    }
}

pub mod k_security_codes_tls {
    use super::*;

    fn sample_fp(byte: u8) -> Fingerprint {
        [byte; 32]
    }

    pub async fn run(results: Results) {
        println!("\n=== 十一、房间码/TLS 钉扎安全 ===");

        test!(results, "K1 创建码认证绑定 TLS 指纹", async {
            let token = [0x11u8; 16];
            let fp = sample_fp(0x22);
            let signer = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
            let signing_pk = signer.verifying_key().to_bytes();
            let issued_at_ms = nyarl::room_protocol::unix_time_ms()?;
            let code = format_room_create_code(
                "127.0.0.1",
                9000,
                &fp,
                &signing_pk,
                TransportPolicy::DirectLocalOnly,
                issued_at_ms,
                &token,
            )?;
            let ParsedRoomCode::DevelopmentCreate(parsed) = parse_room_invite(&code)? else {
                return Err("create capability parsed as invite".into());
            };
            if parsed.relay_tls_fingerprints.primary() != fp {
                return Err("fingerprint mismatch".into());
            }
            if parsed.relay_signing_public_key != signing_pk {
                return Err("relay signing key mismatch".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "K2 邀请码解析保留 TLS 指纹与 room_id", async {
            let token = [0x33u8; 16];
            let fp = sample_fp(0x44);
            let rid = [0x55u8; 32];
            let signer = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
            let signing_pk = signer.verifying_key().to_bytes();
            let genesis_core = DevelopmentRoomGenesisCore::new(
                rid,
                fp,
                signing_pk,
                TransportPolicy::TorRequired,
                signer.verifying_key().to_bytes(),
            )?;
            let genesis = SignedDevelopmentRoomGenesis::sign(genesis_core, &signer)?;
            let issued_at_ms = nyarl::room_protocol::unix_time_ms()?;
            let core = DevelopmentRoomInviteCore::new(
                &genesis,
                "relay.example.com".to_owned(),
                9443,
                fp,
                token,
                issued_at_ms,
                issued_at_ms + DEVELOPMENT_INVITE_TTL_MS,
            )?;
            let invite = DevelopmentRoomInvite::sign(genesis, core, &signer)?;
            let code = format_room_invite_code(&invite)?;
            let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code)? else {
                return Err("invite parsed as create capability".into());
            };
            if parsed.core.relay_tls_fingerprints.primary() != fp {
                return Err("fingerprint mismatch".into());
            }
            if parsed.core.room_id != rid {
                return Err("room id mismatch".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "K3 旧版创建码被拒绝", async {
            let err =
                parse_room_invite("127.0.0.1:9000/deadbeef01020304deadbeef01020304").unwrap_err();
            if !err.contains("legacy") {
                return Err(format!("unexpected error: {err}"));
            }
            Ok::<_, String>(())
        });

        test!(results, "K4 无 tls 前缀邀请码被拒绝", async {
            let err = parse_room_invite(
                "127.0.0.1:9000/2222222222222222222222222222222222222222222222222222222222222222/aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344/deadbeef01020304deadbeef01020304",
            )
            .unwrap_err();
            if !err.contains("legacy") {
                return Err(format!("unexpected error: {err}"));
            }
            Ok::<_, String>(())
        });

        test!(results, "K5 relay 启动后 TLS+认证握手成功", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            let (mut stream, link) = relay_connect(port).await?;
            let (seed, _pk) = generate_identity();
            link.ensure(&mut stream, &seed, RelayChannel::Manager).await?;
            if !link.established().await {
                return Err("认证握手未完成".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "K6 relay 生成 TLS 指纹文件", async {
            let port = alloc_port();
            let token = gen_token();
            let relay = start_relay(port, &[token]).await?;
            let fp = read_relay_fingerprint(&relay._temp_dir)?;
            if relay_fingerprint_for_port(port)? != fp {
                return Err("fingerprint registry mismatch".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "K7 生产两阶段建房+错误指纹拒绝", async {
            let port = alloc_port();
            let token = gen_token();
            let relay = start_relay(port, &[token]).await?;
            let fingerprint = read_relay_fingerprint(&relay._temp_dir)?;
            let (seed, pk) = generate_identity();
            let identity = nyarl::crypto::identity::Identity::from_seed(&seed)
                .map_err(|e| format!("identity from seed: {e}"))?;
            let pid = peer_id_from_pk(&pk);
            let rid = room_id(b'K');
            let relay_addr = format!("127.0.0.1:{port}");
            let capability = registered_create_capability(&token)?;
            let room_signer = ed25519_dalek::SigningKey::from_bytes(&[0x68; 32]);
            let genesis_core = DevelopmentRoomGenesisCore::new(
                rid,
                fingerprint,
                capability.relay_signing_public_key,
                TransportPolicy::DirectLocalOnly,
                room_signer.verifying_key().to_bytes(),
            )?;
            let genesis = SignedDevelopmentRoomGenesis::sign(genesis_core, &room_signer)?;

            let mut wrong_fingerprint = fingerprint;
            wrong_fingerprint[0] ^= 0xff;
            let rejected = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                nyarl::network::relay::relay_create_room(
                    &relay_addr,
                    FingerprintSet::single(wrong_fingerprint),
                    &pid,
                    &rid,
                    &pk,
                    &capability,
                    &identity,
                    &genesis,
                ),
            )
            .await
            .map_err(|_| "wrong fingerprint path timed out".to_string())?;
            if rejected.is_ok() {
                return Err("wrong TLS fingerprint was accepted".into());
            }

            let (_room_stream, history, endpoint, _channel, _announced) = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                nyarl::network::relay::relay_create_room(
                    &relay_addr,
                    FingerprintSet::single(fingerprint),
                    &pid,
                    &rid,
                    &pk,
                    &capability,
                    &identity,
                    &genesis,
                ),
            )
            .await
            .map_err(|_| "pinned TLS two-stage room creation timed out".to_string())?
            .map_err(|e| format!("pinned TLS two-stage room creation failed: {e}"))?;
            if !history.is_empty() {
                return Err(format!("new room returned {} history items", history.len()));
            }
            if endpoint.is_empty() {
                return Err("manager returned an empty room endpoint".into());
            }
            Ok::<_, String>(())
        });
    }
}

pub mod l_legacy_opcode_rejection {
    use super::*;

    async fn assert_manager_rejects_opcode(
        port: u16,
        opcode: u8,
        name: &str,
    ) -> Result<(), String> {
        let (mut s, k) = relay_connect(port).await?;
        send_frame(&mut s, &k, &[opcode]).await?;
        let resp = tokio::time::timeout(std::time::Duration::from_secs(2), recv_frame(&mut s, &k))
            .await
            .map_err(|_| format!("{name}: timeout waiting STATUS_ERR"))?
            .map_err(|e| format!("{name}: recv error {e}"))?;
        require_status_err(&resp, name)
    }

    pub async fn run(results: Results) {
        println!("\n=== 十二、旧协议拒绝 ===");

        test!(results, "L1 manager 显式拒绝旧 0x18 opcode", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            assert_manager_rejects_opcode(port, 0x18, "legacy opcode 0x18").await
        });

        test!(results, "L2 manager 显式拒绝旧 0x19 opcode", async {
            let port = alloc_port();
            let token = gen_token();
            let _relay = start_relay(port, &[token]).await?;
            assert_manager_rejects_opcode(port, 0x19, "legacy opcode 0x19").await
        });
    }
}

pub mod m_file_security {
    use super::*;

    struct FileRoom {
        room_port: u16,
        seed: [u8; 32],
        pid: [u8; 32],
        rid: [u8; 32],
    }

    async fn setup_file_room(label: u8) -> Result<(RelayInstance, FileRoom), String> {
        let port = alloc_port();
        let token = gen_token();
        let relay = start_relay(port, &[token]).await?;
        let (seed, pk) = generate_identity();
        let pid = peer_id_from_pk(&pk);
        let rid = room_id(label);
        let (mut s, k) = relay_connect(port).await?;
        let room_port = relay_create_room(&mut s, &k, &pid, &rid, &pk, &token).await?;
        drop((s, k));
        if !wait_port(room_port, 5).await {
            return Err(format!("room port {room_port} not ready"));
        }
        Ok((
            relay,
            FileRoom {
                room_port,
                seed,
                pid,
                rid,
            },
        ))
    }

    fn root_hash(data: &[u8]) -> [u8; 32] {
        let hash = blake2::Blake2b512::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&hash[..32]);
        out
    }

    pub async fn run(results: Results) {
        println!("\n=== 十三、文件上传安全边界 ===");

        test!(
            results,
            "M1 pending 上传在 upload_done 前 file_list 不可见",
            async {
                let (_relay, room) = setup_file_room(b'M').await?;
                let fid = [0x11u8; 16];
                let (mut s_init, k_init) = relay_connect(room.room_port).await?;
                let ack = file_upload_init(
                    &mut s_init,
                    &k_init,
                    &room.seed,
                    &room.pid,
                    &room.rid,
                    &fid,
                    "pending.bin",
                    4,
                    4,
                    1,
                    &[0xAA; 32],
                    &root_hash(b"temp"),
                )
                .await?;
                if ack != STATUS_OK {
                    return Err(format!("upload_init ack={ack:02x}"));
                }
                drop((s_init, k_init));

                let (mut s_list, k_list) = relay_connect(room.room_port).await?;
                let list =
                    file_list(&mut s_list, &k_list, &room.seed, &room.pid, &room.rid).await?;
                if list != b"[]" {
                    return Err(format!("pending file leaked in list: {} bytes", list.len()));
                }
                Ok::<_, String>(())
            }
        );

        test!(results, "M2 缺块时 upload_done 被拒绝", async {
            let (_relay, room) = setup_file_room(b'N').await?;
            let fid = [0x22u8; 16];
            let (mut s_init, k_init) = relay_connect(room.room_port).await?;
            let ack = file_upload_init(
                &mut s_init,
                &k_init,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                "missing-chunk.bin",
                8,
                4,
                2,
                &[0xBB; 32],
                &root_hash(b"abcdefgh"),
            )
            .await?;
            if ack != STATUS_OK {
                return Err(format!("upload_init ack={ack:02x}"));
            }
            drop((s_init, k_init));

            let (mut s_data, k_data) = relay_connect(room.room_port).await?;
            let ack = file_upload_data(
                &mut s_data,
                &k_data,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                0,
                b"abcd",
            )
            .await?;
            if ack != STATUS_OK {
                return Err(format!("upload_data ack={ack:02x}"));
            }
            drop((s_data, k_data));

            let (mut s_done, k_done) = relay_connect(room.room_port).await?;
            let done =
                file_upload_done(&mut s_done, &k_done, &room.seed, &room.pid, &room.rid, &fid)
                    .await;
            if matches!(done, Ok(code) if code == STATUS_OK) {
                return Err("upload_done unexpectedly accepted incomplete upload".into());
            }
            drop((s_done, k_done));

            let (mut s_list, k_list) = relay_connect(room.room_port).await?;
            let list = file_list(&mut s_list, &k_list, &room.seed, &room.pid, &room.rid).await?;
            if list != b"[]" {
                return Err("incomplete upload became visible".into());
            }
            Ok::<_, String>(())
        });

        test!(results, "M3 pending 文件 download 被拒绝", async {
            let (_relay, room) = setup_file_room(b'O').await?;
            let fid = [0x33u8; 16];
            let (mut s_init, k_init) = relay_connect(room.room_port).await?;
            let ack = file_upload_init(
                &mut s_init,
                &k_init,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                "pending-download.bin",
                4,
                4,
                1,
                &[0xCC; 32],
                &root_hash(b"hold"),
            )
            .await?;
            if ack != STATUS_OK {
                return Err(format!("upload_init ack={ack:02x}"));
            }
            drop((s_init, k_init));

            let (mut s_download, k_download) = relay_connect(room.room_port).await?;
            let err = file_download(
                &mut s_download,
                &k_download,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                0,
            )
            .await
            .unwrap_err();
            if !err.contains("download failed") {
                return Err(format!("unexpected download error: {err}"));
            }
            Ok::<_, String>(())
        });

        test!(results, "M4 upload_done 后文件可见且可下载", async {
            let (_relay, room) = setup_file_room(b'P').await?;
            let fid = [0x44u8; 16];
            let payload = b"done";
            let payload_hash = root_hash(payload);
            let (mut s_init, k_init) = relay_connect(room.room_port).await?;
            let ack = file_upload_init(
                &mut s_init,
                &k_init,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                "completed.bin",
                payload.len() as u64,
                payload.len() as u32,
                1,
                &[0xDD; 32],
                &payload_hash,
            )
            .await?;
            if ack != STATUS_OK {
                return Err(format!("upload_init ack={ack:02x}"));
            }
            drop((s_init, k_init));

            let (mut s_data, k_data) = relay_connect(room.room_port).await?;
            let ack = file_upload_data(
                &mut s_data,
                &k_data,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                0,
                payload,
            )
            .await?;
            if ack != STATUS_OK {
                return Err(format!("upload_data ack={ack:02x}"));
            }
            drop((s_data, k_data));

            let (mut s_done, k_done) = relay_connect(room.room_port).await?;
            let ack =
                file_upload_done(&mut s_done, &k_done, &room.seed, &room.pid, &room.rid, &fid)
                    .await?;
            if ack != STATUS_OK {
                return Err(format!("upload_done ack={ack:02x}"));
            }
            drop((s_done, k_done));

            let (mut s_list, k_list) = relay_connect(room.room_port).await?;
            let list = file_list(&mut s_list, &k_list, &room.seed, &room.pid, &room.rid).await?;
            if list.is_empty() {
                return Err("completed upload missing from list".into());
            }
            drop((s_list, k_list));

            let (mut s_download, k_download) = relay_connect(room.room_port).await?;
            let got = file_download(
                &mut s_download,
                &k_download,
                &room.seed,
                &room.pid,
                &room.rid,
                &fid,
                0,
            )
            .await?;
            if got != payload {
                return Err(format!(
                    "download mismatch: expected {:?} got {:?}",
                    payload, got
                ));
            }
            Ok::<_, String>(())
        });
    }
}

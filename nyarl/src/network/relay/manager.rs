//! 中继管理进程
//!
//! 监听固定端口，负责：
//! - 创建码管理（生成/验证/配额）
//! - 房间创建 → spawn 子进程
//! - 房间查询 → 返回房间进程端口
//! - CLI 管理界面

use crate::network::relay::crypto::{relay_ecd_h, RelayDb};
use crate::network::relay::protocol::*;
use crate::network::relay::room::{RoomProcessAuthorization, ROOM_PROCESS_READY_LINE};
use crate::network::relay::{accept_relay_tls, load_relay_tls_identity};
use crate::network::transport;
use blake2::Digest as _;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use rand::RngCore as _;
use std::collections::HashMap;
use std::io::BufRead as _;
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncBufReadExt as _;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const ROOM_READY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ROOM_PROCESSES: u16 = 16;

/// 房间信息（管理进程追踪）
struct RoomInfo {
    port: u16,
    child: Child,
}

struct ManagerState {
    rooms: Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>,
    room_creations: Mutex<()>,
}

fn prune_exited_rooms(rooms: &mut HashMap<[u8; 32], RoomInfo>) {
    rooms.retain(|room_id, info| match info.child.try_wait() {
        Ok(None) => true,
        Ok(Some(status)) => {
            eprintln!(
                "[Manager] 房间子进程已退出 room_id={} pid={} status={status}",
                hex::encode(room_id),
                info.child.id()
            );
            false
        }
        Err(e) => {
            eprintln!(
                "[Manager] 房间子进程状态检查失败 room_id={} pid={} err={e}",
                hex::encode(room_id),
                info.child.id()
            );
            false
        }
    });
}

fn verify_identity_signature(
    cmd: u8,
    peer_id: &[u8; 32],
    identity_pk: &[u8; 32],
    sig_bytes: &[u8; 64],
    parts: &[&[u8]],
) -> Result<(), String> {
    let computed = blake2::Blake2b512::digest(identity_pk);
    if computed.get(..32).ok_or("hash too short")? != peer_id.as_slice() {
        return Err("identity hash mismatch".into());
    }
    let pk =
        VerifyingKey::from_bytes(identity_pk).map_err(|_e| "invalid identity pk".to_owned())?;
    let sig = Signature::from_slice(sig_bytes).map_err(|_e| "invalid signature".to_owned())?;
    let signed = signature_message(cmd, parts);
    pk.verify(&signed, &sig)
        .map_err(|_e| "identity signature verification failed".to_owned())
}

/// # Errors
///
/// TCP 绑定或数据库错误时返回。
pub async fn run_manager(port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("[Manager] 管理进程启动，端口 {port}");
    let tls_identity = Arc::new(load_relay_tls_identity()?);
    eprintln!(
        "[Manager] TLS fingerprint {}",
        crate::network::tls::format_fingerprint_hex(&tls_identity.fingerprint())
    );

    let db = Arc::new(RelayDb::open("relay-manager-data/fjall_db")?);

    let rooms: Arc<Mutex<HashMap<[u8; 32], RoomInfo>>> = Arc::new(Mutex::new(HashMap::new()));
    // 创建操作可串行等待子进程 ready，但房间查询仅依赖 `rooms`，不会被该等待阻塞。
    let state = Arc::new(ManagerState {
        rooms: Arc::clone(&rooms),
        room_creations: Mutex::new(()),
    });
    let room_port_base = 10_000u16.saturating_add((port % 3000).saturating_mul(16));

    // 启动 CLI
    let cli_rooms = rooms.clone();
    let cli_db = Arc::clone(&db);
    tokio::spawn(async move {
        cli_loop(cli_rooms, &cli_db, port).await;
    });

    // 主循环
    loop {
        let (stream, addr) = listener.accept().await.map_err(|e| e.to_string())?;
        let dispatch_state = Arc::clone(&state);
        let dispatch_db = Arc::clone(&db);
        let tls_identity = Arc::clone(&tls_identity);
        tokio::spawn(async move {
            let stream = match accept_relay_tls(stream, &tls_identity).await {
                Ok(stream) => stream,
                Err(e) => {
                    eprintln!("[Manager] {addr} tls err: {e}");
                    return;
                }
            };
            if let Err(e) = dispatch_manager(
                stream,
                dispatch_state,
                &dispatch_db,
                room_port_base,
                tls_identity.fingerprint(),
            )
            .await
            {
                eprintln!("[Manager] {addr} err: {e}");
            }
        });
    }
}

async fn dispatch_manager(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
    state: Arc<ManagerState>,
    db: &RelayDb,
    room_port_base: u16,
    tls_fingerprint: [u8; 32],
) -> Result<(), String> {
    let tk = relay_ecd_h(&mut stream).await?;

    let full_frame = match transport::recv(&mut stream, &tk).await {
        Ok(b) if !b.is_empty() => b,
        _ => return Ok(()),
    };

    let cmd = *full_frame.first().ok_or("empty frame")?;
    let payload = full_frame.get(1..).unwrap_or(&[]);

    match cmd {
        CMD_ROOM_CREATE => {
            handle_create_room(
                &mut stream,
                &tk,
                payload,
                &state,
                db,
                room_port_base,
                tls_fingerprint,
            )
            .await?;
        }
        CMD_ROOM_JOIN => {
            handle_query_room(&mut stream, &tk, payload, &state.rooms, tls_fingerprint).await?;
        }
        _ => {
            transport::send(&mut stream, &tk, &[STATUS_ERR])
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// 处理创建房间请求（0x10）
/// 格式: [my_id:32][room_id:32][identity_pk:32][create_token:16][sig:64][config_len:2?][config:?]
async fn handle_create_room(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: &[u8; 32],
    payload: &[u8],
    state: &ManagerState,
    db: &RelayDb,
    room_port_base: u16,
    tls_fingerprint: [u8; 32],
) -> Result<(), String> {
    if payload.len() < 32 + 32 + 32 + 16 + 64 {
        transport::send(stream, tk, &[STATUS_ERR])
            .await
            .map_err(|e| e.to_string())?;
        return Err("create_room payload too short".into());
    }

    let my_id: [u8; 32] = (*payload.get(..32).ok_or("too short")?)
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let room_id: [u8; 32] = (*payload.get(32..64).ok_or("too short")?)
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let identity_pk: [u8; 32] = (*payload.get(64..96).ok_or("too short")?)
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let create_token: [u8; 16] = (*payload.get(96..112).ok_or("too short")?)
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let sig_bytes: [u8; 64] = (*payload.get(112..176).ok_or("too short")?)
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;

    let config_bytes = if payload.len() > 176 {
        let config_len_bytes = payload.get(176..178).ok_or("config too short")?;
        let config_len = usize::from(u16::from_le_bytes(
            config_len_bytes.try_into().unwrap_or([0, 0]),
        ));
        if config_len > 0 {
            payload
                .get(178..178_usize.saturating_add(config_len))
                .ok_or("config truncated")?
        } else {
            &[]
        }
    } else {
        &[]
    };

    if let Err(e) = verify_identity_signature(
        CMD_ROOM_CREATE,
        &my_id,
        &identity_pk,
        &sig_bytes,
        &[&my_id, &room_id, &identity_pk, &create_token, config_bytes],
    ) {
        transport::send(stream, tk, &[STATUS_ERR])
            .await
            .map_err(|e| e.to_string())?;
        return Err(e);
    }

    let token_key = format!("relay:create_token:{}", hex::encode(create_token));
    let room_config = if config_bytes.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_slice::<serde_json::Value>(config_bytes)
            .unwrap_or_else(|_| serde_json::json!({}))
    };
    let config_json = serde_json::json!({
        "room_config": room_config,
        "creator": hex::encode(my_id),
        "identity_pk": hex::encode(identity_pk),
    })
    .to_string();

    // 单独串行化创建流程，使 token 校验/消耗、room_id 与端口选择保持原子语义；
    // `rooms` 仅在检查和最终插入时短暂持有，绝不跨 spawn/ready await。
    let _creation_guard = state.room_creations.lock().await;
    let room_port = {
        let mut lock = state.rooms.lock().await;
        prune_exited_rooms(&mut lock);
        if lock.contains_key(&room_id) {
            drop(lock);
            transport::send(stream, tk, &[STATUS_ERR])
                .await
                .map_err(|e| e.to_string())?;
            return Err("room already exists".into());
        }
        let token_valid = match db.get(token_key.as_bytes()) {
            Ok(Some(v)) => v.len() == 1 && v.first().copied() == Some(0), // 0 = 未使用
            _ => false,
        };

        if !token_valid {
            drop(lock);
            transport::send(stream, tk, &[STATUS_ERR])
                .await
                .map_err(|e| e.to_string())?;
            return Err("invalid create token".into());
        }

        let room_port = (0..MAX_ROOM_PROCESSES)
            .filter_map(|offset| room_port_base.checked_add(offset))
            .find(|candidate| lock.values().all(|info| info.port != *candidate));
        let room_port = match room_port {
            Some(port) => port,
            None => {
                drop(lock);
                transport::send(stream, tk, &[STATUS_ERR])
                    .await
                    .map_err(|e| e.to_string())?;
                return Err("room port allocation exhausted".into());
            }
        };
        drop(lock);
        room_port
    };

    db.insert(token_key.as_bytes(), &[1u8])
        .map_err(|e| e.to_string())?;

    let authorization = RoomProcessAuthorization::new(room_id, my_id, identity_pk);
    let mut child = match spawn_room_process(room_port, &room_id, &config_json, &authorization) {
        Ok(child) => child,
        Err(e) => {
            let rollback = db.insert(token_key.as_bytes(), &[0u8]);
            transport::send(stream, tk, &[STATUS_ERR])
                .await
                .map_err(|send_err| send_err.to_string())?;
            return match rollback {
                Ok(()) => Err(e),
                Err(rollback_err) => Err(format!("{e}; token rollback failed: {rollback_err}")),
            };
        }
    };
    if let Err(e) = wait_for_room_ready(&mut child).await {
        let _ = child.kill();
        let _ = child.wait();
        let rollback = db.insert(token_key.as_bytes(), &[0u8]);
        transport::send(stream, tk, &[STATUS_ERR])
            .await
            .map_err(|send_err| send_err.to_string())?;
        return match rollback {
            Ok(()) => Err(e),
            Err(rollback_err) => Err(format!("{e}; token rollback failed: {rollback_err}")),
        };
    }
    {
        let mut lock = state.rooms.lock().await;
        lock.insert(
            room_id,
            RoomInfo {
                port: room_port,
                child,
            },
        );
    }

    // 仅在房间进程已加载授权、绑定端口并加载 TLS 身份后返回。
    let mut resp = vec![STATUS_OK];
    resp.extend_from_slice(&room_port.to_le_bytes());
    resp.extend_from_slice(&tls_fingerprint);
    transport::send(stream, tk, &resp)
        .await
        .map_err(|e| e.to_string())?;

    eprintln!(
        "[Manager] 房间创建成功 room_id={} port={}",
        hex::encode(room_id),
        room_port
    );
    Ok(())
}

/// 处理查询房间请求（0x11）
/// 格式: [my_id:32][room_id:32][identity_pk:32][invite_token:16][sig:64]
async fn handle_query_room(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: &[u8; 32],
    payload: &[u8],
    rooms: &Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>,
    tls_fingerprint: [u8; 32],
) -> Result<(), String> {
    if payload.len() < 32 + 32 + 32 + 16 + 64 {
        transport::send(stream, tk, &[STATUS_ERR])
            .await
            .map_err(|e| e.to_string())?;
        return Err("query_room too short".into());
    }

    let my_id: [u8; 32] = payload
        .get(..32)
        .ok_or("too short")?
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let room_id: [u8; 32] = payload
        .get(32..64)
        .ok_or("too short")?
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let identity_pk: [u8; 32] = payload
        .get(64..96)
        .ok_or("too short")?
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let invite_token: [u8; 16] = payload
        .get(96..112)
        .ok_or("too short")?
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let sig_bytes: [u8; 64] = payload
        .get(112..176)
        .ok_or("too short")?
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;

    if let Err(e) = verify_identity_signature(
        CMD_ROOM_JOIN,
        &my_id,
        &identity_pk,
        &sig_bytes,
        &[&my_id, &room_id, &identity_pk, &invite_token],
    ) {
        transport::send(stream, tk, &[STATUS_ERR])
            .await
            .map_err(|e| e.to_string())?;
        return Err(e);
    }
    // invite_token 由房间进程验证，管理进程只负责路由

    let port = {
        let mut lock = rooms.lock().await;
        prune_exited_rooms(&mut lock);
        lock.get(&room_id).map(|info| info.port)
    };
    match port {
        Some(port) => {
            let mut resp = vec![STATUS_OK];
            resp.extend_from_slice(&port.to_le_bytes());
            resp.extend_from_slice(&tls_fingerprint);
            transport::send(stream, tk, &resp)
                .await
                .map_err(|e| e.to_string())?;
        }
        None => {
            transport::send(stream, tk, &[STATUS_NOT_FOUND])
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn room_process_exe() -> Result<std::path::PathBuf, String> {
    if let Ok(path) = std::env::var("NYARL_ROOM_PROCESS_EXE") {
        let path = std::path::PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
    }

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if let Some(candidate) = test_binary_sibling(&exe) {
        return Ok(candidate);
    }
    Ok(exe)
}

fn test_binary_sibling(current_exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let file_name = current_exe.file_name()?.to_string_lossy().to_lowercase();
    if !file_name.starts_with("nyarl-") {
        return None;
    }
    let deps_dir = current_exe.parent()?;
    if deps_dir.file_name()? != "deps" {
        return None;
    }
    let profile_dir = deps_dir.parent()?;
    let exe_name = if cfg!(windows) { "nyarl.exe" } else { "nyarl" };
    let candidate = profile_dir.join(exe_name);
    candidate.is_file().then_some(candidate)
}

/// spawn 房间子进程，通过仅传给直接子进程的环境块传递启动授权，stdout 仅承载 ready 信号。
fn spawn_room_process(
    port: u16,
    room_id: &[u8; 32],
    config_json: &str,
    authorization: &RoomProcessAuthorization,
) -> Result<std::process::Child, String> {
    let exe = room_process_exe()?;
    let rid_hex = hex::encode(room_id);
    let auth_json = authorization
        .encode()
        .map_err(|e| format!("encode room authorization: {e}"))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["--room-process", &port.to_string(), &rid_hex, config_json])
        .env("NYARL_ROOM_PROCESS_AUTH", auth_json)
        .stdout(Stdio::piped());
    cmd.spawn().map_err(|e| format!("spawn room: {e}"))
}

async fn wait_for_room_ready(child: &mut std::process::Child) -> Result<(), String> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "room ready pipe unavailable".to_owned())?;
    let ready = tokio::task::spawn_blocking(move || {
        let mut line = String::new();
        let mut reader = std::io::BufReader::new(stdout);
        reader
            .read_line(&mut line)
            .map_err(|e| format!("read room ready signal: {e}"))?;
        Ok::<String, String>(line)
    });

    match tokio::time::timeout(ROOM_READY_TIMEOUT, ready).await {
        Ok(Ok(Ok(line))) if line.trim() == ROOM_PROCESS_READY_LINE => match child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(format!("room process exited after ready: {status}")),
            Err(e) => Err(format!("room process status after ready: {e}")),
        },
        Ok(Ok(Ok(line))) => Err(format!("invalid room ready signal: {}", line.trim())),
        Ok(Ok(Err(e))) => Err(e),
        Ok(Err(e)) => Err(format!("room ready task failed: {e}")),
        Err(_) => Err("room process ready timeout".into()),
    }
}

// ── CLI ──

async fn cli_loop(rooms: Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>, db: &RelayDb, port: u16) {
    let tls_fingerprint = load_relay_tls_identity()
        .map(|identity| identity.fingerprint())
        .unwrap_or([0u8; 32]);
    let mut stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let mut buf = String::new();
    loop {
        buf.clear();
        match stdin.read_line(&mut buf).await {
            Ok(0) => break,
            Ok(_) => {
                let line = buf.trim().to_lowercase();
                match line.as_str() {
                    "rooms" | "r" => {
                        let mut lock = rooms.lock().await;
                        prune_exited_rooms(&mut lock);
                        if lock.is_empty() {
                            println!("[CLI] 没有活跃房间");
                        } else {
                            println!("[CLI] 活跃房间 ({}):", lock.len());
                            for (rid, info) in lock.iter() {
                                println!(
                                    "  {} port={} pid={}",
                                    hex::encode(rid),
                                    info.port,
                                    info.child.id()
                                );
                            }
                        }
                    }
                    "tokens" | "t" => {
                        // 显示剩余创建码
                        let items = db.scan_prefix(b"relay:create_token:").unwrap_or_default();
                        let mut count = 0u32;
                        for (_, v) in &items {
                            if v.len() == 1 && v.first().copied() == Some(0) {
                                count = count.saturating_add(1);
                            }
                        }
                        println!("[CLI] 剩余创建码: {count}");
                    }
                    cmd if cmd.starts_with("gen ") => {
                        // gen 100 → 生成 100 个一次性创建码，并打印给管理员分发。
                        let n: u32 = cmd[4..].trim().parse().unwrap_or(0);
                        if n > 0 && n <= 10000 {
                            let mut generated = Vec::with_capacity(usize::try_from(n).unwrap_or(0));
                            for _ in 0..n {
                                let mut token = [0u8; 16];
                                rand::rng().fill_bytes(&mut token);
                                generated.push(hex::encode(token));
                                let key = format!("relay:create_token:{}", hex::encode(token));
                                _ = db.insert(key.as_bytes(), &[0u8]);
                            }
                            println!("[CLI] 已生成 {n} 个一次性创建码:");
                            for token_hex in &generated {
                                println!("  token={token_hex}");
                                let token: [u8; 16] = hex::decode(token_hex)
                                    .ok()
                                    .and_then(|v| v.try_into().ok())
                                    .unwrap_or([0u8; 16]);
                                println!(
                                    "  local_code={}",
                                    crate::format::format_room_create_code(
                                        "127.0.0.1",
                                        port,
                                        &tls_fingerprint,
                                        &token
                                    )
                                );
                            }
                            println!("[CLI] 外网使用时把 local_code 的 127.0.0.1 替换为服务器地址");
                        } else {
                            println!("[CLI] 用法: gen <1-10000>");
                        }
                    }
                    "help" | "h" => {
                        println!("[CLI] 命令:");
                        println!("  rooms, r     - 列出活跃房间");
                        println!("  tokens, t    - 查看剩余创建码");
                        println!("  gen <N>      - 生成并打印 N 个一次性创建码");
                        println!("  help, h      - 帮助");
                    }
                    "" => {}
                    _ => println!("[CLI] 未知命令: {line} (输入 help 查看帮助)"),
                }
            }
            Err(_) => break,
        }
    }
}

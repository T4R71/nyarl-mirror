//! 中继管理进程
//! 
//! 监听固定端口，负责：
//! - 创建码管理（生成/验证/配额）
//! - 房间创建 → spawn 子进程
//! - 房间查询 → 返回房间进程端口
//! - CLI 管理界面

use crate::network::relay::crypto::relay_ecd_h;
use crate::network::relay::protocol::*;
use crate::network::transport;
use rand::RngCore as _;
use sled::Db;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::AsyncBufReadExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

/// 房间信息（管理进程追踪）
struct RoomInfo {
    port: u16,
    child_pid: u32,
}

/// # Errors
///
/// TCP 绑定或数据库错误时返回。
pub async fn run_manager(port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(format!("0.0.0.0:{port}"))
        .await.map_err(|e| e.to_string())?;
    eprintln!("[Manager] 管理进程启动，端口 {port}");

    let db = sled::open("relay-manager-data").map_err(|e| e.to_string())?;
    
    let rooms: Arc<Mutex<HashMap<[u8; 32], RoomInfo>>> = Arc::new(Mutex::new(HashMap::new()));
    
    // 启动 CLI
    let cli_rooms = rooms.clone();
    let cli_db = db.clone();
    tokio::spawn(async move {
        cli_loop(cli_rooms, cli_db).await;
    });

    // 主循环
    loop {
        let (stream, addr) = listener.accept().await.map_err(|e| e.to_string())?;
        let r = rooms.clone();
        let d = db.clone();
        tokio::spawn(async move {
            if let Err(e) = dispatch_manager(stream, r, d).await {
                eprintln!("[Manager] {addr} err: {e}");
            }
        });
    }
}

async fn dispatch_manager(
    mut stream: TcpStream,
    rooms: Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>,
    db: Db,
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
            handle_create_room(&mut stream, &tk, payload, &rooms, &db).await?;
        }
        CMD_ROOM_JOIN => {
            handle_query_room(&mut stream, &tk, payload, &rooms).await?;
        }
        _ => {
            transport::send(&mut stream, &tk, &[STATUS_ERR]).await.map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// 处理创建房间请求（0x10）
/// 格式: [my_id:32][room_id:32][identity_pk:32][create_token:16]
async fn handle_create_room(
    stream: &mut TcpStream,
    tk: &[u8; 32],
    payload: &[u8],
    rooms: &Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>,
    db: &Db,
) -> Result<(), String> {
    if payload.len() < 32 + 32 + 32 + 16 {
        transport::send(stream, tk, &[STATUS_ERR]).await.map_err(|e| e.to_string())?;
        return Err("create_room payload too short".into());
    }

    let _my_id: [u8; 32] = (*payload.get(..32).ok_or("too short")?).try_into().map_err(|_e| "parse error".to_owned())?;
    let room_id: [u8; 32] = (*payload.get(32..64).ok_or("too short")?).try_into().map_err(|_e| "parse error".to_owned())?;
    let _identity_pk: [u8; 32] = (*payload.get(64..96).ok_or("too short")?).try_into().map_err(|_e| "parse error".to_owned())?;
    let create_token: [u8; 16] = (*payload.get(96..112).ok_or("too short")?).try_into().map_err(|_e| "parse error".to_owned())?;

    // 验证创建码
    let token_key = format!("relay:create_token:{}", hex::encode(create_token));
    let token_valid = match db.get(token_key.as_bytes()) {
        Ok(Some(v)) => v.len() == 1 && v.first().copied() == Some(0), // 0 = 未使用
        _ => false,
    };

    if !token_valid {
        transport::send(stream, tk, &[STATUS_ERR]).await.map_err(|e| e.to_string())?;
        return Err("invalid create token".into());
    }

    // 标记创建码已使用
    _ = db.insert(token_key.as_bytes(), &[1u8]);
    _ = db.flush();

    // 分配端口（从 9001 开始递增）
    let room_port = {
        let lock = rooms.lock().await;
        9001_u16.saturating_add(u16::try_from(lock.len()).unwrap_or(u16::MAX))
    };

    // 解析 config_json（可选）
    let config_json = if payload.len() > 112 {
        let config_bytes = payload.get(112..114).ok_or("config too short")?;
        let config_len = usize::from(u16::from_le_bytes(config_bytes.try_into().unwrap_or([0, 0])));
        if config_len > 0 {
            String::from_utf8_lossy(payload.get(114..114_usize.saturating_add(config_len)).ok_or("config truncated")?).to_string()
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    // spawn 房间子进程
    let child = spawn_room_process(room_port, &room_id, &config_json)?;

    let mut lock = rooms.lock().await;
    lock.insert(room_id, RoomInfo {
        port: room_port,
        child_pid: child.id(),
    });
    drop(lock);

    // 返回房间端口
    let mut resp = vec![STATUS_OK];
    resp.extend_from_slice(&room_port.to_le_bytes());
    transport::send(stream, tk, &resp).await.map_err(|e| e.to_string())?;

    eprintln!("[Manager] 房间创建成功 room_id={} port={}", hex::encode(room_id), room_port);
    Ok(())
}

/// 处理查询房间请求（0x11）
/// 格式: [my_id:32][room_id:32][identity_pk:32][invite_token:16]
async fn handle_query_room(
    stream: &mut TcpStream,
    tk: &[u8; 32],
    payload: &[u8],
    rooms: &Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>,
) -> Result<(), String> {
    if payload.len() < 32 + 32 + 32 + 16 {
        transport::send(stream, tk, &[STATUS_ERR]).await.map_err(|e| e.to_string())?;
        return Err("query_room too short".into());
    }

    let room_id: [u8; 32] = payload.get(32..64).ok_or("too short")?.try_into().map_err(|_e| "parse error".to_owned())?;
    // invite_token 由房间进程验证，管理进程只负责路由

    let port = {
        let lock = rooms.lock().await;
        lock.get(&room_id).map(|info| info.port)
    };
    match port {
        Some(port) => {
            let mut resp = vec![STATUS_OK];
            resp.extend_from_slice(&port.to_le_bytes());
            transport::send(stream, tk, &resp).await.map_err(|e| e.to_string())?;
        }
        None => {
            transport::send(stream, tk, &[STATUS_NOT_FOUND]).await.map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// spawn 房间子进程
#[cfg(windows)]
fn spawn_room_process(port: u16, room_id: &[u8; 32], config_json: &str) -> Result<std::process::Child, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let rid_hex = hex::encode(room_id);
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["--room-process", &port.to_string(), &rid_hex, config_json]);
    cmd.spawn().map_err(|e| format!("spawn room: {e}"))
}

#[cfg(not(windows))]
fn spawn_room_process(port: u16, room_id: &[u8; 32], config_json: &str) -> Result<std::process::Child, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let rid_hex = hex::encode(room_id);
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["--room-process", &port.to_string(), &rid_hex, config_json]);
    cmd.spawn().map_err(|e| format!("spawn room: {e}"))
}

// ── CLI ──

async fn cli_loop(rooms: Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>, db: Db) {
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
                        let lock = rooms.lock().await;
                        if lock.is_empty() {
                            println!("[CLI] 没有活跃房间");
                        } else {
                            println!("[CLI] 活跃房间 ({}):", lock.len());
                            for (rid, info) in lock.iter() {
                                println!("  {} port={} pid={}", hex::encode(rid), info.port, info.child_pid);
                            }
                        }
                    }
                    "tokens" | "t" => {
                        // 显示剩余创建码
                        let mut count = 0u32;
                        for (_, v) in db.scan_prefix(b"relay:create_token:").flatten() {
                            if v.len() == 1 && v.first().copied() == Some(0) {
                                count = count.saturating_add(1);
                            }
                        }
                        println!("[CLI] 剩余创建码: {count}");
                    }
                    cmd if cmd.starts_with("gen ") => {
                        // gen 100 → 生成 100 个创建码
                        let n: u32 = cmd[4..].trim().parse().unwrap_or(0);
                        if n > 0 && n <= 10000 {
                            for _ in 0..n {
                                let mut token = [0u8; 16];
                                rand::rng().fill_bytes(&mut token);
                                let key = format!("relay:create_token:{}", hex::encode(token));
                                _ = db.insert(key.as_bytes(), &[0u8]);
                            }
                            _ = db.flush();
                            println!("[CLI] 已生成 {n} 个创建码");
                        } else {
                            println!("[CLI] 用法: gen <1-10000>");
                        }
                    }
                    "help" | "h" => {
                        println!("[CLI] 命令:");
                        println!("  rooms, r     - 列出活跃房间");
                        println!("  tokens, t    - 查看剩余创建码");
                        println!("  gen <N>      - 生成 N 个创建码");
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

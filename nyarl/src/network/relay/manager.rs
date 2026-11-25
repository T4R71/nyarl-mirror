//! 中继管理进程
//!
//! 监听固定端口，负责：
//! - 创建码管理（生成/验证/配额）
//! - 房间创建 → spawn 子进程
//! - 房间查询 → 返回房间进程端口
//! - CLI 管理界面

use crate::network::relay::crypto::{
    derive_relay_key, prepare_relay_signing_key_path, relay_auth_handshake, relay_decrypt,
    relay_encrypt, HandshakeRole, RelayChannel, RelayDb, RelaySigningIdentity,
};
use crate::network::relay::paths::{
    prepare_manager_db_dir, prepare_relay_next_tls_fingerprint_path,
};
use crate::network::relay::protocol::*;
use crate::network::relay::room::{RoomProcessAuthorization, ROOM_PROCESS_READY_LINE};
use crate::network::relay::{accept_relay_tls, load_relay_tls_identity};
use crate::room_protocol::{
    DevelopmentCreateCapabilityRecord, DevelopmentRoomCreateCapability,
    SignedDevelopmentRoomGenesis, DEVELOPMENT_CREATE_CAPABILITY_TTL_MS,
};
use crate::store::config::TransportPolicy;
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
use tokio::sync::{Mutex, Semaphore};

const ROOM_READY_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MANAGER_CONNECTIONS: usize = 128;
const MAX_ROOM_PROCESSES: u16 = 16;
const MANAGER_ROOMS_KEY: &[u8] = b"relay:manager_rooms:v1";

#[derive(Clone, serde::Deserialize, serde::Serialize)]
struct PersistedRoomRecord {
    room_id: [u8; 32],
    creator: [u8; 32],
    identity_pk: [u8; 32],
    genesis: Vec<u8>,
    config_json: String,
}

/// 房间信息（管理进程追踪）
struct RoomInfo {
    port: u16,
    genesis_hash: [u8; 32],
    child: Child,
}

struct ManagerState {
    rooms: Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>,
    room_creations: Mutex<()>,
}

fn manager_records_key() -> Result<[u8; 32], String> {
    let relay_key = derive_relay_key()?;
    let mut key = [0u8; 32];
    crate::crypto::kdf::hkdf_expand_into(
        &relay_key,
        b"nyarl-relay-manager-room-records-v1",
        &mut key,
    )
    .map_err(|e| format!("derive manager records key: {e}"))?;
    Ok(key)
}

fn load_persisted_room_records(db: &RelayDb) -> Result<Vec<PersistedRoomRecord>, String> {
    let Some(ciphertext) = db.get(MANAGER_ROOMS_KEY)? else {
        return Ok(Vec::new());
    };
    let key = manager_records_key()?;
    let plaintext = relay_decrypt(&key, &ciphertext)
        .ok_or_else(|| "decrypt manager room records failed".to_owned())?;
    let records: Vec<PersistedRoomRecord> = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("parse manager room records: {e}"))?;
    for record in &records {
        let genesis = SignedDevelopmentRoomGenesis::decode(&record.genesis)
            .map_err(|error| format!("invalid persisted genesis: {error}"))?;
        if genesis.core.room_id != record.room_id {
            return Err("persisted manager room genesis has a mismatched room id".into());
        }
    }
    Ok(records)
}

fn save_persisted_room_records(
    db: &RelayDb,
    records: &[PersistedRoomRecord],
) -> Result<(), String> {
    let key = manager_records_key()?;
    let plaintext =
        serde_json::to_vec(records).map_err(|e| format!("encode manager room records: {e}"))?;
    db.insert(MANAGER_ROOMS_KEY, &relay_encrypt(&key, &plaintext))
}

fn upsert_persisted_room_record(db: &RelayDb, record: PersistedRoomRecord) -> Result<(), String> {
    let mut records = load_persisted_room_records(db)?;
    records.retain(|existing| existing.room_id != record.room_id);
    records.push(record);
    save_persisted_room_records(db, &records)
}

fn remove_persisted_room_record(db: &RelayDb, room_id: &[u8; 32]) -> Result<(), String> {
    let mut records = load_persisted_room_records(db)?;
    records.retain(|existing| &existing.room_id != room_id);
    save_persisted_room_records(db, &records)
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
    // 与 TLS 身份同目录；内层握手的长期密钥，公钥写进 genesis 与邀请码。
    // 路径跟着数据根走，旧位置（进程当前目录）的密钥在这里就位（幂等）。
    let signing_identity = Arc::new(RelaySigningIdentity::load_or_generate(
        prepare_relay_signing_key_path()?,
    )?);
    eprintln!(
        "[Manager] relay signing public key {}",
        hex::encode(signing_identity.public_key())
    );
    // 「下一张证书指纹」也在数据根下；旧位置的文件在这里就位（幂等，不生成新文件）。
    prepare_relay_next_tls_fingerprint_path()?;

    // manager 数据库目录同样拼在数据根下；旧位置的目录在这里就位（幂等）。
    let db_dir = prepare_manager_db_dir()?;
    let db = Arc::new(RelayDb::open(&db_dir)?);
    // 信箱配额计数从磁盘重建：重启后不依赖任何内存态，也不新增持久化结构。
    // 扫描失败就不开门：带着零计数接受投递等于把 2 GiB 上限当摆设。
    let mailbox_usage = Arc::new(crate::network::relay::mailbox::MailboxUsage::rebuild(&db)?);

    let rooms: Arc<Mutex<HashMap<[u8; 32], RoomInfo>>> = Arc::new(Mutex::new(HashMap::new()));
    // 创建操作可串行等待子进程 ready，但房间查询仅依赖 `rooms`，不会被该等待阻塞。
    let state = Arc::new(ManagerState {
        rooms: Arc::clone(&rooms),
        room_creations: Mutex::new(()),
    });
    let connection_limiter = Arc::new(Semaphore::new(MAX_MANAGER_CONNECTIONS));
    let room_port_base = 10_000u16.saturating_add((port % 3000).saturating_mul(16));

    restore_persisted_rooms(&state, &db, room_port_base).await;

    // 启动 CLI
    let cli_rooms = rooms.clone();
    let cli_db = Arc::clone(&db);
    let cli_signing = Arc::clone(&signing_identity);
    tokio::spawn(async move {
        cli_loop(cli_rooms, &cli_db, port, &cli_signing).await;
    });

    // 信箱过期清理：按中继自身时钟的 1 小时桶整批删除，不逐条记时间。
    let purge_db = Arc::clone(&db);
    let purge_usage = Arc::clone(&mailbox_usage);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            let now_ms = match crate::room_protocol::unix_time_ms() {
                Ok(now) => now,
                Err(_) => continue,
            };
            let bucket = crate::network::mailbox::hour_bucket(now_ms);
            match crate::network::relay::mailbox::purge_expired(&purge_db, &purge_usage, bucket) {
                Ok(0) => {}
                Ok(removed) => eprintln!("[Manager] 已清理过期信箱条目 {removed} 条"),
                Err(e) => eprintln!("[Manager] 信箱清理失败: {e}"),
            }
        }
    });

    // 主循环
    loop {
        let (stream, addr) = listener.accept().await.map_err(|e| e.to_string())?;
        let permit = match Arc::clone(&connection_limiter).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                eprintln!("[Manager] connection limit reached; rejecting {addr}");
                drop(stream);
                continue;
            }
        };
        let dispatch_state = Arc::clone(&state);
        let dispatch_db = Arc::clone(&db);
        let dispatch_usage = Arc::clone(&mailbox_usage);
        let tls_identity = Arc::clone(&tls_identity);
        let dispatch_signing = Arc::clone(&signing_identity);
        tokio::spawn(async move {
            let _permit = permit;
            let stream = match tokio::time::timeout(
                CONNECTION_HANDSHAKE_TIMEOUT,
                accept_relay_tls(stream, &tls_identity),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    eprintln!("[Manager] {addr} tls err: {e}");
                    return;
                }
                Err(_) => {
                    eprintln!("[Manager] {addr} tls timeout");
                    return;
                }
            };
            // 连接意图：信箱连接握手前先发一个意图字节，其余连接读到首字节后原样回放。
            let stream = match crate::network::relay::mailbox::read_channel_selector(stream).await {
                Ok((is_mailbox, stream)) => {
                    if is_mailbox {
                        if let Err(e) = crate::network::relay::mailbox::serve_mailbox_connection(
                            stream,
                            &dispatch_db,
                            &dispatch_usage,
                            &dispatch_signing,
                        )
                        .await
                        {
                            // 信箱路径不记来源地址、不写访问日志：只留不绑定连接的错误摘要
                            eprintln!("[Manager] mailbox connection closed: {e}");
                        }
                        return;
                    }
                    stream
                }
                Err(e) => {
                    eprintln!("[Manager] {addr} {e}");
                    return;
                }
            };
            if let Err(e) = dispatch_manager(
                stream,
                dispatch_state,
                &dispatch_db,
                &dispatch_usage,
                room_port_base,
                port,
                tls_identity.fingerprint(),
                &dispatch_signing,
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
    mailbox_usage: &crate::network::relay::mailbox::MailboxUsage,
    room_port_base: u16,
    manager_port: u16,
    tls_fingerprint: [u8; 32],
    signing: &RelaySigningIdentity,
) -> Result<(), String> {
    let handshake = tokio::time::timeout(
        CONNECTION_HANDSHAKE_TIMEOUT,
        relay_auth_handshake(
            &mut stream,
            HandshakeRole::Server {
                identity: signing,
                channel: RelayChannel::Manager,
            },
        ),
    )
    .await
    .map_err(|_| "manager handshake timeout".to_owned())??;
    let tk = transport::Channel::server(&handshake.transport_key);

    let full_frame =
        match tokio::time::timeout(FIRST_FRAME_TIMEOUT, transport::recv(&mut stream, &tk)).await {
            Ok(Ok(b)) if !b.is_empty() => b,
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("manager first frame timeout".into()),
        };

    let cmd = *full_frame.first().ok_or("empty frame")?;
    let payload = full_frame.get(1..).unwrap_or(&[]);
    // 命令里声称的 peer_id / identity_pk 必须等于握手验证过的客户端静态公钥。
    bind_authenticated_peer(cmd, payload, &handshake.peer_signing_key)?;

    match cmd {
        CMD_ROOM_CREATE => {
            handle_create_room(
                &mut stream,
                &tk,
                payload,
                &state,
                db,
                room_port_base,
                manager_port,
                tls_fingerprint,
                signing,
            )
            .await?;
        }
        CMD_ROOM_JOIN => {
            handle_query_room(
                &mut stream,
                &tk,
                payload,
                &state.rooms,
                tls_fingerprint,
                signing,
            )
            .await?;
        }
        // 信箱命令：只存字节，不写访日志、不记来源地址
        CMD_MAILBOX_PUT | CMD_MAILBOX_FETCH | CMD_MAILBOX_ACK => {
            crate::network::relay::mailbox::serve_mailbox_commands(
                stream,
                tk,
                full_frame,
                &handshake.peer_signing_key,
                db,
                mailbox_usage,
            )
            .await
            .map_err(|_| "mailbox command rejected".to_owned())?;
            return Ok(());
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
/// 格式由 `parse_room_create_wire` 严格解析；旧格式不再接受。
async fn handle_create_room(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: &transport::Channel,
    payload: &[u8],
    state: &ManagerState,
    db: &RelayDb,
    room_port_base: u16,
    manager_port: u16,
    tls_fingerprint: [u8; 32],
    signing: &RelaySigningIdentity,
) -> Result<(), String> {
    let request = parse_room_create_wire(payload)?;
    let my_id = request.peer_id;
    let room_id = request.room_id;
    let identity_pk = request.identity_pk;
    let create_token = request.create_token;
    let config_bytes = request.config;
    let capability = DevelopmentRoomCreateCapability::decode(request.capability)?;
    let genesis = SignedDevelopmentRoomGenesis::decode(request.genesis)?;
    let now_ms = crate::room_protocol::unix_time_ms()?;
    capability.validate_at(now_ms)?;
    if capability.token != create_token
        || capability.relay_port != manager_port
        || !capability.relay_tls_fingerprints.matches(&tls_fingerprint)
        || genesis.core.room_id != room_id
        || genesis.core.relay_tls_fingerprints != capability.relay_tls_fingerprints
        || genesis.core.transport_policy != capability.transport_policy
        // 能力与 genesis 必须指名本中继的长期签名公钥。
        || capability.relay_signing_public_key != signing.public_key()
        || genesis.core.relay_signing_public_key != capability.relay_signing_public_key
    {
        transport::send(stream, tk, &[STATUS_ERR])
            .await
            .map_err(|error| error.to_string())?;
        return Err("room creation capability or genesis binding mismatch".into());
    }

    if let Err(e) = verify_identity_signature(
        CMD_ROOM_CREATE,
        &my_id,
        &identity_pk,
        &request.signature,
        &[
            &my_id,
            &room_id,
            &identity_pk,
            &create_token,
            request.capability,
            request.genesis,
            config_bytes,
        ],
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
        "genesis": hex::encode(genesis.encode()),
    })
    .to_string();

    // 单独串行化创建流程，使 token 校验/消耗、room_id 与端口选择保持原子语义；
    // `rooms` 仅在检查和最终插入时短暂持有，绝不跨 spawn/ready await。
    let _creation_guard = state.room_creations.lock().await;
    let now_ms = crate::room_protocol::unix_time_ms()?;
    let mut capability_record = db
        .get(token_key.as_bytes())?
        .ok_or_else(|| "invalid create token".to_owned())
        .and_then(|encoded| DevelopmentCreateCapabilityRecord::decode(&encoded))?;
    capability_record.validate_for_creation(&capability, now_ms)?;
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

    capability_record.consumed = true;
    db.insert(token_key.as_bytes(), &capability_record.encode()?)?;

    let persisted_record = PersistedRoomRecord {
        room_id,
        creator: my_id,
        identity_pk,
        genesis: genesis.encode(),
        config_json: config_json.clone(),
    };
    if let Err(e) = upsert_persisted_room_record(db, persisted_record) {
        capability_record.consumed = false;
        let _ = capability_record
            .encode()
            .and_then(|encoded| db.insert(token_key.as_bytes(), &encoded));
        transport::send(stream, tk, &[STATUS_ERR])
            .await
            .map_err(|send_err| send_err.to_string())?;
        return Err(e);
    }

    let authorization =
        RoomProcessAuthorization::new(room_id, my_id, identity_pk, genesis.clone());
    let mut child = match spawn_room_process(room_port, &room_id, &config_json, &authorization) {
        Ok(child) => child,
        Err(e) => {
            let record_rollback = remove_persisted_room_record(db, &room_id);
            capability_record.consumed = false;
            let rollback = capability_record
                .encode()
                .and_then(|encoded| db.insert(token_key.as_bytes(), &encoded));
            transport::send(stream, tk, &[STATUS_ERR])
                .await
                .map_err(|send_err| send_err.to_string())?;
            return match (rollback, record_rollback) {
                (Ok(()), Ok(())) => Err(e),
                (token_result, record_result) => Err(format!(
                    "{e}; rollback failures: token={token_result:?}, record={record_result:?}"
                )),
            };
        }
    };
    if let Err(e) = wait_for_room_ready(&mut child).await {
        let _ = child.kill();
        let _ = child.wait();
        let record_rollback = remove_persisted_room_record(db, &room_id);
        capability_record.consumed = false;
        let rollback = capability_record
            .encode()
            .and_then(|encoded| db.insert(token_key.as_bytes(), &encoded));
        transport::send(stream, tk, &[STATUS_ERR])
            .await
            .map_err(|send_err| send_err.to_string())?;
        return match (rollback, record_rollback) {
            (Ok(()), Ok(())) => Err(e),
            (token_result, record_result) => Err(format!(
                "{e}; rollback failures: token={token_result:?}, record={record_result:?}"
            )),
        };
    }
    {
        let mut lock = state.rooms.lock().await;
        lock.insert(
            room_id,
            RoomInfo {
                port: room_port,
                genesis_hash: genesis.hash(),
                child,
            },
        );
    }

    // 仅在房间进程已加载授权、绑定端口并加载 TLS 身份后返回。
    let mut resp = vec![STATUS_OK];
    resp.extend_from_slice(&room_port.to_le_bytes());
    resp.extend_from_slice(&tls_fingerprint);
    resp.extend_from_slice(&crate::network::relay::crypto::tls_next_fingerprint_announcement_from_file(signing, &room_id)?);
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
/// 格式由 `parse_room_join_wire` 严格解析；旧格式不再接受。
async fn handle_query_room(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: &transport::Channel,
    payload: &[u8],
    rooms: &Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>,
    tls_fingerprint: [u8; 32],
    signing: &RelaySigningIdentity,
) -> Result<(), String> {
    let request = parse_room_join_wire(payload)?;
    let my_id = request.peer_id;
    let room_id = request.room_id;
    let identity_pk = request.identity_pk;
    let invite_token = request.invite_token;

    if let Err(e) = verify_identity_signature(
        CMD_ROOM_JOIN,
        &my_id,
        &identity_pk,
        &request.signature,
        &[
            &my_id,
            &room_id,
            &identity_pk,
            &invite_token,
            &request.genesis_hash,
        ],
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
        lock.get(&room_id).and_then(|info| {
            (info.genesis_hash == request.genesis_hash).then_some(info.port)
        })
    };
    match port {
        Some(port) => {
            let mut resp = vec![STATUS_OK];
            resp.extend_from_slice(&port.to_le_bytes());
            resp.extend_from_slice(&tls_fingerprint);
            resp.extend_from_slice(&crate::network::relay::crypto::tls_next_fingerprint_announcement_from_file(signing, &room_id)?);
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
    let exe_name = if cfg!(windows) {
        "nyarl-relay.exe"
    } else {
        "nyarl-relay"
    };
    let candidate = profile_dir.join(exe_name);
    candidate.is_file().then_some(candidate)
}

async fn restore_persisted_rooms(state: &ManagerState, db: &RelayDb, room_port_base: u16) {
    let records = match load_persisted_room_records(db) {
        Ok(records) => records,
        Err(e) => {
            eprintln!("[Manager] 无法加载持久化房间记录: {e}");
            return;
        }
    };

    for (index, record) in records
        .into_iter()
        .take(usize::from(MAX_ROOM_PROCESSES))
        .enumerate()
    {
        let Ok(offset) = u16::try_from(index) else {
            break;
        };
        let Some(room_port) = room_port_base.checked_add(offset) else {
            break;
        };
        let genesis = match SignedDevelopmentRoomGenesis::decode(&record.genesis) {
            Ok(genesis) => genesis,
            Err(error) => {
                eprintln!("[Manager] 拒绝恢复缺失或无效 Genesis 的房间: {error}");
                continue;
            }
        };
        let authorization = RoomProcessAuthorization::new(
            record.room_id,
            record.creator,
            record.identity_pk,
            genesis.clone(),
        );
        let mut child = match spawn_room_process(
            room_port,
            &record.room_id,
            &record.config_json,
            &authorization,
        ) {
            Ok(child) => child,
            Err(e) => {
                eprintln!(
                    "[Manager] 恢复房间 {} 失败: {e}",
                    hex::encode(record.room_id)
                );
                continue;
            }
        };
        if let Err(e) = wait_for_room_ready(&mut child).await {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!(
                "[Manager] 恢复房间 {} 未就绪: {e}",
                hex::encode(record.room_id)
            );
            continue;
        }
        state.rooms.lock().await.insert(
            record.room_id,
            RoomInfo {
                port: room_port,
                genesis_hash: genesis.hash(),
                child,
            },
        );
        eprintln!(
            "[Manager] 已恢复房间 {} port={room_port}",
            hex::encode(record.room_id)
        );
    }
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
    // 房间子进程必须用同一个数据根：它只读 manager 生成的长期签名密钥。
    // 路径直达（不靠环境继承），两边就不会因 CWD 不同而错开。
    let data_root = crate::brand::data_root();
    cmd.args([
        "--data-root",
        &data_root.display().to_string(),
        "--room-process",
        &port.to_string(),
        &rid_hex,
        config_json,
    ])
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

async fn cli_loop(
    rooms: Arc<Mutex<HashMap<[u8; 32], RoomInfo>>>,
    db: &RelayDb,
    port: u16,
    signing: &RelaySigningIdentity,
) {
    let tls_fingerprint = match load_relay_tls_identity() {
        Ok(identity) => identity.fingerprint(),
        Err(error) => {
            eprintln!("[CLI] cannot load relay TLS identity: {error}");
            return;
        }
    };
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
                            if DevelopmentCreateCapabilityRecord::decode(v)
                                .is_ok_and(|record| !record.consumed)
                            {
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
                                while token.iter().all(|byte| *byte == 0) {
                                    rand::rng().fill_bytes(&mut token);
                                }
                                let issued_at_ms = match crate::room_protocol::unix_time_ms() {
                                    Ok(now) => now,
                                    Err(error) => {
                                        eprintln!("[CLI] cannot issue room capability: {error}");
                                        break;
                                    }
                                };
                                let Some(expires_at_ms) = issued_at_ms
                                    .checked_add(DEVELOPMENT_CREATE_CAPABILITY_TTL_MS)
                                else {
                                    eprintln!("[CLI] room capability expiry overflow");
                                    break;
                                };
                                let capability = DevelopmentRoomCreateCapability {
                                    relay_host: "127.0.0.1".to_owned(),
                                    relay_port: port,
                                    relay_tls_fingerprints:
                                        crate::network::tls::FingerprintSet::single(tls_fingerprint),
                                    transport_policy: TransportPolicy::DirectLocalOnly,
                                    relay_signing_public_key: signing.public_key(),
                                    issued_at_ms,
                                    expires_at_ms,
                                    token,
                                };
                                let record = DevelopmentCreateCapabilityRecord {
                                    capability: capability.clone(),
                                    consumed: false,
                                };
                                let key = format!("relay:create_token:{}", hex::encode(token));
                                let encoded = match record.encode() {
                                    Ok(encoded) => encoded,
                                    Err(error) => {
                                        eprintln!("[CLI] cannot encode room capability: {error}");
                                        break;
                                    }
                                };
                                if let Err(error) = db.insert(key.as_bytes(), &encoded) {
                                    eprintln!("[CLI] cannot persist room capability: {error}");
                                    break;
                                }
                                let code = match crate::room_protocol::format_room_create_code_with_fingerprints(
                                    &capability.relay_host,
                                    capability.relay_port,
                                    &capability.relay_tls_fingerprints,
                                    &capability.relay_signing_public_key,
                                    capability.transport_policy,
                                    capability.issued_at_ms,
                                    &capability.token,
                                ) {
                                    Ok(code) => code,
                                    Err(error) => {
                                        eprintln!("[CLI] cannot format room capability: {error}");
                                        break;
                                    }
                                };
                                generated.push((hex::encode(token), code));
                            }
                            println!("[CLI] 已生成 {} 个一次性创建码:", generated.len());
                            for (token_hex, code) in &generated {
                                println!("  token={token_hex}");
                                println!("  local_code={code}");
                            }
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

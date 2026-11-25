//! 中继房间处理器 — 创建、加入、消息、密钥管理、配置、邀请

use crate::network::relay::crypto::RelayDb;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use std::collections::HashMap;
use std::io::Write as _;
use std::sync::Arc;
use subtle::ConstantTimeEq as _;
use tokio::sync::{mpsc, Semaphore};

use crate::network::relay::crypto::{
    room_history_replay, room_history_store, save_relay_rooms, RelayRoom, RoomConfig, RoomRegistry,
};
use crate::network::relay::paths::{
    prepare_files_dir, prepare_relay_next_tls_fingerprint_path, prepare_room_db_dir,
};
use crate::network::relay::protocol::*;
use crate::network::relay::{accept_relay_tls, load_relay_tls_identity};
use crate::network::transport;
use crate::room_protocol::SignedDevelopmentRoomGenesis;
use blake2::Digest as _;
use tokio::io::AsyncReadExt as _;

pub(crate) const ROOM_PROCESS_READY_LINE: &str = "NYARL_ROOM_TLS_READY_V1";
const CONNECTION_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const FIRST_FRAME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_ROOM_CONNECTIONS: usize = 256;

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct RoomProcessAuthorization {
    version: u8,
    room_id: String,
    creator: String,
    identity_pk: String,
    genesis: String,
    nonce: String,
    manager_pid: u32,
}

struct AuthorizedRoomIdentity {
    creator: [u8; 32],
    identity_pk: [u8; 32],
    genesis: SignedDevelopmentRoomGenesis,
}

impl RoomProcessAuthorization {
    pub(crate) fn new(
        room_id: [u8; 32],
        creator: [u8; 32],
        identity_pk: [u8; 32],
        genesis: SignedDevelopmentRoomGenesis,
    ) -> Self {
        let mut nonce = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut nonce);
        Self {
            version: 2,
            room_id: hex::encode(room_id),
            creator: hex::encode(creator),
            identity_pk: hex::encode(identity_pk),
            genesis: hex::encode(genesis.encode()),
            nonce: hex::encode(nonce),
            manager_pid: std::process::id(),
        }
    }

    pub(crate) fn encode(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| e.to_string())
    }

    fn validated_identity(
        &self,
        expected_room_id: &[u8; 32],
        require_manager_parent: bool,
    ) -> Result<AuthorizedRoomIdentity, String> {
        if self.version != 2 {
            return Err("unsupported room authorization version".into());
        }
        if require_manager_parent {
            validate_manager_parent(self.manager_pid)?;
        }
        let room_id = decode_hex_32(&self.room_id).ok_or("invalid authorized room_id")?;
        if !bool::from(room_id.ct_eq(expected_room_id)) {
            return Err("authorized room_id mismatch".into());
        }
        let creator = decode_hex_32(&self.creator).ok_or("invalid authorized creator")?;
        let identity_pk =
            decode_hex_32(&self.identity_pk).ok_or("invalid authorized identity pk")?;
        let nonce =
            hex::decode(&self.nonce).map_err(|_invalid_nonce_hex| "invalid authorization nonce")?;
        if nonce.len() != 32 || nonce.iter().all(|byte| *byte == 0) {
            return Err("invalid authorization nonce".into());
        }
        let computed = blake2::Blake2b512::digest(identity_pk);
        let computed_peer_id = computed.get(..32).ok_or("identity hash too short")?;
        if !bool::from(computed_peer_id.ct_eq(&creator)) {
            return Err("authorized identity hash mismatch".into());
        }
        let genesis_bytes = hex::decode(&self.genesis)
            .map_err(|_| "invalid authorized room genesis encoding".to_owned())?;
        let genesis = SignedDevelopmentRoomGenesis::decode(&genesis_bytes)?;
        if !bool::from(genesis.core.room_id.ct_eq(expected_room_id)) {
            return Err("authorized room genesis id mismatch".into());
        }
        Ok(AuthorizedRoomIdentity {
            creator,
            identity_pk,
            genesis,
        })
    }
}

#[cfg(windows)]
fn validate_manager_parent(expected_pid: u32) -> Result<(), String> {
    // 父进程判定走进程内快照 API：旧实现每次授权都起一个外部 shell 去查 WMI，
    // 那样会在进程创建与 WMI 查询里留下外部命令的痕迹。
    let actual_pid = parent_process_id(std::process::id())?;
    if actual_pid != expected_pid {
        return Err(format!(
            "room authorization parent mismatch: expected {expected_pid}, got {actual_pid}"
        ));
    }
    let current_exe = std::fs::canonicalize(
        std::env::current_exe().map_err(|e| format!("current executable: {e}"))?,
    )
    .map_err(|e| format!("canonicalize current executable: {e}"))?;
    let parent_exe = std::fs::canonicalize(process_image_path(expected_pid)?)
        .map_err(|e| format!("canonicalize manager executable: {e}"))?;
    if current_exe != parent_exe {
        return Err("room authorization manager executable mismatch".into());
    }
    Ok(())
}

/// 用 Toolhelp 快照读指定进程的父进程 PID：进程内查询，不创建进程。
#[cfg(windows)]
fn parent_process_id(pid: u32) -> Result<u32, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let snapshot: HANDLE = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot as isize == -1 {
        return Err("cannot snapshot the process list".into());
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>())
        .map_err(|_overflow| "process entry size overflow")?;
    let mut status = unsafe { Process32FirstW(snapshot, &mut entry) };
    let mut found = None;
    while status != 0 {
        if entry.th32ProcessID == pid {
            found = Some(entry.th32ParentProcessID);
            break;
        }
        status = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    unsafe { CloseHandle(snapshot) };
    found.ok_or_else(|| "room process is missing from the process list".to_owned())
}

/// 读指定进程的镜像路径：进程内查询，不创建进程。
#[cfg(windows)]
fn process_image_path(pid: u32) -> Result<std::ffi::OsString, String> {
    use std::os::windows::ffi::OsStringExt as _;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err("cannot open the manager process".into());
    }
    let mut buffer = vec![0u16; 32 * 1024];
    let mut len = u32::try_from(buffer.len()).map_err(|_overflow| "path buffer too large")?;
    let status = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut len)
    };
    unsafe { CloseHandle(handle) };
    if status == 0 {
        return Err("cannot read the manager executable path".into());
    }
    let len = usize::try_from(len).map_err(|_overflow| "path length overflow")?;
    buffer.truncate(len);
    Ok(std::ffi::OsString::from_wide(&buffer))
}

#[cfg(unix)]
fn validate_manager_parent(expected_pid: u32) -> Result<(), String> {
    let actual_pid = unsafe { libc::getppid() };
    let actual_pid = u32::try_from(actual_pid).map_err(|_| "invalid parent pid")?;
    if actual_pid != expected_pid {
        return Err("room authorization parent mismatch".into());
    }
    let current_exe = std::fs::canonicalize(
        std::env::current_exe().map_err(|e| format!("current executable: {e}"))?,
    )
    .map_err(|e| format!("canonicalize current executable: {e}"))?;
    let parent_exe = std::fs::canonicalize(format!("/proc/{expected_pid}/exe"))
        .map_err(|e| format!("manager executable: {e}"))?;
    if current_exe != parent_exe {
        return Err("room authorization manager executable mismatch".into());
    }
    Ok(())
}

fn read_room_process_authorization(
    expected_room_id: &[u8; 32],
) -> Result<AuthorizedRoomIdentity, String> {
    let encoded = std::env::var("NYARL_ROOM_PROCESS_AUTH")
        .map_err(|_missing_auth| "missing room authorization".to_owned())?;
    std::env::remove_var("NYARL_ROOM_PROCESS_AUTH");
    let authorization: RoomProcessAuthorization =
        serde_json::from_str(&encoded).map_err(|e| format!("parse room authorization: {e}"))?;
    authorization.validated_identity(expected_room_id, true)
}

async fn read_command_payload(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: &transport::Channel,
    initial_payload: &[u8],
) -> Result<Vec<u8>, String> {
    if initial_payload.is_empty() {
        // 首帧只发命令字节、不带 payload 的连接会落到这里。没有超时限制时，
        // 256 个这样的空连接就能占满房间连接配额，让房间对所有成员不可用。
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            transport::recv(stream, tk),
        )
        .await
        .map_err(|_| "room command payload timeout".to_owned())?
        .map_err(|e| e.to_string())
    } else {
        Ok(initial_payload.to_vec())
    }
}

pub(super) fn verify_member_signature(
    room: &RelayRoom,
    sender: &[u8; 32],
    cmd: u8,
    parts: &[&[u8]],
    sig_bytes: &[u8; 64],
) -> Result<(), String> {
    let (_, identity_pk) = room
        .members
        .get(sender)
        .ok_or_else(|| "sender not in room".to_owned())?;
    let peer_pk =
        VerifyingKey::from_bytes(identity_pk).map_err(|_e| "invalid identity pk".to_owned())?;
    let sig = Signature::from_slice(sig_bytes).map_err(|_e| "invalid signature".to_owned())?;
    let signed = signature_message(cmd, parts);
    peer_pk
        .verify(&signed, &sig)
        .map_err(|_e| "signature verification failed".to_owned())
}

#[derive(serde::Deserialize)]
struct RoomProcessInit {
    #[serde(default)]
    room_config: RoomConfig,
    #[serde(default)]
    creator: String,
    #[serde(default)]
    identity_pk: String,
    #[serde(default)]
    genesis: String,
}

fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(value).ok()?;
    bytes.try_into().ok()
}

type RoomInitResult = (
    RoomConfig,
    Option<([u8; 32], [u8; 32], SignedDevelopmentRoomGenesis)>,
);

fn parse_room_process_init(config_json: &str) -> RoomInitResult {
    if config_json.is_empty() {
        return (RoomConfig::default(), None);
    }

    if let Ok(init) = serde_json::from_str::<RoomProcessInit>(config_json) {
        if let (Some(creator), Some(identity_pk), Ok(genesis_bytes)) = (
            decode_hex_32(&init.creator),
            decode_hex_32(&init.identity_pk),
            hex::decode(&init.genesis),
        ) {
            if let Ok(genesis) = SignedDevelopmentRoomGenesis::decode(&genesis_bytes) {
                return (init.room_config, Some((creator, identity_pk, genesis)));
            }
        }
    }

    let config = serde_json::from_str::<RoomConfig>(config_json).unwrap_or_default();
    (config, None)
}

// ── 0x10 创建房间 ──
// (已迁移至 handle_room_create_with_payload)

// ── 0x10 with_payload 变体（dispatch 使用，避免重复 recv）──

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_room_create_with_payload(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
    tk: transport::Channel,
    payload: &[u8],
    rooms: RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
    signing: &crate::network::relay::RelaySigningIdentity,
) -> Result<(), String> {
    let request = parse_room_create_wire(payload)?;
    let creator = request.peer_id;
    let rid = request.room_id;
    let identity_pk = request.identity_pk;
    let create_token = request.create_token;
    let capability = crate::room_protocol::DevelopmentRoomCreateCapability::decode(
        request.capability,
    )?;
    let genesis = SignedDevelopmentRoomGenesis::decode(request.genesis)?;
    if capability.token != create_token
        || genesis.core.room_id != rid
        || genesis.core.relay_tls_fingerprints != capability.relay_tls_fingerprints
        || genesis.core.transport_policy != capability.transport_policy
    {
        return Err("room creation capability or genesis binding mismatch".into());
    }
    let computed_hash = blake2::Blake2b512::digest(identity_pk);
    if computed_hash.get(..32).ok_or("hash too short")? != creator.as_slice() {
        return Err("identity verification failed".into());
    }

    let config_bytes = request.config;

    let peer_pk =
        VerifyingKey::from_bytes(&identity_pk).map_err(|_e| "invalid identity pk".to_owned())?;
    let sig = Signature::from_slice(&request.signature)
        .map_err(|_e| "invalid signature".to_owned())?;
    let signed = signature_message(
        CMD_ROOM_CREATE,
        &[
            &creator,
            &rid,
            &identity_pk,
            &create_token,
            request.capability,
            request.genesis,
            config_bytes,
        ],
    );
    peer_pk
        .verify(&signed, &sig)
        .map_err(|_e| "identity signature verification failed".to_owned())?;

    // create_token 的权威校验和一次性消费仅发生在 manager。房间进程只接受
    // manager 通过继承管道注入且与 room_id/creator/identity_pk 绑定的启动授权。
    let authorized_identity = {
        let mut lock = rooms.lock().await;
        let room = lock
            .get_mut(&rid)
            .ok_or_else(|| "room not found".to_owned())?;
        if !room.creator_pending {
            return Err("creator authorization already consumed".into());
        }
        if room.genesis != genesis {
            return Err("room genesis does not match manager authorization".into());
        }
        let identity = room
            .members
            .get(&creator)
            .map(|(_, pk)| *pk)
            .ok_or_else(|| "creator not authorized by manager".to_owned())?;
        if !bool::from(identity.ct_eq(&identity_pk)) {
            return Err("creator authorization mismatch".into());
        }
        room.creator_pending = false;
        identity
    };
    if !bool::from(authorized_identity.ct_eq(&identity_pk)) {
        return Err("creator authorization mismatch".into());
    }

    // 解析可选的 config_json
    let config = if config_bytes.is_empty() {
        RoomConfig::default()
    } else {
        let config_str = String::from_utf8_lossy(config_bytes);
        serde_json::from_str::<RoomConfig>(&config_str).unwrap_or_default()
    };

    let (tx, rx) = mpsc::unbounded_channel();
    let mut m = HashMap::new();
    m.insert(creator, (tx, identity_pk));

    {
        let mut lock = rooms.lock().await;
        lock.insert(
            rid,
            RelayRoom {
                members: m,
                creator,
                creator_pending: false,
                config: config.clone(),
                file_count: 0,
                file_total_size: 0,
                invite_tokens: HashMap::new(),
                genesis,
            },
        );
        save_relay_rooms(db, rk, &lock)?;
    }

    let mut resp = vec![0x00u8];
    resp.extend_from_slice(&0u16.to_le_bytes());
    resp.extend_from_slice(&crate::network::relay::crypto::tls_next_fingerprint_announcement_from_file(signing, &rid)?);
    transport::send(&mut stream, &tk, &resp)
        .await
        .map_err(|e| e.to_string())?;

    serve_room_member(stream, rx, rid, creator, rooms, tk).await;
    Ok(())
}

// ── 0x11 加入房间 ──
// (已迁移至 handle_room_join_with_payload)

// ── 0x11 with_payload 变体（dispatch 使用，避免重复 recv）──

fn authorize_room_join(
    room: &mut RelayRoom,
    joiner: &[u8; 32],
    identity_pk: &[u8; 32],
    invite_token: &[u8; 16],
    now_ms: u64,
) -> Result<bool, String> {
    if invite_token == &[0u8; 16] {
        let known_identity = room
            .members
            .get(joiner)
            .map(|(_, known_pk)| *known_pk)
            .ok_or_else(|| "resume requested for unknown member".to_owned())?;
        if !bool::from(known_identity.ct_eq(identity_pk)) {
            return Err("resume identity mismatch".into());
        }
        Ok(false)
    } else {
        match room.invite_tokens.get(invite_token) {
            Some(expiry) if *expiry > now_ms => {
                room.invite_tokens.remove(invite_token);
                Ok(true)
            }
            Some(_) => Err("invite_token expired".into()),
            None => Err("invalid invite_token".into()),
        }
    }
}

fn admit_room_member(
    room: &mut RelayRoom,
    joiner: [u8; 32],
    identity_pk: [u8; 32],
    invite_token: &[u8; 16],
    now_ms: u64,
    tx: mpsc::UnboundedSender<Vec<u8>>,
) -> Result<bool, String> {
    let is_new_join = authorize_room_join(room, &joiner, &identity_pk, invite_token, now_ms)?;
    room.members.insert(joiner, (tx, identity_pk));
    Ok(is_new_join)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_room_join_with_payload(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
    tk: transport::Channel,
    payload: &[u8],
    rooms: RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
    signing: &crate::network::relay::RelaySigningIdentity,
) -> Result<(), String> {
    let request = parse_room_join_wire(payload)?;
    let joiner = request.peer_id;
    let rid = request.room_id;
    let identity_pk = request.identity_pk;
    let invite_token = request.invite_token;
    let computed_hash = blake2::Blake2b512::digest(identity_pk);
    if computed_hash.get(..32).ok_or("hash too short")? != joiner.as_slice() {
        return Err("identity verification failed".into());
    }
    let peer_pk =
        VerifyingKey::from_bytes(&identity_pk).map_err(|_e| "invalid identity pk".to_owned())?;
    let sig = Signature::from_slice(&request.signature)
        .map_err(|_e| "invalid signature".to_owned())?;
    let signed = signature_message(
        CMD_ROOM_JOIN,
        &[
            &joiner,
            &rid,
            &identity_pk,
            &invite_token,
            &request.genesis_hash,
        ],
    );
    peer_pk
        .verify(&signed, &sig)
        .map_err(|_e| "identity signature verification failed".to_owned())?;

    let (tx, rx) = mpsc::unbounded_channel();
    let history = room_history_replay(db, rk, &rid);

    // Token consumption and member persistence share one lock and one save point. A concurrent
    // join can therefore never consume the same token, and a restart sees either both changes or
    // the pre-admission state.
    let (creator, creator_identity_pk) = {
        let mut lock = rooms.lock().await;
        let room = lock
            .get_mut(&rid)
            .ok_or_else(|| "room not found".to_owned())?;
        if room.genesis.hash() != request.genesis_hash {
            return Err("room join genesis hash mismatch".into());
        }
        let is_new_join = admit_room_member(
            room,
            joiner,
            identity_pk,
            &invite_token,
            crate::room_protocol::unix_time_ms()?,
            tx,
        )?;
        let creator = room.creator;
        let creator_identity_pk = room
            .members
            .get(&creator)
            .map(|(_, identity_pk)| *identity_pk)
            .ok_or_else(|| "room creator identity missing".to_owned())?;
        if is_new_join {
            let receipt = room_stream_frame(
                ROOM_STREAM_MEMBER_JOINED,
                &[joiner.as_slice(), identity_pk.as_slice()],
            );
            for (member_id, (member_tx, _)) in &room.members {
                if member_id != &joiner {
                    if let Err(e) = member_tx.send(receipt.clone()) {
                        eprintln!(
                            "[Relay] 转发成员加入回执到 {} 失败: {}",
                            hex::encode(member_id),
                            e
                        );
                    }
                }
            }
        }
        save_relay_rooms(db, rk, &lock)?;
        (creator, creator_identity_pk)
    };

    // 响应格式: [0x00] + [history_count:2] + [creator:32] + [creator_identity_pk:32]
    let history_count = u16::try_from(history.len()).unwrap_or(u16::MAX);
    let mut resp = vec![0x00u8];
    resp.extend_from_slice(&history_count.to_le_bytes());
    resp.extend_from_slice(&creator);
    resp.extend_from_slice(&creator_identity_pk);
    resp.extend_from_slice(&crate::network::relay::crypto::tls_next_fingerprint_announcement_from_file(signing, &rid)?);
    transport::send(&mut stream, &tk, &resp)
        .await
        .map_err(|e| e.to_string())?;

    for (sender, msg) in &history {
        let cap = 32_usize.checked_add(msg.len()).ok_or("overflow")?;
        let mut framed = Vec::with_capacity(cap);
        framed.extend_from_slice(sender);
        framed.extend_from_slice(msg);
        transport::send(&mut stream, &tk, &framed)
            .await
            .map_err(|e| e.to_string())?;
    }

    serve_room_member(stream, rx, rid, joiner, rooms, tk).await;
    Ok(())
}

// ── 0x12 发送消息 ──

pub(crate) async fn handle_room_msg(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(&mut stream, &tk, initial_payload).await?;
    if plain.len() < 132 {
        return Err("room_msg too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("room_msg too short")?)
        .map_err(|_e| "sender 解析失败".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("room_msg too short")?)
        .map_err(|_e| "room_id 解析失败".to_owned())?;
    let sig_bytes: [u8; 64] = <[u8; 64]>::try_from(plain.get(64..128).ok_or("room_msg too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let len_raw = <[u8; 4]>::try_from(plain.get(128..132).ok_or("room_msg too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let len = usize::try_from(u32::from_le_bytes(len_raw)).unwrap_or(0);
    if len > 1_000_000 {
        return Err("too large".into());
    }
    let data_end = 132_usize.checked_add(len).ok_or("data_end overflow")?;
    if data_end > plain.len() {
        return Err("room_msg data truncated".into());
    }
    let data = plain
        .get(132..data_end)
        .ok_or("room_msg data truncated")?
        .to_vec();

    // 查找 sender 的 Ed25519 公钥并验证签名
    let member_pk: [u8; 32];
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        let (_, pk) = room
            .members
            .get(&sender)
            .ok_or_else(|| "sender not in room".to_owned())?;
        member_pk = *pk;
    }

    // 验证 Ed25519 签名: sign(sender || room_id || data)
    let peer_pk =
        VerifyingKey::from_bytes(&member_pk).map_err(|_e| "invalid identity pk".to_owned())?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_e| "invalid signature".to_owned())?;
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(&sender);
    sig_payload.extend_from_slice(&rid);
    sig_payload.extend_from_slice(&data);
    peer_pk
        .verify(&sig_payload, &sig)
        .map_err(|_e| "signature verification failed".to_owned())?;

    room_history_store(db, rk, &rid, &sender, &data).map_err(|e| e.to_string())?;

    let lock = rooms.lock().await;
    if let Some(room) = lock.get(&rid) {
        let frame = room_stream_frame(ROOM_STREAM_MESSAGE, &[sender.as_slice(), &data]);
        for (id, (tx, _)) in &room.members {
            if id != &sender {
                if let Err(e) = tx.send(frame.clone()) {
                    eprintln!("[Relay] 转发消息到成员 {} 失败: {}", hex::encode(*id), e);
                }
            }
        }
    }
    transport::send(&mut stream, &tk, &[0x00])
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

// ── 0x1A 配置更新 ──

pub(crate) async fn handle_config_update(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    if plain.len() < 32 + 32 + 64 + 2 {
        return Err("config_update too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("config_update too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("config_update too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(64..128).ok_or("config_update too short")?)
            .map_err(|_e| "parse error".to_owned())?;
    let config_len = usize::from(u16::from_le_bytes(
        <[u8; 2]>::try_from(plain.get(128..130).ok_or("config_update too short")?)
            .map_err(|_e| "parse error".to_owned())?,
    ));
    let config_end = 130_usize
        .checked_add(config_len)
        .ok_or("config_len overflow")?;
    if config_end > plain.len() {
        return Err("config_update config truncated".into());
    }
    let config_str = String::from_utf8_lossy(
        plain
            .get(130..config_end)
            .ok_or("config_update config missing")?,
    )
    .to_string();

    // 验证签名
    let lock = rooms.lock().await;
    let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
    let (_, pk) = room
        .members
        .get(&sender)
        .ok_or_else(|| "sender not in room".to_owned())?;
    let identity_pk = *pk;

    // 检查是否是创建者
    if sender != room.creator {
        drop(lock);
        transport::send(stream, &tk, &[0x01])
            .await
            .map_err(|e| e.to_string())?;
        return Err("only creator can update config".into());
    }
    drop(lock);

    let peer_pk = VerifyingKey::from_bytes(&identity_pk).map_err(|_e| "invalid pk".to_owned())?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_e| "invalid sig".to_owned())?;
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(&rid);
    sig_payload.extend_from_slice(&sender);
    sig_payload.extend_from_slice(config_str.as_bytes());
    peer_pk
        .verify(&sig_payload, &sig)
        .map_err(|_e| "signature verification failed".to_owned())?;

    let new_config: RoomConfig =
        serde_json::from_str(&config_str).map_err(|e| format!("invalid config json: {e}"))?;

    let mut lock = rooms.lock().await;
    if let Some(room) = lock.get_mut(&rid) {
        room.config = new_config;
        save_relay_rooms(db, rk, &lock)?;
    }
    drop(lock);

    transport::send(stream, &tk, &[0x00])
        .await
        .map_err(|e| e.to_string())
}

// ── 房间成员通道维护 ──

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_room_member(
    stream: Box<dyn crate::network::node::AsyncStream>,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    rid: [u8; 32],
    mid: [u8; 32],
    rooms: RoomRegistry,
    tk: transport::Channel,
) {
    let (mut r, mut w) = tokio::io::split(stream);
    tokio::spawn(async move {
        while let Some(data) = rx.recv().await {
            // 推送帧同样走内层加密：裸帧会把消息体与发送者身份暴露给链路监听者，
            // 也让帧可以拿到其他连接上重放。
            if transport::send(&mut w, &tk, &data).await.is_err() {
                break;
            }
        }
    });
    let mut b = [0u8; 1];
    loop {
        if r.read_exact(&mut b).await.is_err() {
            break;
        }
    }

    // 保留已认证的成员身份用于零 token 重连；新的连接会覆盖已关闭的 sender。
    let lock = rooms.lock().await;
    if lock
        .get(&rid)
        .is_some_and(|room| room.members.contains_key(&mid))
    {
        eprintln!("[Relay] 成员 {} 断开，身份保留等待重连", hex::encode(mid));
    }
}

// ── 0x1D 生成邀请码 ──

pub(crate) async fn handle_invite_gen(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    let request = parse_invite_gen_wire(&plain)?;
    let sender = request.peer_id;
    let rid = request.room_id;

    let mut lock = rooms.lock().await;
    let room = lock
        .get_mut(&rid)
        .ok_or_else(|| "room not found".to_owned())?;

    if room.genesis.hash() != request.genesis_hash {
        transport::send(stream, &tk, &[STATUS_ERR])
            .await
            .map_err(|error| error.to_string())?;
        return Err("invite generation genesis hash mismatch".into());
    }

    if let Err(e) = verify_member_signature(
        room,
        &sender,
        CMD_INVITE_GEN,
        &[&sender, &rid, &request.genesis_hash],
        &request.signature,
    ) {
        transport::send(stream, &tk, &[0x01])
            .await
            .map_err(|e| e.to_string())?;
        return Err(e);
    }

    // 检查 invite_policy
    if room.config.invite_policy == 0 {
        // policy 0 = 仅创建者可邀请
        if sender != room.creator {
            transport::send(stream, &tk, &[0x01])
                .await
                .map_err(|e| e.to_string())?;
            return Err("only creator can invite".into());
        }
    }
    // policy 1 = 所有成员可邀请（无需额外检查）

    // 生成 16 字节随机 token
    let mut token = [0u8; 16];
    let mut generated = false;
    for _ in 0..16 {
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut token);
        if token.iter().any(|byte| *byte != 0) && !room.invite_tokens.contains_key(&token) {
            generated = true;
            break;
        }
    }
    if !generated {
        return Err("could not generate a unique invite token".into());
    }

    let issued_at_ms = crate::room_protocol::unix_time_ms()?;
    let expires_at_ms = issued_at_ms
        .checked_add(crate::room_protocol::DEVELOPMENT_INVITE_TTL_MS)
        .ok_or_else(|| "invite expiry overflow".to_owned())?;
    room.invite_tokens.insert(token, expires_at_ms);
    save_relay_rooms(db, rk, &lock)?;
    drop(lock);

    // 返回 token
    let mut resp = vec![0x00u8];
    resp.extend_from_slice(&token);
    resp.extend_from_slice(&issued_at_ms.to_le_bytes());
    resp.extend_from_slice(&expires_at_ms.to_le_bytes());
    transport::send(stream, &tk, &resp)
        .await
        .map_err(|e| e.to_string())
}

// ── 0x1E 撤销所有邀请码 ──

pub(crate) async fn handle_invite_revoke(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    if plain.len() < 128 {
        return Err("invite_revoke too short".into());
    }
    let sender: [u8; 32] = plain
        .get(..32)
        .ok_or("invite_revoke too short")?
        .try_into()
        .map_err(|_e| "sender 解析失败".to_owned())?;
    let rid: [u8; 32] = plain
        .get(32..64)
        .ok_or("invite_revoke too short")?
        .try_into()
        .map_err(|_e| "room_id 解析失败".to_owned())?;
    let sig_bytes: [u8; 64] = plain
        .get(64..128)
        .ok_or("invite_revoke too short")?
        .try_into()
        .map_err(|_e| "sig 解析失败".to_owned())?;

    let mut lock = rooms.lock().await;
    let room = lock
        .get_mut(&rid)
        .ok_or_else(|| "room not found".to_owned())?;

    if let Err(e) = verify_member_signature(
        room,
        &sender,
        CMD_INVITE_REVOKE,
        &[&sender, &rid],
        &sig_bytes,
    ) {
        transport::send(stream, &tk, &[0x01])
            .await
            .map_err(|e| e.to_string())?;
        return Err(e);
    }

    // 仅创建者可撤销
    if sender != room.creator {
        transport::send(stream, &tk, &[0x01])
            .await
            .map_err(|e| e.to_string())?;
        return Err("only creator can revoke invites".into());
    }

    // 清空 invite_tokens
    room.invite_tokens.clear();
    save_relay_rooms(db, rk, &lock)?;
    drop(lock);

    transport::send(stream, &tk, &[0x00])
        .await
        .map_err(|e| e.to_string())
}

// ── 房间子进程入口 ──

/// 房间子进程主入口。授权必须来自 manager 创建的直接同映像父进程，缺失或不匹配时失败关闭。
pub async fn run_room_process(port: u16, room_id_hex: &str, config_json: &str) {
    let room_id: [u8; 32] = match hex::decode(room_id_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
    {
        Some(room_id) => room_id,
        None => {
            eprintln!("[RoomProcess] 非法 room_id_hex: {room_id_hex}");
            return;
        }
    };
    let authorization = match read_room_process_authorization(&room_id) {
        Ok(authorization) => authorization,
        Err(e) => {
            eprintln!("[RoomProcess] 启动授权失败: {e}");
            return;
        }
    };
    run_room_process_with_identity(port, room_id_hex, config_json, authorization, true).await;
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) async fn run_room_process_with_authorization(
    port: u16,
    room_id_hex: &str,
    config_json: &str,
    authorization: RoomProcessAuthorization,
    signal_ready: bool,
) {
    let room_id: [u8; 32] = match hex::decode(room_id_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
    {
        Some(room_id) => room_id,
        None => {
            eprintln!("[RoomProcess] 非法 room_id_hex: {room_id_hex}");
            return;
        }
    };
    let authorization = match authorization.validated_identity(&room_id, false) {
        Ok(authorization) => authorization,
        Err(e) => {
            eprintln!("[RoomProcess] 测试启动授权失败: {e}");
            return;
        }
    };
    run_room_process_with_identity(port, room_id_hex, config_json, authorization, signal_ready)
        .await;
}

async fn run_room_process_with_identity(
    port: u16,
    room_id_hex: &str,
    config_json: &str,
    authorized_identity: AuthorizedRoomIdentity,
    signal_ready: bool,
) {
    use crate::network::relay::crypto::{
        derive_relay_key, load_relay_rooms, room_history_cleanup, RelayRoom, RoomRegistry,
    };

    eprintln!("[RoomProcess] 启动房间子进程 port={port} room={room_id_hex}");

    let room_id: [u8; 32] = match hex::decode(room_id_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
    {
        Some(room_id) => room_id,
        None => {
            eprintln!("[RoomProcess] 非法 room_id_hex: {room_id_hex}");
            return;
        }
    };

    // 房间数据库目录拼在数据根下：新名用完整 room_id（避免 32-bit 前缀碰撞），
    // 数据根下已有的短名目录原地继续用，旧位置（进程当前目录）的目录在这里就位。
    let db_dir = match prepare_room_db_dir(room_id_hex) {
        Ok(dir) => dir,
        Err(error) => {
            eprintln!("[RoomProcess] 房间数据库目录就位失败: {error}");
            return;
        }
    };
    let db = match RelayDb::open(&db_dir) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("[RoomProcess] 打开房间数据库失败: {e}");
            return;
        }
    };
    // 文件目录同样拼在数据根下；旧位置的目录在这里就位（幂等）。
    if let Err(error) = prepare_files_dir(room_id_hex) {
        eprintln!("[RoomProcess] 房间文件目录就位失败: {error}");
        return;
    }

    // 派生中继密钥
    let relay_key = match derive_relay_key() {
        Ok(key) => key,
        Err(e) => {
            eprintln!("[RoomProcess] 加载 relay seed 失败: {e}");
            return;
        }
    };

    // 派生房间持久化加密密钥。
    // info 标签 `nyarl-relay-room-storage-v1:{room_id_hex}` 用于按房间做 HKDF 域分离，
    // 避免公开常量直接充当存储密钥。
    let rk: [u8; 32] = {
        let mut k = [0u8; 32];
        if let Err(e) = crate::crypto::kdf::hkdf_expand_into(
            &relay_key,
            format!("nyarl-relay-room-storage-v1:{room_id_hex}").as_bytes(),
            &mut k,
        ) {
            eprintln!("[RoomProcess] 派生房间存储密钥失败: {e:?}");
            return;
        }
        k
    };

    let (config, config_identity) = parse_room_process_init(config_json);
    if let Some(identity) = config_identity {
        if !bool::from(identity.0.ct_eq(&authorized_identity.creator))
            || !bool::from(identity.1.ct_eq(&authorized_identity.identity_pk))
            || identity.2 != authorized_identity.genesis
        {
            eprintln!("[RoomProcess] 配置身份与 manager 授权不一致");
            return;
        }
    }

    // 创建房间注册表。若房间进程由 manager 在重启后恢复，则优先采用磁盘状态；
    // 新房间才保留一次性的 creator_pending 启动授权。
    let rooms: RoomRegistry = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let creator = authorized_identity.creator;
    let identity_pk = authorized_identity.identity_pk;
    let authorized_genesis = authorized_identity.genesis;
    let mut loaded = match load_relay_rooms(&db, &rk) {
        Ok(loaded) => loaded,
        Err(e) => {
            eprintln!("[RoomProcess] 加载持久化房间状态失败: {e}");
            return;
        }
    };
    let room = if let Some(mut restored) = loaded.remove(&room_id) {
        if !bool::from(restored.creator.ct_eq(&creator)) {
            eprintln!("[RoomProcess] 持久化 creator 与 manager 授权不一致");
            return;
        }
        if restored.genesis != authorized_genesis {
            eprintln!("[RoomProcess] 持久化 Genesis 与 manager 授权不一致");
            return;
        }
        if let Some((_, restored_identity_pk)) = restored.members.get(&creator) {
            if !bool::from(restored_identity_pk.ct_eq(&identity_pk)) {
                eprintln!("[RoomProcess] 持久化 creator identity 与 manager 授权不一致");
                return;
            }
        } else {
            // Migrate older persisted rooms that predate member identity storage.
            let (tx, rx) = mpsc::unbounded_channel();
            drop(rx);
            restored.members.insert(creator, (tx, identity_pk));
        }
        restored.creator_pending = false;
        eprintln!("[RoomProcess] 已恢复持久化房间状态 room={room_id_hex}");
        restored
    } else {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut members = HashMap::new();
        members.insert(creator, (tx, identity_pk));
        RelayRoom {
            members,
            creator,
            creator_pending: true,
            config: config.clone(),
            file_count: 0,
            file_total_size: 0,
            invite_tokens: HashMap::new(),
            genesis: authorized_genesis,
        }
    };
    rooms.lock().await.insert(room_id, room);

    // 启动定时历史清理任务
    {
        let db_clone = db.clone();
        let rk_clone = rk;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                room_history_cleanup(&db_clone, &rk_clone[..], 86400);
            }
        });
    }

    // 监听端口
    let listener = match tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("[RoomProcess] 监听失败 port={port}: {e}");
            return;
        }
    };
    eprintln!("[RoomProcess] 监听端口 {port}");
    let tls_identity = match load_relay_tls_identity() {
        Ok(identity) => Arc::new(identity),
        Err(e) => {
            eprintln!("[RoomProcess] TLS 身份加载失败: {e}");
            return;
        }
    };
    eprintln!(
        "[RoomProcess] TLS fingerprint {}",
        crate::network::tls::format_fingerprint_hex(&tls_identity.fingerprint())
    );
    // 只读 manager 已生成的长期签名密钥；缺失即退出，不在子进程里另生成一份。
    // 路径跟着数据根走（子进程从 manager 继承同一个根）。
    let signing_identity = match crate::network::relay::RelaySigningIdentity::load(
        crate::network::relay::relay_signing_key_path(),
    ) {
        Ok(identity) => Arc::new(identity),
        Err(e) => {
            eprintln!("[RoomProcess] relay 签名身份加载失败: {e}");
            return;
        }
    };
    // 「下一张证书指纹」跟数据根走；旧位置的文件在这里就位（幂等，不生成新文件）。
    if let Err(error) = prepare_relay_next_tls_fingerprint_path() {
        eprintln!("[RoomProcess] 下一张 TLS 证书指纹就位失败: {error}");
        return;
    }
    if signal_ready {
        #[cfg(debug_assertions)]
        if let Ok(delay_ms) = std::env::var("NYARL_TEST_ROOM_READY_DELAY_MS") {
            if let Ok(delay_ms) = delay_ms.parse::<u64>() {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
        }
        if let Err(e) = writeln!(std::io::stdout(), "{ROOM_PROCESS_READY_LINE}") {
            eprintln!("[RoomProcess] ready 信号写入失败: {e}");
            return;
        }
        if let Err(e) = std::io::stdout().flush() {
            eprintln!("[RoomProcess] ready 信号刷新失败: {e}");
            return;
        }
    }

    let connection_limiter = Arc::new(Semaphore::new(MAX_ROOM_CONNECTIONS));
    loop {
        let (stream, addr) = match listener.accept().await {
            Ok(value) => value,
            Err(e) => {
                eprintln!("[RoomProcess] accept 失败: {e}");
                continue;
            }
        };
        let permit = match Arc::clone(&connection_limiter).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                eprintln!("[RoomProcess] connection limit reached; rejecting {addr}");
                drop(stream);
                continue;
            }
        };
        let rooms = rooms.clone();
        let db = db.clone();
        let tk_rk = rk;
        let tls_identity = Arc::clone(&tls_identity);
        let signing = Arc::clone(&signing_identity);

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
                    eprintln!("[RoomProcess] {addr} tls err: {e}");
                    return;
                }
                Err(_) => {
                    eprintln!("[RoomProcess] {addr} tls timeout");
                    return;
                }
            };
            if let Err(e) = dispatch_room(stream, rooms, &db, &tk_rk, &signing, room_id).await {
                eprintln!("[RoomProcess] {addr} err: {e}");
            }
        });
    }
}

/// 房间子进程 dispatch
async fn dispatch_room(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
    rooms: RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
    signing: &crate::network::relay::RelaySigningIdentity,
    room_id: [u8; 32],
) -> Result<(), String> {
    let handshake = tokio::time::timeout(
        CONNECTION_HANDSHAKE_TIMEOUT,
        crate::network::relay::relay_auth_handshake(
            &mut stream,
            crate::network::relay::HandshakeRole::Server {
                identity: signing,
                channel: crate::network::relay::RelayChannel::Room(room_id),
            },
        ),
    )
    .await
    .map_err(|_| "room handshake timeout".to_owned())??;
    let tk = transport::Channel::server(&handshake.transport_key);

    let full_frame = tokio::time::timeout(FIRST_FRAME_TIMEOUT, transport::recv(&mut stream, &tk))
        .await
        .map_err(|_| "room first frame timeout".to_owned())?
        .map_err(|e| e.to_string())?;
    if full_frame.is_empty() {
        return Ok(());
    }

    let cmd = *full_frame.first().ok_or("empty frame")?;
    let payload = full_frame.get(1..).unwrap_or(&[]);
    // 命令里声称的 peer_id 必须等于握手验证过的客户端静态公钥。
    bind_authenticated_peer(cmd, payload, &handshake.peer_signing_key)?;

    match cmd {
        CMD_ROOM_CREATE => {
            // 创建者首次连接，作为成员加入房间
            handle_room_create_with_payload(stream, tk, payload, rooms, db, rk, signing).await?;
        }
        CMD_ROOM_JOIN => {
            // 受邀者加入房间
            handle_room_join_with_payload(stream, tk, payload, rooms, db, rk, signing).await?;
        }
        CMD_ROOM_MSG => handle_room_msg(stream, tk, payload, rooms, db, rk).await?,
        CMD_FILE_UPLOAD_INIT => {
            crate::network::relay::file::handle_file_upload_init(
                &mut stream,
                tk,
                payload,
                &rooms,
                db,
                rk,
            )
            .await?
        }
        CMD_FILE_UPLOAD_DATA => {
            crate::network::relay::file::handle_file_upload_data(
                &mut stream,
                tk,
                payload,
                &rooms,
                db,
                rk,
            )
            .await?
        }
        CMD_FILE_UPLOAD_DONE => {
            crate::network::relay::file::handle_file_upload_done(
                &mut stream,
                tk,
                payload,
                &rooms,
                db,
                rk,
            )
            .await?
        }
        CMD_FILE_LIST => {
            crate::network::relay::file::handle_file_list(&mut stream, tk, payload, &rooms, db, rk)
                .await?
        }
        CMD_FILE_DOWNLOAD => {
            crate::network::relay::file::handle_file_download(
                &mut stream,
                tk,
                payload,
                &rooms,
                db,
                rk,
            )
            .await?
        }
        CMD_FILE_RESUME => {
            crate::network::relay::file::handle_file_resume(
                &mut stream,
                tk,
                payload,
                &rooms,
                db,
                rk,
            )
            .await?
        }
        CMD_FILE_DELETE => {
            crate::network::relay::file::handle_file_delete(
                &mut stream,
                tk,
                payload,
                &rooms,
                db,
                rk,
            )
            .await?
        }
        CMD_CONFIG_UPDATE => handle_config_update(&mut stream, tk, payload, &rooms, db, rk).await?,
        CMD_INVITE_GEN => handle_invite_gen(&mut stream, tk, payload, &rooms, db, rk).await?,
        CMD_INVITE_REVOKE => handle_invite_revoke(&mut stream, tk, payload, &rooms, db, rk).await?,
        _ => {
            transport::send(&mut stream, &tk, &[STATUS_ERR])
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::relay::crypto::{load_relay_rooms, save_relay_rooms};

    fn test_genesis(room_id: [u8; 32]) -> SignedDevelopmentRoomGenesis {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
        let core = crate::room_protocol::DevelopmentRoomGenesisCore::new(
            room_id,
            [0x31; 32],
            ed25519_dalek::SigningKey::from_bytes(&[0x41; 32])
                .verifying_key()
                .to_bytes(),
            crate::store::config::TransportPolicy::DirectLocalOnly,
            signer.verifying_key().to_bytes(),
        )
        .expect("test genesis core");
        SignedDevelopmentRoomGenesis::sign(core, &signer).expect("sign test genesis")
    }

    #[test]
    fn persisted_member_identity_allows_zero_token_rejoin_after_restart() {
        let temp = tempfile::tempdir_in(".").expect("temp relay db");
        let db_path = temp.path().join("fjall");
        let db_path = db_path.to_string_lossy().into_owned();
        let storage_key = [0xA5; 32];
        let room_id = [0x11; 32];
        let creator = [0x22; 32];
        let creator_identity = [0x33; 32];
        let member = [0x44; 32];
        let member_identity = [0x55; 32];

        {
            let db = RelayDb::open(&db_path).expect("open relay db");
            let (creator_tx, _creator_rx) = mpsc::unbounded_channel();
            let (member_tx, _member_rx) = mpsc::unbounded_channel();
            let mut members = HashMap::new();
            members.insert(creator, (creator_tx, creator_identity));
            members.insert(member, (member_tx, member_identity));
            let mut rooms = HashMap::new();
            rooms.insert(
                room_id,
                RelayRoom {
                    members,
                    creator,
                    creator_pending: false,
                    config: RoomConfig::default(),
                    file_count: 0,
                    file_total_size: 0,
                    invite_tokens: HashMap::new(),
                    genesis: test_genesis(room_id),
                },
            );
            save_relay_rooms(&db, &storage_key, &rooms).expect("persist relay rooms");
        }

        let db = RelayDb::open(&db_path).expect("reopen relay db");
        let mut loaded = load_relay_rooms(&db, &storage_key).expect("load persisted rooms");
        let restored = loaded.get_mut(&room_id).expect("restored room");
        assert_eq!(
            restored.members.get(&creator).map(|(_, pk)| *pk),
            Some(creator_identity)
        );
        assert_eq!(
            restored.members.get(&member).map(|(_, pk)| *pk),
            Some(member_identity)
        );
        assert!(
            !authorize_room_join(restored, &member, &member_identity, &[0u8; 16], 1,)
                .expect("known member rejoin")
        );
        assert!(authorize_room_join(restored, &member, &[0x66; 32], &[0u8; 16], 1).is_err());
    }

    #[test]
    fn invite_admission_consumes_token_and_persists_member_together() {
        let temp = tempfile::tempdir_in(".").expect("temp relay db");
        let db_path = temp.path().join("fjall").to_string_lossy().into_owned();
        let db = RelayDb::open(&db_path).expect("open relay db");
        let storage_key = [0x71; 32];
        let room_id = [0x72; 32];
        let creator = [0x73; 32];
        let creator_identity = [0x74; 32];
        let member = [0x75; 32];
        let member_identity = [0x76; 32];
        let invite_token = [0x77; 16];
        let (creator_tx, _creator_rx) = mpsc::unbounded_channel();
        let mut members = HashMap::new();
        members.insert(creator, (creator_tx, creator_identity));
        let mut invite_tokens = HashMap::new();
        invite_tokens.insert(invite_token, 100);
        let mut room = RelayRoom {
            members,
            creator,
            creator_pending: false,
            config: RoomConfig::default(),
            file_count: 0,
            file_total_size: 0,
            invite_tokens,
            genesis: test_genesis(room_id),
        };

        let (member_tx, _member_rx) = mpsc::unbounded_channel();
        assert!(admit_room_member(
            &mut room,
            member,
            member_identity,
            &invite_token,
            1,
            member_tx,
        )
        .expect("first admission"));
        assert!(!room.invite_tokens.contains_key(&invite_token));
        assert_eq!(
            room.members.get(&member).map(|(_, pk)| *pk),
            Some(member_identity)
        );

        let (duplicate_tx, _duplicate_rx) = mpsc::unbounded_channel();
        assert!(admit_room_member(
            &mut room,
            [0x78; 32],
            [0x79; 32],
            &invite_token,
            1,
            duplicate_tx,
        )
        .is_err());
        assert!(!room.members.contains_key(&[0x78; 32]));

        let mut rooms = HashMap::new();
        rooms.insert(room_id, room);
        save_relay_rooms(&db, &storage_key, &rooms).expect("persist admitted member");
        let loaded = load_relay_rooms(&db, &storage_key).expect("load persisted rooms");
        let restored = loaded.get(&room_id).expect("restored room");
        assert!(!restored.invite_tokens.contains_key(&invite_token));
        assert_eq!(
            restored.members.get(&member).map(|(_, pk)| *pk),
            Some(member_identity)
        );
    }
    #[cfg(windows)]
    #[test]
    fn parent_process_lookup_reads_pid_and_image_without_spawning() {
        let me = std::process::id();
        let parent = parent_process_id(me).expect("read own parent pid from the snapshot");
        assert_ne!(parent, 0, "父进程 pid 不能是 0");
        assert_ne!(parent, me, "父进程不是自己");

        let own_image = process_image_path(me).expect("read own image path");
        let own_exe = std::fs::canonicalize(std::env::current_exe().expect("current executable"))
            .expect("canonicalize own executable");
        assert_eq!(
            std::fs::canonicalize(&own_image).expect("canonicalize own image"),
            own_exe,
            "快照里查到的镜像路径就是自己的可执行文件"
        );

        let parent_image = process_image_path(parent).expect("read parent image path");
        assert!(
            std::fs::canonicalize(&parent_image).is_ok(),
            "父进程镜像路径能在磁盘上解析: {}",
            parent_image.to_string_lossy()
        );
    }

}

//! 中继房间处理器 — 创建、加入、消息、密钥管理、配置、邀请

use crate::network::relay::crypto::RelayDb;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::network::relay::crypto::{
    broadcast_new_key, generate_pq_room_key, now_ms, room_history_replay, room_history_store,
    rotate_and_rewrap, save_relay_rooms, RelayRoom, RoomConfig, RoomRegistry,
};
use crate::network::relay::protocol::*;
use crate::network::relay::{accept_relay_tls, load_relay_tls_identity};
use crate::network::transport;
use blake2::Digest as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

async fn read_command_payload(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: &[u8; 32],
    initial_payload: &[u8],
) -> Result<Vec<u8>, String> {
    if initial_payload.is_empty() {
        transport::recv(stream, tk).await.map_err(|e| e.to_string())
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
}

fn decode_hex_32(value: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(value).ok()?;
    bytes.try_into().ok()
}

type RoomInitResult = (RoomConfig, Option<([u8; 32], [u8; 32])>);

fn parse_room_process_init(config_json: &str) -> RoomInitResult {
    if config_json.is_empty() {
        return (RoomConfig::default(), None);
    }

    if let Ok(init) = serde_json::from_str::<RoomProcessInit>(config_json) {
        if let (Some(creator), Some(identity_pk)) = (
            decode_hex_32(&init.creator),
            decode_hex_32(&init.identity_pk),
        ) {
            return (init.room_config, Some((creator, identity_pk)));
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
    tk: [u8; 32],
    payload: &[u8],
    rooms: RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
    dk: &Arc<ml_kem::DecapsulationKey<ml_kem::MlKem1024>>,
    ek: &Arc<ml_kem::EncapsulationKey<ml_kem::MlKem1024>>,
) -> Result<(), String> {
    let plain = payload;
    if plain.len() < 176 {
        return Err("room_create too short".into());
    }
    let creator: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("room_create too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("room_create too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let identity_pk: [u8; 32] =
        <[u8; 32]>::try_from(plain.get(64..96).ok_or("room_create too short")?)
            .map_err(|_e| "parse error".to_owned())?;
    let create_token: [u8; 16] =
        <[u8; 16]>::try_from(plain.get(96..112).ok_or("room_create too short")?)
            .map_err(|_e| "invalid create_token".to_owned())?;
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(112..176).ok_or("room_create too short")?)
            .map_err(|_e| "invalid signature".to_owned())?;
    let computed_hash = blake2::Blake2b512::digest(identity_pk);
    if computed_hash.get(..32).ok_or("hash too short")? != creator.as_slice() {
        return Err("identity verification failed".into());
    }

    let config_bytes = if plain.len() > 176 {
        let config_len = usize::from(u16::from_le_bytes(
            <[u8; 2]>::try_from(plain.get(176..178).unwrap_or(&[0u8, 0])).unwrap_or([0, 0]),
        ));
        let config_end = 178_usize
            .checked_add(config_len)
            .ok_or("config_len overflow")?;
        if config_len > 0 && config_end <= plain.len() {
            plain.get(178..config_end).ok_or("config out of bounds")?
        } else {
            &[]
        }
    } else {
        &[]
    };

    let peer_pk =
        VerifyingKey::from_bytes(&identity_pk).map_err(|_e| "invalid identity pk".to_owned())?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_e| "invalid signature".to_owned())?;
    let signed = signature_message(
        CMD_ROOM_CREATE,
        &[&creator, &rid, &identity_pk, &create_token, config_bytes],
    );
    peer_pk
        .verify(&signed, &sig)
        .map_err(|_e| "identity signature verification failed".to_owned())?;

    // 验证 create_token
    let token_key = format!("relay:create_token:{}", hex::encode(create_token));
    match db.get(token_key.as_bytes()).map_err(|e| e.to_string())? {
        Some(val) if val.len() == 1 && val.first().copied() == Some(0) => {
            db.insert(token_key.as_bytes(), &[1u8])
                .map_err(|e| e.to_string())?;
        }
        Some(_) => return Err("create_token already used".into()),
        None => return Err("invalid create_token".into()),
    }

    // 解析可选的 config_json
    let config = if config_bytes.is_empty() {
        RoomConfig::default()
    } else {
        let config_str = String::from_utf8_lossy(config_bytes);
        serde_json::from_str::<RoomConfig>(&config_str).unwrap_or_default()
    };

    // 生成 pq_room_key
    let (pq_key, ct, enc) = generate_pq_room_key(dk, ek);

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
                config: config.clone(),
                pq_room_key: pq_key.clone(),
                pq_room_key_prev: None,
                pq_room_key_ts: now_ms(),
                ml_kem_ct: {
                    let capacity = ct
                        .len()
                        .checked_add(enc.len())
                        .and_then(|x| x.checked_add(4))
                        .ok_or("ml_kem_ct capacity overflow")?;
                    let mut blob = Vec::with_capacity(capacity);
                    blob.extend_from_slice(
                        &u32::try_from(ct.len()).unwrap_or(u32::MAX).to_le_bytes(),
                    );
                    blob.extend_from_slice(&ct);
                    blob.extend_from_slice(&enc);
                    blob
                },
                file_count: 0,
                file_total_size: 0,
                invite_tokens: HashMap::new(),
            },
        );
        save_relay_rooms(db, rk, &lock);
    }

    // 返回成功 + 32B 占位，不向客户端分发可用于解密 MLS 消息的房间密钥。
    let mut resp = vec![0x00u8];
    resp.extend_from_slice(&0u16.to_le_bytes());
    resp.extend_from_slice(&[0u8; 32]);
    transport::send(&mut stream, &tk, &resp)
        .await
        .map_err(|e| e.to_string())?;

    serve_room_member(stream, rx, rid, creator, rooms, db, rk, dk, ek).await;
    Ok(())
}

// ── 0x11 加入房间 ──
// (已迁移至 handle_room_join_with_payload)

// ── 0x11 with_payload 变体（dispatch 使用，避免重复 recv）──

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_room_join_with_payload(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
    tk: [u8; 32],
    payload: &[u8],
    rooms: RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
    dk: &Arc<ml_kem::DecapsulationKey<ml_kem::MlKem1024>>,
    ek: &Arc<ml_kem::EncapsulationKey<ml_kem::MlKem1024>>,
) -> Result<(), String> {
    let plain = payload;
    if plain.len() < 176 {
        return Err("room_join too short".into());
    }
    let joiner: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("room_join too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("room_join too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let identity_pk: [u8; 32] =
        <[u8; 32]>::try_from(plain.get(64..96).ok_or("room_join too short")?)
            .map_err(|_e| "parse error".to_owned())?;
    let invite_token: [u8; 16] =
        <[u8; 16]>::try_from(plain.get(96..112).ok_or("room_join too short")?)
            .map_err(|_e| "invalid invite_token".to_owned())?;
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(112..176).ok_or("room_join too short")?)
            .map_err(|_e| "invalid signature".to_owned())?;
    let computed_hash = blake2::Blake2b512::digest(identity_pk);
    if computed_hash.get(..32).ok_or("hash too short")? != joiner.as_slice() {
        return Err("identity verification failed".into());
    }
    let peer_pk =
        VerifyingKey::from_bytes(&identity_pk).map_err(|_e| "invalid identity pk".to_owned())?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_e| "invalid signature".to_owned())?;
    let signed = signature_message(CMD_ROOM_JOIN, &[&joiner, &rid, &identity_pk, &invite_token]);
    peer_pk
        .verify(&signed, &sig)
        .map_err(|_e| "identity signature verification failed".to_owned())?;

    // 验证并立即删除 invite_token，确保并发加入时仍然只能使用一次。
    {
        let mut lock = rooms.lock().await;
        let room = lock
            .get_mut(&rid)
            .ok_or_else(|| "room not found".to_owned())?;
        let now = now_ms() / 1000;
        match room.invite_tokens.get(&invite_token) {
            Some(expiry) if *expiry > now => {
                room.invite_tokens.remove(&invite_token);
                save_relay_rooms(db, rk, &lock);
            }
            Some(_) => return Err("invite_token expired".into()),
            None => return Err("invalid invite_token".into()),
        }
    }

    let (tx, rx) = mpsc::unbounded_channel();
    let history = room_history_replay(db, rk, &rid);

    let mut lock = rooms.lock().await;
    if let Some(room) = lock.get_mut(&rid) {
        room.members.insert(joiner, (tx, identity_pk));
        drop(lock);

        // 响应格式: [0x00] + [history_count:2] + [reserved_zero_key:32] + ...histories
        let history_count = u16::try_from(history.len()).unwrap_or(u16::MAX);
        let mut resp = vec![0x00u8];
        resp.extend_from_slice(&history_count.to_le_bytes());
        resp.extend_from_slice(&[0u8; 32]);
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

        serve_room_member(stream, rx, rid, joiner, rooms, db, rk, dk, ek).await;
        Ok(())
    } else {
        transport::send(&mut stream, &tk, &[0x01])
            .await
            .map_err(|e| e.to_string())?;
        Err("room not found".into())
    }
}

// ── 0x12 发送消息 ──

pub(crate) async fn handle_room_msg(
    mut stream: Box<dyn crate::network::node::AsyncStream>,
    tk: [u8; 32],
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
        for (id, (tx, _)) in &room.members {
            if id != &sender {
                if let Err(e) = tx.send(data.clone()) {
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

// ── 0x19 获取房间密钥 ──

pub(crate) async fn handle_get_room_key(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: [u8; 32],
    initial_payload: &[u8],
    rooms: &RoomRegistry,
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    if plain.len() < 128 {
        return Err("get_room_key too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("get_room_key too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("get_room_key too short")?)
        .map_err(|_e| "parse error".to_owned())?;
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(64..128).ok_or("get_room_key too short")?)
            .map_err(|_e| "parse error".to_owned())?;

    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        verify_member_signature(
            room,
            &sender,
            CMD_GET_ROOM_KEY,
            &[&sender, &rid],
            &sig_bytes,
        )?;
    }

    transport::send(stream, &tk, &[STATUS_ERR])
        .await
        .map_err(|e| e.to_string())?;
    Err("room key export disabled".into())
}

// ── 0x18 密钥广播触发（客户端请求轮换）──

async fn handle_key_broadcast(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: [u8; 32],
    initial_payload: &[u8],
    rooms: &RoomRegistry,
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    if plain.len() < 128 {
        return Err("key_broadcast too short".into());
    }
    let sender: [u8; 32] = plain
        .get(..32)
        .ok_or("key_broadcast too short")?
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let rid: [u8; 32] = plain
        .get(32..64)
        .ok_or("key_broadcast too short")?
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;
    let sig_bytes: [u8; 64] = plain
        .get(64..128)
        .ok_or("key_broadcast too short")?
        .try_into()
        .map_err(|_e| "parse error".to_owned())?;

    let mut lock = rooms.lock().await;
    let room = lock
        .get_mut(&rid)
        .ok_or_else(|| "room not found".to_owned())?;
    if let Err(e) = verify_member_signature(
        room,
        &sender,
        CMD_KEY_BROADCAST,
        &[&sender, &rid],
        &sig_bytes,
    ) {
        transport::send(stream, &tk, &[0x01])
            .await
            .map_err(|e| e.to_string())?;
        return Err(e);
    }

    drop(lock);
    transport::send(stream, &tk, &[STATUS_ERR])
        .await
        .map_err(|e| e.to_string())?;
    Err("client-triggered room key broadcast disabled".into())
}

// ── 0x1A 配置更新 ──

pub(crate) async fn handle_config_update(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: [u8; 32],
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
        if room.config.key_rotation_interval_secs != new_config.key_rotation_interval_secs {
            room.pq_room_key_ts = now_ms();
        }
        room.config = new_config;
        save_relay_rooms(db, rk, &lock);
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
    db: &RelayDb,
    rk: &[u8; 32],
    dk: &Arc<ml_kem::DecapsulationKey<ml_kem::MlKem1024>>,
    ek: &Arc<ml_kem::EncapsulationKey<ml_kem::MlKem1024>>,
) {
    let (mut r, mut w) = tokio::io::split(stream);
    tokio::spawn(async move {
        while let Some(data) = rx.recv().await {
            let l = u32::try_from(data.len()).unwrap_or(u32::MAX);
            if w.write_all(&l.to_le_bytes()).await.is_err() {
                break;
            }
            if w.write_all(&data).await.is_err() {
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

    // 成员断开：触发轮换
    let mut lock = rooms.lock().await;
    if let Some(room) = lock.get_mut(&rid) {
        if room.members.remove(&mid).is_some() {
            eprintln!("[Relay] 成员 {} 离开，触发密钥轮换", hex::encode(mid));
            let old_key = room.pq_room_key.clone();
            let new_key = match rotate_and_rewrap(room, &rid, db, rk, dk, ek) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("[Relay] 密钥轮换失败: {e}");
                    return;
                }
            };
            broadcast_new_key(room, &old_key, &new_key);
            save_relay_rooms(db, rk, &lock);
        }
    }
}

// ── 0x1D 生成邀请码 ──

pub(crate) async fn handle_invite_gen(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: [u8; 32],
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    if plain.len() < 128 {
        return Err("invite_gen too short".into());
    }
    let sender: [u8; 32] = plain
        .get(..32)
        .ok_or("invite_gen too short")?
        .try_into()
        .map_err(|_e| "sender 解析失败".to_owned())?;
    let rid: [u8; 32] = plain
        .get(32..64)
        .ok_or("invite_gen too short")?
        .try_into()
        .map_err(|_e| "room_id 解析失败".to_owned())?;
    let sig_bytes: [u8; 64] = plain
        .get(64..128)
        .ok_or("invite_gen too short")?
        .try_into()
        .map_err(|_e| "sig 解析失败".to_owned())?;

    let mut lock = rooms.lock().await;
    let room = lock
        .get_mut(&rid)
        .ok_or_else(|| "room not found".to_owned())?;

    if let Err(e) =
        verify_member_signature(room, &sender, CMD_INVITE_GEN, &[&sender, &rid], &sig_bytes)
    {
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
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut token);

    // 设置过期时间
    let ttl = if room.config.invite_ttl_secs > 0 {
        room.config.invite_ttl_secs
    } else {
        3600
    };
    let expiry = now_ms().checked_div(1000).unwrap_or(0).saturating_add(ttl);
    room.invite_tokens.insert(token, expiry);
    save_relay_rooms(db, rk, &lock);
    drop(lock);

    // 返回 token
    let mut resp = vec![0x00u8];
    resp.extend_from_slice(&token);
    transport::send(stream, &tk, &resp)
        .await
        .map_err(|e| e.to_string())
}

// ── 0x1E 撤销所有邀请码 ──

pub(crate) async fn handle_invite_revoke(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: [u8; 32],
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
    save_relay_rooms(db, rk, &lock);
    drop(lock);

    transport::send(stream, &tk, &[0x00])
        .await
        .map_err(|e| e.to_string())
}

// ── 房间子进程入口 ──

/// 房间子进程主入口
///
pub async fn run_room_process(port: u16, room_id_hex: &str, config_json: &str) {
    use crate::network::relay::crypto::{
        derive_mlkem_keypair, derive_mlkem_seed, derive_relay_key, generate_pq_room_key,
        load_relay_rooms, now_ms, room_history_cleanup, RelayRoom, RoomRegistry,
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

    // 打开中继数据库
    let db = match RelayDb::open(&format!("relay-room-{}", &room_id_hex[..8])) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("[RoomProcess] 打开房间数据库失败: {e}");
            return;
        }
    };

    // 派生中继密钥和 ML-KEM 密钥对
    let relay_key = derive_relay_key();
    let seed = derive_mlkem_seed(&relay_key);
    let (dk, ek) = derive_mlkem_keypair(&seed);
    let dk = Arc::new(dk);
    let ek = Arc::new(ek);

    // 生成 PQ 房间密钥
    let (pq_key, _ct, _enc) = generate_pq_room_key(&dk, &ek);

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

    let (config, initial_member) = parse_room_process_init(config_json);

    // 创建房间注册表
    let rooms: RoomRegistry = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let (creator, members) = if let Some((creator, identity_pk)) = initial_member {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut members = HashMap::new();
        members.insert(creator, (tx, identity_pk));
        (creator, members)
    } else {
        (room_id, HashMap::new())
    };
    let room = RelayRoom {
        members,
        creator,
        config: config.clone(),
        pq_room_key: pq_key,
        pq_room_key_prev: None,
        pq_room_key_ts: now_ms(),
        ml_kem_ct: Vec::new(),
        file_count: 0,
        file_total_size: 0,
        invite_tokens: HashMap::new(),
    };
    rooms.lock().await.insert(room_id, room);

    // 从持久化加载已有房间状态（重启恢复）
    let loaded = load_relay_rooms(&db, &rk, &dk);
    if !loaded.is_empty() {
        *rooms.lock().await = loaded;
        eprintln!(
            "[RoomProcess] 已从持久化恢复 {} 个房间",
            rooms.lock().await.len()
        );
    }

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

    loop {
        let (stream, addr) = match listener.accept().await {
            Ok(value) => value,
            Err(e) => {
                eprintln!("[RoomProcess] accept 失败: {e}");
                continue;
            }
        };
        let rooms = rooms.clone();
        let db = db.clone();
        let tk_rk = rk;
        let dk = dk.clone();
        let ek = ek.clone();
        let tls_identity = Arc::clone(&tls_identity);

        tokio::spawn(async move {
            let stream = match accept_relay_tls(stream, &tls_identity).await {
                Ok(stream) => stream,
                Err(e) => {
                    eprintln!("[RoomProcess] {addr} tls err: {e}");
                    return;
                }
            };
            if let Err(e) = dispatch_room(stream, rooms, &db, &tk_rk, &dk, &ek).await {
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
    dk: &Arc<ml_kem::DecapsulationKey<ml_kem::MlKem1024>>,
    ek: &Arc<ml_kem::EncapsulationKey<ml_kem::MlKem1024>>,
) -> Result<(), String> {
    let tk = crate::network::relay::crypto::relay_ecd_h(&mut stream).await?;

    let full_frame = transport::recv(&mut stream, &tk)
        .await
        .map_err(|e| e.to_string())?;
    if full_frame.is_empty() {
        return Ok(());
    }

    let cmd = *full_frame.first().ok_or("empty frame")?;
    let payload = full_frame.get(1..).unwrap_or(&[]);

    match cmd {
        CMD_ROOM_CREATE => {
            // 创建者首次连接，作为成员加入房间
            handle_room_create_with_payload(stream, tk, payload, rooms, db, rk, dk, ek).await?;
        }
        CMD_ROOM_JOIN => {
            // 受邀者加入房间
            handle_room_join_with_payload(stream, tk, payload, rooms, db, rk, dk, ek).await?;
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
            crate::network::relay::file::handle_file_download(&mut stream, tk, payload, &rooms, db, rk)
                .await?
        }
        CMD_FILE_RESUME => {
            crate::network::relay::file::handle_file_resume(&mut stream, tk, payload, &rooms, db, rk)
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
        CMD_KEY_BROADCAST => {
            let _ = (db, rk, dk, ek);
            handle_key_broadcast(&mut stream, tk, payload, &rooms).await?
        }
        CMD_GET_ROOM_KEY => handle_get_room_key(&mut stream, tk, payload, &rooms).await?,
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

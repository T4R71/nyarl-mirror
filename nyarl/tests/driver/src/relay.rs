//! 中继协议操作 — 对齐 nyarl 真实传输协议

use blake2::Digest;
use dryoc::dryocbox::NewByteArray;
use dryoc::dryocsecretbox::{DryocSecretBox, Key, Nonce};
use rand::RngCore;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use nyarl::room_protocol::{
    DevelopmentRoomCreateCapability, DevelopmentRoomGenesisCore,
    SignedDevelopmentRoomGenesis,
};

use crate::process::{
    CMD_CONFIG_UPDATE, CMD_FILE_DELETE, CMD_FILE_DOWNLOAD, CMD_FILE_LIST, CMD_FILE_RESUME,
    CMD_FILE_UPLOAD_DATA, CMD_FILE_UPLOAD_DONE, CMD_FILE_UPLOAD_INIT, CMD_INVITE_GEN,
    CMD_INVITE_REVOKE, CMD_ROOM_CREATE, CMD_ROOM_JOIN, CMD_ROOM_MSG, STATUS_ERR, STATUS_NOT_FOUND,
    STATUS_OK,
};

const MAX_FRAME: usize = 1_048_576;

static SEEDS_BY_PK: OnceLock<Mutex<HashMap<[u8; 32], [u8; 32]>>> = OnceLock::new();
static SEEDS_BY_PEER_ID: OnceLock<Mutex<HashMap<[u8; 32], [u8; 32]>>> = OnceLock::new();
static CREATE_CAPABILITIES: OnceLock<Mutex<HashMap<[u8; 16], DevelopmentRoomCreateCapability>>> =
    OnceLock::new();
static ROOM_GENESIS: OnceLock<Mutex<HashMap<[u8; 32], SignedDevelopmentRoomGenesis>>> =
    OnceLock::new();

pub trait DriverStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> DriverStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

pub type AnyStream = Box<dyn DriverStream>;

fn seeds_by_pk() -> &'static Mutex<HashMap<[u8; 32], [u8; 32]>> {
    SEEDS_BY_PK.get_or_init(|| Mutex::new(HashMap::new()))
}

fn seeds_by_peer_id() -> &'static Mutex<HashMap<[u8; 32], [u8; 32]>> {
    SEEDS_BY_PEER_ID.get_or_init(|| Mutex::new(HashMap::new()))
}

fn create_capabilities(
) -> &'static Mutex<HashMap<[u8; 16], DevelopmentRoomCreateCapability>> {
    CREATE_CAPABILITIES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn room_genesis_registry(
) -> &'static Mutex<HashMap<[u8; 32], SignedDevelopmentRoomGenesis>> {
    ROOM_GENESIS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn register_create_capability(
    capability: DevelopmentRoomCreateCapability,
) -> Result<(), String> {
    create_capabilities()
        .lock()
        .map_err(|_| "create capability registry poisoned".to_owned())?
        .insert(capability.token, capability);
    Ok(())
}

fn capability_for_token(
    token: &[u8; 16],
) -> Result<DevelopmentRoomCreateCapability, String> {
    create_capabilities()
        .lock()
        .map_err(|_| "create capability registry poisoned".to_owned())?
        .get(token)
        .cloned()
        .ok_or_else(|| "room creation capability is not registered".to_owned())
}

pub fn registered_create_capability(
    token: &[u8; 16],
) -> Result<DevelopmentRoomCreateCapability, String> {
    capability_for_token(token)
}

fn create_room_genesis(
    room_id: &[u8; 32],
    capability: &DevelopmentRoomCreateCapability,
) -> Result<SignedDevelopmentRoomGenesis, String> {
    if let Some(genesis) = room_genesis_registry()
        .lock()
        .map_err(|_| "room genesis registry poisoned".to_owned())?
        .get(room_id)
        .cloned()
    {
        return Ok(genesis);
    }

    let mut hasher = blake2::Blake2b512::new();
    hasher.update(b"nyarl-driver-room-auth-seed-v1");
    hasher.update(room_id);
    let digest = hasher.finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest[..32]);
    let signer = ed25519_dalek::SigningKey::from_bytes(&seed);
    let core = DevelopmentRoomGenesisCore::new(
        *room_id,
        capability.relay_tls_fingerprints.primary(),
        capability.relay_signing_public_key,
        capability.transport_policy,
        signer.verifying_key().to_bytes(),
    )?;
    let genesis = SignedDevelopmentRoomGenesis::sign(core, &signer)?;
    room_genesis_registry()
        .lock()
        .map_err(|_| "room genesis registry poisoned".to_owned())?
        .insert(*room_id, genesis.clone());
    Ok(genesis)
}

fn genesis_hash_for_room(room_id: &[u8; 32]) -> Result<[u8; 32], String> {
    room_genesis_registry()
        .lock()
        .map_err(|_| "room genesis registry poisoned".to_owned())?
        .get(room_id)
        .map(SignedDevelopmentRoomGenesis::hash)
        .ok_or_else(|| "room genesis is not registered".to_owned())
}

fn peer_id_of(pk: &[u8; 32]) -> [u8; 32] {
    let hash = blake2::Blake2b512::digest(pk);
    let mut peer_id = [0u8; 32];
    peer_id.copy_from_slice(&hash[..32]);
    peer_id
}

fn remember_identity(seed: [u8; 32], pk: [u8; 32]) {
    if let Ok(mut by_pk) = seeds_by_pk().lock() {
        by_pk.insert(pk, seed);
    }
    if let Ok(mut by_peer_id) = seeds_by_peer_id().lock() {
        by_peer_id.insert(peer_id_of(&pk), seed);
    }
}

fn seed_for_pk(pk: &[u8; 32]) -> Result<[u8; 32], String> {
    seeds_by_pk()
        .lock()
        .map_err(|_| "identity registry poisoned".to_string())?
        .get(pk)
        .copied()
        .ok_or_else(|| "identity seed not registered for pk".to_string())
}

fn seed_for_peer_id(peer_id: &[u8; 32]) -> Result<[u8; 32], String> {
    seeds_by_peer_id()
        .lock()
        .map_err(|_| "identity registry poisoned".to_string())?
        .get(peer_id)
        .copied()
        .ok_or_else(|| "identity seed not registered for peer id".to_string())
}

fn signature_message(cmd: u8, parts: &[&[u8]]) -> Vec<u8> {
    const DOMAIN: &[u8] = b"nyarl-relay-sig-v1";
    let capacity = DOMAIN.len().saturating_add(1).saturating_add(
        parts
            .iter()
            .map(|p| 4usize.saturating_add(p.len()))
            .sum::<usize>(),
    );
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(DOMAIN);
    out.push(cmd);
    for part in parts {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn sign_command(seed: &[u8; 32], cmd: u8, parts: &[&[u8]]) -> [u8; 64] {
    sign(seed, &signature_message(cmd, parts))
}

pub fn sign_relay_command(seed: &[u8; 32], cmd: u8, parts: &[&[u8]]) -> [u8; 64] {
    sign_command(seed, cmd, parts)
}

/// ECDH + 派生传输密钥
pub async fn ecdh_handshake(stream: &mut dyn DriverStream) -> Result<[u8; 32], String> {
    let eph_sk = x25519_dalek::EphemeralSecret::random_from_rng(rand_core::OsRng);
    let eph_pk = x25519_dalek::PublicKey::from(&eph_sk);

    // 中继管理进程、房间子进程都是首先生成公钥发送，所以客户端先接收
    let mut peer = [0u8; 32];
    stream
        .read_exact(&mut peer)
        .await
        .map_err(|e| format!("read pk: {e}"))?;
    stream
        .write_all(eph_pk.as_bytes())
        .await
        .map_err(|e| format!("write pk: {e}"))?;

    let shared = eph_sk.diffie_hellman(&x25519_dalek::PublicKey::from(peer));

    // 派生密钥: BLAKE2b(shared, "nyarl-transport-v1")[..32]
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(shared.as_bytes());
    hasher.update(b"nyarl-transport-v1");
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&hash[..32]);

    Ok(key)
}

/// 加密发送帧
pub async fn send_frame(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    data: &[u8],
) -> Result<(), String> {
    let k = Key::from(*key);
    let nonce = Nonce::generate();
    let boxed = DryocSecretBox::encrypt_to_vecbox(data, &nonce, &k);
    let ct = boxed.to_vec();

    stream
        .write_all(nonce.as_ref())
        .await
        .map_err(|e| format!("write nonce: {e}"))?;
    let len = u32::try_from(ct.len()).map_err(|_| "frame too large".to_string())?;
    stream
        .write_all(&len.to_le_bytes())
        .await
        .map_err(|e| format!("write len: {e}"))?;
    stream
        .write_all(&ct)
        .await
        .map_err(|e| format!("write ct: {e}"))?;
    Ok(())
}

/// 接收解密帧
pub async fn recv_frame(stream: &mut dyn DriverStream, key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; 24];
    stream
        .read_exact(&mut nonce_bytes)
        .await
        .map_err(|e| format!("read nonce: {e}"))?;
    let nonce = Nonce::from(nonce_bytes);

    let mut len_bytes = [0u8; 4];
    stream
        .read_exact(&mut len_bytes)
        .await
        .map_err(|e| format!("read len: {e}"))?;
    let ct_len = u32::from_le_bytes(len_bytes) as usize;
    if ct_len > MAX_FRAME {
        return Err(format!("frame too large: {ct_len}"));
    }

    let mut ct = vec![0u8; ct_len];
    stream
        .read_exact(&mut ct)
        .await
        .map_err(|e| format!("read ct: {e}"))?;

    let k = Key::from(*key);
    let boxed = DryocSecretBox::from_bytes(&ct).map_err(|e| format!("from_bytes: {e}"))?;
    boxed
        .decrypt_to_vec(&nonce, &k)
        .map_err(|e| format!("decrypt: {e}"))
}

/// 创建房间（中继管理进程）
pub async fn relay_create_room(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    create_token: &[u8; 16],
) -> Result<u16, String> {
    relay_create_room_with_config(stream, key, my_id, room_id, identity_pk, create_token, &[]).await
}

/// 创建房间，并携带可选房间配置 JSON。
pub async fn relay_create_room_with_config(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    create_token: &[u8; 16],
    config: &[u8],
) -> Result<u16, String> {
    let capability = capability_for_token(create_token)?;
    let genesis = create_room_genesis(room_id, &capability)?;
    let capability_bytes = capability.encode()?;
    let genesis_bytes = genesis.encode();
    let seed = seed_for_pk(identity_pk)?;
    let sig = sign_command(
        &seed,
        CMD_ROOM_CREATE,
        &[
            my_id,
            room_id,
            identity_pk,
            create_token,
            &capability_bytes,
            &genesis_bytes,
            config,
        ],
    );

    let mut payload = vec![CMD_ROOM_CREATE];
    payload.extend_from_slice(my_id);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(identity_pk);
    payload.extend_from_slice(create_token);
    payload.extend_from_slice(
        &u16::try_from(capability_bytes.len())
            .map_err(|_| "capability too large")?
            .to_le_bytes(),
    );
    payload.extend_from_slice(&capability_bytes);
    payload.extend_from_slice(
        &u16::try_from(genesis_bytes.len())
            .map_err(|_| "genesis too large")?
            .to_le_bytes(),
    );
    payload.extend_from_slice(&genesis_bytes);
    payload.extend_from_slice(&sig);
    let config_len = u16::try_from(config.len()).map_err(|_| "config too large")?;
    payload.extend_from_slice(&config_len.to_le_bytes());
    payload.extend_from_slice(config);

    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;

    if resp.is_empty() || resp[0] != STATUS_OK {
        return Err(format!("create failed: {:02x?}", resp.first()));
    }
    if resp.len() < 35 {
        return Err("manager create response too short".into());
    }
    Ok(u16::from_le_bytes([resp[1], resp[2]]))
}

/// 在 manager 已确认 ready 的房间端口完成第二阶段创建。
pub async fn room_create(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    create_token: &[u8; 16],
) -> Result<u16, String> {
    let capability = capability_for_token(create_token)?;
    let genesis = create_room_genesis(room_id, &capability)?;
    let capability_bytes = capability.encode()?;
    let genesis_bytes = genesis.encode();
    let seed = seed_for_pk(identity_pk)?;
    let sig = sign_command(
        &seed,
        CMD_ROOM_CREATE,
        &[
            my_id,
            room_id,
            identity_pk,
            create_token,
            &capability_bytes,
            &genesis_bytes,
            &[],
        ],
    );
    let mut payload = vec![CMD_ROOM_CREATE];
    payload.extend_from_slice(my_id);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(identity_pk);
    payload.extend_from_slice(create_token);
    payload.extend_from_slice(
        &u16::try_from(capability_bytes.len())
            .map_err(|_| "capability too large")?
            .to_le_bytes(),
    );
    payload.extend_from_slice(&capability_bytes);
    payload.extend_from_slice(
        &u16::try_from(genesis_bytes.len())
            .map_err(|_| "genesis too large")?
            .to_le_bytes(),
    );
    payload.extend_from_slice(&genesis_bytes);
    payload.extend_from_slice(&sig);
    payload.extend_from_slice(&0u16.to_le_bytes());
    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;
    if resp.first() != Some(&STATUS_OK) {
        return Err(format!("room create failed: {:02x?}", resp.first()));
    }
    if resp.len() < 3 {
        return Err("room create response too short".into());
    }
    Ok(u16::from_le_bytes([resp[1], resp[2]]))
}

/// 查询房间端口（中继管理进程 CMD_ROOM_JOIN）
pub async fn relay_query_room(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    invite_token: &[u8; 16],
) -> Result<u16, String> {
    let genesis_hash = genesis_hash_for_room(room_id)?;
    let seed = seed_for_pk(identity_pk)?;
    let sig = sign_command(
        &seed,
        CMD_ROOM_JOIN,
        &[my_id, room_id, identity_pk, invite_token, &genesis_hash],
    );

    let mut payload = vec![CMD_ROOM_JOIN];
    payload.extend_from_slice(my_id);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(identity_pk);
    payload.extend_from_slice(invite_token);
    payload.extend_from_slice(&genesis_hash);
    payload.extend_from_slice(&sig);

    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;

    if resp.is_empty() || resp[0] != STATUS_OK {
        let code = resp.first().copied().unwrap_or(0xff);
        return if code == STATUS_NOT_FOUND {
            Err("not found".into())
        } else {
            Err(format!("query failed: {:02x}", code))
        };
    }
    if resp.len() < 3 {
        return Err("resp too short".into());
    }
    Ok(u16::from_le_bytes([resp[1], resp[2]]))
}

/// 加入房间并返回历史条数
pub async fn room_join(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    invite_token: &[u8; 16],
) -> Result<u16, String> {
    let genesis_hash = genesis_hash_for_room(room_id)?;
    let seed = seed_for_pk(identity_pk)?;
    let sig = sign_command(
        &seed,
        CMD_ROOM_JOIN,
        &[my_id, room_id, identity_pk, invite_token, &genesis_hash],
    );

    let mut payload = vec![CMD_ROOM_JOIN];
    payload.extend_from_slice(my_id);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(identity_pk);
    payload.extend_from_slice(invite_token);
    payload.extend_from_slice(&genesis_hash);
    payload.extend_from_slice(&sig);

    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;

    if resp.is_empty() || resp[0] != STATUS_OK {
        return Err(format!(
            "join failed: {:02x}",
            resp.first().copied().unwrap_or(0xff)
        ));
    }
    // 响应: [STATUS_OK][history_count:2]
    let hist_count = if resp.len() >= 3 {
        u16::from_le_bytes([resp[1], resp[2]])
    } else {
        0
    };
    Ok(hist_count)
}

/// 生成邀请码（房间子进程，两帧）
pub async fn invite_gen(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    sender: &[u8; 32],
    room_id: &[u8; 32],
) -> Result<[u8; 16], String> {
    send_frame(stream, key, &[CMD_INVITE_GEN]).await?;

    let genesis_hash = genesis_hash_for_room(room_id)?;
    let seed = seed_for_peer_id(sender)?;
    let sig = sign_command(
        &seed,
        CMD_INVITE_GEN,
        &[sender, room_id, &genesis_hash],
    );

    let mut payload = Vec::with_capacity(160);
    payload.extend_from_slice(sender);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(&genesis_hash);
    payload.extend_from_slice(&sig);
    send_frame(stream, key, &payload).await?;

    let resp = recv_frame(stream, key).await?;
    if resp.is_empty() || resp[0] != STATUS_OK {
        return Err(format!(
            "invite gen failed: {:02x}",
            resp.first().copied().unwrap_or(0xff)
        ));
    }
    if resp.len() != 33 {
        return Err("invite resp too short".into());
    }
    let mut token = [0u8; 16];
    token.copy_from_slice(&resp[1..17]);
    Ok(token)
}

/// 发送房间消息并收 ACK
pub async fn room_send_msg(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    peer_id: &[u8; 32],
    room_id: &[u8; 32],
    sig: &[u8; 64],
    text: &[u8],
) -> Result<u8, String> {
    send_frame(stream, key, &[CMD_ROOM_MSG]).await?;

    let mut payload = Vec::new();
    payload.extend_from_slice(peer_id);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(sig);
    let dl = u32::try_from(text.len()).map_err(|_| "text too large")?;
    payload.extend_from_slice(&dl.to_le_bytes());
    payload.extend_from_slice(text);
    send_frame(stream, key, &payload).await?;

    let ack = recv_frame(stream, key).await?;
    Ok(ack.first().copied().unwrap_or(0xff))
}

#[allow(clippy::too_many_arguments)]
pub async fn file_upload_init(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    seed: &[u8; 32],
    sender: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    name: &str,
    size: u64,
    chunk_size: u32,
    total_chunks: u32,
    wrapped_key: &[u8],
    root_hash: &[u8; 32],
) -> Result<u8, String> {
    let mut sig_data = Vec::new();
    sig_data.extend_from_slice(file_id);
    sig_data.extend_from_slice(room_id);
    sig_data.extend_from_slice(sender);
    sig_data.extend_from_slice(name.as_bytes());
    sig_data.extend_from_slice(&size.to_le_bytes());
    sig_data.extend_from_slice(&chunk_size.to_le_bytes());
    sig_data.extend_from_slice(root_hash);
    let sig = sign(seed, &sig_data);

    let mut payload = vec![CMD_FILE_UPLOAD_INIT];
    payload.extend_from_slice(sender);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(file_id);
    payload.extend_from_slice(&sig);
    let name_len = u16::try_from(name.len()).map_err(|_| "name too long")?;
    payload.extend_from_slice(&name_len.to_le_bytes());
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(&size.to_le_bytes());
    payload.extend_from_slice(&chunk_size.to_le_bytes());
    payload.extend_from_slice(&total_chunks.to_le_bytes());
    let wk_len = u16::try_from(wrapped_key.len()).map_err(|_| "wrapped key too long")?;
    payload.extend_from_slice(&wk_len.to_le_bytes());
    payload.extend_from_slice(wrapped_key);
    payload.push(32);
    payload.extend_from_slice(root_hash);

    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;
    Ok(resp.first().copied().unwrap_or(0xff))
}

#[allow(clippy::too_many_arguments)]
pub async fn file_upload_data(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    seed: &[u8; 32],
    sender: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    chunk_idx: u32,
    data: &[u8],
) -> Result<u8, String> {
    let chunk_idx_bytes = chunk_idx.to_le_bytes();
    let sig = sign_command(
        seed,
        CMD_FILE_UPLOAD_DATA,
        &[sender, room_id, file_id, &chunk_idx_bytes, data],
    );
    let mut payload = vec![CMD_FILE_UPLOAD_DATA];
    payload.extend_from_slice(sender);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(file_id);
    payload.extend_from_slice(&chunk_idx_bytes);
    payload.extend_from_slice(&sig);
    payload.extend_from_slice(data);
    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;
    Ok(resp.first().copied().unwrap_or(0xff))
}

pub async fn file_upload_done(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    seed: &[u8; 32],
    sender: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
) -> Result<u8, String> {
    let sig = sign_command(seed, CMD_FILE_UPLOAD_DONE, &[sender, room_id, file_id]);
    let mut payload = vec![CMD_FILE_UPLOAD_DONE];
    payload.extend_from_slice(sender);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(file_id);
    payload.extend_from_slice(&sig);
    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;
    Ok(resp.first().copied().unwrap_or(0xff))
}

pub async fn file_list(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    seed: &[u8; 32],
    sender: &[u8; 32],
    room_id: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let sig = sign_command(seed, CMD_FILE_LIST, &[sender, room_id]);
    let mut payload = vec![CMD_FILE_LIST];
    payload.extend_from_slice(sender);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(&sig);
    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;
    if resp.first() != Some(&STATUS_OK) || resp.len() < 5 {
        return Err(format!("list failed: {:02x?}", resp.first()));
    }
    let len = u32::from_le_bytes(
        resp.get(1..5)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("list len missing")?,
    ) as usize;
    let end = 5usize.checked_add(len).ok_or("list len overflow")?;
    Ok(resp.get(5..end).ok_or("list truncated")?.to_vec())
}

pub async fn file_download(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    seed: &[u8; 32],
    sender: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    chunk_idx: u32,
) -> Result<Vec<u8>, String> {
    let chunk_idx_bytes = chunk_idx.to_le_bytes();
    let sig = sign_command(
        seed,
        CMD_FILE_DOWNLOAD,
        &[sender, room_id, file_id, &chunk_idx_bytes],
    );
    let mut payload = vec![CMD_FILE_DOWNLOAD];
    payload.extend_from_slice(sender);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(file_id);
    payload.extend_from_slice(&chunk_idx_bytes);
    payload.extend_from_slice(&sig);
    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;
    if resp.first() != Some(&STATUS_OK) {
        return Err(format!("download failed: {:02x?}", resp.first()));
    }
    Ok(resp.get(1..).unwrap_or(&[]).to_vec())
}

pub async fn file_resume(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    seed: &[u8; 32],
    sender: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
) -> Result<Vec<u32>, String> {
    let sig = sign_command(seed, CMD_FILE_RESUME, &[sender, room_id, file_id]);
    let mut payload = vec![CMD_FILE_RESUME];
    payload.extend_from_slice(sender);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(file_id);
    payload.extend_from_slice(&sig);
    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;
    if resp.first() != Some(&STATUS_OK) || resp.len() < 5 {
        return Err(format!("resume failed: {:02x?}", resp.first()));
    }
    let count = u32::from_le_bytes(
        resp.get(1..5)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("resume count missing")?,
    ) as usize;
    let mut out = Vec::with_capacity(count);
    let mut pos = 5usize;
    for _ in 0..count {
        let next = pos.checked_add(4).ok_or("resume overflow")?;
        let idx = u32::from_le_bytes(
            resp.get(pos..next)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("resume idx missing")?,
        );
        out.push(idx);
        pos = next;
    }
    Ok(out)
}

pub async fn file_delete(
    stream: &mut dyn DriverStream,
    key: &[u8; 32],
    seed: &[u8; 32],
    sender: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
) -> Result<u8, String> {
    let mut sig_data = Vec::new();
    sig_data.extend_from_slice(file_id);
    sig_data.extend_from_slice(room_id);
    sig_data.extend_from_slice(sender);
    let sig = sign(seed, &sig_data);
    let mut payload = vec![CMD_FILE_DELETE];
    payload.extend_from_slice(sender);
    payload.extend_from_slice(room_id);
    payload.extend_from_slice(file_id);
    payload.extend_from_slice(&sig);
    send_frame(stream, key, &payload).await?;
    let resp = recv_frame(stream, key).await?;
    Ok(resp.first().copied().unwrap_or(0xff))
}

/// 接收 raw 消息帧（serve_room_member 格式 [len:4][data]）
pub async fn recv_raw_msg(stream: &mut dyn DriverStream) -> Result<Vec<u8>, String> {
    let mut lb = [0u8; 4];
    stream
        .read_exact(&mut lb)
        .await
        .map_err(|e| format!("raw len: {e}"))?;
    let len = u32::from_le_bytes(lb) as usize;
    if len > MAX_FRAME {
        return Err("raw msg too large".into());
    }
    let mut data = vec![0u8; len];
    stream
        .read_exact(&mut data)
        .await
        .map_err(|e| format!("raw data: {e}"))?;
    Ok(data)
}

/// 生成身份密钥对
pub fn generate_identity() -> ([u8; 32], [u8; 32]) {
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    remember_identity(seed, pk);
    (seed, pk)
}

/// 对消息签名
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    let sk = ed25519_dalek::SigningKey::from_bytes(seed);
    sk.sign(msg).to_bytes()
}

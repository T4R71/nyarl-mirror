//! relay — 群聊房间服务 + 加密 mailbox
//!
//! TLS pinned 外层连接 + 内层 `relay_auth_handshake` 与 XChaCha20-Poly1305 帧。
//! 持久化使用 fjall 并通过 `sealed_box` 加密敏感数据。

pub mod crypto;
pub mod file;
pub mod mailbox;
pub mod manager;
pub(crate) mod paths;
pub mod protocol;
pub mod room;

pub(crate) use crypto::{
    relay_auth_handshake, relay_decrypt_recv, relay_encrypt_send, HandshakeRole,
};
pub use crypto::RelayChannel;
pub(crate) use crypto::{relay_signing_key_path, RelaySigningIdentity};
pub use manager::run_manager;

use crate::crypto::identity::Identity;
use crate::network::node::AsyncStream;
use crate::network::tls::{
    accept_tls_server, connect_tls_pinned_set, Fingerprint, FingerprintAlgorithm, FingerprintSet,
    TlsCertIdentity,
};
use crate::room_protocol::{
    DevelopmentRoomCreateCapability, DevelopmentRoomInviteCore, SignedDevelopmentRoomGenesis,
};
use std::path::PathBuf;

use tokio::io::{AsyncRead, AsyncWrite};

/// 文件上传元数据（用于减少 `relay_file_upload_init` 参数数量）
pub struct FileUploadMeta<'a> {
    pub name: &'a str,
    pub size: u64,
    pub total_chunks: u32,
    pub wrapped_key: &'a [u8],
}

/// 中继房间上下文（relay_addr + my_id + room_id 三元组）
pub struct RelayCtx<'a> {
    pub relay_addr: &'a str,
    pub tls_fingerprint: FingerprintSet,
    pub my_id: &'a [u8; 32],
    pub room_id: &'a [u8; 32],
    /// 房间的 relay 长期签名公钥，建房/入房时从 genesis 固定。
    pub relay_signing_public_key: &'a [u8; 32],
}

/// relay 的 TLS 证书与私钥路径：拼在数据根下。
///
/// 旧位置（进程当前目录）的两份文件在这里就位（幂等，见 [`paths`]）。
///
/// # Errors
///
/// 建数据目录或迁移旧文件失败（旧副本保留）时返回错误。
pub(crate) fn relay_tls_cert_paths() -> Result<(PathBuf, PathBuf), String> {
    paths::prepare_relay_tls_identity_paths()
}

pub(crate) fn load_relay_tls_identity() -> Result<TlsCertIdentity, String> {
    let (cert_path, key_path) = relay_tls_cert_paths()?;
    TlsCertIdentity::load_or_generate(
        cert_path,
        key_path,
        vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            "::1".to_owned(),
        ],
        FingerprintAlgorithm::Sha256,
    )
    .map_err(|e| format!("relay tls identity: {e}"))
}

pub(crate) async fn accept_relay_tls(
    stream: tokio::net::TcpStream,
    cert_identity: &TlsCertIdentity,
) -> Result<Box<dyn AsyncStream>, String> {
    accept_tls_server(stream, cert_identity)
        .await
        .map(|stream| {
            let stream: Box<dyn AsyncStream> = Box::new(stream);
            stream
        })
        .map_err(|e| format!("relay tls accept: {e}"))
}

pub(crate) async fn connect_relay_tls(
    host: &str,
    port: u16,
    use_tor: bool,
    tls_fingerprint: FingerprintSet,
) -> Result<Box<dyn AsyncStream>, String> {
    let stream = crate::network::tor::connect_with_tor(host, port, use_tor)
        .await
        .map_err(|e| format!("relay connect: {e}"))?;
    connect_tls_pinned_set(stream, host, Some(tls_fingerprint))
        .await
        .map(|stream| -> Box<dyn AsyncStream> { Box::new(stream) })
        .map_err(|e| format!("relay tls connect: {e}"))
}

/// manager 创建/查询响应的定长前缀：状态字节 + 房间端口 + 房间 TLS 指纹。
const MANAGER_ROOM_RESPONSE_BASE_LEN: usize = 1 + 2 + 32;
/// 房间子进程创建响应前缀：状态字节 + 历史条数。
const ROOM_CREATE_RESPONSE_BASE_LEN: usize = 1 + 2;
/// 房间子进程加入响应前缀：状态字节 + 历史条数 + 创建者 peer id + 创建者身份公钥。
const ROOM_JOIN_RESPONSE_BASE_LEN: usize = 1 + 2 + 32 + 32;

/// 从 manager 响应里取「下一张证书指纹」通告。
///
/// 通告紧跟定长前缀，签名必须由 relay 长期签名身份签出（链到 genesis 里的锚点）；
/// 无尾部字节返回 `None`，有尾部但格式或签名不对则失败关闭。
fn parse_tls_next_fingerprint_announcement(
    response: &[u8],
    base_len: usize,
    relay_signing_public_key: &[u8; 32],
    room_id: &[u8; 32],
) -> Result<Option<[u8; 32]>, String> {
    let Some(announcement) = response.get(base_len..) else {
        return Ok(None);
    };
    if announcement.is_empty() {
        return Ok(None);
    }
    if announcement.len() != crate::network::relay::crypto::TLS_NEXT_FINGERPRINT_ANNOUNCEMENT_LEN
        || announcement[0] != crate::network::relay::crypto::TLS_NEXT_FINGERPRINT_ANNOUNCE_TAG
    {
        return Err("manager TLS fingerprint announcement is malformed".into());
    }
    let next: [u8; 32] = announcement
        .get(1..33)
        .ok_or("bad next TLS fingerprint")?
        .try_into()
        .map_err(|_e| "next TLS fingerprint parse")?;
    if next.iter().all(|byte| *byte == 0) {
        return Err("manager TLS fingerprint announcement is all zero".into());
    }
    // 与 cert_identity 的前缀一致：签名区从标签后第 33 字节开始。
    let signature: [u8; 64] = announcement
        .get(33..97)
        .ok_or("bad announcement signature")?
        .try_into()
        .map_err(|_e| "announcement signature parse")?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(relay_signing_public_key)
        .map_err(|_| "relay signing public key is invalid".to_owned())?;
    let message = crate::network::relay::crypto::tls_next_fingerprint_message(room_id, &next);
    key.verify_strict(&message, &ed25519_dalek::Signature::from_bytes(&signature))
        .map_err(|_| "manager TLS fingerprint announcement has a bad signature".to_owned())?;
    Ok(Some(next))
}

fn format_relay_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 客户端侧认证握手：只有拿到 `expected_relay_key` 作为信任锚才发起连接。
pub(crate) async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    identity: &Identity,
    expected_relay_key: &[u8; 32],
    channel: RelayChannel,
) -> Result<crate::network::transport::Channel, String> {
    let handshake = relay_auth_handshake(
        stream,
        HandshakeRole::Client {
            identity,
            expected_relay_key,
            channel,
        },
    )
    .await?;
    Ok(crate::network::transport::Channel::client(
        &handshake.transport_key,
    ))
}

/// 客户端到中继的认证握手（供集成测试、自动化客户端使用）。
///
/// 只向外暴露三样东西：本端长期身份种子、连接用途、中继长期签名公钥。
/// `expected_relay_signing_key` 是必需的信任锚：中继在第二趟里用自己的长期
/// Ed25519 私钥签署 transcript，锚不符即握手失败。这里没有默认值，也没有
/// 跳过校验的分支；全零锚直接拒绝，避免「锚没配上也算过」。
///
/// 内部实现就是这一条握手，不另起一份。返回的通道用于
/// [`crate::network::transport::send`] / [`crate::network::transport::recv`]。
///
/// # Errors
///
/// 信任锚为零、身份种子无效、对端签名校验失败、字节流不符时返回错误。
pub async fn relay_client_handshake<S>(
    stream: &mut S,
    identity_seed: &[u8; 32],
    channel: RelayChannel,
    expected_relay_signing_key: &[u8; 32],
) -> Result<crate::network::transport::Channel, String>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    if expected_relay_signing_key.iter().all(|byte| *byte == 0) {
        return Err("relay signing key anchor must not be all zero".to_owned());
    }
    let identity = Identity::from_seed(identity_seed)
        .map_err(|error| format!("client identity: {error}"))?;
    client_handshake(stream, &identity, expected_relay_signing_key, channel).await
}

fn relay_signature(identity: &Identity, cmd: u8, parts: &[&[u8]]) -> [u8; 64] {
    identity
        .sign(&protocol::signature_message(cmd, parts))
        .to_bytes()
}

fn room_create_request(
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    capability: &DevelopmentRoomCreateCapability,
    genesis: &SignedDevelopmentRoomGenesis,
    identity: &Identity,
    config: &[u8],
) -> Result<Vec<u8>, String> {
    let capability_bytes = capability.encode()?;
    let genesis_bytes = genesis.encode();
    let capability_len = u16::try_from(capability_bytes.len())
        .map_err(|_| "room creation capability is too large".to_owned())?;
    let genesis_len =
        u16::try_from(genesis_bytes.len()).map_err(|_| "room genesis is too large".to_owned())?;
    let config_len =
        u16::try_from(config.len()).map_err(|_| "room configuration is too large".to_owned())?;
    let signature = relay_signature(
        identity,
        protocol::CMD_ROOM_CREATE,
        &[
            my_id,
            room_id,
            identity_pk,
            &capability.token,
            &capability_bytes,
            &genesis_bytes,
            config,
        ],
    );
    let mut request = vec![protocol::CMD_ROOM_CREATE];
    request.extend_from_slice(my_id);
    request.extend_from_slice(room_id);
    request.extend_from_slice(identity_pk);
    request.extend_from_slice(&capability.token);
    request.extend_from_slice(&capability_len.to_le_bytes());
    request.extend_from_slice(&capability_bytes);
    request.extend_from_slice(&genesis_len.to_le_bytes());
    request.extend_from_slice(&genesis_bytes);
    request.extend_from_slice(&signature);
    request.extend_from_slice(&config_len.to_le_bytes());
    request.extend_from_slice(config);
    Ok(request)
}

fn room_join_request(
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    invite_token: &[u8; 16],
    genesis_hash: &[u8; 32],
    identity: &Identity,
) -> Vec<u8> {
    let signature = relay_signature(
        identity,
        protocol::CMD_ROOM_JOIN,
        &[my_id, room_id, identity_pk, invite_token, genesis_hash],
    );
    let mut request = vec![protocol::CMD_ROOM_JOIN];
    request.extend_from_slice(my_id);
    request.extend_from_slice(room_id);
    request.extend_from_slice(identity_pk);
    request.extend_from_slice(invite_token);
    request.extend_from_slice(genesis_hash);
    request.extend_from_slice(&signature);
    request
}

// -- 公共客户端 API --

/// # Errors
///
/// 网络或协议错误时返回。
///
/// # Panics
///
/// 数据切片不完整时可能 panic。
#[allow(clippy::too_many_arguments)]
pub async fn relay_create_room(
    relay_addr: &str,
    tls_fingerprint: FingerprintSet,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    capability: &DevelopmentRoomCreateCapability,
    identity: &Identity,
    genesis: &SignedDevelopmentRoomGenesis,
) -> Result<
    (
        Box<dyn crate::network::node::AsyncStream>,
        Vec<([u8; 32], Vec<u8>)>,
        String,
        crate::network::transport::Channel,
        Option<[u8; 32]>,
    ),
    String,
> {
    genesis.verify()?;
    let now_ms = crate::room_protocol::unix_time_ms()?;
    capability.validate_at(now_ms)?;
    if &genesis.core.room_id != room_id
        || !tls_fingerprint.matches(&genesis.core.primary_relay_tls_fingerprint())
        || genesis.core.relay_tls_fingerprints != capability.relay_tls_fingerprints
        || genesis.core.transport_policy != capability.transport_policy
    {
        return Err("room creation request does not match its capability and genesis".into());
    }
    let use_tor = genesis.core.transport_policy.requires_tor();
    let header = room_create_request(
        my_id,
        room_id,
        identity_pk,
        capability,
        genesis,
        identity,
        &[],
    )?;
    // -- 阶段1: 向 Manager 获取房间子进程端口 --
    let (relay_host, relay_port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    if relay_host != capability.relay_host || relay_port != capability.relay_port {
        return Err("relay address does not match the room creation capability".into());
    }

    let room_port: u16;
    // 中继在认证握手成功后通告的「下一张证书」指纹（签名覆盖，验不过不采纳）。
    let mut announced: Option<[u8; 32]>;
    {
        let mut mgr_stream = connect_relay_tls(relay_host, relay_port, use_tor, tls_fingerprint)
            .await
            .map_err(|e| format!("manager connect: {e}"))?;
        let tk = client_handshake(
            &mut mgr_stream,
            identity,
            &genesis.core.relay_signing_public_key,
            RelayChannel::Manager,
        )
        .await?;
        relay_encrypt_send(&mut mgr_stream, &tk, &header).await?;
        let ok = relay_decrypt_recv(&mut mgr_stream, &tk).await?;
        if ok.first() != Some(&0x00) {
            return Err("manager create failed".into());
        }        if ok.len() < 35 {
            return Err("manager response too short".into());
        }
        room_port = u16::from_le_bytes(
            ok.get(1..3)
                .ok_or("bad port")?
                .try_into()
                .map_err(|_e| "port parse")?,
        );
        let room_fp: Fingerprint = ok
            .get(3..35)
            .ok_or("bad fingerprint")?
            .try_into()
            .map_err(|_e| "fingerprint parse")?;
        if !tls_fingerprint.matches(&room_fp) {
            return Err("manager returned unexpected TLS fingerprint".into());
        }
        announced = parse_tls_next_fingerprint_announcement(
            &ok,
            MANAGER_ROOM_RESPONSE_BASE_LEN,
            &genesis.core.relay_signing_public_key,
            room_id,
        )?;
    } // mgr_stream dropped here

    // -- 阶段2: 连接已由 manager 显式确认 TLS-ready 的房间子进程完成创建 --
    let mut room_stream = connect_relay_tls(relay_host, room_port, use_tor, tls_fingerprint)
        .await
        .map_err(|e| format!("room connect: {e}"))?;
    let tk = client_handshake(
        &mut room_stream,
        identity,
        &genesis.core.relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    relay_encrypt_send(&mut room_stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut room_stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("room create failed".into());
    }
    if ok.len() < ROOM_CREATE_RESPONSE_BASE_LEN {
        return Err("room create response too short".into());
    }
    if let Some(next) = parse_tls_next_fingerprint_announcement(
        &ok,
        ROOM_CREATE_RESPONSE_BASE_LEN,
        &genesis.core.relay_signing_public_key,
        room_id,
    )? {
        announced = Some(next);
    }
    let history_count = usize::from(u16::from_le_bytes(
        ok.get(1..3)
            .ok_or("resp short")?
            .try_into()
            .map_err(|_e| "bad history count".to_owned())?,
    ));
    let mut history = Vec::new();
    for _ in 0..history_count {
        let frame = relay_decrypt_recv(&mut room_stream, &tk).await?;
        if frame.len() >= 32 {
            let mut sender = [0u8; 32];
            sender.copy_from_slice(frame.get(..32).ok_or("frame short")?);
            history.push((sender, frame.get(32..).ok_or("frame short")?.to_vec()));
        }
    }
    Ok((
        room_stream,
        history,
        format_relay_endpoint(relay_host, room_port),
        tk,
        announced,
    ))
}

/// # Errors
///
/// 网络或协议错误时返回。
#[allow(clippy::too_many_arguments)]
pub async fn relay_join_room(
    relay_addr: &str,
    tls_fingerprint: FingerprintSet,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    invite_token: &[u8; 16],
    identity: &Identity,
    genesis: &SignedDevelopmentRoomGenesis,
) -> Result<
    (
        Box<dyn crate::network::node::AsyncStream>,
        Vec<([u8; 32], Vec<u8>)>,
        String,
        [u8; 32],
        [u8; 32],
        crate::network::transport::Channel,
        Option<[u8; 32]>,
    ),
    String,
> {
    genesis.verify()?;
    if &genesis.core.room_id != room_id
        || !tls_fingerprint.matches(&genesis.core.primary_relay_tls_fingerprint())
    {
        return Err("room join request does not match its genesis".into());
    }
    let genesis_hash = genesis.hash();
    let use_tor = genesis.core.transport_policy.requires_tor();
    let header = room_join_request(
        my_id,
        room_id,
        identity_pk,
        invite_token,
        &genesis_hash,
        identity,
    );
    let (relay_host, relay_port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;

    // -- 阶段1: 向 Manager 查询房间子进程端口 --
    let room_port: u16;
    // 中继在认证握手成功后通告的「下一张证书」指纹（签名覆盖，验不过不采纳）。
    let mut announced: Option<[u8; 32]>;
    {
        let mut mgr_stream = connect_relay_tls(relay_host, relay_port, use_tor, tls_fingerprint)
            .await
            .map_err(|e| format!("manager connect: {e}"))?;
        let tk = client_handshake(
            &mut mgr_stream,
            identity,
            &genesis.core.relay_signing_public_key,
            RelayChannel::Manager,
        )
        .await?;
        relay_encrypt_send(&mut mgr_stream, &tk, &header).await?;
        let ok = relay_decrypt_recv(&mut mgr_stream, &tk).await?;
        if ok.first() != Some(&0x00) {
            return Err("manager query failed".into());
        }
        if ok.len() < 35 {
            return Err("manager response too short".into());
        }
        room_port = u16::from_le_bytes(
            ok.get(1..3)
                .ok_or("bad port")?
                .try_into()
                .map_err(|_e| "port parse")?,
        );
        let room_fp: Fingerprint = ok
            .get(3..35)
            .ok_or("bad fingerprint")?
            .try_into()
            .map_err(|_e| "fingerprint parse")?;
        if !tls_fingerprint.matches(&room_fp) {
            return Err("manager returned unexpected TLS fingerprint".into());
        }
        announced = parse_tls_next_fingerprint_announcement(
            &ok,
            MANAGER_ROOM_RESPONSE_BASE_LEN,
            &genesis.core.relay_signing_public_key,
            room_id,
        )?;
    } // mgr_stream dropped

    // -- 阶段2: 连接房间子进程加入 --
    let mut room_stream = connect_relay_tls(relay_host, room_port, use_tor, tls_fingerprint)
        .await
        .map_err(|e| format!("room connect: {e}"))?;
    let tk = client_handshake(
        &mut room_stream,
        identity,
        &genesis.core.relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    relay_encrypt_send(&mut room_stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut room_stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("room join failed".into());
    }
    if ok.len() < ROOM_JOIN_RESPONSE_BASE_LEN {
        return Err("join response too short".into());
    }
    if let Some(next) = parse_tls_next_fingerprint_announcement(
        &ok,
        ROOM_JOIN_RESPONSE_BASE_LEN,
        &genesis.core.relay_signing_public_key,
        room_id,
    )? {
        announced = Some(next);
    }
    let history_count = usize::from(u16::from_le_bytes(
        ok.get(1..3)
            .ok_or("resp short")?
            .try_into()
            .map_err(|_e| "bad history count".to_owned())?,
    ));
    let creator_peer_id: [u8; 32] = ok
        .get(3..35)
        .ok_or("creator peer id missing")?
        .try_into()
        .map_err(|_e| "creator peer id invalid".to_owned())?;
    let creator_identity_pk: [u8; 32] = ok
        .get(35..67)
        .ok_or("creator identity missing")?
        .try_into()
        .map_err(|_e| "creator identity invalid".to_owned())?;
    let mut history = Vec::with_capacity(history_count);
    for _ in 0..history_count {
        let frame = relay_decrypt_recv(&mut room_stream, &tk).await?;
        if frame.len() >= 32 {
            let mut sender = [0u8; 32];
            sender.copy_from_slice(frame.get(..32).ok_or("frame short")?);
            history.push((sender, frame.get(32..).ok_or("frame short")?.to_vec()));
        }
    }
    Ok((
        room_stream,
        history,
        format_relay_endpoint(relay_host, room_port),
        creator_peer_id,
        creator_identity_pk,
        tk,
        announced,
    ))
}

/// Rejoin a room directly through its previously resolved room endpoint.
#[allow(clippy::too_many_arguments)]
pub async fn relay_rejoin_room(
    room_endpoint: &str,
    tls_fingerprint: FingerprintSet,
    relay_signing_public_key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    genesis_hash: &[u8; 32],
    identity: &Identity,
    use_tor: bool,
) -> Result<
    (
        Box<dyn crate::network::node::AsyncStream>,
        Vec<([u8; 32], Vec<u8>)>,
        [u8; 32],
        [u8; 32],
        crate::network::transport::Channel,
    ),
    String,
> {
    let reconnect_token = [0u8; 16];
    let header = room_join_request(
        my_id,
        room_id,
        identity_pk,
        &reconnect_token,
        genesis_hash,
        identity,
    );
    let (host, port) = crate::network::tor::parse_host_port(room_endpoint)
        .map_err(|e| format!("room endpoint parse: {e}"))?;
    let mut room_stream = connect_relay_tls(host, port, use_tor, tls_fingerprint).await?;
    let tk = client_handshake(
        &mut room_stream,
        identity,
        relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    relay_encrypt_send(&mut room_stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut room_stream, &tk).await?;
    if ok.first() != Some(&protocol::STATUS_OK) || ok.len() < 67 {
        return Err("room rejoin failed".into());
    }
    let history_count = usize::from(u16::from_le_bytes(
        ok.get(1..3)
            .ok_or("resp short")?
            .try_into()
            .map_err(|_e| "bad history count".to_owned())?,
    ));
    let creator_peer_id: [u8; 32] = ok
        .get(3..35)
        .ok_or("creator peer id missing")?
        .try_into()
        .map_err(|_e| "creator peer id invalid".to_owned())?;
    let creator_identity_pk: [u8; 32] = ok
        .get(35..67)
        .ok_or("creator identity missing")?
        .try_into()
        .map_err(|_e| "creator identity invalid".to_owned())?;
    let mut history = Vec::with_capacity(history_count);
    for _ in 0..history_count {
        let frame = relay_decrypt_recv(&mut room_stream, &tk).await?;
        if frame.len() >= 32 {
            let mut sender = [0u8; 32];
            sender.copy_from_slice(frame.get(..32).ok_or("frame short")?);
            history.push((sender, frame.get(32..).ok_or("frame short")?.to_vec()));
        }
    }
    Ok((room_stream, history, creator_peer_id, creator_identity_pk, tk))
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_send_room_msg(
    relay_addr: &str,
    tls_fingerprint: FingerprintSet,
    relay_signing_public_key: &[u8; 32],
    sender: &[u8; 32],
    room_id: &[u8; 32],
    data: &[u8],
    identity: &Identity,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(host, port, use_tor, tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    let mut header = vec![0x12u8];
    header.extend_from_slice(sender);
    header.extend_from_slice(room_id);
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(sender);
    sig_payload.extend_from_slice(room_id);
    sig_payload.extend_from_slice(data);
    let signature = identity.sign(&sig_payload);
    header.extend_from_slice(&signature.to_bytes());
    header.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    header.extend_from_slice(data);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("send failed".into());
    }
    Ok(())
}

pub fn peer_id(identity: &Identity) -> [u8; 32] {
    crate::crypto::kdf::peer_id_from_pk(identity.verifying_key.as_bytes())
}

/// # Errors
///
/// 网络或协议错误时返回。
/// # Panics
///
/// 数据切片不完整时可能 panic。
pub async fn relay_file_upload_init(
    ctx: &RelayCtx<'_>,
    file_id: &[u8; 16],
    meta: &FileUploadMeta<'_>,
    identity: &Identity,
    root_hash: &[u8; 32],
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(ctx.relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(host, port, use_tor, ctx.tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        ctx.relay_signing_public_key,
        RelayChannel::Room(*ctx.room_id),
    )
    .await?;
    let mut header = vec![0x13u8];
    header.extend_from_slice(ctx.my_id);
    header.extend_from_slice(ctx.room_id);
    header.extend_from_slice(file_id);
    let sig_payload = {
        let mut s = Vec::new();
        s.extend_from_slice(file_id);
        s.extend_from_slice(ctx.room_id);
        s.extend_from_slice(ctx.my_id);
        s.extend_from_slice(meta.name.as_bytes());
        s.extend_from_slice(&meta.size.to_le_bytes());
        s.extend_from_slice(&crate::service::file::ROOM_FILE_CHUNK_SIZE.to_le_bytes());
        s.extend_from_slice(&meta.total_chunks.to_le_bytes());
        s.extend_from_slice(meta.wrapped_key);
        s.extend_from_slice(root_hash);
        s
    };
    let sig = identity.sign(&sig_payload);
    header.extend_from_slice(&sig.to_bytes());
    let nb = meta.name.as_bytes();
    header.extend_from_slice(&u16::try_from(nb.len()).unwrap_or(u16::MAX).to_le_bytes());
    header.extend_from_slice(nb);
    header.extend_from_slice(&meta.size.to_le_bytes());
    header.extend_from_slice(&crate::service::file::ROOM_FILE_CHUNK_SIZE.to_le_bytes());
    header.extend_from_slice(&meta.total_chunks.to_le_bytes());
    header.extend_from_slice(
        &u16::try_from(meta.wrapped_key.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    header.extend_from_slice(meta.wrapped_key);
    header.push(32u8);
    header.extend_from_slice(root_hash);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("upload init failed".into());
    }
    Ok(())
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_file_upload_data(
    ctx: &RelayCtx<'_>,
    file_id: &[u8; 16],
    chunk_idx: u32,
    data: &[u8],
    identity: &Identity,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(ctx.relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(host, port, use_tor, ctx.tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        ctx.relay_signing_public_key,
        RelayChannel::Room(*ctx.room_id),
    )
    .await?;
    let mut header = vec![0x14u8];
    header.extend_from_slice(ctx.my_id);
    header.extend_from_slice(ctx.room_id);
    header.extend_from_slice(file_id);
    let chunk_idx_bytes = chunk_idx.to_le_bytes();
    header.extend_from_slice(&chunk_idx_bytes);
    let sig = relay_signature(
        identity,
        protocol::CMD_FILE_UPLOAD_DATA,
        &[ctx.my_id, ctx.room_id, file_id, &chunk_idx_bytes, data],
    );
    header.extend_from_slice(&sig);
    header.extend_from_slice(data);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("upload data failed".into());
    }
    Ok(())
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_file_upload_done(
    relay_addr: &str,
    tls_fingerprint: FingerprintSet,
    relay_signing_public_key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    identity: &Identity,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(host, port, use_tor, tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    let mut header = vec![0x15u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(file_id);
    let sig = relay_signature(
        identity,
        protocol::CMD_FILE_UPLOAD_DONE,
        &[my_id, room_id, file_id],
    );
    header.extend_from_slice(&sig);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("upload done failed".into());
    }
    Ok(())
}

/// # Errors
///
/// 网络或协议错误时返回。
/// # Panics
///
/// 数据切片不完整时可能 panic。
pub async fn relay_file_list(
    relay_addr: &str,
    tls_fingerprint: FingerprintSet,
    relay_signing_public_key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity: &Identity,
    use_tor: bool,
) -> Result<String, String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(host, port, use_tor, tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    let mut header = vec![0x16u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    let sig = relay_signature(identity, protocol::CMD_FILE_LIST, &[my_id, room_id]);
    header.extend_from_slice(&sig);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("file list failed".into());
    }
    // 响应: [0x00][json_len:4][json_str]
    if ok.len() < 5 {
        return Ok("[]".into());
    }
    let json_len = usize::try_from(u32::from_le_bytes(
        ok.get(1..5).ok_or("resp short")?.try_into().unwrap(),
    ))
    .unwrap_or(0);
    if 5_usize.checked_add(json_len).ok_or("overflow")? > ok.len() {
        return Ok("[]".into());
    }
    let end = 5_usize.checked_add(json_len).ok_or("overflow")?;
    let json_str = String::from_utf8_lossy(ok.get(5..end).ok_or("resp short")?).to_string();
    Ok(json_str)
}

/// # Errors
///
/// 网络或协议错误时返回。
/// # Panics
///
/// 数据切片不完整时可能 panic。
#[allow(clippy::too_many_arguments)]
pub async fn relay_file_download(
    relay_addr: &str,
    tls_fingerprint: FingerprintSet,
    relay_signing_public_key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    chunk_idx: u32,
    identity: &Identity,
    use_tor: bool,
) -> Result<Vec<u8>, String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(host, port, use_tor, tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    let mut header = vec![0x17u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(file_id);
    let chunk_idx_bytes = chunk_idx.to_le_bytes();
    header.extend_from_slice(&chunk_idx_bytes);
    let sig = relay_signature(
        identity,
        protocol::CMD_FILE_DOWNLOAD,
        &[my_id, room_id, file_id, &chunk_idx_bytes],
    );
    header.extend_from_slice(&sig);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("download failed".into());
    }
    Ok(ok.get(1..).ok_or("resp short")?.to_vec())
}

/// # Errors
///
/// 网络或协议错误时返回。
/// # Panics
///
/// 数据切片不完整时可能 panic。
pub async fn relay_file_resume(
    relay_addr: &str,
    tls_fingerprint: FingerprintSet,
    relay_signing_public_key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    identity: &Identity,
    use_tor: bool,
) -> Result<Vec<u32>, String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(host, port, use_tor, tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    let mut header = vec![0x1Bu8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(file_id);
    let sig = relay_signature(
        identity,
        protocol::CMD_FILE_RESUME,
        &[my_id, room_id, file_id],
    );
    header.extend_from_slice(&sig);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("resume request failed".into());
    }
    // 响应: [0x00][count:4][idx1:4][idx2:4]...
    if ok.len() < 5 {
        return Ok(Vec::new());
    }
    let count = usize::try_from(u32::from_le_bytes(
        ok.get(1..5).ok_or("resp short")?.try_into().unwrap(),
    ))
    .unwrap_or(0);
    let mut chunks = Vec::with_capacity(count);
    for i in 0..count {
        let offset = 5_usize
            .checked_add(i.checked_mul(4).ok_or("overflow")?)
            .ok_or("overflow")?;
        if offset.checked_add(4).ok_or("overflow")? <= ok.len() {
            let end = offset.checked_add(4).ok_or("overflow")?;
            let idx =
                u32::from_le_bytes(ok.get(offset..end).ok_or("resp short")?.try_into().unwrap());
            chunks.push(idx);
        }
    }
    Ok(chunks)
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_file_delete(
    relay_addr: &str,
    tls_fingerprint: FingerprintSet,
    relay_signing_public_key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    identity: &Identity,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(host, port, use_tor, tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    let sig_payload = {
        let mut s = Vec::new();
        s.extend_from_slice(file_id);
        s.extend_from_slice(room_id);
        s.extend_from_slice(my_id);
        s
    };
    let sig = identity.sign(&sig_payload);
    let mut header = vec![0x1Cu8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(file_id);
    header.extend_from_slice(&sig.to_bytes());
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("file delete failed".into());
    }
    Ok(())
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_config_update(
    relay_addr: &str,
    tls_fingerprint: FingerprintSet,
    relay_signing_public_key: &[u8; 32],
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    config_json: &str,
    identity: &Identity,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(host, port, use_tor, tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    let config_bytes = config_json.as_bytes();
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(room_id);
    sig_payload.extend_from_slice(my_id);
    sig_payload.extend_from_slice(config_bytes);
    let sig = identity.sign(&sig_payload);
    let mut header = vec![0x1Au8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(&sig.to_bytes());
    header.extend_from_slice(
        &u16::try_from(config_bytes.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    header.extend_from_slice(config_bytes);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("config update failed".into());
    }
    Ok(())
}

pub async fn relay_generate_room_invite_core(
    room_endpoint: &str,
    manager_addr: &str,
    tls_fingerprint: FingerprintSet,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity: &Identity,
    genesis: &SignedDevelopmentRoomGenesis,
    creator_identity_pk: Option<[u8; 32]>,
    endpoints: Vec<(String, [u8; 32])>,
) -> Result<DevelopmentRoomInviteCore, String> {
    genesis.verify()?;
    if &genesis.core.room_id != room_id
        || !tls_fingerprint.matches(&genesis.core.primary_relay_tls_fingerprint())
        || genesis.core.relay_tls_fingerprints != tls_fingerprint
    {
        return Err("invite generation request does not match its genesis".into());
    }
    let genesis_hash = genesis.hash();
    let use_tor = genesis.core.transport_policy.requires_tor();
    let (room_host, room_port) = crate::network::tor::parse_host_port(room_endpoint)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = connect_relay_tls(room_host, room_port, use_tor, tls_fingerprint).await?;
    let tk = client_handshake(
        &mut stream,
        identity,
        &genesis.core.relay_signing_public_key,
        RelayChannel::Room(*room_id),
    )
    .await?;
    let sig = relay_signature(
        identity,
        protocol::CMD_INVITE_GEN,
        &[my_id, room_id, &genesis_hash],
    );
    let mut header = vec![protocol::CMD_INVITE_GEN];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(&genesis_hash);
    header.extend_from_slice(&sig);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) || ok.len() != 33 {
        return Err("invite generate failed".into());
    }
    let token: [u8; 16] = ok
        .get(1..17)
        .ok_or("invite token short")?
        .try_into()
        .map_err(|_e| "invite token parse")?;
    let issued_at_ms = u64::from_le_bytes(
        ok.get(17..25)
            .ok_or("invite issue time missing")?
            .try_into()
            .map_err(|_| "invite issue time invalid")?,
    );
    let expires_at_ms = u64::from_le_bytes(
        ok.get(25..33)
            .ok_or("invite expiry missing")?
            .try_into()
            .map_err(|_| "invite expiry invalid")?,
    );
    let (manager_host, manager_port) = crate::network::tor::parse_host_port(manager_addr)
        .map_err(|e| format!("manager parse: {e}"))?;
    let core = DevelopmentRoomInviteCore::new_with_fingerprints(
        genesis,
        manager_host.to_owned(),
        manager_port,
        tls_fingerprint,
        token,
        issued_at_ms,
        expires_at_ms,
    )?;
    match creator_identity_pk {
        Some(pk) => core.with_direct_endpoints(pk, endpoints),
        None => {
            if endpoints.is_empty() {
                Ok(core)
            } else {
                Err("direct endpoints require the creator identity key".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_announcement(
        signing: &ed25519_dalek::SigningKey,
        room_id: &[u8; 32],
        next: &[u8; 32],
    ) -> Vec<u8> {
        let message = crate::network::relay::crypto::tls_next_fingerprint_message(room_id, next);
        let signature = ed25519_dalek::Signer::sign(signing, &message).to_bytes();
        let mut out = vec![crate::network::relay::crypto::TLS_NEXT_FINGERPRINT_ANNOUNCE_TAG];
        out.extend_from_slice(next);
        out.extend_from_slice(&signature);
        out
    }

    #[test]
    fn signed_next_fingerprint_announcement_fills_the_backup_slot() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[0x91; 32]);
        let anchor = signing.verifying_key().to_bytes();
        let room_id = [0x41u8; 32];
        let primary = [0x51u8; 32];
        let next = [0x52u8; 32];

        let mut response = vec![0x00u8; MANAGER_ROOM_RESPONSE_BASE_LEN];
        response.extend_from_slice(&signed_announcement(&signing, &room_id, &next));
        let announced = parse_tls_next_fingerprint_announcement(
            &response,
            MANAGER_ROOM_RESPONSE_BASE_LEN,
            &anchor,
            &room_id,
        )
        .expect("signed announcement must verify");
        assert_eq!(announced, Some(next));

        // 通告只写备用位，主指纹保持当前生效证书。
        let set = FingerprintSet::single(primary)
            .with_backup(announced)
            .expect("backup slot");
        assert_eq!(set.primary(), primary);
        assert_eq!(set.backup(), Some(next));
        assert!(set.matches(&primary) && set.matches(&next));

        // 没有尾部字节 = 没有通告。
        assert_eq!(
            parse_tls_next_fingerprint_announcement(
                &vec![0x00u8; MANAGER_ROOM_RESPONSE_BASE_LEN],
                MANAGER_ROOM_RESPONSE_BASE_LEN,
                &anchor,
                &room_id,
            )
            .expect("absent announcement"),
            None
        );
    }

    #[test]
    fn forged_next_fingerprint_announcement_is_rejected() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[0x91; 32]);
        let anchor = signing.verifying_key().to_bytes();
        let room_id = [0x41u8; 32];
        let next = [0x52u8; 32];
        let base = MANAGER_ROOM_RESPONSE_BASE_LEN;

        // 换掉指纹但保留原签名：签名不再覆盖内容，必须拒绝。
        let mut tampered = vec![0x00u8; base];
        let mut announcement = signed_announcement(&signing, &room_id, &next);
        announcement[1] = 0x53;
        tampered.extend_from_slice(&announcement);
        assert!(parse_tls_next_fingerprint_announcement(&tampered, base, &anchor, &room_id).is_err());

        // 别人的长期签名私钥签出的通告：锚点对不上，必须拒绝。
        let attacker = ed25519_dalek::SigningKey::from_bytes(&[0x92; 32]);
        let mut forged = vec![0x00u8; base];
        forged.extend_from_slice(&signed_announcement(&attacker, &room_id, &next));
        let error = parse_tls_next_fingerprint_announcement(&forged, base, &anchor, &room_id)
            .expect_err("forged announcement must be rejected");
        assert!(error.contains("bad signature"), "{error}");

        // 在别的房间名下重用通告：签名的消息里绑定了 room_id。
        let mut replayed = vec![0x00u8; base];
        replayed.extend_from_slice(&signed_announcement(&signing, &room_id, &next));
        assert!(
            parse_tls_next_fingerprint_announcement(&replayed, base, &anchor, &[0x42u8; 32]).is_err()
        );

        // 全零指纹没有任何意义，直接拒绝。
        let mut zero = vec![0x00u8; base];
        zero.extend_from_slice(
            &signed_announcement(&signing, &room_id, &[0u8; 32]),
        );
        assert!(parse_tls_next_fingerprint_announcement(&zero, base, &anchor, &room_id).is_err());
    }
}

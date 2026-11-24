//! relay — 群聊房间服务 + 加密 mailbox
//!
//! TLS pinned 外层连接 + 内层 `relay_auth_handshake` 与 XChaCha20-Poly1305 帧。
//! 持久化使用 fjall 并通过 `sealed_box` 加密敏感数据。

pub mod crypto;
pub mod file;
pub mod mailbox;
pub mod manager;
pub mod protocol;
pub mod room;

pub(crate) use crypto::{
    relay_auth_handshake, relay_decrypt_recv, relay_encrypt_send, HandshakeRole, RelayChannel,
};
pub(crate) use crypto::{RelaySigningIdentity, RELAY_SIGNING_KEY_FILE};
pub use manager::run_manager;

use crate::crypto::identity::Identity;
use crate::network::node::AsyncStream;
use crate::network::tls::{
    accept_tls_server, connect_tls_pinned, Fingerprint, FingerprintAlgorithm, TlsCertIdentity,
};
use crate::room_protocol::{
    DevelopmentRoomCreateCapability, DevelopmentRoomInviteCore, SignedDevelopmentRoomGenesis,
};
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
    pub tls_fingerprint: Fingerprint,
    pub my_id: &'a [u8; 32],
    pub room_id: &'a [u8; 32],
    /// 房间的 relay 长期签名公钥，建房/入房时从 genesis 固定。
    pub relay_signing_public_key: &'a [u8; 32],
}

pub(crate) fn relay_tls_cert_paths() -> (&'static str, &'static str) {
    (
        "relay-manager-data/tls-cert.der",
        "relay-manager-data/tls-key.der",
    )
}

pub(crate) fn load_relay_tls_identity() -> Result<TlsCertIdentity, String> {
    let (cert_path, key_path) = relay_tls_cert_paths();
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
    tls_fingerprint: Fingerprint,
) -> Result<Box<dyn AsyncStream>, String> {
    let stream = crate::network::tor::connect_with_tor(host, port, use_tor)
        .await
        .map_err(|e| format!("relay connect: {e}"))?;
    connect_tls_pinned(stream, host, Some(tls_fingerprint))
        .await
        .map(|stream| -> Box<dyn AsyncStream> { Box::new(stream) })
        .map_err(|e| format!("relay tls connect: {e}"))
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
    tls_fingerprint: Fingerprint,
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
    ),
    String,
> {
    genesis.verify()?;
    let now_ms = crate::room_protocol::unix_time_ms()?;
    capability.validate_at(now_ms)?;
    if &genesis.core.room_id != room_id
        || genesis.core.relay_tls_fingerprint != tls_fingerprint
        || genesis.core.relay_tls_fingerprint != capability.relay_tls_fingerprint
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
        if room_fp != tls_fingerprint {
            return Err("manager returned unexpected TLS fingerprint".into());
        }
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
    if ok.len() < 3 {
        return Err("room create response too short".into());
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
    ))
}

/// # Errors
///
/// 网络或协议错误时返回。
#[allow(clippy::too_many_arguments)]
pub async fn relay_join_room(
    relay_addr: &str,
    tls_fingerprint: Fingerprint,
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
    ),
    String,
> {
    genesis.verify()?;
    if &genesis.core.room_id != room_id || genesis.core.relay_tls_fingerprint != tls_fingerprint {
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
        if room_fp != tls_fingerprint {
            return Err("manager returned unexpected TLS fingerprint".into());
        }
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
    if ok.len() < 67 {
        return Err("join response too short".into());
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
    ))
}

/// Rejoin a room directly through its previously resolved room endpoint.
#[allow(clippy::too_many_arguments)]
pub async fn relay_rejoin_room(
    room_endpoint: &str,
    tls_fingerprint: Fingerprint,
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
    tls_fingerprint: Fingerprint,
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
    tls_fingerprint: Fingerprint,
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
    tls_fingerprint: Fingerprint,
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
    tls_fingerprint: Fingerprint,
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
    tls_fingerprint: Fingerprint,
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
    tls_fingerprint: Fingerprint,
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
    tls_fingerprint: Fingerprint,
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
    tls_fingerprint: Fingerprint,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity: &Identity,
    genesis: &SignedDevelopmentRoomGenesis,
    creator_identity_pk: Option<[u8; 32]>,
    endpoints: Vec<(String, [u8; 32])>,
) -> Result<DevelopmentRoomInviteCore, String> {
    genesis.verify()?;
    if &genesis.core.room_id != room_id || genesis.core.relay_tls_fingerprint != tls_fingerprint {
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
    let core = DevelopmentRoomInviteCore::new(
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

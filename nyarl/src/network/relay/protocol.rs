//! 中继协议常量定义

use subtle::ConstantTimeEq as _;

/// 协议命令字节
pub const CMD_ROOM_CREATE: u8 = 0x10;
pub const CMD_ROOM_JOIN: u8 = 0x11;
pub const CMD_ROOM_MSG: u8 = 0x12;
pub const CMD_FILE_UPLOAD_INIT: u8 = 0x13;
pub const CMD_FILE_UPLOAD_DATA: u8 = 0x14;
pub const CMD_FILE_UPLOAD_DONE: u8 = 0x15;
pub const CMD_FILE_LIST: u8 = 0x16;
pub const CMD_FILE_DOWNLOAD: u8 = 0x17;
pub const CMD_CONFIG_UPDATE: u8 = 0x1A;
pub const CMD_FILE_RESUME: u8 = 0x1B;
pub const CMD_FILE_DELETE: u8 = 0x1C;
pub const CMD_INVITE_GEN: u8 = 0x1D;
pub const CMD_INVITE_REVOKE: u8 = 0x1E;
/// 信箱投递（同一段密文可携带多个标签）
pub const CMD_MAILBOX_PUT: u8 = 0x20;
/// 信箱拉取（按标签取回，不删除）
pub const CMD_MAILBOX_FETCH: u8 = 0x21;
/// 信箱 ACK（按标签 + nonce 删除）
pub const CMD_MAILBOX_ACK: u8 = 0x22;

/// Authenticated live-room stream envelope marker and version.
pub(crate) const ROOM_STREAM_MAGIC: &[u8; 8] = b"NYARLRS1";
/// Live-room frame carrying an MLS ciphertext and its authenticated relay sender.
pub(crate) const ROOM_STREAM_MESSAGE: u8 = 0x00;
/// Live-room frame proving that the relay admitted a new member.
pub(crate) const ROOM_STREAM_MEMBER_JOINED: u8 = 0x01;

pub(crate) fn room_stream_frame(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let payload_len = parts
        .iter()
        .fold(0usize, |len, part| len.saturating_add(part.len()));
    let mut frame = Vec::with_capacity(
        ROOM_STREAM_MAGIC
            .len()
            .saturating_add(1)
            .saturating_add(payload_len),
    );
    frame.extend_from_slice(ROOM_STREAM_MAGIC);
    frame.push(kind);
    for part in parts {
        frame.extend_from_slice(part);
    }
    frame
}

/// 响应状态字节
pub const STATUS_OK: u8 = 0x00;
pub const STATUS_ERR: u8 = 0x01;
pub const STATUS_NOT_FOUND: u8 = 0x02;
/// 中继信箱存储配额已满：后面跟一段可公开的原因文字（不含标签、身份、房间）。
///
/// 单独一个码是为了让投递方能与“格式错 / 权限错 / 存储故障”区分开，
/// 又不至于把内部细节写进错误里。
pub const STATUS_QUOTA_EXCEEDED: u8 = 0x03;

pub const MAX_ROOM_CONFIG_BYTES: usize = 16 * 1024;

pub(crate) struct RoomCreateWire<'a> {
    pub peer_id: [u8; 32],
    pub room_id: [u8; 32],
    pub identity_pk: [u8; 32],
    pub create_token: [u8; 16],
    pub capability: &'a [u8],
    pub genesis: &'a [u8],
    pub signature: [u8; 64],
    pub config: &'a [u8],
}

pub(crate) fn parse_room_create_wire(payload: &[u8]) -> Result<RoomCreateWire<'_>, String> {
    let mut position = 0usize;
    let peer_id = take_array(payload, &mut position, "creator peer id")?;
    let room_id = take_array(payload, &mut position, "room id")?;
    let identity_pk = take_array(payload, &mut position, "creator identity key")?;
    let create_token = take_array(payload, &mut position, "creation capability token")?;
    let capability_len = usize::from(u16::from_le_bytes(take_array(
        payload,
        &mut position,
        "creation capability length",
    )?));
    let capability = take(payload, &mut position, capability_len, "creation capability")?;
    let genesis_len = usize::from(u16::from_le_bytes(take_array(
        payload,
        &mut position,
        "signed genesis length",
    )?));
    let genesis = take(payload, &mut position, genesis_len, "signed genesis")?;
    let signature = take_array(payload, &mut position, "creator identity signature")?;
    let config_len = usize::from(u16::from_le_bytes(take_array(
        payload,
        &mut position,
        "room configuration length",
    )?));
    if config_len > MAX_ROOM_CONFIG_BYTES {
        return Err("room configuration is too large".into());
    }
    let config = take(payload, &mut position, config_len, "room configuration")?;
    if position != payload.len() {
        return Err("room creation request has trailing bytes".into());
    }
    Ok(RoomCreateWire {
        peer_id,
        room_id,
        identity_pk,
        create_token,
        capability,
        genesis,
        signature,
        config,
    })
}

pub(crate) struct RoomJoinWire {
    pub peer_id: [u8; 32],
    pub room_id: [u8; 32],
    pub identity_pk: [u8; 32],
    pub invite_token: [u8; 16],
    pub genesis_hash: [u8; 32],
    pub signature: [u8; 64],
}

pub(crate) fn parse_room_join_wire(payload: &[u8]) -> Result<RoomJoinWire, String> {
    let mut position = 0usize;
    let wire = RoomJoinWire {
        peer_id: take_array(payload, &mut position, "joiner peer id")?,
        room_id: take_array(payload, &mut position, "room id")?,
        identity_pk: take_array(payload, &mut position, "joiner identity key")?,
        invite_token: take_array(payload, &mut position, "invite token")?,
        genesis_hash: take_array(payload, &mut position, "room genesis hash")?,
        signature: take_array(payload, &mut position, "joiner identity signature")?,
    };
    if position != payload.len() {
        return Err("room join request has trailing bytes".into());
    }
    Ok(wire)
}

pub(crate) struct InviteGenWire {
    pub peer_id: [u8; 32],
    pub room_id: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub signature: [u8; 64],
}

pub(crate) fn parse_invite_gen_wire(payload: &[u8]) -> Result<InviteGenWire, String> {
    let mut position = 0usize;
    let wire = InviteGenWire {
        peer_id: take_array(payload, &mut position, "invite author peer id")?,
        room_id: take_array(payload, &mut position, "room id")?,
        genesis_hash: take_array(payload, &mut position, "room genesis hash")?,
        signature: take_array(payload, &mut position, "invite author identity signature")?,
    };
    if position != payload.len() {
        return Err("invite generation request has trailing bytes".into());
    }
    Ok(wire)
}

fn take<'a>(
    input: &'a [u8],
    position: &mut usize,
    len: usize,
    label: &str,
) -> Result<&'a [u8], String> {
    let end = position
        .checked_add(len)
        .ok_or_else(|| format!("{label} length overflow"))?;
    let value = input
        .get(*position..end)
        .ok_or_else(|| format!("{label} is truncated"))?;
    *position = end;
    Ok(value)
}

fn take_array<const N: usize>(
    input: &[u8],
    position: &mut usize,
    label: &str,
) -> Result<[u8; N], String> {
    take(input, position, N, label)?
        .try_into()
        .map_err(|_| format!("{label} has an invalid length"))
}

/// 把命令里声称的 peer 身份绑定到握手已认证的静态签名公钥。
///
/// `payload` 是去掉命令字节后的帧负载：所有命令都以 `peer_id`(32) 开头，
/// `CMD_ROOM_CREATE` / `CMD_ROOM_JOIN` 在 64..96 字节再带一份 `identity_pk`。
/// 任何不一致都拒绝连接，不使用其他身份体系代替。
pub(crate) fn bind_authenticated_peer(
    cmd: u8,
    payload: &[u8],
    authenticated_pk: &[u8; 32],
) -> Result<(), String> {
    let peer_id: [u8; 32] = payload
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("command payload does not carry a peer id")?;
    if !bool::from(peer_id.ct_eq(&crate::crypto::kdf::peer_id_from_pk(authenticated_pk))) {
        return Err("authenticated signing key does not match the claimed peer id".into());
    }
    if matches!(cmd, CMD_ROOM_CREATE | CMD_ROOM_JOIN) {
        let claimed: [u8; 32] = payload
            .get(64..96)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("command payload does not carry an identity key")?;
        if !bool::from(claimed.ct_eq(authenticated_pk)) {
            return Err(
                "authenticated signing key does not match the claimed identity key".into(),
            );
        }
    }
    Ok(())
}

/// 历史消息 TTL（秒）
pub const HISTORY_TTL_SECS: u64 = 604_800; // 7 days

/// Domain-separated message used by relay command signatures.
///
/// Each part is length-prefixed so signatures cannot be replayed across
/// commands with ambiguous concatenated fields.
pub fn signature_message(cmd: u8, parts: &[&[u8]]) -> Vec<u8> {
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

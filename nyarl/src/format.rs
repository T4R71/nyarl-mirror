//! 统一邀请码编解码
//!
//! 格式: base64url( `sealed_box`( `InvitePayload` ) )
//! 加密密钥为 HKDF-SHA256 静态派生（所有客户端一致），
//! 目的是防篡改与格式混淆，非端到端安全（安全由握手后的双棘轮保证）。
//!
//! `InvitePayload`:
//! ```text
//! [version:1][flags:1][creator_pk:32][node_id:20]
//! [addr_v4:4][addr_v6:16][port:2][room_id:32]
//! [relay_len:2][relay:relay_len]
//! ```
//!
//! flags 位定义:
//! - bit 0: `is_room` (1=群聊房间, 0=1v1 直连)

use crate::crypto::sealed_box;
use crate::error::PqcError;
use hkdf::Hkdf;
use sha2::Sha256;
use base64::Engine as _;

const INVITE_VERSION: u8 = 1;

/// 解码后的邀请信息
pub struct InviteInfo {
    pub is_room: bool,
    pub creator_pk: [u8; 32],
    pub node_id: [u8; 20],
    pub addr_v4: [u8; 4],
    pub addr_v6: [u8; 16],
    pub port: u16,
    pub room_id: [u8; 32],
    pub relay: String,
}

/// 派生邀请码加密密钥（从数据密钥派生，所有客户端一致）
fn invite_key() -> Result<[u8; 32], PqcError> {
    let master = crate::auth::passphrase::get_data_key()
        .unwrap_or_default();
    let hkdf = Hkdf::<Sha256>::new(None, &master);
    let mut key = [0u8; 32];
    hkdf.expand(b"invite-key", &mut key)
        .map_err(|e| PqcError::Crypto(format!("invite key derivation failed: {e}")))?;
    Ok(key)
}

/// 编码邀请码：从身份公钥和连接信息生成加密 base64url 字符串
///
/// # Panics
///
/// 当中继地址长度超过 u16 范围时 panic。
pub fn encode_invite(
    creator_pk: &[u8; 32],
    addr_v4: Option<[u8; 4]>,
    addr_v6: Option<[u8; 16]>,
    port: u16,
    room_id: Option<[u8; 32]>,
    relay: &str,
) -> String {
    use blake2::Digest as _;
    let hash = blake2::Blake2b512::digest(creator_pk);
    let mut node_id = [0u8; 20];
    node_id.copy_from_slice(hash.get(..20).expect("Blake2b512 输出至少 20 字节"));

    let is_room = room_id.is_some();
    let mut flags: u8 = 0;
    if is_room { flags |= 0x01; }
    if addr_v4.is_some() { flags |= 0x02; }
    if addr_v6.is_some() { flags |= 0x04; }

    let mut payload = Vec::with_capacity(108_usize.checked_add(relay.len()).expect("中继地址长度溢出"));
    payload.push(INVITE_VERSION);
    payload.push(flags);
    payload.extend_from_slice(creator_pk);
    payload.extend_from_slice(&node_id);
    payload.extend_from_slice(&addr_v4.unwrap_or([0u8; 4]));
    payload.extend_from_slice(&addr_v6.unwrap_or([0u8; 16]));
    payload.extend_from_slice(&port.to_le_bytes());
    payload.extend_from_slice(&room_id.unwrap_or([0u8; 32]));
    let relay_bytes = relay.as_bytes();
    payload.extend_from_slice(&u16::try_from(relay_bytes.len()).expect("中继地址过长").to_le_bytes());
    payload.extend_from_slice(relay_bytes);

    let key = invite_key().unwrap_or_default();
    let ct = sealed_box::seal(&key, &payload);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&ct)
}

/// 解码邀请码：解密 base64url 字符串，返回邀请信息
///
/// # Errors
///
/// 当输入不是有效 base64url 或解密失败时返回错误。
pub fn decode_invite(code: &str) -> Result<InviteInfo, String> {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(code)
        .map_err(|_e| "邀请码格式无效（非 base64url）".to_owned())?;

    let key = invite_key().unwrap_or_default();
    let plain = sealed_box::open(&key, &raw)
        .map_err(|_e| "邀请码解密失败（可能已损坏）".to_owned())?;

    if plain.len() < 108 {
        return Err("邀请码数据不完整".to_owned());
    }

    if *plain.first().ok_or("邀请码数据不完整")? != INVITE_VERSION {
        return Err(format!("不支持的邀请码版本: {}", *plain.first().ok_or("邀请码数据不完整")?));
    }

    let flags = *plain.get(1).ok_or("邀请码数据不完整")?;
    let is_room = (flags & 0x01) != 0;
    let has_v4 = (flags & 0x02) != 0;
    let has_v6 = (flags & 0x04) != 0;

    let mut creator_pk = [0u8; 32];
    creator_pk.copy_from_slice(plain.get(2..34).ok_or("邀请码数据不完整")?);

    let mut node_id = [0u8; 20];
    node_id.copy_from_slice(plain.get(34..54).ok_or("邀请码数据不完整")?);

    let mut addr_v4 = [0u8; 4];
    if has_v4 {
        addr_v4.copy_from_slice(plain.get(54..58).ok_or("邀请码数据不完整")?);
    }

    let mut addr_v6 = [0u8; 16];
    if has_v6 {
        addr_v6.copy_from_slice(plain.get(58..74).ok_or("邀请码数据不完整")?);
    }

    let port = u16::from_le_bytes(
        plain.get(74..76).ok_or("邀请码数据不完整")?.try_into().map_err(|_e| "端口解析失败".to_owned())?
    );

    let mut room_id = [0u8; 32];
    room_id.copy_from_slice(plain.get(76..108).ok_or("邀请码数据不完整")?);

    let relay_len_bytes: [u8; 2] = plain.get(108..110)
        .ok_or("邀请码数据不完整")?
        .try_into()
        .map_err(|_e| "中继地址长度解析失败".to_owned())?;
    let relay_len = usize::from(u16::from_le_bytes(relay_len_bytes));

    let relay = if relay_len > 0 && plain.len() >= 110_usize.checked_add(relay_len).ok_or("中继地址长度溢出")? {
        String::from_utf8(plain.get(110..110_usize.checked_add(relay_len).ok_or("中继地址长度溢出")?).ok_or("中继地址数据不完整")?.to_vec())
            .map_err(|_e| "中继地址编码无效".to_owned())?
    } else {
        String::new()
    };

    Ok(InviteInfo {
        is_room,
        creator_pk,
        node_id,
        addr_v4,
        addr_v6,
        port,
        room_id,
        relay,
    })
}

/// 从邀请码中提取 1v1 直连地址 (`IPv4优先`)
pub fn extract_direct_addr(info: &InviteInfo) -> Option<String> {
    if info.is_room {
        return None;
    }
    let has_v4 = info.addr_v4.iter().any(|&b| b != 0);
    let has_v6 = info.addr_v6.iter().any(|&b| b != 0);

    if has_v4 {
        Some(format!(
            "{}.{}.{}.{}:{}",
            info.addr_v4[0], info.addr_v4[1], info.addr_v4[2], info.addr_v4[3],
            info.port
        ))
    } else if has_v6 {
        let v6_hex = hex::encode(info.addr_v6);
        // 分8组，每组4个hex字符
        let groups: Vec<&str> = (0..8).filter_map(|i: usize| {
            let start = i.checked_mul(4)?;
            let end = i.checked_add(1)?.checked_mul(4)?;
            v6_hex.get(start..end)
        }).collect();
        Some(format!("[{}]:{}", groups.join(":"), info.port))
    } else {
        None
    }
}

/// 解析房间邀请码
/// 格式: `host:port/room_id_hex/invite_token_hex`
/// 或: `host:port/create_token_hex` (创建码)
pub struct RoomInvite {
    pub host: String,
    pub port: u16,
    pub room_id: Option<[u8; 32]>,
    pub token: [u8; 16],
    pub is_create_token: bool,  // true=创建码, false=邀请码
}

/// 解析房间邀请码或创建码
///
/// # Errors
///
/// 当输入格式无效、端口无法解析、`token` 或 `room_id` 长度错误时返回错误。
pub fn parse_room_invite(input: &str) -> Result<RoomInvite, String> {
    // 格式: host:port/room_id_hex/token_hex (邀请码)
    // 或:   host:port/token_hex (创建码)

    let parts: Vec<&str> = input.split('/').collect();
    if parts.len() == 2 {
        // host:port/token
        let (host, port_str) = (*parts.first().ok_or("无效格式")?).rsplit_once(':').ok_or("无效格式")?;
        let port: u16 = port_str.parse().map_err(|_e| "端口无效".to_owned())?;
        let token = hex::decode(*parts.get(1).ok_or("无效格式")?).map_err(|_e| "token 无效".to_owned())?;
        if token.len() != 16 { return Err("token 长度无效".into()); }
        let mut t = [0u8; 16]; t.copy_from_slice(&token);
        Ok(RoomInvite { host: host.to_owned(), port, room_id: None, token: t, is_create_token: true })
    } else if parts.len() == 3 {
        // host:port/room_id/token
        let (host, port_str) = (*parts.first().ok_or("无效格式")?).rsplit_once(':').ok_or("无效格式")?;
        let port: u16 = port_str.parse().map_err(|_e| "端口无效".to_owned())?;
        let room_id = hex::decode(*parts.get(1).ok_or("无效格式")?).map_err(|_e| "room_id 无效".to_owned())?;
        if room_id.len() != 32 { return Err("room_id 长度无效".into()); }
        let mut rid = [0u8; 32]; rid.copy_from_slice(&room_id);
        let token = hex::decode(*parts.get(2).ok_or("无效格式")?).map_err(|_e| "token 无效".to_owned())?;
        if token.len() != 16 { return Err("token 长度无效".into()); }
        let mut t = [0u8; 16]; t.copy_from_slice(&token);
        Ok(RoomInvite { host: host.to_owned(), port, room_id: Some(rid), token: t, is_create_token: false })
    } else {
        Err("无效格式".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_1v1() {
        let pk = [0xabu8; 32];
        let v4 = [10, 0, 0, 1];
        let code = encode_invite(&pk, Some(v4), None, 9001, None, "");
        let info = decode_invite(&code).unwrap();
        assert!(!info.is_room);
        assert_eq!(info.creator_pk, pk);
        assert_eq!(info.addr_v4, v4);
        assert_eq!(info.port, 9001);
        assert!(info.relay.is_empty());
    }

    #[test]
    fn test_roundtrip_room() {
        let pk = [0xccu8; 32];
        let rid = [0xbbu8; 32];
        let code = encode_invite(&pk, None, None, 0, Some(rid), "relay.example.com:9000");
        let info = decode_invite(&code).unwrap();
        assert!(info.is_room);
        assert_eq!(info.room_id, rid);
        assert_eq!(info.relay, "relay.example.com:9000");
    }

    #[test]
    fn test_parse_room_invite_join() {
        let result = parse_room_invite("relay.example.com:9000/aabbccdd11223344aabbccdd11223344aabbccdd11223344aabbccdd11223344/deadbeef01020304deadbeef01020304").unwrap();
        assert_eq!(result.host, "relay.example.com");
        assert_eq!(result.port, 9000);
        assert!(result.room_id.is_some());
        assert!(!result.is_create_token);
    }

    #[test]
    fn test_parse_room_invite_create() {
        let result = parse_room_invite("127.0.0.1:9000/deadbeef01020304deadbeef01020304").unwrap();
        assert_eq!(result.host, "127.0.0.1");
        assert_eq!(result.port, 9000);
        assert!(result.room_id.is_none());
        assert!(result.is_create_token);
    }


    #[test]
    fn test_invalid_base64() {
        assert!(decode_invite("!!!invalid!!!").is_err());
    }

    #[test]
    fn test_tampered_code() {
        let pk = [0xabu8; 32];
        let code = encode_invite(&pk, Some([10, 0, 0, 1]), None, 9000, None, "");
        // 篡改最后一个字符
        let mut bytes: Vec<u8> = code.into_bytes();
        if let Some(last) = bytes.last_mut() {
            *last = last.wrapping_add(1);
        }
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(decode_invite(&tampered).is_err());
    }

    #[test]
    fn test_extract_addr() {
        let pk = [0xabu8; 32];
        let v4 = [192, 168, 1, 1];
        let code = encode_invite(&pk, Some(v4), None, 9000, None, "");
        let info = decode_invite(&code).unwrap();
        let addr = extract_direct_addr(&info);
        assert_eq!(addr, Some("192.168.1.1:9000".to_owned()));
    }

    #[test]
    fn test_room_no_addr() {
        let pk = [0xccu8; 32];
        let rid = [0xbbu8; 32];
        let code = encode_invite(&pk, None, None, 0, Some(rid), "relay:9000");
        let info = decode_invite(&code).unwrap();
        assert!(extract_direct_addr(&info).is_none());
    }
}

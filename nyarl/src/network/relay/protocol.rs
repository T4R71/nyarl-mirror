//! 中继协议常量定义

/// 协议命令字节
pub const CMD_ROOM_CREATE: u8 = 0x10;
pub const CMD_ROOM_JOIN: u8 = 0x11;
pub const CMD_ROOM_MSG: u8 = 0x12;
pub const CMD_FILE_UPLOAD_INIT: u8 = 0x13;
pub const CMD_FILE_UPLOAD_DATA: u8 = 0x14;
pub const CMD_FILE_UPLOAD_DONE: u8 = 0x15;
pub const CMD_FILE_LIST: u8 = 0x16;
pub const CMD_FILE_DOWNLOAD: u8 = 0x17;
pub const CMD_RESERVED_0X18: u8 = 0x18;
pub const CMD_RESERVED_0X19: u8 = 0x19;
pub const CMD_CONFIG_UPDATE: u8 = 0x1A;
pub const CMD_FILE_RESUME: u8 = 0x1B;
pub const CMD_FILE_DELETE: u8 = 0x1C;
pub const CMD_INVITE_GEN: u8 = 0x1D;
pub const CMD_INVITE_REVOKE: u8 = 0x1E;

/// 响应状态字节
pub const STATUS_OK: u8 = 0x00;
pub const STATUS_ERR: u8 = 0x01;
pub const STATUS_NOT_FOUND: u8 = 0x02;

/// 历史消息 TTL（秒）
pub const HISTORY_TTL_SECS: u64 = 604_800; // 7 days

/// 密钥文件名
pub const KEY_FILE: &str = "relay-key.bin";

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

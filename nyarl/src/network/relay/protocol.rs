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
pub const CMD_KEY_BROADCAST: u8 = 0x18;
pub const CMD_GET_ROOM_KEY: u8 = 0x19;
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

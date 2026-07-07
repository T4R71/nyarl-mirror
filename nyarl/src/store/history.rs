//! 聊天历史加密存储（增量格式）
//!
//! 每条消息独立存储为 `history:msg:<seq_no>`，避免全量重写。
//! `每个房间独立派生历史密钥：HKDF(data_key`, "nyarl-msgs-v3:{room_id_hex}")

use std::sync::OnceLock;

use crate::error::PqcError;
use crate::auth::passphrase;
use crate::app::Message;
use crate::crypto::sealed_box;
use hkdf::Hkdf;
use sha2::Sha256;
use sled::Db;



static CACHED_HKDF: OnceLock<Hkdf<Sha256>> = OnceLock::new();

/// 获取缓存的 HKDF 实例（从 `data_key` 提取，只做一次）
fn get_hkdf() -> Result<&'static Hkdf<Sha256>, PqcError> {
    if let Some(hkdf) = CACHED_HKDF.get() {
        return Ok(hkdf);
    }
    let master = passphrase::get_data_key()?;
    Ok(CACHED_HKDF.get_or_init(|| Hkdf::<Sha256>::new(None, &master)))
}

/// 最大消息数，超过时删除最旧的
const MAX_MESSAGES: usize = 10000;

/// 派生历史加密密钥（每个房间独立派生）
fn derive_history_key(room_id: &[u8; 32]) -> Result<[u8; 32], PqcError> {
    let hkdf = get_hkdf()?;
    let mut key = [0u8; 32];
    let room_hex = hex::encode(room_id);
    let info = format!("nyarl-msgs-v3:{room_hex}");
    hkdf.expand(info.as_bytes(), &mut key)
        .map_err(|_e| PqcError::Crypto("HKDF 派生失败".into()))?;
    Ok(key)
}

/// 追加单条消息到指定群组（O(1)）
///
/// # Errors
///
/// 存储操作失败时返回 `PqcError`。
///
/// # Panics
///
/// 当数据库返回的序列号长度不足 8 字节时 panic。
pub fn append_message(db: &Db, msg: &Message, room_id: &[u8; 32]) -> Result<(), PqcError> {
    let key = derive_history_key(room_id)?;
    let json = serde_json::to_string(msg)
        .map_err(|e| PqcError::Format(format!("JSON 序列化失败: {e}")))?;
    let encrypted = sealed_box::seal(&key, json.as_bytes());

    let room_hex = hex::encode(room_id);
    let counter_key = format!("history:next_seq:{room_hex}");
    let prefix = format!("history:msg:{room_hex}:");

    let current = db.get(counter_key.as_bytes())
        .map_err(|e| PqcError::Storage(format!("seq read: {e}")))?;
    let seq: u64 = match current {
        Some(v) if v.len() >= 8 => u64::from_le_bytes(v.get(..8).expect("seq slice fits 8 bytes").try_into().unwrap_or([0u8; 8])).checked_add(1).expect("seq overflow"),
        _ => 0,
    };
    db.insert(counter_key.as_bytes(), &seq.to_le_bytes())
        .map_err(|e| PqcError::Storage(format!("seq write: {e}")))?;

    let msg_key = format!("{prefix}:{seq}");
    db.insert(msg_key.as_bytes(), encrypted)
        .map_err(|e| PqcError::Storage(format!("msg insert: {e}")))?;

    // 清理旧消息（保留最近 MAX_MESSAGES 条）
    if usize::try_from(seq).unwrap_or(0) >= MAX_MESSAGES {
        let oldest = seq.saturating_sub(u64::try_from(MAX_MESSAGES).unwrap());
        _ = db.remove(format!("{prefix}:{oldest}").as_bytes());
    }

    db.flush()?;
    Ok(())
}

// ---- 自我便签（Note to Self）永久存储 ----

const NOTE_PREFIX: &[u8] = b"note:msg:";
const NOTE_COUNTER: &[u8] = b"note:next_seq";

fn derive_note_key() -> Result<[u8; 32], PqcError> {
    let hkdf = get_hkdf()?;
    let mut key = [0u8; 32];
    let info = b"nyarl-notes-v2";
    hkdf.expand(info, &mut key)
        .map_err(|_e| PqcError::Crypto("note HKDF derive failed".into()))?;
    Ok(key)
}

/// # Errors
///
/// 存储操作失败时返回 `PqcError`。
///
/// # Panics
///
/// 当数据库返回的序列号长度不足 8 字节或序列号溢出时 panic。
pub fn append_note(db: &Db, msg: &Message) -> Result<(), PqcError> {
    let key = derive_note_key()?;
    let json = serde_json::to_string(msg)
        .map_err(|e| PqcError::Format(format!("JSON serialize: {e}")))?;
    let encrypted = sealed_box::seal(&key, json.as_bytes());

    let current = db.get(NOTE_COUNTER)
        .map_err(|e| PqcError::Storage(format!("note seq: {e}")))?;
    let seq: u64 = match current {
        Some(v) if v.len() >= 8 => u64::from_le_bytes(v.get(..8).expect("seq fits 8 bytes").try_into().unwrap_or([0u8; 8])).checked_add(1).expect("seq not max"),
        _ => 0,
    };
    db.insert(NOTE_COUNTER, &seq.to_le_bytes())
        .map_err(|e| PqcError::Storage(format!("note seq write: {e}")))?;

    let msg_key = format!("note:msg:{seq}");
    db.insert(msg_key.as_bytes(), encrypted)
        .map_err(|e| PqcError::Storage(format!("note insert: {e}")))?;

    db.flush()?;
    Ok(())
}

/// # Errors
///
/// 存储操作失败时返回 `PqcError`。
///
/// # Panics
///
/// 当前缀切割失败时 panic。
pub fn load_notes(db: &Db) -> Result<Vec<Message>, PqcError> {
    let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
    for (k, v) in db.scan_prefix(NOTE_PREFIX).flatten() {
        if let Ok(seq_str) = String::from_utf8(k.get(NOTE_PREFIX.len()..).expect("note prefix").to_vec()) {
            if let Ok(seq) = seq_str.parse::<u64>() {
                entries.push((seq, v.to_vec()));
            }
        }
    }

    entries.sort_by_key(|(seq, _)| *seq);

    let key = derive_note_key()?;
    let mut msgs = Vec::with_capacity(entries.len());
    for (_seq, encrypted) in entries {
        if let Ok(plain) = sealed_box::open(&key, &encrypted) {
            if let Ok(msg) = serde_json::from_slice::<Message>(&plain) {
                msgs.push(msg);
            }
        }
    }
    Ok(msgs)
}



/// Load message history for a specific room
///
/// # Errors
///
/// 存储操作失败时返回 `PqcError`。
///
/// # Panics
///
/// 当前缀切割失败时 panic。
pub fn load_room_messages(db: &Db, room_id: &[u8; 32]) -> Result<Vec<Message>, PqcError> {
    let room_hex = hex::encode(room_id);
    let prefix = format!("history:msg:{room_hex}:");
    let prefix_bytes = prefix.as_bytes();

    let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
    for (k, v) in db.scan_prefix(prefix_bytes).flatten() {
        let seq_part = k.get(prefix_bytes.len()..).expect("history prefix");
        if let Ok(seq_str) = String::from_utf8(seq_part.to_vec()) {
            if let Ok(seq) = seq_str.parse::<u64>() {
                entries.push((seq, v.to_vec()));
            }
        }
    }
    entries.sort_by_key(|(seq, _)| *seq);

    let key = derive_history_key(room_id)?;
    let mut msgs = Vec::with_capacity(entries.len());
    for (_seq, encrypted) in entries {
        if let Ok(plain) = sealed_box::open(&key, &encrypted) {
            if let Ok(msg) = serde_json::from_slice::<Message>(&plain) {
                msgs.push(msg);
            }
        }
    }
    Ok(msgs)
}

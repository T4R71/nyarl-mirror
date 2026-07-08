//! 聊天历史加密存储（增量格式）
//!
//! 每条消息独立存储为 `history:msg:<seq_no>`，避免全量重写。
//! `每个房间独立派生历史密钥：HKDF(data_key`, "nyarl-msgs-v3:{room_id_hex}")

use std::sync::OnceLock;

use crate::error::PqcError;
use crate::auth::passphrase;
use crate::app::Message;
use crate::crypto::sealed_box;
use crate::store::storage::AppStorage;
use fjall::Readable;
use hkdf::Hkdf;
use sha2::Sha256;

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

type KvResult = Result<Vec<(Vec<u8>, Vec<u8>)>, PqcError>;

/// 读取 history keyspace 所有匹配前缀的条目
fn scan_history_prefix(storage: &AppStorage, prefix: &[u8]) -> KvResult {
    AppStorage::ks_read(&storage.db, &storage.history_ks, |s, ks| {
        let items: Vec<(Vec<u8>, Vec<u8>)> = s.prefix(ks, prefix)
            .map(|item| -> Result<_, PqcError> {
                let (k, v) = item.into_inner().map_err(|e| PqcError::Storage(format!("iter: {e}")))?;
                Ok((k.as_ref().to_vec(), v.as_ref().to_vec()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(items)
    })
}

/// 读取 notes keyspace 所有匹配前缀的条目
fn scan_notes_prefix(storage: &AppStorage, prefix: &[u8]) -> KvResult {
    AppStorage::ks_read(&storage.db, &storage.notes_ks, |s, ks| {
        let items: Vec<(Vec<u8>, Vec<u8>)> = s.prefix(ks, prefix)
            .map(|item| -> Result<_, PqcError> {
                let (k, v) = item.into_inner().map_err(|e| PqcError::Storage(format!("iter: {e}")))?;
                Ok((k.as_ref().to_vec(), v.as_ref().to_vec()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(items)
    })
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
pub fn append_message(storage: &AppStorage, msg: &Message, room_id: &[u8; 32]) -> Result<(), PqcError> {
    let room_hex = hex::encode(room_id);

    let key = derive_history_key(room_id)?;

    let json = serde_json::to_string(msg)
        .map_err(|e| PqcError::Format(format!("JSON 序列化失败: {e}")))?;
    let encrypted = sealed_box::seal(&key, json.as_bytes());

    let counter_key = format!("history:next_seq:{room_hex}");
    let prefix = format!("history:msg:{room_hex}:");

    let current = AppStorage::ks_read(&storage.db, &storage.history_ks, |s, ks| {
        s.get(ks, counter_key.as_bytes())
            .map_err(|e| PqcError::Storage(format!("seq read: {e}")))
    })?;
    let seq: u64 = match current {
        Some(v) if v.len() >= 8 => u64::from_le_bytes(v.get(..8).ok_or(PqcError::Storage("seq conversion".into()))?.try_into().map_err(|e: std::array::TryFromSliceError| PqcError::Storage(format!("seq conversion: {e}")))?).checked_add(1).expect("seq overflow"),
        _ => 0,
    };

    AppStorage::ks_write(&storage.db, &storage.history_ks, |tx, ks| {
        tx.insert(ks, counter_key.as_bytes(), seq.to_le_bytes());
        Ok(())
    })?;

    let msg_key = format!("{prefix}:{seq}");

    AppStorage::ks_write(&storage.db, &storage.history_ks, |tx, ks| {
        tx.insert(ks, msg_key.as_bytes(), &encrypted);
        Ok(())
    })?;

    // 清理旧消息（保留最近 MAX_MESSAGES 条）
    if usize::try_from(seq).unwrap_or(0) >= MAX_MESSAGES {
        let oldest = seq.saturating_sub(u64::try_from(MAX_MESSAGES).unwrap());
        let old_key = format!("{prefix}:{oldest}");
        AppStorage::ks_write(&storage.db, &storage.history_ks, |tx, ks| {
            tx.remove(ks, old_key.as_bytes());
            Ok(())
        })?;
    }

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
pub fn append_note(storage: &AppStorage, msg: &Message) -> Result<(), PqcError> {
    let key = derive_note_key()?;
    let json = serde_json::to_string(msg)
        .map_err(|e| PqcError::Format(format!("JSON serialize: {e}")))?;
    let encrypted = sealed_box::seal(&key, json.as_bytes());

    let current = AppStorage::ks_read(&storage.db, &storage.notes_ks, |s, ks| {
        s.get(ks, NOTE_COUNTER)
            .map_err(|e| PqcError::Storage(format!("note seq: {e}")))
    })?;
    let seq: u64 = match current {
        Some(v) if v.len() >= 8 => u64::from_le_bytes(v.get(..8).ok_or(PqcError::Storage("note seq conversion".into()))?.try_into().map_err(|e: std::array::TryFromSliceError| PqcError::Storage(format!("note seq conversion: {e}")))?).checked_add(1).expect("seq not max"),
        _ => 0,
    };
    AppStorage::ks_write(&storage.db, &storage.notes_ks, |tx, ks| {
        tx.insert(ks, NOTE_COUNTER, seq.to_le_bytes());
        Ok(())
    })?;

    let msg_key = format!("note:msg:{seq}");
    AppStorage::ks_write(&storage.db, &storage.notes_ks, |tx, ks| {
        tx.insert(ks, msg_key.as_bytes(), &encrypted);
        Ok(())
    })?;

    Ok(())
}

/// # Errors
///
/// 存储操作失败时返回 `PqcError`。
///
/// # Panics
///
/// 当前缀切割失败时 panic。
pub fn load_notes(storage: &AppStorage) -> Result<Vec<Message>, PqcError> {
    let items = scan_notes_prefix(storage, NOTE_PREFIX)?;
    let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
    for (k, v) in &items {
        if let Ok(seq_str) = String::from_utf8(k.get(NOTE_PREFIX.len()..).ok_or(PqcError::Storage("note prefix cut".into()))?.to_vec()) {
            if let Ok(seq) = seq_str.parse::<u64>() {
                entries.push((seq, v.clone()));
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
pub fn load_room_messages(storage: &AppStorage, room_id: &[u8; 32]) -> Result<Vec<Message>, PqcError> {
    let room_hex = hex::encode(room_id);

    let prefix = format!("history:msg:{room_hex}:");
    let prefix_bytes = prefix.as_bytes().to_vec();

    let items = scan_history_prefix(storage, &prefix_bytes)?;
    let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
    for (k, v) in &items {
        let seq_part = k.get(prefix_bytes.len()..).ok_or_else(|| PqcError::Storage("history key truncated".into()))?;
        if let Ok(seq_str) = String::from_utf8(seq_part.to_vec()) {
            if let Ok(seq) = seq_str.parse::<u64>() {
                entries.push((seq, v.clone()));
            } else {
                crate::dlog!("[history] parse seq failed for key {:?}", seq_part);
            }
        } else {
            crate::dlog!("[history] utf8 parse failed for seq_part");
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

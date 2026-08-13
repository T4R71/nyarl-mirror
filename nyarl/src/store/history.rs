//! 聊天历史加密存储（增量格式）
//!
//! 每条消息独立存储为 `history:msg:<seq_no>`，避免全量重写。
//! `每个房间独立派生历史密钥：HKDF(data_key`, "nyarl-msgs-v3:{room_id_hex}")

use crate::app::Message;
use crate::auth::passphrase;
use crate::crypto::sealed_box;
use crate::error::PqcError;
use crate::store::storage::AppStorage;
use fjall::Readable;
use hkdf::Hkdf;
use sha2::Sha256;

const MAX_TX_RETRIES: usize = 3;

/// 从当前解锁的 `data_key` 派生 HKDF 实例。
///
/// 不做全局缓存，保证锁屏擦除 `CACHED_KEY` 后不会留下可继续解密历史的派生状态。
fn get_hkdf() -> Result<Hkdf<Sha256>, PqcError> {
    let master = passphrase::get_data_key()?;
    Ok(Hkdf::<Sha256>::new(None, &master))
}

/// 最大消息数，超过时删除最旧的
const MAX_MESSAGES: usize = 10000;

fn decode_seq(value: Option<impl AsRef<[u8]>>, field: &str) -> Result<u64, PqcError> {
    match value {
        Some(raw) => {
            let raw = raw.as_ref();
            let bytes = raw
                .get(..8)
                .ok_or_else(|| PqcError::Storage(format!("{field} length invalid")))?;
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|e: std::array::TryFromSliceError| {
                    PqcError::Storage(format!("{field} conversion: {e}"))
                })?;
            Ok(u64::from_le_bytes(arr))
        }
        None => Ok(0),
    }
}

fn next_seq(current: Option<impl AsRef<[u8]>>, field: &str) -> Result<u64, PqcError> {
    decode_seq(current, field)?
        .checked_add(1)
        .ok_or_else(|| PqcError::Storage(format!("{field} overflow")))
}

fn is_tx_conflict(err: &PqcError) -> bool {
    match err {
        PqcError::Storage(msg) => msg.contains("conflict"),
        _ => false,
    }
}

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
        let items: Vec<(Vec<u8>, Vec<u8>)> = s
            .prefix(ks, prefix)
            .map(|item| -> Result<_, PqcError> {
                let (k, v) = item
                    .into_inner()
                    .map_err(|e| PqcError::Storage(format!("iter: {e}")))?;
                Ok((k.as_ref().to_vec(), v.as_ref().to_vec()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(items)
    })
}

/// 读取 notes keyspace 所有匹配前缀的条目
fn scan_notes_prefix(storage: &AppStorage, prefix: &[u8]) -> KvResult {
    AppStorage::ks_read(&storage.db, &storage.notes_ks, |s, ks| {
        let items: Vec<(Vec<u8>, Vec<u8>)> = s
            .prefix(ks, prefix)
            .map(|item| -> Result<_, PqcError> {
                let (k, v) = item
                    .into_inner()
                    .map_err(|e| PqcError::Storage(format!("iter: {e}")))?;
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
pub fn append_message(
    storage: &AppStorage,
    msg: &Message,
    room_id: &[u8; 32],
) -> Result<(), PqcError> {
    let room_hex = hex::encode(room_id);

    let key = derive_history_key(room_id)?;

    let json = serde_json::to_string(msg)
        .map_err(|e| PqcError::Format(format!("JSON 序列化失败: {e}")))?;
    let encrypted = sealed_box::seal(&key, json.as_bytes());

    let counter_key = format!("history:next_seq:{room_hex}");
    let prefix = format!("history:msg:{room_hex}:");

    let mut last_err: Option<PqcError> = None;
    for _attempt in 0..MAX_TX_RETRIES {
        let write_result = AppStorage::ks_write(&storage.db, &storage.history_ks, |tx, ks| {
            let current = tx
                .get(ks, counter_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("seq read: {e}")))?;
            let seq = next_seq(current, "history seq")?;
            let msg_key = format!("{prefix}:{seq}");

            tx.insert(ks, counter_key.as_bytes(), seq.to_le_bytes());
            tx.insert(ks, msg_key.as_bytes(), &encrypted);

            if usize::try_from(seq).ok().is_some_and(|n| n >= MAX_MESSAGES) {
                let max_messages = u64::try_from(MAX_MESSAGES)
                    .map_err(|e| PqcError::Storage(format!("max messages conversion: {e}")))?;
                let oldest = seq.saturating_sub(max_messages);
                let old_key = format!("{prefix}:{oldest}");
                tx.remove(ks, old_key.as_bytes());
            }

            Ok(())
        });

        match write_result {
            Ok(()) => return Ok(()),
            Err(err) if is_tx_conflict(&err) => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }

    Err(last_err.unwrap_or_else(|| PqcError::Storage("history append conflict".into())))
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
    let json =
        serde_json::to_string(msg).map_err(|e| PqcError::Format(format!("JSON serialize: {e}")))?;
    let encrypted = sealed_box::seal(&key, json.as_bytes());

    let mut last_err: Option<PqcError> = None;
    for _attempt in 0..MAX_TX_RETRIES {
        let write_result = AppStorage::ks_write(&storage.db, &storage.notes_ks, |tx, ks| {
            let current = tx
                .get(ks, NOTE_COUNTER)
                .map_err(|e| PqcError::Storage(format!("note seq: {e}")))?;
            let seq = next_seq(current, "note seq")?;
            let msg_key = format!("note:msg:{seq}");

            tx.insert(ks, NOTE_COUNTER, seq.to_le_bytes());
            tx.insert(ks, msg_key.as_bytes(), &encrypted);
            Ok(())
        });

        match write_result {
            Ok(()) => return Ok(()),
            Err(err) if is_tx_conflict(&err) => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }

    Err(last_err.unwrap_or_else(|| PqcError::Storage("note append conflict".into())))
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
        if let Ok(seq_str) = String::from_utf8(
            k.get(NOTE_PREFIX.len()..)
                .ok_or(PqcError::Storage("note prefix cut".into()))?
                .to_vec(),
        ) {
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
pub fn load_room_messages(
    storage: &AppStorage,
    room_id: &[u8; 32],
) -> Result<Vec<Message>, PqcError> {
    let room_hex = hex::encode(room_id);

    let prefix = format!("history:msg:{room_hex}:");
    let prefix_bytes = prefix.as_bytes().to_vec();

    let items = scan_history_prefix(storage, &prefix_bytes)?;
    let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
    for (k, v) in &items {
        let seq_part = k
            .get(prefix_bytes.len()..)
            .ok_or_else(|| PqcError::Storage("history key truncated".into()))?;
        // 去掉前导的 ':'，因为 msg_key = "{prefix}:{seq}"，prefix 本身已带 ':'
        let seq_trimmed = if seq_part.first() == Some(&b':') {
            seq_part.get(1..).unwrap_or(seq_part)
        } else {
            seq_part
        };
        if let Ok(seq_str) = String::from_utf8(seq_trimmed.to_vec()) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::types::MsgDir;
    use crate::auth::passphrase;
    use fjall::Readable;
    use std::ops::Deref;
    use tempfile::TempDir;

    struct TestStorage {
        storage: AppStorage,
        _temp_dir: TempDir,
    }

    impl Deref for TestStorage {
        type Target = AppStorage;

        fn deref(&self) -> &Self::Target {
            &self.storage
        }
    }

    fn setup_test_storage() -> TestStorage {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(&temp_dir.path().to_string_lossy()).unwrap();
        TestStorage {
            storage,
            _temp_dir: temp_dir,
        }
    }

    #[allow(clippy::indexing_slicing)]
    #[test]
    fn test_append_and_load() {
        let _guard = passphrase::cached_key_test_lock();
        // 设置 CACHED_KEY（绕过 Argon2id）
        let test_key = [0x42u8; 32];
        passphrase::set_cached_key_for_test(test_key);

        // 验证 get_data_key 可工作
        let dk = passphrase::get_data_key().expect("data_key should be available");
        assert_eq!(dk, test_key, "data_key should match test key");

        // 验证 derive_history_key 可工作
        let room_id = [0xAAu8; 32];
        let hk = derive_history_key(&room_id).expect("history key should derive");
        eprintln!("derive_history_key OK, len={}", hk.len());

        // 创建测试存储
        let storage = setup_test_storage();
        eprintln!("storage created");

        // 写入消息
        let msg = Message::from_parts(
            MsgDir::Sent,
            "Me",
            "hello world",
            "2024-01-01 00:00:00".to_string(),
        );
        append_message(&storage, &msg, &room_id).expect("append should succeed");
        eprintln!("append OK");

        // 读取回来
        let loaded = load_room_messages(&storage, &room_id).expect("load should succeed");
        assert_eq!(loaded.len(), 1, "should have 1 message after first append");
        assert_eq!(loaded[0].text, "hello world");

        // 再写一条
        let msg2 = Message::from_parts(
            MsgDir::Sent,
            "Me",
            "second message",
            "2024-01-01 00:00:01".to_string(),
        );
        append_message(&storage, &msg2, &room_id).expect("append 2 should succeed");
        eprintln!("append 2 OK");

        let loaded2 = load_room_messages(&storage, &room_id).expect("load 2 should succeed");
        eprintln!("loaded2 {} messages", loaded2.len());
        assert_eq!(
            loaded2.len(),
            2,
            "should have 2 messages after second append"
        );
        assert_eq!(loaded2[0].text, "hello world");
        assert_eq!(loaded2[1].text, "second message");
    }

    #[test]
    fn test_prefix_scan_after_append() {
        let _guard = passphrase::cached_key_test_lock();
        use std::io::Write;
        let mut log = Vec::new();

        let test_key = [0x42u8; 32];
        passphrase::set_cached_key_for_test(test_key);

        let storage = setup_test_storage();
        let room_id = [0xBBu8; 32];
        let room_hex = hex::encode(room_id);

        writeln!(log, "room_hex={}", room_hex).unwrap();

        // 写 3 条消息
        for i in 0..3 {
            let msg =
                Message::from_parts(MsgDir::Sent, "Me", &format!("msg{}", i), "time".to_string());
            append_message(&storage, &msg, &room_id).unwrap();
            writeln!(log, "appended msg{}", i).unwrap();
        }

        // 直接用 scan_history_prefix 检查
        let prefix = format!("history:msg:{room_hex}:");
        writeln!(log, "scan prefix='{}'", prefix).unwrap();

        match scan_history_prefix(&storage, prefix.as_bytes()) {
            Ok(items) => {
                writeln!(log, "scan found {} items", items.len()).unwrap();
                for (k, _) in &items {
                    writeln!(log, "  key_bytes={:?}", k).unwrap();
                    writeln!(log, "  key_str={:?}", std::str::from_utf8(k)).unwrap();
                }
                assert_eq!(items.len(), 3, "should find 3 messages");
            }
            Err(e) => {
                writeln!(log, "scan ERROR: {:?}", e).unwrap();
                panic!("scan failed: {:?}", e);
            }
        }

        // 用 load_room_messages 验证
        match load_room_messages(&storage, &room_id) {
            Ok(loaded) => {
                writeln!(log, "load_room_messages returned {} messages", loaded.len()).unwrap();
                for m in &loaded {
                    writeln!(log, "  msg: {:?}", m.text).unwrap();
                }
                assert_eq!(loaded.len(), 3, "load should return 3");
            }
            Err(e) => {
                writeln!(log, "load ERROR: {:?}", e).unwrap();
                panic!("load failed: {:?}", e);
            }
        }
    }

    // ---- 跨进程持久化测试 ----

    #[test]
    fn test_cross_open_persistence() {
        let _guard = passphrase::cached_key_test_lock();
        let test_key = [0x42u8; 32];
        passphrase::set_cached_key_for_test(test_key);

        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().to_string_lossy().into_owned();
        let room_id = [0xCCu8; 32];

        // 第1阶段：打开、写入、关闭
        {
            let storage = AppStorage::open(&path).unwrap();
            let msg =
                Message::from_parts(MsgDir::Sent, "Me", "persistent hello", "time".to_string());
            append_message(&storage, &msg, &room_id).unwrap();
            // storage 在此 drop，数据库关闭
        }

        // 第2阶段：重新打开、读取
        {
            passphrase::set_cached_key_for_test(test_key);
            let storage = AppStorage::open(&path).unwrap();
            let loaded = load_room_messages(&storage, &room_id).unwrap();
            assert_eq!(loaded.len(), 1, "should persist across open/close");
            assert_eq!(loaded.first().unwrap().text, "persistent hello");
        }
    }

    #[test]
    fn test_different_key_cannot_read() {
        let _guard = passphrase::cached_key_test_lock();
        // 直接验证 sealed_box::open 在不同 key 下的行为。
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().to_string_lossy().into_owned();
        let room_id = [0xDDu8; 32];

        // 写入用 key A
        {
            passphrase::set_cached_key_for_test([0x11u8; 32]);
            let storage = AppStorage::open(&path).unwrap();
            let msg = Message::from_parts(MsgDir::Sent, "Me", "secret", "time".to_string());
            append_message(&storage, &msg, &room_id).unwrap();
        }

        // 用完全不相关的 key 直接解密密封数据，验证 open 返回 Err
        {
            let storage = AppStorage::open(&path).unwrap();
            let room_hex = hex::encode(room_id);
            let prefix = format!("history:msg:{room_hex}:");
            let items = scan_history_prefix(&storage, prefix.as_bytes()).unwrap();

            // 手动用错误的 key 尝试解密
            let wrong_key = [0xFFu8; 32];
            for (_k, encrypted) in &items {
                let result = sealed_box::open(&wrong_key, encrypted);
                assert!(result.is_err(), "wrong key should fail decryption");
            }
        }
    }

    #[test]
    fn test_append_message_sets_counter_and_message_together() {
        let _guard = passphrase::cached_key_test_lock();
        passphrase::set_cached_key_for_test([0x24u8; 32]);

        let storage = setup_test_storage();
        let room_id = [0xEEu8; 32];
        let room_hex = hex::encode(room_id);
        let counter_key = format!("history:next_seq:{room_hex}");
        let msg_prefix = format!("history:msg:{room_hex}:");
        let msg = Message::from_parts(MsgDir::Sent, "Me", "atomic", "time".to_string());

        append_message(&storage, &msg, &room_id).unwrap();

        let counter = AppStorage::ks_read(&storage.db, &storage.history_ks, |snap, ks| {
            snap.get(ks, counter_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("counter read: {e}")))
        })
        .unwrap();
        assert_eq!(decode_seq(counter, "history seq").unwrap(), 1);

        let items = scan_history_prefix(&storage, msg_prefix.as_bytes()).unwrap();
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn test_invalid_counter_returns_error() {
        let _guard = passphrase::cached_key_test_lock();
        passphrase::set_cached_key_for_test([0x35u8; 32]);

        let storage = setup_test_storage();
        let room_id = [0xEFu8; 32];
        let room_hex = hex::encode(room_id);
        let counter_key = format!("history:next_seq:{room_hex}");

        AppStorage::ks_write(&storage.db, &storage.history_ks, |tx, ks| {
            tx.insert(ks, counter_key.as_bytes(), [1u8, 2u8, 3u8]);
            Ok(())
        })
        .unwrap();

        let msg = Message::from_parts(MsgDir::Sent, "Me", "bad counter", "time".to_string());
        let err = append_message(&storage, &msg, &room_id).unwrap_err();
        match err {
            PqcError::Storage(text) => assert!(text.contains("history seq")),
            other => panic!("unexpected error: {other:?}"),
        }

        let items =
            scan_history_prefix(&storage, format!("history:msg:{room_hex}:").as_bytes()).unwrap();
        assert!(items.is_empty());
    }
}

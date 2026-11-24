use crate::app::types::{App, Message, MAX_PENDING_INVITE_SECRETS};
use crate::auth::passphrase;
use crate::crypto::identity::Identity;
use crate::crypto::kdf;
use crate::crypto::mls_group::MlsGroupState;
use crate::crypto::prekey::PreKeyPool;
use crate::network::node::{NetCmd, P2PNode};
use crate::store::storage::AppStorage;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroizing;

pub(crate) fn now_time() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = t.as_secs();
    let local_offset_secs = local_offset_secs_or_default();
    let local_secs = u64::try_from(
        i64::try_from(secs)
            .unwrap_or(0)
            .wrapping_add(local_offset_secs),
    )
    .unwrap_or(0);
    format!(
        "{:02}:{:02}:{:02}",
        (local_secs / 3600) % 24,
        (local_secs / 60) % 60,
        local_secs % 60
    )
}

fn local_offset_secs_or_default() -> i64 {
    if let Ok(tz_str) = std::env::var("TZ") {
        if let Some(offset) = parse_tz_offset(&tz_str) {
            return offset;
        }
    }
    #[cfg(windows)]
    {
        use std::mem;
        unsafe {
            let mut tzi: windows_sys::Win32::System::Time::TIME_ZONE_INFORMATION = mem::zeroed();
            let ret = windows_sys::Win32::System::Time::GetTimeZoneInformation(
                std::ptr::addr_of_mut!(tzi),
            );
            if ret != 0xFFFF_FFFF {
                let bias = i64::from(tzi.Bias);
                return bias.wrapping_neg().wrapping_mul(60);
            }
        }
    }
    8 * 3600
}

fn parse_tz_offset(tz: &str) -> Option<i64> {
    if tz.starts_with("UTC") || tz.starts_with("utc") {
        let rest = &tz[3..];
        if rest.is_empty() {
            return Some(0);
        }
        let sign = if rest.starts_with('+') {
            1i64
        } else if rest.starts_with('-') {
            -1i64
        } else {
            return None;
        };
        let num = &rest[1..];
        if let Some(colon) = num.find(':') {
            let h: i64 = num[..colon].parse().ok()?;
            let m: i64 = num
                .get(colon.checked_add(1).expect("valid")..)
                .expect("valid")
                .parse()
                .ok()?;
            let total: i64 = h.saturating_mul(3600).saturating_add(m.saturating_mul(60));
            return Some(sign.saturating_mul(total));
        }
    }
    None
}

/// 默认群组的确定性 room_id（BLAKE2b("nyarl-default-room-v1")）
pub(crate) fn default_room_id() -> [u8; 32] {
    use blake2::Digest as _;
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(b"nyarl-default-room-v1");
    let hash = hasher.finalize();
    let mut rid = [0u8; 32];
    rid.copy_from_slice(hash.get(..32).expect("hash always 32"));
    rid
}

/// 从磁盘加载所有已持久化的 MLS 房间状态
pub(crate) fn load_rooms_from_disk_raw(storage: &AppStorage) -> Vec<([u8; 32], MlsGroupState)> {
    let mut rooms = Vec::new();
    let items: Vec<(Vec<u8>, Vec<u8>)> =
        match AppStorage::ks_read(&storage.db, &storage.rooms_ks, |s, ks| {
            Ok(s.iter(ks)
                .filter_map(|item| {
                    if let Ok((k, v)) = item.into_inner() {
                        if k.starts_with(b"room:state:") {
                            return Some((k.to_vec(), v.to_vec()));
                        }
                    }
                    None
                })
                .collect())
        }) {
            Ok(v) => v,
            Err(_) => return rooms,
        };
    for (key, val) in items {
        let hex_id = match std::str::from_utf8(key.get(b"room:state:".len()..).unwrap_or(&[])) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let id_bytes = match hex::decode(hex_id) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => continue,
        };
        if let Ok(enc_key) = crate::crypto::mls_group::derive_room_key(&id_bytes) {
            if let Ok(state) = MlsGroupState::deserialize_encrypted(&enc_key, &val) {
                rooms.push((id_bytes, state));
            }
        }
    }
    rooms
}

/// 从磁盘加载已持久化的房间创建者 peer id
pub(crate) fn load_room_creators(storage: &AppStorage) -> HashMap<[u8; 32], String> {
    let mut creators = HashMap::new();
    let items: Vec<(Vec<u8>, Vec<u8>)> =
        match AppStorage::ks_read(&storage.db, &storage.rooms_ks, |s, ks| {
            Ok(s.iter(ks)
                .filter_map(|item| {
                    if let Ok((k, v)) = item.into_inner() {
                        if k.starts_with(b"room:creator:") {
                            return Some((k.to_vec(), v.to_vec()));
                        }
                    }
                    None
                })
                .collect())
        }) {
            Ok(v) => v,
            Err(_) => return creators,
        };
    for (key, val) in items {
        let Ok(hex_id) = std::str::from_utf8(key.get(b"room:creator:".len()..).unwrap_or(&[])) else {
            continue;
        };
        let Ok(id_bytes) = hex::decode(hex_id) else {
            continue;
        };
        if id_bytes.len() != 32 {
            continue;
        }
        let Ok(creator) = std::str::from_utf8(&val) else {
            continue;
        };
        let mut rid = [0u8; 32];
        rid.copy_from_slice(&id_bytes);
        creators.insert(rid, creator.to_owned());
    }
    creators
}

/// 持久化房间创建者 peer id（在创建/加入两条路径上调用）
pub(crate) fn persist_room_creator(app: &App, room_id: &[u8; 32]) -> Result<(), String> {
    let Some(storage) = app.storage.as_ref() else {
        return Ok(());
    };
    let Some(creator) = app.room.room_creators.get(room_id) else {
        return Ok(());
    };
    let db_key = format!("room:creator:{}", hex::encode(room_id));
    AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
        tx.insert(ks, db_key.as_bytes(), creator.as_bytes());
        Ok(())
    })
    .map_err(|e| e.to_string())
}

const ROOM_PINNED_KEY_PREFIX: &str = "room:pinned:";
/// 固定标记的明文：单字节 `b'1'`；记录缺失（旧库）即未固定
const ROOM_PINNED_SET: u8 = b'1';

fn room_pinned_db_key(room_id: &[u8; 32]) -> String {
    format!("{ROOM_PINNED_KEY_PREFIX}{}", hex::encode(room_id))
}

/// 从加密存储载入被用户固定的房间。
///
/// 记录缺失、密钥派生失败或解不开的房间一律按未固定处理（宁可不认也不误认）。
pub(crate) fn load_pinned_rooms(storage: &AppStorage) -> HashSet<[u8; 32]> {
    let mut pinned = HashSet::new();
    let items: Vec<(Vec<u8>, Vec<u8>)> =
        match AppStorage::ks_read(&storage.db, &storage.rooms_ks, |s, ks| {
            Ok(s.iter(ks)
                .filter_map(|item| {
                    if let Ok((k, v)) = item.into_inner() {
                        if k.starts_with(ROOM_PINNED_KEY_PREFIX.as_bytes()) {
                            return Some((k.to_vec(), v.to_vec()));
                        }
                    }
                    None
                })
                .collect())
        }) {
            Ok(v) => v,
            Err(_) => return pinned,
        };
    for (key, val) in items {
        let Some(hex_id) = key.get(ROOM_PINNED_KEY_PREFIX.len()..) else {
            continue;
        };
        let Ok(hex_id) = std::str::from_utf8(hex_id) else {
            continue;
        };
        let Ok(id_bytes) = hex::decode(hex_id) else {
            continue;
        };
        if id_bytes.len() != 32 {
            continue;
        }
        let mut room_id = [0u8; 32];
        room_id.copy_from_slice(&id_bytes);
        let Ok(enc_key) = crate::crypto::mls_group::derive_room_key(&room_id) else {
            continue;
        };
        let Ok(plain) = crate::crypto::sealed_box::open(&enc_key, &val) else {
            continue;
        };
        if plain.first() == Some(&ROOM_PINNED_SET) {
            pinned.insert(room_id);
        }
    }
    pinned
}

/// 该房间历史读写可用的房间密钥代次（当前代 + 保留代）。
///
/// 派生源只有房间自己的 `PqRoomKey`：房间不在内存（未加入、已丢弃、已离开）时
/// 返回空集，调用方据此报错而不得回退到 `data_key` 派生。
pub(crate) fn room_history_keys(
    app: &App,
    room_id: &[u8; 32],
) -> crate::store::history::RoomHistoryKeys {
    app.room.room_keys.get(room_id).map_or_else(
        || crate::store::history::RoomHistoryKeys::new(None, 0, Vec::new()),
        |state| {
            crate::store::history::RoomHistoryKeys::new(
                state.pq_room_key_bytes(),
                state.pq_room_key_gen(),
                state.retired_pq_room_keys(),
            )
        },
    )
}

/// 落盘一个房间的固定标记（用房间密钥加密，与房间状态同一 keyspace）：
/// 固定时写入记录，取消固定时删掉记录。
pub(crate) fn persist_room_pinned(app: &App, room_id: &[u8; 32]) -> Result<(), String> {
    let Some(storage) = app.storage.as_ref() else {
        return Err("应用存储不可用，无法保存房间固定状态".into());
    };
    let db_key = room_pinned_db_key(room_id);
    if !app.room.is_pinned(room_id) {
        return AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
            tx.remove(ks, db_key.as_bytes());
            Ok(())
        })
        .map_err(|e| format!("清除房间固定状态失败: {e}"));
    }
    let enc_key = crate::crypto::mls_group::derive_room_key(room_id)
        .map_err(|e| format!("固定标记加密密钥派生失败: {e}"))?;
    let blob = crate::crypto::sealed_box::seal(&enc_key, &[ROOM_PINNED_SET]);
    AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
        tx.insert(ks, db_key.as_bytes(), &blob);
        Ok(())
    })
    .map_err(|e| format!("保存房间固定状态失败: {e}"))
}

/// 从磁盘加载所有已持久化的对端 KeyPackage（公开数据，无需解密）
pub(crate) fn load_peer_kps_from_disk(storage: &AppStorage) -> HashMap<String, Vec<u8>> {
    let mut kps = HashMap::new();
    let items: Vec<(Vec<u8>, Vec<u8>)> =
        match AppStorage::ks_read(&storage.db, &storage.peers_ks, |s, ks| {
            Ok(s.iter(ks)
                .filter_map(|item| {
                    if let Ok((k, v)) = item.into_inner() {
                        if k.starts_with(b"peer_kp:") {
                            return Some((k.to_vec(), v.to_vec()));
                        }
                    }
                    None
                })
                .collect())
        }) {
            Ok(v) => v,
            Err(_) => return kps,
        };
    for (key, val) in items {
        if let Ok(peer_id) = std::str::from_utf8(key.get(b"peer_kp:".len()..).unwrap_or(&[])) {
            kps.insert(peer_id.to_owned(), val.to_vec());
        }
    }
    kps
}

const ROOM_INVITE_SECRETS_KEY_PREFIX: &str = "room:invite_secrets:";

fn room_invite_secrets_db_key(room_id: &[u8; 32]) -> String {
    format!("{ROOM_INVITE_SECRETS_KEY_PREFIX}{}", hex::encode(room_id))
}

/// 待用加入凭据的明文布局：连续的 32 字节 secret，条数由长度推出
fn encode_invite_secrets(secrets: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(secrets.len().saturating_mul(32));
    for secret in secrets {
        out.extend_from_slice(secret);
    }
    out
}

fn decode_invite_secrets(blob: &[u8]) -> Result<Vec<[u8; 32]>, String> {
    if blob.len() % 32 != 0 || blob.len() / 32 > MAX_PENDING_INVITE_SECRETS {
        return Err("加入凭据记录长度无效".into());
    }
    Ok(blob
        .chunks_exact(32)
        .map(|chunk| {
            let mut secret = [0u8; 32];
            secret.copy_from_slice(chunk);
            secret
        })
        .collect())
}

/// 从加密存储载入所有待用加入凭据。`key_for` 给出每行记录的加密密钥；
/// 派生或解密失败的记录直接跳过（宁可不认也不误认）
fn read_all_invite_secrets(
    storage: &AppStorage,
    key_for: &dyn Fn(&[u8; 32]) -> Option<[u8; 32]>,
) -> HashMap<[u8; 32], Vec<[u8; 32]>> {
    let mut secrets: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
    let items: Vec<(Vec<u8>, Vec<u8>)> =
        match AppStorage::ks_read(&storage.db, &storage.rooms_ks, |s, ks| {
            Ok(s.iter(ks)
                .filter_map(|item| {
                    if let Ok((k, v)) = item.into_inner() {
                        if k.starts_with(ROOM_INVITE_SECRETS_KEY_PREFIX.as_bytes()) {
                            return Some((k.to_vec(), v.to_vec()));
                        }
                    }
                    None
                })
                .collect())
        }) {
            Ok(v) => v,
            Err(_) => return secrets,
        };
    for (key, val) in items {
        let Ok(hex_id) = std::str::from_utf8(
            key.get(ROOM_INVITE_SECRETS_KEY_PREFIX.len()..)
                .unwrap_or(&[]),
        ) else {
            continue;
        };
        let Ok(id_bytes) = hex::decode(hex_id) else {
            continue;
        };
        if id_bytes.len() != 32 {
            continue;
        }
        let mut room_id = [0u8; 32];
        room_id.copy_from_slice(&id_bytes);
        let Some(enc_key) = key_for(&room_id) else {
            continue;
        };
        let Ok(plain) = crate::crypto::sealed_box::open(&enc_key, &val) else {
            continue;
        };
        let Ok(list) = decode_invite_secrets(&plain) else {
            continue;
        };
        if !list.is_empty() {
            secrets.insert(room_id, list);
        }
    }
    secrets
}

/// 从加密存储载入创建者的待用加入凭据（`room:invite_secrets:<room_hex>`，内容用房间密钥加密）
pub(crate) fn load_room_invite_secrets(
    storage: &AppStorage,
) -> HashMap<[u8; 32], Vec<[u8; 32]>> {
    read_all_invite_secrets(storage, &|room_id| {
        crate::crypto::mls_group::derive_room_key(room_id).ok()
    })
}

/// 把某房间的待用加入凭据加密写入 `rooms_ks`；空集合时删除记录。
fn write_invite_secrets(
    storage: &AppStorage,
    room_id: &[u8; 32],
    secrets: &[[u8; 32]],
    enc_key: &[u8; 32],
) -> Result<(), String> {
    let db_key = room_invite_secrets_db_key(room_id);
    if secrets.is_empty() {
        return AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
            tx.remove(ks, db_key.as_bytes());
            Ok(())
        })
        .map_err(|e| format!("清理加入凭据失败: {e}"));
    }
    let blob = crate::crypto::sealed_box::seal(enc_key, &encode_invite_secrets(secrets));
    AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
        tx.insert(ks, db_key.as_bytes(), &blob);
        Ok(())
    })
    .map_err(|e| format!("保存加入凭据失败: {e}"))
}

/// 把某房间的待用加入凭据加密写入 `rooms_ks`；空集合时删除记录。
/// 加密或存储失败都返回错误，调用方必须据此拒绝签发/核销。
pub(crate) fn persist_room_invite_secrets(
    app: &App,
    room_id: &[u8; 32],
) -> Result<(), String> {
    let Some(storage) = app.storage.as_ref() else {
        return Err("应用存储不可用，无法保存加入凭据".into());
    };
    let enc_key = crate::crypto::mls_group::derive_room_key(room_id)
        .map_err(|e| format!("加入凭据加密密钥派生失败: {e}"))?;
    let secrets: &[[u8; 32]] = app
        .room
        .invite_binding
        .pending
        .get(room_id)
        .map_or(&[], Vec::as_slice);
    write_invite_secrets(storage, room_id, secrets, &enc_key)
}

/// 首次使用时从加密存储载入待用加入凭据（创建者重启后旧邀请仍然有效）
pub(crate) fn ensure_room_invite_secrets_loaded(app: &mut App) -> Result<(), String> {
    if app.room.invite_binding.loaded {
        return Ok(());
    }
    let Some(storage) = app.storage.as_ref() else {
        return Err("应用存储不可用，无法载入加入凭据".into());
    };
    let loaded = load_room_invite_secrets(storage);
    for (room_id, secrets) in loaded {
        let entry = app
            .room
            .invite_binding
            .pending
            .entry(room_id)
            .or_default();
        for secret in secrets {
            if entry.len() >= MAX_PENDING_INVITE_SECRETS {
                break;
            }
            entry.push(secret);
        }
    }
    app.room.invite_binding.loaded = true;
    Ok(())
}

fn load_history_from_disk(_storage: &AppStorage) -> Vec<Message> {
    Vec::new() // 1v1 messages are not persisted; room messages are loaded on demand
}
pub(crate) fn setup_identity_and_network(
    storage: Arc<AppStorage>,
    port: u16,
    _data_dir: PathBuf,
    runtime: Option<tokio::runtime::Handle>,
    identity_seed_override: Option<Zeroizing<[u8; 32]>>,
) -> Result<crate::app::types::AppInitResult, String> {
    let login_mode = passphrase::login_mode(&storage)
        .map_err(|e| format!("cannot inspect login policy: {e:?}"))?;
    let identity_seed = if let Some(seed) = identity_seed_override {
        seed
    } else {
        match login_mode {
            passphrase::LoginMode::Passphrase => {
                return Err("passphrase login requires an unwrapped identity seed".into());
            }
            passphrase::LoginMode::UnsupportedLegacy => {
                return Err(
                    "legacy identity profiles are unsupported and cannot be recovered or migrated"
                        .into(),
                );
            }
            passphrase::LoginMode::Uninitialized => {
                return Err("uninitialized identity requires an in-memory seed override".into());
            }
        }
    };
    let identity = Identity::from_seed(&identity_seed).map_err(|e| format!("{e:?}"))?;

    // 设置 data_key 到 CACHED_KEY（历史消息持久化依赖此密钥）
    let data_key =
        kdf::derive_data_key(&identity_seed).map_err(|e| format!("data key derive: {e:?}"))?;
    passphrase::cache_data_key(&*data_key).map_err(|e| format!("data key memory lock: {e:?}"))?;

    let peer_id_hex = identity.peer_id_hex();
    let safety_code = Identity::safety_code(&identity.verifying_key);
    let identity_pk_hex = hex::encode(identity.verifying_key.as_bytes());
    let identity_pk_bytes = *identity.verifying_key.as_bytes();

    let storage_arc = storage.clone();
    let prekey_pool =
        PreKeyPool::with_db(5, Some(storage_arc)).map_err(|e| format!("Prekey: {e:?}"))?;

    let _guard = runtime.as_ref().ok_or("Runtime unavailable")?.enter();
    let (cmd_tx, event_rx) = P2PNode::spawn(identity, prekey_pool);
    _ = cmd_tx.send(NetCmd::Listen(port));

    let messages = load_history_from_disk(&storage);

    Ok((
        (*storage).clone(),
        runtime,
        cmd_tx,
        event_rx,
        peer_id_hex,
        safety_code,
        identity_pk_hex,
        identity_pk_bytes,
        messages,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_setup_requires_unwrapped_seed_override() {
        let temp_dir = tempfile::tempdir().unwrap();
        let data_dir = temp_dir.path().to_path_buf();
        let storage = Arc::new(AppStorage::open(&data_dir.to_string_lossy()).unwrap());
        passphrase::set_login_passphrase(&storage, "CorrectHorse9", &[0x77u8; 32]).unwrap();

        let result = setup_identity_and_network(storage, 0, data_dir, None, None);
        assert!(matches!(
            result,
            Err(ref error) if error.contains("requires an unwrapped identity seed")
        ));
    }

    #[test]
    fn uninitialized_setup_without_override_does_not_persist_a_seed() {
        let temp_dir = tempfile::tempdir().unwrap();
        let data_dir = temp_dir.path().to_path_buf();
        let storage = Arc::new(AppStorage::open(&data_dir.to_string_lossy()).unwrap());

        let result = setup_identity_and_network(storage.clone(), 0, data_dir, None, None);
        assert!(matches!(
            result,
            Err(ref error) if error.contains("in-memory seed override")
        ));
        let raw_exists = AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
            Ok(snap.get(ks, b"identity:raw_entropy")?.is_some())
        })
        .unwrap();
        assert!(!raw_exists);
    }

    #[test]
    fn invite_secret_blob_roundtrips_and_rejects_malformed_layout() {
        let secrets = vec![[0x11; 32], [0x22; 32], [0x33; 32]];
        let blob = encode_invite_secrets(&secrets);
        assert_eq!(blob.len(), 96);
        assert_eq!(decode_invite_secrets(&blob).unwrap(), secrets);
        assert!(decode_invite_secrets(&[]).unwrap().is_empty());

        assert!(decode_invite_secrets(&blob[..95]).is_err());
        let oversized = vec![0u8; (MAX_PENDING_INVITE_SECRETS + 1) * 32];
        assert!(decode_invite_secrets(&oversized).is_err());
    }

    #[test]
    fn invite_secret_storage_encrypts_roundtrips_and_drops_bad_records() {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(&temp_dir.path().to_string_lossy()).unwrap();
        let room_id = [0x5au8; 32];
        let key = [0x77u8; 32];
        let key_for = |_room: &[u8; 32]| Some(key);

        assert!(read_all_invite_secrets(&storage, &key_for).is_empty());
        let secrets = vec![[0x11; 32], [0x22; 32]];
        write_invite_secrets(&storage, &room_id, &secrets, &key).unwrap();
        assert_eq!(
            read_all_invite_secrets(&storage, &key_for).get(&room_id),
            Some(&secrets)
        );
        // 换一把密钥读不回来：落盘内容确实是密文
        let wrong_key = |_room: &[u8; 32]| Some([0x78u8; 32]);
        assert!(!read_all_invite_secrets(&storage, &wrong_key).contains_key(&room_id));

        // 超出上限的记录整条丢弃，而不是截断后当成有效凭据
        let too_many = vec![[0x33u8; 32]; MAX_PENDING_INVITE_SECRETS + 1];
        write_invite_secrets(&storage, &room_id, &too_many, &key).unwrap();
        assert!(!read_all_invite_secrets(&storage, &key_for).contains_key(&room_id));

        write_invite_secrets(&storage, &room_id, &[], &key).unwrap();
        assert!(!read_all_invite_secrets(&storage, &key_for).contains_key(&room_id));
    }
}

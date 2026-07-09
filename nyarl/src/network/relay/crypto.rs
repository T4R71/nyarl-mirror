//! 中继加密工具函数 — 密钥管理、ML-KEM 封装、房间状态持久化、传输加密

use crate::crypto::sealed_box;
use crate::error::PqcError;
use crate::network::transport;
use blake2::{Blake2s256, Digest as _};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;

use crate::crypto::kdf;
use crate::service::storage_trait::FileMeta;
use fjall::{KeyspaceCreateOptions, OptimisticTxDatabase, OptimisticTxKeyspace, Readable};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use x25519_dalek;

use super::protocol::KEY_FILE;
use zeroize::Zeroizing;

type KvPairs = Vec<(Vec<u8>, Vec<u8>)>;

/// 中继进程的本地 fjall 数据库包装（独立实例，非 AppStorage）
#[derive(Clone)]
pub struct RelayDb {
    pub db: OptimisticTxDatabase,
    pub ks: OptimisticTxKeyspace,
}

impl RelayDb {
    #[allow(clippy::redundant_closure)]
    pub fn open(path: &str) -> Result<Self, String> {
        let db_path = std::path::Path::new(path);
        std::fs::create_dir_all(db_path).map_err(|e| format!("Cannot create db dir: {e}"))?;
        let tx_db = OptimisticTxDatabase::builder(db_path)
            .open()
            .map_err(|e| format!("Cannot open fjall: {e}"))?;
        let ks = tx_db
            .keyspace("relay", || KeyspaceCreateOptions::default())
            .map_err(|e| format!("Cannot create keyspace: {e}"))?;
        Ok(Self { db: tx_db, ks })
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let tx = self.db.read_tx();
        Ok(tx
            .get(&self.ks, key)
            .map_err(|e| format!("get: {e}"))?
            .map(|v| v.to_vec()))
    }

    pub fn insert(&self, key: &[u8], value: &[u8]) -> Result<(), String> {
        let mut tx = self.db.write_tx().map_err(|e| format!("write_tx: {e}"))?;
        tx.insert(&self.ks, key, value);
        tx.commit()
            .map_err(|e| format!("commit: {e}"))?
            .map_err(|e| format!("conflict: {e:?}"))
    }

    pub fn remove(&self, key: &[u8]) -> Result<(), String> {
        let mut tx = self.db.write_tx().map_err(|e| format!("write_tx: {e}"))?;
        tx.remove(&self.ks, key);
        tx.commit()
            .map_err(|e| format!("commit: {e}"))?
            .map_err(|e| format!("conflict: {e:?}"))
    }

    pub fn scan_prefix(&self, prefix: &[u8]) -> Result<KvPairs, String> {
        let tx = self.db.read_tx();
        let items: Vec<(Vec<u8>, Vec<u8>)> = tx
            .prefix(&self.ks, prefix)
            .map(|item| -> Result<_, String> {
                let (k, v) = item.into_inner().map_err(|e| format!("iter: {e}"))?;
                Ok((k.to_vec(), v.to_vec()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(items)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoomConfig {
    pub key_rotation_interval_secs: u64,
    pub max_file_size: u64,
    pub invite_policy: u8,
    pub approval_required: bool,
    pub room_name: String,
    #[serde(default)]
    pub admin_ids: Vec<String>, // peer_id hex 列表
    #[serde(default)]
    pub invite_ttl_secs: u64, // 邀请码有效时间（秒）
}

impl Default for RoomConfig {
    fn default() -> Self {
        Self {
            key_rotation_interval_secs: 3600,
            max_file_size: 0,
            invite_policy: 0,
            approval_required: false,
            room_name: String::new(),
            admin_ids: Vec::new(),
            invite_ttl_secs: 3600,
        }
    }
}

/// 成员通道类型: (发送端, `identity_pk`)
pub type MemberChannel = (mpsc::UnboundedSender<Vec<u8>>, [u8; 32]);

pub struct RelayRoom {
    pub members: HashMap<[u8; 32], MemberChannel>,
    // peer_id -> (sender_tx, `identity_pk`)
    pub creator: [u8; 32], // 房间创建者
    pub config: RoomConfig,
    pub pq_room_key: Zeroizing<[u8; 32]>,
    pub pq_room_key_prev: Option<Zeroizing<[u8; 32]>>,
    pub pq_room_key_ts: u64,
    pub ml_kem_ct: Vec<u8>,
    pub file_count: u32,
    pub file_total_size: u64,
    pub invite_tokens: HashMap<[u8; 16], u64>, // token → 过期时间戳
}

pub type RoomRegistry = Arc<tokio::sync::Mutex<HashMap<[u8; 32], RelayRoom>>>;

pub(super) fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(0)
}

// -- Encrypted storage --

pub(super) fn relay_encrypt(key: &[u8; 32], value: &[u8]) -> Vec<u8> {
    sealed_box::seal(key, value)
}

pub(super) fn relay_decrypt(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    sealed_box::open(key, data).ok()
}

/// Machine-bound key derived from hostname + OS + `MachineGuid`, makes relay-key.bin useless on other machines
pub(super) fn machine_bind_key() -> [u8; 32] {
    let host_raw = hostname::get();
    let host_result = host_raw
        .as_ref()
        .ok()
        .and_then(|h| h.to_str().map(|s| s.to_owned()));
    let mid_result = machine_uid::get();

    let host: String;
    let machine_id: String;
    match (&host_result, &mid_result) {
        (Some(h), Ok(m)) => {
            host = h.clone();
            machine_id = m.clone();
        }
        _ => {
            eprintln!("[Relay] WARNING: machine_bind_key 降级——hostname 或 machine_uid 不可用，中继密钥绑定减弱");
            // 降级时混入错误详情以区分不同机器
            let fallback_host = format!("unknown-host-{:?}", host_raw.as_ref().err());
            let fallback_mid = format!("unknown-mid-{:?}", mid_result.as_ref().err());
            host = host_result.unwrap_or(fallback_host);
            machine_id = mid_result.unwrap_or(fallback_mid);
        }
    }

    let mut hasher = blake2::Blake2s256::new();
    hasher.update(b"nyarl-relay-machine-v3");
    hasher.update(host.as_bytes());
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"machine-id:");
    hasher.update(machine_id.as_bytes());
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&hash);
    key
}

pub(super) fn derive_relay_key() -> [u8; 32] {
    let machine_key = machine_bind_key();

    let seed: [u8; 32] = 'seed: {
        let data = match std::fs::read(KEY_FILE) {
            Ok(d) if d.len() >= 24 + 32 => d,
            _ => break 'seed generate_and_store_seed(&machine_key),
        };
        match sealed_box::open(&machine_key, &data) {
            Ok(dec) if dec.len() >= 64 => {
                let seed_slice = match dec.get(..32) {
                    Some(s) => s,
                    None => break 'seed generate_and_store_seed(&machine_key),
                };
                let mut s = [0u8; 32];
                s.copy_from_slice(seed_slice);
                let stored_checksum: [u8; 32] = dec
                    .get(32..64)
                    .and_then(|s| s.try_into().ok())
                    .unwrap_or_default();
                let computed_checksum = {
                    let mut hasher = Blake2s256::new();
                    hasher.update(s);
                    let hash = hasher.finalize();
                    let mut c = [0u8; 32];
                    c.copy_from_slice(&hash);
                    c
                };
                if bool::from(stored_checksum.ct_eq(&computed_checksum)) {
                    s
                } else {
                    eprintln!(
                        "[Relay] seed integrity check failed — key file corrupted, regenerating"
                    );
                    break 'seed generate_and_store_seed(&machine_key);
                }
            }
            _ => break 'seed generate_and_store_seed(&machine_key),
        }
    };

    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "relay".into());
    let mut key = [0u8; 32];
    if let Err(e) =
        kdf::hkdf_expand_into(&seed, format!("nyarl-relay-v1:{host}").as_bytes(), &mut key)
    {
        eprintln!("[Relay] CRITICAL: HKDF expand 失败: {e:?}");
    }
    key
}

fn generate_and_store_seed(enc_key: &[u8; 32]) -> [u8; 32] {
    let mut s = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut s);
    store_seed_with_integrity(enc_key, &s);
    s
}

/// 存储种子 + `BLAKE2b` 完整性校验值
fn store_seed_with_integrity(enc_key: &[u8; 32], seed: &[u8; 32]) {
    let checksum = {
        let mut hasher = Blake2s256::new();
        hasher.update(seed);
        let hash = hasher.finalize();
        let mut c = [0u8; 32];
        c.copy_from_slice(&hash);
        c
    };
    let mut blob = Vec::with_capacity(64);
    blob.extend_from_slice(seed);
    blob.extend_from_slice(&checksum);
    let out = sealed_box::seal(enc_key, &blob);
    if let Err(e) = std::fs::write(KEY_FILE, &out) {
        eprintln!("[Relay] CRITICAL: 无法写入密钥文件 {KEY_FILE}: {e}");
    }
}

// ── ML-KEM 种子管理 ──

/// 从中继主密钥派生 ML-KEM 种子（64 字节，分为 d‖z 两个 32 字节部分）
pub(super) fn derive_mlkem_seed(relay_key: &[u8; 32]) -> [u8; 64] {
    let mut seed = [0u8; 64];
    _ = kdf::hkdf_expand_into(relay_key, b"nyarl-relay-mlkem-seed-v1", &mut seed);
    seed
}

/// 从种子生成 ML-KEM-1024 密钥对（确定性派生）
pub(super) fn derive_mlkem_keypair(
    seed: &[u8; 64],
) -> (
    ml_kem::DecapsulationKey<ml_kem::MlKem1024>,
    ml_kem::EncapsulationKey<ml_kem::MlKem1024>,
) {
    use ml_kem::array::Array;
    let seed_arr: ml_kem::Seed = Array::from(*seed);
    let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed(seed_arr);
    let ek = dk.encapsulation_key().clone();
    (dk, ek)
}

/// 用 ML-KEM 加密 `pq_room_key，返回` (ct, `encrypted_key`)
/// `encrypted_key` = `sealed_box(shared_secret`, `pq_room_key`)
pub(super) fn mlkem_seal_pqkey(
    ek: &ml_kem::EncapsulationKey<ml_kem::MlKem1024>,
    pq_key: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    use ml_kem::Encapsulate as _;
    let (ct_arr, ss_arr) = ek.encapsulate();
    let mut shared = Zeroizing::new([0u8; 32]);
    shared.copy_from_slice(&ss_arr[..]);
    let encrypted = sealed_box::seal(&shared, pq_key);
    let ct_bytes: &[u8] = &ct_arr[..];
    (ct_bytes.to_vec(), encrypted)
}

/// 用 ML-KEM 解密 `pq_room_key`
pub(super) fn mlkem_open_pqkey(
    dk: &ml_kem::DecapsulationKey<ml_kem::MlKem1024>,
    ct: &[u8],
    encrypted: &[u8],
) -> Option<[u8; 32]> {
    use ml_kem::Decapsulate as _;
    let ss_arr = dk.decapsulate_slice(ct).ok()?;
    let mut shared = Zeroizing::new([0u8; 32]);
    shared.copy_from_slice(&ss_arr[..]);
    sealed_box::open(&shared, encrypted).ok().and_then(|v| {
        if v.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&v);
            Some(key)
        } else {
            None
        }
    })
}

/// 生成新的 `pq_room_key` 并 ML-KEM 加密存储
pub(super) fn generate_pq_room_key(
    _dk: &ml_kem::DecapsulationKey<ml_kem::MlKem1024>,
    ek: &ml_kem::EncapsulationKey<ml_kem::MlKem1024>,
) -> (Zeroizing<[u8; 32]>, Vec<u8>, Vec<u8>) {
    let mut key = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut *key);
    let (ct, enc) = mlkem_seal_pqkey(ek, &key);
    (key, ct, enc)
}

/// 重新包裹房间的所有文件 `wrapped_key：用旧` key 解开，用新 key 重新包裹
pub(super) fn rewrap_all_wrapped_keys(
    db: &RelayDb,
    relay_key: &[u8; 32],
    rid: &[u8; 32],
    old_key: &[u8; 32],
    new_key: &[u8; 32],
) {
    let engine = base64::engine::general_purpose::STANDARD;
    let prefix = format!("relay:file_meta:{}:", hex::encode(rid));
    let mut to_update: Vec<(Vec<u8>, FileMeta)> = Vec::new();
    if let Ok(items) = db.scan_prefix(prefix.as_bytes()) {
        for (k, v) in &items {
            if let Some(plain) = relay_decrypt(relay_key, v) {
                if let Ok(mut meta) = serde_json::from_slice::<FileMeta>(&plain) {
                    if let Ok(wk_bytes) = base64::Engine::decode(&engine, &meta.wrapped_key) {
                        if let Ok(file_key) = sealed_box::open(old_key, &wk_bytes) {
                            if file_key.len() == 32 {
                                let mut fk = [0u8; 32];
                                fk.copy_from_slice(&file_key);
                                let new_wrapped = sealed_box::seal(new_key, &fk);
                                meta.wrapped_key = base64::Engine::encode(&engine, &new_wrapped);
                                to_update.push((k.clone(), meta));
                            }
                        }
                    }
                }
            }
        }
    }
    for (k, meta) in to_update {
        if let Ok(json) = serde_json::to_string(&meta) {
            let enc = relay_encrypt(relay_key, json.as_bytes());
            _ = db.insert(&k, &enc);
        }
    }
}

/// 中继不得向客户端广播可用于解密 MLS 应用消息的房间消息密钥。
/// `pq_room_key` 仅用于中继侧既有文件 wrapped_key 重包裹与旧数据迁移，禁止外发。
pub(super) fn broadcast_new_key(_room: &RelayRoom, _old_key: &[u8; 32], _new_key: &[u8; 32]) {}

/// 执行 `pq_room_key` 轮换 + 重新包裹所有文件 `wrapped_key，返回新密钥`
pub(super) fn rotate_and_rewrap(
    room: &mut RelayRoom,
    rid: &[u8; 32],
    db: &RelayDb,
    relay_key: &[u8; 32],
    dk: &Arc<ml_kem::DecapsulationKey<ml_kem::MlKem1024>>,
    ek: &Arc<ml_kem::EncapsulationKey<ml_kem::MlKem1024>>,
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let old_key = room.pq_room_key.clone();
    let (new_key, ct, enc) = generate_pq_room_key(dk, ek);
    let ret = new_key.clone();
    room.pq_room_key_prev = Some(old_key.clone());
    room.pq_room_key = new_key;
    room.pq_room_key_ts = now_ms();
    room.ml_kem_ct = {
        let ct_len_u32 = u32::try_from(ct.len()).unwrap_or(0);
        let cap = ct
            .len()
            .checked_add(enc.len())
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| PqcError::Crypto("blob capacity overflow".into()))?;
        let mut blob = Vec::with_capacity(cap);
        blob.extend_from_slice(&ct_len_u32.to_le_bytes());
        blob.extend_from_slice(&ct);
        blob.extend_from_slice(&enc);
        blob
    };
    rewrap_all_wrapped_keys(db, relay_key, rid, &old_key, &ret);
    Ok(ret)
}

// ── 房间状态持久化 ──

/// 保存全部房间的完整状态（含 config + `pq_room_key` 加密等）
pub(super) fn save_relay_rooms(db: &RelayDb, key: &[u8; 32], rooms: &HashMap<[u8; 32], RelayRoom>) {
    let ids: Vec<String> = rooms.keys().map(hex::encode).collect();
    if let Ok(json) = serde_json::to_string(&ids) {
        let enc = relay_encrypt(key, json.as_bytes());
        _ = db.insert(b"relay:rooms", &enc);
    }
    for (rid, room) in rooms {
        let rid_hex = hex::encode(rid);
        if let Ok(json) = serde_json::to_string(&room.config) {
            let enc = relay_encrypt(key, json.as_bytes());
            let k = format!("relay:room_config:{rid_hex}");
            _ = db.insert(k.as_bytes(), &enc);
        }
        if !room.ml_kem_ct.is_empty() {
            let k = format!("relay:pqkey_ct:{rid_hex}");
            _ = db.insert(k.as_bytes(), &room.ml_kem_ct);
        }
        let ck = format!("relay:room_creator:{rid_hex}");
        _ = db.insert(ck.as_bytes(), hex::encode(room.creator).as_bytes());
        let meta = format!("{}:{}", room.file_count, room.file_total_size);
        let mk = format!("relay:filemeta:{rid_hex}");
        _ = db.insert(mk.as_bytes(), &relay_encrypt(key, meta.as_bytes()));
    }
}

/// 从持久化存储加载全部房间（含 config + `pq_room_key` 解密）
pub(super) fn load_relay_rooms(
    db: &RelayDb,
    key: &[u8; 32],
    dk: &ml_kem::DecapsulationKey<ml_kem::MlKem1024>,
) -> HashMap<[u8; 32], RelayRoom> {
    let mut rooms = HashMap::new();
    if let Ok(Some(data)) = db.get(b"relay:rooms") {
        if let Some(plain) = relay_decrypt(key, &data) {
            if let Ok(ids) = serde_json::from_str::<Vec<String>>(&String::from_utf8_lossy(&plain)) {
                for rid_hex in ids {
                    if let Ok(rid) = hex::decode(&rid_hex) {
                        if rid.len() == 32 {
                            let mut rid_arr = [0u8; 32];
                            rid_arr.copy_from_slice(&rid);
                            let config = {
                                let ck = format!("relay:room_config:{rid_hex}");
                                if let Ok(Some(cdata)) = db.get(ck.as_bytes()) {
                                    relay_decrypt(key, &cdata)
                                        .map(|plain| {
                                            serde_json::from_str::<RoomConfig>(
                                                &String::from_utf8_lossy(&plain),
                                            )
                                            .unwrap_or_default()
                                        })
                                        .unwrap_or_default()
                                } else {
                                    RoomConfig::default()
                                }
                            };
                            let pk = format!("relay:pqkey_ct:{rid_hex}");
                            let ml_kem_ct =
                                db.get(pk.as_bytes()).ok().flatten().unwrap_or_default();
                            let pq_room_key = if !ml_kem_ct.is_empty() && ml_kem_ct.len() >= 4 {
                                let ct_len_bytes: [u8; 4] = ml_kem_ct
                                    .get(..4)
                                    .and_then(|s| s.try_into().ok())
                                    .unwrap_or_default();
                                let ct_len =
                                    usize::try_from(u32::from_le_bytes(ct_len_bytes)).unwrap_or(0);
                                if let Some(ct_end) = 4_usize.checked_add(ct_len) {
                                    if ct_end <= ml_kem_ct.len() {
                                        let ct = match ml_kem_ct.get(4..ct_end) {
                                            Some(s) => s,
                                            None => &[],
                                        };
                                        let enc = match ml_kem_ct.get(ct_end..) {
                                            Some(s) => s,
                                            None => &[],
                                        };
                                        mlkem_open_pqkey(dk, ct, enc)
                                            .map(Zeroizing::new)
                                            .unwrap_or_else(|| Zeroizing::new([0u8; 32]))
                                    } else {
                                        Zeroizing::new([0u8; 32])
                                    }
                                } else {
                                    Zeroizing::new([0u8; 32])
                                }
                            } else {
                                Zeroizing::new([0u8; 32])
                            };
                            let mk = format!("relay:filemeta:{rid_hex}");
                            let (file_count, file_total_size) =
                                if let Ok(Some(mdata)) = db.get(mk.as_bytes()) {
                                    relay_decrypt(key, &mdata)
                                        .map(|plain| {
                                            let s = String::from_utf8_lossy(&plain);
                                            let parts: Vec<&str> = s.split(':').collect();
                                            if parts.len() == 2 {
                                                (
                                                    parts
                                                        .first()
                                                        .copied()
                                                        .and_then(|p| p.parse().ok())
                                                        .unwrap_or(0),
                                                    parts
                                                        .get(1)
                                                        .copied()
                                                        .and_then(|p| p.parse().ok())
                                                        .unwrap_or(0),
                                                )
                                            } else {
                                                (0, 0)
                                            }
                                        })
                                        .unwrap_or((0, 0))
                                } else {
                                    (0, 0)
                                };

                            let creator = {
                                let ck = format!("relay:room_creator:{rid_hex}");
                                if let Ok(Some(cdata)) = db.get(ck.as_bytes()) {
                                    let cstr = String::from_utf8_lossy(&cdata);
                                    hex::decode(cstr.as_ref())
                                        .ok()
                                        .and_then(|cbytes| {
                                            if cbytes.len() == 32 {
                                                let mut arr = [0u8; 32];
                                                arr.copy_from_slice(&cbytes);
                                                Some(arr)
                                            } else {
                                                None
                                            }
                                        })
                                        .unwrap_or([0u8; 32])
                                } else {
                                    [0u8; 32]
                                }
                            };

                            rooms.insert(
                                rid_arr,
                                RelayRoom {
                                    members: HashMap::new(),
                                    creator,
                                    config,
                                    pq_room_key,
                                    pq_room_key_prev: None,
                                    pq_room_key_ts: 0,
                                    ml_kem_ct,
                                    file_count,
                                    file_total_size,
                                    invite_tokens: HashMap::new(),
                                },
                            );
                        }
                    }
                }
            }
        }
    }
    rooms
}

// -- Mailbox storage --

fn decode_history_blob(key: &[u8], value: &[u8]) -> Option<(u64, [u8; 32], Vec<u8>)> {
    let relay_key: [u8; 32] = key.try_into().ok()?;
    let plain = relay_decrypt(&relay_key, value)?;
    if plain.len() < 40 {
        return None;
    }
    let ts_bytes: [u8; 8] = plain.get(..8)?.try_into().ok()?;
    let ts = u64::from_le_bytes(ts_bytes);
    let mut sender = [0u8; 32];
    sender.copy_from_slice(plain.get(8..40)?);
    let payload = plain.get(40..)?.to_vec();
    Some((ts, sender, payload))
}

pub(super) fn room_history_store(
    db: &RelayDb,
    key: &[u8],
    room_id: &[u8; 32],
    sender: &[u8; 32],
    payload: &[u8],
) -> Result<(), PqcError> {
    let ts = now_ms();
    let cap = 8_usize
        .checked_add(32)
        .and_then(|v| v.checked_add(payload.len()))
        .ok_or_else(|| PqcError::Crypto("room history blob capacity overflow".into()))?;
    let mut blob = Vec::with_capacity(cap);
    blob.extend_from_slice(&ts.to_le_bytes());
    blob.extend_from_slice(sender);
    blob.extend_from_slice(payload);
    let relay_key: [u8; 32] = key
        .try_into()
        .map_err(|_e| PqcError::Crypto("relay key length invalid".into()))?;
    let value = relay_encrypt(&relay_key, &blob);
    let k = format!("relay:hist:{}:{}", hex::encode(room_id), ts);
    if let Err(e) = db.insert(k.as_bytes(), &value) {
        eprintln!("[Relay] 房间历史存储失败: {e}");
    }
    Ok(())
}

pub(super) fn room_history_replay(
    db: &RelayDb,
    key: &[u8],
    room_id: &[u8; 32],
) -> Vec<([u8; 32], Vec<u8>)> {
    let prefix = format!("relay:hist:{}:", hex::encode(room_id));
    let mut msgs: Vec<(u64, [u8; 32], Vec<u8>)> = Vec::new();
    if let Ok(items) = db.scan_prefix(prefix.as_bytes()) {
        for (_k, v) in &items {
            if let Some((ts, sender, payload)) = decode_history_blob(key, v) {
                msgs.push((ts, sender, payload));
            }
        }
    }
    msgs.sort_by_key(|(ts, _, _)| *ts);
    msgs.into_iter().map(|(_, s, p)| (s, p)).collect()
}

pub(super) fn room_history_cleanup(db: &RelayDb, key: &[u8], ttl_secs: u64) {
    let cutoff = now_ms().wrapping_sub(ttl_secs.wrapping_mul(1000));
    let mut to_remove = Vec::new();
    if let Ok(items) = db.scan_prefix(b"relay:hist:") {
        for (k, v) in &items {
            if let Some((ts, _, _)) = decode_history_blob(key, v) {
                if ts < cutoff {
                    to_remove.push(k.clone());
                }
            }
        }
    }
    for k in to_remove {
        if let Err(e) = db.remove(&k) {
            eprintln!("[Relay] 历史记录删除失败: {e}");
        }
    }
}

// ── Relay transport encryption helpers ──

/// X25519 ECDH handshake: exchange ephemeral keys, derive transport key
pub(crate) async fn relay_ecd_h<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
) -> Result<[u8; 32], String> {
    let eph_sk = crate::crypto::random_x25519_scalar();
    let ephemeral_pk = crate::crypto::x25519_pk_from_sk(&eph_sk);
    stream
        .write_all(&ephemeral_pk)
        .await
        .map_err(|e| e.to_string())?;
    let mut peer_eph_pk = [0u8; 32];
    stream
        .read_exact(&mut peer_eph_pk)
        .await
        .map_err(|e| e.to_string())?;
    let shared = x25519_dalek::x25519(*eph_sk, peer_eph_pk);
    drop(eph_sk);
    Ok(kdf::derive_transport_key(&shared))
}

/// Encrypt and send data: [nonce:24][len:4][ct] (delegates to `transport::send`)
pub(crate) async fn relay_encrypt_send<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    key: &[u8; 32],
    data: &[u8],
) -> Result<(), String> {
    transport::send(stream, key, data)
        .await
        .map_err(|e| e.to_string())
}

/// Receive and decrypt data: [nonce:24][len:4][ct] (delegates to `transport::recv`)
pub(crate) async fn relay_decrypt_recv<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    transport::recv(stream, key)
        .await
        .map_err(|e| e.to_string())
}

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
use fjall::{KeyspaceCreateOptions, OptimisticTxDatabase, OptimisticTxKeyspace, Readable};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use x25519_dalek;

use super::protocol::KEY_FILE;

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
    pub creator: [u8; 32],     // 房间创建者
    pub creator_pending: bool, // manager 授权仅可用于首次 CMD_ROOM_CREATE
    pub config: RoomConfig,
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
        let ck = format!("relay:room_creator:{rid_hex}");
        _ = db.insert(ck.as_bytes(), hex::encode(room.creator).as_bytes());
        let meta = format!("{}:{}", room.file_count, room.file_total_size);
        let mk = format!("relay:filemeta:{rid_hex}");
        _ = db.insert(mk.as_bytes(), &relay_encrypt(key, meta.as_bytes()));
    }
}

/// 从持久化存储加载全部房间（含 config + `pq_room_key` 解密）
pub(super) fn load_relay_rooms(db: &RelayDb, key: &[u8; 32]) -> HashMap<[u8; 32], RelayRoom> {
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
                                    creator_pending: false,
                                    config,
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

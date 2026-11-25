//! 中继加密工具函数 — 密钥管理、ML-KEM 封装、房间状态持久化、传输加密

use crate::crypto::sealed_box;
use crate::error::PqcError;
use crate::network::transport;
use crate::room_protocol::SignedDevelopmentRoomGenesis;
use blake2::{Blake2s256, Digest as _};
use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;

use crate::crypto::kdf;
use fjall::{KeyspaceCreateOptions, OptimisticTxDatabase, OptimisticTxKeyspace, Readable};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use x25519_dalek;
use ed25519_dalek::Signer as _;
use zeroize::Zeroize as _;

use super::protocol::KEY_FILE;

type KvPairs = Vec<(Vec<u8>, Vec<u8>)>;
const TPM_SEED_MAGIC: &[u8] = b"NYARL-RELAY-TPM1\0";
const DPAPI_SEED_MAGIC: &[u8] = b"NYARL-RELAY-DPAPI1\0";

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
            invite_ttl_secs: 1800,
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
    pub invite_tokens: HashMap<[u8; 16], u64>, // token -> expiry in Unix milliseconds
    pub genesis: SignedDevelopmentRoomGenesis,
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

pub(super) fn derive_relay_key() -> Result<[u8; 32], String> {
    let machine_key = machine_bind_key();

    let seed = match std::fs::read(KEY_FILE) {
        Ok(data) => load_relay_seed(&machine_key, &data)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            generate_and_store_seed(&machine_key)?
        }
        Err(e) => return Err(format!("read {KEY_FILE}: {e}")),
    };

    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "relay".into());
    let mut key = [0u8; 32];
    kdf::hkdf_expand_into(&seed, format!("nyarl-relay-v1:{host}").as_bytes(), &mut key)
        .map_err(|e| format!("derive relay key: {e}"))?;
    Ok(key)
}

fn load_relay_seed(machine_key: &[u8; 32], data: &[u8]) -> Result<[u8; 32], String> {
    if let Some(tpm_blob) = data.strip_prefix(TPM_SEED_MAGIC) {
        return crate::auth::tpm::tpm_unseal(tpm_blob)
            .map_err(|e| format!("TPM unseal relay seed: {e}"));
    }
    if let Some(dpapi_blob) = data.strip_prefix(DPAPI_SEED_MAGIC) {
        return dpapi_unprotect_seed(dpapi_blob);
    }

    let dec =
        sealed_box::open(machine_key, data).map_err(|e| format!("open legacy relay seed: {e}"))?;
    if dec.len() != 64 {
        return Err("legacy relay seed length invalid".into());
    }
    let seed: [u8; 32] = dec
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "legacy relay seed missing".to_owned())?;
    let stored_checksum: [u8; 32] = dec
        .get(32..64)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "legacy relay checksum missing".to_owned())?;
    let computed_checksum = {
        let mut hasher = Blake2s256::new();
        hasher.update(seed);
        let hash = hasher.finalize();
        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(&hash);
        checksum
    };
    if !bool::from(stored_checksum.ct_eq(&computed_checksum)) {
        return Err("relay seed integrity check failed".into());
    }

    #[cfg(windows)]
    {
        store_seed_with_integrity(machine_key, &seed)
            .map_err(|e| format!("migrate relay seed to OS protection: {e}"))?;
        eprintln!("[Relay] 已将旧 relay seed 迁移到 TPM/DPAPI 格式");
    }
    #[cfg(not(windows))]
    if crate::auth::tpm::is_tpm_available() {
        store_seed_with_integrity(machine_key, &seed)
            .map_err(|e| format!("migrate relay seed to TPM: {e}"))?;
    }
    Ok(seed)
}

fn generate_and_store_seed(enc_key: &[u8; 32]) -> Result<[u8; 32], String> {
    let mut s = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut s);
    store_seed_with_integrity(enc_key, &s)?;
    Ok(s)
}

/// 存储种子 + `BLAKE2b` 完整性校验值
fn store_seed_with_integrity(_enc_key: &[u8; 32], seed: &[u8; 32]) -> Result<(), String> {
    if crate::auth::tpm::is_tpm_available() {
        match crate::auth::tpm::tpm_seal(seed) {
            Ok(sealed) => {
                let mut out = Vec::with_capacity(TPM_SEED_MAGIC.len().saturating_add(sealed.len()));
                out.extend_from_slice(TPM_SEED_MAGIC);
                out.extend_from_slice(&sealed);
                return write_sensitive_file(KEY_FILE, &out);
            }
            Err(e) => eprintln!("[Relay] TPM seal 不可用，改用 OS 凭据保护: {e}"),
        }
    }

    #[cfg(windows)]
    {
        let sealed = dpapi_protect_seed(seed)?;
        let mut out = Vec::with_capacity(DPAPI_SEED_MAGIC.len().saturating_add(sealed.len()));
        out.extend_from_slice(DPAPI_SEED_MAGIC);
        out.extend_from_slice(&sealed);
        write_sensitive_file(KEY_FILE, &out)
    }

    #[cfg(not(windows))]
    {
        eprintln!(
            "[Relay] WARNING: TPM 不可用，relay seed 使用兼容 machine-bound 格式；请收紧文件权限"
        );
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
        let out = sealed_box::seal(_enc_key, &blob);
        write_sensitive_file(KEY_FILE, &out)
    }
}

#[cfg(windows)]
fn dpapi_protect_seed(seed: &[u8; 32]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(seed.len()).map_err(|_| "DPAPI input too large".to_owned())?,
        pbData: seed.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &raw const input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut output,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CryptProtectData: {}",
            std::io::Error::last_os_error()
        ));
    }
    let output_len = usize::try_from(output.cbData).map_err(|_| "DPAPI output too large")?;
    let result = unsafe { std::slice::from_raw_parts(output.pbData, output_len).to_vec() };
    unsafe {
        _ = LocalFree(output.pbData.cast());
    }
    Ok(result)
}

#[cfg(windows)]
fn dpapi_unprotect_seed(blob: &[u8]) -> Result<[u8; 32], String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(blob.len()).map_err(|_| "DPAPI input too large".to_owned())?,
        pbData: blob.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &raw const input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut output,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CryptUnprotectData: {}",
            std::io::Error::last_os_error()
        ));
    }
    let output_len = usize::try_from(output.cbData).map_err(|_| "DPAPI output too large")?;
    if output_len != 32 {
        unsafe {
            if !output.pbData.is_null() {
                std::ptr::write_bytes(output.pbData, 0, output_len);
                _ = LocalFree(output.pbData.cast());
            }
        }
        return Err("DPAPI relay seed length invalid".into());
    }
    let mut seed = [0u8; 32];
    unsafe {
        seed.copy_from_slice(std::slice::from_raw_parts(output.pbData, output_len));
        std::ptr::write_bytes(output.pbData, 0, output_len);
        _ = LocalFree(output.pbData.cast());
    }
    Ok(seed)
}

#[cfg(not(windows))]
fn dpapi_unprotect_seed(_blob: &[u8]) -> Result<[u8; 32], String> {
    Err("DPAPI relay seed cannot be opened on this platform".into())
}

fn write_sensitive_file(path: impl AsRef<Path>, data: &[u8]) -> Result<(), String> {
    let path = path.as_ref();
    let display = path.display();
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("open sensitive file {display}: {e}"))?;
    file.write_all(data)
        .map_err(|e| format!("write sensitive file {display}: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("sync sensitive file {display}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod sensitive file {display}: {e}"))?;
    }
    Ok(())
}

// ── 房间状态持久化 ──

/// 原子保存全部房间状态；序列化或提交失败时不留下部分记录。
pub(super) fn save_relay_rooms(
    db: &RelayDb,
    key: &[u8; 32],
    rooms: &HashMap<[u8; 32], RelayRoom>,
) -> Result<(), String> {
    let mut records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut ids: Vec<String> = rooms.keys().map(hex::encode).collect();
    ids.sort_unstable();
    let index = serde_json::to_vec(&ids).map_err(|e| format!("encode relay room index: {e}"))?;
    records.push((b"relay:rooms".to_vec(), relay_encrypt(key, &index)));

    for (rid, room) in rooms {
        let rid_hex = hex::encode(rid);
        let config = serde_json::to_vec(&room.config)
            .map_err(|e| format!("encode relay room config {rid_hex}: {e}"))?;
        records.push((
            format!("relay:room_config:{rid_hex}").into_bytes(),
            relay_encrypt(key, &config),
        ));
        records.push((
            format!("relay:room_creator:{rid_hex}").into_bytes(),
            hex::encode(room.creator).into_bytes(),
        ));
        records.push((
            format!("relay:room_genesis:{rid_hex}").into_bytes(),
            relay_encrypt(key, &room.genesis.encode()),
        ));

        let mut member_records: Vec<(String, String)> = room
            .members
            .iter()
            .map(|(peer_id, (_, identity_pk))| (hex::encode(peer_id), hex::encode(identity_pk)))
            .collect();
        member_records.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let members = serde_json::to_vec(&member_records)
            .map_err(|e| format!("encode relay room members {rid_hex}: {e}"))?;
        records.push((
            format!("relay:room_members:{rid_hex}").into_bytes(),
            relay_encrypt(key, &members),
        ));

        let mut invite_records: Vec<(String, u64)> = room
            .invite_tokens
            .iter()
            .map(|(token, expiry)| (hex::encode(token), *expiry))
            .collect();
        invite_records.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let invites = serde_json::to_vec(&invite_records)
            .map_err(|e| format!("encode relay room invites {rid_hex}: {e}"))?;
        records.push((
            format!("relay:room_invites:{rid_hex}").into_bytes(),
            relay_encrypt(key, &invites),
        ));

        let meta = format!("{}:{}", room.file_count, room.file_total_size);
        records.push((
            format!("relay:filemeta:{rid_hex}").into_bytes(),
            relay_encrypt(key, meta.as_bytes()),
        ));
    }

    let mut tx = db
        .db
        .write_tx()
        .map_err(|e| format!("write relay rooms: {e}"))?;
    for (record_key, value) in &records {
        tx.insert(&db.ks, record_key.as_slice(), value.as_slice());
    }
    tx.commit()
        .map_err(|e| format!("commit relay rooms: {e}"))?
        .map_err(|e| format!("relay room write conflict: {e:?}"))
}

fn load_encrypted_room_record(
    db: &RelayDb,
    key: &[u8; 32],
    record_key: &str,
) -> Result<Option<Vec<u8>>, String> {
    db.get(record_key.as_bytes())?
        .map(|data| {
            relay_decrypt(key, &data)
                .ok_or_else(|| format!("decrypt persisted relay record {record_key}"))
        })
        .transpose()
}

fn decode_persisted_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(value).map_err(|e| format!("decode {label}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be {N} bytes"))
}

/// 从持久化存储加载全部房间。索引不存在表示首次启动；已存在记录损坏时失败关闭。
pub(super) fn load_relay_rooms(
    db: &RelayDb,
    key: &[u8; 32],
) -> Result<HashMap<[u8; 32], RelayRoom>, String> {
    let Some(index_data) = db.get(b"relay:rooms")? else {
        return Ok(HashMap::new());
    };
    let index_plain = relay_decrypt(key, &index_data)
        .ok_or_else(|| "decrypt persisted relay room index".to_owned())?;
    let ids: Vec<String> = serde_json::from_slice(&index_plain)
        .map_err(|e| format!("parse persisted relay room index: {e}"))?;

    let mut rooms = HashMap::new();
    for (room_index, rid_hex) in ids.into_iter().enumerate() {
        let rid = decode_persisted_hex::<32>(&rid_hex, &format!("room id at index {room_index}"))?;
        if rooms.contains_key(&rid) {
            return Err(format!(
                "duplicate room id in persisted relay index at position {room_index}"
            ));
        }

        let config_key = format!("relay:room_config:{rid_hex}");
        let config_plain = load_encrypted_room_record(db, key, &config_key)?
            .ok_or_else(|| format!("missing persisted relay record {config_key}"))?;
        let config = serde_json::from_slice::<RoomConfig>(&config_plain)
            .map_err(|e| format!("parse persisted relay record {config_key}: {e}"))?;

        let filemeta_key = format!("relay:filemeta:{rid_hex}");
        let filemeta_plain = load_encrypted_room_record(db, key, &filemeta_key)?
            .ok_or_else(|| format!("missing persisted relay record {filemeta_key}"))?;
        let filemeta = std::str::from_utf8(&filemeta_plain)
            .map_err(|e| format!("parse persisted relay record {filemeta_key}: {e}"))?;
        let (file_count, file_total_size) = filemeta
            .split_once(':')
            .ok_or_else(|| format!("invalid persisted relay record {filemeta_key}"))?;
        let file_count = file_count
            .parse::<u32>()
            .map_err(|e| format!("parse file count in {filemeta_key}: {e}"))?;
        let file_total_size = file_total_size
            .parse::<u64>()
            .map_err(|e| format!("parse file total size in {filemeta_key}: {e}"))?;

        let creator_key = format!("relay:room_creator:{rid_hex}");
        let creator_data = db
            .get(creator_key.as_bytes())?
            .ok_or_else(|| format!("missing persisted relay record {creator_key}"))?;
        let creator_hex = std::str::from_utf8(&creator_data)
            .map_err(|e| format!("parse persisted relay record {creator_key}: {e}"))?;
        let creator = decode_persisted_hex::<32>(creator_hex, &creator_key)?;

        let genesis_key = format!("relay:room_genesis:{rid_hex}");
        let genesis_plain = load_encrypted_room_record(db, key, &genesis_key)?
            .ok_or_else(|| format!("missing persisted relay record {genesis_key}"))?;
        let genesis = SignedDevelopmentRoomGenesis::decode(&genesis_plain)
            .map_err(|error| format!("parse persisted relay record {genesis_key}: {error}"))?;
        if genesis.core.room_id != rid {
            return Err(format!("persisted relay genesis room id mismatch for {rid_hex}"));
        }

        // These records were introduced after the original room format. Missing records migrate
        // as empty, but a present record must always decrypt and parse successfully.
        let invite_key = format!("relay:room_invites:{rid_hex}");
        let mut invite_tokens = HashMap::new();
        if let Some(invite_plain) = load_encrypted_room_record(db, key, &invite_key)? {
            let records = serde_json::from_slice::<Vec<(String, u64)>>(&invite_plain)
                .map_err(|e| format!("parse persisted relay record {invite_key}: {e}"))?;
            for (record_index, (token_hex, expiry)) in records.into_iter().enumerate() {
                let token = decode_persisted_hex::<16>(
                    &token_hex,
                    &format!("invite token {record_index} for room {rid_hex}"),
                )?;
                if invite_tokens.insert(token, expiry).is_some() {
                    return Err(format!(
                        "duplicate invite token {record_index} for room {rid_hex}"
                    ));
                }
            }
        }

        let members_key = format!("relay:room_members:{rid_hex}");
        let mut members = HashMap::new();
        if let Some(members_plain) = load_encrypted_room_record(db, key, &members_key)? {
            let records = serde_json::from_slice::<Vec<(String, String)>>(&members_plain)
                .map_err(|e| format!("parse persisted relay record {members_key}: {e}"))?;
            for (record_index, (peer_hex, identity_hex)) in records.into_iter().enumerate() {
                let peer = decode_persisted_hex::<32>(
                    &peer_hex,
                    &format!("member peer id {record_index} for room {rid_hex}"),
                )?;
                let identity = decode_persisted_hex::<32>(
                    &identity_hex,
                    &format!("member identity {record_index} for room {rid_hex}"),
                )?;
                let (tx, rx) = mpsc::unbounded_channel();
                drop(rx);
                if members.insert(peer, (tx, identity)).is_some() {
                    return Err(format!(
                        "duplicate member peer id {record_index} for room {rid_hex}"
                    ));
                }
            }
        }

        rooms.insert(
            rid,
            RelayRoom {
                members,
                creator,
                creator_pending: false,
                config,
                file_count,
                file_total_size,
                invite_tokens,
                genesis,
            },
        );
    }

    Ok(rooms)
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
    // 毫秒时间戳不足以作为唯一键；同一毫秒内的并发消息需要随机后缀避免覆盖。
    let nonce = rand::random::<u64>();
    let k = format!("relay:hist:{}:{ts:020}:{nonce:016x}", hex::encode(room_id));
    db.insert(k.as_bytes(), &value)
        .map_err(|e| PqcError::Storage(format!("room history insert: {e}")))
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

// ── Relay 长期签名身份 ──

/// relay 长期签名私钥：与 TLS 私钥同目录（unix 0600）。
///
/// 这是相**数据根**的路径，不是进程当前目录下的路径。
pub(crate) const RELAY_SIGNING_KEY_FILE: &str = "relay-manager-data/relay-signing-key.bin";

/// 数据根下的签名密钥路径。
#[must_use]
pub(crate) fn relay_signing_key_path() -> PathBuf {
    relay_signing_key_path_at(&crate::brand::data_root())
}

/// 指定数据根下的签名密钥路径。
#[must_use]
pub(crate) fn relay_signing_key_path_at(root: &Path) -> PathBuf {
    root.join(RELAY_SIGNING_KEY_FILE)
}

/// 迁移前的位置：进程当前目录下的相对路径，不跟 `--data-root`。
#[must_use]
fn legacy_relay_signing_key_path() -> PathBuf {
    PathBuf::from(RELAY_SIGNING_KEY_FILE)
}

/// 两个路径是否指向同一个文件（路径字面不同也不影响判定）。
fn same_file(left: &Path, right: &Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

/// 把旧位置的签名密钥搬到数据根下（幂等）。
///
/// - 新位置已有：以新位置为准；旧位置也还在（两个不同文件）就告警，一个字节不动
/// - 新位置没有、旧位置有：复制 → 读回逐字节比对 → 删旧；任一步失败返回错误，旧文件保留
/// - 都没有：什么都不做，交给首次生成
///
/// 返回这次是否真的搬了。
///
/// # Errors
///
/// 读旧文件、建目录、写新文件、读回校验或删旧文件失败时返回错误描述。
pub(crate) fn migrate_relay_signing_key(legacy: &Path, target: &Path) -> Result<bool, String> {
    if target.exists() {
        if legacy.exists() && !same_file(legacy, target) {
            eprintln!(
                "[Relay] 警告：relay 签名密钥在旧位置 {} 与数据根 {} 两处都存在，以数据根为准，旧文件未改动",
                legacy.display(),
                target.display()
            );
        }
        return Ok(false);
    }
    let data = match std::fs::read(legacy) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!(
                "read legacy relay signing key {}: {error}",
                legacy.display()
            ))
        }
    };
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "create relay signing key dir {}: {e}",
                parent.display()
            )
        })?;
    }
    write_sensitive_file(target, &data)?;
    let copied = std::fs::read(target)
        .map_err(|e| format!("read back relay signing key {}: {e}", target.display()))?;
    if copied != data {
        // 校验不过时不要留下半份新密钥把后续启动卡在「新位置已有」。
        let _ = std::fs::remove_file(target);
        return Err(format!(
            "relay signing key copy verification failed for {}",
            target.display()
        ));
    }
    match std::fs::remove_file(legacy) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "remove legacy relay signing key {}: {error}",
                legacy.display()
            ))
        }
    }
    Ok(true)
}

/// 数据根下的签名密钥路径，并顺手把旧位置的密钥搬过来（幂等）。
///
/// # Errors
///
/// 迁移失败时返回错误，旧文件保留。
pub(crate) fn prepare_relay_signing_key_path() -> Result<PathBuf, String> {
    let target = relay_signing_key_path();
    // 数据根可能是新建的空目录：落盘前先把目录建好，否则首次生成写不进去。
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "create relay signing key dir {}: {e}",
                parent.display()
            )
        })?;
    }
    if migrate_relay_signing_key(&legacy_relay_signing_key_path(), &target)? {
        eprintln!(
            "[Relay] 已将旧位置的 relay 签名密钥搬到 {}",
            target.display()
        );
    }
    Ok(target)
}

/// 「下一张证书指纹」文件：续期前由运维写入新证书的 SHA-256 指纹（64 位 hex）。
/// 文件不存在表示中继没有可通告的下一张证书。
pub(crate) const RELAY_NEXT_TLS_FINGERPRINT_FILE: &str =
    "relay-manager-data/relay-next-tls-fingerprint.hex";

/// 通告块标签字节。
pub(crate) const TLS_NEXT_FINGERPRINT_ANNOUNCE_TAG: u8 = 0x54;
/// 通告块长度：标签 + 指纹 + Ed25519 签名。
pub(crate) const TLS_NEXT_FINGERPRINT_ANNOUNCEMENT_LEN: usize = 1 + 32 + 64;
const TLS_NEXT_FINGERPRINT_LABEL: &[u8; 32] = b"NYARL-TLS-NEXT-FP\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// 通告签名覆盖的字节：域标签 ‖ room_id ‖ 下一张指纹。
pub(crate) fn tls_next_fingerprint_message(room_id: &[u8; 32], next: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(TLS_NEXT_FINGERPRINT_LABEL.len() + 64);
    message.extend_from_slice(TLS_NEXT_FINGERPRINT_LABEL);
    message.extend_from_slice(room_id);
    message.extend_from_slice(next);
    message
}

/// 中继手上的「下一张证书」通告字节；未安排续期时为空。
///
/// 指纹文件存在但格式不对时失败关闭，让运维看到问题而不是静默跳过。
pub(crate) fn tls_next_fingerprint_announcement_from_file(
    signing: &RelaySigningIdentity,
    room_id: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let next = load_next_tls_fingerprint(RELAY_NEXT_TLS_FINGERPRINT_FILE)?;
    Ok(signing.tls_next_fingerprint_announcement(room_id, next.as_ref()))
}

/// 读取已安排的下一张证书指纹；文件缺失返 `None`，格式不合法失败关闭。
pub(crate) fn load_next_tls_fingerprint(path: &str) -> Result<Option<[u8; 32]>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("read relay next TLS fingerprint {path}: {error}")),
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() != 64 {
        return Err(format!(
            "relay next TLS fingerprint {path} must be 64 hex characters"
        ));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|_| format!("relay next TLS fingerprint {path} is not hex"))?;
    let fingerprint: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("relay next TLS fingerprint {path} has an invalid length"))?;
    Ok(Some(fingerprint))
}

/// relay 的长期 Ed25519 签名身份。
///
/// 内层握手用它给 `transcript` 签名；公钥写进 genesis 与邀请码，客户端据此固定
/// 中继身份。它与 relay 的 TLS 私钥一起留在 relay 数据目录里。
pub(crate) struct RelaySigningIdentity {
    signing_key: ed25519_dalek::SigningKey,
    verifying_key: ed25519_dalek::VerifyingKey,
}

impl RelaySigningIdentity {
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(seed);
        Self {
            verifying_key: signing_key.verifying_key(),
            signing_key,
        }
    }

    pub(crate) fn public_key(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    /// 「下一张证书指纹」通告字节（已签名）：`tag ‖ next ‖ sig`。
    ///
    /// 中继手上没有下一张证书时返回空字节（客户端按「无通告」处理）。
    pub(crate) fn tls_next_fingerprint_announcement(
        &self,
        room_id: &[u8; 32],
        next: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let Some(next) = next else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(TLS_NEXT_FINGERPRINT_ANNOUNCEMENT_LEN);
        out.push(TLS_NEXT_FINGERPRINT_ANNOUNCE_TAG);
        out.extend_from_slice(next);
        out.extend_from_slice(&self.sign(&tls_next_fingerprint_message(room_id, next)));
        out
    }

    fn from_stored_seed(path: &Path, mut data: Vec<u8>) -> Result<Self, String> {
        let parsed: Result<[u8; 32], String> = data.as_slice().try_into().map_err(|_| {
            format!(
                "relay signing key {} has an invalid length",
                path.display()
            )
        });
        let identity = parsed.map(|seed| Self::from_seed(&seed));
        data.zeroize();
        identity
    }

    /// 读取已存在的签名密钥；文件缺失或长度不对时失败关闭，不覆盖其中内容。
    /// 房间子进程用它，只有 manager 有权首次生成。
    pub(crate) fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let data = std::fs::read(path)
            .map_err(|e| format!("read relay signing key {}: {e}", path.display()))?;
        Self::from_stored_seed(path, data)
    }

    /// 读取或首次生成签名密钥；文件存在但长度不对时失败关闭，不覆盖其中内容。
    pub(crate) fn load_or_generate(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        match std::fs::read(path) {
            Ok(data) => Self::from_stored_seed(path, data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut seed = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
                let identity = Self::from_seed(&seed);
                seed.zeroize();
                write_sensitive_file(path, &identity.signing_key.to_bytes())?;
                Ok(identity)
            }
            Err(e) => Err(format!("read relay signing key {}: {e}", path.display())),
        }
    }
}

// ── Relay transport encryption helpers ──

const AUTH_MAGIC: &[u8; 8] = b"NYARLAH1";
const AUTH_TRANSCRIPT_LABEL: &[u8] = b"nyarl-relay-auth-handshake-v1";
/// `magic(8) || ephemeral_pk(32) || static_signing_pk(32)`
const AUTH_FLIGHT_LEN: usize = 72;
const AUTH_SIGNATURE_LEN: usize = 64;

/// 认证握手绑定的通道：manager 连接与某个房间子进程连接不可互换。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RelayChannel {
    Manager,
    Room([u8; 32]),
    /// 信箱链：与 manager / 任何房间连接不可互换，标签存取只能在这条链上做。
    Mailbox,
}

impl RelayChannel {
    fn bound(self) -> Vec<u8> {
        match self {
            Self::Manager => vec![0x01],
            Self::Room(room_id) => {
                let mut out = Vec::with_capacity(33);
                out.push(0x02);
                out.extend_from_slice(&room_id);
                out
            }
            Self::Mailbox => vec![0x03],
        }
    }
}

/// 认证握手结果。
pub(crate) struct RelayHandshake {
    pub transport_key: [u8; 32],
    /// 对端长期签名公钥，已由签名验证确认。服务端用它把 `peer_id` 绑定到真实密钥。
    pub peer_signing_key: [u8; 32],
}

/// 握手角色。客户端必须给出信任锚；服务端使用自己的长期签名身份。
pub(crate) enum HandshakeRole<'a> {
    Client {
        identity: &'a crate::crypto::identity::Identity,
        expected_relay_key: &'a [u8; 32],
        channel: RelayChannel,
    },
    Server {
        identity: &'a RelaySigningIdentity,
        channel: RelayChannel,
    },
}

/// `label || channel || client_eph || server_eph || client_static || server_static`
fn auth_transcript(
    channel: RelayChannel,
    client_eph: &[u8; 32],
    server_eph: &[u8; 32],
    client_static: &[u8; 32],
    server_static: &[u8; 32],
) -> Vec<u8> {
    let bound = channel.bound();
    let mut out = Vec::with_capacity(AUTH_TRANSCRIPT_LABEL.len() + bound.len() + 128);
    out.extend_from_slice(AUTH_TRANSCRIPT_LABEL);
    out.extend_from_slice(&bound);
    out.extend_from_slice(client_eph);
    out.extend_from_slice(server_eph);
    out.extend_from_slice(client_static);
    out.extend_from_slice(server_static);
    out
}

fn verify_handshake_signature(
    public_key: &[u8; 32],
    transcript: &[u8],
    signature: &[u8; 64],
    label: &str,
) -> Result<(), String> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(public_key)
        .map_err(|_| format!("{label} static signing key is invalid"))?;
    let signature = ed25519_dalek::Signature::from_bytes(signature);
    key.verify_strict(transcript, &signature)
        .map_err(|_| format!("{label} handshake signature verification failed"))
}

fn auth_transport_key(eph_sk: &[u8; 32], peer_eph: &[u8; 32]) -> Result<[u8; 32], String> {
    let shared = x25519_dalek::x25519(*eph_sk, *peer_eph);
    // 低阶点会让 X25519 输出全零，双方会派生出同一个可离线计算的常量密钥。
    if shared.iter().all(|byte| *byte == 0) {
        return Err("relay handshake rejected low-order peer key".into());
    }
    Ok(kdf::derive_transport_key(&shared))
}

async fn read_flight<const N: usize, S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    label: &str,
) -> Result<[u8; N], String> {
    let mut buffer = [0u8; N];
    stream
        .read_exact(&mut buffer)
        .await
        .map_err(|e| format!("relay handshake {label}: {e}"))?;
    Ok(buffer)
}

/// 认证的内层密钥协商。
///
/// 字节流（客户端视角）：
/// 1. C→S `magic || client_eph_pk || client_static_pk`（72 字节）
/// 2. S→C `magic || server_eph_pk || server_static_pk`（72 字节）
/// 3. C→S `ed25519(client, transcript)`（64 字节）
/// 4. S→C `ed25519(server, transcript)`（64 字节）
///
/// 任一步不符合即返回错误，调用方断开连接；不存在退回无认证协商的分支。
pub(crate) async fn relay_auth_handshake<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    role: HandshakeRole<'_>,
) -> Result<RelayHandshake, String> {
    match role {
        HandshakeRole::Client {
            identity,
            expected_relay_key,
            channel,
        } => {
            let eph_sk = crate::crypto::random_x25519_scalar();
            let client_eph = crate::crypto::x25519_pk_from_sk(&eph_sk);
            let client_static = *identity.verifying_key.as_bytes();
            let mut hello = Vec::with_capacity(AUTH_FLIGHT_LEN);
            hello.extend_from_slice(AUTH_MAGIC);
            hello.extend_from_slice(&client_eph);
            hello.extend_from_slice(&client_static);
            stream
                .write_all(&hello)
                .await
                .map_err(|e| format!("relay handshake hello: {e}"))?;

            let accept: [u8; AUTH_FLIGHT_LEN] = read_flight(stream, "accept").await?;
            if accept.get(..AUTH_MAGIC.len()) != Some(AUTH_MAGIC.as_slice()) {
                return Err("relay handshake response has an unexpected marker".into());
            }
            let server_eph: [u8; 32] = accept
                .get(AUTH_MAGIC.len()..AUTH_MAGIC.len() + 32)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("relay handshake response is truncated")?;
            let server_static: [u8; 32] = accept
                .get(AUTH_MAGIC.len() + 32..)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("relay handshake response is truncated")?;
            // 信任锚比对必须是常量时间，且先于任何密钥材料使用。
            if !bool::from(server_static.ct_eq(expected_relay_key)) {
                return Err(
                    "relay static signing key does not match the invite or genesis record".into(),
                );
            }
            let transcript =
                auth_transcript(channel, &client_eph, &server_eph, &client_static, &server_static);
            stream
                .write_all(&identity.sign(&transcript).to_bytes())
                .await
                .map_err(|e| format!("relay handshake client signature: {e}"))?;
            let server_signature: [u8; AUTH_SIGNATURE_LEN] =
                read_flight(stream, "server signature").await?;
            verify_handshake_signature(
                &server_static,
                &transcript,
                &server_signature,
                "relay",
            )?;
            Ok(RelayHandshake {
                transport_key: auth_transport_key(&eph_sk, &server_eph)?,
                peer_signing_key: server_static,
            })
        }
        HandshakeRole::Server { identity, channel } => {
            let hello: [u8; AUTH_FLIGHT_LEN] = read_flight(stream, "hello").await?;
            if hello.get(..AUTH_MAGIC.len()) != Some(AUTH_MAGIC.as_slice()) {
                return Err(
                    "relay handshake marker is missing; unauthenticated handshake is not accepted"
                        .into(),
                );
            }
            let client_eph: [u8; 32] = hello
                .get(AUTH_MAGIC.len()..AUTH_MAGIC.len() + 32)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("relay handshake hello is truncated")?;
            let client_static: [u8; 32] = hello
                .get(AUTH_MAGIC.len() + 32..)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("relay handshake hello is truncated")?;

            let eph_sk = crate::crypto::random_x25519_scalar();
            let server_eph = crate::crypto::x25519_pk_from_sk(&eph_sk);
            let server_static = identity.public_key();
            let mut accept = Vec::with_capacity(AUTH_FLIGHT_LEN);
            accept.extend_from_slice(AUTH_MAGIC);
            accept.extend_from_slice(&server_eph);
            accept.extend_from_slice(&server_static);
            stream
                .write_all(&accept)
                .await
                .map_err(|e| format!("relay handshake accept: {e}"))?;

            let transcript =
                auth_transcript(channel, &client_eph, &server_eph, &client_static, &server_static);
            let client_signature: [u8; AUTH_SIGNATURE_LEN] =
                read_flight(stream, "client signature").await?;
            verify_handshake_signature(
                &client_static,
                &transcript,
                &client_signature,
                "client",
            )?;
            stream
                .write_all(&identity.sign(&transcript))
                .await
                .map_err(|e| format!("relay handshake server signature: {e}"))?;
            Ok(RelayHandshake {
                transport_key: auth_transport_key(&eph_sk, &client_eph)?,
                peer_signing_key: client_static,
            })
        }
    }
}

/// Encrypt and send data: [magic:2][ver:1][dir:1][seq:8][chan:16][nonce:24][len:4][ct][mac:32]
/// (delegates to `transport::send`)
pub(crate) async fn relay_encrypt_send<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    chan: &transport::Channel,
    data: &[u8],
) -> Result<(), String> {
    transport::send(stream, chan, data)
        .await
        .map_err(|e| e.to_string())
}

/// Receive and decrypt data (delegates to `transport::recv`)
pub(crate) async fn relay_decrypt_recv<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    chan: &transport::Channel,
) -> Result<Vec<u8>, String> {
    transport::recv(stream, chan)
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_test_db() -> (tempfile::TempDir, RelayDb) {
        let temp = tempfile::tempdir_in(".").expect("temp relay db");
        let db_path = temp.path().join("fjall").to_string_lossy().into_owned();
        let db = RelayDb::open(&db_path).expect("open relay db");
        (temp, db)
    }

    #[test]
    fn missing_room_index_is_a_fresh_database() {
        let (_temp, db) = open_test_db();
        let rooms = load_relay_rooms(&db, &[0x11; 32]).expect("load fresh relay db");
        assert!(rooms.is_empty());
    }

    #[test]
    fn corrupt_existing_room_index_is_rejected() {
        let (_temp, db) = open_test_db();
        db.insert(b"relay:rooms", b"not encrypted")
            .expect("write corrupt room index");

        let error = load_relay_rooms(&db, &[0x22; 32])
            .err()
            .expect("reject corrupt room index");
        assert!(error.contains("decrypt persisted relay room index"));
    }

    #[test]
    fn missing_legacy_optional_records_migrate_but_present_corruption_fails() {
        let (_temp, db) = open_test_db();
        let key = [0x33; 32];
        let room_id = [0x44; 32];
        let creator = [0x55; 32];
        let rid_hex = hex::encode(room_id);

        let index = serde_json::to_vec(&vec![rid_hex.clone()]).expect("serialize room index");
        db.insert(b"relay:rooms", &relay_encrypt(&key, &index))
            .expect("write room index");
        let config_key = format!("relay:room_config:{rid_hex}");
        let config = serde_json::to_vec(&RoomConfig::default()).expect("serialize room config");
        db.insert(config_key.as_bytes(), &relay_encrypt(&key, &config))
            .expect("write room config");
        let creator_key = format!("relay:room_creator:{rid_hex}");
        db.insert(creator_key.as_bytes(), hex::encode(creator).as_bytes())
            .expect("write room creator");
        let filemeta_key = format!("relay:filemeta:{rid_hex}");
        db.insert(filemeta_key.as_bytes(), &relay_encrypt(&key, b"0:0"))
            .expect("write file metadata");

        // genesis 是房间的授权根：缺失必须拒绝，不能当可选记录迁移。
        let error = load_relay_rooms(&db, &key)
            .err()
            .expect("reject room without genesis");
        assert!(error.contains("relay:room_genesis"));

        let genesis = test_genesis(room_id);
        let genesis_key = format!("relay:room_genesis:{rid_hex}");
        db.insert(
            genesis_key.as_bytes(),
            &relay_encrypt(&key, &genesis.encode()),
        )
        .expect("write room genesis");

        let rooms = load_relay_rooms(&db, &key).expect("load legacy room state");
        let room = rooms.get(&room_id).expect("restored room");
        assert!(room.members.is_empty());
        assert!(room.invite_tokens.is_empty());

        let members_key = format!("relay:room_members:{rid_hex}");
        db.insert(
            members_key.as_bytes(),
            &relay_encrypt(&key, b"invalid members json"),
        )
        .expect("write corrupt member record");
        let error = load_relay_rooms(&db, &key)
            .err()
            .expect("reject corrupt member record");
        assert!(error.contains(&members_key));
    }

    fn test_genesis(room_id: [u8; 32]) -> SignedDevelopmentRoomGenesis {        let signer = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
        let core = crate::room_protocol::DevelopmentRoomGenesisCore::new(
            room_id,
            [0x31; 32],
            ed25519_dalek::SigningKey::from_bytes(&[0x41; 32])
                .verifying_key()
                .to_bytes(),
            crate::store::config::TransportPolicy::DirectLocalOnly,
            signer.verifying_key().to_bytes(),
        )
        .expect("test genesis core");
        SignedDevelopmentRoomGenesis::sign(core, &signer).expect("sign test genesis")
    }

    /// 信任锚（邀请码 / genesis 里的 relay 签名公钥，其来源由 TLS 指纹固定）
    /// 与服务端长期签名公钥不符时，客户端必须在用任何密钥材料前拒绝。
    #[tokio::test]
    async fn handshake_rejects_relay_key_that_does_not_match_the_anchor() {
        let relay = RelaySigningIdentity::from_seed(&[0x31; 32]);
        let mut wrong_anchor = relay.public_key();
        wrong_anchor[0] ^= 0xff;
        let client = crate::crypto::identity::Identity::generate();
        let channel = RelayChannel::Room([0x51; 32]);
        let (mut client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let _ = relay_auth_handshake(
                &mut server_io,
                HandshakeRole::Server {
                    identity: &relay,
                    channel,
                },
            )
            .await;
        });

        let error = relay_auth_handshake(
            &mut client_io,
            HandshakeRole::Client {
                identity: &client,
                expected_relay_key: &wrong_anchor,
                channel,
            },
        )
        .await
        .err()
        .expect("a relay key that differs from the anchor must be rejected");
        assert!(
            error.contains("does not match the invite or genesis record"),
            "{error}"
        );
        // 客户端已断开：关掉本端，服务端读签名才会得到 EOF 而不是永久阻塞。
        drop(client_io);
        let _ = server.await;
    }

    /// transcript 被篡改（accept 里的 server_eph 被改了一个字节）时，
    /// 签名验证必须失败。
    #[tokio::test]
    async fn handshake_rejects_tampered_transcript() {
        let relay = RelaySigningIdentity::from_seed(&[0x41; 32]);
        let relay_pk = relay.public_key();
        let client = crate::crypto::identity::Identity::generate();
        let channel = RelayChannel::Manager;
        let (mut client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let hello: [u8; AUTH_FLIGHT_LEN] = read_flight(&mut server_io, "hello").await.unwrap();
            let client_eph: [u8; 32] = hello[AUTH_MAGIC.len()..AUTH_MAGIC.len() + 32]
                .try_into()
                .unwrap();
            let client_static: [u8; 32] =
                hello[AUTH_MAGIC.len() + 32..].try_into().unwrap();
            let eph_sk = crate::crypto::random_x25519_scalar();
            let server_eph = crate::crypto::x25519_pk_from_sk(&eph_sk);
            // 中间人改掉 server_eph，服务端仍按真实 eph 计算 transcript。
            let mut sent_eph = server_eph;
            sent_eph[0] ^= 0x01;
            let mut accept = Vec::with_capacity(AUTH_FLIGHT_LEN);
            accept.extend_from_slice(AUTH_MAGIC);
            accept.extend_from_slice(&sent_eph);
            accept.extend_from_slice(&relay_pk);
            server_io.write_all(&accept).await.unwrap();
            let transcript = auth_transcript(
                channel,
                &client_eph,
                &server_eph,
                &client_static,
                &relay_pk,
            );
            let _ = read_flight::<AUTH_SIGNATURE_LEN, _>(&mut server_io, "client signature")
                .await;
            let _ = server_io.write_all(&relay.sign(&transcript)).await;
        });

        let error = relay_auth_handshake(
            &mut client_io,
            HandshakeRole::Client {
                identity: &client,
                expected_relay_key: &relay_pk,
                channel,
            },
        )
        .await
        .err()
        .expect("a tampered transcript must be rejected");
        assert!(error.contains("signature verification failed"), "{error}");
        let _ = server.await;
    }

    fn temp_root() -> tempfile::TempDir {
        tempfile::tempdir_in(".").expect("temp relay signing dir")
    }

    #[test]
    fn signing_key_path_follows_the_data_root() {
        let root = temp_root();
        assert_eq!(
            relay_signing_key_path_at(root.path()),
            root.path()
                .join("relay-manager-data")
                .join("relay-signing-key.bin")
        );
        // 数据根未指定时取 `data_root()`（即进程当前目录），不再用硬编码的 CWD 路径。
        assert_eq!(
            relay_signing_key_path(),
            crate::brand::data_root().join(RELAY_SIGNING_KEY_FILE)
        );
        // 旧位置的名字不变，迁移才能在旧机器上找到既有密钥。
        assert_eq!(
            legacy_relay_signing_key_path(),
            PathBuf::from("relay-manager-data/relay-signing-key.bin")
        );
    }

    #[test]
    fn legacy_signing_key_migrates_into_the_data_root_once() {
        let root = temp_root();
        let legacy = root
            .path()
            .join("old-cwd")
            .join("relay-manager-data")
            .join("relay-signing-key.bin");
        std::fs::create_dir_all(legacy.parent().expect("legacy parent")).expect("mkdir legacy");
        let seed = [0x11u8; 32];
        std::fs::write(&legacy, seed).expect("write legacy seed");
        let target = relay_signing_key_path_at(&root.path().join("data-root"));

        assert!(
            migrate_relay_signing_key(&legacy, &target).expect("first migration"),
            "旧位置有密钥、新位置没有时必须搬"
        );
        assert_eq!(std::fs::read(&target).expect("read migrated seed"), seed);
        assert!(!legacy.exists(), "复制并校验后旧文件必须删除");

        // 幂等：再跑一次什么都不做，新位置内容不变。
        assert!(!migrate_relay_signing_key(&legacy, &target).expect("second migration"));
        assert_eq!(std::fs::read(&target).expect("read seed again"), seed);
    }

    #[test]
    fn signing_key_present_at_both_locations_keeps_the_data_root_copy() {
        let root = temp_root();
        let legacy = root.path().join("legacy.bin");
        std::fs::write(&legacy, [0x22u8; 32]).expect("write legacy seed");
        let target = relay_signing_key_path_at(&root.path().join("data-root"));
        std::fs::create_dir_all(target.parent().expect("target parent")).expect("mkdir target");
        std::fs::write(&target, [0x33u8; 32]).expect("write target seed");

        assert!(!migrate_relay_signing_key(&legacy, &target).expect("both locations"));
        assert_eq!(
            std::fs::read(&target).expect("read target seed"),
            [0x33u8; 32],
            "两处都有时以数据根为准"
        );
        assert!(legacy.exists(), "两处都在时不删旧文件");
    }

    #[test]
    fn missing_legacy_signing_key_is_a_no_op() {
        let root = temp_root();
        let target = relay_signing_key_path_at(root.path());
        assert!(
            !migrate_relay_signing_key(&root.path().join("absent.bin"), &target)
                .expect("no legacy key")
        );
        assert!(!target.exists(), "旧位置没有密钥时不应凭空生成");
    }
}

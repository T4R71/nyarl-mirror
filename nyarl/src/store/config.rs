use crate::error::PqcError;
use crate::network::tls::{FingerprintSet, FINGERPRINT_SET_SLOT_LEN};
use crate::store::storage::AppStorage;
use crate::store::container::PersistMode;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::sync::OnceLock;
use zeroize::Zeroizing;

const CONFIG_KEY: &[u8] = b"config:main";
const CONFIG_RECORD_PREFIX: &[u8] = b"nyarl-config-record-v1\0";
const CONFIG_SALT_LEN: usize = 16;
const SEALED_BOX_MIN_LEN: usize = 40;
const MAX_CONFIG_JSON_LEN: usize = 64 * 1024;
const MAX_CONFIG_RECORD_LEN: usize =
    CONFIG_RECORD_PREFIX.len() + CONFIG_SALT_LEN + SEALED_BOX_MIN_LEN + MAX_CONFIG_JSON_LEN;
/// 房间指纹集合记录：主指纹 + 备用位。策略记录不可变，指纹随续期可原子更新。
const ROOM_FINGERPRINTS_RECORD_PREFIX: &[u8] = b"nyarl-room-fingerprints-record-v1\0";

const ROOM_TRANSPORT_RECORD_PREFIX: &[u8] = b"nyarl-room-transport-record-v2\0";

/// 全局 AppStorage 句柄，由 main.rs 初始化
static GLOBAL_DB: OnceLock<Arc<AppStorage>> = OnceLock::new();

pub fn init_db(storage: Arc<AppStorage>) {
    _ = GLOBAL_DB.set(storage);
}

pub fn get_db() -> Option<&'static Arc<AppStorage>> {
    GLOBAL_DB.get()
}

/// 运行时压缩配置（全局，供 network 层读取）
pub static COMPRESSION_ENABLED: AtomicBool = AtomicBool::new(true);
pub static COMPRESSION_LEVEL: AtomicU8 = AtomicU8::new(7);
pub static TOR_ENABLED: AtomicBool = AtomicBool::new(false);
pub static TOR_FAILED: AtomicBool = AtomicBool::new(false);
/// 是否把公网地址写进地址通告（默认否：出口 IP 不给同房间的人看）
pub static ALLOW_PUBLIC_ENDPOINT: AtomicBool = AtomicBool::new(false);
pub static USERNAME: std::sync::RwLock<String> = std::sync::RwLock::new(String::new());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportPolicy {
    DirectLocalOnly,
    TorRequired,
}

impl TransportPolicy {
    pub const TOR_REQUIRED_WIRE: u8 = 1;
    pub const DIRECT_LOCAL_ONLY_WIRE: u8 = 2;

    #[must_use]
    pub const fn requires_tor(self) -> bool {
        matches!(self, Self::TorRequired)
    }

    pub const fn to_wire(self) -> u8 {
        match self {
            Self::DirectLocalOnly => Self::DIRECT_LOCAL_ONLY_WIRE,
            Self::TorRequired => Self::TOR_REQUIRED_WIRE,
        }
    }

    /// Decode the frozen protocol value. Unknown values are never treated as
    /// direct connectivity.
    pub fn from_wire(value: u8) -> Result<Self, PqcError> {
        match value {
            Self::TOR_REQUIRED_WIRE => Ok(Self::TorRequired),
            Self::DIRECT_LOCAL_ONLY_WIRE => Ok(Self::DirectLocalOnly),
            _ => Err(PqcError::Crypto(
                "unknown room transport policy value".into(),
            )),
        }
    }
}

/// 缓存用户名（供 network 层快速读取）
pub fn cached_username() -> String {
    USERNAME.read().map(|g| g.clone()).unwrap_or_default()
}

/// 是否允许把公网地址写进地址通告（默认不允许）。
#[must_use]
pub fn allow_public_endpoint() -> bool {
    ALLOW_PUBLIC_ENDPOINT.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_download_dir")]
    pub download_dir: String,
    #[serde(default = "default_storage_dir")]
    pub storage_dir: String,
    #[serde(default)]
    pub last_invite_ip: String,
    #[serde(default = "default_true")]
    pub compression: bool,
    #[serde(default = "default_compression_level")]
    pub compression_level: u8,
    #[serde(default)]
    pub mode: String, // "direct" / "relay" / "tor"
    #[serde(default)]
    pub tor_bridge: String, // Tor bridge 地址
    #[serde(default)]
    pub username: String, // 用户昵称
    #[serde(default = "default_lang")]
    pub lang: String, // "zh" / "en"
    #[serde(default = "default_false")]
    pub device_lock: bool,
    #[serde(default = "default_false")]
    pub tpm_enabled: bool,
    #[serde(default = "default_false")]
    pub use_tor: bool,
    #[serde(default = "default_false")]
    pub allow_public_endpoint: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAppConfig {
    port: u16,
    download_dir: String,
    storage_dir: String,
    last_invite_ip: String,
    compression: bool,
    compression_level: u8,
    mode: String,
    tor_bridge: String,
    username: String,
    lang: String,
    device_lock: bool,
    tpm_enabled: bool,
    use_tor: bool,
    #[serde(default = "default_false")]
    allow_public_endpoint: bool,
}

impl From<&AppConfig> for StoredAppConfig {
    fn from(config: &AppConfig) -> Self {
        Self {
            port: config.port,
            download_dir: config.download_dir.clone(),
            storage_dir: config.storage_dir.clone(),
            last_invite_ip: config.last_invite_ip.clone(),
            compression: config.compression,
            compression_level: config.compression_level,
            mode: config.mode.clone(),
            tor_bridge: config.tor_bridge.clone(),
            username: config.username.clone(),
            lang: config.lang.clone(),
            device_lock: config.device_lock,
            tpm_enabled: config.tpm_enabled,
            use_tor: config.use_tor,
            allow_public_endpoint: config.allow_public_endpoint,
        }
    }
}

impl From<StoredAppConfig> for AppConfig {
    fn from(config: StoredAppConfig) -> Self {
        Self {
            port: config.port,
            download_dir: config.download_dir,
            storage_dir: config.storage_dir,
            last_invite_ip: config.last_invite_ip,
            compression: config.compression,
            compression_level: config.compression_level,
            mode: config.mode,
            tor_bridge: config.tor_bridge,
            username: config.username,
            lang: config.lang,
            device_lock: config.device_lock,
            tpm_enabled: config.tpm_enabled,
            use_tor: config.use_tor,
            allow_public_endpoint: config.allow_public_endpoint,
        }
    }
}

const fn default_port() -> u16 {
    9000
}
fn default_download_dir() -> String {
    "downloads".to_owned()
}
fn default_storage_dir() -> String {
    "vault".to_owned()
}
const fn default_true() -> bool {
    true
}
const fn default_compression_level() -> u8 {
    7
}
const fn default_false() -> bool {
    false
}
fn default_lang() -> String {
    "zh".into()
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            port: default_port(),
            download_dir: default_download_dir(),
            storage_dir: default_storage_dir(),
            last_invite_ip: String::new(),
            compression: true,
            compression_level: 7,
            mode: "direct".into(),
            tor_bridge: String::new(),
            username: String::new(),
            lang: default_lang(),
            device_lock: false,
            tpm_enabled: false,
            use_tor: false,
            allow_public_endpoint: false,
        }
    }
}

impl AppConfig {
    fn hostname_context() -> Result<String, PqcError> {
        let hostname = hostname::get()
            .map_err(|e| PqcError::Crypto(format!("read configuration hostname: {e}")))?
            .into_string()
            .map_err(|_| PqcError::Crypto("configuration hostname is not valid Unicode".into()))?;
        if hostname.is_empty() || hostname.len() > 255 || hostname.chars().any(char::is_control) {
            return Err(PqcError::Crypto("configuration hostname is invalid".into()));
        }
        Ok(hostname)
    }

    /// 使用口令 + hostname 派生旧配置记录密钥。
    fn derive_key() -> Result<Zeroizing<[u8; 32]>, PqcError> {
        let data_key = Zeroizing::new(crate::auth::passphrase::get_data_key()?);
        let hostname = Self::hostname_context()?;
        crate::crypto::kdf::derive_legacy_config_key(&data_key, hostname.as_bytes())
    }

    fn validate_text_field(
        field: &str,
        value: &str,
        max_len: usize,
        allow_empty: bool,
        reject_controls: bool,
    ) -> Result<(), PqcError> {
        if (!allow_empty && value.is_empty()) || value.len() > max_len {
            return Err(PqcError::Format(format!(
                "configuration field {field} has an invalid length"
            )));
        }
        if value.contains('\0') || (reject_controls && value.chars().any(char::is_control)) {
            return Err(PqcError::Format(format!(
                "configuration field {field} contains invalid control characters"
            )));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), PqcError> {
        if self.port == 0 {
            return Err(PqcError::Format(
                "configuration port must be non-zero".into(),
            ));
        }
        if self.compression_level > 22 {
            return Err(PqcError::Format(
                "configuration compression level must be between 0 and 22".into(),
            ));
        }
        if !matches!(
            self.mode.as_str(),
            "direct" | "relay" | "relay-server" | "tor"
        ) {
            return Err(PqcError::Format(
                "configuration mode is not supported".into(),
            ));
        }
        if !matches!(self.lang.as_str(), "zh" | "en") {
            return Err(PqcError::Format(
                "configuration language is not supported".into(),
            ));
        }
        Self::validate_text_field("download_dir", &self.download_dir, 32_767, false, false)?;
        Self::validate_text_field("storage_dir", &self.storage_dir, 32_767, false, false)?;
        Self::validate_text_field("last_invite_ip", &self.last_invite_ip, 512, true, true)?;
        Self::validate_text_field("tor_bridge", &self.tor_bridge, 4_096, true, true)?;
        Self::validate_text_field("username", &self.username, 256, true, true)?;
        Ok(())
    }

    fn read_required_record(storage: &AppStorage) -> Result<Option<Vec<u8>>, PqcError> {
        AppStorage::ks_read(&storage.db, &storage.config_ks, |snapshot, ks| {
            snapshot
                .get(ks, CONFIG_KEY)
                .map(|record| record.map(|value| value.as_ref().to_vec()))
                .map_err(|e| PqcError::Storage(format!("read required configuration: {e}")))
        })
    }

    fn required_key(salt: &[u8; CONFIG_SALT_LEN]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        let data_key = Zeroizing::new(crate::auth::passphrase::get_data_key()?);
        let hostname = Self::hostname_context()?;
        crate::crypto::kdf::derive_config_storage_key(&data_key, salt, hostname.as_bytes())
    }

    fn seal_required_payload(payload: &[u8]) -> Result<Vec<u8>, PqcError> {
        if payload.is_empty() || payload.len() > MAX_CONFIG_JSON_LEN {
            return Err(PqcError::Format(
                "required configuration payload length is invalid".into(),
            ));
        }
        let mut salt = [0u8; CONFIG_SALT_LEN];
        rand::rng().fill_bytes(&mut salt);
        let config_key = Self::required_key(&salt)?;
        let sealed = crate::crypto::sealed_box::seal(&config_key, payload);
        let capacity = CONFIG_RECORD_PREFIX
            .len()
            .checked_add(CONFIG_SALT_LEN)
            .and_then(|len| len.checked_add(sealed.len()))
            .ok_or_else(|| PqcError::Format("configuration record length overflow".into()))?;
        let mut record = Vec::with_capacity(capacity);
        record.extend_from_slice(CONFIG_RECORD_PREFIX);
        record.extend_from_slice(&salt);
        record.extend_from_slice(&sealed);
        Ok(record)
    }

    fn encode_required_record(&self) -> Result<Vec<u8>, PqcError> {
        self.validate()?;
        let stored = StoredAppConfig::from(self);
        let payload = Zeroizing::new(
            serde_json::to_vec(&stored)
                .map_err(|e| PqcError::Format(format!("serialize configuration: {e}")))?,
        );
        Self::seal_required_payload(&payload)
    }

    fn decode_required_record(record: &[u8]) -> Result<Self, PqcError> {
        let minimum_len = CONFIG_RECORD_PREFIX
            .len()
            .checked_add(CONFIG_SALT_LEN)
            .and_then(|len| len.checked_add(SEALED_BOX_MIN_LEN))
            .ok_or_else(|| PqcError::Format("configuration record length overflow".into()))?;
        if record.len() < minimum_len {
            return Err(PqcError::Format(
                "required configuration record is truncated".into(),
            ));
        }
        if record.len() > MAX_CONFIG_RECORD_LEN {
            return Err(PqcError::Format(
                "required configuration record is too large".into(),
            ));
        }
        if !record.starts_with(CONFIG_RECORD_PREFIX) {
            return Err(PqcError::Format(
                "required configuration record version is unsupported".into(),
            ));
        }

        let salt_start = CONFIG_RECORD_PREFIX.len();
        let salt_end = salt_start
            .checked_add(CONFIG_SALT_LEN)
            .ok_or_else(|| PqcError::Format("configuration salt offset overflow".into()))?;
        let mut salt = [0u8; CONFIG_SALT_LEN];
        salt.copy_from_slice(
            record
                .get(salt_start..salt_end)
                .ok_or_else(|| PqcError::Format("configuration salt is missing".into()))?,
        );
        let sealed = record
            .get(salt_end..)
            .ok_or_else(|| PqcError::Format("configuration ciphertext is missing".into()))?;
        let config_key = Self::required_key(&salt)?;
        let payload = Zeroizing::new(crate::crypto::sealed_box::open(&config_key, sealed)?);
        if payload.is_empty() || payload.len() > MAX_CONFIG_JSON_LEN {
            return Err(PqcError::Format(
                "decrypted configuration payload length is invalid".into(),
            ));
        }
        let stored: StoredAppConfig = serde_json::from_slice(&payload)
            .map_err(|e| PqcError::Format(format!("parse required configuration JSON: {e}")))?;
        let config = Self::from(stored);
        config.validate()?;
        Ok(config)
    }

    fn persist_required(storage: &AppStorage) -> Result<(), PqcError> {
        storage
            .db
            .persist(PersistMode::SyncAll)
            .map_err(|e| PqcError::Storage(format!("persist required configuration: {e}")))
    }

    fn sync_globals_required(config: &Self) -> Result<(), PqcError> {
        let mut username = USERNAME
            .write()
            .map_err(|_| PqcError::Storage("configuration username lock is poisoned".into()))?;
        config.username.clone_into(&mut *username);
        COMPRESSION_ENABLED.store(config.compression, Ordering::Relaxed);
        COMPRESSION_LEVEL.store(config.compression_level, Ordering::Relaxed);
        ALLOW_PUBLIC_ENDPOINT.store(config.allow_public_endpoint, Ordering::Relaxed);
        if config.lang == "en" {
            crate::ui::l10n::set_lang_en();
        } else {
            crate::ui::l10n::set_lang_zh();
        }
        Ok(())
    }

    /// Load the authenticated configuration record.
    ///
    /// # Errors
    ///
    /// Returns an error when the record is missing, the application is locked,
    /// storage fails, or any record, cryptographic, JSON, or field validation
    /// check fails.
    pub fn load_required(storage: &AppStorage) -> Result<Self, PqcError> {
        let record = Self::read_required_record(storage)?
            .ok_or_else(|| PqcError::Storage("required configuration record is missing".into()))?;
        let config = Self::decode_required_record(&record)?;
        Self::sync_globals_required(&config)?;
        Ok(config)
    }

    /// Initialize the authenticated configuration exactly once.
    ///
    /// # Errors
    ///
    /// Returns an error if a record already exists or validation, encryption,
    /// storage, persistence, or runtime synchronization fails.
    pub fn initialize(storage: &AppStorage, config: Self) -> Result<(), PqcError> {
        let record = config.encode_required_record()?;
        AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
            if tx
                .contains_key(ks, CONFIG_KEY)
                .map_err(|e| PqcError::Storage(format!("inspect required configuration: {e}")))?
            {
                return Err(PqcError::Storage(
                    "required configuration is already initialized".into(),
                ));
            }
            tx.insert(ks, CONFIG_KEY, record.as_slice());
            Ok(())
        })?;
        Self::persist_required(storage)?;
        Self::sync_globals_required(&config)
    }

    /// Replace an existing authenticated configuration.
    ///
    /// This operation never creates a missing record and never overwrites a
    /// malformed or concurrently changed record.
    ///
    /// # Errors
    ///
    /// Returns an error if the current record is missing or invalid, or if
    /// validation, encryption, storage, persistence, or synchronization fails.
    pub fn save_required(&self, storage: &AppStorage) -> Result<(), PqcError> {
        self.validate()?;
        let previous = Self::read_required_record(storage)?
            .ok_or_else(|| PqcError::Storage("required configuration record is missing".into()))?;
        Self::decode_required_record(&previous)?;
        let replacement = self.encode_required_record()?;
        AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
            let current = tx
                .get(ks, CONFIG_KEY)
                .map_err(|e| PqcError::Storage(format!("read current configuration: {e}")))?
                .ok_or_else(|| {
                    PqcError::Storage("required configuration record is missing".into())
                })?;
            if current.as_ref() != previous.as_slice() {
                return Err(PqcError::Storage(
                    "required configuration changed concurrently".into(),
                ));
            }
            tx.insert(ks, CONFIG_KEY, replacement.as_slice());
            Ok(())
        })?;
        Self::persist_required(storage)?;
        Self::sync_globals_required(self)
    }

    pub fn load() -> Self {
        if !crate::auth::passphrase::is_unlocked() {
            return Self::default();
        }
        // 从 fjall 读取
        if let Some(storage) = get_db().map(|a| a.as_ref()) {
            let data: Option<Vec<u8>> =
                AppStorage::ks_read(&storage.db, &storage.config_ks, |snapshot, ks| {
                    Ok(snapshot
                        .get(ks, CONFIG_KEY)
                        .map_err(|e| PqcError::Storage(format!("get: {e}")))?
                        .map(|v| v.to_vec()))
                })
                .unwrap_or(None);
            if let Some(ref data) = data {
                if data.len() > 40 {
                    if let Ok(raw_key) = Self::derive_key() {
                        if let Some(sealed_data) = data.get(16..) {
                            if let Ok(json) = crate::crypto::sealed_box::open(&raw_key, sealed_data)
                                .map(Zeroizing::new)
                            {
                                if let Ok(c) = serde_json::from_slice::<Self>(&json) {
                                    Self::sync_globals(&c);
                                    return c;
                                }
                            }
                        }
                    }
                }
            }
        }
        Self::default()
    }

    pub fn save(&self) {
        if !crate::auth::passphrase::is_unlocked() {
            return;
        }
        let Ok(json) = serde_json::to_vec_pretty(self).map(Zeroizing::new) else {
            return;
        };

        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);

        if let Ok(raw_key) = Self::derive_key() {
            let sealed = crate::crypto::sealed_box::seal(&raw_key, &json);

            let mut out = Vec::with_capacity(16_usize.saturating_add(sealed.len()));
            out.extend_from_slice(&salt);
            out.extend_from_slice(&sealed);

            // 写入 fjall
            if let Some(storage) = get_db().map(|a| a.as_ref()) {
                _ = AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
                    tx.insert(ks, CONFIG_KEY, out.as_slice());
                    Ok(())
                });
            }
        }
        Self::sync_globals(self);
    }

    fn sync_globals(cfg: &Self) {
        COMPRESSION_ENABLED.store(cfg.compression, Ordering::Relaxed);
        COMPRESSION_LEVEL.store(cfg.compression_level, Ordering::Relaxed);
        ALLOW_PUBLIC_ENDPOINT.store(cfg.allow_public_endpoint, Ordering::Relaxed);
        if let Ok(mut w) = USERNAME.write() {
            cfg.username.clone_into(&mut *w);
        }
        if cfg.lang == "en" {
            crate::ui::l10n::set_lang_en();
        } else {
            crate::ui::l10n::set_lang_zh();
        }
    }

    pub fn set_last_invite_ip(&mut self, ip: &str) {
        ip.clone_into(&mut self.last_invite_ip);
        self.save();
    }
}

/// 获取本机 IPv4 地址（跳过回环，遍历网卡），永不返回 127.0.0.1
pub fn my_ipv4() -> Option<String> {
    // Only inspect local interfaces. Address discovery must not contact a
    // public route, STUN server, or public-IP service.
    for iface in if_addrs::get_if_addrs().ok()? {
        let std::net::IpAddr::V4(ipv4) = iface.ip() else {
            continue;
        };
        if !iface.is_loopback()
            && crate::network::tor::is_direct_local_ip(std::net::IpAddr::V4(ipv4))
        {
            return Some(ipv4.to_string());
        }
    }
    None
}

/// 获取所有可用于 `DirectLocalOnly` 邀请的 IPv6 ULA 地址。
pub fn my_ipv6_all() -> Vec<String> {
    let mut addrs = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let std::net::IpAddr::V6(ipv6) = iface.ip() {
                if iface.is_loopback() {
                    continue;
                }
                if crate::network::tor::is_direct_local_ip(std::net::IpAddr::V6(ipv6)) {
                    addrs.push(ipv6.to_string());
                }
            }
        }
    }
    addrs
}

/// 获取本机 IPv6 全球单播地址
pub fn my_ipv6() -> Option<String> {
    my_ipv6_all().into_iter().next()
}

fn room_transport_storage_key(rid: &[u8; 32]) -> String {
    format!("room_transport_v2:{}", hex::encode(rid))
}

fn room_transport_record(rid: &[u8; 32], policy: TransportPolicy) -> Result<Vec<u8>, PqcError> {
    let data_key = crate::auth::passphrase::get_data_key()?;
    let policy_key = crate::crypto::kdf::derive_room_transport_policy_key(&data_key, rid)?;
    let mut plaintext = Vec::with_capacity(ROOM_TRANSPORT_RECORD_PREFIX.len().saturating_add(1));
    plaintext.extend_from_slice(ROOM_TRANSPORT_RECORD_PREFIX);
    plaintext.push(policy.to_wire());
    Ok(crate::crypto::sealed_box::seal(&policy_key, &plaintext))
}

/// Read a room's immutable transport policy.
///
/// Missing, legacy, malformed, or unauthenticated records are errors. Network
/// callers must not turn any of those states into direct connectivity.
///
/// # Errors
///
/// Returns an error for storage failures, a locked data key, missing policy,
/// or an invalid authenticated record.
pub fn room_transport_policy(
    storage: &AppStorage,
    rid: &[u8; 32],
) -> Result<TransportPolicy, PqcError> {
    let storage_key = room_transport_storage_key(rid);
    let record: Option<Vec<u8>> =
        AppStorage::ks_read(&storage.db, &storage.config_ks, |snapshot, ks| {
            Ok(snapshot
                .get(ks, storage_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("get room transport policy: {e}")))?
                .map(|value| value.as_ref().to_vec()))
        })?;
    let record = record.ok_or_else(|| {
        PqcError::Storage("room transport policy is missing; network access denied".into())
    })?;

    let data_key = crate::auth::passphrase::get_data_key()?;
    let policy_key = crate::crypto::kdf::derive_room_transport_policy_key(&data_key, rid)?;
    let plaintext = crate::crypto::sealed_box::open(&policy_key, &record)?;
    let expected_len = ROOM_TRANSPORT_RECORD_PREFIX
        .len()
        .checked_add(1)
        .ok_or_else(|| PqcError::Crypto("room transport record length overflow".into()))?;
    if plaintext.len() != expected_len || !plaintext.starts_with(ROOM_TRANSPORT_RECORD_PREFIX) {
        return Err(PqcError::Crypto(
            "invalid room transport policy record".into(),
        ));
    }
    TransportPolicy::from_wire(
        *plaintext
            .last()
            .ok_or_else(|| PqcError::Crypto("room transport policy value missing".into()))?,
    )
}

/// Persist a room's authenticated transport policy.
///
/// # Errors
///
/// Returns an error when key derivation, encryption, or storage fails.
pub fn set_room_transport_policy(
    storage: &AppStorage,
    rid: &[u8; 32],
    policy: TransportPolicy,
) -> Result<(), PqcError> {
    let storage_key = room_transport_storage_key(rid);
    let record = room_transport_record(rid, policy)?;
    AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
        if tx
            .contains_key(ks, storage_key.as_bytes())
            .map_err(|e| PqcError::Storage(format!("inspect room transport policy: {e}")))?
        {
            return Err(PqcError::Storage(
                "room transport policy is immutable once stored".into(),
            ));
        }
        tx.insert(ks, storage_key.as_bytes(), record.as_slice());
        Ok(())
    })
}

fn room_fingerprints_storage_key(rid: &[u8; 32]) -> String {
    format!("room_fingerprints_v1:{}", hex::encode(rid))
}

fn room_fingerprints_record(
    rid: &[u8; 32],
    fingerprints: &FingerprintSet,
) -> Result<Vec<u8>, PqcError> {
    let data_key = crate::auth::passphrase::get_data_key()?;
    let record_key = crate::crypto::kdf::derive_room_transport_policy_key(&data_key, rid)?;
    let mut plaintext =
        Vec::with_capacity(ROOM_FINGERPRINTS_RECORD_PREFIX.len() + FINGERPRINT_SET_SLOT_LEN);
    plaintext.extend_from_slice(ROOM_FINGERPRINTS_RECORD_PREFIX);
    plaintext.extend_from_slice(&fingerprints.encode_slot());
    Ok(crate::crypto::sealed_box::seal(&record_key, &plaintext))
}

/// Read a room's pinned relay TLS fingerprint set.
///
/// `Ok(None)` 表示这条记录还没写过（老房间：指纹只存在于 genesis 里）。
/// 记录存在但解不开、长度或前缀不对时是错误，调用方不能把它当成「没有指纹」。
///
/// # Errors
///
/// 存储失败、数据密钥未解锁、或记录不可认证时返回错误。
pub fn room_relay_fingerprints(
    storage: &AppStorage,
    rid: &[u8; 32],
) -> Result<Option<FingerprintSet>, PqcError> {
    let storage_key = room_fingerprints_storage_key(rid);
    let record: Option<Vec<u8>> =
        AppStorage::ks_read(&storage.db, &storage.config_ks, |snapshot, ks| {
            Ok(snapshot
                .get(ks, storage_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("get room relay fingerprints: {e}")))?
                .map(|value| value.as_ref().to_vec()))
        })?;
    let Some(record) = record else {
        return Ok(None);
    };
    let data_key = crate::auth::passphrase::get_data_key()?;
    let record_key = crate::crypto::kdf::derive_room_transport_policy_key(&data_key, rid)?;
    let plaintext = crate::crypto::sealed_box::open(&record_key, &record)?;
    let expected_len = ROOM_FINGERPRINTS_RECORD_PREFIX.len() + FINGERPRINT_SET_SLOT_LEN;
    if plaintext.len() != expected_len || !plaintext.starts_with(ROOM_FINGERPRINTS_RECORD_PREFIX) {
        return Err(PqcError::Crypto(
            "invalid room relay fingerprints record".into(),
        ));
    }
    let slot = plaintext
        .get(ROOM_FINGERPRINTS_RECORD_PREFIX.len()..)
        .ok_or_else(|| PqcError::Crypto("room relay fingerprints slot missing".into()))?;
    FingerprintSet::decode_slot(slot).map(Some)
}

/// 写入房间的指纹集合（主 + 备用）。整体覆盖写，记录自带认证前缀。
///
/// # Errors
///
/// 存储失败、数据密钥未解锁，或指纹集合非法（全零、主备相同）时返回错误。
pub fn set_room_relay_fingerprints(
    storage: &AppStorage,
    rid: &[u8; 32],
    fingerprints: &FingerprintSet,
) -> Result<(), PqcError> {
    let storage_key = room_fingerprints_storage_key(rid);
    let record = room_fingerprints_record(rid, fingerprints)?;
    AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
        tx.insert(ks, storage_key.as_bytes(), record.as_slice());
        Ok(())
    })
}

/// Atomically persist a newly created local room state and its immutable
/// transport policy before any network command is queued.
///
/// # Errors
///
/// Returns an error when either record already exists or the transaction
/// cannot be committed.
pub fn initialize_room_state_and_transport_policy(
    storage: &AppStorage,
    rid: &[u8; 32],
    encrypted_room_state: &[u8],
    policy: TransportPolicy,
) -> Result<(), PqcError> {
    let room_state_key = format!("room:state:{}", hex::encode(rid));
    let transport_key = room_transport_storage_key(rid);
    let transport_record = room_transport_record(rid, policy)?;

    storage.write_tx(|tx| {
        if tx
            .contains_key(&storage.rooms_ks, room_state_key.as_bytes())
            .map_err(|e| PqcError::Storage(format!("inspect room state: {e}")))?
            || tx
                .contains_key(&storage.config_ks, transport_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("inspect room transport policy: {e}")))?
        {
            return Err(PqcError::Storage(
                "room state or transport policy already exists".into(),
            ));
        }
        tx.insert(
            &storage.rooms_ks,
            room_state_key.as_bytes(),
            encrypted_room_state,
        );
        tx.insert(
            &storage.config_ks,
            transport_key.as_bytes(),
            transport_record.as_slice(),
        );
        Ok(())
    })
}

#[cfg(test)]
mod plain_config_tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static STRICT_CONFIG_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct StrictConfigTestGuard {
        _strict: MutexGuard<'static, ()>,
        _cached_key: parking_lot::MutexGuard<'static, ()>,
        compression_enabled: bool,
        compression_level: u8,
        username: String,
        language: u8,
    }

    impl StrictConfigTestGuard {
        fn acquire() -> Self {
            let strict = STRICT_CONFIG_TEST_LOCK.lock().unwrap();
            let cached_key = crate::auth::passphrase::cached_key_test_lock();
            let username = USERNAME.read().unwrap().clone();
            Self {
                _strict: strict,
                _cached_key: cached_key,
                compression_enabled: COMPRESSION_ENABLED.load(Ordering::Relaxed),
                compression_level: COMPRESSION_LEVEL.load(Ordering::Relaxed),
                username,
                language: crate::ui::l10n::lang_code(),
            }
        }
    }

    impl Drop for StrictConfigTestGuard {
        fn drop(&mut self) {
            crate::auth::passphrase::screen_lock_wipe();
            COMPRESSION_ENABLED.store(self.compression_enabled, Ordering::Relaxed);
            COMPRESSION_LEVEL.store(self.compression_level, Ordering::Relaxed);
            if let Ok(mut username) = USERNAME.write() {
                self.username.clone_into(&mut *username);
            }
            if self.language == 1 {
                crate::ui::l10n::set_lang_en();
            } else {
                crate::ui::l10n::set_lang_zh();
            }
        }
    }

    fn temp_storage() -> (tempfile::TempDir, AppStorage) {
        let dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(dir.path().to_str().unwrap()).unwrap();
        (dir, storage)
    }

    fn put_required_record(storage: &AppStorage, record: &[u8]) {
        AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
            tx.insert(ks, CONFIG_KEY, record);
            Ok(())
        })
        .unwrap();
    }

    fn required_record(storage: &AppStorage) -> Option<Vec<u8>> {
        AppConfig::read_required_record(storage).unwrap()
    }

    fn sample_config() -> AppConfig {
        AppConfig {
            port: 41_111,
            compression: false,
            compression_level: 3,
            username: "strict-user".into(),
            ..AppConfig::default()
        }
    }

    #[test]
    fn stored_record_without_allow_public_endpoint_reads_as_disabled() {
        // 本次改动前落盘的记录没有 allow_public_endpoint 键
        let legacy = r#"{"port":9001,"download_dir":"dl","storage_dir":"st","last_invite_ip":"","compression":true,"compression_level":7,"mode":"direct","tor_bridge":"","username":"n","lang":"zh","device_lock":false,"tpm_enabled":false,"use_tor":false}"#;
        let stored: StoredAppConfig = serde_json::from_str(legacy).expect("旧记录必须能读");
        assert!(!AppConfig::from(stored).allow_public_endpoint);

        let enabled = legacy.replace(
            "\"use_tor\":false",
            "\"use_tor\":false,\"allow_public_endpoint\":true",
        );
        let stored: StoredAppConfig = serde_json::from_str(&enabled).expect("新记录必须能读");
        assert!(AppConfig::from(stored).allow_public_endpoint);
    }

    #[test]
    fn allow_public_endpoint_roundtrips_and_syncs_the_runtime_switch() {
        let _guard = StrictConfigTestGuard::acquire();
        let (_dir, storage) = temp_storage();
        crate::auth::passphrase::set_cached_key_for_test([0x37; 32]);

        let mut config = sample_config();
        assert!(
            !config.allow_public_endpoint,
            "默认必须关闭：不许默认泄露公网出口 IP"
        );
        AppConfig::initialize(&storage, config.clone()).unwrap();
        assert!(!allow_public_endpoint());

        // 打开后立即同步到运行时开关（下一次地址通告即生效）
        config.allow_public_endpoint = true;
        config.save_required(&storage).unwrap();
        assert!(allow_public_endpoint());
        assert!(AppConfig::load_required(&storage).unwrap().allow_public_endpoint);

        config.allow_public_endpoint = false;
        config.save_required(&storage).unwrap();
        assert!(!allow_public_endpoint());
        assert!(!AppConfig::load_required(&storage).unwrap().allow_public_endpoint);
    }

    #[test]
    fn required_config_initializes_loads_and_saves_without_implicit_creation() {
        let _guard = StrictConfigTestGuard::acquire();
        let (_dir, storage) = temp_storage();
        crate::auth::passphrase::set_cached_key_for_test([0x31; 32]);
        let config = sample_config();

        AppConfig::initialize(&storage, config.clone()).unwrap();
        let first_record = required_record(&storage).unwrap();
        assert!(first_record.starts_with(CONFIG_RECORD_PREFIX));
        assert_eq!(cached_username(), "strict-user");
        assert!(!COMPRESSION_ENABLED.load(Ordering::Relaxed));
        assert_eq!(COMPRESSION_LEVEL.load(Ordering::Relaxed), 3);

        let loaded = AppConfig::load_required(&storage).unwrap();
        assert_eq!(loaded.port, config.port);
        assert_eq!(loaded.username, config.username);
        assert!(AppConfig::initialize(&storage, AppConfig::default()).is_err());

        let mut replacement = config;
        replacement.port = 41_112;
        replacement.username = "updated-user".into();
        replacement.compression = true;
        replacement.compression_level = 9;
        replacement.save_required(&storage).unwrap();
        let second_record = required_record(&storage).unwrap();
        assert_ne!(first_record, second_record);
        assert_eq!(cached_username(), "updated-user");
        assert!(COMPRESSION_ENABLED.load(Ordering::Relaxed));
        assert_eq!(COMPRESSION_LEVEL.load(Ordering::Relaxed), 9);
        assert_eq!(AppConfig::load_required(&storage).unwrap().port, 41_112);
    }

    #[test]
    fn required_config_missing_locked_and_invalid_fields_fail_closed() {
        let _guard = StrictConfigTestGuard::acquire();
        let (_dir, storage) = temp_storage();
        crate::auth::passphrase::set_cached_key_for_test([0x42; 32]);

        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Storage(message)) if message.contains("missing")
        ));
        COMPRESSION_ENABLED.store(true, Ordering::Relaxed);
        COMPRESSION_LEVEL.store(21, Ordering::Relaxed);
        *USERNAME.write().unwrap() = "sentinel".into();
        assert!(sample_config().save_required(&storage).is_err());
        assert!(required_record(&storage).is_none());
        assert!(COMPRESSION_ENABLED.load(Ordering::Relaxed));
        assert_eq!(COMPRESSION_LEVEL.load(Ordering::Relaxed), 21);
        assert_eq!(cached_username(), "sentinel");

        let mut invalid = sample_config();
        invalid.port = 0;
        assert!(AppConfig::initialize(&storage, invalid).is_err());
        assert!(required_record(&storage).is_none());

        AppConfig::initialize(&storage, sample_config()).unwrap();
        crate::auth::passphrase::screen_lock_wipe();
        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Locked)
        ));
    }

    #[test]
    fn required_config_rejects_short_tampered_wrong_key_and_bad_json_records() {
        let _guard = StrictConfigTestGuard::acquire();
        let (_dir, storage) = temp_storage();
        let data_key = [0x53; 32];
        crate::auth::passphrase::set_cached_key_for_test(data_key);

        put_required_record(&storage, b"short");
        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Format(message)) if message.contains("truncated")
        ));
        assert!(sample_config().save_required(&storage).is_err());
        assert_eq!(
            required_record(&storage).as_deref(),
            Some(b"short".as_slice())
        );

        let authenticated = sample_config().encode_required_record().unwrap();
        let mut salt_tampered = authenticated.clone();
        salt_tampered[CONFIG_RECORD_PREFIX.len()] ^= 0x80;
        put_required_record(&storage, &salt_tampered);
        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Crypto(_))
        ));

        let mut ciphertext_tampered = authenticated;
        *ciphertext_tampered.last_mut().unwrap() ^= 0x80;
        put_required_record(&storage, &ciphertext_tampered);
        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Crypto(_))
        ));

        put_required_record(&storage, &sample_config().encode_required_record().unwrap());
        crate::auth::passphrase::set_cached_key_for_test([0x54; 32]);
        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Crypto(_))
        ));
        crate::auth::passphrase::set_cached_key_for_test(data_key);

        put_required_record(&storage, &AppConfig::seal_required_payload(b"{").unwrap());
        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Format(message)) if message.contains("JSON")
        ));

        put_required_record(&storage, &AppConfig::seal_required_payload(b"{}").unwrap());
        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Format(message)) if message.contains("JSON")
        ));

        let mut invalid = sample_config();
        invalid.compression_level = 23;
        let invalid_payload = serde_json::to_vec(&invalid).unwrap();
        put_required_record(
            &storage,
            &AppConfig::seal_required_payload(&invalid_payload).unwrap(),
        );
        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Format(message)) if message.contains("compression")
        ));
    }

    #[test]
    fn required_config_storage_errors_do_not_sync_globals() {
        let _guard = StrictConfigTestGuard::acquire();
        let (_dir, storage) = temp_storage();
        crate::auth::passphrase::set_cached_key_for_test([0x65; 32]);
        COMPRESSION_ENABLED.store(false, Ordering::Relaxed);
        COMPRESSION_LEVEL.store(21, Ordering::Relaxed);
        *USERNAME.write().unwrap() = "sentinel".into();

        storage
            .db
            .inner()
            .delete_keyspace(storage.config_ks.as_ref().clone())
            .unwrap();
        assert!(matches!(
            AppConfig::load_required(&storage),
            Err(PqcError::Storage(_))
        ));
        assert!(matches!(
            AppConfig::initialize(&storage, sample_config()),
            Err(PqcError::Storage(_))
        ));
        assert!(matches!(
            sample_config().save_required(&storage),
            Err(PqcError::Storage(_))
        ));
        assert!(!COMPRESSION_ENABLED.load(Ordering::Relaxed));
        assert_eq!(COMPRESSION_LEVEL.load(Ordering::Relaxed), 21);
        assert_eq!(cached_username(), "sentinel");
    }

    #[test]
    fn room_transport_policy_roundtrips_and_missing_fails_closed() {
        let _guard = crate::auth::passphrase::cached_key_test_lock();
        let dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(dir.path().to_str().unwrap()).unwrap();
        let room_id = [0x41; 32];
        crate::auth::passphrase::set_cached_key_for_test([0x52; 32]);

        assert!(room_transport_policy(&storage, &room_id).is_err());
        set_room_transport_policy(&storage, &room_id, TransportPolicy::TorRequired).unwrap();
        assert_eq!(
            room_transport_policy(&storage, &room_id).unwrap(),
            TransportPolicy::TorRequired
        );
        assert!(
            set_room_transport_policy(&storage, &room_id, TransportPolicy::DirectLocalOnly)
                .is_err()
        );
    }

    #[test]
    fn room_fingerprint_set_record_roundtrips_and_rejects_tampering() {
        let _guard = crate::auth::passphrase::cached_key_test_lock();
        let dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(dir.path().to_str().unwrap()).unwrap();
        let room_id = [0x75; 32];
        crate::auth::passphrase::set_cached_key_for_test([0x86; 32]);
        let storage_key = room_fingerprints_storage_key(&room_id);

        // 老房间没写过这条记录：缺失不是错误，调用方退回 genesis 里的主指纹。
        assert_eq!(room_relay_fingerprints(&storage, &room_id).unwrap(), None);

        let primary = [0x91; 32];
        let backup = [0x92; 32];
        let set = FingerprintSet::new(primary, Some(backup)).unwrap();
        set_room_relay_fingerprints(&storage, &room_id, &set).unwrap();
        assert_eq!(
            room_relay_fingerprints(&storage, &room_id).unwrap(),
            Some(set)
        );

        // 旧记录（只有主指纹的槽）读成单元素集合。
        let legacy_record =
            room_fingerprints_record(&room_id, &FingerprintSet::single(primary)).unwrap();
        AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
            tx.insert(ks, storage_key.as_bytes(), legacy_record.as_slice());
            Ok(())
        })
        .unwrap();
        let legacy = room_relay_fingerprints(&storage, &room_id)
            .unwrap()
            .expect("legacy record");
        assert_eq!(legacy, FingerprintSet::single(primary));
        assert_eq!(legacy.len(), 1);
        assert!(legacy.backup().is_none());

        // 密文改一位：解不开就是错误，不能当成「没有指纹」放行。
        let mut record = room_fingerprints_record(&room_id, &set).unwrap();
        let last = record.last_mut().unwrap();
        *last ^= 0x80;
        AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
            tx.insert(ks, storage_key.as_bytes(), record.as_slice());
            Ok(())
        })
        .unwrap();
        assert!(room_relay_fingerprints(&storage, &room_id).is_err());
    }

    #[test]
    fn room_transport_policy_rejects_tampering_and_legacy_boolean() {
        let _guard = crate::auth::passphrase::cached_key_test_lock();
        let dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(dir.path().to_str().unwrap()).unwrap();
        let room_id = [0x63; 32];
        crate::auth::passphrase::set_cached_key_for_test([0x74; 32]);
        let storage_key = room_transport_storage_key(&room_id);

        set_room_transport_policy(&storage, &room_id, TransportPolicy::DirectLocalOnly).unwrap();
        AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
            tx.insert(ks, storage_key.as_bytes(), b"1");
            Ok(())
        })
        .unwrap();
        assert!(room_transport_policy(&storage, &room_id).is_err());

        let mut record = room_transport_record(&room_id, TransportPolicy::TorRequired).unwrap();
        let last = record.last_mut().unwrap();
        *last ^= 0x80;
        AppStorage::ks_write(&storage.db, &storage.config_ks, |tx, ks| {
            tx.insert(ks, storage_key.as_bytes(), record.as_slice());
            Ok(())
        })
        .unwrap();
        assert!(room_transport_policy(&storage, &room_id).is_err());
    }
}

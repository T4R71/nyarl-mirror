//! 口令管理 —— 使用 Argon2id 派生种子加密密钥
//!
//! - Argon2id 64 MiB / 6 迭代，~1s 登录延迟
//! - 密码复杂度要求 + 阶梯锁定（第6次起递增）
//! - 可信时间服务器验证（HTTPS Date header）
//! - 数据密钥缓存 + BIP39/恢复口令相关路径 + PIN + 阶梯锁定
//! - 支持 device lock / TPM 恢复与回退封装路径
//! - 支持自动焚毁

use crate::auth::time::fetch_trusted_time;
use crate::crypto::kdf;
use crate::crypto::sealed_box;
use crate::error::PqcError;
use crate::network::secure::SecureBuf;
use crate::store::storage::AppStorage;
use argon2::{Algorithm, Argon2, Params, Version};
use blake2::Digest as _;
use fjall::Readable;
use parking_lot::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// 缓存的 Argon2id 派生密钥（32 字节），用于数据加解密
static CACHED_KEY: Mutex<Option<SecureBuf<32>>> = Mutex::new(None);

/// 当前登录用户名，用于 HKDF 域分离
static CACHED_USERNAME: Mutex<Option<String>> = Mutex::new(None);

#[cfg(test)]
static TEST_CACHED_KEY_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub fn cached_key_test_lock() -> parking_lot::MutexGuard<'static, ()> {
    TEST_CACHED_KEY_LOCK.lock()
}

/// 阶梯锁定：根据失败次数返回锁定秒数
/// 第 1~5 次 → 0（无锁）
/// 第 6 次   → 60（1 分钟）
/// 第 7 次   → 300（5 分钟）
/// 第 8 次   → 600（10 分钟）
/// 第 9 次   → 900（15 分钟）
/// 第 10 次  → 1800（30 分钟）
/// 第 11 次  → 3600（60 分钟）
/// 第 12 次  → 7200（120 分钟）
/// 第 13+ 次 → 7200 + (count - 12) * 3600
pub fn lock_duration(fail_count: u32) -> u64 {
    match fail_count {
        0..=5 => 0,
        6 => 60,
        7 => 300,
        8 => 600,
        9 => 900,
        10 => 1800,
        11 => 3600,
        12 => 7200,
        n => {
            let n64 = u64::from(n);
            7200_u64.saturating_add(n64.saturating_sub(12).saturating_mul(3600))
        }
    }
}

/// 获取派生密钥用于数据加解密（不混入 salt）
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn get_data_key() -> Result<[u8; 32], PqcError> {
    let guard = CACHED_KEY.lock();
    let cached = guard.as_ref().ok_or(PqcError::Locked)?;
    Ok(*cached.as_bytes())
}

fn cache_data_key(data_key: &[u8; 32]) {
    let mut buf = SecureBuf::new();
    buf.copy_from_slice(data_key);
    *CACHED_KEY.lock() = Some(buf);
}

fn derive_data_key_from_seed(seed: &[u8; 32]) -> Result<[u8; 32], PqcError> {
    kdf::hkdf_expand_32(seed.as_ref(), b"nyarl-data-key-v3")
}

/// 锁定 —— 从内存擦除缓存的派生密钥
pub fn lock() {
    *CACHED_KEY.lock() = None;
    *CACHED_USERNAME.lock() = None;
}

/// 检查是否已解锁
pub fn is_unlocked() -> bool {
    CACHED_KEY.lock().is_some()
}

/// 缓存当前用户名（用于 HKDF 域分离）
pub fn set_username(name: &str) {
    *CACHED_USERNAME.lock() = Some(name.to_owned());
}

/// 获取缓存的用户名
pub fn get_username() -> Option<String> {
    CACHED_USERNAME.lock().clone()
}

/// 读取安全策略（自焚）
pub struct SecurityPolicy {
    pub self_destruct: bool,
}

/// 从 DB 读取安全策略
pub fn read_policy(storage: &AppStorage) -> SecurityPolicy {
    let result: Result<Option<Vec<u8>>, PqcError> =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |s, ks| {
            Ok(s.get(ks, b"auth:default:policy")
                .map_err(|e| PqcError::Storage(format!("get: {e}")))?
                .map(|v| v.as_ref().to_vec()))
        });
    if let Ok(Some(data)) = result {
        // 格式: [1=bool self_destruct]
        if !data.is_empty() {
            return SecurityPolicy {
                self_destruct: data.first().copied().unwrap_or(0) != 0,
            };
        }
    }
    SecurityPolicy {
        self_destruct: false,
    }
}

/// 写入安全策略
pub fn write_policy(storage: &AppStorage, policy: &SecurityPolicy) {
    let data = vec![u8::from(policy.self_destruct)];
    _ = AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
        tx.insert(ks, b"auth:default:policy", &data);
        Ok(())
    });
}

/// 检查账户是否被锁定，返回剩余秒数（0 = 未锁定）
/// 使用可信时间验证
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn check_lockout(storage: &AppStorage, username: &str) -> Result<u64, PqcError> {
    let locked_key = format!("auth:{username}:locked_enc");
    let result: Result<Option<Vec<u8>>, PqcError> =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |s, ks| {
            Ok(s.get(ks, locked_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("get: {e}")))?
                .map(|v| v.as_ref().to_vec()))
        });
    if let Ok(Some(data)) = result {
        if let Some(plain) = decrypt_lockout_data(&data)? {
            if plain.len() >= 16 {
                let locked_slice = plain
                    .get(..8)
                    .ok_or(PqcError::Crypto("锁定数据损坏".into()))?;
                if let Ok(locked_bytes) = <[u8; 8]>::try_from(locked_slice) {
                    let locked_until = u64::from_le_bytes(locked_bytes);
                    return Ok(lockout_remaining_secs(locked_until));
                }
            }
        }
        // 无法解密或已过期，清除损坏的锁定记录
        AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
            tx.remove(ks, locked_key.as_bytes());
            Ok(())
        })?;
    }
    Ok(0)
}

/// 获取当前时间（优先可信时间，回退本地）
/// 返回 (时间戳, 是否已验证)
fn get_current_time_secs() -> (u64, bool) {
    let local = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (trusted, verified) = fetch_trusted_time();
    if let Some(t) = trusted {
        if t > 0 && verified {
            return (u64::try_from(t).unwrap_or(0), true);
        }
    }
    // 本地时间，标记为未验证
    (local, false)
}

/// 计算锁定剩余时间，时间未验证时增加 10% 安全余量
fn lockout_remaining_secs(locked_until: u64) -> u64 {
    let (now, verified) = get_current_time_secs();
    if now >= locked_until {
        return 0;
    }
    let remaining = locked_until.saturating_sub(now);
    if verified {
        remaining
    } else {
        remaining.saturating_add(remaining / 10)
    }
}

/// 读取失败次数（内部函数，复用逻辑）
fn read_attempt_count(storage: &AppStorage, attempts_key: &str) -> Result<u32, PqcError> {
    let raw: Option<Vec<u8>> = AppStorage::ks_read(&storage.db, &storage.auth_ks, |s, ks| {
        Ok(s.get(ks, attempts_key.as_bytes())
            .map_err(|e| PqcError::Storage(format!("get: {e}")))?
            .map(|v| v.as_ref().to_vec()))
    })?;
    Ok(raw
        .map(|v| decrypt_lockout_data(&v))
        .transpose()?
        .flatten()
        .and_then(|plain| {
            if plain.len() >= 4 {
                <[u8; 4]>::try_from(plain.get(..4)?)
                    .ok()
                    .map(u32::from_le_bytes)
            } else {
                None
            }
        })
        .unwrap_or(0))
}

/// 记录失败尝试，使用阶梯锁定
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn record_failed_attempt(storage: &AppStorage, username: &str) -> Result<u64, PqcError> {
    let attempts_key = format!("auth:{username}:attempts_enc");
    let locked_key = format!("auth:{username}:locked_enc");

    let count = read_attempt_count(storage, &attempts_key)?
        .checked_add(1)
        .ok_or_else(|| PqcError::Crypto("attempt count overflow".into()))?;

    // 加密存储新计数
    if let Some(enc) = encrypt_lockout_data(&count.to_le_bytes())? {
        AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
            tx.insert(ks, attempts_key.as_bytes(), &enc);
            Ok(())
        })?;
    }

    let duration = lock_duration(count);

    if duration > 0 {
        let (now, _verified) = get_current_time_secs();
        let locked_until = now
            .checked_add(duration)
            .ok_or(PqcError::Crypto("time overflow".into()))?;
        let mut lock_data = Vec::with_capacity(16);
        lock_data.extend_from_slice(&locked_until.to_le_bytes());
        lock_data.extend_from_slice(&count.to_le_bytes());
        if let Some(enc) = encrypt_lockout_data(&lock_data)? {
            AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
                tx.insert(ks, locked_key.as_bytes(), &enc);
                Ok(())
            })?;
        }

        // 检查是否触发自焚
        let policy = read_policy(storage);
        if policy.self_destruct {
            storage.wipe_all_data()?;
            return Ok(u64::MAX); // 特殊值：表示已焚毁
        }

        return Ok(duration);
    }

    Ok(0)
}

/// 登录成功后清除失败记录
pub fn clear_failed_attempts(storage: &AppStorage, username: &str) -> Result<(), PqcError> {
    AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
        tx.remove(ks, format!("auth:{username}:attempts_enc").as_bytes());
        tx.remove(ks, format!("auth:{username}:locked_enc").as_bytes());
        Ok(())
    })
}

/// 获取锁定数据用的加密密钥。
///
/// 锁定与失败次数必须在未解锁状态下可读，否则在线限流会在最需要的时候失效。
/// 因此这里绑定本机设备信息派生，而不是依赖 `CACHED_KEY`。
fn lockout_encryption_key() -> Result<[u8; 32], PqcError> {
    let master = derive_device_key();
    let mut key = [0u8; 32];
    kdf::hkdf_expand_into(&master, b"nyarl-lockout-device-v2", &mut key)
        .map_err(|_e| PqcError::Crypto("lockout HKDF 派生失败".into()))?;
    Ok(key)
}

/// 加密锁定数据: [nonce:24][ciphertext]
fn encrypt_lockout_data(plaintext: &[u8]) -> Result<Option<Vec<u8>>, PqcError> {
    let raw_key = lockout_encryption_key()?;
    Ok(Some(sealed_box::seal(&raw_key, plaintext)))
}

/// 解密锁定数据
fn decrypt_lockout_data(data: &[u8]) -> Result<Option<Vec<u8>>, PqcError> {
    let raw_key = lockout_encryption_key()?;
    Ok(sealed_box::open(&raw_key, data).ok())
}

/// 生成设备绑定密钥
///
/// 基于 `machine_uid` + hostname + OS 派生，同一机器同一用户总是得到相同密钥。
/// 与 relay.rs 的 `machine_bind_key` 共享相同逻辑模式。
pub fn derive_device_key() -> [u8; 32] {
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
            eprintln!(
                "[WARN] derive_device_key 降级——hostname 或 machine_uid 不可用，设备绑定减弱"
            );
            // 降级时混入错误详情以区分不同故障原因
            let fallback_host = format!("unknown-host-{:?}", host_raw.as_ref().err());
            let fallback_mid = format!("unknown-mid-{:?}", mid_result.as_ref().err());
            host = host_result.unwrap_or(fallback_host);
            machine_id = mid_result.unwrap_or(fallback_mid);
        }
    }

    let mut hasher = blake2::Blake2b512::new();
    hasher.update(b"nyarl-device-lock-v1");
    hasher.update(host.as_bytes());
    hasher.update(machine_id.as_bytes());
    hasher.update(std::env::consts::OS.as_bytes());
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.get(..32).unwrap_or(&[0u8; 32]));
    key
}

/// 用设备密钥密封数据（启用设备锁时调用）
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn seal_with_device_key(data: &[u8]) -> Result<Vec<u8>, PqcError> {
    let key = derive_device_key();
    Ok(crate::crypto::sealed_box::seal(&key, data))
}

/// 用设备密钥解封数据（解锁时验证）
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn unseal_with_device_key(data: &[u8]) -> Result<Vec<u8>, PqcError> {
    let key = derive_device_key();
    crate::crypto::sealed_box::open(&key, data)
}

/// 用 TPM 密封身份种子（需要 TPM 芯片支持）
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn tpm_seal_seed(seed: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
    crate::auth::tpm::tpm_seal(seed).map_err(|_e| PqcError::Crypto("TPM 密封失败".into()))
}

/// 用 TPM 解封身份种子
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn tpm_unseal_seed(sealed: &[u8]) -> Result<[u8; 32], PqcError> {
    crate::auth::tpm::tpm_unseal(sealed).map_err(|_e| PqcError::Crypto("TPM 解封失败".into()))
}

const PIN_HASH_V2_PREFIX: &[u8] = b"nyarl-pin-v2\0";
const PIN_SALT_LEN: usize = 16;
const PIN_HASH_LEN: usize = 32;
const PIN_ARGON2_MEM_KIB: u32 = 64 * 1024;
const PIN_ARGON2_ITERS: u32 = 3;
const PIN_ARGON2_LANES: u32 = 1;

fn pin_argon2() -> Result<Argon2<'static>, PqcError> {
    let params = Params::new(
        PIN_ARGON2_MEM_KIB,
        PIN_ARGON2_ITERS,
        PIN_ARGON2_LANES,
        Some(PIN_HASH_LEN),
    )
    .map_err(|e| PqcError::Crypto(format!("PIN Argon2 参数无效: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn pin_hash_v2(pin: &str, salt: &[u8; PIN_SALT_LEN]) -> Result<[u8; PIN_HASH_LEN], PqcError> {
    let mut out = [0u8; PIN_HASH_LEN];
    pin_argon2()?
        .hash_password_into(pin.as_bytes(), salt, &mut out)
        .map_err(|e| PqcError::Crypto(format!("PIN Argon2 失败: {e}")))?;
    Ok(out)
}

/// 设置 PIN 码（4-8 位数字），使用带随机 salt 的 Argon2id 后存入 DB。
pub fn set_pin(storage: &AppStorage, pin: &str) -> Result<(), PqcError> {
    if pin.len() < 4 || pin.len() > 8 || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err(PqcError::Crypto("PIN must be 4-8 digits".into()));
    }
    let mut salt = [0u8; PIN_SALT_LEN];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut salt);
    let pin_hash = pin_hash_v2(pin, &salt)?;
    let mut record = Vec::with_capacity(
        PIN_HASH_V2_PREFIX
            .len()
            .saturating_add(PIN_SALT_LEN)
            .saturating_add(PIN_HASH_LEN),
    );
    record.extend_from_slice(PIN_HASH_V2_PREFIX);
    record.extend_from_slice(&salt);
    record.extend_from_slice(&pin_hash);
    AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
        tx.insert(ks, b"auth:pin_hash", &record);
        Ok(())
    })
}

/// 验证 PIN 码（常量时间比较）。
pub fn verify_pin(storage: &AppStorage, pin: &str) -> Result<bool, PqcError> {
    use subtle::ConstantTimeEq as _;
    let stored: Option<Vec<u8>> = AppStorage::ks_read(&storage.db, &storage.auth_ks, |s, ks| {
        Ok(s.get(ks, b"auth:pin_hash")
            .map_err(|e| PqcError::Storage(format!("get: {e}")))?
            .map(|v| v.as_ref().to_vec()))
    })?;
    let Some(stored) = stored else {
        return Ok(false);
    };
    if !stored.starts_with(PIN_HASH_V2_PREFIX) {
        return Ok(false);
    }

    let pos = PIN_HASH_V2_PREFIX.len();
    let salt_end = pos
        .checked_add(PIN_SALT_LEN)
        .ok_or_else(|| PqcError::Crypto("PIN record overflow".into()))?;
    let hash_end = salt_end
        .checked_add(PIN_HASH_LEN)
        .ok_or_else(|| PqcError::Crypto("PIN record overflow".into()))?;
    if stored.len() != hash_end {
        return Ok(false);
    }
    let mut salt = [0u8; PIN_SALT_LEN];
    salt.copy_from_slice(
        stored
            .get(pos..salt_end)
            .ok_or_else(|| PqcError::Crypto("PIN salt missing".into()))?,
    );
    let computed = pin_hash_v2(pin, &salt)?;
    let stored_hash = stored
        .get(salt_end..hash_end)
        .ok_or_else(|| PqcError::Crypto("PIN hash missing".into()))?;
    Ok(computed.ct_eq(stored_hash).unwrap_u8() == 1)
}

/// PIN 失败超过 12 次 → 永久锁定，必须助记词恢复
const PIN_MAX_ATTEMPTS: u32 = 12;

pub fn is_pin_permanently_locked(storage: &AppStorage) -> bool {
    let count = read_attempt_count(storage, "auth:pin:attempts_enc").unwrap_or(0);
    count >= PIN_MAX_ATTEMPTS
}

/// 检查是否设置了 PIN
pub fn has_pin(storage: &AppStorage) -> bool {
    let result: Result<bool, PqcError> =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |s, ks| {
            Ok(s.get(ks, b"auth:pin_hash")?.is_some())
        });
    result.unwrap_or(false)
}

/// 锁屏时调用：清零内存中的 CACHED_KEY
pub fn screen_lock_wipe() {
    *CACHED_KEY.lock() = None;
    crate::dlog!("[lock] OS lock detected, CACHED_KEY wiped");
}

/// 解锁后恢复：从 TPM 重新解封种子并写入 CACHED_KEY
///
/// 需要 AppStorage 引用用于读取 TPM sealed blob
pub fn screen_unlock_restore(storage: &AppStorage) -> Result<(), PqcError> {
    let tpm_result: Result<Option<Vec<u8>>, PqcError> =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |s, ks| {
            Ok(s.get(ks, b"tpm:binding")
                .map_err(|e| PqcError::Storage(format!("get: {e}")))?
                .map(|v| v.as_ref().to_vec()))
        });
    if let Some(blob) = tpm_result? {
        let seed = Zeroizing::new(crate::auth::tpm::tpm_unseal(&blob)?);
        let data_key = Zeroizing::new(derive_data_key_from_seed(&seed)?);
        cache_data_key(&data_key);
        crate::dlog!("[lock] OS unlock, CACHED_KEY restored from TPM");
        return Ok(());
    }

    let dev_result: Result<Option<Vec<u8>>, PqcError> =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |s, ks| {
            Ok(s.get(ks, b"device:binding")
                .map_err(|e| PqcError::Storage(format!("get: {e}")))?
                .map(|v| v.as_ref().to_vec()))
        });
    if let Some(blob) = dev_result? {
        let plain = Zeroizing::new(unseal_with_device_key(&blob)?);
        if plain.len() != 32 {
            return Err(PqcError::Crypto("设备密钥解封结果长度异常".into()));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(plain.as_slice());
        let data_key = Zeroizing::new(derive_data_key_from_seed(&seed)?);
        cache_data_key(&data_key);
        crate::dlog!("[lock] OS unlock, CACHED_KEY restored from device binding");
        return Ok(());
    }

    Err(PqcError::Crypto(
        "无法恢复密钥：TPM 和 device binding 均不可用".into(),
    ))
}

/// 清空 seed 后重新从存储加载到 CACHED_KEY（供 setup 阶段使用）
pub fn load_key_into_cache(storage: &AppStorage) -> Result<(), PqcError> {
    screen_unlock_restore(storage)
}

pub fn set_cached_key_for_test(key: [u8; 32]) {
    cache_data_key(&key);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_storage() -> AppStorage {
        let dir = std::env::temp_dir().join(format!("nyarl_auth_test_{}", rand::random::<u64>()));
        let path = dir.to_string_lossy().to_string();
        AppStorage::open(&path).unwrap()
    }

    #[test]
    fn test_pin_set_and_verify() {
        let storage = temp_storage();
        set_pin(&storage, "123456").unwrap();
        assert!(has_pin(&storage));
        assert!(verify_pin(&storage, "123456").unwrap());
        assert!(!verify_pin(&storage, "654321").unwrap());
    }

    #[test]
    fn test_pin_too_short() {
        let storage = temp_storage();
        assert!(set_pin(&storage, "123").is_err());
    }

    #[test]
    fn test_pin_too_long() {
        let storage = temp_storage();
        assert!(set_pin(&storage, "123456789").is_err());
    }

    #[test]
    fn test_pin_non_digit() {
        let storage = temp_storage();
        assert!(set_pin(&storage, "abcd12").is_err());
    }
}

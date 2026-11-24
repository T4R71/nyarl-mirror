//! 口令管理 —— 使用 Argon2id 派生种子加密密钥
//!
//! - Argon2id 64 MiB / 6 迭代，~1s 登录延迟
//! - 密码复杂度要求 + 阶梯锁定（第6次起递增）
//! - 数据密钥缓存 + 非空应用口令 + TPM 设备因子
//! - PIN + 阶梯锁定
//! - 错误口令只触发锁定，不触发数据擦除

use crate::auth::time::wall_clock_now_secs;
use crate::crypto::kdf;
use crate::crypto::sealed_box;
use crate::error::PqcError;
use crate::network::secure::SecureBuf;
use crate::store::storage::AppStorage;
use argon2::{Algorithm, Argon2, Params, Version};
use parking_lot::Mutex;
use zeroize::Zeroizing;

/// 缓存的 Argon2id 派生密钥（32 字节），用于数据加解密
static CACHED_KEY: Mutex<Option<SecureBuf<32>>> = Mutex::new(None);

/// 当前登录用户名，用于 HKDF 域分离
static CACHED_USERNAME: Mutex<Option<String>> = Mutex::new(None);

const LOGIN_MODE_KEY: &[u8] = b"auth:default:login_mode_v1";
const LEGACY_LOGIN_VERIFIER_KEY: &[u8] = b"auth:default:login_verifier_v1";
const LEGACY_LOGIN_VERIFIER_V2_KEY: &[u8] = b"auth:default:login_verifier_v2";
const LEGACY_WRAPPED_SEED_V1_KEY: &[u8] = b"auth:default:wrapped_identity_seed_v1";
const LOGIN_VERIFIER_KEY: &[u8] = b"auth:default:login_verifier_v3";
const LOGIN_WRAPPED_SEED_KEY: &[u8] = b"auth:default:wrapped_identity_seed_v2";
const LOGIN_DEVICE_BINDING_KEY: &[u8] = b"auth:default:login_tpm_binding_v1";
const LOGIN_MODE_PASSPHRASE: u8 = 1;
const LOGIN_VERIFIER_PREFIX: &[u8] = b"nyarl-login-argon2id-v3\0";
const LOGIN_WRAPPED_SEED_PREFIX: &[u8] = b"nyarl-device-bound-identity-seed-v1\0";
const LOGIN_DEVICE_BINDING_PREFIX: &[u8] = b"nyarl-login-tpm-binding-v1\0";
const LOGIN_SALT_LEN: usize = 16;
const LOGIN_HASH_LEN: usize = 32;
const LOGIN_ARGON2_MEM_KIB: u32 = 64 * 1024;
const LOGIN_ARGON2_ITERS: u32 = 6;
const LOGIN_ARGON2_LANES: u32 = 1;

type ParsedLoginVerifier = ([u8; LOGIN_SALT_LEN], [u8; LOGIN_HASH_LEN]);
type LockoutPlainRecords = (Option<Vec<u8>>, Option<Vec<u8>>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginMode {
    Uninitialized,
    Passphrase,
    UnsupportedLegacy,
}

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

/// Cache the unlocked data key in OS-locked memory.
///
/// # Errors
///
/// Returns an error when the OS refuses to lock the key buffer.
pub fn cache_data_key(data_key: &[u8; 32]) -> Result<(), PqcError> {
    let buf = SecureBuf::try_from_slice(data_key)
        .map_err(|e| PqcError::Crypto(format!("cannot lock data key memory: {e}")))?;
    *CACHED_KEY.lock() = Some(buf);
    Ok(())
}

fn login_argon2() -> Result<Argon2<'static>, PqcError> {
    let params = Params::new(
        LOGIN_ARGON2_MEM_KIB,
        LOGIN_ARGON2_ITERS,
        LOGIN_ARGON2_LANES,
        Some(LOGIN_HASH_LEN),
    )
    .map_err(|e| PqcError::Crypto(format!("login Argon2 parameters invalid: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn login_base_key(
    passphrase: &str,
    salt: &[u8; LOGIN_SALT_LEN],
) -> Result<Zeroizing<[u8; LOGIN_HASH_LEN]>, PqcError> {
    let mut out = Zeroizing::new([0u8; LOGIN_HASH_LEN]);
    login_argon2()?
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| PqcError::Crypto(format!("login Argon2 failed: {e}")))?;
    Ok(out)
}

fn read_login_verifier(storage: &AppStorage) -> Result<Option<ParsedLoginVerifier>, PqcError> {
    let stored: Option<Vec<u8>> =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
            Ok(snap
                .get(ks, LOGIN_VERIFIER_KEY)
                .map_err(|e| PqcError::Storage(format!("get login verifier: {e}")))?
                .map(|value| value.as_ref().to_vec()))
        })?;
    let Some(stored) = stored else {
        return Ok(None);
    };
    if !stored.starts_with(LOGIN_VERIFIER_PREFIX) {
        return Err(PqcError::Crypto(
            "unsupported login verifier version".into(),
        ));
    }
    let salt_start = LOGIN_VERIFIER_PREFIX.len();
    let salt_end = salt_start
        .checked_add(LOGIN_SALT_LEN)
        .ok_or_else(|| PqcError::Crypto("login verifier overflow".into()))?;
    let verifier_end = salt_end
        .checked_add(LOGIN_HASH_LEN)
        .ok_or_else(|| PqcError::Crypto("login verifier overflow".into()))?;
    if stored.len() != verifier_end {
        return Err(PqcError::Crypto("invalid login verifier record".into()));
    }
    let salt = <[u8; LOGIN_SALT_LEN]>::try_from(
        stored
            .get(salt_start..salt_end)
            .ok_or_else(|| PqcError::Crypto("login verifier salt missing".into()))?,
    )
    .map_err(|_| PqcError::Crypto("invalid login verifier salt".into()))?;
    let verifier = <[u8; LOGIN_HASH_LEN]>::try_from(
        stored
            .get(salt_end..verifier_end)
            .ok_or_else(|| PqcError::Crypto("login verifier value missing".into()))?,
    )
    .map_err(|_| PqcError::Crypto("invalid login verifier value".into()))?;
    Ok(Some((salt, verifier)))
}

fn matching_passphrase_factor(
    passphrase: &str,
    salt: &[u8; LOGIN_SALT_LEN],
    expected_verifier: &[u8; LOGIN_HASH_LEN],
) -> Result<Option<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)>, PqcError> {
    use subtle::ConstantTimeEq as _;

    let base_key = login_base_key(passphrase, salt)?;
    let (computed_verifier, passphrase_factor) = kdf::derive_login_subkeys(&base_key)?;
    if computed_verifier
        .as_ref()
        .ct_eq(expected_verifier)
        .unwrap_u8()
        == 1
    {
        Ok(Some((base_key, passphrase_factor)))
    } else {
        Ok(None)
    }
}

/// 解封容器头部保存的设备因子（供存储容器派生设备区密钥）。
///
/// # Errors
///
/// TPM 解封失败时返回 `PqcError`。
pub(crate) fn unseal_device_factor(sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    unseal_login_device_secret(sealed)
}

/// 密封设备因子（建立口令档案时写进容器头部）。
///
/// # Errors
///
/// TPM 密封失败时返回 `PqcError`。
#[cfg(test)]
pub(crate) fn seal_device_factor(secret: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
    seal_login_device_secret(secret)
}

#[cfg(not(test))]
fn seal_login_device_secret(secret: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
    crate::auth::tpm::tpm_seal(secret)
}

#[cfg(not(test))]
fn unseal_login_device_secret(sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    crate::auth::tpm::tpm_unseal(sealed).map(Zeroizing::new)
}

#[cfg(test)]
fn seal_login_device_secret(secret: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
    let test_key = [0xD3; 32];
    Ok(sealed_box::seal(&test_key, secret))
}

#[cfg(test)]
fn unseal_login_device_secret(sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let test_key = [0xD3; 32];
    let plaintext = Zeroizing::new(sealed_box::open(&test_key, sealed)?);
    if plaintext.len() != 32 {
        return Err(PqcError::Crypto(
            "test TPM binding returned an invalid secret length".into(),
        ));
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(plaintext.as_slice());
    Ok(secret)
}

pub fn validate_login_passphrase(passphrase: &str) -> Result<(), PqcError> {
    if passphrase.len() < 10 {
        return Err(PqcError::Crypto(
            "passphrase must be at least 10 bytes".into(),
        ));
    }
    let has_lower = passphrase.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = passphrase.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = passphrase.chars().any(|c| c.is_ascii_digit());
    if u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) < 2 {
        return Err(PqcError::Crypto(
            "passphrase must contain at least two of lowercase, uppercase, and digits".into(),
        ));
    }
    Ok(())
}

pub fn login_mode(storage: &AppStorage) -> Result<LoginMode, PqcError> {
    let (
        initialized,
        mode,
        verifier_exists,
        wrapped_seed_exists,
        device_binding_exists,
        legacy_material_exists,
    ): (bool, Option<Vec<u8>>, bool, bool, bool, bool) =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
            let initialized = snap
                .get(ks, b"auth:default")
                .map_err(|e| PqcError::Storage(format!("get auth marker: {e}")))?
                .is_some();
            let mode = snap
                .get(ks, LOGIN_MODE_KEY)
                .map_err(|e| PqcError::Storage(format!("get login mode: {e}")))?
                .map(|value| value.as_ref().to_vec());
            let verifier_exists = snap
                .get(ks, LOGIN_VERIFIER_KEY)
                .map_err(|e| PqcError::Storage(format!("get login verifier: {e}")))?
                .is_some();
            let wrapped_seed_exists = snap
                .get(ks, LOGIN_WRAPPED_SEED_KEY)
                .map_err(|e| PqcError::Storage(format!("get wrapped identity seed: {e}")))?
                .is_some();
            let device_binding_exists = snap
                .get(ks, LOGIN_DEVICE_BINDING_KEY)
                .map_err(|e| PqcError::Storage(format!("get login TPM binding: {e}")))?
                .is_some();
            let legacy_material_exists = snap
                .get(ks, b"tpm:binding")
                .map_err(|e| PqcError::Storage(format!("get TPM binding: {e}")))?
                .is_some()
                || snap
                    .get(ks, b"device:binding")
                    .map_err(|e| PqcError::Storage(format!("get device binding: {e}")))?
                    .is_some()
                || snap
                    .get(ks, b"identity:raw_entropy")
                    .map_err(|e| PqcError::Storage(format!("get raw identity seed: {e}")))?
                    .is_some()
                || snap
                    .get(ks, LEGACY_LOGIN_VERIFIER_KEY)
                    .map_err(|e| PqcError::Storage(format!("get legacy login verifier: {e}")))?
                    .is_some()
                || snap
                    .get(ks, LEGACY_LOGIN_VERIFIER_V2_KEY)
                    .map_err(|e| PqcError::Storage(format!("get v2 login verifier: {e}")))?
                    .is_some()
                || snap
                    .get(ks, LEGACY_WRAPPED_SEED_V1_KEY)
                    .map_err(|e| PqcError::Storage(format!("get v1 wrapped identity seed: {e}")))?
                    .is_some();
            Ok((
                initialized,
                mode,
                verifier_exists,
                wrapped_seed_exists,
                device_binding_exists,
                legacy_material_exists,
            ))
        })?;

    if !initialized {
        if mode.is_some()
            || verifier_exists
            || wrapped_seed_exists
            || device_binding_exists
            || legacy_material_exists
        {
            return Err(PqcError::Crypto(
                "orphaned authentication material exists without an initialized profile".into(),
            ));
        }
        return Ok(LoginMode::Uninitialized);
    }
    if mode.as_deref() == Some(&[LOGIN_MODE_PASSPHRASE])
        && verifier_exists
        && wrapped_seed_exists
        && device_binding_exists
        && !legacy_material_exists
    {
        Ok(LoginMode::Passphrase)
    } else {
        Ok(LoginMode::UnsupportedLegacy)
    }
}

pub fn set_login_passphrase(
    storage: &AppStorage,
    passphrase: &str,
    identity_seed: &[u8; 32],
) -> Result<(), PqcError> {
    validate_login_passphrase(passphrase)?;
    if login_mode(storage)? != LoginMode::Uninitialized {
        return Err(PqcError::Crypto(
            "login profile initialization is only allowed on empty authentication state".into(),
        ));
    }
    let mut salt = [0u8; LOGIN_SALT_LEN];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut salt);
    let base_key = login_base_key(passphrase, &salt)?;
    let (verifier, passphrase_factor) = kdf::derive_login_subkeys(&base_key)?;
    let mut device_secret = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rng(), device_secret.as_mut());
    let sealed_device_secret = seal_login_device_secret(&device_secret)?;
    let seed_wrap_key =
        kdf::derive_device_bound_login_seed_key(&passphrase_factor, &device_secret)?;
    let mut record = Vec::with_capacity(
        LOGIN_VERIFIER_PREFIX
            .len()
            .saturating_add(LOGIN_SALT_LEN)
            .saturating_add(LOGIN_HASH_LEN),
    );
    record.extend_from_slice(LOGIN_VERIFIER_PREFIX);
    record.extend_from_slice(&salt);
    record.extend_from_slice(verifier.as_ref());

    let wrapped_seed = sealed_box::seal(&seed_wrap_key, identity_seed);
    let mut wrapped_record = Vec::with_capacity(
        LOGIN_WRAPPED_SEED_PREFIX
            .len()
            .saturating_add(wrapped_seed.len()),
    );
    wrapped_record.extend_from_slice(LOGIN_WRAPPED_SEED_PREFIX);
    wrapped_record.extend_from_slice(&wrapped_seed);

    let mut device_binding_record = Vec::with_capacity(
        LOGIN_DEVICE_BINDING_PREFIX
            .len()
            .saturating_add(sealed_device_secret.len()),
    );
    device_binding_record.extend_from_slice(LOGIN_DEVICE_BINDING_PREFIX);
    device_binding_record.extend_from_slice(&sealed_device_secret);

    // 先把设备因子与口令派生密钥装进容器头部：之后的 auth 写入才有区密钥。
    storage.initialize_container(
        &salt,
        &*verifier,
        &base_key,
        &device_secret,
        &sealed_device_secret,
    )?;

    AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
        tx.insert(ks, LOGIN_VERIFIER_KEY, &record);
        tx.insert(ks, LOGIN_WRAPPED_SEED_KEY, &wrapped_record);
        tx.insert(ks, LOGIN_DEVICE_BINDING_KEY, &device_binding_record);
        tx.remove(ks, LEGACY_LOGIN_VERIFIER_KEY);
        tx.remove(ks, LEGACY_LOGIN_VERIFIER_V2_KEY);
        tx.remove(ks, LEGACY_WRAPPED_SEED_V1_KEY);
        tx.insert(ks, LOGIN_MODE_KEY, [LOGIN_MODE_PASSPHRASE]);
        tx.insert(ks, b"auth:default", b"1");
        tx.remove(ks, b"tpm:binding");
        tx.remove(ks, b"device:binding");
        tx.remove(ks, b"identity:raw_entropy");
        Ok(())
    })
}

pub fn verify_login_passphrase(storage: &AppStorage, passphrase: &str) -> Result<bool, PqcError> {
    if login_mode(storage)? != LoginMode::Passphrase {
        return Err(PqcError::Crypto(
            "profile does not use the supported device-bound login format".into(),
        ));
    }
    let Some((salt, expected_verifier)) = read_login_verifier(storage)? else {
        return Err(PqcError::Crypto("login verifier is missing".into()));
    };
    Ok(matching_passphrase_factor(passphrase, &salt, &expected_verifier)?.is_some())
}
pub fn unlock_login_identity_seed(
    storage: &AppStorage,
    passphrase: &str,
) -> Result<Option<Zeroizing<[u8; 32]>>, PqcError> {
    if login_mode(storage)? != LoginMode::Passphrase {
        return Err(PqcError::Crypto(
            "profile does not use the supported device-bound login format".into(),
        ));
    }
    let Some((salt, expected_verifier)) = read_login_verifier(storage)? else {
        return Err(PqcError::Crypto("login verifier is missing".into()));
    };
    let Some((base_key, passphrase_factor)) =
        matching_passphrase_factor(passphrase, &salt, &expected_verifier)?
    else {
        return Ok(None);
    };
    // 口令与容器头部的校验值一致：解锁口令区并补完待办的旧库导入。
    storage.unlock_container(&base_key)?;

    let (wrapped_record, device_binding_record): (Option<Vec<u8>>, Option<Vec<u8>>) =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
            let wrapped = snap
                .get(ks, LOGIN_WRAPPED_SEED_KEY)
                .map_err(|e| PqcError::Storage(format!("get wrapped identity seed: {e}")))?
                .map(|value| value.as_ref().to_vec());
            let device_binding = snap
                .get(ks, LOGIN_DEVICE_BINDING_KEY)
                .map_err(|e| PqcError::Storage(format!("get login TPM binding: {e}")))?
                .map(|value| value.as_ref().to_vec());
            Ok((wrapped, device_binding))
        })?;
    let wrapped_record = wrapped_record
        .ok_or_else(|| PqcError::Crypto("wrapped identity seed is missing".into()))?;
    let device_binding_record = device_binding_record
        .ok_or_else(|| PqcError::Crypto("login TPM binding is missing".into()))?;
    let ciphertext = wrapped_record
        .strip_prefix(LOGIN_WRAPPED_SEED_PREFIX)
        .ok_or_else(|| PqcError::Crypto("unsupported wrapped identity seed version".into()))?;
    let sealed_device_secret = device_binding_record
        .strip_prefix(LOGIN_DEVICE_BINDING_PREFIX)
        .ok_or_else(|| PqcError::Crypto("unsupported login TPM binding version".into()))?;
    let device_secret = unseal_login_device_secret(sealed_device_secret)?;
    let seed_wrap_key =
        kdf::derive_device_bound_login_seed_key(&passphrase_factor, &device_secret)?;
    let plaintext = Zeroizing::new(sealed_box::open(&seed_wrap_key, ciphertext)?);
    if plaintext.len() != 32 {
        return Err(PqcError::Crypto(
            "wrapped identity seed has invalid length".into(),
        ));
    }
    let mut identity_seed = Zeroizing::new([0u8; 32]);
    identity_seed.copy_from_slice(plaintext.as_slice());
    Ok(Some(identity_seed))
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

const ATTEMPT_RECORD_LEN: usize = 4;
const LOCK_RECORD_LEN: usize = 12;

#[derive(Debug, Eq, PartialEq)]
struct LockoutState {
    attempts: u32,
    locked_until: Option<u64>,
}

/// 检查账户是否被锁定，返回剩余秒数（0 = 未锁定）。
///
/// # Errors
///
/// 存储、解密、数据一致性或时间检查失败时返回 `PqcError`。调用方必须
/// 将错误视为仍处于锁定状态。
pub fn check_lockout(storage: &AppStorage, username: &str) -> Result<u64, PqcError> {
    let state = read_lockout_state(storage, username)?;
    match state.locked_until {
        Some(locked_until) => lockout_remaining_secs(locked_until),
        None => Ok(0),
    }
}

fn lockout_remaining_secs(locked_until: u64) -> Result<u64, PqcError> {
    let now = wall_clock_now_secs()?;
    if now >= locked_until {
        return Ok(0);
    }
    Ok(locked_until.saturating_sub(now))
}

fn read_lockout_state(storage: &AppStorage, username: &str) -> Result<LockoutState, PqcError> {
    let attempts_key = format!("auth:{username}:attempts_enc");
    let locked_key = format!("auth:{username}:locked_enc");
    let (attempts_raw, locked_raw): (Option<Vec<u8>>, Option<Vec<u8>>) =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |snapshot, ks| {
            let attempts = snapshot
                .get(ks, attempts_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("read lockout attempts: {e}")))?
                .map(|value| value.as_ref().to_vec());
            let locked = snapshot
                .get(ks, locked_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("read lockout deadline: {e}")))?
                .map(|value| value.as_ref().to_vec());
            Ok((attempts, locked))
        })?;

    parse_lockout_state(storage, attempts_raw.as_deref(), locked_raw.as_deref())
}

fn parse_lockout_state(
    storage: &AppStorage,
    attempts_raw: Option<&[u8]>,
    locked_raw: Option<&[u8]>,
) -> Result<LockoutState, PqcError> {
    let (attempts_plaintext, locked_plaintext) =
        decrypt_lockout_records(storage, attempts_raw, locked_raw)?;
    let attempts = match attempts_plaintext {
        Some(plaintext) => {
            if plaintext.len() != ATTEMPT_RECORD_LEN {
                return Err(PqcError::Crypto(
                    "lockout attempt record has invalid length".into(),
                ));
            }
            let bytes = <[u8; ATTEMPT_RECORD_LEN]>::try_from(plaintext.as_slice())
                .map_err(|_| PqcError::Crypto("lockout attempt record is malformed".into()))?;
            u32::from_le_bytes(bytes)
        }
        None => 0,
    };

    let lock = match locked_plaintext {
        Some(plaintext) => {
            if plaintext.len() != LOCK_RECORD_LEN {
                return Err(PqcError::Crypto(
                    "lockout deadline record has invalid length".into(),
                ));
            }
            let deadline_bytes = <[u8; 8]>::try_from(
                plaintext
                    .get(..8)
                    .ok_or_else(|| PqcError::Crypto("lockout deadline is missing".into()))?,
            )
            .map_err(|_| PqcError::Crypto("lockout deadline is malformed".into()))?;
            let count_bytes = <[u8; 4]>::try_from(
                plaintext
                    .get(8..LOCK_RECORD_LEN)
                    .ok_or_else(|| PqcError::Crypto("lockout count is missing".into()))?,
            )
            .map_err(|_| PqcError::Crypto("lockout count is malformed".into()))?;
            Some((
                u64::from_le_bytes(deadline_bytes),
                u32::from_le_bytes(count_bytes),
            ))
        }
        None => None,
    };

    let lock_required = lock_duration(attempts) > 0;
    let locked_until = match (lock_required, lock) {
        (false, None) => None,
        (false, Some(_)) => {
            return Err(PqcError::Crypto(
                "lockout deadline exists below the lock threshold".into(),
            ));
        }
        (true, None) => {
            return Err(PqcError::Crypto(
                "lockout deadline is missing for the recorded attempt count".into(),
            ));
        }
        (true, Some((locked_until, lock_attempts))) => {
            if lock_attempts != attempts {
                return Err(PqcError::Crypto(
                    "lockout attempt and deadline records disagree".into(),
                ));
            }
            Some(locked_until)
        }
    };

    Ok(LockoutState {
        attempts,
        locked_until,
    })
}

/// 记录失败尝试，使用阶梯锁定
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn record_failed_attempt(storage: &AppStorage, username: &str) -> Result<u64, PqcError> {
    let attempts_key = format!("auth:{username}:attempts_enc");
    let locked_key = format!("auth:{username}:locked_enc");

    let count = read_lockout_state(storage, username)?
        .attempts
        .checked_add(1)
        .ok_or_else(|| PqcError::Crypto("attempt count overflow".into()))?;
    let duration = lock_duration(count);
    let attempts_enc = encrypt_lockout_data(storage, &count.to_le_bytes())?;
    let locked_enc = if duration > 0 {
        let locked_until = wall_clock_now_secs()?
            .checked_add(duration)
            .ok_or_else(|| PqcError::Crypto("lockout deadline overflow".into()))?;
        let mut lock_data = Vec::with_capacity(LOCK_RECORD_LEN);
        lock_data.extend_from_slice(&locked_until.to_le_bytes());
        lock_data.extend_from_slice(&count.to_le_bytes());
        Some(encrypt_lockout_data(storage, &lock_data)?)
    } else {
        None
    };

    AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
        tx.insert(ks, attempts_key.as_bytes(), &attempts_enc);
        match &locked_enc {
            Some(encrypted) => tx.insert(ks, locked_key.as_bytes(), encrypted),
            None => tx.remove(ks, locked_key.as_bytes()),
        }
        Ok(())
    })?;

    Ok(duration)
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
/// 锁定与失败次数必须在未解锁状态下可读，因此密钥来自登录配置中由 TPM
/// 保护的随机设备秘密，而不是用户口令缓存或可计算的机器标识。
fn lockout_encryption_key(storage: &AppStorage) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let binding_record: Option<Vec<u8>> =
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |snapshot, ks| {
            Ok(snapshot
                .get(ks, LOGIN_DEVICE_BINDING_KEY)
                .map_err(|e| PqcError::Storage(format!("read login device factor: {e}")))?
                .map(|value| value.as_ref().to_vec()))
        })?;
    let binding_record =
        binding_record.ok_or_else(|| PqcError::Crypto("login device factor is missing".into()))?;
    let sealed_secret = binding_record
        .strip_prefix(LOGIN_DEVICE_BINDING_PREFIX)
        .ok_or_else(|| PqcError::Crypto("unsupported login device factor version".into()))?;
    let device_secret = unseal_login_device_secret(sealed_secret)?;
    let mut key = Zeroizing::new([0u8; 32]);
    kdf::hkdf_expand_into(
        device_secret.as_ref(),
        b"nyarl-lockout-device-v2",
        key.as_mut(),
    )
    .map_err(|_e| PqcError::Crypto("lockout HKDF 派生失败".into()))?;
    Ok(key)
}

/// 加密锁定数据: [nonce:24][ciphertext]
fn encrypt_lockout_data(storage: &AppStorage, plaintext: &[u8]) -> Result<Vec<u8>, PqcError> {
    let raw_key = lockout_encryption_key(storage)?;
    Ok(sealed_box::seal(&raw_key, plaintext))
}

/// Decrypt both lockout records with one TPM-protected device-factor access.
fn decrypt_lockout_records(
    storage: &AppStorage,
    attempts: Option<&[u8]>,
    locked: Option<&[u8]>,
) -> Result<LockoutPlainRecords, PqcError> {
    // The factor is required even when both records are absent. A missing
    // factor means the authentication state cannot be trusted.
    let raw_key = lockout_encryption_key(storage)?;
    let attempts = attempts
        .map(|ciphertext| sealed_box::open(&raw_key, ciphertext))
        .transpose()?;
    let locked = locked
        .map(|ciphertext| sealed_box::open(&raw_key, ciphertext))
        .transpose()?;
    Ok((attempts, locked))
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
        return Err(PqcError::Crypto("unsupported PIN record version".into()));
    }

    let pos = PIN_HASH_V2_PREFIX.len();
    let salt_end = pos
        .checked_add(PIN_SALT_LEN)
        .ok_or_else(|| PqcError::Crypto("PIN record overflow".into()))?;
    let hash_end = salt_end
        .checked_add(PIN_HASH_LEN)
        .ok_or_else(|| PqcError::Crypto("PIN record overflow".into()))?;
    if stored.len() != hash_end {
        return Err(PqcError::Crypto("PIN record has invalid length".into()));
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

/// PIN 失败超过 12 次后永久锁定；不提供恢复入口。
const PIN_MAX_ATTEMPTS: u32 = 12;

pub fn is_pin_permanently_locked(storage: &AppStorage) -> Result<bool, PqcError> {
    Ok(read_lockout_state(storage, "pin")?.attempts >= PIN_MAX_ATTEMPTS)
}

/// 检查是否设置了 PIN
pub fn has_pin(storage: &AppStorage) -> Result<bool, PqcError> {
    AppStorage::ks_read(&storage.db, &storage.auth_ks, |snapshot, ks| {
        snapshot
            .get(ks, b"auth:pin_hash")
            .map(|value| value.is_some())
            .map_err(|e| PqcError::Storage(format!("read PIN metadata: {e}")))
    })
}

/// 仅测试用：清空内存中的 CACHED_KEY。
/// 曾经由 OS 锁屏回调调用，但只清这一个副本挡不住任何东西（房间密钥与身份种子仍在），
/// 已从锁屏路径移除，避免造成“锁屏=密钥清空”的错觉。
pub fn screen_lock_wipe() {
    *CACHED_KEY.lock() = None;
    crate::dlog!("[lock] OS lock detected, CACHED_KEY wiped");
}

pub fn set_cached_key_for_test(key: [u8; 32]) {
    cache_data_key(&key).expect("test data key must fit in locked memory");
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn temp_storage() -> TestStorage {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(&temp_dir.path().to_string_lossy()).unwrap();
        TestStorage {
            storage,
            _temp_dir: temp_dir,
        }
    }

    fn lockout_storage() -> TestStorage {
        let storage = temp_storage();
        let device_secret = [0x91; 32];
        let sealed_secret = seal_login_device_secret(&device_secret).unwrap();
        let mut binding_record = Vec::with_capacity(
            LOGIN_DEVICE_BINDING_PREFIX
                .len()
                .saturating_add(sealed_secret.len()),
        );
        binding_record.extend_from_slice(LOGIN_DEVICE_BINDING_PREFIX);
        binding_record.extend_from_slice(&sealed_secret);
        AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
            tx.insert(ks, LOGIN_DEVICE_BINDING_KEY, &binding_record);
            Ok(())
        })
        .unwrap();
        storage
    }

    fn write_lockout_records(
        storage: &AppStorage,
        username: &str,
        attempts: Option<&[u8]>,
        locked: Option<&[u8]>,
    ) {
        let attempts_key = format!("auth:{username}:attempts_enc");
        let locked_key = format!("auth:{username}:locked_enc");
        AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
            match attempts {
                Some(value) => tx.insert(ks, attempts_key.as_bytes(), value),
                None => tx.remove(ks, attempts_key.as_bytes()),
            }
            match locked {
                Some(value) => tx.insert(ks, locked_key.as_bytes(), value),
                None => tx.remove(ks, locked_key.as_bytes()),
            }
            Ok(())
        })
        .unwrap();
    }

    fn encrypted_lock_record(storage: &AppStorage, locked_until: u64, attempts: u32) -> Vec<u8> {
        let mut plaintext = Vec::with_capacity(LOCK_RECORD_LEN);
        plaintext.extend_from_slice(&locked_until.to_le_bytes());
        plaintext.extend_from_slice(&attempts.to_le_bytes());
        encrypt_lockout_data(storage, &plaintext).unwrap()
    }

    #[test]
    fn test_pin_set_and_verify() {
        let storage = temp_storage();
        set_pin(&storage, "123456").unwrap();
        assert!(has_pin(&storage).unwrap());
        assert!(verify_pin(&storage, "123456").unwrap());
        assert!(!verify_pin(&storage, "654321").unwrap());
    }

    #[test]
    fn exact_twelve_byte_lock_record_is_valid() {
        let storage = lockout_storage();
        let attempts = encrypt_lockout_data(&storage, &6_u32.to_le_bytes()).unwrap();
        let locked = encrypted_lock_record(&storage, u64::MAX, 6);
        write_lockout_records(&storage, "default", Some(&attempts), Some(&locked));

        let state = read_lockout_state(&storage, "default").unwrap();
        assert_eq!(state.attempts, 6);
        assert_eq!(state.locked_until, Some(u64::MAX));
        assert!(check_lockout(&storage, "default").unwrap() > 0);
    }

    #[test]
    fn corrupt_attempt_ciphertext_fails_closed() {
        let storage = lockout_storage();
        let corrupt = vec![0xA5; 48];
        write_lockout_records(&storage, "default", Some(&corrupt), None);

        assert!(check_lockout(&storage, "default").is_err());
    }

    #[test]
    fn malformed_attempt_plaintext_length_fails_closed() {
        let storage = lockout_storage();
        let malformed = encrypt_lockout_data(&storage, &[1, 2, 3]).unwrap();
        write_lockout_records(&storage, "default", Some(&malformed), None);

        assert!(check_lockout(&storage, "default").is_err());
    }

    #[test]
    fn lock_threshold_without_deadline_fails_closed() {
        let storage = lockout_storage();
        let attempts = encrypt_lockout_data(&storage, &6_u32.to_le_bytes()).unwrap();
        write_lockout_records(&storage, "default", Some(&attempts), None);

        assert!(check_lockout(&storage, "default").is_err());
    }

    #[test]
    fn malformed_lock_record_fails_closed_and_is_preserved() {
        let storage = lockout_storage();
        let attempts = encrypt_lockout_data(&storage, &6_u32.to_le_bytes()).unwrap();
        let malformed = encrypt_lockout_data(&storage, &[0x55; LOCK_RECORD_LEN - 1]).unwrap();
        write_lockout_records(&storage, "default", Some(&attempts), Some(&malformed));

        assert!(check_lockout(&storage, "default").is_err());
        let stored: Option<Vec<u8>> =
            AppStorage::ks_read(&storage.db, &storage.auth_ks, |snapshot, ks| {
                Ok(snapshot
                    .get(ks, b"auth:default:locked_enc")?
                    .map(|value| value.as_ref().to_vec()))
            })
            .unwrap();
        assert_eq!(stored.as_deref(), Some(malformed.as_slice()));
    }

    #[test]
    fn mismatched_attempt_and_lock_counts_fail_closed() {
        let storage = lockout_storage();
        let attempts = encrypt_lockout_data(&storage, &6_u32.to_le_bytes()).unwrap();
        let locked = encrypted_lock_record(&storage, u64::MAX, 7);
        write_lockout_records(&storage, "default", Some(&attempts), Some(&locked));

        assert!(check_lockout(&storage, "default").is_err());
    }

    #[test]
    fn failed_attempt_update_writes_consistent_records() {
        let storage = lockout_storage();

        for attempt in 1..=6 {
            let duration = record_failed_attempt(&storage, "default").unwrap();
            assert_eq!(duration, if attempt == 6 { 60 } else { 0 });
        }

        let state = read_lockout_state(&storage, "default").unwrap();
        assert_eq!(state.attempts, 6);
        assert!(state.locked_until.is_some());
        assert!(check_lockout(&storage, "default").unwrap() > 0);
    }

    #[test]
    fn failed_attempts_never_trigger_legacy_self_destruct_policy() {
        let storage = lockout_storage();
        AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
            tx.insert(ks, b"auth:default:policy", [1]);
            tx.insert(ks, b"auth:test:marker", b"preserve");
            Ok(())
        })
        .unwrap();

        for _ in 0..6 {
            record_failed_attempt(&storage, "default").unwrap();
        }

        let marker_exists = AppStorage::ks_read(&storage.db, &storage.auth_ks, |snapshot, ks| {
            Ok(snapshot.get(ks, b"auth:test:marker")?.is_some())
        })
        .unwrap();
        assert!(marker_exists);
    }

    #[test]
    fn missing_login_device_factor_fails_lockout_closed() {
        let storage = temp_storage();

        assert!(check_lockout(&storage, "default").is_err());
        assert!(record_failed_attempt(&storage, "default").is_err());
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

    #[test]
    fn login_passphrase_wraps_and_unwraps_exact_seed() {
        let storage = temp_storage();
        let identity_seed = [0x42u8; 32];

        set_login_passphrase(&storage, "CorrectHorse9", &identity_seed).unwrap();
        assert_eq!(login_mode(&storage).unwrap(), LoginMode::Passphrase);
        assert!(verify_login_passphrase(&storage, "CorrectHorse9").unwrap());
        assert_eq!(
            *unlock_login_identity_seed(&storage, "CorrectHorse9")
                .unwrap()
                .unwrap(),
            identity_seed
        );
        let device_binding_exists =
            AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
                Ok(snap.get(ks, LOGIN_DEVICE_BINDING_KEY)?.is_some())
            })
            .unwrap();
        assert!(device_binding_exists);
    }

    #[test]
    fn missing_device_factor_fails_closed() {
        let storage = temp_storage();
        let identity_seed = [0x51u8; 32];
        set_login_passphrase(&storage, "CorrectHorse9", &identity_seed).unwrap();
        AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
            tx.remove(ks, LOGIN_DEVICE_BINDING_KEY);
            Ok(())
        })
        .unwrap();

        assert_eq!(login_mode(&storage).unwrap(), LoginMode::UnsupportedLegacy);
        assert!(unlock_login_identity_seed(&storage, "CorrectHorse9").is_err());
    }

    #[test]
    fn same_length_wrong_passphrase_does_not_unwrap_seed() {
        let storage = temp_storage();
        let identity_seed = [0x24u8; 32];
        set_login_passphrase(&storage, "CorrectHorse9", &identity_seed).unwrap();

        assert_eq!("CorrectHorse9".len(), "WrongHorse999".len());
        assert!(!verify_login_passphrase(&storage, "WrongHorse999").unwrap());
        assert!(unlock_login_identity_seed(&storage, "WrongHorse999")
            .unwrap()
            .is_none());
    }

    #[test]
    fn legacy_profile_is_rejected_without_migration() {
        let storage = temp_storage();
        AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
            tx.insert(ks, b"auth:default", b"1");
            tx.insert(ks, b"device:binding", b"legacy-device-copy");
            Ok(())
        })
        .unwrap();

        assert_eq!(login_mode(&storage).unwrap(), LoginMode::UnsupportedLegacy);
        assert!(verify_login_passphrase(&storage, "ArbitraryPass9").is_err());
        assert!(set_login_passphrase(&storage, "ReplacementPass9", &[0x33; 32]).is_err());
    }
}

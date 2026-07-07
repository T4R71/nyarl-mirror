//! 口令管理 —— 使用 Argon2id 派生种子加密密钥
//!
//! - Argon2id 64 MiB / 6 迭代，~1s 登录延迟
//! - 密码复杂度要求 + 阶梯锁定（第6次起递增）
//! - 可信时间服务器验证（HTTPS Date header）
//! - 支持密钥文件认证（V2 格式：随机种子直接作 `data_key`）
//! - 支持自动焚毁

use crate::auth::time::fetch_trusted_time;
use crate::error::PqcError;
use crate::crypto::sealed_box;
use argon2::Argon2;
use blake2::Digest as _;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;
use subtle::ConstantTimeEq as _;
use parking_lot::Mutex;
use crate::network::secure::SecureBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Argon2id 参数：64 MiB 内存 / 6 次迭代 / 1 并行度（~1 秒）
const ARGON2_MEM: u32 = 65536;
const ARGON2_OPS: u32 = 6;
const ARGON2_PARALLEL: u32 = 1;

/// 锁定数据 Argon2id 参数（64 MiB / 6 迭代，与主登录一致，约 1 秒）
const LOCKOUT_ARGON2_MEM: u32 = 65536;
const LOCKOUT_ARGON2_OPS: u32 = 6;
const LOCKOUT_ARGON2_PARALLEL: u32 = 1;

/// 口令存储格式版本
const PW_VERSION_V1: u8 = 0x01;
/// 密钥文件存储格式版本
const PW_VERSION_V2: u8 = 0x02;

/// 密码最小长度
const MIN_PASSWORD_LEN: usize = 10;

/// 缓存的 Argon2id 派生密钥（32 字节），用于数据加解密
static CACHED_KEY: Mutex<Option<SecureBuf<32>>> = Mutex::new(None);

/// 当前登录用户名，用于 HKDF 域分离
static CACHED_USERNAME: Mutex<Option<String>> = Mutex::new(None);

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
            7200_u64.checked_add(n64.saturating_sub(12).saturating_mul(3600)).expect("lock duration")
        }
    }
}

/// 将 Zeroizing<[u8; 32]> 转为 SecureBuf<32>
fn data_key_to_secure(dk: Zeroizing<[u8; 32]>) -> SecureBuf<32> {
    let mut buf = SecureBuf::new();
    buf.copy_from_slice(&*dk);
    buf
}

/// 设置新口令，返回 `[version:1=0x01][salt:16][verify_hash:32]` 用于存入 sled DB
///
/// # Errors
///
/// 口令无效或加密失败时返回 `PqcError`。
pub fn set_passphrase(password: &str) -> Result<Vec<u8>, PqcError> {
    let mut salt = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut salt);

    let derived = derive_argon2_key(password, &salt)?;

    // HKDF 派生两个独立密钥: verify_hash(存入DB验证) + data_key(缓存用于加解密)
    let hkdf = Hkdf::<Sha256>::new(None, &derived);
    let mut verify_hash = [0u8; 32];
    let mut data_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"nyarl-pass-verify-v1", &mut verify_hash)
        .map_err(|_e| PqcError::Crypto("HKDF verify 派生失败".into()))?;
    hkdf.expand(b"nyarl-pass-data-v1", &mut *data_key)
        .map_err(|_e| PqcError::Crypto("HKDF data 派生失败".into()))?;

    // 缓存 data_key
    *CACHED_KEY.lock() = Some(data_key_to_secure(data_key));

    let mut out = Vec::with_capacity(49);
    out.push(PW_VERSION_V1);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&verify_hash);
    Ok(out)
}

/// 设置种子密钥（V2），返回 `[0x02][hash:32]` 用于存入 DB
/// `seed_hash` = BLAKE2b(seed || "nyarl-seed-v2")[:32] 作为验证凭据
/// seed 本身直接作 `data_key（跳过` Argon2id 耗时）
///
/// # Errors
///
/// 口令无效或加密失败时返回 `PqcError`。
pub fn set_seed_auth(seed: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
    let mut verify_hash = [0u8; 32];
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(seed);
    hasher.update(b"nyarl-seed-v2");
    let hash = hasher.finalize();
    verify_hash.copy_from_slice(hash.get(..32).expect("hash always 32"));

    // seed 直接当作 data_key
    let data_key = Zeroizing::new(*seed);
    *CACHED_KEY.lock() = Some(data_key_to_secure(data_key));

    let mut out = Vec::with_capacity(33);
    out.push(PW_VERSION_V2);
    out.extend_from_slice(&verify_hash);
    Ok(out)
}

/// 用种子密钥解锁 V2
///
/// # Errors
///
/// 口令无效或加密失败时返回 `PqcError`。
pub fn unlock_with_seed(seed: &[u8; 32], stored: &[u8]) -> Result<(), PqcError> {
    if stored.len() != 33 || *stored.first().ok_or(PqcError::Crypto("密钥文件存储格式错误".into()))? != PW_VERSION_V2 {
        return Err(PqcError::Crypto("密钥文件存储格式错误".into()));
    }
    let expected_hash: [u8; 32] = stored.get(1..33).ok_or(PqcError::Crypto("密钥文件切片错误".into()))?
        .try_into()
        .map_err(|_e| PqcError::Crypto("密钥文件哈希损坏".into()))?;

    let mut verify_hash = [0u8; 32];
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(seed);
    hasher.update(b"nyarl-seed-v2");
    let hash = hasher.finalize();
    verify_hash.copy_from_slice(hash.get(..32).expect("hash always 32"));

    if verify_hash.ct_eq(&expected_hash).unwrap_u8() != 1 {
        return Err(PqcError::BadPassphrase);
    }

    let data_key = Zeroizing::new(*seed);
    *CACHED_KEY.lock() = Some(data_key_to_secure(data_key));
    Ok(())
}

/// 验证口令并解锁
///
/// # Errors
///
/// 口令无效或加密失败时返回 `PqcError`。
pub fn unlock(password: &str, stored: &[u8]) -> Result<(), PqcError> {
    if stored.len() != 49 || *stored.first().ok_or(PqcError::Crypto("口令存储损坏".into()))? != PW_VERSION_V1 {
        return Err(PqcError::Crypto("口令存储损坏".into()));
    }
    let salt: [u8; 16] = stored.get(1..17).ok_or(PqcError::Crypto("口令盐值切片错误".into()))?
        .try_into()
        .map_err(|_e| PqcError::Crypto("口令盐值损坏".into()))?;
    let expected_verify: [u8; 32] = stored.get(17..49).ok_or(PqcError::Crypto("口令哈希切片错误".into()))?
        .try_into()
        .map_err(|_e| PqcError::Crypto("口令哈希损坏".into()))?;

    let derived = derive_argon2_key(password, &salt)?;

    let hkdf = Hkdf::<Sha256>::new(None, &derived);
    let mut verify_hash = [0u8; 32];
    hkdf.expand(b"nyarl-pass-verify-v1", &mut verify_hash)
        .map_err(|_e| PqcError::Crypto("HKDF verify 派生失败".into()))?;

    if verify_hash.ct_eq(&expected_verify).unwrap_u8() != 1 {
        return Err(PqcError::BadPassphrase);
    }

    let mut data_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"nyarl-pass-data-v1", &mut *data_key)
        .map_err(|_e| PqcError::Crypto("HKDF data 派生失败".into()))?;

    *CACHED_KEY.lock() = Some(data_key_to_secure(data_key));
    Ok(())
}

/// 获取种子加密密钥: `BLAKE2b(cached_key` || salt)[:32]
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn get_seed_key(salt: &[u8; 16]) -> Result<[u8; 32], PqcError> {
    let guard = CACHED_KEY.lock();
    let cached = guard.as_ref().ok_or(PqcError::Locked)?;

    let mut hasher = blake2::Blake2b512::new();
    hasher.update(cached.as_bytes());
    hasher.update(salt);
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.get(..32).expect("BLAKE2b512 always 32 bytes"));
    Ok(key)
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

/// 保存密钥文件路径到 sled DB（供下次自动加载）
pub fn save_keyfile_path(db: &sled::Db, path: &str) {
    _ = db.insert(b"auth:default:keyfile", path.as_bytes());
    _ = db.flush();
}

/// 从 sled DB 读取密钥文件路径
pub fn get_keyfile_path(db: &sled::Db) -> Option<String> {
    db.get(b"auth:default:keyfile")
        .ok()
        .flatten()
        .and_then(|v| String::from_utf8(v.to_vec()).ok())
        .filter(|s| !s.is_empty())
}

/// 检查密码复杂度：≥10 位且包含大写/小写/数字中至少两类
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn check_password_strength(password: &str) -> Result<(), &'static str> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err("Password must be at least 10 characters");
    }
    let has_upper = password.chars().any(char::is_uppercase);
    let has_lower = password.chars().any(char::is_lowercase);
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let classes = [has_upper, has_lower, has_digit].iter().filter(|&&x| x).count();
    if classes < 2 {
        return Err("Must contain at least 2 of: uppercase, lowercase, digits");
    }
    Ok(())
}

/// 读取安全策略（自焚）
pub struct SecurityPolicy {
    pub self_destruct: bool,
}

/// 从 DB 读取安全策略
pub fn read_policy(db: &sled::Db) -> SecurityPolicy {
    if let Ok(Some(data)) = db.get(b"auth:default:policy") {
        // 格式: [1=bool self_destruct]
        if !data.is_empty() {
            return SecurityPolicy {
                self_destruct: data.first().copied().unwrap_or(0) != 0,
            };
        }
    }
    SecurityPolicy { self_destruct: false }
}

/// 写入安全策略
pub fn write_policy(db: &sled::Db, policy: &SecurityPolicy) {
    let data = vec![u8::from(policy.self_destruct)];
    _ = db.insert(b"auth:default:policy", data);
    _ = db.flush();
}

/// 用 `data_key` 解密锁定数据（需要已解锁）
fn try_decrypt_lockout_data(data: &[u8]) -> Option<Vec<u8>> {
    if let Some(plain) = decrypt_lockout_data(data) {
        return Some(plain);
    }
    None
}

/// 检查账户是否被锁定，返回剩余秒数（0 = 未锁定）
/// 使用可信时间验证
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn check_lockout(db: &sled::Db, username: &str) -> Result<u64, PqcError> {
    let locked_key = format!("auth:{username}:locked_enc");
    if let Ok(Some(data)) = db.get(locked_key.as_bytes()) {
        if let Some(plain) = try_decrypt_lockout_data(&data) {
            if plain.len() >= 16 {
                let locked_slice = plain.get(..8).ok_or(PqcError::Crypto("锁定数据损坏".into()))?;
                if let Ok(locked_bytes) = <[u8; 8]>::try_from(locked_slice) {
                    let locked_until = u64::from_le_bytes(locked_bytes);
                    return Ok(lockout_remaining_secs(locked_until));
                }
            }
        }
        // 无法解密或已过期，清除损坏的锁定记录
        _ = db.remove(locked_key.as_bytes());
        _ = db.flush();
    }
    Ok(0)
}

/// 获取当前时间（优先可信时间，回退本地）
/// 返回 (时间戳, 是否已验证)
fn get_current_time_secs() -> (u64, bool) {
    let local = SystemTime::now().duration_since(UNIX_EPOCH)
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
    if now >= locked_until { return 0; }
    let remaining = locked_until.saturating_sub(now);
    if verified {
        remaining
    } else {
        remaining.saturating_add(remaining / 10)
    }
}

/// 带口令参数的锁定检查，未解锁时也可使用口令派生密钥
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn check_lockout_with_password(db: &sled::Db, username: &str, password: &str) -> Result<u64, PqcError> {
    let locked_key = format!("auth:{username}:locked_enc");
    if let Ok(Some(data)) = db.get(locked_key.as_bytes()) {
        // 先尝试 data_key 解密，失败则回退到口令派生
        let plain = try_decrypt_lockout_data(&data)
            .or_else(|| decrypt_lockout_data_with_password(password, &data));
        if let Some(plain) = plain {
            if plain.len() >= 8 {
                let locked_until = if plain.len() >= 16 {
                    if let Ok(locked_bytes) = <[u8; 8]>::try_from(plain.get(..8).ok_or(PqcError::Crypto("锁定数据损坏".into()))?) {
                        u64::from_le_bytes(locked_bytes)
                    } else { 0 }
                } else { 0 };
                if locked_until > 0 {
                    let remaining = lockout_remaining_secs(locked_until);
                    if remaining > 0 {
                        return Ok(remaining);
                    }
                }
            }
        }
        _ = db.remove(locked_key.as_bytes());
        _ = db.flush();
    }
    Ok(0)
}

/// 读取失败次数（内部函数，复用逻辑）
fn read_attempt_count(db: &sled::Db, attempts_key: &str) -> Result<u32, PqcError> {
    Ok(db.get(attempts_key.as_bytes())?
        .and_then(|v| {
            decrypt_lockout_data(&v)
                .or(None)
                .and_then(|plain| {
                    if plain.len() >= 4 {
                        <[u8; 4]>::try_from(plain.get(..4)?).ok().map(u32::from_le_bytes)
                    } else { None }
                })
        })
        .unwrap_or(0))
}

/// 记录失败尝试，使用阶梯锁定
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn record_failed_attempt(db: &sled::Db, username: &str, app_storage: Option<&crate::store::storage::AppStorage>) -> Result<u64, PqcError> {
    let attempts_key = format!("auth:{username}:attempts_enc");
    let locked_key = format!("auth:{username}:locked_enc");

    let count = read_attempt_count(db, &attempts_key)?.checked_add(1).expect("attempt count overflow");

    // 加密存储新计数
    if let Some(enc) = encrypt_lockout_data(&count.to_le_bytes()) {
        _ = db.insert(attempts_key.as_bytes(), enc);
    }

    let duration = lock_duration(count);

    if duration > 0 {
        let (now, _verified) = get_current_time_secs();
        let locked_until = now.checked_add(duration).ok_or(PqcError::Crypto("time overflow".into()))?;
        let mut lock_data = Vec::with_capacity(16);
        lock_data.extend_from_slice(&locked_until.to_le_bytes());
        lock_data.extend_from_slice(&count.to_le_bytes());
        if let Some(enc) = encrypt_lockout_data(&lock_data) {
            _ = db.insert(locked_key.as_bytes(), enc);
        }
        db.flush()?;

        // 检查是否触发自焚
        let policy = read_policy(db);
        if policy.self_destruct {
            if let Some(storage) = app_storage {
                _ = storage.wipe_all_data();
                return Ok(u64::MAX); // 特殊值：表示已焚毁
            }
        }

        return Ok(duration);
    }

    db.flush()?;
    Ok(0)
}

/// 带口令参数的失败记录，在未解锁时可用口令派生加密
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn record_failed_attempt_with_password(db: &sled::Db, username: &str, password: &str, app_storage: Option<&crate::store::storage::AppStorage>) -> Result<u64, PqcError> {
    let attempts_key = format!("auth:{username}:attempts_enc");
    let locked_key = format!("auth:{username}:locked_enc");

    let count: u32 = db.get(attempts_key.as_bytes())?
        .and_then(|v| {
            decrypt_lockout_data(&v)
                .or_else(|| decrypt_lockout_data_with_password(password, &v))
        })
        .and_then(|plain| {
            if plain.len() >= 4 {
                <[u8; 4]>::try_from(plain.get(..4)?).ok().map(u32::from_le_bytes)
            } else { None }
        })
        .unwrap_or(0)
        .checked_add(1)
        .expect("attempt count overflow");

    let enc = encrypt_lockout_data(&count.to_le_bytes())
        .unwrap_or_else(|| encrypt_lockout_data_with_password(password, &count.to_le_bytes()));
    _ = db.insert(attempts_key.as_bytes(), enc);

    let duration = lock_duration(count);

    if duration > 0 {
        let (now, _verified) = get_current_time_secs();
        let locked_until = now.checked_add(duration).ok_or(PqcError::Crypto("time overflow".into()))?;
        let mut lock_data = Vec::with_capacity(16);
        lock_data.extend_from_slice(&locked_until.to_le_bytes());
        lock_data.extend_from_slice(&count.to_le_bytes());
        let enc = encrypt_lockout_data(&lock_data)
            .unwrap_or_else(|| encrypt_lockout_data_with_password(password, &lock_data));
        _ = db.insert(locked_key.as_bytes(), enc);
        db.flush()?;

        let policy = read_policy(db);
        if policy.self_destruct {
            if let Some(storage) = app_storage {
                _ = storage.wipe_all_data();
                return Ok(u64::MAX);
            }
        }

        return Ok(duration);
    }
    db.flush()?;
    Ok(0)
}

/// 登录成功后清除失败记录
pub fn clear_failed_attempts(db: &sled::Db, username: &str) {
    _ = db.remove(format!("auth:{username}:attempts_enc").as_bytes());
    _ = db.remove(format!("auth:{username}:locked_enc").as_bytes());
    _ = db.flush();
}

/// 从口令直接派生锁定专用密钥，不依赖已解锁的 `CACHED_KEY`
fn lockout_encryption_key_from_password(password: &str) -> [u8; 32] {
    use blake2::Digest as _;
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(password.as_bytes());
    hasher.update(b"nyarl-lockout-v1");
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.get(..32).expect("hash always 32"));
    key
}

/// 用 Argon2id 从口令派生锁定密钥 + 随机盐，返回 [salt:16][nonce:24][ciphertext]
fn derive_lockout_key_argon2(password: &str, salt: &[u8; 16]) -> Result<[u8; 32], PqcError> {
    let params = argon2::Params::new(LOCKOUT_ARGON2_MEM, LOCKOUT_ARGON2_OPS, LOCKOUT_ARGON2_PARALLEL, Some(32))
        .map_err(|_e| PqcError::Crypto("lockout Argon2 参数错误".into()))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut output = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *output)
        .map_err(|_e| PqcError::Crypto("lockout Argon2 密钥派生失败".into()))?;
    Ok(*output)
}

/// Argon2id 加密锁定数据: [salt:16][nonce:24][ciphertext]
fn encrypt_lockout_data_argon2(password: &str, plaintext: &[u8]) -> Vec<u8> {
    use dryoc::dryocsecretbox::*;
    let mut salt = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut salt);
    let raw_key = match derive_lockout_key_argon2(password, &salt) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[Lockout] Argon2 加密失败: {e}，回退到 BLAKE2b");
            return encrypt_lockout_data_with_password_fallback(password, plaintext);
        }
    };
    let k = Key::from(raw_key);
    let nonce = Nonce::generate();
    let boxed = DryocSecretBox::encrypt_to_vecbox(plaintext, &nonce, &k);
    let ct = boxed.to_vec();
    let mut out = Vec::with_capacity(40_usize.saturating_add(ct.len()));
    out.extend_from_slice(&salt);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ct);
    out
}

/// Argon2id 解密锁定数据
fn decrypt_lockout_data_argon2(password: &str, data: &[u8]) -> Option<Vec<u8>> {
    use dryoc::dryocsecretbox::*;
    if data.len() < 16 + 24 { return None; }
    let salt: [u8; 16] = data.get(..16).and_then(|s| s.try_into().ok())?;
    let raw_key = derive_lockout_key_argon2(password, &salt).ok()?;
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(data.get(16..40)?);
    let nonce = Nonce::from(nonce_bytes);
    let k = Key::from(raw_key);
    let boxed = DryocSecretBox::from_bytes(data.get(40..)?).ok()?;
    boxed.decrypt_to_vec(&nonce, &k).ok()
}

/// 旧 `BLAKE2b` 回退（兼容已存在的锁定记录）
fn encrypt_lockout_data_with_password_fallback(password: &str, plaintext: &[u8]) -> Vec<u8> {
    let raw_key = {
        let mut hasher = blake2::Blake2b512::new();
        hasher.update(password.as_bytes());
        hasher.update(b"nyarl-lockout-v1");
        let hash = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(hash.get(..32).expect("BLAKE2b512 always 32 bytes"));
        key
    };
    sealed_box::seal(&raw_key, plaintext)
}

/// 获取锁定数据用的加密密钥（回退策略：优先用 `data_key，否则从口令派生`）
fn lockout_encryption_key() -> Option<[u8; 32]> {
    if let Ok(master) = get_data_key() {
        let hkdf = Hkdf::<Sha256>::new(None, &master);
        let mut key = [0u8; 32];
        if hkdf.expand(b"nyarl-lockout-v1", &mut key).is_ok() {
            return Some(key);
        }
    }
    None
}

/// Argon2id 加密锁定数据
fn encrypt_lockout_data_with_password(password: &str, plaintext: &[u8]) -> Vec<u8> {
    encrypt_lockout_data_argon2(password, plaintext)
}

/// Argon2id 解密锁定数据，兼容旧 `BLAKE2b` 格式
fn decrypt_lockout_data_with_password(password: &str, data: &[u8]) -> Option<Vec<u8>> {
    use dryoc::dryocsecretbox::*;
    if data.len() >= 40 {
        if let Some(plain) = decrypt_lockout_data_argon2(password, data) {
            return Some(plain);
        }
    }
    if data.len() < 24 { return None; }
    let raw_key = lockout_encryption_key_from_password(password);
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(data.get(..24)?);
    let nonce = Nonce::from(nonce_bytes);
    let k = Key::from(raw_key);
    let boxed = DryocSecretBox::from_bytes(data.get(24..)?).ok()?;
    boxed.decrypt_to_vec(&nonce, &k).ok()
}

/// 加密锁定数据: [nonce:24][ciphertext]
fn encrypt_lockout_data(plaintext: &[u8]) -> Option<Vec<u8>> {
    let raw_key = lockout_encryption_key()?;
    Some(sealed_box::seal(&raw_key, plaintext))
}

/// 解密锁定数据
fn decrypt_lockout_data(data: &[u8]) -> Option<Vec<u8>> {
    let raw_key = lockout_encryption_key()?;
    sealed_box::open(&raw_key, data).ok()
}

/// Argon2id 派生 32 字节密钥
fn derive_argon2_key(password: &str, salt: &[u8; 16]) -> Result<[u8; 32], PqcError> {
    let params = argon2::Params::new(ARGON2_MEM, ARGON2_OPS, ARGON2_PARALLEL, Some(32))
        .map_err(|_e| PqcError::Crypto("Argon2 参数错误".into()))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let mut output = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *output)
        .map_err(|_e| PqcError::Crypto("Argon2 密钥派生失败".into()))?;
    Ok(*output)
}

/// 生成设备绑定密钥
///
/// 基于 `machine_uid` + hostname + OS 派生，同一机器同一用户总是得到相同密钥。
/// 与 relay.rs 的 `machine_bind_key` 共享相同逻辑模式。
pub fn derive_device_key() -> [u8; 32] {
    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_default();
    let machine_id = machine_uid::get().unwrap_or_default();
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(b"nyarl-device-lock-v1");
    hasher.update(host.as_bytes());
    hasher.update(machine_id.as_bytes());
    hasher.update(std::env::consts::OS.as_bytes());
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.get(..32).expect("hash always 32"));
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
    crate::auth::tpm::tpm_seal(seed)
        .map_err(|_e| PqcError::Crypto("TPM 密封失败".into()))
}

/// 用 TPM 解封身份种子
///
/// # Errors
///
/// 加密或数据解析失败时返回 `PqcError`。
pub fn tpm_unseal_seed(sealed: &[u8]) -> Result<[u8; 32], PqcError> {
    crate::auth::tpm::tpm_unseal(sealed)
        .map_err(|_e| PqcError::Crypto("TPM 解封失败".into()))
}


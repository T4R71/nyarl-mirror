//! 统一密钥派生工具
//!
//! 封装项目中频繁出现的 HKDF-SHA256 派生模式。

use crate::error::PqcError;
use blake2::Digest as _;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// MLS 房间消息级密钥派生标签
pub const ROOM_MSG_INFO_LABEL: &[u8] = b"nyarl-room-msg-v1";
/// MLS 房间 PQ 棘轮派生标签
pub const ROOM_RATCHET_INFO_LABEL: &[u8] = b"nyarl-room-ratchet-v1";

const DATA_KEY_INFO_LABEL: &[u8] = b"nyarl-data-key-v3";
const LOGIN_VERIFIER_INFO_LABEL: &[u8] = b"nyarl-login-verifier-v3";
const LOGIN_PASSPHRASE_FACTOR_INFO_LABEL: &[u8] = b"nyarl-login-passphrase-factor-v1";
const LOGIN_DEVICE_BOUND_SEED_INFO_LABEL: &[u8] = b"nyarl-login-device-bound-seed-v1";
const ROOM_TRANSPORT_POLICY_INFO_LABEL: &[u8] = b"nyarl-room-transport-policy-v1";
/// 房间历史消息密钥派生标签（v4：派生源是房间的 `PqRoomKey`）
pub const HISTORY_KEY_INFO_LABEL: &[u8] = b"nyarl-history-v4";
/// 房间历史条目 MAC 密钥派生标签
pub const HISTORY_MAC_INFO_LABEL: &[u8] = b"nyarl-history-v4-mac";
const LEGACY_CONFIG_KEY_INFO_PREFIX: &[u8] = b"nyarl-config-v4:";
const CONFIG_STORAGE_KEY_INFO_PREFIX: &[u8] = b"nyarl-config-storage-key-v1:";

pub(crate) type LoginSubkeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// HKDF-SHA256 扩展：从主密钥派生长度为 `key_len` 的派生密钥
///
/// `info` 用作上下文分离，防止不同用途的密钥产生关联
///
/// # Errors
///
/// 当 HKDF 扩展失败时返回 `PqcError`。
pub fn hkdf_expand(
    master: &[u8],
    info: &[u8],
    key_len: usize,
) -> Result<Zeroizing<Vec<u8>>, PqcError> {
    let hkdf = Hkdf::<Sha256>::new(None, master);
    let mut okm = Zeroizing::new(vec![0u8; key_len]);
    hkdf.expand(info, &mut okm)
        .map_err(|_e| PqcError::Crypto("HKDF expand 失败".into()))?;
    Ok(okm)
}

/// HKDF-SHA256 扩展为固定 32 字节密钥
///
/// # Errors
///
/// 当 HKDF 扩展失败时返回 `PqcError`。
pub fn hkdf_expand_32(master: &[u8], info: &[u8]) -> Result<[u8; 32], PqcError> {
    let okm = hkdf_expand(master, info, 32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm);
    Ok(key)
}

/// HKDF-SHA256 扩展，写入预分配缓冲区（用于 `Zeroizing` 或其他预分配容器）
///
/// # Errors
///
/// 当 HKDF 扩展失败时返回 `PqcError`。
pub fn hkdf_expand_into(master: &[u8], info: &[u8], output: &mut [u8]) -> Result<(), PqcError> {
    let hkdf = Hkdf::<Sha256>::new(None, master);
    hkdf.expand(info, output)
        .map_err(|_e| PqcError::Crypto("HKDF expand 失败".into()))?;
    Ok(())
}

/// 为 MLS 房间消息派生 32 字节消息密钥
///
/// info = epoch_id || counter_le || `ROOM_MSG_INFO_LABEL`
///
/// # Errors
///
/// 当 HKDF 扩展失败时返回 `PqcError`。
pub fn derive_room_message_key(
    room_key: &[u8],
    epoch_id: &[u8],
    counter: u32,
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let cap = epoch_id
        .len()
        .saturating_add(4)
        .saturating_add(ROOM_MSG_INFO_LABEL.len());
    let mut info = Vec::with_capacity(cap);
    info.extend_from_slice(epoch_id);
    info.extend_from_slice(&counter.to_le_bytes());
    info.extend_from_slice(ROOM_MSG_INFO_LABEL);

    let mut key = Zeroizing::new([0u8; 32]);
    hkdf_expand_into(room_key, &info, &mut *key)?;
    Ok(key)
}

/// 推进 MLS 房间 PQ 棘轮密钥
///
/// # Errors
///
/// 当 HKDF 扩展失败时返回 `PqcError`。
pub fn derive_room_ratchet_key(room_key: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut next_key = Zeroizing::new([0u8; 32]);
    hkdf_expand_into(room_key, ROOM_RATCHET_INFO_LABEL, &mut *next_key)?;
    Ok(next_key)
}

/// HKDF-SHA256 带盐扩展，写入预分配缓冲区
///
/// # Errors
///
/// 当 HKDF 扩展失败时返回 `PqcError`。
pub fn hkdf_expand_salted_into(
    master: &[u8],
    salt: &[u8],
    info: &[u8],
    output: &mut [u8],
) -> Result<(), PqcError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), master);
    hkdf.expand(info, output)
        .map_err(|_e| PqcError::Crypto("HKDF expand 失败".into()))?;
    Ok(())
}

/// Derive the local data key from an identity seed.
///
/// # Errors
///
/// Returns an error when HKDF expansion fails.
pub fn derive_data_key(identity_seed: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut data_key = Zeroizing::new([0u8; 32]);
    hkdf_expand_into(identity_seed, DATA_KEY_INFO_LABEL, data_key.as_mut())?;
    Ok(data_key)
}

fn config_key_info(prefix: &[u8], hostname: &[u8]) -> Result<Vec<u8>, PqcError> {
    if hostname.is_empty() {
        return Err(PqcError::Crypto(
            "configuration key hostname is empty".into(),
        ));
    }
    let capacity = prefix
        .len()
        .checked_add(hostname.len())
        .ok_or_else(|| PqcError::Crypto("configuration key context is too large".into()))?;
    let mut info = Vec::with_capacity(capacity);
    info.extend_from_slice(prefix);
    info.extend_from_slice(hostname);
    Ok(info)
}

/// Derive the key used by the legacy fail-open configuration API.
///
/// This helper preserves the existing on-disk key derivation until all callers
/// move atomically to the strict configuration API.
///
/// # Errors
///
/// Returns an error when the hostname context is invalid or HKDF fails.
pub(crate) fn derive_legacy_config_key(
    data_key: &[u8; 32],
    hostname: &[u8],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let info = config_key_info(LEGACY_CONFIG_KEY_INFO_PREFIX, hostname)?;
    let mut config_key = Zeroizing::new([0u8; 32]);
    hkdf_expand_into(data_key, &info, config_key.as_mut())?;
    Ok(config_key)
}

/// Derive the authenticated key for the strict configuration record.
///
/// A fresh per-record salt prevents two persisted versions of the same
/// configuration from sharing an encryption key. The hostname remains part of
/// the established machine-binding context.
///
/// # Errors
///
/// Returns an error when the hostname context is invalid or HKDF fails.
pub(crate) fn derive_config_storage_key(
    data_key: &[u8; 32],
    salt: &[u8; 16],
    hostname: &[u8],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let info = config_key_info(CONFIG_STORAGE_KEY_INFO_PREFIX, hostname)?;
    let mut config_key = Zeroizing::new([0u8; 32]);
    hkdf_expand_salted_into(data_key, salt, &info, config_key.as_mut())?;
    Ok(config_key)
}

/// Split the Argon2id login output into an authentication verifier and a
/// passphrase factor used only for device-bound seed wrapping.
///
/// # Errors
///
/// Returns an error when HKDF expansion fails.
pub(crate) fn derive_login_subkeys(base_key: &[u8; 32]) -> Result<LoginSubkeys, PqcError> {
    let mut verifier = Zeroizing::new([0u8; 32]);
    let mut passphrase_factor = Zeroizing::new([0u8; 32]);
    hkdf_expand_into(base_key, LOGIN_VERIFIER_INFO_LABEL, verifier.as_mut())?;
    hkdf_expand_into(
        base_key,
        LOGIN_PASSPHRASE_FACTOR_INFO_LABEL,
        passphrase_factor.as_mut(),
    )?;
    Ok((verifier, passphrase_factor))
}

/// Combine the application passphrase factor with a TPM-protected random
/// device secret. Neither factor alone can derive the identity-seed wrap key.
///
/// # Errors
///
/// Returns an error when HKDF expansion fails.
pub(crate) fn derive_device_bound_login_seed_key(
    passphrase_factor: &[u8; 32],
    device_secret: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut seed_wrap_key = Zeroizing::new([0u8; 32]);
    hkdf_expand_salted_into(
        passphrase_factor,
        device_secret,
        LOGIN_DEVICE_BOUND_SEED_INFO_LABEL,
        seed_wrap_key.as_mut(),
    )?;
    Ok(seed_wrap_key)
}

/// Derive the authenticated-storage key for one room's transport policy.
///
/// The room identifier is part of the HKDF context so a policy record cannot
/// be copied between rooms without authentication failing.
///
/// # Errors
///
/// Returns an error when HKDF expansion fails.
pub(crate) fn derive_room_transport_policy_key(
    data_key: &[u8; 32],
    room_id: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut info = Vec::with_capacity(
        ROOM_TRANSPORT_POLICY_INFO_LABEL
            .len()
            .saturating_add(room_id.len()),
    );
    info.extend_from_slice(ROOM_TRANSPORT_POLICY_INFO_LABEL);
    info.extend_from_slice(room_id);

    let mut policy_key = Zeroizing::new([0u8; 32]);
    hkdf_expand_into(data_key, &info, policy_key.as_mut())?;
    Ok(policy_key)
}

/// 派生某房间某代次的 32 字节历史消息密钥
///
/// info = `HISTORY_KEY_INFO_LABEL` || room_id || generation_le
///
/// 派生源是该房间自己的 `PqRoomKey`，与全局 `data_key` 无关：拿不到房间密钥
/// 就推不出该房间的历史密钥。代次进 info，轮换后的新密钥与旧代次互不可推。
///
/// # Errors
///
/// 当 HKDF 扩展失败时返回 `PqcError`。
pub fn derive_history_key(
    room_key: &[u8; 32],
    room_id: &[u8; 32],
    generation: u32,
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut info = Vec::with_capacity(
        HISTORY_KEY_INFO_LABEL
            .len()
            .saturating_add(room_id.len())
            .saturating_add(4),
    );
    info.extend_from_slice(HISTORY_KEY_INFO_LABEL);
    info.extend_from_slice(room_id);
    info.extend_from_slice(&generation.to_le_bytes());

    let mut history_key = Zeroizing::new([0u8; 32]);
    hkdf_expand_into(room_key, &info, history_key.as_mut())?;
    Ok(history_key)
}

/// 从历史消息密钥派生该代次的条目 MAC 密钥
///
/// 历史条目的 AEAD（`dryoc` 的 XChaCha20-Poly1305 封装）没有 AAD 参数，按仓库
/// 既有传输层做法改为 encrypt-then-MAC：MAC 密钥与加密密钥同源但域分离。
///
/// # Errors
///
/// 当 HKDF 扩展失败时返回 `PqcError`。
pub fn derive_history_mac_key(history_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hkdf_expand_into(history_key, HISTORY_MAC_INFO_LABEL, mac_key.as_mut())?;
    Ok(mac_key)
}

/// 派生传输层加密密钥：`BLAKE2b(shared_secret || "nyarl-transport-v1")`
///
/// 用于 TCP/Tor 传输层的 XChaCha20-Poly1305 加密
///
/// # Panics
///
/// 当 `BLAKE2b` 输出不足 32 字节时崩溃（理论上不会发生）。
pub fn derive_transport_key(shared_secret: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(shared_secret);
    hasher.update(b"nyarl-transport-v1");
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.get(..32).unwrap_or(&[0u8; 32]));
    key
}

/// 计算 `peer_id`: `BLAKE2b512(identity_pk)`[..32]
///
/// 与 `crypto::identity::Identity::peer_id()` 一致
///
/// # Panics
///
/// 当 `BLAKE2b` 输出不足 32 字节时崩溃（理论上不会发生）。
pub fn peer_id_from_pk(pk: &[u8; 32]) -> [u8; 32] {
    let hash = blake2::Blake2b512::digest(pk);
    let mut pid = [0u8; 32];
    pid.copy_from_slice(hash.get(..32).unwrap_or(&[0u8; 32]));
    pid
}

/// 派生的一对密钥：`root_key` 和 `chain_key`
pub(crate) type RootAndChainKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// 从合并共享密钥派生 `root_key` 和 `chain_key（握手专用`）
///
/// HKDF-SHA256(combined) → 两个独立 32 字节密钥
///
/// # Errors
///
/// 当 HKDF 派生失败时返回 `PqcError`。
pub fn derive_root_and_chain_keys(combined: &[u8]) -> Result<RootAndChainKeys, PqcError> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hkdf = Hkdf::<Sha256>::new(None, combined);
    let mut root_key = Zeroizing::new([0u8; 32]);
    let mut chain_key = Zeroizing::new([0u8; 32]);
    hkdf.expand(b"nyarl-chat-root-key-v1", &mut *root_key)
        .map_err(|_e| PqcError::Crypto("HKDF root key 派生失败".into()))?;
    hkdf.expand(b"nyarl-chat-chain-key-v1", &mut *chain_key)
        .map_err(|_e| PqcError::Crypto("HKDF chain key 派生失败".into()))?;
    Ok((root_key, chain_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hkdf_expand_deterministic() {
        let master = [0xAEu8; 32];
        let info = b"test-info-v1";
        let k1 = hkdf_expand_32(&master, info).unwrap();
        let k2 = hkdf_expand_32(&master, info).unwrap();
        assert_eq!(k1, k2, "HKDF 同输入应产生相同输出");
    }

    #[test]
    fn test_hkdf_domain_separation() {
        let master = [0xBEu8; 32];
        let k_a = hkdf_expand_32(&master, b"domain-a").unwrap();
        let k_b = hkdf_expand_32(&master, b"domain-b").unwrap();
        assert_ne!(k_a, k_b, "不同 info 应产生不同密钥");
    }

    #[test]
    fn login_seed_key_requires_both_factors() {
        let passphrase_factor = [0x31; 32];
        let device_secret = [0x72; 32];
        let key = derive_device_bound_login_seed_key(&passphrase_factor, &device_secret).unwrap();
        let changed_passphrase =
            derive_device_bound_login_seed_key(&[0x32; 32], &device_secret).unwrap();
        let changed_device =
            derive_device_bound_login_seed_key(&passphrase_factor, &[0x73; 32]).unwrap();

        assert_ne!(*key, *changed_passphrase);
        assert_ne!(*key, *changed_device);
    }

    #[test]
    fn room_transport_policy_key_is_room_scoped() {
        let data_key = [0x91; 32];
        let room_a = [0xA1; 32];
        let room_b = [0xB2; 32];

        let key_a = derive_room_transport_policy_key(&data_key, &room_a).unwrap();
        let key_b = derive_room_transport_policy_key(&data_key, &room_b).unwrap();

        assert_ne!(*key_a, *key_b);
    }

    #[test]
    fn config_storage_key_is_salt_and_host_scoped() {
        let data_key = [0x45; 32];
        let salt_a = [0x11; 16];
        let salt_b = [0x22; 16];

        let key_a = derive_config_storage_key(&data_key, &salt_a, b"host-a").unwrap();
        let key_b = derive_config_storage_key(&data_key, &salt_b, b"host-a").unwrap();
        let key_c = derive_config_storage_key(&data_key, &salt_a, b"host-b").unwrap();

        assert_ne!(*key_a, *key_b);
        assert_ne!(*key_a, *key_c);
        assert!(derive_config_storage_key(&data_key, &salt_a, b"").is_err());
    }

    #[test]
    fn legacy_config_key_remains_deterministic_and_host_scoped() {
        let data_key = [0x56; 32];
        let key_a = derive_legacy_config_key(&data_key, b"host-a").unwrap();
        let key_b = derive_legacy_config_key(&data_key, b"host-a").unwrap();
        let key_c = derive_legacy_config_key(&data_key, b"host-b").unwrap();

        assert_eq!(*key_a, *key_b);
        assert_ne!(*key_a, *key_c);
    }

    #[test]
    fn history_key_is_room_and_generation_scoped() {
        let room_key_a = [0x11u8; 32];
        let room_key_b = [0x12u8; 32];
        let room_a = [0xA1u8; 32];
        let room_b = [0xB2u8; 32];

        let key_a0 = derive_history_key(&room_key_a, &room_a, 0).unwrap();
        let key_a1 = derive_history_key(&room_key_a, &room_a, 1).unwrap();
        let key_b0 = derive_history_key(&room_key_b, &room_a, 0).unwrap();
        let key_a0_other_room = derive_history_key(&room_key_a, &room_b, 0).unwrap();

        assert_ne!(*key_a0, *key_a1, "同一房间不同代次必须不同密钥");
        assert_ne!(*key_a0, *key_b0, "不同房间密钥必须推出不同历史密钥");
        assert_ne!(*key_a0, *key_a0_other_room, "房间号必须进派生上下文");

        let mac_a = derive_history_mac_key(&key_a0).unwrap();
        let mac_b = derive_history_mac_key(&key_a1).unwrap();
        assert_ne!(*mac_a, *key_a0, "MAC 密钥必须与加密密钥域分离");
        assert_ne!(*mac_a, *mac_b);
    }

    #[test]
    fn test_transport_key_consistency() {
        let ss = [0xCEu8; 32];
        let k1 = derive_transport_key(&ss);
        let k2 = derive_transport_key(&ss);
        assert_eq!(k1, k2);
    }

    #[test]
    fn test_peer_id_deterministic() {
        let pk = [0xDEu8; 32];
        let pid1 = peer_id_from_pk(&pk);
        let pid2 = peer_id_from_pk(&pk);
        assert_eq!(pid1, pid2);
    }
}

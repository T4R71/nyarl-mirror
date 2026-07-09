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
    let cap = epoch_id.len().saturating_add(4).saturating_add(ROOM_MSG_INFO_LABEL.len());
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

/// `派生传输层加密密钥：BLAKE2b(shared_secret` || "nyarl-transport-v1")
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

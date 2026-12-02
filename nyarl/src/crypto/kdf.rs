//! 统一密钥派生工具
//!
//! 封装项目中频繁出现的 HKDF-SHA256 派生模式。

mod room;
pub use room::*;

use crate::error::PqcError;
use blake2::Digest as _;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

const DATA_KEY_INFO_LABEL: &[u8] = b"nyarl-data-key-v3";
/// 房间历史消息密钥派生标签（v4：派生源是房间的 `PqRoomKey`）
pub const HISTORY_KEY_INFO_LABEL: &[u8] = b"nyarl-history-v4";
/// 房间历史条目 MAC 密钥派生标签
pub const HISTORY_MAC_INFO_LABEL: &[u8] = b"nyarl-history-v4-mac";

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

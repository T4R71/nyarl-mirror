//! 桌面与移动端（安卓 / iOS）共用的群聊密钥派生和设备标识。

use crate::error::PqcError;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use blake2::Digest as _;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// MLS 房间消息级密钥派生标签
pub const ROOM_MSG_INFO_LABEL: &[u8] = b"nyarl-room-msg-v1";
/// MLS 房间 PQ 棘轮派生标签
pub const ROOM_RATCHET_INFO_LABEL: &[u8] = b"nyarl-room-ratchet-v1";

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

/// 计算 `peer_id`: `BLAKE2b512(identity_pk)`[..32]
///
/// 与 `crypto::identity::Identity::peer_id()` 一致
///
/// # Panics
///
/// 当 `BLAKE2b` 输出不足 32 字节时崩溃（理论上不会发生）。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn peer_id_from_pk(pk: &[u8; 32]) -> [u8; 32] {
    let hash = blake2::Blake2b512::digest(pk);
    let mut pid = [0u8; 32];
    pid.copy_from_slice(hash.get(..32).unwrap_or(&[0u8; 32]));
    pid
}

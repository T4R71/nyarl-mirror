//! 统一加密封装：将 DryocSecretBox（XSalsa20-Poly1305）打包为 `[nonce:24][ciphertext]`
//!
//! 使用方法（随机 Nonce）：
//! ```ignore
//! let ct = seal(&key, b"plaintext");
//! let pt = open(&key, &ct).unwrap();
//! ```
//!
//! 使用方法（确定性 Nonce — 仅棘轮使用）：
//! ```ignore
//! let ct = seal_with_nonce(&key, &nonce, b"plaintext");
//! let pt = open_with_nonce(&key, &nonce_bytes, &ct[24..]).unwrap();
//! ```

use crate::error::PqcError;
use dryoc::dryocsecretbox::{DryocSecretBox, Key, Nonce};
use dryoc::types::NewByteArray as _;

/// 加密并打包为 `[nonce:24][ciphertext]`
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    seal_with_nonce(key, &Nonce::generate(), plaintext)
}

/// 使用指定 Nonce 加密（供棘轮等确定性 Nonce 场景使用）
///
/// ⚠️ 调用方必须保证 Nonce 唯一性，不可复用！
pub fn seal_with_nonce(key: &[u8; 32], nonce: &Nonce, plaintext: &[u8]) -> Vec<u8> {
    let k = Key::from(*key);
    // dryoc allocates the detached output at exactly plaintext.len(). Every
    // valid Rust byte slice fits the XSalsa20 message limit.
    const { assert!(dryoc::constants::CRYPTO_SECRETBOX_MESSAGEBYTES_MAX >= isize::MAX as usize) };
    let boxed = DryocSecretBox::encrypt_to_vecbox(plaintext, nonce, &k)
        .expect("exact-size secretbox allocation and valid Rust slice");
    let ct = boxed.to_vec();
    let mut out = Vec::with_capacity(24_usize.saturating_add(ct.len()));
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&ct);
    out
}

/// 使用指定 Nonce 解密（供棘轮等确定性 Nonce 场景使用）
///
/// # Errors
///
/// 密封数据太短或解密失败时返回 `PqcError::Crypto`。
pub fn open_with_nonce(
    key: &[u8; 32],
    nonce_bytes: &[u8; 24],
    ct: &[u8],
) -> Result<Vec<u8>, PqcError> {
    let nonce = Nonce::from(*nonce_bytes);
    let k = Key::from(*key);
    let boxed = DryocSecretBox::from_bytes(ct)?;
    boxed
        .decrypt_to_vec(&nonce, &k)
        .map_err(|_e| PqcError::Crypto("解密失败".into()))
}

/// 从 `[nonce:24][ciphertext]` 解密
///
/// # 错误
///
/// 密封数据太短或解密失败时返回 `PqcError::Crypto`。
pub fn open(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, PqcError> {
    if data.len() < 24 {
        return Err(PqcError::Crypto("密封数据太短".into()));
    }
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(
        data.get(..24)
            .ok_or_else(|| PqcError::Crypto("密封数据太短".into()))?,
    );
    let nonce = Nonce::from(nonce_bytes);
    let k = Key::from(*key);
    let boxed = DryocSecretBox::from_bytes(
        data.get(24..)
            .ok_or_else(|| PqcError::Crypto("密封数据太短".into()))?,
    )?;
    boxed
        .decrypt_to_vec(&nonce, &k)
        .map_err(|e| PqcError::Crypto(format!("解密失败: {e:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seal_open_roundtrip() {
        let key = [0xAAu8; 32];
        let plain = b"nyarl sealed box test";
        let ct = seal(&key, plain);
        let decrypted = open(&key, &ct).unwrap();
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn test_seal_open_empty() {
        let key = [0xBBu8; 32];
        let ct = seal(&key, b"");
        let decrypted = open(&key, &ct).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn test_open_corrupted() {
        let key = [0xCCu8; 32];
        let ct = seal(&key, b"secret");
        let mut corrupted = ct.clone();
        if let Some(b) = corrupted.get_mut(30) {
            *b ^= 0x01;
        }
        assert!(open(&key, &corrupted).is_err());
    }

    #[test]
    fn test_open_too_short() {
        let key = [0xDDu8; 32];
        assert!(open(&key, &[0u8; 10]).is_err());
    }
}

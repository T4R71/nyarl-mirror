//! 统一加密封装：将 DryocSecretBox（XChaCha20-Poly1305）打包为 `[nonce:24][ciphertext]`
//!
//! 使用方法：
//! ```ignore
//! let ct = seal(&key, b"plaintext");
//! let pt = open(&key, &ct).unwrap();
//! ```

use crate::error::PqcError;
use dryoc::dryocbox::NewByteArray as _;
use dryoc::dryocsecretbox::{DryocSecretBox, Key, Nonce};

/// 加密并打包为 `[nonce:24][ciphertext]`
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let k = Key::from(*key);
    let nonce = Nonce::generate();
    let boxed = DryocSecretBox::encrypt_to_vecbox(plaintext, &nonce, &k);
    let ct = boxed.to_vec();
    let mut out = Vec::with_capacity(24usize.saturating_add(ct.len()));
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&ct);
    out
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
    nonce_bytes.copy_from_slice(data.get(..24).ok_or_else(|| PqcError::Crypto("密封数据太短".into()))?);
    let nonce = Nonce::from(nonce_bytes);
    let k = Key::from(*key);
    let boxed = DryocSecretBox::from_bytes(data.get(24..).ok_or_else(|| PqcError::Crypto("密封数据太短".into()))?)?;
    boxed
        .decrypt_to_vec(&nonce, &k)
        .map_err(|e| PqcError::Crypto(format!("解密失败: {e:?}")))
}
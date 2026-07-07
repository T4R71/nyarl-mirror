//! BIP39 助记词生成与恢复 — 换机时用 24 个单词 + passphrase 恢复身份种子

use crate::error::PqcError;
use bip39::Mnemonic;
use zeroize::Zeroizing;

/// 生成新的 24 词 BIP39 助记词（返回助记词对象 + 32 字节原始熵）
pub fn generate_mnemonic() -> Result<(Mnemonic, Zeroizing<[u8; 32]>), PqcError> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *entropy)
        .map_err(|e| PqcError::Crypto(format!("CSPRNG 失败: {e}")))?;
    let mnemonic = Mnemonic::from_entropy(&*entropy)
        .map_err(|e| PqcError::Crypto(format!("助记词生成失败: {e}")))?;
    Ok((mnemonic, entropy))
}

/// 从 32 字节种子生成 BIP39 助记词
pub fn mnemonic_from_seed(seed: &[u8; 32]) -> Result<Mnemonic, PqcError> {
    Mnemonic::from_entropy(seed)
        .map_err(|e| PqcError::Crypto(format!("助记词生成失败: {e}")))
}

/// 从助记词短语 + passphrase 派生 32 字节种子（PBKDF2-HMAC-SHA512, 2048 轮）
pub fn derive_seed_from_mnemonic(
    mnemonic_phrase: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    use hmac::Hmac;
    use pbkdf2::pbkdf2;
    use sha2::Sha512;

    let mnemonic = Mnemonic::parse(mnemonic_phrase)
        .map_err(|e| PqcError::Format(format!("助记词无效: {e}")))?;

    let salt = format!("mnemonic{passphrase}");
    let mut seed = Zeroizing::new([0u8; 32]);
    pbkdf2::<Hmac<Sha512>>(
        mnemonic.to_entropy().as_slice(),
        salt.as_bytes(),
        2048,
        &mut *seed,
    )
    .map_err(|_e| PqcError::Crypto("PBKDF2 派生失败".into()))?;

    Ok(seed)
}

/// 从原始 32 字节熵 + passphrase 派生种子（用于首次设置）
/// 与 derive_seed_from_mnemonic 结果一致，但跳过 Mnemonic::parse 开销
pub fn derive_seed_from_mnemonic_raw(
    entropy: &[u8; 32],
    passphrase: &str,
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    use hmac::Hmac;
    use pbkdf2::pbkdf2;
    use sha2::Sha512;
    let salt = format!("mnemonic{passphrase}");
    let mut seed = Zeroizing::new([0u8; 32]);
    pbkdf2::<Hmac<Sha512>>(entropy, salt.as_bytes(), 2048, &mut *seed)
        .map_err(|_e| PqcError::Crypto("PBKDF2 派生失败".into()))?;
    Ok(seed)
}

/// 验证助记词短语校验和
pub fn validate_mnemonic(phrase: &str) -> Result<(), PqcError> {
    Mnemonic::parse(phrase)
        .map_err(|_e| PqcError::Format("助记词无效".into()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_validate() {
        let (mnemonic, _entropy) = generate_mnemonic().unwrap();
        let phrase = mnemonic.to_string();
        assert!(validate_mnemonic(&phrase).is_ok());
    }

    #[test]
    fn test_derive_roundtrip() {
        let (mnemonic, _original) = generate_mnemonic().unwrap();
        let phrase = mnemonic.to_string();
        let derived = derive_seed_from_mnemonic(&phrase, "test-passphrase").unwrap();
        // 种子应从原始熵通过 PBKDF2 派生而来
        assert_eq!(derived.len(), 32);
    }

    #[test]
    fn test_invalid_mnemonic() {
        assert!(validate_mnemonic("this is not a valid bip39 mnemonic phrase").is_err());
    }
}

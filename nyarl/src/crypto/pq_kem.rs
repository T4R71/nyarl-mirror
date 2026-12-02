//! PQ KEM 统一封装 — ML-KEM-1024
//!
//! 封装 `try_into` 转换、错误处理等重复代码。
//! 所有 ML-KEM-1024 操作统一经过此模块。

use crate::error::PqcError;
use ml_kem::{Decapsulate as _, Encapsulate as _, Kem as _, KeyExport as _, MlKem1024};
use zeroize::Zeroizing;

/// ML-KEM-1024 解封装密钥种子长度（`DecapsulationKey::from_seed` 的输入长度）
pub const PQ_DK_SEED_LEN: usize = 64;

/// ML-KEM-1024 封装密钥（公钥）编码长度
pub const PQ_PK_LEN: usize = 1568;

/// 生成 ML-KEM-1024 密钥对
/// 返回 (`private_key`, `public_key`)
///
/// # Errors
///
/// 当 ML-KEM-1024 密钥对生成失败时返回 `PqcError`。
pub fn pq_generate_keypair() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PqcError> {
    let (dk, ek) = MlKem1024::generate_keypair();
    let encoded_seed = Zeroizing::new(dk.to_bytes());
    let sk = Zeroizing::new(encoded_seed.as_slice().to_vec());
    let pk = ek.to_bytes().as_slice().to_vec();
    Ok((sk, pk))
}

/// 用对端公钥封装共享密钥
/// 返回 (ciphertext, `shared_secret_32bytes`)
///
/// # Errors
///
/// 当公钥无效或封装失败时返回 `PqcError`。
pub fn pq_encapsulate(peer_pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), PqcError> {
    let ek_ref: &ml_kem::kem::Key<ml_kem::EncapsulationKey<MlKem1024>> = peer_pk
        .try_into()
        .map_err(|_e| PqcError::Crypto("无效的 ML-KEM 公钥".into()))?;
    let ek = ml_kem::EncapsulationKey::<MlKem1024>::new(ek_ref)
        .map_err(|_e| PqcError::Crypto("ML-KEM 公钥初始化失败".into()))?;
    let (ct, ss) = ek.encapsulate();
    let ss = Zeroizing::new(ss);
    let mut shared = Zeroizing::new([0u8; 32]);
    shared.copy_from_slice(ss.as_slice());
    Ok((ct.as_slice().to_vec(), shared))
}

/// 从 64 字节解封装密钥种子导出公钥
///
/// 会话 KEM 只保存种子（`Zeroizing<[u8; 64]>`），公钥按需重算，不在内存里多留一份私钥材料。
///
/// # Errors
///
/// 种子长度或取值不可用时返回 `PqcError`。
pub fn pq_public_from_seed(seed: &[u8]) -> Result<Vec<u8>, PqcError> {
    if seed.len() != PQ_DK_SEED_LEN {
        return Err(PqcError::Crypto("无效的 ML-KEM 私钥种子长度".into()));
    }
    let seed: ml_kem::Seed = seed
        .try_into()
        .map_err(|_e| PqcError::Crypto("无效的 ML-KEM 私钥种子".into()))?;
    let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(seed);
    Ok(dk.encapsulation_key().to_bytes().as_slice().to_vec())
}

/// 校验对端公钥编码（长度 + 结构）是否可用于封装
///
/// # Errors
///
/// 公钥长度或结构不合法时返回 `PqcError`。
pub fn pq_validate_public_key(public_key: &[u8]) -> Result<(), PqcError> {
    if public_key.len() != PQ_PK_LEN {
        return Err(PqcError::Crypto(format!(
            "ML-KEM 公钥长度不符（收到 {}，期望 {PQ_PK_LEN}）",
            public_key.len()
        )));
    }
    let ek_ref: &ml_kem::kem::Key<ml_kem::EncapsulationKey<MlKem1024>> = public_key
        .try_into()
        .map_err(|_e| PqcError::Crypto("无效的 ML-KEM 公钥".into()))?;
    ml_kem::EncapsulationKey::<MlKem1024>::new(ek_ref)
        .map(|_ek| ())
        .map_err(|_e| PqcError::Crypto("ML-KEM 公钥初始化失败".into()))
}

/// 用己方私钥解封装密文
///
/// # Errors
///
/// 当私钥或密文无效时返回 `PqcError`。
pub fn pq_decapsulate(our_sk: &[u8], ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(
        our_sk
            .try_into()
            .map_err(|_e| PqcError::Crypto("无效的 ML-KEM 私钥".into()))?,
    );
    let ct_arr: ml_kem::kem::Ciphertext<MlKem1024> = ct
        .try_into()
        .map_err(|_e| PqcError::Crypto("无效的 ML-KEM 密文".into()))?;
    let ss = Zeroizing::new(dk.decapsulate(&ct_arr));
    let mut shared = Zeroizing::new([0u8; 32]);
    shared.copy_from_slice(ss.as_slice());
    Ok(shared)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pq_kem_roundtrip() {
        let (sk, pk) = pq_generate_keypair().unwrap();
        let (ct, ss_encap) = pq_encapsulate(&pk).unwrap();
        let ss_decap = pq_decapsulate(&sk, &ct).unwrap();
        assert_eq!(
            *ss_encap, *ss_decap,
            "KEM encapsulate/decap 应产生相同共享密钥"
        );
    }

    #[test]
    fn test_pq_public_from_seed_matches_generated_keypair() {
        let (seed, pk) = pq_generate_keypair().unwrap();
        let derived = pq_public_from_seed(&seed).unwrap();
        assert_eq!(derived, pk, "同一种子导出的公钥必须与生成时一致");
        pq_validate_public_key(&derived).unwrap();
        assert_eq!(derived.len(), PQ_PK_LEN);
        assert_eq!(seed.len(), PQ_DK_SEED_LEN);
    }

    /// ML-KEM 解封装对错误私钥是隐式拒绝（返回伪随机 ss，不报错），
    /// 所以「旧私钥已销毁」只能用 ss 不等来判定。
    #[test]
    fn test_pq_decapsulate_with_destroyed_seed_yields_different_ss() {
        let (seed, pk) = pq_generate_keypair().unwrap();
        let (ct, ss_encap) = pq_encapsulate(&pk).unwrap();
        let ss_live = pq_decapsulate(&seed, &ct).unwrap();
        assert_eq!(*ss_live, *ss_encap);
        let destroyed = vec![0u8; PQ_DK_SEED_LEN];
        let ss_destroyed = pq_decapsulate(&destroyed, &ct).unwrap();
        assert_ne!(
            *ss_destroyed, *ss_live,
            "已销毁的私钥不得再解出同一 ss（隐式拒绝，不会报错）"
        );
    }

    #[test]
    fn test_pq_invalid_public_key() {
        let bad_pk = vec![0u8; 10]; // ML-KEM-1024 公钥约 1568 字节
        assert!(pq_encapsulate(&bad_pk).is_err());
    }

    #[test]
    fn test_pq_invalid_private_key() {
        let (_sk, pk) = pq_generate_keypair().unwrap();
        let (ct, _ss) = pq_encapsulate(&pk).unwrap();
        let bad_sk = vec![0u8; 10];
        assert!(pq_decapsulate(&bad_sk, &ct).is_err());
    }
}

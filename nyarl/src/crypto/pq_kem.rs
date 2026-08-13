//! PQ KEM 统一封装 — ML-KEM-1024
//!
//! 封装 `try_into` 转换、错误处理等重复代码。
//! 所有 ML-KEM-1024 操作统一经过此模块。

use crate::error::PqcError;
use ml_kem::{Decapsulate as _, Encapsulate as _, Kem as _, KeyExport as _, MlKem1024};
use zeroize::Zeroizing;

/// 生成 ML-KEM-1024 密钥对
/// 返回 (`private_key`, `public_key`)
///
/// # Errors
///
/// 当 ML-KEM-1024 密钥对生成失败时返回 `PqcError`。
pub fn pq_generate_keypair() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), PqcError> {
    let (dk, ek) = MlKem1024::generate_keypair();
    let sk = Zeroizing::new(dk.to_bytes().as_slice().to_vec());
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
    let mut shared = Zeroizing::new([0u8; 32]);
    shared.copy_from_slice(ss.as_slice());
    Ok((ct.as_slice().to_vec(), shared))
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
    let ss = dk.decapsulate(&ct_arr);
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

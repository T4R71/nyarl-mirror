use crate::error::PqcError;
use blake2::Digest as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use rand::RngCore as _;
use zeroize::{Zeroize as _, Zeroizing};

pub struct Identity {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
}

impl Identity {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        seed.zeroize();
        Self {
            signing_key,
            verifying_key,
        }
    }

    /// 从 32 字节种子恢复身份
    ///
    /// # Errors
    ///
    /// 当种子数据无效时返回 `PqcError`。
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, PqcError> {
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        Ok(Self {
            signing_key,
            verifying_key,
        })
    }

    pub fn to_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// 计算 `peer_id`: 委托到 `kdf::peer_id_from_pk`
    pub fn peer_id(&self) -> [u8; 32] {
        crate::crypto::kdf::peer_id_from_pk(self.verifying_key.as_bytes())
    }

    pub fn peer_id_hex(&self) -> String {
        hex::encode(&self.peer_id()[..16])
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    /// 计算安全码: `BLAKE2b512(pk)[..16]` hex
    ///
    /// # Panics
    ///
    /// 当 `BLAKE2b512` 摘要长度不足 16 字节时 panic（实际上不会发生）。
    pub fn safety_code(pk: &VerifyingKey) -> String {
        let hash = blake2::Blake2b512::digest(pk.as_bytes());
        hex::encode(hash.get(..16).unwrap_or(&[0u8; 16]))
    }
}

/// 生成指定长度的随机字节
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::rng().fill_bytes(&mut buf);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;

    #[test]
    fn test_generate_and_sign() {
        let id = Identity::generate();
        let msg = b"nyarl identity test";
        let sig = id.sign(msg);
        id.verifying_key.verify(msg, &sig).expect("签名应有效");
    }

    #[test]
    fn test_peer_id_deterministic() {
        let id = Identity::generate();
        let pid1 = id.peer_id();
        let pid2 = id.peer_id();
        assert_eq!(pid1, pid2);
    }

    #[test]
    fn test_seed_roundtrip() {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let id1 = Identity::from_seed(&seed).unwrap();
        let id2 = Identity::from_seed(&seed).unwrap();
        assert_eq!(id1.peer_id(), id2.peer_id());
        assert_eq!(id1.to_seed(), id2.to_seed());
    }
}

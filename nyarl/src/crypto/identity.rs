use crate::error::PqcError;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use zeroize::Zeroize as _;
#[cfg(test)]
use zeroize::Zeroizing;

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

    #[cfg(test)]
    fn to_seed(&self) -> Zeroizing<[u8; 32]> {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;
    use rand::RngCore as _;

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

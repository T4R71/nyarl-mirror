//! Per-session ML-DSA identity. MLS authenticates the same device on each message.
use super::{fingerprint, pack, Result};
use ml_dsa::{KeyInit, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::Zeroizing;

pub(super) struct PqSigner(SigningKey<MlDsa65>);

impl PqSigner {
    pub(super) fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new(ml_dsa::Seed::default());
        getrandom::getrandom(&mut seed[..]).map_err(|_| "系统随机源不可用")?;
        Ok(Self(SigningKey::from_seed(&seed)))
    }

    pub(super) fn public_key(&self) -> ml_dsa::EncodedVerifyingKey<MlDsa65> {
        self.0.as_ref().encode()
    }

    pub(super) fn sign(&self, message: &[u8]) -> Result<ml_dsa::EncodedSignature<MlDsa65>> {
        let sig: Signature<MlDsa65> = self.0.try_sign(message).map_err(|_| "签名失败")?;
        Ok(sig.encode())
    }
}

pub(super) fn verify(public: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
    let key = VerifyingKey::<MlDsa65>::new_from_slice(public).map_err(|_| "无效的后量子公钥")?;
    let sig = Signature::<MlDsa65>::try_from(signature).map_err(|_| "无效的后量子签名")?;
    key.verify(message, &sig)
        .map_err(|_| "后量子签名校验失败".into())
}

pub(super) fn device_id(public: &[u8]) -> String {
    hex::encode(fingerprint(&pack(&[b"room5/device/ml-dsa-65", public])))
}

pub(super) fn application(
    owner: &[u8; 32],
    epoch: u64,
    device: &str,
    ciphertext: &[u8],
) -> Vec<u8> {
    pack(&[
        super::APPLICATION,
        owner,
        &epoch.to_be_bytes(),
        device.as_bytes(),
        ciphertext,
    ])
}

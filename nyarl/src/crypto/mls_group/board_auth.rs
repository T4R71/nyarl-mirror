//! 房间级 owner 签名与校验：把 room_auth_signing_seed 变成可验证的 ed25519 身份。

use super::*;

pub(super) fn generate_room_auth_signing_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *seed);
    seed
}

impl MlsGroupState {
    #[must_use]
    pub fn room_auth_public_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.room_auth_signing_seed)
            .verifying_key()
            .to_bytes()
    }

    pub(crate) fn board_epoch(&self) -> Option<u64> {
        self.group.as_ref().map(|group| group.epoch().as_u64())
    }

    pub(crate) fn board_epoch_key(
        &self,
        route_secret: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        let group = self
            .group
            .as_ref()
            .ok_or_else(|| PqcError::Crypto("no active MLS group".into()))?;
        let exported = Zeroizing::new(
            group
                .export_secret(self.backend.crypto(), "nyarl-board-epoch-v1", b"", 32)
                .map_err(|e| PqcError::Crypto(format!("MLS exporter: {e:?}")))?,
        );
        let mut key = Zeroizing::new([0; 32]);
        kdf::hkdf_expand_salted_into(&exported, route_secret, b"nyarl-board-cell-v1", &mut *key)?;
        Ok(key)
    }

    pub(crate) fn sign_board_control(&self, payload: &[u8]) -> Result<[u8; 64], PqcError> {
        use ed25519_dalek::Signer as _;
        if !self.is_creator {
            return Err(PqcError::Crypto("owner approval required".into()));
        }
        Ok(SigningKey::from_bytes(&self.room_auth_signing_seed)
            .sign(payload)
            .to_bytes())
    }

    pub(crate) fn sign_board_query(&self, payload: &[u8]) -> Result<Vec<u8>, PqcError> {
        openmls_traits::signatures::Signer::sign(&self.signer, payload)
            .map_err(|_| PqcError::Crypto("无法签署同步请求".into()))
    }

    pub(crate) fn verify_board_query(
        &self,
        device: &str,
        data: &[u8],
        sig: &[u8],
    ) -> Result<(), PqcError> {
        let index = self.leaf_index_for_peer(device)?;
        let member = self
            .group
            .as_ref()
            .and_then(|g| g.members().find(|m| m.index == index))
            .ok_or_else(|| PqcError::Crypto("未知群成员".into()))?;
        let key = ed25519_dalek::VerifyingKey::try_from(member.signature_key.as_slice())
            .map_err(|_| PqcError::Crypto("无效成员公钥".into()))?;
        let signature = ed25519_dalek::Signature::from_slice(sig)
            .map_err(|_| PqcError::Crypto("无效同步签名".into()))?;
        key.verify_strict(data, &signature)
            .map_err(|_| PqcError::Crypto("同步签名不符".into()))
    }
}

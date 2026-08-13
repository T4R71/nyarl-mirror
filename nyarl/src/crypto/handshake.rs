use crate::crypto::identity::Identity;
use crate::crypto::prekey::{PreKey, PreKeyBundle};
use crate::crypto::ratchet::RatchetRole;
use crate::error::PqcError;
use ed25519_dalek::Verifier as _;

use zeroize::Zeroizing;

pub struct HandshakeResult {
    pub root_key: Zeroizing<[u8; 32]>,
    pub chain_key: Zeroizing<[u8; 32]>,
    pub role: RatchetRole,
    pub our_ratchet_sk: Zeroizing<[u8; 32]>,
    pub our_ratchet_pk: [u8; 32],
    pub peer_ratchet_pk: [u8; 32],
    pub our_pq_dk: Zeroizing<Vec<u8>>,
    pub peer_pq_pk: Vec<u8>,
    pub initial_message: Vec<u8>,
}

/// # 错误
///
/// 签名验证失败、预密钥过期或密钥派生失败时返回 `PqcError::Handshake`。
pub fn initiate_handshake(
    our_identity: &Identity,
    peer_identity_pk: &ed25519_dalek::VerifyingKey,
    bundle: &PreKeyBundle,
) -> Result<HandshakeResult, PqcError> {
    // Verify bundle signature (includes identity_pk to prevent cross-user confusion)
    let mut verify_payload = Vec::new();
    verify_payload.extend_from_slice(peer_identity_pk.as_bytes());
    verify_payload.extend_from_slice(&bundle.mlkem_public);
    verify_payload.extend_from_slice(&bundle.x25519_public);
    verify_payload.extend_from_slice(&bundle.prekey_id.to_le_bytes());
    verify_payload.extend_from_slice(&bundle.expires_at.to_le_bytes());
    verify_payload.extend_from_slice(&bundle.nonce);
    let sig = ed25519_dalek::Signature::from_slice(&bundle.signature)
        .map_err(|_e| PqcError::Handshake("invalid prekey signature".into()))?;
    peer_identity_pk
        .verify(&verify_payload, &sig)
        .map_err(|_e| PqcError::Handshake("prekey signature verification failed".into()))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    // 系统时间不可用时跳过过期检查（无法判断），记录警告
    if let Some(now) = now {
        if now > bundle.expires_at {
            return Err(PqcError::Handshake("prekey expired".into()));
        }
    } else {
        eprintln!("[WARN] system clock unavailable, skipping prekey expiry check");
    }

    let eph_sk = crate::crypto::random_x25519_scalar();
    let eph_pk = x25519_dalek::PublicKey::from(crate::crypto::x25519_pk_from_sk(&eph_sk));
    let ss1 = Zeroizing::new(x25519_dalek::x25519(*eph_sk, bundle.x25519_public));

    let (ct_kem, ss2) = crate::crypto::pq_kem::pq_encapsulate(&bundle.mlkem_public)?;

    let mut combined = Vec::with_capacity(64);
    combined.extend_from_slice(&*ss1);
    combined.extend_from_slice(&*ss2);

    let (root_key, chain_key) = crate::crypto::kdf::derive_root_and_chain_keys(&combined)?;

    let our_ratchet_sk = crate::crypto::random_x25519_scalar();
    let our_ratchet_pk = crate::crypto::x25519_pk_from_sk(&our_ratchet_sk);
    let (our_pq_dk, our_pq_pk) = crate::crypto::pq_kem::pq_generate_keypair()?;
    let our_pq_pk_len = u16::try_from(our_pq_pk.len())
        .map_err(|_e| PqcError::Handshake("ratchet PQ public key too large".into()))?;

    // Signed payload includes both classical and PQ ratchet public keys.
    let identity_pk_bytes = our_identity.verifying_key.as_bytes();
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(identity_pk_bytes);
    sig_payload.extend_from_slice(&eph_pk.to_bytes());
    sig_payload.extend_from_slice(&bundle.prekey_id.to_le_bytes());
    let ct_len = u16::try_from(ct_kem.as_slice().len()).unwrap_or(0);
    sig_payload.extend_from_slice(&ct_len.to_le_bytes());
    sig_payload.extend_from_slice(ct_kem.as_slice());
    sig_payload.extend_from_slice(&our_ratchet_pk);
    sig_payload.extend_from_slice(&our_pq_pk_len.to_le_bytes());
    sig_payload.extend_from_slice(&our_pq_pk);
    let signature = our_identity.sign(&sig_payload);

    // [identity_pk:32][eph_pk:32][prekey_id:4][ct_kem_len:2][ct_kem:N]
    // [ratchet_pk:32][ratchet_pq_pk_len:2][ratchet_pq_pk:N][sig_len:2][signature:64]
    let mut initial_message = Vec::new();
    initial_message.extend_from_slice(identity_pk_bytes);
    initial_message.extend_from_slice(&eph_pk.to_bytes());
    initial_message.extend_from_slice(&bundle.prekey_id.to_le_bytes());
    initial_message.extend_from_slice(&ct_len.to_le_bytes());
    initial_message.extend_from_slice(ct_kem.as_slice());
    initial_message.extend_from_slice(&our_ratchet_pk);
    initial_message.extend_from_slice(&our_pq_pk_len.to_le_bytes());
    initial_message.extend_from_slice(&our_pq_pk);
    let sig_bytes = signature.to_bytes();
    initial_message.extend_from_slice(&u16::try_from(sig_bytes.len()).unwrap_or(0).to_le_bytes());
    initial_message.extend_from_slice(&sig_bytes);

    // 发起方此时还不知道对端的棘轮公钥，将在收到首条消息时通过 DH 棘轮更新
    // 设置 peer_ratchet_pk 为全零，RatchetState::decrypt 中检测到变化时会触发首次 DH 计算
    Ok(HandshakeResult {
        root_key,
        chain_key,
        role: RatchetRole::Initiator,
        our_ratchet_sk,
        our_ratchet_pk,
        peer_ratchet_pk: [0u8; 32],
        our_pq_dk,
        peer_pq_pk: bundle.mlkem_public.clone(),
        initial_message,
    })
}

/// # 错误
///
/// 握手消息格式错误、签名验证失败或密钥派生失败时返回 `PqcError::Handshake`。
pub fn complete_handshake(
    handshake_msg: &[u8],
    _our_identity: &Identity,
    prekey: &PreKey,
    initiator_pk: &ed25519_dalek::VerifyingKey,
) -> Result<HandshakeResult, PqcError> {
    // [identity_pk:32][eph_pk:32][prekey_id:4][ct_kem_len:2][ct_kem:N]
    // [ratchet_pk:32][ratchet_pq_pk_len:2][ratchet_pq_pk:N][sig_len:2][signature:64]
    let mut pos: usize = 0;

    let msg_identity_pk_bytes: [u8; 32] = handshake_msg
        .get(
            pos..pos
                .checked_add(32)
                .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?,
        )
        .ok_or_else(|| PqcError::Handshake("handshake truncated".into()))?
        .try_into()
        .map_err(|_e| PqcError::Handshake("failed to parse identity pk".into()))?;
    // 验证消息中的身份公钥与 TCP 层收到的公钥一致
    if msg_identity_pk_bytes != *initiator_pk.as_bytes() {
        return Err(PqcError::Handshake("identity pk mismatch".into()));
    }
    pos = pos
        .checked_add(32)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;

    let eph_pk_bytes: [u8; 32] = handshake_msg
        .get(
            pos..pos
                .checked_add(32)
                .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?,
        )
        .ok_or_else(|| PqcError::Handshake("handshake truncated".into()))?
        .try_into()
        .map_err(|_e| PqcError::Handshake("failed to parse eph pk".into()))?;
    pos = pos
        .checked_add(32)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;

    let prekey_id = u32::from_le_bytes(
        handshake_msg
            .get(
                pos..pos
                    .checked_add(4)
                    .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?,
            )
            .ok_or_else(|| PqcError::Handshake("handshake truncated".into()))?
            .try_into()
            .map_err(|_e| PqcError::Handshake("failed to parse prekey id".into()))?,
    );
    pos = pos
        .checked_add(4)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;

    let ct_kem_len = usize::from(u16::from_le_bytes(
        handshake_msg
            .get(
                pos..pos
                    .checked_add(2)
                    .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?,
            )
            .ok_or_else(|| PqcError::Handshake("handshake truncated".into()))?
            .try_into()
            .map_err(|_e| PqcError::Handshake("failed to parse KEM ct len".into()))?,
    ));
    pos = pos
        .checked_add(2)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;

    let ct_kem_end = pos
        .checked_add(ct_kem_len)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;
    if ct_kem_end
        .checked_add(32 + 2 + 1 + 2 + 64)
        .is_none_or(|total_end| total_end > handshake_msg.len())
    {
        return Err(PqcError::Handshake("incomplete handshake message".into()));
    }
    let ct_kem = handshake_msg
        .get(pos..ct_kem_end)
        .ok_or_else(|| PqcError::Handshake("handshake truncated".into()))?;
    pos = pos
        .checked_add(ct_kem_len)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;

    let peer_ratchet_pk: [u8; 32] = handshake_msg
        .get(
            pos..pos
                .checked_add(32)
                .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?,
        )
        .ok_or_else(|| PqcError::Handshake("handshake truncated".into()))?
        .try_into()
        .map_err(|_e| PqcError::Handshake("failed to parse ratchet pk".into()))?;
    pos = pos
        .checked_add(32)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;

    let peer_pq_pk_len = usize::from(u16::from_le_bytes(
        handshake_msg
            .get(
                pos..pos
                    .checked_add(2)
                    .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?,
            )
            .ok_or_else(|| PqcError::Handshake("handshake truncated".into()))?
            .try_into()
            .map_err(|_e| PqcError::Handshake("failed to parse PQ key len".into()))?,
    ));
    pos = pos
        .checked_add(2)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;
    if peer_pq_pk_len == 0 {
        return Err(PqcError::Handshake("empty ratchet PQ public key".into()));
    }
    let peer_pq_pk_end = pos
        .checked_add(peer_pq_pk_len)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;
    let peer_pq_pk = handshake_msg
        .get(pos..peer_pq_pk_end)
        .ok_or_else(|| PqcError::Handshake("ratchet PQ public key truncated".into()))?
        .to_vec();
    pos = peer_pq_pk_end;

    let sig_len = usize::from(u16::from_le_bytes(
        handshake_msg
            .get(
                pos..pos
                    .checked_add(2)
                    .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?,
            )
            .ok_or_else(|| PqcError::Handshake("handshake truncated".into()))?
            .try_into()
            .map_err(|_e| PqcError::Handshake("failed to parse sig len".into()))?,
    ));
    pos = pos
        .checked_add(2)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;

    let sig_end = pos
        .checked_add(sig_len)
        .ok_or_else(|| PqcError::Handshake("pos overflow".into()))?;
    if sig_end != handshake_msg.len() {
        return Err(PqcError::Handshake("incomplete signature".into()));
    }
    let signature = ed25519_dalek::Signature::from_slice(
        handshake_msg
            .get(pos..sig_end)
            .ok_or_else(|| PqcError::Handshake("handshake truncated".into()))?,
    )
    .map_err(|_e| PqcError::Handshake("failed to parse signature".into()))?;

    // Verify the exact signed handshake transcript.
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(&msg_identity_pk_bytes);
    sig_payload.extend_from_slice(&eph_pk_bytes);
    sig_payload.extend_from_slice(&prekey_id.to_le_bytes());
    sig_payload.extend_from_slice(&u16::try_from(ct_kem_len).unwrap_or(0).to_le_bytes());
    sig_payload.extend_from_slice(ct_kem);
    sig_payload.extend_from_slice(&peer_ratchet_pk);
    sig_payload.extend_from_slice(
        &u16::try_from(peer_pq_pk_len)
            .map_err(|_e| PqcError::Handshake("ratchet PQ public key too large".into()))?
            .to_le_bytes(),
    );
    sig_payload.extend_from_slice(&peer_pq_pk);
    initiator_pk
        .verify(&sig_payload, &signature)
        .map_err(|_e| PqcError::Handshake("handshake signature verification failed".into()))?;

    // 检查 PreKey 是否过期（1 小时有效期）
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    if let Some(now_secs) = now {
        if now_secs > prekey.created_at.saturating_add(3600) {
            return Err(PqcError::Handshake("prekey expired".into()));
        }
    } else {
        eprintln!("[WARN] system clock unavailable, skipping prekey expiry check");
    }

    let ss2 = crate::crypto::pq_kem::pq_decapsulate(&prekey.mlkem_secret, ct_kem)?;

    let ss1 = Zeroizing::new(x25519_dalek::x25519(*prekey.x25519_secret, eph_pk_bytes));

    let mut combined = Vec::with_capacity(64);
    combined.extend_from_slice(&*ss1);
    combined.extend_from_slice(&*ss2);

    let (root_key, chain_key) = crate::crypto::kdf::derive_root_and_chain_keys(&combined)?;

    let our_ratchet_sk = crate::crypto::random_x25519_scalar();
    let our_ratchet_pk = crate::crypto::x25519_pk_from_sk(&our_ratchet_sk);

    Ok(HandshakeResult {
        root_key,
        chain_key,
        role: RatchetRole::Responder,
        our_ratchet_sk,
        our_ratchet_pk,
        peer_ratchet_pk,
        our_pq_dk: Zeroizing::new(prekey.mlkem_secret.as_slice().to_vec()),
        peer_pq_pk,
        initial_message: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::identity::Identity;
    use crate::crypto::prekey::PreKeyPool;

    #[test]
    fn test_handshake_full_roundtrip() {
        // Alice
        let alice_id = Identity::generate();
        // Bob
        let bob_id = Identity::generate();

        // Bob 生成预密钥
        let mut pool = PreKeyPool::new(2).unwrap();
        let (bundle, prekey) = pool.take_bundle(&bob_id).unwrap();

        // Alice 发起握手
        let init_result = initiate_handshake(&alice_id, &bob_id.verifying_key, &bundle).unwrap();

        // Bob 完成握手
        let complete_result = complete_handshake(
            &init_result.initial_message,
            &bob_id,
            &prekey,
            &alice_id.verifying_key,
        )
        .unwrap();

        // 双方应协商出相同的 root_key
        assert_eq!(*init_result.root_key, *complete_result.root_key);
        assert_eq!(*init_result.chain_key, *complete_result.chain_key);
        assert_eq!(init_result.role, RatchetRole::Initiator);
        assert_eq!(complete_result.role, RatchetRole::Responder);
        assert_eq!(init_result.peer_pq_pk, prekey.mlkem_public);
        assert!(!complete_result.peer_pq_pk.is_empty());
        assert_eq!(init_result.our_pq_dk.len(), 64);
        assert_eq!(complete_result.our_pq_dk.len(), 64);
    }

    #[test]
    fn test_handshake_wrong_signer() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();
        let mut pool = PreKeyPool::new(1).unwrap();
        let (bundle, _prekey) = pool.take_bundle(&bob).unwrap();

        let result = initiate_handshake(&alice, &mallory.verifying_key, &bundle);
        assert!(result.is_err(), "用错误身份验证应失败");
    }

    #[test]
    fn test_handshake_truncated_message() {
        let bob = Identity::generate();
        let mut pool = PreKeyPool::new(1).unwrap();
        let (_bundle, prekey) = pool.take_bundle(&bob).unwrap();
        let result = complete_handshake(&[0u8; 50], &bob, &prekey, &bob.verifying_key);
        assert!(result.is_err(), "截断的握手消息应失败");
    }
}

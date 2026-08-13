use crate::error::PqcError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    PreKeyBundle = 0x01,
    HandshakeInit = 0x02,
    RatchetMessage = 0x03,
}

impl MessageType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::PreKeyBundle),
            0x02 => Some(Self::HandshakeInit),
            0x03 => Some(Self::RatchetMessage),
            _ => None,
        }
    }
}

impl From<MessageType> for u8 {
    fn from(mt: MessageType) -> u8 {
        match mt {
            MessageType::PreKeyBundle => 0x01,
            MessageType::HandshakeInit => 0x02,
            MessageType::RatchetMessage => 0x03,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MessageHeader {
    pub version: u8,
    pub msg_type: MessageType,
    pub session_id: [u8; 32],
}

#[derive(Debug, Clone)]
pub enum MessageBody {
    PreKeyBundle {
        ml_kem_pk: Vec<u8>,
        x25519_pk: [u8; 32],
        prekey_id: u32,
        expires_at: u64,
        signature: Vec<u8>,
    },
    HandshakeInit {
        identity_pk: [u8; 32],
        eph_pk: [u8; 32],
        prekey_id: u32,
        ct_kem: Vec<u8>,
        ratchet_pk: [u8; 32],
    },
    RatchetMessage {
        ciphertext: Vec<u8>,
    },
}

pub fn serialize_message(header: &MessageHeader, body: &MessageBody) -> Vec<u8> {
    let mut data = Vec::new();
    data.push(header.version);
    data.push(u8::from(header.msg_type));
    data.extend_from_slice(&header.session_id);
    match body {
        MessageBody::PreKeyBundle {
            ml_kem_pk,
            x25519_pk,
            prekey_id,
            expires_at,
            signature,
        } => {
            data.extend_from_slice(&u16::try_from(ml_kem_pk.len()).unwrap_or(0).to_le_bytes());
            data.extend_from_slice(ml_kem_pk);
            data.extend_from_slice(x25519_pk);
            data.extend_from_slice(&prekey_id.to_le_bytes());
            data.extend_from_slice(&expires_at.to_le_bytes());
            data.extend_from_slice(&u16::try_from(signature.len()).unwrap_or(0).to_le_bytes());
            data.extend_from_slice(signature);
        }
        MessageBody::HandshakeInit {
            identity_pk,
            eph_pk,
            prekey_id,
            ct_kem,
            ratchet_pk,
        } => {
            data.extend_from_slice(identity_pk);
            data.extend_from_slice(eph_pk);
            data.extend_from_slice(&prekey_id.to_le_bytes());
            data.extend_from_slice(&u16::try_from(ct_kem.len()).unwrap_or(0).to_le_bytes());
            data.extend_from_slice(ct_kem);
            data.extend_from_slice(ratchet_pk);
        }
        MessageBody::RatchetMessage { ciphertext } => {
            data.extend_from_slice(&u32::try_from(ciphertext.len()).unwrap_or(0).to_le_bytes());
            data.extend_from_slice(ciphertext);
        }
    }
    data
}

/// # Errors
///
/// Returns `PqcError::Format` if the message is malformed, has an unsupported version, or contains an unknown message type.
pub fn deserialize_message(data: &[u8]) -> Result<(MessageHeader, MessageBody), PqcError> {
    if data.len() < 34 {
        return Err(PqcError::Format("消息太短".into()));
    }
    let version = *data
        .first()
        .ok_or_else(|| PqcError::Format("version".into()))?;
    if version != 1 {
        return Err(PqcError::Format("不支持的版本".into()));
    }
    let msg_type = MessageType::from_u8(
        *data
            .get(1)
            .ok_or_else(|| PqcError::Format("msg_type".into()))?,
    )
    .ok_or_else(|| PqcError::Format("未知的消息类型".into()))?;
    let session_id: [u8; 32] = data
        .get(2..34)
        .ok_or_else(|| PqcError::Format("session_id".into()))?
        .try_into()
        .map_err(|_e| PqcError::Format("会话 ID 解析失败".into()))?;
    let mut pos: usize = 34;
    let header = MessageHeader {
        version,
        msg_type,
        session_id,
    };

    let body = match msg_type {
        MessageType::PreKeyBundle => {
            let r = || Err(PqcError::Format("PreKeyBundle 解析失败".into()));
            let end_2 = pos
                .checked_add(2)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_2 > data.len() {
                return r();
            }
            let pk_len = usize::from(u16::from_le_bytes(
                data.get(pos..end_2)
                    .ok_or_else(|| PqcError::Format("pk_len".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("pk_len".into()))?,
            ));
            pos = end_2;
            let end_pk = pos
                .checked_add(pk_len)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_pk > data.len() {
                return r();
            }
            let ml_kem_pk = data
                .get(pos..end_pk)
                .ok_or_else(|| PqcError::Format("ml_kem_pk".into()))?
                .to_vec();
            pos = end_pk;
            let end_32 = pos
                .checked_add(32)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_32 > data.len() {
                return r();
            }
            let x25519_pk: [u8; 32] = data
                .get(pos..end_32)
                .ok_or_else(|| PqcError::Format("x25519_pk".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("x25519_pk".into()))?;
            pos = end_32;
            let end_4 = pos
                .checked_add(4)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_4 > data.len() {
                return r();
            }
            let prekey_id = u32::from_le_bytes(
                data.get(pos..end_4)
                    .ok_or_else(|| PqcError::Format("prekey_id".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("prekey_id".into()))?,
            );
            pos = end_4;
            let end_8 = pos
                .checked_add(8)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_8 > data.len() {
                return r();
            }
            let expires_at = u64::from_le_bytes(
                data.get(pos..end_8)
                    .ok_or_else(|| PqcError::Format("expires_at".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("expires_at".into()))?,
            );
            pos = end_8;
            let end_sl = pos
                .checked_add(2)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_sl > data.len() {
                return r();
            }
            let sig_len = usize::from(u16::from_le_bytes(
                data.get(pos..end_sl)
                    .ok_or_else(|| PqcError::Format("sig_len".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("sig_len".into()))?,
            ));
            pos = end_sl;
            let end_sig = pos
                .checked_add(sig_len)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_sig > data.len() {
                return r();
            }
            let signature = data
                .get(pos..end_sig)
                .ok_or_else(|| PqcError::Format("signature".into()))?
                .to_vec();
            MessageBody::PreKeyBundle {
                ml_kem_pk,
                x25519_pk,
                prekey_id,
                expires_at,
                signature,
            }
        }
        MessageType::HandshakeInit => {
            let r = || Err(PqcError::Format("HandshakeInit 解析失败".into()));
            let end_32a = pos
                .checked_add(32)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_32a > data.len() {
                return r();
            }
            let identity_pk: [u8; 32] = data
                .get(pos..end_32a)
                .ok_or_else(|| PqcError::Format("identity_pk".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("identity_pk".into()))?;
            pos = end_32a;
            let end_32b = pos
                .checked_add(32)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_32b > data.len() {
                return r();
            }
            let eph_pk: [u8; 32] = data
                .get(pos..end_32b)
                .ok_or_else(|| PqcError::Format("eph_pk".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("eph_pk".into()))?;
            pos = end_32b;
            let end_4 = pos
                .checked_add(4)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_4 > data.len() {
                return r();
            }
            let prekey_id = u32::from_le_bytes(
                data.get(pos..end_4)
                    .ok_or_else(|| PqcError::Format("prekey_id".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("prekey_id".into()))?,
            );
            pos = end_4;
            let end_2 = pos
                .checked_add(2)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_2 > data.len() {
                return r();
            }
            let ct_kem_len = usize::from(u16::from_le_bytes(
                data.get(pos..end_2)
                    .ok_or_else(|| PqcError::Format("ct_kem_len".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("ct_kem_len".into()))?,
            ));
            pos = end_2;
            let end_ct = pos
                .checked_add(ct_kem_len)
                .ok_or(PqcError::Format("overflow".into()))?;
            let end_32c = end_ct
                .checked_add(32)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_32c > data.len() {
                return r();
            }
            let ct_kem = data
                .get(pos..end_ct)
                .ok_or_else(|| PqcError::Format("ct_kem".into()))?
                .to_vec();
            pos = end_ct;
            let ratchet_pk: [u8; 32] = data
                .get(pos..end_32c)
                .ok_or_else(|| PqcError::Format("ratchet_pk".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("ratchet_pk".into()))?;
            MessageBody::HandshakeInit {
                identity_pk,
                eph_pk,
                prekey_id,
                ct_kem,
                ratchet_pk,
            }
        }
        MessageType::RatchetMessage => {
            let end_4 = pos
                .checked_add(4)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_4 > data.len() {
                return Err(PqcError::Format("RatchetMessage 解析失败".into()));
            }
            let ct_len = usize::try_from(u32::from_le_bytes(
                data.get(pos..end_4)
                    .ok_or_else(|| PqcError::Format("ct_len".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("ct_len".into()))?,
            ))
            .unwrap_or(0);
            pos = end_4;
            // FIX P1-4: 将最大密文长度从 10MB 降低到 100KB（100,000 字节）
            // 10MB 允许敌人发送巨量数据消耗服务器/客户端内存，且对聊天场景无意义
            if ct_len > 100_000 {
                return Err(PqcError::Format("密文长度超出限制".into()));
            }
            let end_ct = pos
                .checked_add(ct_len)
                .ok_or(PqcError::Format("overflow".into()))?;
            if end_ct > data.len() {
                return Err(PqcError::Format("RatchetMessage 被截断".into()));
            }
            let ciphertext = data
                .get(pos..end_ct)
                .ok_or_else(|| PqcError::Format("ciphertext".into()))?
                .to_vec();
            MessageBody::RatchetMessage { ciphertext }
        }
    };
    Ok((header, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_prekey_bundle() {
        let hdr = MessageHeader {
            version: 1,
            msg_type: MessageType::PreKeyBundle,
            session_id: [0xAB; 32],
        };
        let body = MessageBody::PreKeyBundle {
            ml_kem_pk: vec![0x01; 1568],
            x25519_pk: [0x02; 32],
            prekey_id: 42,
            expires_at: 1_000_000,
            signature: vec![0x03; 64],
        };
        let wire = serialize_message(&hdr, &body);
        let (hdr2, body2) = deserialize_message(&wire).unwrap();
        assert_eq!(hdr2.version, hdr.version);
        assert_eq!(hdr2.msg_type, hdr.msg_type);
        assert_eq!(hdr2.session_id, hdr.session_id);
        match body2 {
            MessageBody::PreKeyBundle {
                ml_kem_pk,
                x25519_pk,
                prekey_id,
                expires_at,
                signature,
            } => {
                assert_eq!(ml_kem_pk.len(), 1568);
                assert_eq!(&x25519_pk[..], &[0x02; 32]);
                assert_eq!(prekey_id, 42);
                assert_eq!(expires_at, 1_000_000);
                assert_eq!(signature.len(), 64);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_roundtrip_handshake_init() {
        let hdr = MessageHeader {
            version: 1,
            msg_type: MessageType::HandshakeInit,
            session_id: [0xCD; 32],
        };
        let body = MessageBody::HandshakeInit {
            identity_pk: [0x10; 32],
            eph_pk: [0x20; 32],
            prekey_id: 7,
            ct_kem: vec![0x30; 100],
            ratchet_pk: [0x40; 32],
        };
        let wire = serialize_message(&hdr, &body);
        let (hdr2, body2) = deserialize_message(&wire).unwrap();
        assert_eq!(hdr2.session_id, hdr.session_id);
        match body2 {
            MessageBody::HandshakeInit {
                identity_pk,
                eph_pk,
                prekey_id,
                ct_kem,
                ratchet_pk,
            } => {
                assert_eq!(&identity_pk, &[0x10; 32]);
                assert_eq!(&eph_pk, &[0x20; 32]);
                assert_eq!(prekey_id, 7);
                assert_eq!(ct_kem.len(), 100);
                assert_eq!(&ratchet_pk, &[0x40; 32]);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_roundtrip_ratchet_message() {
        let hdr = MessageHeader {
            version: 1,
            msg_type: MessageType::RatchetMessage,
            session_id: [0xEF; 32],
        };
        let body = MessageBody::RatchetMessage {
            ciphertext: vec![0x50; 512],
        };
        let wire = serialize_message(&hdr, &body);
        let (hdr2, body2) = deserialize_message(&wire).unwrap();
        assert_eq!(hdr2.session_id, hdr.session_id);
        match body2 {
            MessageBody::RatchetMessage { ciphertext } => {
                assert_eq!(ciphertext.len(), 512);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_ratchet_message_too_large() {
        // 超过 100KB 的限制应被拒绝
        let hdr = MessageHeader {
            version: 1,
            msg_type: MessageType::RatchetMessage,
            session_id: [0x00; 32],
        };
        let wire = serialize_message(
            &hdr,
            &MessageBody::RatchetMessage {
                ciphertext: vec![0x00; 100_001],
            },
        );
        let result = deserialize_message(&wire);
        assert!(result.is_err(), "超限密文应被拒绝");
    }

    #[test]
    fn test_unsupported_version() {
        let hdr = MessageHeader {
            version: 99,
            msg_type: MessageType::RatchetMessage,
            session_id: [0x00; 32],
        };
        let wire = serialize_message(
            &hdr,
            &MessageBody::RatchetMessage {
                ciphertext: vec![0x00; 10],
            },
        );
        let result = deserialize_message(&wire);
        assert!(result.is_err());
    }

    #[test]
    fn test_too_short_data() {
        let result = deserialize_message(&[0x01; 10]);
        assert!(result.is_err());
    }
}

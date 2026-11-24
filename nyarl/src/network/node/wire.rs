use super::types::{NetEvent, UserMsg};
use crate::crypto::prekey::PreKeyBundle;
use crate::error::PqcError;
use rand::RngCore as _;
use tokio::sync::mpsc;

/// Encode a `UserMsg` into wire format bytes.
pub(super) fn encode_user_msg(msg: &UserMsg) -> Vec<u8> {
    let mut out = Vec::new();
    match msg {
        UserMsg::Text(s) => {
            out.push(0x00);
            let username = crate::store::config::cached_username();
            let uname = if username.is_empty() {
                "Anonymous"
            } else {
                &username
            };
            let ub = uname.as_bytes();
            // 按字节截断必须落在 UTF-8 字符边界上，否则长昵称会让本进程报错退出。
            let mut cut = ub.len().min(255);
            while cut > 0 && !uname.is_char_boundary(cut) {
                cut -= 1;
            }
            out.push(u8::try_from(cut).unwrap_or(u8::MAX));
            out.extend_from_slice(ub.get(..cut).unwrap_or_default());
            out.extend_from_slice(s.as_bytes());
        }
        UserMsg::FileStart {
            name,
            total_chunks,
            chunk_size,
            merkle_root,
        } => {
            out.push(0x01);
            out.extend_from_slice(&chunk_size.to_le_bytes());
            out.extend_from_slice(&total_chunks.to_le_bytes());
            out.extend_from_slice(merkle_root);
            let nb = name.as_bytes();
            out.extend_from_slice(&u16::try_from(nb.len()).unwrap_or(u16::MAX).to_le_bytes());
            out.extend_from_slice(nb);
        }
        UserMsg::FileChunk {
            data,
            chunk_idx,
            leaf_hash,
            proof,
        } => {
            out.push(0x02);
            out.extend_from_slice(&chunk_idx.to_le_bytes());
            out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend_from_slice(data);
            out.extend_from_slice(leaf_hash);
            let proof_len = u16::try_from(proof.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&proof_len.to_le_bytes());
            for p in proof {
                out.extend_from_slice(p);
            }
        }
        UserMsg::FileEnd { merkle_root } => {
            out.push(0x03);
            out.extend_from_slice(merkle_root);
        }
        UserMsg::FileResume {
            merkle_root,
            received_chunks,
        } => {
            out.push(0x04);
            out.extend_from_slice(merkle_root);
            let count = u16::try_from(received_chunks.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&count.to_le_bytes());
            for c in received_chunks {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        UserMsg::KeyPackage {
            room_id,
            join_secret,
            data,
        } => {
            out.push(0x08);
            out.extend_from_slice(room_id);
            out.extend_from_slice(join_secret);
            out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend_from_slice(data);
        }
        UserMsg::MlsWelcome {
            room_id,
            welcome,
            ratchet_tree,
            pq_room_key_handoff,
        } => {
            out.push(0x06);
            out.extend_from_slice(room_id);
            out.extend_from_slice(
                &u32::try_from(pq_room_key_handoff.len())
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend_from_slice(
                &u32::try_from(welcome.len())
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend_from_slice(
                &u32::try_from(ratchet_tree.len())
                    .unwrap_or(u32::MAX)
                    .to_le_bytes(),
            );
            out.extend_from_slice(pq_room_key_handoff);
            out.extend_from_slice(welcome);
            out.extend_from_slice(ratchet_tree);
        }
        UserMsg::RoomKeyUpdate {
            room_id,
            generation,
            key,
        } => {
            out.push(0x07);
            out.extend_from_slice(room_id);
            out.extend_from_slice(&generation.to_le_bytes());
            out.extend_from_slice(key);
        }
        UserMsg::AddressAnnounce {
            issued_at_ms,
            expires_at_ms,
            endpoints,
            signature,
        } => {
            out.push(0x09);
            out.extend_from_slice(&super::announce::encode_payload(
                &super::announce::SignedAddressAnnounce {
                    issued_at_ms: *issued_at_ms,
                    expires_at_ms: *expires_at_ms,
                    endpoints: endpoints.clone(),
                    signature: *signature,
                },
            ));
        }
        UserMsg::TaggedText {
            session_seq,
            text,
        } => {
            out.push(0x0A);
            out.extend_from_slice(&session_seq.to_le_bytes());
            out.extend_from_slice(text.as_bytes());
        }
    }
    out
}

/// 会话内文本的 wire 类型字节
pub(super) const TAGGED_TEXT: u8 = 0x0A;
/// 地址通告的 wire 类型字节
pub(super) const ADDRESS_ANNOUNCE: u8 = 0x09;

/// 读取带序号文本的会话序号；非 0x0A 载荷返回 `None`。
#[must_use]
pub(super) fn tagged_text_seq(plain: &[u8]) -> Option<u64> {
    if plain.first() != Some(&TAGGED_TEXT) {
        return None;
    }
    let seq_bytes: [u8; 8] = plain.get(1..9)?.try_into().ok()?;
    Some(u64::from_le_bytes(seq_bytes))
}

/// 会话内入站分发：先按 `MsgTag` 去重，再走常规分发。
pub(super) fn dispatch_session_payload(
    tx: &mpsc::UnboundedSender<NetEvent>,
    from: &str,
    plain: &[u8],
    dedup: &mut super::dedup::SessionDedup,
) -> Result<(), PqcError> {
    if let Some(session_seq) = tagged_text_seq(plain) {
        let tag = super::dedup::MsgTag::new(from, session_seq);
        if !dedup.observe(tag) {
            // 重复投递：不展示、不落盘
            return Ok(());
        }
    }
    dispatch_decrypted(tx, from, plain)
}

/// Dispatch decrypted payload to the event channel based on message type byte.
pub(super) fn dispatch_decrypted(
    tx: &mpsc::UnboundedSender<NetEvent>,
    from: &str,
    plain: &[u8],
) -> Result<(), PqcError> {
    if plain.is_empty() {
        return Ok(());
    }
    match *plain
        .first()
        .ok_or_else(|| PqcError::Format("wire parse".into()))?
    {
        0x0A => {
            // 带会话序号的文本：序号由 `dispatch_session_payload` 先去重
            let data = plain
                .get(1..)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 8 {
                return Ok(());
            }
            let text = String::from_utf8_lossy(
                data.get(8..)
                    .ok_or_else(|| PqcError::Format("wire parse".into()))?,
            )
            .to_string();
            _ = tx.send(NetEvent::Message {
                from: from.to_owned(),
                text,
            });
        }
        0x09 => {
            // 地址通告必须在拿到会话身份公钥处校验（见 `session`），这里是兜底丢弃
        }
        0x00 => {
            if plain.len() >= 3 {
                let uname_len = usize::from(
                    *plain
                        .get(1)
                        .ok_or_else(|| PqcError::Format("wire parse".into()))?,
                );
                let name_end = 2usize
                    .checked_add(uname_len)
                    .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                if plain.len() >= name_end {
                    let uname = String::from_utf8_lossy(
                        plain
                            .get(2..name_end)
                            .ok_or_else(|| PqcError::Format("wire parse".into()))?,
                    )
                    .to_string();
                    let text = String::from_utf8_lossy(
                        plain
                            .get(name_end..)
                            .ok_or_else(|| PqcError::Format("wire parse".into()))?,
                    )
                    .to_string();
                    // 未认证的自报用户名不能当作发送者身份：对端可以在任意一条消息里
                    // 冒充其他会话成员。发送者一律用调用方传入的已认证 peer id。
                    let _claimed_name = uname;
                    _ = tx.send(NetEvent::Message {
                        from: from.to_owned(),
                        text,
                    });
                    return Ok(());
                }
            }
            _ = tx.send(NetEvent::Message {
                from: from.to_owned(),
                text: String::from_utf8_lossy(
                    plain
                        .get(1..)
                        .ok_or_else(|| PqcError::Format("wire parse".into()))?,
                )
                .to_string(),
            });
        }
        0x01 => {
            let data = plain
                .get(1..)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 42 {
                return Ok(());
            }
            let chunk_size = u32::from_le_bytes(
                data.get(..4)
                    .ok_or_else(|| PqcError::Format("wire parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("chunk_size parse failed".into()))?,
            );
            let total_chunks = u32::from_le_bytes(
                data.get(4..8)
                    .ok_or_else(|| PqcError::Format("wire parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("total_chunks parse failed".into()))?,
            );
            if total_chunks > 65536 || chunk_size > 1_048_576 {
                return Ok(());
            }
            let merkle_root: [u8; 32] = data
                .get(8..40)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("FileStart merkle_root parse failed".into()))?;
            let name_len_raw = u16::from_le_bytes(
                data.get(40..42)
                    .ok_or_else(|| PqcError::Format("wire parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("name_len parse failed".into()))?,
            );
            let name_len = usize::from(name_len_raw);
            let name_end = 42usize
                .checked_add(name_len)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if name_len > 512 || data.len() < name_end {
                return Ok(());
            }
            let name = String::from_utf8_lossy(
                data.get(42..name_end)
                    .ok_or_else(|| PqcError::Format("wire parse".into()))?,
            )
            .to_string();
            _ = tx.send(NetEvent::FileStartRx {
                from: from.to_owned(),
                name,
                total_chunks,
                chunk_size,
                merkle_root,
            });
        }
        0x02 => {
            let data = plain
                .get(1..)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 8 {
                return Ok(());
            }
            let chunk_idx = u32::from_le_bytes(
                data.get(..4)
                    .ok_or_else(|| PqcError::Format("wire parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("chunk_idx parse failed".into()))?,
            );
            let data_len_raw = u32::from_le_bytes(
                data.get(4..8)
                    .ok_or_else(|| PqcError::Format("wire parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("FileChunk data_len parse failed".into()))?,
            );
            let data_len = usize::try_from(data_len_raw).unwrap_or(usize::MAX);
            if data_len > 1_048_576 {
                return Ok(());
            }
            let chunk_end = 8usize
                .checked_add(data_len)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            let hash_end = chunk_end
                .checked_add(32)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            let needed = hash_end
                .checked_add(2)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if data.len() < needed {
                return Ok(());
            }
            let chunk_data = data
                .get(8..chunk_end)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?
                .to_vec();
            let leaf_hash: [u8; 32] = data
                .get(chunk_end..hash_end)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("leaf_hash parse failed".into()))?;
            let proof_len_raw = u16::from_le_bytes(
                data.get(hash_end..needed)
                    .ok_or_else(|| PqcError::Format("wire parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("proof_len parse failed".into()))?,
            );
            let proof_len = usize::from(proof_len_raw);
            let total_needed = needed
                .checked_add(
                    proof_len
                        .checked_mul(32)
                        .ok_or_else(|| PqcError::Format("wire overflow".into()))?,
                )
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if proof_len > 32 || data.len() < total_needed {
                return Ok(());
            }
            let mut proof = Vec::with_capacity(proof_len);
            for i in 0..proof_len {
                let offset = i
                    .checked_mul(32)
                    .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let start = needed
                    .checked_add(offset)
                    .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let end = start
                    .checked_add(32)
                    .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let mut p = [0u8; 32];
                p.copy_from_slice(
                    data.get(start..end)
                        .ok_or_else(|| PqcError::Format("wire parse".into()))?,
                );
                proof.push(p);
            }
            _ = tx.send(NetEvent::FileChunkRx {
                from: from.to_owned(),
                data: chunk_data,
                chunk_idx,
                leaf_hash,
                proof,
            });
        }
        0x03 => {
            let data = plain
                .get(1..)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 32 {
                return Ok(());
            }
            let merkle_root: [u8; 32] = data
                .get(..32)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("FileEnd merkle_root parse failed".into()))?;
            _ = tx.send(NetEvent::FileEndRx {
                from: from.to_owned(),
                merkle_root,
            });
        }
        0x04 => {
            let data = plain
                .get(1..)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 34 {
                return Ok(());
            }
            let merkle_root: [u8; 32] = data
                .get(..32)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("FileResume merkle_root parse failed".into()))?;
            let count_raw = u16::from_le_bytes(
                data.get(32..34)
                    .ok_or_else(|| PqcError::Format("wire parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("FileResume count parse failed".into()))?,
            );
            let count = usize::from(count_raw);
            let count_needed = 34usize
                .checked_add(
                    count
                        .checked_mul(4)
                        .ok_or_else(|| PqcError::Format("wire overflow".into()))?,
                )
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if count > 65536 || data.len() < count_needed {
                return Ok(());
            }
            let mut received_chunks = Vec::with_capacity(count);
            for i in 0..count {
                let offset = i
                    .checked_mul(4)
                    .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let start = 34usize
                    .checked_add(offset)
                    .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let end = start
                    .checked_add(4)
                    .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let c = u32::from_le_bytes(
                    data.get(start..end)
                        .ok_or_else(|| PqcError::Format("wire parse".into()))?
                        .try_into()
                        .map_err(|_e| PqcError::Format("FileResume chunk parse failed".into()))?,
                );
                received_chunks.push(c);
            }
            _ = tx.send(NetEvent::FileResumeRx {
                from: from.to_owned(),
                merkle_root,
                received_chunks,
            });
        }
        0x05 => {
            // 旧格式 KeyPackage 不带一次性加入凭据，任何人都能伪造；不再接收（fail closed）
            return Err(PqcError::Format(
                "legacy KeyPackage (0x05) is rejected: join_secret is required".into(),
            ));
        }
        0x08 => {
            let data = plain
                .get(1..)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?;
            // 精确长度：room_id(32) + join_secret(32) + data_len(4) + data
            if data.len() < 68 {
                return Ok(());
            }
            let room_id: [u8; 32] = data
                .get(..32)
                .ok_or_else(|| PqcError::Format("KPv2 room parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("KPv2 room parse failed".into()))?;
            let join_secret: [u8; 32] = data
                .get(32..64)
                .ok_or_else(|| PqcError::Format("KPv2 secret parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("KPv2 secret parse failed".into()))?;
            let kp_len = usize::try_from(u32::from_le_bytes(
                data.get(64..68)
                    .ok_or_else(|| PqcError::Format("KPv2 len parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("KPv2 len parse failed".into()))?,
            ))
            .unwrap_or(usize::MAX);
            let kp_end = 68usize
                .checked_add(kp_len)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if kp_len > 64 * 1024 || data.len() != kp_end {
                return Ok(());
            }
            let kp_data = data
                .get(68..kp_end)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?
                .to_vec();
            _ = tx.send(NetEvent::KeyPackageRx {
                from: from.to_owned(),
                room_id,
                join_secret,
                data: kp_data,
            });
        }
        0x06 => {
            let data = plain
                .get(1..)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 44 {
                return Ok(());
            }
            let room_id: [u8; 32] = data
                .get(..32)
                .ok_or_else(|| PqcError::Format("Welcome room parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("Welcome room parse failed".into()))?;
            let handoff_len = usize::try_from(u32::from_le_bytes(
                data.get(32..36)
                    .ok_or_else(|| PqcError::Format("Welcome handoff len parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("Welcome handoff len parse failed".into()))?,
            ))
            .unwrap_or(usize::MAX);
            let welcome_len = usize::try_from(u32::from_le_bytes(
                data.get(36..40)
                    .ok_or_else(|| PqcError::Format("Welcome len parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("Welcome len parse failed".into()))?,
            ))
            .unwrap_or(usize::MAX);
            let tree_len = usize::try_from(u32::from_le_bytes(
                data.get(40..44)
                    .ok_or_else(|| PqcError::Format("tree len parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("tree len parse failed".into()))?,
            ))
            .unwrap_or(usize::MAX);
            if handoff_len > 64 * 1024 || welcome_len > 512 * 1024 || tree_len > 512 * 1024 {
                return Ok(());
            }
            let handoff_end = 44usize
                .checked_add(handoff_len)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            let welcome_end = handoff_end
                .checked_add(welcome_len)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            let tree_end = welcome_end
                .checked_add(tree_len)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if data.len() != tree_end {
                return Ok(());
            }
            _ = tx.send(NetEvent::MlsWelcomeRx {
                from: from.to_owned(),
                room_id,
                pq_room_key_handoff: data
                    .get(44..handoff_end)
                    .ok_or_else(|| PqcError::Format("Welcome handoff parse".into()))?
                    .to_vec(),
                welcome: data
                    .get(handoff_end..welcome_end)
                    .ok_or_else(|| PqcError::Format("Welcome parse".into()))?
                    .to_vec(),
                ratchet_tree: data
                    .get(welcome_end..tree_end)
                    .ok_or_else(|| PqcError::Format("tree parse".into()))?
                    .to_vec(),
            });
        }
        0x07 => {
            let data = plain
                .get(1..)
                .ok_or_else(|| PqcError::Format("wire parse".into()))?;
            // 精确长度：room_id(32) + generation(4) + key(32)
            if data.len() != 68 {
                return Ok(());
            }
            let room_id: [u8; 32] = data
                .get(..32)
                .ok_or_else(|| PqcError::Format("room key room parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("room key room parse failed".into()))?;
            let generation = u32::from_le_bytes(
                data.get(32..36)
                    .ok_or_else(|| PqcError::Format("room key generation parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("room key generation parse failed".into()))?,
            );
            let key: [u8; 32] = data
                .get(36..68)
                .ok_or_else(|| PqcError::Format("room key parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("room key parse failed".into()))?;
            _ = tx.send(NetEvent::RoomKeyUpdateRx {
                from: from.to_owned(),
                room_id,
                generation,
                key,
            });
        }
        _ => {}
    }
    Ok(())
}

/// Generate a new random session ID.
pub(super) fn new_sid() -> [u8; 32] {
    let mut sid = [0u8; 32];
    rand::rng().fill_bytes(&mut sid);
    sid
}

/// Serialize a `PreKeyBundle` into bytes for wire transfer.
pub(super) fn ser_bundle(bundle: &PreKeyBundle) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(
        &u16::try_from(bundle.mlkem_public.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    d.extend_from_slice(&bundle.mlkem_public);
    d.extend_from_slice(&bundle.x25519_public);
    d.extend_from_slice(&bundle.prekey_id.to_le_bytes());
    d.extend_from_slice(&bundle.expires_at.to_le_bytes());
    d.extend_from_slice(&bundle.nonce);
    d.extend_from_slice(
        &u16::try_from(bundle.signature.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    d.extend_from_slice(&bundle.signature);
    d
}

/// Deserialize a `PreKeyBundle` from wire bytes.
pub(super) fn de_bundle(d: &[u8]) -> Result<PreKeyBundle, PqcError> {
    let e = || Err(PqcError::Format("PreKeyBundle parse failed".into()));
    let mut p: usize = 0;
    let ml_len_raw = u16::from_le_bytes(
        d.get(
            p..p.checked_add(2)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?,
        )
        .ok_or_else(|| PqcError::Format("wire parse".into()))?
        .try_into()
        .map_err(|_e| PqcError::Format("ml_len".into()))?,
    );
    let ml_len = usize::from(ml_len_raw);
    p = p
        .checked_add(2)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let needed0 = p
        .checked_add(ml_len)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(32)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(4)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(8)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(16)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(2)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    if d.len() < needed0 {
        return e();
    }
    let ml_pk_end = p
        .checked_add(ml_len)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let ml_pk = d
        .get(p..ml_pk_end)
        .ok_or_else(|| PqcError::Format("wire parse".into()))?
        .to_vec();
    p = ml_pk_end;
    let xp_end = p
        .checked_add(32)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let xp: [u8; 32] = d
        .get(p..xp_end)
        .ok_or_else(|| PqcError::Format("wire parse".into()))?
        .try_into()
        .map_err(|_e| PqcError::Format("xp parse".into()))?;
    p = xp_end;
    let pid_end = p
        .checked_add(4)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let pid = u32::from_le_bytes(
        d.get(p..pid_end)
            .ok_or_else(|| PqcError::Format("wire parse".into()))?
            .try_into()
            .map_err(|_e| PqcError::Format("pid parse".into()))?,
    );
    p = pid_end;
    let exp_end = p
        .checked_add(8)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let exp = u64::from_le_bytes(
        d.get(p..exp_end)
            .ok_or_else(|| PqcError::Format("wire parse".into()))?
            .try_into()
            .map_err(|_e| PqcError::Format("exp parse".into()))?,
    );
    p = exp_end;
    let nonce_end = p
        .checked_add(16)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(
        d.get(p..nonce_end)
            .ok_or_else(|| PqcError::Format("wire parse".into()))?,
    );
    p = nonce_end;
    let sl_raw = u16::from_le_bytes(
        d.get(
            p..p.checked_add(2)
                .ok_or_else(|| PqcError::Format("wire overflow".into()))?,
        )
        .ok_or_else(|| PqcError::Format("wire parse".into()))?
        .try_into()
        .map_err(|_e| PqcError::Format("sl".into()))?,
    );
    let sl = usize::from(sl_raw);
    p = p
        .checked_add(2)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let sig_end = p
        .checked_add(sl)
        .ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    if d.len() < sig_end {
        return e();
    }
    let sig = d
        .get(p..sig_end)
        .ok_or_else(|| PqcError::Format("wire parse".into()))?
        .to_vec();
    Ok(PreKeyBundle {
        mlkem_public: ml_pk,
        x25519_public: xp,
        prekey_id: pid,
        expires_at: exp,
        nonce,
        signature: sig,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_tagged_text_is_dispatched_only_once() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let wire = encode_user_msg(&UserMsg::TaggedText {
            session_seq: 9,
            text: "只应出现一次".to_owned(),
        });
        assert_eq!(wire.first().copied(), Some(0x0A));
        let mut dedup = super::super::dedup::SessionDedup::new();
        dispatch_session_payload(&tx, "peer-a", &wire, &mut dedup).expect("first delivery");
        dispatch_session_payload(&tx, "peer-a", &wire, &mut dedup).expect("duplicate delivery");
        match rx.try_recv().expect("one message event") {
            NetEvent::Message { from, text } => {
                assert_eq!(from, "peer-a");
                assert_eq!(text, "只应出现一次");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(
            rx.try_recv().is_err(),
            "重复投递不得产生第二条展示事件"
        );
        // 序号不同则是另一条消息
        let next = encode_user_msg(&UserMsg::TaggedText {
            session_seq: 10,
            text: "第二条".to_owned(),
        });
        dispatch_session_payload(&tx, "peer-a", &next, &mut dedup).expect("next seq");
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn tagged_text_roundtrips_the_session_seq() {
        let wire = encode_user_msg(&UserMsg::TaggedText {
            session_seq: 0x0102_0304_0506_0708,
            text: "hi".to_owned(),
        });
        assert_eq!(tagged_text_seq(&wire), Some(0x0102_0304_0506_0708));
        let (tx, mut rx) = mpsc::unbounded_channel();
        dispatch_decrypted(&tx, "peer-b", &wire).expect("dispatch");
        match rx.try_recv().expect("message event") {
            NetEvent::Message { text, .. } => assert_eq!(text, "hi"),
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn room_scoped_key_package_roundtrips_through_dispatch() {
        let room_id = [0x11; 32];
        let join_secret = [0x33; 32];
        let key_package = vec![0x22; 96];
        let wire = encode_user_msg(&UserMsg::KeyPackage {
            room_id,
            join_secret,
            data: key_package.clone(),
        });
        assert_eq!(wire.first().copied(), Some(0x08));
        assert_eq!(wire.len(), 1 + 32 + 32 + 4 + key_package.len());
        let (tx, mut rx) = mpsc::unbounded_channel();
        dispatch_decrypted(&tx, "peer", &wire).expect("dispatch key package");
        match rx.try_recv().expect("key package event") {
            NetEvent::KeyPackageRx {
                from,
                room_id: actual_room,
                join_secret: actual_secret,
                data,
            } => {
                assert_eq!(from, "peer");
                assert_eq!(actual_room, room_id);
                assert_eq!(actual_secret, join_secret);
                assert_eq!(data, key_package);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn legacy_key_package_without_join_secret_is_rejected() {
        // 0x05 旧布局：[0x05][room_id:32][data_len:4][data]
        let mut wire = vec![0x05];
        wire.extend_from_slice(&[0x11; 32]);
        let data = vec![0x22; 96];
        wire.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        wire.extend_from_slice(&data);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let error = dispatch_decrypted(&tx, "peer", &wire).expect_err("0x05 must be rejected");
        assert!(format!("{error:?}").contains("0x05"));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn key_package_v2_requires_exact_length() {
        let mut short = encode_user_msg(&UserMsg::KeyPackage {
            room_id: [0x11; 32],
            join_secret: [0x33; 32],
            data: vec![0x22; 96],
        });
        short.pop();
        let (tx, mut rx) = mpsc::unbounded_channel();
        dispatch_decrypted(&tx, "peer", &short).expect("dispatch truncated key package");
        assert!(rx.try_recv().is_err());

        let mut long = encode_user_msg(&UserMsg::KeyPackage {
            room_id: [0x11; 32],
            join_secret: [0x33; 32],
            data: vec![0x22; 96],
        });
        long.push(0x00);
        dispatch_decrypted(&tx, "peer", &long).expect("dispatch oversized key package");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn room_key_update_roundtrips_through_dispatch() {
        let room_id = [0x77; 32];
        let generation = 0x0102_0304u32;
        let key = [0x88; 32];
        let wire = encode_user_msg(&UserMsg::RoomKeyUpdate {
            room_id,
            generation,
            key,
        });
        assert_eq!(wire.first().copied(), Some(0x07));
        assert_eq!(wire.len(), 1 + 32 + 4 + 32);
        let (tx, mut rx) = mpsc::unbounded_channel();
        dispatch_decrypted(&tx, "creator-peer", &wire).expect("dispatch room key update");
        match rx.try_recv().expect("room key update event") {
            NetEvent::RoomKeyUpdateRx {
                from,
                room_id: actual_room,
                generation: actual_generation,
                key: actual_key,
            } => {
                assert_eq!(from, "creator-peer");
                assert_eq!(actual_room, room_id);
                assert_eq!(actual_generation, generation);
                assert_eq!(actual_key, key);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn truncated_room_key_update_is_dropped() {
        let mut wire = encode_user_msg(&UserMsg::RoomKeyUpdate {
            room_id: [0x77; 32],
            generation: 3,
            key: [0x88; 32],
        });
        wire.pop();
        let (tx, mut rx) = mpsc::unbounded_channel();
        dispatch_decrypted(&tx, "creator-peer", &wire).expect("dispatch truncated update");
        assert!(rx.try_recv().is_err());

        let mut long = encode_user_msg(&UserMsg::RoomKeyUpdate {
            room_id: [0x77; 32],
            generation: 3,
            key: [0x88; 32],
        });
        long.push(0x00);
        dispatch_decrypted(&tx, "creator-peer", &long).expect("dispatch oversized update");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn mls_welcome_roundtrips_through_dispatch() {
        let room_id = [0x33; 32];
        let pq_room_key_handoff = vec![0x44; 60];
        let welcome = vec![0x55; 128];
        let ratchet_tree = vec![0x66; 160];
        let wire = encode_user_msg(&UserMsg::MlsWelcome {
            room_id,
            welcome: welcome.clone(),
            ratchet_tree: ratchet_tree.clone(),
            pq_room_key_handoff: pq_room_key_handoff.clone(),
        });
        let (tx, mut rx) = mpsc::unbounded_channel();
        dispatch_decrypted(&tx, "creator", &wire).expect("dispatch welcome");
        match rx.try_recv().expect("welcome event") {
            NetEvent::MlsWelcomeRx {
                from,
                room_id: actual_room,
                welcome: actual_welcome,
                ratchet_tree: actual_tree,
                pq_room_key_handoff: actual_handoff,
            } => {
                assert_eq!(from, "creator");
                assert_eq!(actual_room, room_id);
                assert_eq!(actual_welcome, welcome);
                assert_eq!(actual_tree, ratchet_tree);
                assert_eq!(actual_handoff, pq_room_key_handoff);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
}

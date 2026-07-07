use crate::error::PqcError;
use crate::crypto::prekey::PreKeyBundle;
use super::types::{UserMsg, NetEvent};
use rand::RngCore as _;
use tokio::sync::mpsc;

/// Encode a `UserMsg` into wire format bytes.
pub(super) fn encode_user_msg(msg: &UserMsg) -> Vec<u8> {
    let mut out = Vec::new();
    match msg {
        UserMsg::Text(s) => {
            out.push(0x00);
            let username = crate::store::config::cached_username();
            let uname = if username.is_empty() { "Anonymous" } else { &username };
            let ub = uname.as_bytes();
            out.push(u8::try_from(ub.len().min(255)).unwrap_or(u8::MAX));
            out.extend_from_slice(ub.get(..ub.len().min(255)).expect("slice within bounds"));
            out.extend_from_slice(s.as_bytes());
        }
        UserMsg::FileStart { name, total_chunks, chunk_size, merkle_root } => {
            out.push(0x01);
            out.extend_from_slice(&chunk_size.to_le_bytes());
            out.extend_from_slice(&total_chunks.to_le_bytes());
            out.extend_from_slice(merkle_root);
            let nb = name.as_bytes();
            out.extend_from_slice(&u16::try_from(nb.len()).unwrap_or(u16::MAX).to_le_bytes());
            out.extend_from_slice(nb);
        }
        UserMsg::FileChunk { data, chunk_idx, leaf_hash, proof } => {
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
        UserMsg::FileResume { merkle_root, received_chunks } => {
            out.push(0x04);
            out.extend_from_slice(merkle_root);
            let count = u16::try_from(received_chunks.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&count.to_le_bytes());
            for c in received_chunks {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }
        UserMsg::KeyPackage(data) => {
            out.push(0x05);
            out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend_from_slice(data);
        }
    }
    out
}

/// Dispatch decrypted payload to the event channel based on message type byte.
pub(super) fn dispatch_decrypted(tx: &mpsc::UnboundedSender<NetEvent>, from: &str, plain: &[u8]) -> Result<(), PqcError> {
    if plain.is_empty() { return Ok(()); }
    match *plain.first().ok_or_else(|| PqcError::Format("wire parse".into()))? {
        0x00 => {
            if plain.len() >= 3 {
                let uname_len = usize::from(*plain.get(1).ok_or_else(|| PqcError::Format("wire parse".into()))?);
                let name_end = 2usize.checked_add(uname_len).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                if plain.len() >= name_end {
                    let uname = String::from_utf8_lossy(plain.get(2..name_end).ok_or_else(|| PqcError::Format("wire parse".into()))?).to_string();
                    let text = String::from_utf8_lossy(plain.get(name_end..).ok_or_else(|| PqcError::Format("wire parse".into()))?).to_string();
                    _ = tx.send(NetEvent::Message { from: uname, text });
                    return Ok(());
                }
            }
            _ = tx.send(NetEvent::Message {
                from: from.to_owned(),
                text: String::from_utf8_lossy(plain.get(1..).ok_or_else(|| PqcError::Format("wire parse".into()))?).to_string(),
            });
        }
        0x01 => {
            let data = plain.get(1..).ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 42 { return Ok(()); }
            let chunk_size = u32::from_le_bytes(data.get(..4).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("chunk_size parse failed".into()))?);
            let total_chunks = u32::from_le_bytes(data.get(4..8).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("total_chunks parse failed".into()))?);
            if total_chunks > 65536 || chunk_size > 1_048_576 { return Ok(()); }
            let merkle_root: [u8; 32] = data.get(8..40).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("FileStart merkle_root parse failed".into()))?;
            let name_len_raw = u16::from_le_bytes(data.get(40..42).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("name_len parse failed".into()))?);
            let name_len = usize::from(name_len_raw);
            let name_end = 42usize.checked_add(name_len).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if name_len > 512 || data.len() < name_end { return Ok(()); }
            let name = String::from_utf8_lossy(data.get(42..name_end).ok_or_else(|| PqcError::Format("wire parse".into()))?).to_string();
            _ = tx.send(NetEvent::FileStartRx {
                from: from.to_owned(), name, total_chunks, chunk_size, merkle_root,
            });
        }
        0x02 => {
            let data = plain.get(1..).ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 8 { return Ok(()); }
            let chunk_idx = u32::from_le_bytes(data.get(..4).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("chunk_idx parse failed".into()))?);
            let data_len_raw = u32::from_le_bytes(data.get(4..8).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("FileChunk data_len parse failed".into()))?);
            let data_len = usize::try_from(data_len_raw).unwrap_or(usize::MAX);
            if data_len > 1_048_576 { return Ok(()); }
            let chunk_end = 8usize.checked_add(data_len).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            let hash_end = chunk_end.checked_add(32).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            let needed = hash_end.checked_add(2).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if data.len() < needed { return Ok(()); }
            let chunk_data = data.get(8..chunk_end).ok_or_else(|| PqcError::Format("wire parse".into()))?.to_vec();
            let leaf_hash: [u8; 32] = data.get(chunk_end..hash_end).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("leaf_hash parse failed".into()))?;
            let proof_len_raw = u16::from_le_bytes(data.get(hash_end..needed).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("proof_len parse failed".into()))?);
            let proof_len = usize::from(proof_len_raw);
            let total_needed = needed.checked_add(
                proof_len.checked_mul(32).ok_or_else(|| PqcError::Format("wire overflow".into()))?
            ).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if proof_len > 32 || data.len() < total_needed { return Ok(()); }
            let mut proof = Vec::with_capacity(proof_len);
            for i in 0..proof_len {
                let offset = i.checked_mul(32).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let start = needed.checked_add(offset).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let end = start.checked_add(32).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let mut p = [0u8; 32];
                p.copy_from_slice(data.get(start..end).ok_or_else(|| PqcError::Format("wire parse".into()))?);
                proof.push(p);
            }
            _ = tx.send(NetEvent::FileChunkRx {
                from: from.to_owned(), data: chunk_data, chunk_idx, leaf_hash, proof,
            });
        }
        0x03 => {
            let data = plain.get(1..).ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 32 { return Ok(()); }
            let merkle_root: [u8; 32] = data.get(..32).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("FileEnd merkle_root parse failed".into()))?;
            _ = tx.send(NetEvent::FileEndRx { from: from.to_owned(), merkle_root });
        }
        0x04 => {
            let data = plain.get(1..).ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 34 { return Ok(()); }
            let merkle_root: [u8; 32] = data.get(..32).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("FileResume merkle_root parse failed".into()))?;
            let count_raw = u16::from_le_bytes(data.get(32..34).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("FileResume count parse failed".into()))?);
            let count = usize::from(count_raw);
            let count_needed = 34usize.checked_add(
                count.checked_mul(4).ok_or_else(|| PqcError::Format("wire overflow".into()))?
            ).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if count > 65536 || data.len() < count_needed { return Ok(()); }
            let mut received_chunks = Vec::with_capacity(count);
            for i in 0..count {
                let offset = i.checked_mul(4).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let start = 34usize.checked_add(offset).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let end = start.checked_add(4).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
                let c = u32::from_le_bytes(data.get(start..end).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                    .map_err(|_e| PqcError::Format("FileResume chunk parse failed".into()))?);
                received_chunks.push(c);
            }
            _ = tx.send(NetEvent::FileResumeRx { from: from.to_owned(), merkle_root, received_chunks });
        }
        0x05 => {
            let data = plain.get(1..).ok_or_else(|| PqcError::Format("wire parse".into()))?;
            if data.len() < 4 { return Ok(()); }
            let kp_len_raw = u32::from_le_bytes(data.get(..4).ok_or_else(|| PqcError::Format("wire parse".into()))?.try_into()
                .map_err(|_e| PqcError::Format("KP len parse failed".into()))?);
            let kp_len = usize::try_from(kp_len_raw).unwrap_or(usize::MAX);
            let kp_end = 4usize.checked_add(kp_len).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
            if kp_len > 10_000 || data.len() < kp_end { return Ok(()); }
            let kp_data = data.get(4..kp_end).ok_or_else(|| PqcError::Format("wire parse".into()))?.to_vec();
            _ = tx.send(NetEvent::KeyPackageRx { from: from.to_owned(), data: kp_data });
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
    d.extend_from_slice(&u16::try_from(bundle.mlkem_public.len()).unwrap_or(u16::MAX).to_le_bytes());
    d.extend_from_slice(&bundle.mlkem_public);
    d.extend_from_slice(&bundle.x25519_public);
    d.extend_from_slice(&bundle.prekey_id.to_le_bytes());
    d.extend_from_slice(&bundle.expires_at.to_le_bytes());
    d.extend_from_slice(&bundle.nonce);
    d.extend_from_slice(&u16::try_from(bundle.signature.len()).unwrap_or(u16::MAX).to_le_bytes());
    d.extend_from_slice(&bundle.signature);
    d
}

/// Deserialize a `PreKeyBundle` from wire bytes.
pub(super) fn de_bundle(d: &[u8]) -> Result<PreKeyBundle, PqcError> {
    let e = || Err(PqcError::Format("PreKeyBundle parse failed".into()));
    let mut p: usize = 0;
    let ml_len_raw = u16::from_le_bytes(
        d.get(p..p.checked_add(2).ok_or_else(|| PqcError::Format("wire overflow".into()))?)
            .ok_or_else(|| PqcError::Format("wire parse".into()))?
            .try_into()
            .map_err(|_e| PqcError::Format("ml_len".into()))?,
    );
    let ml_len = usize::from(ml_len_raw);
    p = p.checked_add(2).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let needed0 = p
        .checked_add(ml_len).ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(32).ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(4).ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(8).ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(16).ok_or_else(|| PqcError::Format("wire overflow".into()))?
        .checked_add(2).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    if d.len() < needed0 { return e(); }
    let ml_pk_end = p.checked_add(ml_len).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let ml_pk = d.get(p..ml_pk_end).ok_or_else(|| PqcError::Format("wire parse".into()))?.to_vec();
    p = ml_pk_end;
    let xp_end = p.checked_add(32).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let xp: [u8; 32] = d.get(p..xp_end).ok_or_else(|| PqcError::Format("wire parse".into()))?
        .try_into()
        .map_err(|_e| PqcError::Format("xp parse".into()))?;
    p = xp_end;
    let pid_end = p.checked_add(4).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let pid = u32::from_le_bytes(
        d.get(p..pid_end).ok_or_else(|| PqcError::Format("wire parse".into()))?
            .try_into()
            .map_err(|_e| PqcError::Format("pid parse".into()))?,
    );
    p = pid_end;
    let exp_end = p.checked_add(8).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let exp = u64::from_le_bytes(
        d.get(p..exp_end).ok_or_else(|| PqcError::Format("wire parse".into()))?
            .try_into()
            .map_err(|_e| PqcError::Format("exp parse".into()))?,
    );
    p = exp_end;
    let nonce_end = p.checked_add(16).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(d.get(p..nonce_end).ok_or_else(|| PqcError::Format("wire parse".into()))?);
    p = nonce_end;
    let sl_raw = u16::from_le_bytes(
        d.get(p..p.checked_add(2).ok_or_else(|| PqcError::Format("wire overflow".into()))?)
            .ok_or_else(|| PqcError::Format("wire parse".into()))?
            .try_into()
            .map_err(|_e| PqcError::Format("sl".into()))?,
    );
    let sl = usize::from(sl_raw);
    p = p.checked_add(2).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    let sig_end = p.checked_add(sl).ok_or_else(|| PqcError::Format("wire overflow".into()))?;
    if d.len() < sig_end { return e(); }
    let sig = d.get(p..sig_end).ok_or_else(|| PqcError::Format("wire parse".into()))?.to_vec();
    Ok(PreKeyBundle { mlkem_public: ml_pk, x25519_public: xp, prekey_id: pid, expires_at: exp, nonce, signature: sig })
}

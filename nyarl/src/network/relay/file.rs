//! 中继文件存储服务 — 文件上传/下载/删除

use crate::network::relay::crypto::{
    now_ms, relay_decrypt, relay_encrypt, save_relay_rooms, RelayDb, RoomRegistry,
};
use crate::network::relay::protocol::*;
use crate::network::relay::room::verify_member_signature;
use crate::network::transport;
use crate::service::storage_trait::FileMeta;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

const MAX_CHUNK_OVERHEAD: usize = 256;

async fn read_command_payload(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: &transport::Channel,
    initial_payload: &[u8],
) -> Result<Vec<u8>, String> {
    if initial_payload.is_empty() {
        transport::recv(stream, tk).await.map_err(|e| e.to_string())
    } else {
        Ok(initial_payload.to_vec())
    }
}

// ── 文件存储辅助函数 ──

/// 文件存储目录: <数据根>/relay-files-{room_id_hex}/{file_id_hex}/
fn file_store_dir(rid: &[u8; 32], fid: &[u8; 16]) -> std::path::PathBuf {
    crate::network::relay::paths::files_dir_at(&crate::brand::data_root(), &hex::encode(rid))
        .join(hex::encode(fid))
}

fn ensure_file_dir(rid: &[u8; 32], fid: &[u8; 16]) -> Result<std::path::PathBuf, String> {
    let dir = file_store_dir(rid, fid);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create file dir: {e}"))?;
    Ok(dir)
}

fn file_meta_key(rid: &[u8; 32], fid_hex: &str) -> String {
    format!("relay:file_meta:{}:{fid_hex}", hex::encode(rid))
}

fn write_file_chunk(
    rid: &[u8; 32],
    fid: &[u8; 16],
    chunk_idx: u32,
    data: &[u8],
    relay_key: &[u8; 32],
) -> Result<(), String> {
    let dir = ensure_file_dir(rid, fid)?;
    let path = dir.join(format!("chunk_{chunk_idx:04}"));
    let encrypted = crate::crypto::sealed_box::seal(relay_key, data);
    std::fs::write(&path, encrypted).map_err(|e| format!("write chunk: {e}"))
}

fn read_file_chunk(
    rid: &[u8; 32],
    fid: &[u8; 16],
    chunk_idx: u32,
    relay_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let dir = file_store_dir(rid, fid);
    let path = dir.join(format!("chunk_{chunk_idx:04}"));
    let encrypted = std::fs::read(&path).map_err(|e| format!("read chunk: {e}"))?;
    crate::crypto::sealed_box::open(relay_key, &encrypted)
        .map_err(|e| format!("decrypt chunk: {e:?}"))
}

// ── 文件元数据 fjall 存储 ──

fn save_file_meta(
    db: &RelayDb,
    relay_key: &[u8; 32],
    rid: &[u8; 32],
    meta: &FileMeta,
) -> Result<(), String> {
    let json = serde_json::to_string(meta).map_err(|e| format!("serialize file meta: {e}"))?;
    let enc = relay_encrypt(relay_key, json.as_bytes());
    let k = file_meta_key(rid, &meta.file_id_hex);
    db.insert(k.as_bytes(), &enc)
        .map(|_| ())
        .map_err(|e| format!("save file meta: {e}"))
}

fn load_file_metas(db: &RelayDb, relay_key: &[u8; 32], rid: &[u8; 32]) -> Vec<FileMeta> {
    let prefix = format!("relay:file_meta:{}:", hex::encode(rid));
    let mut metas = Vec::new();
    if let Ok(items) = db.scan_prefix(prefix.as_bytes()) {
        for (_k, v) in &items {
            if let Some(plain) = relay_decrypt(relay_key, v) {
                if let Ok(meta) = serde_json::from_slice::<FileMeta>(&plain) {
                    if meta.completed {
                        metas.push(meta);
                    }
                }
            }
        }
    }
    metas.sort_by_key(|m| m.ts);
    metas
}

fn load_file_meta(
    db: &RelayDb,
    relay_key: &[u8; 32],
    rid: &[u8; 32],
    fid: &[u8; 16],
) -> Result<Option<FileMeta>, String> {
    let key = file_meta_key(rid, &hex::encode(fid));
    let Some(value) = db
        .get(key.as_bytes())
        .map_err(|e| format!("load file meta: {e}"))?
    else {
        return Ok(None);
    };
    let plain =
        relay_decrypt(relay_key, &value).ok_or_else(|| "decrypt file meta failed".to_owned())?;
    let meta =
        serde_json::from_slice::<FileMeta>(&plain).map_err(|e| format!("parse file meta: {e}"))?;
    Ok(Some(meta))
}

fn expected_chunk_max_len(meta: &FileMeta, chunk_idx: u32) -> Result<usize, String> {
    let chunk_size =
        usize::try_from(meta.chunk_size).map_err(|_err| "chunk_size too large".to_owned())?;
    if meta.total_chunks == 0 || meta.chunk_size == 0 {
        return Err("invalid file meta chunk layout".into());
    }
    let last_idx = meta.total_chunks.saturating_sub(1);
    let base = if chunk_idx == last_idx {
        let rem_u64 = meta
            .size
            .checked_rem(u64::from(meta.chunk_size))
            .ok_or_else(|| "file size remainder failed".to_owned())?;
        let rem =
            usize::try_from(rem_u64).map_err(|_err| "file size remainder too large".to_owned())?;
        if rem == 0 {
            chunk_size
        } else {
            rem
        }
    } else {
        chunk_size
    };
    base.checked_add(MAX_CHUNK_OVERHEAD)
        .ok_or_else(|| "chunk size overflow".to_owned())
}

fn validate_uploaded_file(
    rid: &[u8; 32],
    fid: &[u8; 16],
    meta: &FileMeta,
    relay_key: &[u8; 32],
) -> Result<(), String> {
    let dir = file_store_dir(rid, fid);
    if !dir.exists() {
        return Err("file chunk dir missing".into());
    }
    for idx in 0..meta.total_chunks {
        let path = dir.join(format!("chunk_{idx:04}"));
        if !path.exists() {
            return Err(format!("missing chunk file {idx}"));
        }
        let data = read_file_chunk(rid, fid, idx, relay_key)?;
        let max_len = expected_chunk_max_len(meta, idx)?;
        if data.is_empty() || data.len() > max_len {
            return Err(format!("chunk {idx} size invalid"));
        }
    }
    let dir_chunk_count = std::fs::read_dir(&dir)
        .map_err(|e| format!("read chunk dir: {e}"))?
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("chunk_"))
        .count();
    let expected =
        usize::try_from(meta.total_chunks).map_err(|_err| "total_chunks too large".to_owned())?;
    if dir_chunk_count != expected {
        return Err(format!(
            "chunk count mismatch: expected={expected}, actual={dir_chunk_count}"
        ));
    }
    let expected_hash = meta
        .root_hash
        .as_ref()
        .ok_or_else(|| "root_hash missing".to_owned())?;
    let expected_hash = hex::decode(expected_hash).map_err(|e| format!("decode root_hash: {e}"))?;
    if expected_hash.len() != 32 {
        return Err("root_hash length invalid".into());
    }
    // The relay stores end-to-end encrypted chunks and cannot verify a plaintext hash.
    // The receiving client verifies this signed hash after decrypting all chunks.
    Ok(())
}

// ── 文件协议处理器 ──

pub(super) async fn handle_file_upload_init(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    // 格式: [sender:32][room_id:32][file_id:16][sig:64][name_len:2][name:N][size:8][chunk_size:4][total_chunks:4][wk_len:2][wk:M]
    const HDR_MIN: usize = 32 + 32 + 16 + 64 + 2 + 8 + 4 + 4 + 2; // 162
    if plain.len() < HDR_MIN {
        return Err("upload_init too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("upload_init: no sender")?)
        .map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("upload_init: no room_id")?)
        .map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(plain.get(64..80).ok_or("upload_init: no file_id")?)
        .map_err(|_e| "fid parse".to_owned())?;
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(80..144).ok_or("upload_init: no sig")?)
            .map_err(|_e| "sig parse".to_owned())?;
    let name_len_raw = u16::from_le_bytes(
        <[u8; 2]>::try_from(plain.get(144..146).ok_or("upload_init: no name_len")?)
            .map_err(|_e| "name_len parse".to_owned())?,
    );
    let name_len = usize::from(name_len_raw);
    let name_end = 146_usize
        .checked_add(name_len)
        .ok_or("upload_init: name_len overflow")?;
    let fields_after_name = 8_usize
        .checked_add(4)
        .and_then(|v| v.checked_add(4))
        .and_then(|v| v.checked_add(2))
        .ok_or("fields overflow".to_owned())?;
    let total_needed = name_end
        .checked_add(fields_after_name)
        .ok_or("upload_init: total overflow")?;
    if total_needed > plain.len() {
        return Err("upload_init name truncated".into());
    }
    let name = String::from_utf8_lossy(plain.get(146..name_end).ok_or("upload_init: no name")?)
        .to_string();
    let mut pos = name_end;
    let file_size = u64::from_le_bytes(
        <[u8; 8]>::try_from(
            plain
                .get(pos..pos.checked_add(8).ok_or("pos overflow")?)
                .ok_or("upload_init: no size")?,
        )
        .map_err(|_e| "size parse".to_owned())?,
    );
    pos = pos.checked_add(8).ok_or("pos overflow")?;
    let chunk_size = u32::from_le_bytes(
        <[u8; 4]>::try_from(
            plain
                .get(pos..pos.checked_add(4).ok_or("pos overflow")?)
                .ok_or("upload_init: no chunk_size")?,
        )
        .map_err(|_e| "chunk_size parse".to_owned())?,
    );
    pos = pos.checked_add(4).ok_or("pos overflow")?;
    let total_chunks = u32::from_le_bytes(
        <[u8; 4]>::try_from(
            plain
                .get(pos..pos.checked_add(4).ok_or("pos overflow")?)
                .ok_or("upload_init: no total_chunks")?,
        )
        .map_err(|_e| "total_chunks parse".to_owned())?,
    );
    pos = pos.checked_add(4).ok_or("pos overflow")?;
    let wk_len_raw = u16::from_le_bytes(
        <[u8; 2]>::try_from(
            plain
                .get(pos..pos.checked_add(2).ok_or("pos overflow")?)
                .ok_or("upload_init: no wk_len")?,
        )
        .map_err(|_e| "wk_len parse".to_owned())?,
    );
    let wk_len = usize::from(wk_len_raw);
    pos = pos.checked_add(2).ok_or("pos overflow")?;
    let wk_end = pos.checked_add(wk_len).ok_or("wk_len overflow")?;
    if wk_end > plain.len() {
        return Err("upload_init wrapped_key truncated".into());
    }
    let wrapped_key = plain.get(pos..wk_end).ok_or("upload_init: no wk")?.to_vec();
    pos = wk_end;

    if plain.get(pos).copied() != Some(32) {
        return Err("upload_init root_hash missing".into());
    }
    let rh_start = pos.checked_add(1).ok_or("rh_start overflow")?;
    let rh_end = rh_start.checked_add(32).ok_or("rh_end overflow")?;
    if rh_end != plain.len() {
        return Err("upload_init trailing data".into());
    }
    let rh = plain
        .get(rh_start..rh_end)
        .ok_or("upload_init: no root_hash")?;
    let mut root_hash_bytes = [0u8; 32];
    root_hash_bytes.copy_from_slice(rh);

    if crate::service::file::sanitize_download_basename(&name).is_err() {
        return Err("upload_init invalid file name".into());
    }
    if chunk_size != crate::service::file::ROOM_FILE_CHUNK_SIZE {
        return Err("upload_init unsupported chunk_size".into());
    }
    let expected_chunks = if file_size == 0 {
        0
    } else {
        u32::try_from(file_size.div_ceil(u64::from(chunk_size)))
            .map_err(|_e| "upload_init too many chunks".to_owned())?
    };
    if total_chunks != expected_chunks || total_chunks > 65_536 {
        return Err("upload_init inconsistent chunk layout".into());
    }
    if wrapped_key.is_empty() || wrapped_key.len() > 4096 {
        return Err("upload_init wrapped_key length invalid".into());
    }

    // 验证签名: sign(file_id || room_id || sender || name || size || chunk_size)
    let lock = rooms.lock().await;
    let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
    let (_, pk) = room
        .members
        .get(&sender)
        .ok_or_else(|| "sender not in room".to_owned())?;

    // 检查大小限制：房间未配限额时也必须有一个硬上限，否则任一成员都能堆满磁盘。
    // 配置值只能把上限调小，不能取消硬上限。
    const HARD_MAX_FILE_SIZE: u64 = 512 * 1024 * 1024;
    const HARD_MAX_ROOM_TOTAL: u64 = 2 * 1024 * 1024 * 1024;
    let file_limit = if room.config.max_file_size > 0 {
        room.config.max_file_size.min(HARD_MAX_FILE_SIZE)
    } else {
        HARD_MAX_FILE_SIZE
    };
    let room_total = room.file_total_size.saturating_add(file_size);
    if file_size > file_limit || room_total > HARD_MAX_ROOM_TOTAL {
        drop(lock);
        transport::send(stream, &tk, &[0x01])
            .await
            .map_err(|e| e.to_string())?;
        return Err("file exceeds room storage quota".into());
    }
    let identity_pk = *pk;
    drop(lock);

    let peer_pk = VerifyingKey::from_bytes(&identity_pk).map_err(|_e| "invalid pk".to_owned())?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_e| "invalid sig".to_owned())?;
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(&fid);
    sig_payload.extend_from_slice(&rid);
    sig_payload.extend_from_slice(&sender);
    sig_payload.extend_from_slice(name.as_bytes());
    sig_payload.extend_from_slice(&file_size.to_le_bytes());
    sig_payload.extend_from_slice(&chunk_size.to_le_bytes());
    sig_payload.extend_from_slice(&total_chunks.to_le_bytes());
    sig_payload.extend_from_slice(&wrapped_key);
    sig_payload.extend_from_slice(&root_hash_bytes);
    peer_pk
        .verify(&sig_payload, &sig)
        .map_err(|_e| "signature verification failed".to_owned())?;

    // 确保文件目录存在
    _ = ensure_file_dir(&rid, &fid)?;

    // 保存文件元数据（pending，等 upload_done 再确认）
    let meta = FileMeta {
        file_id_hex: hex::encode(fid),
        name,
        size: file_size,
        total_chunks,
        chunk_size,
        ts: now_ms() / 1000,
        uploader: hex::encode(sender),
        wrapped_key: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &wrapped_key,
        ),
        root_hash: Some(hex::encode(root_hash_bytes)),
        completed: false,
    };
    save_file_meta(db, rk, &rid, &meta)?;

    transport::send(stream, &tk, &[0x00])
        .await
        .map_err(|e| e.to_string())
}

pub(super) async fn handle_file_upload_data(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    // 格式: [sender:32][room_id:32][file_id:16][chunk_idx:4][sig:64][data(N)]
    if plain.len() < 32 + 32 + 16 + 4 + 64 {
        return Err("upload_data too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("upload_data too short")?)
        .map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("upload_data too short")?)
        .map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(plain.get(64..80).ok_or("upload_data too short")?)
        .map_err(|_e| "fid parse".to_owned())?;
    let chunk_idx = u32::from_le_bytes(
        <[u8; 4]>::try_from(plain.get(80..84).ok_or("upload_data too short")?)
            .map_err(|_e| "chunk_idx parse".to_owned())?,
    );
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(84..148).ok_or("upload_data too short")?)
            .map_err(|_e| "sig parse".to_owned())?;
    let data = plain.get(148..).ok_or("upload_data too short")?.to_vec();

    let meta =
        load_file_meta(db, rk, &rid, &fid)?.ok_or_else(|| "file meta not found".to_owned())?;

    // 验证发送者是房间成员，且分片内容由该成员签名。
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        let chunk_idx_bytes = chunk_idx.to_le_bytes();
        if let Err(e) = verify_member_signature(
            room,
            &sender,
            CMD_FILE_UPLOAD_DATA,
            &[&sender, &rid, &fid, &chunk_idx_bytes, &data],
            &sig_bytes,
        ) {
            transport::send(stream, &tk, &[0x01])
                .await
                .map_err(|e| e.to_string())?;
            return Err(e);
        }
    }

    if meta.completed {
        transport::send(stream, &tk, &[STATUS_ERR])
            .await
            .map_err(|e| e.to_string())?;
        return Err("file already completed".into());
    }
    if chunk_idx >= meta.total_chunks {
        transport::send(stream, &tk, &[STATUS_ERR])
            .await
            .map_err(|e| e.to_string())?;
        return Err("chunk_idx out of range".into());
    }
    let max_len = expected_chunk_max_len(&meta, chunk_idx)?;
    if data.is_empty() || data.len() > max_len {
        transport::send(stream, &tk, &[STATUS_ERR])
            .await
            .map_err(|e| e.to_string())?;
        return Err("chunk size invalid".into());
    }

    // 写入文件块（双层加密）
    write_file_chunk(&rid, &fid, chunk_idx, &data, rk)?;

    transport::send(stream, &tk, &[STATUS_OK])
        .await
        .map_err(|e| e.to_string())
}

pub(super) async fn handle_file_upload_done(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    // 格式: [sender:32][room_id:32][file_id:16][sig:64]
    if plain.len() < 144 {
        return Err("upload_done too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("upload_done too short")?)
        .map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("upload_done too short")?)
        .map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(plain.get(64..80).ok_or("upload_done too short")?)
        .map_err(|_e| "fid parse".to_owned())?;
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(80..144).ok_or("upload_done too short")?)
            .map_err(|_e| "sig parse".to_owned())?;

    let mut meta =
        load_file_meta(db, rk, &rid, &fid)?.ok_or_else(|| "file meta not found".to_owned())?;
    if meta.completed {
        transport::send(stream, &tk, &[STATUS_ERR])
            .await
            .map_err(|e| e.to_string())?;
        return Err("file already completed".into());
    }

    // 验证签名和成员权限
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        if let Err(e) = verify_member_signature(
            room,
            &sender,
            CMD_FILE_UPLOAD_DONE,
            &[&sender, &rid, &fid],
            &sig_bytes,
        ) {
            transport::send(stream, &tk, &[STATUS_ERR])
                .await
                .map_err(|e| e.to_string())?;
            return Err(e);
        }
    }

    validate_uploaded_file(&rid, &fid, &meta, rk).inspect_err(|_err| {
        let dir = file_store_dir(&rid, &fid);
        if dir.exists() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    })?;

    meta.completed = true;
    save_file_meta(db, rk, &rid, &meta)?;

    {
        let mut lock = rooms.lock().await;
        let room = lock
            .get_mut(&rid)
            .ok_or_else(|| "room not found".to_owned())?;
        room.file_count = room.file_count.saturating_add(1);
        save_relay_rooms(db, rk, &lock)?;
    }

    transport::send(stream, &tk, &[STATUS_OK])
        .await
        .map_err(|e| e.to_string())
}

pub(super) async fn handle_file_list(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    // 格式: [sender:32][room_id:32][sig:64]
    if plain.len() < 128 {
        return Err("file_list too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("file_list too short")?)
        .map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("file_list too short")?)
        .map_err(|_e| "rid parse".to_owned())?;
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(64..128).ok_or("file_list too short")?)
            .map_err(|_e| "sig parse".to_owned())?;

    // 验证是房间成员
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        if let Err(e) =
            verify_member_signature(room, &sender, CMD_FILE_LIST, &[&sender, &rid], &sig_bytes)
        {
            transport::send(stream, &tk, &[0x01])
                .await
                .map_err(|e| e.to_string())?;
            return Err(e);
        }
    }

    let metas = load_file_metas(db, rk, &rid);
    let json = serde_json::to_string(&metas).map_err(|e| format!("json: {e}"))?;
    let data = json.as_bytes();

    // 响应: [0x00][json_len:4][json_data]
    let mut resp = vec![0x00u8];
    resp.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    resp.extend_from_slice(data);
    transport::send(stream, &tk, &resp)
        .await
        .map_err(|e| e.to_string())
}

pub(super) async fn handle_file_download(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    // 格式: [sender:32][room_id:32][file_id:16][chunk_idx:4][sig:64]
    if plain.len() < 148 {
        return Err("file_download too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("file_download too short")?)
        .map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("file_download too short")?)
        .map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(plain.get(64..80).ok_or("file_download too short")?)
        .map_err(|_e| "fid parse".to_owned())?;
    let chunk_idx = u32::from_le_bytes(
        <[u8; 4]>::try_from(plain.get(80..84).ok_or("file_download too short")?)
            .map_err(|_e| "chunk_idx parse".to_owned())?,
    );
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(84..148).ok_or("file_download too short")?)
            .map_err(|_e| "sig parse".to_owned())?;

    // 验证是房间成员
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        let chunk_idx_bytes = chunk_idx.to_le_bytes();
        if let Err(e) = verify_member_signature(
            room,
            &sender,
            CMD_FILE_DOWNLOAD,
            &[&sender, &rid, &fid, &chunk_idx_bytes],
            &sig_bytes,
        ) {
            transport::send(stream, &tk, &[0x01])
                .await
                .map_err(|e| e.to_string())?;
            return Err(e);
        }
    }

    let meta = load_file_meta(db, rk, &rid, &fid)?.ok_or_else(|| "file not found".to_owned())?;
    if !meta.completed {
        transport::send(stream, &tk, &[STATUS_NOT_FOUND])
            .await
            .map_err(|e| e.to_string())?;
        return Err("file not completed".into());
    }
    if chunk_idx >= meta.total_chunks {
        transport::send(stream, &tk, &[STATUS_NOT_FOUND])
            .await
            .map_err(|e| e.to_string())?;
        return Err("chunk not found".into());
    }

    let chunk_data = read_file_chunk(&rid, &fid, chunk_idx, rk)?;

    // 响应: [0x00][data]
    let mut resp = vec![0x00u8];
    resp.extend_from_slice(&chunk_data);
    transport::send(stream, &tk, &resp)
        .await
        .map_err(|e| e.to_string())
}

// ── 0x1B 断点续传 ──

pub(super) async fn handle_file_resume(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    // 格式: [sender:32][room_id:32][file_id:16][sig:64]
    if plain.len() < 144 {
        return Err("file_resume too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("file_resume too short")?)
        .map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("file_resume too short")?)
        .map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(plain.get(64..80).ok_or("file_resume too short")?)
        .map_err(|_e| "fid parse".to_owned())?;
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(80..144).ok_or("file_resume too short")?)
            .map_err(|_e| "sig parse".to_owned())?;

    // 验证是房间成员
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        if let Err(e) = verify_member_signature(
            room,
            &sender,
            CMD_FILE_RESUME,
            &[&sender, &rid, &fid],
            &sig_bytes,
        ) {
            transport::send(stream, &tk, &[0x01])
                .await
                .map_err(|e| e.to_string())?;
            return Err(e);
        }
    }

    let meta = load_file_meta(db, rk, &rid, &fid)?.ok_or_else(|| "file not found".to_owned())?;
    if meta.completed {
        let mut resp = Vec::with_capacity(5);
        resp.push(STATUS_OK);
        resp.extend_from_slice(&0u32.to_le_bytes());
        return transport::send(stream, &tk, &resp)
            .await
            .map_err(|e| e.to_string());
    }

    // 检查磁盘上已有的分块
    let dir = file_store_dir(&rid, &fid);
    let mut chunks = Vec::new();
    if dir.exists() {
        for entry in std::fs::read_dir(&dir)
            .map_err(|e| format!("read dir: {e}"))?
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(rest) = name.strip_prefix("chunk_") {
                if let Ok(idx) = rest.parse::<u32>() {
                    chunks.push(idx);
                }
            }
        }
    }
    chunks.sort_unstable();

    // 响应: [0x00][count:4][idx1:4][idx2:4]...
    let mut resp = Vec::with_capacity(5_usize.saturating_add(chunks.len().saturating_mul(4)));
    resp.push(0x00u8);
    resp.extend_from_slice(
        &u32::try_from(chunks.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for idx in &chunks {
        resp.extend_from_slice(&idx.to_le_bytes());
    }
    transport::send(stream, &tk, &resp)
        .await
        .map_err(|e| e.to_string())
}

// ── 0x1C 文件删除 ──

pub(super) async fn handle_file_delete(
    stream: &mut dyn crate::network::node::AsyncStream,
    tk: transport::Channel,
    initial_payload: &[u8],
    rooms: &RoomRegistry,
    db: &RelayDb,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = read_command_payload(stream, &tk, initial_payload).await?;
    // 格式: [sender:32][room_id:32][file_id:16][sig:64]
    if plain.len() < 32 + 32 + 16 + 64 {
        return Err("file_delete too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(plain.get(..32).ok_or("file_delete too short")?)
        .map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(plain.get(32..64).ok_or("file_delete too short")?)
        .map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(plain.get(64..80).ok_or("file_delete too short")?)
        .map_err(|_e| "fid parse".to_owned())?;
    let sig_bytes: [u8; 64] =
        <[u8; 64]>::try_from(plain.get(80..144).ok_or("file_delete too short")?)
            .map_err(|_e| "sig parse".to_owned())?;

    // 验证签名: sign(file_id || room_id || sender)
    let lock = rooms.lock().await;
    let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
    let (_, pk) = room
        .members
        .get(&sender)
        .ok_or_else(|| "sender not in room".to_owned())?;
    let identity_pk = *pk;
    drop(lock);

    let peer_pk = VerifyingKey::from_bytes(&identity_pk).map_err(|_e| "invalid pk".to_owned())?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_e| "invalid sig".to_owned())?;
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(&fid);
    sig_payload.extend_from_slice(&rid);
    sig_payload.extend_from_slice(&sender);
    peer_pk
        .verify(&sig_payload, &sig)
        .map_err(|_e| "signature verification failed".to_owned())?;

    // 权限检查：上传者、管理员、创建者可以删除
    let fid_hex = hex::encode(fid);
    let sender_hex = hex::encode(sender);
    let lock = rooms.lock().await;
    let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;

    // 查询文件元数据
    let prefix = format!("relay:file_meta:{}:{}", hex::encode(rid), fid_hex);
    let meta_exists = db.get(prefix.as_bytes()).ok().flatten().is_some();

    if !meta_exists {
        transport::send(stream, &tk, &[0x02])
            .await
            .map_err(|e| e.to_string())?;
        return Err("file not found".into());
    }

    // 检查权限
    let is_uploader = {
        // 读取上传者身份
        let meta_key = format!("relay:file_meta:{}:{}", hex::encode(rid), fid_hex);
        if let Ok(Some(v)) = db.get(meta_key.as_bytes()) {
            if let Some(plain) = relay_decrypt(rk, &v) {
                if let Ok(meta) = serde_json::from_slice::<FileMeta>(&plain) {
                    meta.uploader == sender_hex
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        }
    };
    let is_admin = room.config.admin_ids.contains(&sender_hex);
    let is_creator = room.creator == sender;

    if !is_uploader && !is_admin && !is_creator {
        transport::send(stream, &tk, &[0x01])
            .await
            .map_err(|e| e.to_string())?;
        return Err("permission denied".into());
    }
    drop(lock);

    // --- 执行删除 ---
    // 1. 删除元数据
    let meta_key = format!("relay:file_meta:{}:{}", hex::encode(rid), fid_hex);
    _ = db.remove(meta_key.as_bytes());

    // 2. 删除文件分块目录
    let dir = file_store_dir(&rid, &fid);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("remove file dir: {e}"))?;
    }

    // 3. 更新房间文件计数
    let mut lock = rooms.lock().await;
    if let Some(room) = lock.get_mut(&rid) {
        room.file_count = room.file_count.saturating_sub(1);
        save_relay_rooms(db, rk, &lock)?;
    }
    drop(lock);

    // RelayDb 在事务中自动提交，无需 flush
    transport::send(stream, &tk, &[0x00])
        .await
        .map_err(|e| e.to_string())
}

//! 中继文件存储服务 — 文件上传/下载/删除

use tokio::net::TcpStream;
use sled::Db;
use ed25519_dalek::{Verifier as _, VerifyingKey, Signature};
use crate::service::storage_trait::FileMeta;
use crate::network::transport;
use crate::network::relay::crypto::{relay_encrypt, relay_decrypt, save_relay_rooms, now_ms, RoomRegistry};

// ── 文件存储辅助函数 ──

/// 文件存储目录: relay-files-{room_id_hex}/{file_id_hex}/
fn file_store_dir(rid: &[u8; 32], fid: &[u8; 16]) -> std::path::PathBuf {
    std::path::Path::new(&format!("relay-files-{}", hex::encode(rid)))
        .join(hex::encode(fid))
}

fn ensure_file_dir(rid: &[u8; 32], fid: &[u8; 16]) -> Result<std::path::PathBuf, String> {
    let dir = file_store_dir(rid, fid);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create file dir: {e}"))?;
    Ok(dir)
}

fn write_file_chunk(rid: &[u8; 32], fid: &[u8; 16], chunk_idx: u32, data: &[u8], relay_key: &[u8; 32]) -> Result<(), String> {
    let dir = ensure_file_dir(rid, fid)?;
    let path = dir.join(format!("chunk_{chunk_idx:04}"));
    let encrypted = crate::crypto::sealed_box::seal(relay_key, data);
    std::fs::write(&path, encrypted).map_err(|e| format!("write chunk: {e}"))
}

fn read_file_chunk(rid: &[u8; 32], fid: &[u8; 16], chunk_idx: u32, relay_key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let dir = file_store_dir(rid, fid);
    let path = dir.join(format!("chunk_{chunk_idx:04}"));
    let encrypted = std::fs::read(&path).map_err(|e| format!("read chunk: {e}"))?;
    crate::crypto::sealed_box::open(relay_key, &encrypted)
        .map_err(|e| format!("decrypt chunk: {e:?}"))
}

// ── 文件元数据 sled 存储 ──

fn save_file_meta(db: &Db, relay_key: &[u8; 32], rid: &[u8; 32], meta: &FileMeta) {
    if let Ok(json) = serde_json::to_string(meta) {
        let enc = relay_encrypt(db, relay_key, json.as_bytes());
        let k = format!("relay:file_meta:{}:{}", hex::encode(rid), meta.file_id_hex);
        _ = db.insert(k.as_bytes(), enc);
    }
}

fn load_file_metas(db: &Db, relay_key: &[u8; 32], rid: &[u8; 32]) -> Vec<FileMeta> {
    let prefix = format!("relay:file_meta:{}:", hex::encode(rid));
    let mut metas = Vec::new();
    for (_k, v) in db.scan_prefix(prefix.as_bytes()).flatten() {
        if let Some(plain) = relay_decrypt(relay_key, &v) {
            if let Ok(meta) = serde_json::from_slice::<FileMeta>(&plain) {
                metas.push(meta);
            }
        }
    }
    metas.sort_by_key(|m| m.ts);
    metas
}

// ── 文件协议处理器 ──

pub(super) async fn handle_file_upload_init(
    stream: &mut TcpStream,
    tk: [u8; 32],
    rooms: &RoomRegistry,
    db: &Db,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = transport::recv(stream, &tk).await.map_err(|e| e.to_string())?;
    // 格式: [sender:32][room_id:32][file_id:16][sig:64][name_len:2][name:N][size:8][chunk_size:4][total_chunks:4][wk_len:2][wk:M]
    const HDR_MIN: usize = 32 + 32 + 16 + 64 + 2 + 8 + 4 + 4 + 2; // 162
    if plain.len() < HDR_MIN {
        return Err("upload_init too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(..32).ok_or("upload_init: no sender")?
    ).map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(32..64).ok_or("upload_init: no room_id")?
    ).map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(
        plain.get(64..80).ok_or("upload_init: no file_id")?
    ).map_err(|_e| "fid parse".to_owned())?;
    let sig_bytes: [u8; 64] = <[u8; 64]>::try_from(
        plain.get(80..144).ok_or("upload_init: no sig")?
    ).map_err(|_e| "sig parse".to_owned())?;
    let name_len_raw = u16::from_le_bytes(
        <[u8; 2]>::try_from(plain.get(144..146).ok_or("upload_init: no name_len")?)
            .map_err(|_e| "name_len parse".to_owned())?
    );
    let name_len = usize::from(name_len_raw);
    let name_end = 146_usize.checked_add(name_len).ok_or("upload_init: name_len overflow")?;
    let fields_after_name = 8_usize.checked_add(4).and_then(|v| v.checked_add(4)).and_then(|v| v.checked_add(2)).ok_or("fields overflow".to_owned())?;
    let total_needed = name_end.checked_add(fields_after_name).ok_or("upload_init: total overflow")?;
    if total_needed > plain.len() {
        return Err("upload_init name truncated".into());
    }
    let name = String::from_utf8_lossy(
        plain.get(146..name_end).ok_or("upload_init: no name")?
    ).to_string();
    let mut pos = name_end;
    let file_size = u64::from_le_bytes(
        <[u8; 8]>::try_from(
            plain.get(pos..pos.checked_add(8).ok_or("pos overflow")?).ok_or("upload_init: no size")?
        ).map_err(|_e| "size parse".to_owned())?
    );
    pos = pos.checked_add(8).ok_or("pos overflow")?;
    let chunk_size = u32::from_le_bytes(
        <[u8; 4]>::try_from(
            plain.get(pos..pos.checked_add(4).ok_or("pos overflow")?).ok_or("upload_init: no chunk_size")?
        ).map_err(|_e| "chunk_size parse".to_owned())?
    );
    pos = pos.checked_add(4).ok_or("pos overflow")?;
    let total_chunks = u32::from_le_bytes(
        <[u8; 4]>::try_from(
            plain.get(pos..pos.checked_add(4).ok_or("pos overflow")?).ok_or("upload_init: no total_chunks")?
        ).map_err(|_e| "total_chunks parse".to_owned())?
    );
    pos = pos.checked_add(4).ok_or("pos overflow")?;
    let wk_len_raw = u16::from_le_bytes(
        <[u8; 2]>::try_from(
            plain.get(pos..pos.checked_add(2).ok_or("pos overflow")?).ok_or("upload_init: no wk_len")?
        ).map_err(|_e| "wk_len parse".to_owned())?
    );
    let wk_len = usize::from(wk_len_raw);
    pos = pos.checked_add(2).ok_or("pos overflow")?;
    let wk_end = pos.checked_add(wk_len).ok_or("wk_len overflow")?;
    if wk_end > plain.len() {
        return Err("upload_init wrapped_key truncated".into());
    }
    let wrapped_key = plain.get(pos..wk_end).ok_or("upload_init: no wk")?.to_vec();
    pos = wk_end;

    // 可选 root_hash: [root_hash_len:1][root_hash:N]
    let root_hash = if pos < plain.len() && plain.get(pos).copied() == Some(32)
        && pos.checked_add(1).and_then(|p| p.checked_add(32)).is_some_and(|end| end <= plain.len())
    {
        let rh_start = pos.checked_add(1).ok_or("rh_start overflow")?;
        let rh_end = rh_start.checked_add(32).ok_or("rh_end overflow")?;
        let rh = plain.get(rh_start..rh_end).ok_or("upload_init: no root_hash")?;
        Some(hex::encode(rh))
    } else {
        None  // 旧客户端不发送 root_hash
    };

    // 验证签名: sign(file_id || room_id || sender || name || size || chunk_size)
    let lock = rooms.lock().await;
    let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
    let (_, pk) = room.members.get(&sender).ok_or_else(|| "sender not in room".to_owned())?;

    // 检查大小限制
    if room.config.max_file_size > 0 && file_size > room.config.max_file_size {
        drop(lock);
        transport::send(stream, &tk, &[0x01]).await.map_err(|e| e.to_string())?;
        return Err("file exceeds max_file_size".into());
    }
    let identity_pk = *pk;
    drop(lock);

    let peer_pk = VerifyingKey::from_bytes(&identity_pk)
        .map_err(|_e| "invalid pk".to_owned())?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_e| "invalid sig".to_owned())?;
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(&fid);
    sig_payload.extend_from_slice(&rid);
    sig_payload.extend_from_slice(&sender);
    sig_payload.extend_from_slice(name.as_bytes());
    sig_payload.extend_from_slice(&file_size.to_le_bytes());
    sig_payload.extend_from_slice(&chunk_size.to_le_bytes());
    peer_pk.verify(&sig_payload, &sig)
        .map_err(|_e| "signature verification failed".to_owned())?;

    // 确保文件目录存在
    _ = ensure_file_dir(&rid, &fid)?;

    // 保存文件元数据（暂存，等 upload_done 再确认）
    let meta = FileMeta {
        file_id_hex: hex::encode(fid),
        name,
        size: file_size,
        total_chunks,
        chunk_size,
        ts: now_ms() / 1000,
        uploader: hex::encode(sender),
        wrapped_key: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &wrapped_key),
        root_hash,
    };
    save_file_meta(db, rk, &rid, &meta);

    transport::send(stream, &tk, &[0x00]).await.map_err(|e| e.to_string())
}

pub(super) async fn handle_file_upload_data(
    stream: &mut TcpStream,
    tk: [u8; 32],
    rooms: &RoomRegistry,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = transport::recv(stream, &tk).await.map_err(|e| e.to_string())?;
    // 格式: [sender:32][room_id:32][file_id:16][chunk_idx:4][data(N)]
    if plain.len() < 32+32+16+4 {
        return Err("upload_data too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(..32).ok_or("upload_data too short")?
    ).map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(32..64).ok_or("upload_data too short")?
    ).map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(
        plain.get(64..80).ok_or("upload_data too short")?
    ).map_err(|_e| "fid parse".to_owned())?;
    let chunk_idx = u32::from_le_bytes(
        <[u8; 4]>::try_from(plain.get(80..84).ok_or("upload_data too short")?)
            .map_err(|_e| "chunk_idx parse".to_owned())?
    );
    let data = plain.get(84..).ok_or("upload_data too short")?.to_vec();

    // 验证发送者是房间成员
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        if !room.members.contains_key(&sender) {
            transport::send(stream, &tk, &[0x01]).await.map_err(|e| e.to_string())?;
            return Err("sender not in room".into());
        }
    }

    // 写入文件块（双层加密）
    write_file_chunk(&rid, &fid, chunk_idx, &data, rk)?;

    transport::send(stream, &tk, &[0x00]).await.map_err(|e| e.to_string())
}

pub(super) async fn handle_file_upload_done(
    stream: &mut TcpStream,
    tk: [u8; 32],
    rooms: &RoomRegistry,
    db: &Db,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = transport::recv(stream, &tk).await.map_err(|e| e.to_string())?;
    // 格式: [sender:32][room_id:32][file_id:16]
    if plain.len() < 80 {
        return Err("upload_done too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(..32).ok_or("upload_done too short")?
    ).map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(32..64).ok_or("upload_done too short")?
    ).map_err(|_e| "rid parse".to_owned())?;
    let _fid: [u8; 16] = <[u8; 16]>::try_from(
        plain.get(64..80).ok_or("upload_done too short")?
    ).map_err(|_e| "fid parse".to_owned())?;

    // 验证并更新房间文件计数
    {
        let mut lock = rooms.lock().await;
        let room = lock.get_mut(&rid).ok_or_else(|| "room not found".to_owned())?;
        if !room.members.contains_key(&sender) {
            transport::send(stream, &tk, &[0x01]).await.map_err(|e| e.to_string())?;
            return Err("sender not in room".into());
        }
        room.file_count = room.file_count.saturating_add(1);
        save_relay_rooms(db, rk, &lock);
    }

    transport::send(stream, &tk, &[0x00]).await.map_err(|e| e.to_string())
}

pub(super) async fn handle_file_list(
    stream: &mut TcpStream,
    tk: [u8; 32],
    rooms: &RoomRegistry,
    db: &Db,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = transport::recv(stream, &tk).await.map_err(|e| e.to_string())?;
    // 格式: [sender:32][room_id:32]
    if plain.len() < 64 {
        return Err("file_list too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(..32).ok_or("file_list too short")?
    ).map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(32..64).ok_or("file_list too short")?
    ).map_err(|_e| "rid parse".to_owned())?;

    // 验证是房间成员
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        if !room.members.contains_key(&sender) {
            transport::send(stream, &tk, &[0x01]).await.map_err(|e| e.to_string())?;
            return Err("sender not in room".into());
        }
    }

    let metas = load_file_metas(db, rk, &rid);
    let json = serde_json::to_string(&metas).map_err(|e| format!("json: {e}"))?;
    let data = json.as_bytes();

    // 响应: [0x00][json_len:4][json_data]
    let mut resp = vec![0x00u8];
    resp.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    resp.extend_from_slice(data);
    transport::send(stream, &tk, &resp).await.map_err(|e| e.to_string())
}

pub(super) async fn handle_file_download(
    stream: &mut TcpStream,
    tk: [u8; 32],
    rooms: &RoomRegistry,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = transport::recv(stream, &tk).await.map_err(|e| e.to_string())?;
    // 格式: [sender:32][room_id:32][file_id:16][chunk_idx:4]
    if plain.len() < 84 {
        return Err("file_download too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(..32).ok_or("file_download too short")?
    ).map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(32..64).ok_or("file_download too short")?
    ).map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(
        plain.get(64..80).ok_or("file_download too short")?
    ).map_err(|_e| "fid parse".to_owned())?;
    let chunk_idx = u32::from_le_bytes(
        <[u8; 4]>::try_from(plain.get(80..84).ok_or("file_download too short")?)
            .map_err(|_e| "chunk_idx parse".to_owned())?
    );

    // 验证是房间成员
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        if !room.members.contains_key(&sender) {
            transport::send(stream, &tk, &[0x01]).await.map_err(|e| e.to_string())?;
            return Err("sender not in room".into());
        }
    }

    let chunk_data = read_file_chunk(&rid, &fid, chunk_idx, rk)?;

    // 响应: [0x00][data]
    let mut resp = vec![0x00u8];
    resp.extend_from_slice(&chunk_data);
    transport::send(stream, &tk, &resp).await.map_err(|e| e.to_string())
}

// ── 0x1B 断点续传 ──

pub(super) async fn handle_file_resume(
    stream: &mut TcpStream,
    tk: [u8; 32],
    rooms: &RoomRegistry,
) -> Result<(), String> {
    let plain = transport::recv(stream, &tk).await.map_err(|e| e.to_string())?;
    // 格式: [sender:32][room_id:32][file_id:16]
    if plain.len() < 80 {
        return Err("file_resume too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(..32).ok_or("file_resume too short")?
    ).map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(32..64).ok_or("file_resume too short")?
    ).map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(
        plain.get(64..80).ok_or("file_resume too short")?
    ).map_err(|_e| "fid parse".to_owned())?;

    // 验证是房间成员
    {
        let lock = rooms.lock().await;
        let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
        if !room.members.contains_key(&sender) {
            transport::send(stream, &tk, &[0x01]).await.map_err(|e| e.to_string())?;
            return Err("sender not in room".into());
        }
    }

    // 检查磁盘上已有的分块
    let dir = file_store_dir(&rid, &fid);
    let mut chunks = Vec::new();
    if dir.exists() {
        for entry in std::fs::read_dir(&dir).map_err(|e| format!("read dir: {e}"))?.flatten() {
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
    resp.extend_from_slice(&u32::try_from(chunks.len()).unwrap_or(u32::MAX).to_le_bytes());
    for idx in &chunks {
        resp.extend_from_slice(&idx.to_le_bytes());
    }
    transport::send(stream, &tk, &resp).await.map_err(|e| e.to_string())
}

// ── 0x1C 文件删除 ──

pub(super) async fn handle_file_delete(
    stream: &mut TcpStream,
    tk: [u8; 32],
    rooms: &RoomRegistry,
    db: &Db,
    rk: &[u8; 32],
) -> Result<(), String> {
    let plain = transport::recv(stream, &tk).await.map_err(|e| e.to_string())?;
    // 格式: [sender:32][room_id:32][file_id:16][sig:64]
    if plain.len() < 32+32+16+64 {
        return Err("file_delete too short".into());
    }
    let sender: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(..32).ok_or("file_delete too short")?
    ).map_err(|_e| "sender parse".to_owned())?;
    let rid: [u8; 32] = <[u8; 32]>::try_from(
        plain.get(32..64).ok_or("file_delete too short")?
    ).map_err(|_e| "rid parse".to_owned())?;
    let fid: [u8; 16] = <[u8; 16]>::try_from(
        plain.get(64..80).ok_or("file_delete too short")?
    ).map_err(|_e| "fid parse".to_owned())?;
    let sig_bytes: [u8; 64] = <[u8; 64]>::try_from(
        plain.get(80..144).ok_or("file_delete too short")?
    ).map_err(|_e| "sig parse".to_owned())?;

    // 验证签名: sign(file_id || room_id || sender)
    let lock = rooms.lock().await;
    let room = lock.get(&rid).ok_or_else(|| "room not found".to_owned())?;
    let (_, pk) = room.members.get(&sender).ok_or_else(|| "sender not in room".to_owned())?;
    let identity_pk = *pk;
    drop(lock);

    let peer_pk = VerifyingKey::from_bytes(&identity_pk)
        .map_err(|_e| "invalid pk".to_owned())?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_e| "invalid sig".to_owned())?;
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(&fid);
    sig_payload.extend_from_slice(&rid);
    sig_payload.extend_from_slice(&sender);
    peer_pk.verify(&sig_payload, &sig)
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
        transport::send(stream, &tk, &[0x02]).await.map_err(|e| e.to_string())?;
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
                } else { false }
            } else { false }
        } else { false }
    };
    let is_admin = room.config.admin_ids.contains(&sender_hex);
    let is_creator = room.creator == sender;

    if !is_uploader && !is_admin && !is_creator {
        transport::send(stream, &tk, &[0x01]).await.map_err(|e| e.to_string())?;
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
        save_relay_rooms(db, rk, &lock);
    }
    drop(lock);

    _ = db.flush();
    transport::send(stream, &tk, &[0x00]).await.map_err(|e| e.to_string())
}

//! relay — 群聊房间服务 + 加密 mailbox
//!
//! All persistent data encrypted with `DryocSecretBox` stored in sled DB.

pub mod crypto;
pub mod file;
pub mod manager;
pub mod protocol;
pub mod room;

pub(crate) use crypto::{relay_ecd_h, relay_encrypt_send, relay_decrypt_recv};
pub use manager::run_manager;

use crate::crypto::identity::Identity;

/// 文件上传元数据（用于减少 `relay_file_upload_init` 参数数量）
pub struct FileUploadMeta<'a> {
    pub name: &'a str,
    pub size: u64,
    pub total_chunks: u32,
    pub wrapped_key: &'a [u8],
}

/// 中继房间上下文（relay_addr + my_id + room_id 三元组）
pub struct RelayCtx<'a> {
    pub relay_addr: &'a str,
    pub my_id: &'a [u8; 32],
    pub room_id: &'a [u8; 32],
}

// -- 公共客户端 API --

/// # Errors
///
/// 网络或协议错误时返回。
///
/// # Panics
///
/// 数据切片不完整时可能 panic。
pub async fn relay_create_room(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    create_token: &[u8; 16],
    use_tor: bool,
) -> Result<(Box<dyn crate::network::node::AsyncStream>, [u8; 32], Vec<([u8; 32], Vec<u8>)>), String>
{
    // -- 阶段1: 向 Manager 获取房间子进程端口 --
    let (relay_host, relay_port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;

    let room_port: u16;
    {
        let mut mgr_stream = crate::network::tor::connect_with_tor(relay_host, relay_port, use_tor).await
            .map_err(|e| format!("manager connect: {e}"))?;
        let tk = relay_ecd_h(&mut mgr_stream).await?;
        let mut header = vec![0x10u8];
        header.extend_from_slice(my_id);
        header.extend_from_slice(room_id);
        header.extend_from_slice(identity_pk);
        header.extend_from_slice(create_token);
        relay_encrypt_send(&mut mgr_stream, &tk, &header).await?;
        let ok = relay_decrypt_recv(&mut mgr_stream, &tk).await?;
        if ok.first() != Some(&0x00) { return Err("manager create failed".into()); }
        if ok.len() < 3 { return Err("manager response too short".into()); }
        room_port = u16::from_le_bytes(ok.get(1..3).ok_or("bad port")?.try_into().map_err(|_e| "port parse")?);
    } // mgr_stream dropped here

    // -- 阶段2: 连接房间子进程完成创建 --
    let mut room_stream = crate::network::tor::connect_with_tor(relay_host, room_port, use_tor).await
        .map_err(|e| format!("room connect: {e}"))?;
    let tk = relay_ecd_h(&mut room_stream).await?;
    let mut header = vec![0x10u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(identity_pk);
    header.extend_from_slice(create_token);
    relay_encrypt_send(&mut room_stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut room_stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("room create failed".into()); }
    if ok.len() < 35 { return Err("room create response too short".into()); }
    let history_count = usize::from(u16::from_le_bytes(ok.get(1..3).ok_or("resp short")?.try_into().map_err(|_e| "bad history count".to_owned())?));
    let mut pq_key = [0u8; 32];
    pq_key.copy_from_slice(ok.get(3..35).ok_or("resp short")?);
    let mut history = Vec::new();
    for _ in 0..history_count {
        let frame = relay_decrypt_recv(&mut room_stream, &tk).await?;
        if frame.len() >= 32 {
            let mut sender = [0u8; 32];
            sender.copy_from_slice(frame.get(..32).ok_or("frame short")?);
            history.push((sender, frame.get(32..).ok_or("frame short")?.to_vec()));
        }
    }
    Ok((room_stream, pq_key, history))
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_join_room(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    identity_pk: &[u8; 32],
    invite_token: &[u8; 16],
    use_tor: bool,
) -> Result<(Box<dyn crate::network::node::AsyncStream>, [u8; 32], Vec<([u8; 32], Vec<u8>)>), String>
{
    let (relay_host, relay_port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;

    // -- 阶段1: 向 Manager 查询房间子进程端口 --
    let room_port: u16;
    {
        let mut mgr_stream = crate::network::tor::connect_with_tor(relay_host, relay_port, use_tor).await
            .map_err(|e| format!("manager connect: {e}"))?;
        let tk = relay_ecd_h(&mut mgr_stream).await?;
        let mut header = vec![0x11u8];
        header.extend_from_slice(my_id);
        header.extend_from_slice(room_id);
        header.extend_from_slice(identity_pk);
        header.extend_from_slice(invite_token);
        relay_encrypt_send(&mut mgr_stream, &tk, &header).await?;
        let ok = relay_decrypt_recv(&mut mgr_stream, &tk).await?;
        if ok.first() != Some(&0x00) { return Err("manager query failed".into()); }
        if ok.len() < 3 { return Err("manager response too short".into()); }
        room_port = u16::from_le_bytes(ok.get(1..3).ok_or("bad port")?.try_into().map_err(|_e| "port parse")?);
    } // mgr_stream dropped

    // -- 阶段2: 连接房间子进程加入 --
    let mut room_stream = crate::network::tor::connect_with_tor(relay_host, room_port, use_tor).await
        .map_err(|e| format!("room connect: {e}"))?;
    let tk = relay_ecd_h(&mut room_stream).await?;
    let mut header = vec![0x11u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(identity_pk);
    header.extend_from_slice(invite_token);
    relay_encrypt_send(&mut room_stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut room_stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("room join failed".into()); }
    if ok.len() < 35 { return Err("join response too short".into()); }
    let history_count = usize::from(u16::from_le_bytes(ok.get(1..3).ok_or("resp short")?.try_into().map_err(|_e| "bad history count".to_owned())?));
    let mut pq_key = [0u8; 32];
    pq_key.copy_from_slice(ok.get(3..35).ok_or("resp short")?);
    let mut history = Vec::with_capacity(history_count);
    for _ in 0..history_count {
        let frame = relay_decrypt_recv(&mut room_stream, &tk).await?;
        if frame.len() >= 32 {
            let mut sender = [0u8; 32];
            sender.copy_from_slice(frame.get(..32).ok_or("frame short")?);
            history.push((sender, frame.get(32..).ok_or("frame short")?.to_vec()));
        }
    }
    Ok((room_stream, pq_key, history))
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_send_room_msg(
    relay_addr: &str,
    sender: &[u8; 32],
    room_id: &[u8; 32],
    data: &[u8],
    identity: &Identity,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let mut header = vec![0x12u8];
    header.extend_from_slice(sender);
    header.extend_from_slice(room_id);
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(sender);
    sig_payload.extend_from_slice(room_id);
    sig_payload.extend_from_slice(data);
    let signature = identity.sign(&sig_payload);
    header.extend_from_slice(&signature.to_bytes());
    header.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    header.extend_from_slice(data);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("send failed".into()); }
    Ok(())
}

pub fn peer_id(identity: &Identity) -> [u8; 32] {
    crate::crypto::kdf::peer_id_from_pk(identity.verifying_key.as_bytes())
}

/// # Errors
///
/// 网络或协议错误时返回。
/// # Panics
///
/// 数据切片不完整时可能 panic。
pub async fn relay_file_upload_init(
    ctx: &RelayCtx<'_>,
    file_id: &[u8; 16],
    meta: &FileUploadMeta<'_>,
    identity: &Identity,
    root_hash: Option<&[u8; 32]>,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(ctx.relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let mut header = vec![0x13u8];
    header.extend_from_slice(ctx.my_id);
    header.extend_from_slice(ctx.room_id);
    header.extend_from_slice(file_id);
    let sig_payload = {
        let mut s = Vec::new();
        s.extend_from_slice(file_id);
        s.extend_from_slice(ctx.room_id);
        s.extend_from_slice(ctx.my_id);
        s.extend_from_slice(meta.name.as_bytes());
        s.extend_from_slice(&meta.size.to_le_bytes());
        s.extend_from_slice(&(4u32 * 1024 * 1024).to_le_bytes());
        if let Some(rh) = &root_hash {
            s.extend_from_slice(*rh);
        }
        s
    };
    let sig = identity.sign(&sig_payload);
    header.extend_from_slice(&sig.to_bytes());
    let nb = meta.name.as_bytes();
    header.extend_from_slice(&u16::try_from(nb.len()).unwrap_or(u16::MAX).to_le_bytes());
    header.extend_from_slice(nb);
    header.extend_from_slice(&meta.size.to_le_bytes());
    header.extend_from_slice(&(4u32 * 1024 * 1024).to_le_bytes());
    header.extend_from_slice(&meta.total_chunks.to_le_bytes());
    header.extend_from_slice(&u16::try_from(meta.wrapped_key.len()).unwrap_or(u16::MAX).to_le_bytes());
    header.extend_from_slice(meta.wrapped_key);
    // root_hash
    match root_hash {
        Some(rh) => {
            header.push(32u8);
            header.extend_from_slice(rh);
        }
        None => {
            header.push(0u8);
        }
    }
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("upload init failed".into()); }
    Ok(())
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_file_upload_data(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    chunk_idx: u32,
    data: &[u8],
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let mut header = vec![0x14u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(file_id);
    header.extend_from_slice(&chunk_idx.to_le_bytes());
    header.extend_from_slice(data);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("upload data failed".into()); }
    Ok(())
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_file_upload_done(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    _identity: &Identity,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let mut header = vec![0x15u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(file_id);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("upload done failed".into()); }
    Ok(())
}

/// # Errors
///
/// 网络或协议错误时返回。
/// # Panics
///
/// 数据切片不完整时可能 panic。
pub async fn relay_file_list(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    use_tor: bool,
) -> Result<String, String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let mut header = vec![0x16u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("file list failed".into()); }
    // 响应: [0x00][json_len:4][json_str]
    if ok.len() < 5 { return Ok("[]".into()); }
    let json_len = usize::try_from(u32::from_le_bytes(ok.get(1..5).ok_or("resp short")?.try_into().unwrap())).unwrap_or(0);
    if 5_usize.checked_add(json_len).ok_or("overflow")? > ok.len() { return Ok("[]".into()); }
    let end = 5_usize.checked_add(json_len).ok_or("overflow")?;
    let json_str = String::from_utf8_lossy(ok.get(5..end).ok_or("resp short")?).to_string();
    Ok(json_str)
}

/// # Errors
///
/// 网络或协议错误时返回。
/// # Panics
///
/// 数据切片不完整时可能 panic。
pub async fn relay_file_download(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    chunk_idx: u32,
    use_tor: bool,
) -> Result<Vec<u8>, String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let mut header = vec![0x17u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(file_id);
    header.extend_from_slice(&chunk_idx.to_le_bytes());
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("download failed".into()); }
    Ok(ok.get(1..).ok_or("resp short")?.to_vec())
}

/// # Errors
///
/// 网络或协议错误时返回。
/// # Panics
///
/// 数据切片不完整时可能 panic。
pub async fn relay_file_resume(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    use_tor: bool,
) -> Result<Vec<u32>, String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let mut header = vec![0x1Bu8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(file_id);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("resume request failed".into());
    }
    // 响应: [0x00][count:4][idx1:4][idx2:4]...
    if ok.len() < 5 {
        return Ok(Vec::new());
    }
    let count = usize::try_from(u32::from_le_bytes(ok.get(1..5).ok_or("resp short")?.try_into().unwrap())).unwrap_or(0);
    let mut chunks = Vec::with_capacity(count);
    for i in 0..count {
        let offset = 5_usize.checked_add(i.checked_mul(4).ok_or("overflow")?).ok_or("overflow")?;
        if offset.checked_add(4).ok_or("overflow")? <= ok.len() {
            let end = offset.checked_add(4).ok_or("overflow")?;
            let idx = u32::from_le_bytes(ok.get(offset..end).ok_or("resp short")?.try_into().unwrap());
            chunks.push(idx);
        }
    }
    Ok(chunks)
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_file_delete(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    file_id: &[u8; 16],
    identity: &Identity,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let sig_payload = {
        let mut s = Vec::new();
        s.extend_from_slice(file_id);
        s.extend_from_slice(room_id);
        s.extend_from_slice(my_id);
        s
    };
    let sig = identity.sign(&sig_payload);
    let mut header = vec![0x1Cu8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(file_id);
    header.extend_from_slice(&sig.to_bytes());
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) {
        return Err("file delete failed".into());
    }
    Ok(())
}

/// # Errors
///
/// 网络或协议错误时返回。
/// # Panics
///
/// 数据切片不完整时可能 panic。
pub async fn relay_get_room_key(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    use_tor: bool,
) -> Result<(Box<dyn crate::network::node::AsyncStream>, [u8; 32]), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let mut header = vec![0x19u8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("get_room_key failed".into()); }
    let mut pq_key = [0u8; 32];
    if ok.len() >= 33 {
        pq_key.copy_from_slice(ok.get(1..33).ok_or("resp short")?);
    }
    Ok((stream, pq_key))
}

/// # Errors
///
/// 网络或协议错误时返回。
pub async fn relay_config_update(
    relay_addr: &str,
    my_id: &[u8; 32],
    room_id: &[u8; 32],
    config_json: &str,
    identity: &Identity,
    use_tor: bool,
) -> Result<(), String> {
    let (host, port) = crate::network::tor::parse_host_port(relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream = crate::network::tor::connect_with_tor(host, port, use_tor).await
        .map_err(|e| format!("relay connect: {e}"))?;
    let tk = relay_ecd_h(&mut stream).await?;
    let config_bytes = config_json.as_bytes();
    let mut sig_payload = Vec::new();
    sig_payload.extend_from_slice(room_id);
    sig_payload.extend_from_slice(my_id);
    sig_payload.extend_from_slice(config_bytes);
    let sig = identity.sign(&sig_payload);
    let mut header = vec![0x1Au8];
    header.extend_from_slice(my_id);
    header.extend_from_slice(room_id);
    header.extend_from_slice(&sig.to_bytes());
    header.extend_from_slice(&u16::try_from(config_bytes.len()).unwrap_or(u16::MAX).to_le_bytes());
    header.extend_from_slice(config_bytes);
    relay_encrypt_send(&mut stream, &tk, &header).await?;
    let ok = relay_decrypt_recv(&mut stream, &tk).await?;
    if ok.first() != Some(&0x00) { return Err("config update failed".into()); }
    Ok(())
}

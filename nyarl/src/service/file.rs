use crate::app::{App, MsgDir};
use crate::crypto::sealed_box;
use crate::network::node::NetCmd;
use crate::service::storage_trait::{FileMeta, FileStorage as _, LocalFileStorage};
use crate::ui::l10n;
use blake2::{Blake2b512, Digest as _};
use rand::RngCore as _;
use std::io::Read as _;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const ROOM_FILE_CHUNK_SIZE: u32 = 512 * 1024;

fn required_room_use_tor(app: &mut App, rid: &[u8; 32]) -> Option<bool> {
    let result = app.storage.as_ref().map_or_else(
        || {
            Err(crate::error::PqcError::Storage(
                "application storage is unavailable".into(),
            ))
        },
        |storage| crate::store::config::room_transport_policy(storage, rid),
    );
    match result {
        Ok(policy) => Some(policy.requires_tor()),
        Err(error) => {
            app.add_msg(
                MsgDir::System,
                "",
                &format!("房间传输策略不可验证，已禁止联网: {error}"),
            );
            None
        }
    }
}

pub(crate) fn compute_root_hash_from_file(
    mut file: std::fs::File,
) -> Result<[u8; 32], std::io::Error> {
    let mut buf = vec![0u8; usize::try_from(ROOM_FILE_CHUNK_SIZE).unwrap_or(0)];
    let mut hasher = Blake2b512::new();
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    let digest = hasher.finalize();
    let mut root = [0u8; 32];
    root.copy_from_slice(digest.get(..32).unwrap_or(&[0u8; 32]));
    Ok(root)
}

pub(crate) fn sanitize_download_basename(name: &str) -> Result<String, String> {
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if name.is_empty() {
        return Err("文件名为空".into());
    }
    let path = std::path::Path::new(name);
    let Some(base) = path.file_name().and_then(|s| s.to_str()) else {
        return Err("文件名无效".into());
    };
    if base != name
        || path.is_absolute()
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        // ':' 会在 NTFS 上把名字拆成“主文件流:替代流”，写到下载目录之外的保护属性里
        || name.contains(':')
        || name.chars().any(char::is_control)
    {
        return Err("文件名包含非法路径".into());
    }
    let trimmed = base.trim().trim_end_matches('.').trim_end_matches(' ');
    if trimmed.is_empty() {
        return Err("文件名为空".into());
    }
    let upper = trimmed.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or_default();
    if RESERVED.contains(&stem) {
        return Err("文件名为 Windows 保留名".into());
    }
    Ok(trimmed.to_owned())
}

/// 获取用户配置的下载目录（解析相对路径）
pub(crate) fn download_dir() -> std::path::PathBuf {
    let cfg = crate::store::config::AppConfig::load();
    let p = std::path::Path::new(&cfg.download_dir);
    if p.is_relative() {
        std::env::current_dir().unwrap_or_default().join(p)
    } else {
        p.to_path_buf()
    }
}

/// 获取加密分片存储目录（解析相对路径）
fn storage_dir() -> std::path::PathBuf {
    let cfg = crate::store::config::AppConfig::load();
    let p = std::path::Path::new(&cfg.storage_dir);
    if p.is_relative() {
        std::env::current_dir().unwrap_or_default().join(p)
    } else {
        p.to_path_buf()
    }
}

/// 发送文件（本地房间或远程群组）
///
/// # Panics
///
/// 文件读取失败时可能通过 unwrap panic。
pub fn send_file(app: &mut App, path: &str) {
    crate::dlog!("[send_file] path='{}'", path);
    let file_path = std::path::Path::new(path);
    let file_name = file_path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    // 检测是否在本地房间（默认群组）
    let is_local_room = app
        .room
        .selected_room
        .and_then(|idx| app.room.rooms.get(idx))
        .is_some_and(|(rid, _)| *rid == crate::app::helpers::default_room_id());

    if is_local_room {
        send_file_local(app, path, &file_name);
        return;
    }

    // 群组房间 → 通过中继上传
    let Some(idx) = app.room.selected_room else {
        app.add_msg(MsgDir::System, "", "请先选择一个群组");
        return;
    };
    let Some(r) = app.room.rooms.get(idx) else {
        app.add_msg(MsgDir::System, "", "群组不存在");
        return;
    };
    let (rid, _name) = r.clone();

    let relay = app.room.room_relays.get(&rid).cloned().unwrap_or_default();
    if relay.is_empty() {
        app.add_msg(MsgDir::System, "", "未配置中继服务器");
        return;
    }
    let Some(&tls_fingerprint) = app.room.room_relay_fingerprints.get(&rid) else {
        app.add_msg(MsgDir::System, "", "房间 TLS 指纹缺失");
        return;
    };
    let Some(use_tor) = required_room_use_tor(app, &rid) else {
        return;
    };

    // 获取当前 pq_room_key
    let Some(state) = app.room.room_keys.get(&rid) else {
        app.add_msg(MsgDir::System, "", "未加入该群组");
        return;
    };
    let Some(k) = state.pq_room_key_bytes() else {
        app.add_msg(MsgDir::System, "", "房间密钥不可用");
        return;
    };
    let pq_room_key = k;

    // 打开文件（流式读取）
    let file_size = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("获取文件大小失败: {e}"));
            return;
        }
    };

    // 流式计算 root_hash
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            app.add_msg(
                MsgDir::System,
                "",
                &l10n::tr_fmt1("file_read_error", &format!("{e}")),
            );
            return;
        }
    };
    let root_hash = match compute_root_hash_from_file(file) {
        Ok(hash) => hash,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("读取文件失败: {e}"));
            return;
        }
    };

    // 生成随机 file_key
    let mut file_key = [0u8; 32];
    rand::rng().fill_bytes(&mut file_key);

    // 包裹 file_key
    let wrapped_key = sealed_box::seal(&pq_room_key, &file_key);
    let _ = file_key;

    // 分块数（基于明文大小）
    let total_chunks =
        u32::try_from(file_size.div_ceil(u64::from(ROOM_FILE_CHUNK_SIZE))).unwrap_or(0);
    if total_chunks > 65536 {
        app.add_msg(MsgDir::System, "", "文件过大（最大约 512GB）");
        return;
    }

    // 生成随机 file_id
    let mut file_id = [0u8; 16];
    rand::rng().fill_bytes(&mut file_id);

    app.add_msg(
        MsgDir::System,
        "",
        &l10n::tr_fmt2("sending_file", &file_name, &total_chunks),
    );

    // A single network task performs init, ordered chunk ACKs, and final commit.
    if let Some(ref tx) = app.net.cmd_tx {
        _ = tx.send(NetCmd::RoomFileUpload {
            relay: relay.clone(),
            tls_fingerprint,
            room_id: rid,
            path: std::path::PathBuf::from(path),
            file_id,
            name: file_name.clone(),
            size: file_size,
            total_chunks,
            file_key,
            wrapped_key,
            root_hash,
            use_tor,
        });
    } else {
        app.add_msg(MsgDir::System, "", "网络未就绪");
    }
}

/// 本地房间：加密分片存储到 downloads/，不暴露文件名
fn send_file_local(app: &mut App, path: &str, file_name: &str) {
    // 打开文件并获取大小
    let file_size = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) => {
            crate::dlog!("[send_file_local] FAILED to stat file '{}': {:?}", path, e);
            app.add_msg(MsgDir::System, "", &format!("文件打开错误: {e}"));
            return;
        }
    };

    // 生成随机 file_id（文件唯一标识）
    let mut file_id = [0u8; 16];
    rand::rng().fill_bytes(&mut file_id);

    // 生成随机 file_key
    let mut file_key = [0u8; 32];
    rand::rng().fill_bytes(&mut file_key);

    // 用 data_key 包裹 file_key
    let Ok(data_key) = crate::auth::passphrase::get_data_key() else {
        app.add_msg(MsgDir::System, "", "密钥不可用");
        return;
    };
    let wrapped_key = sealed_box::seal(&data_key, &file_key);
    let _ = file_key;

    // 用 LocalFileStorage 存储
    let storage = LocalFileStorage::new(storage_dir(), app.storage.as_deref(), data_key);

    let total_chunks =
        u32::try_from(file_size.div_ceil(u64::from(ROOM_FILE_CHUNK_SIZE))).unwrap_or(0);

    // 第一遍：流式计算 root_hash
    let root_hash = match std::fs::File::open(path).and_then(compute_root_hash_from_file) {
        Ok(hash) => hash,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("读取文件失败: {e}"));
            return;
        }
    };

    // 原子写入：创建 .pending
    if let Err(e) = storage.begin_write(&file_id, total_chunks, &root_hash) {
        app.add_msg(MsgDir::System, "", &format!("创建写入标记失败: {e:?}"));
        return;
    }

    // 第二遍：流式读取 → 逐块加密 → 写入
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            _ = storage.abort_write(&file_id);
            app.add_msg(MsgDir::System, "", &format!("文件打开失败: {e}"));
            return;
        }
    };
    for i in 0..total_chunks {
        let chunk_size = usize::try_from(ROOM_FILE_CHUNK_SIZE).unwrap_or(0);
        let mut chunk_buf = vec![0u8; chunk_size];
        let n = match file.read(&mut chunk_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                _ = storage.abort_write(&file_id);
                app.add_msg(MsgDir::System, "", &format!("读取分块失败: {e:?}"));
                return;
            }
        };
        chunk_buf.truncate(n);
        let encrypted_chunk = sealed_box::seal(&file_key, &chunk_buf);
        if let Err(e) = storage.write_chunk(&file_id, i, &encrypted_chunk) {
            _ = storage.abort_write(&file_id);
            app.add_msg(MsgDir::System, "", &format!("分片写入失败: {e:?}"));
            return;
        }
    }

    // 保存元数据（LocalFileStorage 内部用 sealed_box 加密）
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let meta = FileMeta {
        file_id_hex: hex::encode(file_id),
        name: file_name.to_owned(),
        size: file_size,
        total_chunks,
        chunk_size: ROOM_FILE_CHUNK_SIZE,
        ts,
        uploader: "local".to_owned(),
        wrapped_key: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &wrapped_key,
        ),
        root_hash: Some(hex::encode(root_hash)),
        completed: false,
    };
    if let Err(e) = storage.save_meta(&meta) {
        _ = storage.abort_write(&file_id);
        app.add_msg(MsgDir::System, "", &format!("元数据保存失败: {e:?}"));
        return;
    }
    // 提交原子写入
    if let Err(e) = storage.commit_write(&file_id) {
        _ = storage.abort_write(&file_id);
        app.add_msg(MsgDir::System, "", &format!("提交写入标记失败: {e:?}"));
        return;
    }
    let mut committed_meta = meta.clone();
    committed_meta.completed = true;
    if let Err(e) = storage.save_meta(&committed_meta) {
        _ = storage.abort_write(&file_id);
        app.add_msg(MsgDir::System, "", &format!("元数据提交失败: {e:?}"));
        return;
    }

    app.add_msg(
        MsgDir::Sent,
        "Me",
        &format!("[文件已保存] {file_name} ({file_size})"),
    );
}

/// 获取群组文件列表（通过中继或本地）
pub fn list_room_files(app: &mut App) {
    let Some(idx) = app.room.selected_room else {
        app.add_msg(MsgDir::System, "", "请先选择一个群组");
        return;
    };
    let default_rid = crate::app::helpers::default_room_id();
    let (rid, _) = match app.room.rooms.get(idx) {
        Some(r) => r.clone(),
        None => return,
    };

    // 本地群组
    if rid == default_rid {
        _ = std::fs::create_dir_all(download_dir());

        // 用 LocalFileStorage 读取元数据
        let Ok(data_key) = crate::auth::passphrase::get_data_key() else {
            app.add_msg(MsgDir::System, "", "密钥不可用");
            return;
        };
        let storage = LocalFileStorage::new(storage_dir(), app.storage.as_deref(), data_key);
        let metas = storage.list_metas().unwrap_or_default();

        let json = serde_json::to_string(&metas).unwrap_or_else(|_| "[]".to_owned());
        app.ui.room_file_list_json = json;
        app.add_msg(MsgDir::System, "", &format!("本地文件: {} 个", metas.len()));
        return;
    }

    // 远程群组
    let relay = app.room.room_relays.get(&rid).cloned().unwrap_or_default();
    if relay.is_empty() {
        app.add_msg(MsgDir::System, "", "未配置中继服务器");
        return;
    }
    let Some(&tls_fingerprint) = app.room.room_relay_fingerprints.get(&rid) else {
        app.add_msg(MsgDir::System, "", "房间 TLS 指纹缺失");
        return;
    };
    let Some(use_tor) = required_room_use_tor(app, &rid) else {
        return;
    };
    if let Some(ref tx) = app.net.cmd_tx {
        _ = tx.send(NetCmd::RoomFileList {
            relay,
            tls_fingerprint,
            room_id: rid,
            use_tor,
        });
        app.add_msg(MsgDir::System, "", "正在获取文件列表...");
    } else {
        app.add_msg(MsgDir::System, "", "网络未就绪");
    }
}

/// 下载群文件块
pub fn download_file_chunk(app: &mut App, file_id_hex: &str, chunk_idx: u32) {
    if chunk_idx != 0 {
        app.add_msg(MsgDir::System, "", "远程文件下载必须从第 0 块开始");
        return;
    }
    let Some(idx) = app.room.selected_room else {
        app.add_msg(MsgDir::System, "", "请先选择一个群组");
        return;
    };
    let (rid, _) = match app.room.rooms.get(idx) {
        Some(r) => r.clone(),
        None => return,
    };
    let relay = app.room.room_relays.get(&rid).cloned().unwrap_or_default();
    if relay.is_empty() {
        app.add_msg(MsgDir::System, "", "未配置中继服务器");
        return;
    }
    let Some(&tls_fingerprint) = app.room.room_relay_fingerprints.get(&rid) else {
        app.add_msg(MsgDir::System, "", "房间 TLS 指纹缺失");
        return;
    };
    let Some(use_tor) = required_room_use_tor(app, &rid) else {
        return;
    };
    let file_id_bytes = match hex::decode(file_id_hex) {
        Ok(b) if b.len() == 16 => {
            let mut fid = [0u8; 16];
            fid.copy_from_slice(&b);
            fid
        }
        _ => {
            app.add_msg(MsgDir::System, "", "无效的文件 ID");
            return;
        }
    };
    let meta = serde_json::from_str::<Vec<FileMeta>>(&app.ui.room_file_list_json)
        .ok()
        .and_then(|items| {
            items
                .into_iter()
                .find(|item| item.file_id_hex == file_id_hex)
        });
    let Some(meta) = meta else {
        app.add_msg(MsgDir::System, "", "文件元数据不存在，请刷新文件列表");
        return;
    };
    let safe_name = match sanitize_download_basename(&meta.name) {
        Ok(name) => name,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("文件名无效: {e}"));
            return;
        }
    };
    if !meta.completed || meta.chunk_size != ROOM_FILE_CHUNK_SIZE {
        app.add_msg(MsgDir::System, "", "文件分块元数据无效");
        return;
    }
    let expected_chunks = if meta.size == 0 {
        0
    } else {
        u32::try_from(meta.size.div_ceil(u64::from(meta.chunk_size))).unwrap_or(u32::MAX)
    };
    if meta.total_chunks != expected_chunks || meta.total_chunks > 65_536 {
        app.add_msg(MsgDir::System, "", "文件分块数量与大小不一致");
        return;
    }
    let Some(room_key) = app
        .room
        .room_keys
        .get(&rid)
        .and_then(crate::crypto::mls_group::MlsGroupState::pq_room_key_bytes)
    else {
        app.add_msg(MsgDir::System, "", "房间密钥不可用");
        return;
    };
    let wrapped_key = match base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &meta.wrapped_key,
    ) {
        Ok(data) => data,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("文件密钥格式无效: {e}"));
            return;
        }
    };
    let file_key: [u8; 32] = match sealed_box::open(&room_key, &wrapped_key)
        .ok()
        .and_then(|key| key.try_into().ok())
    {
        Some(key) => key,
        None => {
            app.add_msg(MsgDir::System, "", "文件密钥解包失败");
            return;
        }
    };
    let expected_root: [u8; 32] = match meta
        .root_hash
        .as_deref()
        .and_then(|hash| hex::decode(hash).ok())
        .and_then(|hash| hash.try_into().ok())
    {
        Some(hash) => hash,
        None => {
            app.add_msg(MsgDir::System, "", "文件完整性哈希无效");
            return;
        }
    };
    let out_dir = download_dir().join("decrypted");
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        app.add_msg(MsgDir::System, "", &format!("创建下载目录失败: {e}"));
        return;
    }
    let part_path = out_dir.join(format!(".{}.nyarl.part", hex::encode(file_id_bytes)));
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&part_path)
    {
        Ok(file) => file,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("创建下载文件失败: {e}"));
            return;
        }
    };
    app.ui.file_rx = Some(crate::app::FileReceive {
        name: safe_name,
        total_chunks: meta.total_chunks,
        chunk_size: meta.chunk_size,
        merkle_root: [0u8; 32],
        part_path,
        file: Some(file),
        received_count: 0,
        received_chunks: std::collections::HashSet::new(),
        room_id: Some(rid),
        file_id: Some(file_id_bytes),
        decrypt_key: Some(file_key),
        expected_size: Some(meta.size),
        expected_root: Some(expected_root),
    });
    if meta.total_chunks == 0 {
        finalize_room_file_download(app);
        return;
    }
    if let Some(ref tx) = app.net.cmd_tx {
        _ = tx.send(NetCmd::RoomFileDownload {
            relay,
            tls_fingerprint,
            room_id: rid,
            file_id: file_id_bytes,
            chunk_idx,
            use_tor,
        });
    } else {
        app.add_msg(MsgDir::System, "", "网络未就绪");
    }
}

pub(crate) fn handle_room_file_chunk(
    app: &mut App,
    room_id: [u8; 32],
    file_id_hex: &str,
    chunk_idx: u32,
    data: &[u8],
) {
    let file_id: [u8; 16] = match hex::decode(file_id_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
    {
        Some(file_id) => file_id,
        None => return,
    };
    let mut next_chunk = None;
    let mut completed = false;
    let error = {
        let Some(receive) = app.ui.file_rx.as_mut() else {
            return;
        };
        if receive.room_id != Some(room_id) || receive.file_id != Some(file_id) {
            return;
        }
        if chunk_idx >= receive.total_chunks || receive.received_chunks.contains(&chunk_idx) {
            Some("远程文件分块索引无效或重复".to_owned())
        } else {
            let Some(file_key) = receive.decrypt_key else {
                return;
            };
            match sealed_box::open(&file_key, data) {
                Ok(plain) => {
                    let offset = u64::from(chunk_idx).saturating_mul(u64::from(receive.chunk_size));
                    let expected_len = receive
                        .expected_size
                        .unwrap_or(0)
                        .saturating_sub(offset)
                        .min(u64::from(receive.chunk_size));
                    if plain.len() != usize::try_from(expected_len).unwrap_or(usize::MAX) {
                        Some(format!("远程文件分块 {chunk_idx} 长度无效"))
                    } else if let Some(file) = receive.file.as_mut() {
                        use std::io::{Seek as _, Write as _};
                        if file.seek(std::io::SeekFrom::Start(offset)).is_err()
                            || file.write_all(&plain).is_err()
                        {
                            Some(format!("写入远程文件分块 {chunk_idx} 失败"))
                        } else {
                            receive.received_chunks.insert(chunk_idx);
                            receive.received_count =
                                u32::try_from(receive.received_chunks.len()).unwrap_or(u32::MAX);
                            if receive.received_count == receive.total_chunks {
                                completed = true;
                            } else {
                                next_chunk = Some(chunk_idx.saturating_add(1));
                            }
                            None
                        }
                    } else {
                        Some("下载文件句柄不可用".to_owned())
                    }
                }
                Err(e) => Some(format!("解密远程文件分块失败: {e}")),
            }
        }
    };
    if let Some(error) = error {
        if let Some(receive) = app.ui.file_rx.take() {
            let _ = std::fs::remove_file(receive.part_path);
        }
        app.add_msg(MsgDir::System, "", &error);
        return;
    }
    if completed {
        finalize_room_file_download(app);
        return;
    }
    if let Some(next_chunk) = next_chunk {
        let relay = app
            .room
            .room_relays
            .get(&room_id)
            .cloned()
            .unwrap_or_default();
        let Some(&tls_fingerprint) = app.room.room_relay_fingerprints.get(&room_id) else {
            return;
        };
        let Some(use_tor) = required_room_use_tor(app, &room_id) else {
            return;
        };
        if let Some(ref tx) = app.net.cmd_tx {
            _ = tx.send(NetCmd::RoomFileDownload {
                relay,
                tls_fingerprint,
                room_id,
                file_id,
                chunk_idx: next_chunk,
                use_tor,
            });
        }
    }
}

fn finalize_room_file_download(app: &mut App) {
    let Some(mut receive) = app.ui.file_rx.take() else {
        return;
    };
    receive.file.take();
    let actual_root =
        match std::fs::File::open(&receive.part_path).and_then(compute_root_hash_from_file) {
            Ok(hash) => hash,
            Err(e) => {
                let _ = std::fs::remove_file(&receive.part_path);
                app.add_msg(MsgDir::System, "", &format!("校验下载文件失败: {e}"));
                return;
            }
        };
    if receive.expected_root != Some(actual_root) {
        let _ = std::fs::remove_file(&receive.part_path);
        app.add_msg(MsgDir::System, "", "下载文件完整性校验失败");
        return;
    }
    let mut output_path = receive
        .part_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(&receive.name);
    if output_path.exists() {
        let prefix = receive
            .file_id
            .map(hex::encode)
            .unwrap_or_else(|| "download".into());
        output_path = output_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join(format!(
                "{}-{}",
                &prefix[..8.min(prefix.len())],
                receive.name
            ));
    }
    match std::fs::rename(&receive.part_path, &output_path) {
        Ok(()) => app.add_msg(
            MsgDir::System,
            "",
            &format!("[文件已下载] {}", output_path.display()),
        ),
        Err(e) => {
            let _ = std::fs::remove_file(&receive.part_path);
            app.add_msg(MsgDir::System, "", &format!("完成下载文件失败: {e}"));
        }
    }
}

/// 下载本地分片加密文件（流式解密，避免 OOM）
pub fn download_local_file(app: &mut App, file_id_hex: &str, name: &str) {
    use std::io::Write as _;
    let Ok(data_key) = crate::auth::passphrase::get_data_key() else {
        app.add_msg(MsgDir::System, "", "密钥不可用");
        return;
    };

    let fid = match hex::decode(file_id_hex) {
        Ok(b) if b.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            app.add_msg(MsgDir::System, "", "无效的文件 ID");
            return;
        }
    };

    // 用 LocalFileStorage 读取
    let storage = LocalFileStorage::new(storage_dir(), app.storage.as_deref(), data_key);

    let meta = match storage.get_meta(&fid) {
        Ok(Some(m)) => m,
        Ok(None) => {
            app.add_msg(MsgDir::System, "", "找不到文件元数据");
            return;
        }
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("读取元数据失败: {e:?}"));
            return;
        }
    };
    if !meta.completed {
        app.add_msg(MsgDir::System, "", "文件尚未完成");
        return;
    }

    // 解开 file_key
    let Ok(wk_bytes) = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &meta.wrapped_key,
    ) else {
        app.add_msg(MsgDir::System, "", "base64 解码失败");
        return;
    };
    let file_key = match sealed_box::open(&data_key, &wk_bytes) {
        Ok(k) if k.len() == 32 => {
            let mut fk = [0u8; 32];
            fk.copy_from_slice(&k);
            fk
        }
        _ => {
            app.add_msg(MsgDir::System, "", "file_key 解密失败");
            return;
        }
    };

    // 流式解密：逐 chunk 读取 → 解密 → 追加写入输出文件
    let safe_name = match sanitize_download_basename(name) {
        Ok(name) => name,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &e);
            return;
        }
    };
    let out_dir = download_dir().join("decrypted");
    _ = std::fs::create_dir_all(&out_dir);
    let out_path = out_dir.join(&safe_name);
    let part_path = out_dir.join(format!("{safe_name}.part"));
    let mut out_file = match std::fs::File::create(&part_path) {
        Ok(f) => f,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("创建输出文件失败: {e}"));
            return;
        }
    };

    for i in 0..meta.total_chunks {
        let encrypted = match storage.read_chunk(&fid, i) {
            Ok(d) => d,
            Err(e) => {
                _ = std::fs::remove_file(&part_path);
                app.add_msg(MsgDir::System, "", &format!("读取分片 {i} 失败: {e:?}"));
                return;
            }
        };
        let plaintext = match sealed_box::open(&file_key, &encrypted) {
            Ok(p) => p,
            Err(e) => {
                _ = std::fs::remove_file(&part_path);
                app.add_msg(MsgDir::System, "", &format!("分片 {i} 解密失败: {e:?}"));
                return;
            }
        };
        if let Err(e) = out_file.write_all(&plaintext) {
            _ = std::fs::remove_file(&part_path);
            app.add_msg(MsgDir::System, "", &format!("写入分片 {i} 失败: {e}"));
            return;
        }
    }

    drop(out_file);

    // 校验 root_hash（流式，避免 OOM）
    if let Some(ref expected_hex) = meta.root_hash {
        let actual_hash =
            match std::fs::File::open(&part_path).and_then(compute_root_hash_from_file) {
                Ok(hash) => hash,
                Err(e) => {
                    _ = std::fs::remove_file(&part_path);
                    app.add_msg(MsgDir::System, "", &format!("打开解密文件校验失败: {e}"));
                    return;
                }
            };
        if hex::encode(actual_hash) != *expected_hex {
            _ = std::fs::remove_file(&part_path);
            app.add_msg(
                MsgDir::System,
                "",
                &format!("[警告] 文件 {safe_name} 完整性校验失败！"),
            );
            app.add_msg(MsgDir::System, "", "      文件可能已损坏，建议重新下载");
            return;
        }
    }

    if let Err(e) = std::fs::rename(&part_path, &out_path) {
        _ = std::fs::remove_file(&part_path);
        app.add_msg(MsgDir::System, "", &format!("重命名输出文件失败: {e}"));
        return;
    }

    if meta.root_hash.is_some() {
        app.add_msg(MsgDir::System, "", &format!("[完整性校验通过] {safe_name}"));
    }

    app.add_msg(
        MsgDir::System,
        "",
        &format!("[文件已解密] downloads/decrypted/{safe_name}"),
    );
}

/// 更新房间配置
pub fn update_room_config(app: &mut App, config_json: &str) {
    let Some(idx) = app.room.selected_room else {
        app.add_msg(MsgDir::System, "", "请先选择一个群组");
        return;
    };
    let (rid, _) = match app.room.rooms.get(idx) {
        Some(r) => r.clone(),
        None => return,
    };
    let relay = app.room.room_relays.get(&rid).cloned().unwrap_or_default();
    if relay.is_empty() {
        app.add_msg(MsgDir::System, "", "未配置中继服务器");
        return;
    }
    let Some(&tls_fingerprint) = app.room.room_relay_fingerprints.get(&rid) else {
        app.add_msg(MsgDir::System, "", "房间 TLS 指纹缺失");
        return;
    };
    let Some(use_tor) = required_room_use_tor(app, &rid) else {
        return;
    };
    if let Some(ref tx) = app.net.cmd_tx {
        _ = tx.send(NetCmd::RoomConfigUpdate {
            relay,
            tls_fingerprint,
            room_id: rid,
            config_json: config_json.to_owned(),
            use_tor,
        });
        app.add_msg(MsgDir::System, "", "正在更新房间配置...");
    } else {
        app.add_msg(MsgDir::System, "", "网络未就绪");
    }
}

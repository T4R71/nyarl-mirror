use crate::app::{App, MsgDir};
use crate::crypto::sealed_box;
use crate::network::node::NetCmd;
use crate::service::storage_trait::{FileMeta, FileStorage as _, LocalFileStorage};
use crate::ui::l10n;
use rand::RngCore as _;
use std::io::Read as _;
use std::time::{SystemTime, UNIX_EPOCH};

const ROOM_FILE_CHUNK_SIZE: u64 = 4 * 1024 * 1024; // 4MB

fn compute_root_hash_from_file(mut file: std::fs::File) -> Result<[u8; 32], std::io::Error> {
    let mut buf = vec![0u8; usize::try_from(ROOM_FILE_CHUNK_SIZE).unwrap_or(0)];
    let mut combined = Vec::new();
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            combined.extend_from_slice(chunk);
        }
    }
    Ok(crate::crypto::file_integrity::compute_root_hash(&combined))
}

fn sanitize_download_basename(name: &str) -> Result<String, String> {
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6",
        "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6",
        "LPT7", "LPT8", "LPT9",
    ];
    if name.is_empty() {
        return Err("文件名为空".into());
    }
    let path = std::path::Path::new(name);
    let Some(base) = path.file_name().and_then(|s| s.to_str()) else {
        return Err("文件名无效".into());
    };
    if base != name || path.is_absolute() || name.contains("..") || name.contains('/') || name.contains('\\') {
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
fn download_dir() -> std::path::PathBuf {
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
    let use_tor = app
        .storage
        .as_ref()
        .is_some_and(|storage| crate::store::config::room_use_tor(storage, &rid));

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
    let total_chunks = u32::try_from(file_size.div_ceil(ROOM_FILE_CHUNK_SIZE)).unwrap_or(0);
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

    // 通过 NetCmd 异步上传
    if let Some(ref tx) = app.net.cmd_tx {
        _ = tx.send(NetCmd::RoomFileUpload {
            relay: relay.clone(),
            tls_fingerprint,
            room_id: rid,
            file_id,
            name: file_name.clone(),
            size: file_size,
            total_chunks,
            wrapped_key,
            root_hash,
            use_tor,
        });
        // 流式读取并逐块加密发送
        let mut file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) => {
                app.add_msg(MsgDir::System, "", &format!("文件重新打开失败: {e}"));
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
                    app.add_msg(MsgDir::System, "", &format!("读取分块失败: {e}"));
                    return;
                }
            };
            chunk_buf.truncate(n);
            let encrypted_chunk = sealed_box::seal(&file_key, &chunk_buf);
            _ = tx.send(NetCmd::RoomFileChunk {
                relay: relay.clone(),
                tls_fingerprint,
                room_id: rid,
                file_id,
                chunk_idx: i,
                data: encrypted_chunk,
                use_tor,
            });
        }
        _ = tx.send(NetCmd::RoomFileDone {
            relay: relay.clone(),
            tls_fingerprint,
            room_id: rid,
            file_id,
            use_tor,
        });
        app.add_msg(
            MsgDir::Sent,
            "Me",
            &l10n::tr_fmt2("room_file_uploade_ok", &file_name, &file_size),
        );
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

    let total_chunks = u32::try_from(file_size.div_ceil(ROOM_FILE_CHUNK_SIZE)).unwrap_or(0);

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
        chunk_size: u32::try_from(ROOM_FILE_CHUNK_SIZE).unwrap_or(0),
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
    let use_tor = app
        .storage
        .as_ref()
        .is_some_and(|storage| crate::store::config::room_use_tor(storage, &rid));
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
    let use_tor = app
        .storage
        .as_ref()
        .is_some_and(|storage| crate::store::config::room_use_tor(storage, &rid));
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
        let actual_hash = match std::fs::File::open(&part_path).and_then(compute_root_hash_from_file) {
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
    let use_tor = app
        .storage
        .as_ref()
        .is_some_and(|storage| crate::store::config::room_use_tor(storage, &rid));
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

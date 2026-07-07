//! 统一文件传输抽象
//!
//! 定义 `FileTransfer` trait，抽象本地和中继两种传输后端。

use crate::service::storage_trait::{FileMeta, FileStorage as _, LocalFileStorage};
use crate::crypto::identity::Identity;
use std::sync::Arc;
use tokio::sync::Mutex;
use async_trait::async_trait;

/// 统一文件传输 trait
/// 注意：使用原生 async fn in trait（需要 Rust 1.75+）
#[async_trait]
pub trait FileTransfer: Send + Sync {
    /// 上传文件初始化
    async fn upload_init(
        &self,
        file_id: &[u8; 16],
        name: &str,
        size: u64,
        total_chunks: u32,
        wrapped_key: &[u8],
    ) -> Result<(), String>;

    /// 上传一个分块
    async fn upload_chunk(
        &self,
        file_id: &[u8; 16],
        chunk_idx: u32,
        data: &[u8],
    ) -> Result<(), String>;

    /// 上传完成
    async fn upload_done(
        &self,
        file_id: &[u8; 16],
    ) -> Result<(), String>;

    /// 获取文件列表
    async fn list_files(&self) -> Result<Vec<FileMeta>, String>;

    /// 下载一个分块
    async fn download_chunk(
        &self,
        file_id: &[u8; 16],
        chunk_idx: u32,
    ) -> Result<Vec<u8>, String>;

    /// 断点续传：返回缺失的分块索引列表
    /// 默认实现：从文件列表获取 `total_chunks，减去已接收的`
    async fn get_missing_chunks(
        &self,
        file_id: &[u8; 16],
        received_chunks: &[u32],
    ) -> Result<Vec<u32>, String> {
        let metas = self.list_files().await?;
        let id_hex = hex::encode(file_id);
        let meta = metas.iter()
            .find(|m| m.file_id_hex == id_hex)
            .ok_or_else(|| "file not found".to_owned())?;
        let total = meta.total_chunks;
        let received: std::collections::HashSet<u32> = received_chunks.iter().copied().collect();
        let missing: Vec<u32> = (0..total)
            .filter(|i| !received.contains(i))
            .collect();
        Ok(missing)
    }

    /// 删除文件
    async fn delete_file(&self, file_id: &[u8; 16]) -> Result<(), String>;
}

/// 本地文件传输：直接读写本地磁盘
pub struct LocalFileTransfer {
    storage: LocalFileStorage,
}

impl LocalFileTransfer {
    pub const fn new(storage: LocalFileStorage) -> Self {
        Self { storage }
    }
}

#[async_trait]
impl FileTransfer for LocalFileTransfer {
    async fn upload_init(
        &self,
        file_id: &[u8; 16],
        name: &str,
        size: u64,
        total_chunks: u32,
        wrapped_key: &[u8],
    ) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let meta = FileMeta {
            file_id_hex: hex::encode(file_id),
            name: name.to_owned(),
            size,
            total_chunks,
            chunk_size: 4_194_304,
            ts: now,
            uploader: String::new(),
            wrapped_key: hex::encode(wrapped_key),
            root_hash: None,
        };
        self.storage.save_meta(&meta)
            .map_err(|e| format!("{e:?}"))
    }

    async fn upload_chunk(
        &self,
        file_id: &[u8; 16],
        chunk_idx: u32,
        data: &[u8],
    ) -> Result<(), String> {
        self.storage.write_chunk(file_id, chunk_idx, data)
            .map_err(|e| format!("{e:?}"))
    }

    async fn upload_done(
        &self,
        file_id: &[u8; 16],
    ) -> Result<(), String> {
        // 元数据在 upload_init 时已保存，此处仅确认
        _ = file_id;
        Ok(())
    }

    async fn list_files(&self) -> Result<Vec<FileMeta>, String> {
        self.storage.list_metas()
            .map_err(|e| format!("{e:?}"))
    }

    async fn download_chunk(
        &self,
        file_id: &[u8; 16],
        chunk_idx: u32,
    ) -> Result<Vec<u8>, String> {
        // 先检查本地磁盘
        self.storage.read_chunk(file_id, chunk_idx)
            .or_else(|_| Ok(Vec::new())) // 空数据表示 chunk 不存在
    }

    async fn delete_file(&self, file_id: &[u8; 16]) -> Result<(), String> {
        self.storage.delete_file(file_id)
            .map_err(|e| format!("{e:?}"))
    }
}

/// 中继文件传输：通过 TCP 协议与中继通信
pub struct RelayFileTransfer {
    relay_addr: String,
    room_id: [u8; 32],
    peer_id: [u8; 32],
    identity: Arc<Identity>,
    /// `上传专用连接：upload_init` `创建，upload_chunk` `复用，upload_done` 关闭
    conn: Mutex<Option<(tokio::net::TcpStream, [u8; 32])>>,
    /// 通用 I/O `连接：list_files` / `download_chunk` / `get_missing_chunks` 复用
    io_conn: Mutex<Option<(tokio::net::TcpStream, [u8; 32])>>,
}

impl RelayFileTransfer {
    pub fn new(
        relay_addr: String,
        room_id: [u8; 32],
        peer_id: [u8; 32],
        identity: Arc<Identity>,
    ) -> Self {
        Self { relay_addr, room_id, peer_id, identity, conn: Mutex::new(None), io_conn: Mutex::new(None) }
    }
}

#[async_trait]
impl FileTransfer for RelayFileTransfer {
    async fn upload_init(
        &self,
        file_id: &[u8; 16],
        name: &str,
        size: u64,
        total_chunks: u32,
        wrapped_key: &[u8],
    ) -> Result<(), String> {
        // 建立连接并做 ECDH 握手
        let mut stream = tokio::net::TcpStream::connect(&self.relay_addr).await
            .map_err(|e| format!("relay connect: {e}"))?;
        let tk = crate::network::relay::relay_ecd_h(&mut stream).await?;

        // 发送 0x13 (upload init)
        let sig_payload = {
            let mut s = Vec::new();
            s.extend_from_slice(file_id);
            s.extend_from_slice(&self.room_id);
            s.extend_from_slice(&self.peer_id);
            s.extend_from_slice(name.as_bytes());
            s.extend_from_slice(&size.to_le_bytes());
            s.extend_from_slice(&(4u32 * 1024 * 1024).to_le_bytes()); // chunk_size
            s
        };
        let sig = self.identity.sign(&sig_payload);
        let nb = name.as_bytes();
        let mut header = vec![0x13u8];
        header.extend_from_slice(&self.peer_id);
        header.extend_from_slice(&self.room_id);
        header.extend_from_slice(file_id);
        header.extend_from_slice(&sig.to_bytes());
        header.extend_from_slice(&u16::try_from(nb.len()).unwrap_or(u16::MAX).to_le_bytes());
        header.extend_from_slice(nb);
        header.extend_from_slice(&size.to_le_bytes());
        header.extend_from_slice(&(4u32 * 1024 * 1024).to_le_bytes());
        header.extend_from_slice(&total_chunks.to_le_bytes());
        header.extend_from_slice(&u16::try_from(wrapped_key.len()).unwrap_or(u16::MAX).to_le_bytes());
        header.extend_from_slice(wrapped_key);

        crate::network::relay::relay_encrypt_send(&mut stream, &tk, &header).await?;
        let ok = crate::network::relay::relay_decrypt_recv(&mut stream, &tk).await?;
        if ok.first() != Some(&0x00) { return Err("upload init failed".into()); }

        // 缓存连接供后续 upload_chunk 使用
        *self.conn.lock().await = Some((stream, tk));
        Ok(())
    }

    async fn upload_chunk(
        &self,
        file_id: &[u8; 16],
        chunk_idx: u32,
        data: &[u8],
    ) -> Result<(), String> {
        let mut guard = self.conn.lock().await;
        let (ref mut stream, tk) = guard.as_mut()
            .ok_or_else(|| "no active connection, call upload_init first".to_owned())?;

        let mut header = vec![0x14u8];
        header.extend_from_slice(&self.peer_id);
        header.extend_from_slice(&self.room_id);
        header.extend_from_slice(file_id);
        header.extend_from_slice(&chunk_idx.to_le_bytes());
        header.extend_from_slice(data);

        crate::network::relay::relay_encrypt_send(stream, tk, &header).await?;
        let ok = crate::network::relay::relay_decrypt_recv(stream, tk).await?;
        if ok.first() != Some(&0x00) { return Err("upload data failed".into()); }
        Ok(())
    }

    async fn upload_done(
        &self,
        file_id: &[u8; 16],
    ) -> Result<(), String> {
        let mut guard = self.conn.lock().await;
        let (ref mut stream, tk) = guard.as_mut()
            .ok_or_else(|| "no active connection".to_owned())?;

        let mut header = vec![0x15u8];
        header.extend_from_slice(&self.peer_id);
        header.extend_from_slice(&self.room_id);
        header.extend_from_slice(file_id);

        crate::network::relay::relay_encrypt_send(stream, tk, &header).await?;
        let ok = crate::network::relay::relay_decrypt_recv(stream, tk).await?;
        if ok.first() != Some(&0x00) { return Err("upload done failed".into()); }

        // 关闭连接
        *guard = None;
        Ok(())
    }

    async fn list_files(&self) -> Result<Vec<FileMeta>, String> {
        // 获取或创建 I/O 连接
        let mut guard = self.io_conn.lock().await;
        if guard.is_none() {
            let mut stream = tokio::net::TcpStream::connect(&self.relay_addr).await
                .map_err(|e| format!("io connect: {e}"))?;
            let tk = crate::network::relay::relay_ecd_h(&mut stream).await?;
            *guard = Some((stream, tk));
        }
        let (ref mut stream, tk) = guard.as_mut().ok_or("connection lost")?;

        // 发送 0x16 (file list)
        let mut header = vec![0x16u8];
        header.extend_from_slice(&self.peer_id);
        header.extend_from_slice(&self.room_id);
        crate::network::relay::relay_encrypt_send(stream, tk, &header).await?;
        let ok = crate::network::relay::relay_decrypt_recv(stream, tk).await?;
        if ok.first() != Some(&0x00) {
            return Err("file list failed".into());
        }
        // 响应格式: [0x00][json_len:4][json_data]
        if ok.len() < 5 { return Ok(Vec::new()); }
        let json_len = usize::try_from(u32::from_le_bytes(ok.get(1..5).ok_or("resp short")?.try_into().unwrap())).unwrap_or(0);
        if 5_usize.checked_add(json_len).ok_or("overflow")? > ok.len() { return Ok(Vec::new()); }
        let end = 5_usize.checked_add(json_len).ok_or("overflow")?;
        let json_str = String::from_utf8_lossy(ok.get(5..end).ok_or("resp short")?).to_string();
        serde_json::from_str::<Vec<FileMeta>>(&json_str)
            .map_err(|e| format!("parse file list: {e}"))
    }

    async fn download_chunk(
        &self,
        file_id: &[u8; 16],
        chunk_idx: u32,
    ) -> Result<Vec<u8>, String> {
        // 获取或创建 I/O 连接
        let mut guard = self.io_conn.lock().await;
        if guard.is_none() {
            let mut stream = tokio::net::TcpStream::connect(&self.relay_addr).await
                .map_err(|e| format!("io connect: {e}"))?;
            let tk = crate::network::relay::relay_ecd_h(&mut stream).await?;
            *guard = Some((stream, tk));
        }
        let (ref mut stream, tk) = guard.as_mut().ok_or("connection lost")?;

        // 发送 0x17 (file download)
        let mut header = vec![0x17u8];
        header.extend_from_slice(&self.peer_id);
        header.extend_from_slice(&self.room_id);
        header.extend_from_slice(file_id);
        header.extend_from_slice(&chunk_idx.to_le_bytes());
        crate::network::relay::relay_encrypt_send(stream, tk, &header).await?;
        let ok = crate::network::relay::relay_decrypt_recv(stream, tk).await?;
        if ok.first() != Some(&0x00) {
            return Err("download failed".into());
        }
        Ok(ok.get(1..).ok_or("resp short")?.to_vec())
    }

    /// 断点续传：询问中继已有分块，减去本地已下载的
    async fn get_missing_chunks(
        &self,
        file_id: &[u8; 16],
        received_chunks: &[u32],
    ) -> Result<Vec<u32>, String> {
        // 获取或创建 I/O 连接
        let mut guard = self.io_conn.lock().await;
        if guard.is_none() {
            let mut stream = tokio::net::TcpStream::connect(&self.relay_addr).await
                .map_err(|e| format!("io connect: {e}"))?;
            let tk = crate::network::relay::relay_ecd_h(&mut stream).await?;
            *guard = Some((stream, tk));
        }
        let (ref mut stream, tk) = guard.as_mut().ok_or("connection lost")?;

        // 发送 0x1B (file resume)
        let mut header = vec![0x1Bu8];
        header.extend_from_slice(&self.peer_id);
        header.extend_from_slice(&self.room_id);
        header.extend_from_slice(file_id);
        crate::network::relay::relay_encrypt_send(stream, tk, &header).await?;
        let ok = crate::network::relay::relay_decrypt_recv(stream, tk).await?;
        if ok.first() != Some(&0x00) {
            return Err("resume request failed".into());
        }
        // 响应格式: [0x00][count:4][idx1:4][idx2:4]...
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

        let received: std::collections::HashSet<u32> = received_chunks.iter().copied().collect();
        let missing: Vec<u32> = chunks.into_iter()
            .filter(|idx| !received.contains(idx))
            .collect();
        Ok(missing)
    }

    async fn delete_file(&self, file_id: &[u8; 16]) -> Result<(), String> {
        crate::network::relay::relay_file_delete(
            &self.relay_addr,
            &self.peer_id,
            &self.room_id,
            file_id,
            &self.identity,
            false,
        ).await
    }
}

//! 统一文件存储抽象
//!
//! 定义 `FileStorage` trait + `FileMeta` 共享类型 + `LocalFileStorage` 本地实现。

use std::path::{Path, PathBuf};
use serde::{Serialize, Deserialize};
use crate::crypto::sealed_box;
use crate::error::PqcError;

/// 文件元数据（已添加 `chunk_size` 字段）
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct FileMeta {
    pub file_id_hex: String,
    pub name: String,
    pub size: u64,
    pub total_chunks: u32,
    pub chunk_size: u32,
    pub ts: u64,
    pub uploader: String,
    pub wrapped_key: String,  // base64 编码的 sealed_box(file_key)
    #[serde(default)]
    pub root_hash: Option<String>,  // hex(BLAKE2b-512→32)，可选（向后兼容）
}

/// 统一文件存储 trait（同步，因为本地磁盘 I/O 不需要 async）
pub trait FileStorage: Send + Sync {
    /// 保存文件元数据
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn save_meta(&self, meta: &FileMeta) -> Result<(), PqcError>;
    /// 列出所有文件元数据
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn list_metas(&self) -> Result<Vec<FileMeta>, PqcError>;
    /// 获取单个文件元数据
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn get_meta(&self, file_id: &[u8; 16]) -> Result<Option<FileMeta>, PqcError>;
    /// 写入一个分块
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn write_chunk(&self, file_id: &[u8; 16], chunk_idx: u32, data: &[u8]) -> Result<(), PqcError>;
    /// 读取一个分块
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn read_chunk(&self, file_id: &[u8; 16], chunk_idx: u32) -> Result<Vec<u8>, PqcError>;
    /// 列出已接收的分块索引（断点续传用）
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn list_chunks(&self, file_id: &[u8; 16]) -> Result<Vec<u32>, PqcError>;
    /// 删除文件（元数据 + 所有分块）
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn delete_file(&self, file_id: &[u8; 16]) -> Result<(), PqcError>;
    /// 获取存储根目录
    fn root_dir(&self) -> &Path;

    /// 开始原子写入：创建 .pending 标记
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn begin_write(&self, file_id: &[u8; 16], total_chunks: u32, root_hash: &[u8; 32]) -> Result<(), PqcError> {
        let dir = self.root_dir().join(hex::encode(file_id));
        crate::crypto::file_integrity::begin_write(&dir, total_chunks, root_hash)
    }

    /// 提交原子写入：删除 .pending 标记
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn commit_write(&self, file_id: &[u8; 16]) -> Result<(), PqcError> {
        let dir = self.root_dir().join(hex::encode(file_id));
        crate::crypto::file_integrity::commit_write(&dir)
    }

    /// 中止原子写入：删除整个目录
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn abort_write(&self, file_id: &[u8; 16]) -> Result<(), PqcError> {
        let dir = self.root_dir().join(hex::encode(file_id));
        crate::crypto::file_integrity::abort_write(&dir)
    }
}

/// 本地文件存储：`{root_dir}/{file_id_hex}/chunk_NNNN`
pub struct LocalFileStorage {
    root_dir: PathBuf,
    /// 元数据存储方式（由构造时决定：sled 或加密 JSON）
    /// 简化：使用传入的 sled Db 引用（可选）
    db: Option<sled::Db>,
    /// 加密密钥（用于元数据加密）
    encryption_key: [u8; 32],
}

impl LocalFileStorage {
    /// 创建本地文件存储
    /// - `root_dir`: 下载根目录（用户可配置）
    /// - db: sled 数据库引用（用于存储元数据）
    /// - `encryption_key`: 元数据加密密钥（来自 `data_key`）
    pub fn new<P: Into<PathBuf>>(root_dir: P, db: Option<sled::Db>, encryption_key: [u8; 32]) -> Self {
        Self {
            root_dir: root_dir.into(),
            db,
            encryption_key,
        }
    }

    /// 获取文件分块存放目录
    fn file_dir(&self, file_id: &[u8; 16]) -> PathBuf {
        self.root_dir.join(hex::encode(file_id))
    }
}

impl FileStorage for LocalFileStorage {
    /// 保存文件元数据
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn save_meta(&self, meta: &FileMeta) -> Result<(), PqcError> {
        if let Some(ref db) = self.db {
            let json = serde_json::to_string(meta)
                .map_err(|e| PqcError::Format(format!("序列化 FileMeta: {e}")))?;
            let encrypted = sealed_box::seal(&self.encryption_key, json.as_bytes());
            let key = format!("local_file:{}", meta.file_id_hex);
            db.insert(key.as_bytes(), encrypted)
                .map_err(|e| PqcError::Storage(format!("sled insert: {e}")))?;
            db.flush()?;
        }
        Ok(())
    }

    /// 列出所有文件元数据
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn list_metas(&self) -> Result<Vec<FileMeta>, PqcError> {
        let mut metas = Vec::new();
        if let Some(ref db) = self.db {
            for (_key, val) in db.scan_prefix(b"local_file:").flatten() {
                if let Ok(plain) = sealed_box::open(&self.encryption_key, &val) {
                    if let Ok(meta) = serde_json::from_slice::<FileMeta>(&plain) {
                        metas.push(meta);
                    }
                }
            }
        }
        metas.sort_by_key(|m| m.ts);
        Ok(metas)
    }

    /// 获取单个文件元数据
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn get_meta(&self, file_id: &[u8; 16]) -> Result<Option<FileMeta>, PqcError> {
        let id_hex = hex::encode(file_id);
        if let Some(ref db) = self.db {
            let key = format!("local_file:{id_hex}");
            if let Some(val) = db.get(key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("sled get: {e}")))?
            {
                let plain = sealed_box::open(&self.encryption_key, &val)?;
                let meta = serde_json::from_slice::<FileMeta>(&plain)
                    .map_err(|e| PqcError::Format(format!("解析 FileMeta: {e}")))?;
                return Ok(Some(meta));
            }
        }
        Ok(None)
    }

    /// 写入一个分块
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn write_chunk(&self, file_id: &[u8; 16], chunk_idx: u32, data: &[u8]) -> Result<(), PqcError> {
        let dir = self.file_dir(file_id);
        std::fs::create_dir_all(&dir)
            .map_err(PqcError::Io)?;
        let path = dir.join(format!("chunk_{chunk_idx:04}"));
        std::fs::write(&path, data)
            .map_err(PqcError::Io)?;
        Ok(())
    }

    /// 读取一个分块
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn read_chunk(&self, file_id: &[u8; 16], chunk_idx: u32) -> Result<Vec<u8>, PqcError> {
        let path = self.file_dir(file_id).join(format!("chunk_{chunk_idx:04}"));
        std::fs::read(&path)
            .map_err(PqcError::Io)
    }

    /// 列出已接收的分块索引（断点续传用）
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn list_chunks(&self, file_id: &[u8; 16]) -> Result<Vec<u32>, PqcError> {
        let dir = self.file_dir(file_id);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut chunks = Vec::new();
        for entry in std::fs::read_dir(&dir)
            .map_err(PqcError::Io)?.flatten()
        {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if let Some(stripped) = name_str.strip_prefix("chunk_") {
                if let Ok(idx) = stripped.parse::<u32>() {
                    chunks.push(idx);
                }
            }
        }
        chunks.sort_unstable();
        Ok(chunks)
    }

    /// 删除文件（元数据 + 所有分块）
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    fn delete_file(&self, file_id: &[u8; 16]) -> Result<(), PqcError> {
        // 删除元数据
        if let Some(ref db) = self.db {
            let key = format!("local_file:{}", hex::encode(file_id));
            _ = db.remove(key.as_bytes());
            _ = db.flush();
        }
        // 删除分块目录
        let dir = self.file_dir(file_id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)
                .map_err(PqcError::Io)?;
        }
        Ok(())
    }

    fn root_dir(&self) -> &Path {
        &self.root_dir
    }
}

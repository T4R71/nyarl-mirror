use crate::error::PqcError;
use fjall::{
    KeyspaceCreateOptions, OptimisticTxDatabase, OptimisticTxKeyspace, OptimisticWriteTx, Readable,
    Snapshot,
};
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct AppStorage {
    pub db: OptimisticTxDatabase,
    pub data_dir: String,
    pub auth_ks: OptimisticTxKeyspace,
    pub config_ks: OptimisticTxKeyspace,
    pub rooms_ks: OptimisticTxKeyspace,
    pub history_ks: OptimisticTxKeyspace,
    pub notes_ks: OptimisticTxKeyspace,
    pub peers_ks: OptimisticTxKeyspace,
}

impl AppStorage {
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    #[allow(clippy::redundant_closure)]
    pub fn open(path: &str) -> Result<Self, PqcError> {
        let db_path = Path::new(path).join("fjall_db");
        std::fs::create_dir_all(&db_path).map_err(PqcError::Io)?;

        let tx_db = OptimisticTxDatabase::builder(&db_path)
            .open()
            .map_err(|e| PqcError::Storage(format!("Cannot open fjall: {e}")))?;

        let auth_ks = tx_db
            .keyspace("auth", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("auth ks: {e}")))?;
        let config_ks = tx_db
            .keyspace("config", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("config ks: {e}")))?;
        let rooms_ks = tx_db
            .keyspace("rooms", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("rooms ks: {e}")))?;
        let history_ks = tx_db
            .keyspace("history", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("history ks: {e}")))?;
        let notes_ks = tx_db
            .keyspace("notes", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("notes ks: {e}")))?;
        let peers_ks = tx_db
            .keyspace("peers", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("peers ks: {e}")))?;

        Ok(Self {
            db: tx_db,
            data_dir: path.to_owned(),
            auth_ks,
            config_ks,
            rooms_ks,
            history_ks,
            notes_ks,
            peers_ks,
        })
    }

    /// 基于 db 的快照只读操作（通过 keyspace 读）
    pub(crate) fn ks_read<T, F>(
        db: &OptimisticTxDatabase,
        ks: &OptimisticTxKeyspace,
        f: F,
    ) -> Result<T, PqcError>
    where
        F: FnOnce(&Snapshot, &OptimisticTxKeyspace) -> Result<T, PqcError>,
    {
        let snapshot = db.read_tx();
        f(&snapshot, ks)
    }

    /// 基于 db 的写入事务（通过 keyspace 写）
    pub(crate) fn ks_write<F>(
        db: &OptimisticTxDatabase,
        ks: &OptimisticTxKeyspace,
        f: F,
    ) -> Result<(), PqcError>
    where
        F: FnOnce(&mut OptimisticWriteTx, &OptimisticTxKeyspace) -> Result<(), PqcError>,
    {
        let mut tx = db
            .write_tx()
            .map_err(|e| PqcError::Storage(format!("ks write_tx: {e}")))?;
        f(&mut tx, ks)?;
        tx.commit()
            .map_err(|e| PqcError::Storage(format!("ks commit: {e}")))?
            .map_err(|e| PqcError::Storage(format!("ks commit conflict: {e}")))?;
        Ok(())
    }

    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn save_identity_seed(&self, seed: &[u8; 32]) -> Result<(), PqcError> {
        // 优先 TPM 密封
        if let Ok(sealed) = crate::auth::tpm::tpm_seal(seed) {
            self.save_tpm_binding(&sealed)?;
            Ok(())
        } else {
            // TPM 不可用或失败，回退设备密钥密封
            let sealed = crate::auth::passphrase::seal_with_device_key(seed)?;
            self.save_device_binding(&sealed)?;
            Ok(())
        }
    }

    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn load_identity_seed(&self) -> Result<Option<[u8; 32]>, PqcError> {
        // 优先 TPM 解封
        if let Some(sealed) = self.load_tpm_binding()? {
            match crate::auth::tpm::tpm_unseal(&sealed) {
                Ok(seed) => return Ok(Some(seed)),
                Err(_) => { /* TPM 失败，继续尝试设备密钥 */ }
            }
        }

        // 回退设备密钥解封
        if let Some(sealed) = self.load_device_binding()? {
            match crate::auth::passphrase::unseal_with_device_key(&sealed) {
                Ok(plain) => {
                    let plain = Zeroizing::new(plain);
                    if plain.len() != 32 {
                        return Err(PqcError::Storage("设备密钥解封结果长度异常".into()));
                    }
                    let mut seed = [0u8; 32];
                    seed.copy_from_slice(plain.as_slice());
                    return Ok(Some(seed));
                }
                Err(_) => { /* 设备密钥也失败 */ }
            }
        }

        Ok(None)
    }

    /// 通用写入事务
    fn write_tx<F, T>(&self, f: F) -> Result<T, PqcError>
    where
        F: FnOnce(&mut OptimisticWriteTx) -> Result<T, PqcError>,
    {
        let mut tx = self
            .db
            .write_tx()
            .map_err(|e| PqcError::Storage(format!("tx: {e}")))?;
        let result = f(&mut tx)?;
        tx.commit()
            .map_err(|e| PqcError::Storage(format!("commit: {e}")))?
            .map_err(|e| PqcError::Storage(format!("commit conflict: {e}")))?;
        Ok(result)
    }

    /// 通用只读事务
    fn read_tx<F, T>(&self, f: F) -> Result<T, PqcError>
    where
        F: FnOnce(&Snapshot) -> Result<T, PqcError>,
    {
        let tx = self.db.read_tx();
        f(&tx)
    }

    /// 保存设备绑定密封数据
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn save_device_binding(&self, sealed: &[u8]) -> Result<(), PqcError> {
        self.write_tx(|tx| {
            tx.insert(&self.auth_ks, b"device:binding", sealed);
            Ok(())
        })
    }

    /// 加载设备绑定密封数据
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn load_device_binding(&self) -> Result<Option<Vec<u8>>, PqcError> {
        self.read_tx(|tx| {
            Ok(tx
                .get(&self.auth_ks, b"device:binding")
                .map_err(|e| PqcError::Storage(format!("get: {e}")))?
                .map(|slice| slice.as_ref().to_vec()))
        })
    }

    /// 检查是否启用了设备绑定
    pub fn has_device_binding(&self) -> bool {
        self.load_device_binding().ok().flatten().is_some()
    }

    /// 保存 TPM 密封数据
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn save_tpm_binding(&self, sealed: &[u8]) -> Result<(), PqcError> {
        self.write_tx(|tx| {
            tx.insert(&self.auth_ks, b"tpm:binding", sealed);
            Ok(())
        })
    }

    /// 加载 TPM 密封数据
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn load_tpm_binding(&self) -> Result<Option<Vec<u8>>, PqcError> {
        self.read_tx(|tx| {
            Ok(tx
                .get(&self.auth_ks, b"tpm:binding")
                .map_err(|e| PqcError::Storage(format!("get: {e}")))?
                .map(|slice| slice.as_ref().to_vec()))
        })
    }

    /// 检查是否启用了 TPM 绑定
    pub fn has_tpm_binding(&self) -> bool {
        self.load_tpm_binding().ok().flatten().is_some()
    }

    /// 焚毁所有数据：清空所有 keyspace + 删除数据目录
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn wipe_all_data(&self) -> Result<(), PqcError> {
        let all_ks = [
            &self.auth_ks,
            &self.config_ks,
            &self.rooms_ks,
            &self.history_ks,
            &self.notes_ks,
            &self.peers_ks,
        ];

        for ks in &all_ks {
            self.write_tx(|tx| {
                let items: Vec<Vec<u8>> = tx
                    .iter(ks)
                    .filter_map(|item| item.key().ok().map(|k| k.to_vec()))
                    .collect();
                for k in &items {
                    tx.remove(ks, k);
                }
                Ok(())
            })?;
        }

        // 删除数据目录（包括目录本身）
        let path = std::path::Path::new(&self.data_dir);
        if path.exists() {
            std::fs::remove_dir_all(path).map_err(PqcError::Io)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_storage() -> AppStorage {
        let dir = std::env::temp_dir().join(format!("nyarl_store_test_{}", rand::random::<u64>()));
        let path = dir.to_string_lossy().to_string();
        AppStorage::open(&path).unwrap()
    }

    #[test]
    fn test_seed_save_load_device_lock() {
        let storage = temp_storage();
        let seed = [0xABu8; 32];
        storage.save_identity_seed(&seed).unwrap();
        let loaded = storage.load_identity_seed().unwrap();
        assert_eq!(loaded, Some(seed));
    }

    #[test]
    fn test_no_binding_returns_none() {
        let storage = temp_storage();
        assert!(!storage.has_tpm_binding());
        assert!(!storage.has_device_binding());
        let result = storage.load_identity_seed().unwrap();
        assert_eq!(result, None);
    }
}

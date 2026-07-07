use crate::error::PqcError;
use sled::Db;
use std::path::Path;

pub struct AppStorage {
    pub db: Db,
    pub data_dir: String,
}

impl AppStorage {
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn open(path: &str) -> Result<Self, PqcError> {
        let db = sled::open(Path::new(path)).map_err(|e| PqcError::Storage(format!("Cannot open db: {e}")))?;
        Ok(Self { db, data_dir: path.to_owned() })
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
                    if plain.len() != 32 {
                        return Err(PqcError::Storage("设备密钥解封结果长度异常".into()));
                    }
                    let mut seed = [0u8; 32];
                    seed.copy_from_slice(&plain);
                    return Ok(Some(seed));
                }
                Err(_) => { /* 设备密钥也失败 */ }
            }
        }

        Ok(None)
    }

    /// 保存设备绑定密封数据
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn save_device_binding(&self, sealed: &[u8]) -> Result<(), PqcError> {
        self.db.insert(b"device:binding", sealed)?;
        self.db.flush()?;
        Ok(())
    }

    /// 加载设备绑定密封数据
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn load_device_binding(&self) -> Result<Option<Vec<u8>>, PqcError> {
        Ok(self.db.get(b"device:binding")?.map(|v| v.to_vec()))
    }

    /// 检查是否启用了设备绑定
    pub fn has_device_binding(&self) -> bool {
        self.db.get(b"device:binding").ok().flatten().is_some()
    }

    /// 保存 TPM 密封数据
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn save_tpm_binding(&self, sealed: &[u8]) -> Result<(), PqcError> {
        self.db.insert(b"tpm:binding", sealed)?;
        self.db.flush()?;
        Ok(())
    }

    /// 加载 TPM 密封数据
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn load_tpm_binding(&self) -> Result<Option<Vec<u8>>, PqcError> {
        Ok(self.db.get(b"tpm:binding")?.map(|v| v.to_vec()))
    }

    /// 检查是否启用了 TPM 绑定
    pub fn has_tpm_binding(&self) -> bool {
        self.db.get(b"tpm:binding").ok().flatten().is_some()
    }

    /// 焚毁所有数据：清空 sled DB + 删除数据目录
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn wipe_all_data(&self) -> Result<(), PqcError> {
        // 清空 sled
        self.db.clear().map_err(|e| PqcError::Storage(format!("清空 DB 失败: {e}")))?;
        self.db.flush()?;
        let _ = &self.db;

        // 删除数据目录（包括目录本身）
        let path = std::path::Path::new(&self.data_dir);
        if path.exists() {
            std::fs::remove_dir_all(path)
                .map_err(PqcError::Io)?;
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

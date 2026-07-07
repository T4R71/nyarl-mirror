use crate::error::PqcError;
use crate::auth::passphrase;
use sled::Db;
use std::path::Path;
use zeroize::Zeroize as _;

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
    ///
    /// # Panics
    ///
    /// 当容量计算溢出时 panic。
    pub fn save_identity_seed(&self, seed: &[u8; 32]) -> Result<(), PqcError> {
        let mut salt = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut salt);
        let mut nonce_bytes = [0u8; 24];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut nonce_bytes);
        let nonce = dryoc::dryocsecretbox::Nonce::from(nonce_bytes);
        let key = dryoc::dryocsecretbox::Key::from(passphrase::get_seed_key(&salt)?);
        // 附加 BLAKE2b MAC 防止篡改: [seed:32][mac:32]
        let mut mac = [0u8; 32];
        let mac_key = passphrase::get_seed_key(&salt)?;
        {
            use blake2::Digest as _;
            let mut hasher = blake2::Blake2b512::new();
            hasher.update(mac_key);
            hasher.update(*seed);
            let hash = hasher.finalize();
            mac.copy_from_slice(hash.get(..32).expect("hash always 32"));
        }
        let mut blob = Vec::with_capacity(64);
        blob.extend_from_slice(seed);
        blob.extend_from_slice(&mac);
        let dryocbox = dryoc::dryocsecretbox::DryocSecretBox::encrypt_to_vecbox(&blob, &nonce, &key);
        let encrypted = dryocbox.to_vec();

        let mut out = Vec::with_capacity(40_usize.checked_add(encrypted.len()).expect("encrypted fits"));
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&encrypted);
        self.db.insert(b"identity:seed:v2", out.as_slice())?;
        self.db.flush()?;
        Ok(())
    }

    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn load_identity_seed(&self) -> Result<Option<[u8; 32]>, PqcError> {
        use subtle::ConstantTimeEq as _;
        if !passphrase::is_unlocked() {
            return Err(PqcError::Locked);
        }

        // 尝试新格式 (v2, 含 MAC)
        if let Some(v) = self.db.get(b"identity:seed:v2")? {
            if v.len() >= 40 {
                let salt: [u8; 16] = v.get(..16).ok_or(PqcError::Storage("损坏的种子 salt".into()))?
                    .try_into().map_err(|_e| PqcError::Storage("损坏的种子 salt".into()))?;
                let nonce = dryoc::dryocsecretbox::Nonce::from(
                    <[u8; 24]>::try_from(v.get(16..40).ok_or(PqcError::Storage("损坏的种子 nonce".into()))?).map_err(|_e| PqcError::Storage("损坏的种子 nonce".into()))?
                );
                let key = dryoc::dryocsecretbox::Key::from(passphrase::get_seed_key(&salt)?);
                if let Ok(dryocbox) = dryoc::dryocsecretbox::DryocSecretBox::from_bytes(v.get(40..).ok_or(PqcError::Storage("损坏的种子密文".into()))?) {
                    if let Ok(mut plain) = dryocbox.decrypt_to_vec(&nonce, &key) {
                        if plain.len() >= 64 {
                            let mut seed = [0u8; 32];
                            seed.copy_from_slice(plain.get(..32).ok_or(PqcError::Storage("损坏的种子数据".into()))?);
                            let stored_mac: [u8; 32] = plain.get(32..64).ok_or(PqcError::Storage("损坏的 MAC 数据".into()))?
                                .try_into().map_err(|_e| PqcError::Storage("损坏的 MAC 数据".into()))?;
                            // 验证 MAC
                            let mut mac = [0u8; 32];
                            let mac_key = passphrase::get_seed_key(&salt)?;
                            {
                                use blake2::Digest as _;
                                let mut hasher = blake2::Blake2b512::new();
                                hasher.update(mac_key);
                                hasher.update(seed);
                                let hash = hasher.finalize();
                                mac.copy_from_slice(hash.get(..32).expect("hash always 32"));
                            }
                            if mac.ct_eq(&stored_mac).unwrap_u8() == 1 {
                                plain.zeroize();
                                return Ok(Some(seed));
                            }
                            eprintln!("[WARN] 身份种子 MAC 校验失败，可能被篡改或损坏");
                        }
                        plain.zeroize();
                    }
                }
            }
            return Err(PqcError::Storage("无法加载身份种子（v2 格式解密失败）".into()));
        }

        // 回退旧格式 (v1, 无 MAC)
        match self.db.get(b"identity:seed")? {
            Some(v) => {
                if v.len() >= 40 {
                    let salt: [u8; 16] = v.get(..16).ok_or(PqcError::Storage("损坏的种子 salt".into()))?
                        .try_into().map_err(|_e| PqcError::Storage("损坏的种子 salt".into()))?;
                    let nonce = dryoc::dryocsecretbox::Nonce::from(
                        <[u8; 24]>::try_from(v.get(16..40).ok_or(PqcError::Storage("损坏的种子 nonce".into()))?).map_err(|_e| PqcError::Storage("损坏的种子 nonce".into()))?
                    );
                    let key = dryoc::dryocsecretbox::Key::from(passphrase::get_seed_key(&salt)?);
                    if let Ok(dryocbox) = dryoc::dryocsecretbox::DryocSecretBox::from_bytes(v.get(40..).ok_or(PqcError::Storage("损坏的种子密文".into()))?) {
                        if let Ok(mut plain) = dryocbox.decrypt_to_vec(&nonce, &key) {
                            let mut seed = [0u8; 32];
                            seed.copy_from_slice(plain.get(..32.min(plain.len())).ok_or(PqcError::Storage("seed truncated".into()))?);
                            plain.zeroize();
                            // 迁移到 v2 格式
                            _ = self.save_identity_seed(&seed);
                            return Ok(Some(seed));
                        }
                    }
                }
                if v.len() < 24 { return Ok(None); }
                Ok(None)
            }
            None => Ok(None),
        }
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

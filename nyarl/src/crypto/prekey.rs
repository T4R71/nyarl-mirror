//! 一次性预密钥（PQ 混合 KEM 的长期可公开半边）。
//!
//! 私钥只活在内存里：池里的 [PreKey] 持有 `Zeroizing` 的 ML-KEM 与 X25519 私钥，
//! 用完即从池中移除，进程退出时随 `Zeroizing` 清零。落盘只写「这条预密钥已被用过」
//! 的花名册（键 `prekey:used:<id>`，写在加密容器里），私钥本身任何时候都不进文件。
//!
//! 取舍：没有做「私钥加密后落盘」。预密钥是一次性的——发布出去的那半条用过就该换，
//! 重启后重新生成比把私钥长期留在盘上更安全：落盘的私钥多一份静态泄露风险，却换
//! 不来可用性（重启后客户端本来就要重新公布 bundle）。

use crate::crypto::identity::Identity;
use crate::error::PqcError;
use crate::store::storage::AppStorage;
use rand::RngCore as _;
use std::sync::Arc;
use zeroize::Zeroizing;

pub struct PreKey {
    pub id: u32,
    pub mlkem_public: Vec<u8>,
    pub mlkem_secret: Zeroizing<Vec<u8>>,
    pub x25519_public: [u8; 32],
    pub x25519_secret: Zeroizing<[u8; 32]>,
    pub created_at: u64,
}

pub struct PreKeyBundle {
    pub mlkem_public: Vec<u8>,
    pub x25519_public: [u8; 32],
    pub prekey_id: u32,
    pub expires_at: u64,
    pub nonce: [u8; 16],
    pub signature: Vec<u8>,
}

impl PreKey {
    /// # Errors
    /// 密钥对生成失败时返回 `PqcError`
    fn generate(id: u32) -> Result<Self, PqcError> {
        let (mlkem_secret, mlkem_public) = crate::crypto::pq_kem::pq_generate_keypair()?;

        let x25519_secret = crate::crypto::random_x25519_scalar();
        let x25519_public =
            x25519_dalek::PublicKey::from(crate::crypto::x25519_pk_from_sk(&x25519_secret))
                .to_bytes();

        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Ok(Self {
            id,
            mlkem_public,
            mlkem_secret,
            x25519_public,
            x25519_secret,
            created_at,
        })
    }

    /// # 错误
    ///
    /// 签名失败时返回 `PqcError::Handshake`。
    pub fn to_bundle(&self, identity: &Identity) -> Result<PreKeyBundle, PqcError> {
        let expires_at = self.created_at.wrapping_add(3600); // 1 小时有效期
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let mut payload = Vec::new();
        payload.extend_from_slice(identity.verifying_key.as_bytes());
        payload.extend_from_slice(&self.mlkem_public);
        payload.extend_from_slice(&self.x25519_public);
        payload.extend_from_slice(&self.id.to_le_bytes());
        payload.extend_from_slice(&expires_at.to_le_bytes());
        payload.extend_from_slice(&nonce);
        let signature = identity.sign(&payload).to_vec();
        Ok(PreKeyBundle {
            mlkem_public: self.mlkem_public.clone(),
            x25519_public: self.x25519_public,
            prekey_id: self.id,
            expires_at,
            nonce,
            signature,
        })
    }
}

pub struct PreKeyPool {
    prekeys: Vec<PreKey>,
    next_id: u32,
    /// 可选的 AppStorage 引用，用于持久化预密钥使用状态
    db: Option<Arc<AppStorage>>,
}

/// 预密钥池上限（防止恶意耗尽攻击导致无限生成）
const MAX_POOL_SIZE: u32 = 1000;
/// 单次 refill 最大生成量
const REFILL_BATCH: u32 = 100;

impl PreKeyPool {
    /// # Errors
    /// 预密钥生成失败时返回 `PqcError`
    pub fn new(count: u32) -> Result<Self, PqcError> {
        Self::with_db(count, None)
    }

    /// # Errors
    /// 预密钥生成失败时返回 `PqcError`
    pub fn with_db(count: u32, db: Option<Arc<AppStorage>>) -> Result<Self, PqcError> {
        let count = count.min(MAX_POOL_SIZE);
        let mut pool = Self {
            prekeys: Vec::new(),
            next_id: 0,
            db,
        };
        pool.refill(count)?;
        Ok(pool)
    }

    /// # Errors
    /// 预密钥生成失败时返回 `PqcError`
    pub fn refill(&mut self, target: u32) -> Result<(), PqcError> {
        let target = target.min(MAX_POOL_SIZE);
        let batch_size =
            REFILL_BATCH.min(target.saturating_sub(u32::try_from(self.prekeys.len()).unwrap_or(0)));
        for _ in 0..batch_size {
            let pk = PreKey::generate(self.next_id)?;
            self.next_id = self.next_id.wrapping_add(1);
            self.prekeys.push(pk);
        }
        Ok(())
    }

    /// # Errors
    /// 预密钥池耗尽或签名失败时返回 `PqcError`
    pub fn take_bundle(&mut self, identity: &Identity) -> Result<(PreKeyBundle, PreKey), PqcError> {
        if self.prekeys.is_empty() {
            self.refill(1)?;
        }
        if self.prekeys.is_empty() {
            return Err(PqcError::Handshake("预密钥池耗尽，无法创建 Bundle".into()));
        }
        let prekey = self.prekeys.remove(0);
        // 持久化标记预密钥已使用，防止重启后重放。写不进去就直接失败：静默放过
        // 等于这条一次性预密钥重启后还能再用一次。
        if let Some(ref storage) = self.db {
            let key = format!("prekey:used:{}", prekey.id);
            AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
                tx.insert(ks, key.as_bytes(), 1u64.to_le_bytes());
                Ok(())
            })
            .map_err(|error| {
                PqcError::Storage(format!("record prekey {} as used: {error}", prekey.id))
            })?;
        }
        let bundle = prekey.to_bundle(identity)?;
        Ok((bundle, prekey))
    }

    /// 检查预密钥是否已被使用
    ///
    /// # Errors
    /// 数据库访问失败时返回 `PqcError`
    pub fn is_used(storage: &AppStorage, id: u32) -> Result<bool, PqcError> {
        let key = format!("prekey:used:{id}");
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
            Ok(snap
                .get(ks, key.as_bytes())
                .map(|opt| opt.is_some())
                .unwrap_or(false))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::container::PersistMode;

    /// 私钥不得以任何形态出现在容器文件里：整段、以及任意 16 字节窗口。
    #[test]
    fn prekey_private_keys_never_reach_the_container_file() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(AppStorage::open(&dir.path().to_string_lossy()).unwrap());
        let identity = Identity::generate();
        let mut pool = PreKeyPool::with_db(2, Some(Arc::clone(&storage))).unwrap();

        let (bundle, used) = pool.take_bundle(&identity).unwrap();
        assert_eq!(bundle.prekey_id, used.id);
        let id = used.id;
        let x25519_secret = *used.x25519_secret;
        let mlkem_secret = used.mlkem_secret.to_vec();
        assert!(!mlkem_secret.is_empty(), "ML-KEM 私钥不该是空的");
        drop(used);

        storage.db.persist(PersistMode::SyncAll).unwrap();
        let path = dir
            .path()
            .join(crate::store::container::CONTAINER_FILE_NAME);
        let raw = std::fs::read(&path).unwrap();
        assert!(raw.len() > crate::store::container::HEADER_LEN, "容器应已有页");

        for window in x25519_secret.windows(16) {
            assert!(
                !raw.windows(16).any(|candidate| candidate == window),
                "X25519 私钥的 16 字节片段出现在容器文件里"
            );
        }
        for window in mlkem_secret.windows(16) {
            assert!(
                !raw.windows(16).any(|candidate| candidate == window),
                "ML-KEM 私钥的 16 字节片段出现在容器文件里"
            );
        }
        assert!(
            !raw.windows(6).any(|candidate| candidate == b"prekey"),
            "文件里连花名册的键名都不该是明文"
        );
        // 花名册本身写下来了：重启后这条预密钥仍被认作已用。
        assert!(PreKeyPool::is_used(&storage, id).unwrap());
        let fresh = PreKeyPool::with_db(0, None).unwrap();
        assert!(!PreKeyPool::is_used(&storage, fresh.next_id + 9_999).unwrap());
    }
}

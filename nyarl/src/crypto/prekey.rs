use crate::error::PqcError;
use crate::crypto::identity::Identity;
use rand::RngCore as _;
use zeroize::Zeroizing;
use std::sync::Arc;
use sled::Db;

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
        let x25519_public = x25519_dalek::PublicKey::from(crate::crypto::x25519_pk_from_sk(&x25519_secret)).to_bytes();

        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        Ok(Self { id, mlkem_public, mlkem_secret, x25519_public, x25519_secret, created_at })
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
        Ok(PreKeyBundle { mlkem_public: self.mlkem_public.clone(), x25519_public: self.x25519_public, prekey_id: self.id, expires_at, nonce, signature })
    }
}

pub struct PreKeyPool {
    prekeys: Vec<PreKey>,
    next_id: u32,
    /// 可选的 sled DB 引用，用于持久化预密钥使用状态
    db: Option<Arc<Db>>,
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
    pub fn with_db(count: u32, db: Option<Arc<Db>>) -> Result<Self, PqcError> {
        let count = count.min(MAX_POOL_SIZE);
        let mut pool = Self { prekeys: Vec::new(), next_id: 0, db };
        pool.refill(count)?;
        Ok(pool)
    }

    /// # Errors
    /// 预密钥生成失败时返回 `PqcError`
    pub fn refill(&mut self, target: u32) -> Result<(), PqcError> {
        let target = target.min(MAX_POOL_SIZE);
        let batch_size = REFILL_BATCH.min(target.saturating_sub(u32::try_from(self.prekeys.len()).unwrap_or(0)));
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
        if self.prekeys.is_empty() { self.refill(1)?; }
        if self.prekeys.is_empty() {
            return Err(PqcError::Handshake("预密钥池耗尽，无法创建 Bundle".into()));
        }
        let prekey = self.prekeys.remove(0);
        // 持久化标记预密钥已使用，防止重启后重放
        if let Some(ref db) = self.db {
            let key = format!("prekey:used:{}", prekey.id);
            _ = db.insert(key.as_bytes(), &1u64.to_le_bytes());
            _ = db.flush();
        }
        let bundle = prekey.to_bundle(identity)?;
        Ok((bundle, prekey))
    }

    /// 检查预密钥是否已被使用（从 sled 读取）
    ///
    /// # Errors
    /// 数据库访问失败时返回 `PqcError`
    pub fn is_used(db: &Db, id: u32) -> Result<bool, PqcError> {
        let key = format!("prekey:used:{id}");
        Ok(db.get(key.as_bytes())?.is_some())
    }
}

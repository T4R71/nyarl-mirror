//! MLS（RFC 9420）群组加密 — 基于 openmls 0.8
//!
//! 群聊加密基于 MLS 协议 + `PqRoomKey` 双层包裹。
//! `PqRoomKey` 通过 1v1 PQ 三棘轮分发，即使 MLS 被量子破解也无法解密。

use crate::crypto::kdf;
use crate::crypto::sealed_box;
use crate::error::PqcError;

use crate::store::storage::AppStorage;
use fjall::Readable;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use rand::RngCore as _;
use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroizing;

/// 内层棘轮：每 N 条消息自推进 pq_key
const ROOM_RATCHET_INTERVAL: u32 = 10;
/// 保留最近 K 代 pq_key 用于解密延迟消息
const ROOM_RATCHET_HISTORY: usize = 5;
/// TODO: 当前重放保护暂使用群级稳定槽位；后续可改为 MLS sender/credential 派生的发送者稳定标识。
const GROUP_REPLAY_SENDER_KEY: [u8; 32] = [0u8; 32];

pub struct MlsGroupState {
    group: Option<MlsGroup>,
    backend: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    key_package: KeyPackage,
    pq_room_key: Option<Zeroizing<[u8; 32]>>,
    pub is_creator: bool,
    pub invite_policy: u8, // 0 = owner only, 1 = all members
    pub approval_required: bool,
    pub key_rotation_interval_secs: u64, // 默认 86400
    pub max_file_size: u64,              // 默认 0 (无限制)
    /// 方案A：发送计数器（每消息递增，用于消息级密钥派生 + 重放保护）
    pub encrypt_counter: u32,
    /// 方案A：接收方记录每个成员的上次 counter（发送者 peer_id 前 32 字节 → counter）
    pub recv_counters: HashMap<[u8; 32], u32>,
    /// 方案B：当前 pq_key 代次
    pub pq_gen: u16,
    /// 方案B：历史 pq_key（用于解密使用旧代次的延迟消息）
    pub pq_key_history: VecDeque<(u16, Zeroizing<[u8; 32]>)>,
}

/// 内部辅助：获取 group 的可变引用
fn get_group(group: &mut Option<MlsGroup>) -> Result<&mut MlsGroup, PqcError> {
    group
        .as_mut()
        .ok_or_else(|| PqcError::Crypto("尚未加入群组".into()))
}

fn replay_sender_key() -> [u8; 32] {
    GROUP_REPLAY_SENDER_KEY
}

impl MlsGroupState {
    /// 创建新群组（创建者调用）
    ///
    /// # Errors
    ///
    /// 当 `KeyPackage` 生成或 `MLS` 群组创建失败时返回 `PqcError`。
    pub fn create(
        group_id: Vec<u8>,
        name: &str,
        invite_policy: u8,
        approval_required: bool,
    ) -> Result<Self, PqcError> {
        let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let backend = OpenMlsRustCrypto::default();

        // 生成身份凭证 (0.8: Credential::new 不返回 Result，参数顺序为 (CredentialType, Vec<u8>))
        let identity = name.as_bytes().to_vec();
        let credential = Credential::new(CredentialType::Basic, identity);

        let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm())
            .map_err(|e| PqcError::Crypto(format!("签名密钥生成失败: {e:?}")))?;

        // 将签名密钥存入 key store (0.8: key_store() → storage())
        signer
            .store(backend.storage())
            .map_err(|e| PqcError::Crypto(format!("密钥存储失败: {e:?}")))?;

        let credential_with_key = CredentialWithKey {
            credential,
            signature_key: signer.public().into(),
        };

        // 生成 KeyPackage（0.8: CryptoConfig 已移除，直接传 Ciphersuite；build 返回 KeyPackageBundle）
        let kp_bundle = KeyPackage::builder()
            .build(ciphersuite, &backend, &signer, credential_with_key.clone())
            .map_err(|e| PqcError::Crypto(format!("KeyPackage 创建失败: {e:?}")))?;
        let key_package = kp_bundle.key_package().clone();

        // 创建 MLS 群组（0.8: MlsGroupConfig → MlsGroupCreateConfig）
        let group_create_config = MlsGroupCreateConfig::builder()
            .ciphersuite(ciphersuite)
            .build();
        let group = MlsGroup::new_with_group_id(
            &backend,
            &signer,
            &group_create_config,
            GroupId::from_slice(&group_id),
            credential_with_key,
        )
        .map_err(|e| PqcError::Crypto(format!("群组创建失败: {e:?}")))?;

        // 生成 PqRoomKey（群主持有）
        let mut pq_key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *pq_key);

        Ok(Self {
            group: Some(group),
            backend,
            signer,
            key_package,
            pq_room_key: Some(pq_key),
            is_creator: true,
            invite_policy,
            approval_required,
            key_rotation_interval_secs: 3600,
            max_file_size: 0,
            encrypt_counter: 0,
            recv_counters: HashMap::new(),
            pq_gen: 0,
            pq_key_history: VecDeque::with_capacity(ROOM_RATCHET_HISTORY),
        })
    }

    /// 为加入群组准备密钥材料（准成员调用）
    /// 生成签名密钥和 KeyPackage，KeyPackage 通过 `export_key_package()` 导出后发给群主
    ///
    /// # Errors
    ///
    /// 当签名密钥生成或存储失败时返回 `PqcError`。
    pub fn prepare_joiner(identity: &str) -> Result<Self, PqcError> {
        let ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let backend = OpenMlsRustCrypto::default();

        let credential = Credential::new(CredentialType::Basic, identity.as_bytes().to_vec());

        let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm())
            .map_err(|e| PqcError::Crypto(format!("签名密钥生成失败: {e:?}")))?;

        signer
            .store(backend.storage())
            .map_err(|e| PqcError::Crypto(format!("密钥存储失败: {e:?}")))?;

        let credential_with_key = CredentialWithKey {
            credential,
            signature_key: signer.public().into(),
        };

        let kp_bundle = KeyPackage::builder()
            .build(ciphersuite, &backend, &signer, credential_with_key)
            .map_err(|e| PqcError::Crypto(format!("KeyPackage 创建失败: {e:?}")))?;
        let key_package = kp_bundle.key_package().clone();

        // 尚未加入群组，group 为 None，等待 join_from_welcome
        Ok(Self {
            group: None,
            backend,
            signer,
            key_package,
            pq_room_key: None,
            is_creator: false,
            invite_policy: 0,
            approval_required: false,
            key_rotation_interval_secs: 0,
            max_file_size: 0,
            encrypt_counter: 0,
            recv_counters: HashMap::new(),
            pq_gen: 0,
            pq_key_history: VecDeque::with_capacity(ROOM_RATCHET_HISTORY),
        })
    }

    /// 序列化整个 `MlsGroupState` 为加密字节（用于 fjall 持久化）
    /// 包含：MlsGroup（通过 `MemoryStorage` HashMap）、Signer、KeyPackage、PqRoomKey、metadata
    ///
    /// # Errors
    ///
    /// TLS 序列化失败或加密失败时返回 `PqcError`。
    ///
    /// # Panics
    ///
    /// 当内部 `MemoryStorage` 锁中毒时 panic。
    pub fn serialize_encrypted(&self, enc_key: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
        let mut buf = Vec::new();

        // 1. group_id
        let group_id = self.group.as_ref().map(|g| g.group_id().to_vec());
        let has_group = u32::from(group_id.is_some());
        let has_pq = u32::from(self.pq_room_key.is_some());

        // 2. TLS 序列化 signer
        let signer_bytes = self
            .signer
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("signer TLS: {e:?}")))?;

        // 3. TLS 序列化 key_package
        let kp_bytes = self
            .key_package
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("KP TLS: {e:?}")))?;

        // 4. 导出 MemoryStorage 的 values HashMap
        let storage_values: Vec<(Vec<u8>, Vec<u8>)> = {
            let values = self
                .backend
                .storage()
                .values
                .read()
                .map_err(|_e| PqcError::Crypto("MLS storage lock poisoned".into()))?;
            values.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let storage_json = serde_json::to_vec(&storage_values)
            .map_err(|e| PqcError::Format(format!("storage json: {e}")))?;

        // 5. 构建二进制
        let flags = has_group | (has_pq << 1);
        buf.extend_from_slice(&0x04u8.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());

        match &group_id {
            Some(id) => {
                buf.extend_from_slice(
                    &u32::try_from(id.len())
                        .map_err(|_e| PqcError::Crypto("group_id too long".into()))?
                        .to_le_bytes(),
                );
                buf.extend_from_slice(id);
            }
            None => {
                buf.extend_from_slice(&0u32.to_le_bytes());
            }
        }

        buf.extend_from_slice(
            &u32::try_from(signer_bytes.len())
                .map_err(|_e| PqcError::Crypto("signer too long".into()))?
                .to_le_bytes(),
        );
        buf.extend_from_slice(&signer_bytes);

        buf.extend_from_slice(
            &u32::try_from(kp_bytes.len())
                .map_err(|_e| PqcError::Crypto("kp too long".into()))?
                .to_le_bytes(),
        );
        buf.extend_from_slice(&kp_bytes);

        buf.extend_from_slice(
            &u32::try_from(storage_json.len())
                .map_err(|_e| PqcError::Crypto("storage too long".into()))?
                .to_le_bytes(),
        );
        buf.extend_from_slice(&storage_json);

        if let Some(pqk) = &self.pq_room_key {
            buf.extend_from_slice(&pqk[..]);
        }

        buf.push(u8::from(self.is_creator));
        buf.push(self.invite_policy);
        buf.push(u8::from(self.approval_required));

        // v0x03: 房间配置
        buf.extend_from_slice(&self.key_rotation_interval_secs.to_le_bytes());
        buf.extend_from_slice(&self.max_file_size.to_le_bytes());

        // v0x04: 消息计数器 + pq_gen
        buf.extend_from_slice(&self.encrypt_counter.to_le_bytes());
        buf.extend_from_slice(&self.pq_gen.to_le_bytes());
        // v0x04: pq_key_history
        buf.extend_from_slice(
            &(u16::try_from(self.pq_key_history.len()).unwrap_or(u16::MAX)).to_le_bytes(),
        );
        for (gen, key) in &self.pq_key_history {
            buf.extend_from_slice(&gen.to_le_bytes());
            buf.extend_from_slice(&key[..]);
        }
        // v0x04: recv_counters
        buf.extend_from_slice(
            &(u16::try_from(self.recv_counters.len()).unwrap_or(u16::MAX)).to_le_bytes(),
        );
        for (sender, cnt) in &self.recv_counters {
            buf.extend_from_slice(sender);
            buf.extend_from_slice(&cnt.to_le_bytes());
        }

        Ok(sealed_box::seal(enc_key, &buf))
    }

    /// 从加密字节反序列化 `MlsGroupState`
    ///
    /// # Errors
    ///
    /// 解密失败、数据损坏或格式不匹配时返回 `PqcError`。
    ///
    /// # Panics
    ///
    /// 当内部 `MemoryStorage` 锁中毒时 panic。
    pub fn deserialize_encrypted(enc_key: &[u8; 32], data: &[u8]) -> Result<Self, PqcError> {
        let plain = sealed_box::open(enc_key, data)?;

        if plain.len() < 13 {
            return Err(PqcError::Crypto("data too short".into()));
        }

        let version = *plain
            .first()
            .ok_or_else(|| PqcError::Crypto("data too short".into()))?;
        if version != 0x02 && version != 0x03 && version != 0x04 {
            return Err(PqcError::Crypto(format!("unsupported version: {version}")));
        }
        let flags = u32::from_le_bytes(
            <[u8; 4]>::try_from(
                plain
                    .get(1..5)
                    .ok_or_else(|| PqcError::Format("flags parse".into()))?,
            )
            .map_err(|_e| PqcError::Format("flags parse".into()))?,
        );
        let has_group = (flags & 1) != 0;
        let has_pq = (flags & 2) != 0;
        let mut pos: usize = 5;

        // group_id
        let gid_len = usize::try_from(u32::from_le_bytes(
            <[u8; 4]>::try_from(
                plain
                    .get(
                        pos..pos
                            .checked_add(4)
                            .ok_or_else(|| PqcError::Crypto("gid overflow".into()))?,
                    )
                    .ok_or_else(|| PqcError::Format("gid_len parse".into()))?,
            )
            .map_err(|_e| PqcError::Format("gid_len parse".into()))?,
        ))
        .map_err(|_e| PqcError::Crypto("gid_len too large".into()))?;
        pos = pos
            .checked_add(4)
            .ok_or_else(|| PqcError::Crypto("pos overflow".into()))?;
        if gid_len > 256
            || pos
                .checked_add(gid_len)
                .ok_or_else(|| PqcError::Crypto("gid overflow".into()))?
                > plain.len()
        {
            return Err(PqcError::Crypto("gid bounds check failed".into()));
        }
        let group_id = if has_group && gid_len > 0 {
            Some(
                plain
                    .get(
                        pos..pos
                            .checked_add(gid_len)
                            .ok_or_else(|| PqcError::Crypto("gid overflow".into()))?,
                    )
                    .ok_or_else(|| PqcError::Crypto("gid truncated".into()))?
                    .to_vec(),
            )
        } else {
            None
        };
        pos = pos
            .checked_add(gid_len)
            .ok_or_else(|| PqcError::Crypto("pos overflow".into()))?;

        // signer
        let signer_len = usize::try_from(u32::from_le_bytes(
            <[u8; 4]>::try_from(
                plain
                    .get(
                        pos..pos
                            .checked_add(4)
                            .ok_or_else(|| PqcError::Crypto("signer overflow".into()))?,
                    )
                    .ok_or_else(|| PqcError::Format("signer_len parse".into()))?,
            )
            .map_err(|_e| PqcError::Format("signer_len parse".into()))?,
        ))
        .map_err(|_e| PqcError::Crypto("signer_len too large".into()))?;
        pos = pos
            .checked_add(4)
            .ok_or_else(|| PqcError::Crypto("pos overflow".into()))?;
        if pos
            .checked_add(signer_len)
            .ok_or_else(|| PqcError::Crypto("signer overflow".into()))?
            > plain.len()
        {
            return Err(PqcError::Crypto("signer truncated".into()));
        }
        let signer_bytes = plain
            .get(
                pos..pos
                    .checked_add(signer_len)
                    .ok_or_else(|| PqcError::Crypto("signer overflow".into()))?,
            )
            .ok_or_else(|| PqcError::Crypto("signer truncated".into()))?;
        pos = pos
            .checked_add(signer_len)
            .ok_or_else(|| PqcError::Crypto("pos overflow".into()))?;

        // key_package
        let kp_len = usize::try_from(u32::from_le_bytes(
            <[u8; 4]>::try_from(
                plain
                    .get(
                        pos..pos
                            .checked_add(4)
                            .ok_or_else(|| PqcError::Crypto("kp overflow".into()))?,
                    )
                    .ok_or_else(|| PqcError::Format("kp_len parse".into()))?,
            )
            .map_err(|_e| PqcError::Format("kp_len parse".into()))?,
        ))
        .map_err(|_e| PqcError::Crypto("kp_len too large".into()))?;
        pos = pos
            .checked_add(4)
            .ok_or_else(|| PqcError::Crypto("pos overflow".into()))?;
        if pos
            .checked_add(kp_len)
            .ok_or_else(|| PqcError::Crypto("kp overflow".into()))?
            > plain.len()
        {
            return Err(PqcError::Crypto("KP truncated".into()));
        }
        let kp_bytes = plain
            .get(
                pos..pos
                    .checked_add(kp_len)
                    .ok_or_else(|| PqcError::Crypto("kp overflow".into()))?,
            )
            .ok_or_else(|| PqcError::Crypto("KP truncated".into()))?;
        pos = pos
            .checked_add(kp_len)
            .ok_or_else(|| PqcError::Crypto("pos overflow".into()))?;

        // storage
        let storage_len = usize::try_from(u32::from_le_bytes(
            <[u8; 4]>::try_from(
                plain
                    .get(
                        pos..pos
                            .checked_add(4)
                            .ok_or_else(|| PqcError::Crypto("storage overflow".into()))?,
                    )
                    .ok_or_else(|| PqcError::Format("storage_len parse".into()))?,
            )
            .map_err(|_e| PqcError::Format("storage_len parse".into()))?,
        ))
        .map_err(|_e| PqcError::Crypto("storage_len too large".into()))?;
        pos = pos
            .checked_add(4)
            .ok_or_else(|| PqcError::Crypto("pos overflow".into()))?;
        if pos
            .checked_add(storage_len)
            .ok_or_else(|| PqcError::Crypto("storage overflow".into()))?
            > plain.len()
        {
            return Err(PqcError::Crypto("storage truncated".into()));
        }
        let storage_json = plain
            .get(
                pos..pos
                    .checked_add(storage_len)
                    .ok_or_else(|| PqcError::Crypto("storage overflow".into()))?,
            )
            .ok_or_else(|| PqcError::Crypto("storage truncated".into()))?;
        pos = pos
            .checked_add(storage_len)
            .ok_or_else(|| PqcError::Crypto("pos overflow".into()))?;

        // pq_room_key
        let pq_room_key = if has_pq {
            if pos
                .checked_add(32)
                .ok_or_else(|| PqcError::Crypto("pqk overflow".into()))?
                > plain.len()
            {
                return Err(PqcError::Crypto("pqk truncated".into()));
            }
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(
                plain
                    .get(
                        pos..pos
                            .checked_add(32)
                            .ok_or_else(|| PqcError::Crypto("pqk overflow".into()))?,
                    )
                    .ok_or_else(|| PqcError::Crypto("pqk truncated".into()))?,
            );
            pos = pos
                .checked_add(32)
                .ok_or_else(|| PqcError::Crypto("pos overflow".into()))?;
            Some(k)
        } else {
            None
        };

        // metadata
        if pos
            .checked_add(3)
            .ok_or_else(|| PqcError::Crypto("meta overflow".into()))?
            > plain.len()
        {
            return Err(PqcError::Crypto("meta truncated".into()));
        }
        let is_creator = *plain
            .get(pos)
            .ok_or_else(|| PqcError::Crypto("meta truncated".into()))?
            != 0;
        let invite_policy = *plain
            .get(
                pos.checked_add(1)
                    .ok_or_else(|| PqcError::Crypto("meta overflow".into()))?,
            )
            .ok_or_else(|| PqcError::Crypto("meta truncated".into()))?;
        let approval_required = *plain
            .get(
                pos.checked_add(2)
                    .ok_or_else(|| PqcError::Crypto("meta overflow".into()))?,
            )
            .ok_or_else(|| PqcError::Crypto("meta truncated".into()))?
            != 0;
        pos = pos
            .checked_add(3)
            .ok_or_else(|| PqcError::Crypto("meta overflow".into()))?;

        // v0x03: 房间配置
        let (key_rotation_interval_secs, max_file_size) = if version >= 0x03 {
            if pos
                .checked_add(16)
                .ok_or_else(|| PqcError::Crypto("config overflow".into()))?
                > plain.len()
            {
                return Err(PqcError::Crypto("v0x03 config truncated".into()));
            }
            let rot = u64::from_le_bytes(
                <[u8; 8]>::try_from(
                    plain
                        .get(
                            pos..pos
                                .checked_add(8)
                                .ok_or_else(|| PqcError::Crypto("config overflow".into()))?,
                        )
                        .ok_or_else(|| PqcError::Crypto("config rot truncated".into()))?,
                )
                .map_err(|_e| PqcError::Crypto("config rot parse".into()))?,
            );
            let mfs = u64::from_le_bytes(
                <[u8; 8]>::try_from(
                    plain
                        .get(
                            pos.checked_add(8)
                                .ok_or_else(|| PqcError::Crypto("config overflow".into()))?
                                ..pos
                                    .checked_add(16)
                                    .ok_or_else(|| PqcError::Crypto("config overflow".into()))?,
                        )
                        .ok_or_else(|| PqcError::Crypto("config mfs truncated".into()))?,
                )
                .map_err(|_e| PqcError::Crypto("config mfs parse".into()))?,
            );
            (rot, mfs)
        } else {
            (0u64, 0u64)
        };

        // v0x04: encrypt_counter/pq_gen/recv_counters
        let (encrypt_counter, pq_gen, pq_key_history, recv_counters) = if version >= 0x04 {
            if pos
                .checked_add(8)
                .ok_or_else(|| PqcError::Crypto("v0x04 counter overflow".into()))?
                > plain.len()
            {
                return Err(PqcError::Crypto("v0x04 counters truncated".into()));
            }
            let enc_cnt = u32::from_le_bytes(
                <[u8; 4]>::try_from(
                    plain
                        .get(
                            pos..pos
                                .checked_add(4)
                                .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?,
                        )
                        .ok_or_else(|| PqcError::Crypto("v0x04 enc_cnt truncated".into()))?,
                )
                .map_err(|_e| PqcError::Crypto("enc_cnt parse".into()))?,
            );
            let pqg = u16::from_le_bytes(
                <[u8; 2]>::try_from(
                    plain
                        .get(
                            pos.checked_add(4)
                                .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?
                                ..pos
                                    .checked_add(6)
                                    .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?,
                        )
                        .ok_or_else(|| PqcError::Crypto("v0x04 pqg truncated".into()))?,
                )
                .map_err(|_e| PqcError::Crypto("pqg parse".into()))?,
            );
            pos = pos
                .checked_add(6)
                .ok_or_else(|| PqcError::Crypto("v0x04 pos overflow".into()))?;

            // pq_key_history
            let hist_len = usize::from(u16::from_le_bytes(
                <[u8; 2]>::try_from(
                    plain
                        .get(
                            pos..pos
                                .checked_add(2)
                                .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?,
                        )
                        .ok_or_else(|| PqcError::Crypto("v0x04 hist_len truncated".into()))?,
                )
                .map_err(|_e| PqcError::Crypto("hist_len parse".into()))?,
            ));
            pos = pos
                .checked_add(2)
                .ok_or_else(|| PqcError::Crypto("v0x04 pos overflow".into()))?;
            let mut history = VecDeque::with_capacity(hist_len.min(ROOM_RATCHET_HISTORY));
            for _ in 0..hist_len {
                if pos
                    .checked_add(34)
                    .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?
                    > plain.len()
                {
                    break;
                }
                let gen = u16::from_le_bytes(
                    <[u8; 2]>::try_from(
                        plain
                            .get(
                                pos..pos
                                    .checked_add(2)
                                    .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?,
                            )
                            .ok_or_else(|| PqcError::Crypto("v0x04 gen truncated".into()))?,
                    )
                    .map_err(|_e| PqcError::Crypto("gen parse".into()))?,
                );
                let key: [u8; 32] = plain
                    .get(
                        pos.checked_add(2)
                            .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?
                            ..pos
                                .checked_add(34)
                                .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?,
                    )
                    .ok_or_else(|| PqcError::Crypto("v0x04 key truncated".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Crypto("key parse".into()))?;
                history.push_back((gen, Zeroizing::new(key)));
                pos = pos
                    .checked_add(34)
                    .ok_or_else(|| PqcError::Crypto("v0x04 pos overflow".into()))?;
            }

            // recv_counters
            let rcv_len = usize::from(u16::from_le_bytes(
                <[u8; 2]>::try_from(
                    plain
                        .get(
                            pos..pos
                                .checked_add(2)
                                .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?,
                        )
                        .ok_or_else(|| PqcError::Crypto("v0x04 rcv_len truncated".into()))?,
                )
                .map_err(|_e| PqcError::Crypto("rcv_len parse".into()))?,
            ));
            pos = pos
                .checked_add(2)
                .ok_or_else(|| PqcError::Crypto("v0x04 pos overflow".into()))?;
            let mut rcv = HashMap::new();
            for _ in 0..rcv_len {
                if pos
                    .checked_add(36)
                    .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?
                    > plain.len()
                {
                    break;
                }
                let sender: [u8; 32] = plain
                    .get(
                        pos..pos
                            .checked_add(32)
                            .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?,
                    )
                    .ok_or_else(|| PqcError::Crypto("v0x04 sender truncated".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Crypto("sender parse".into()))?;
                let cnt = u32::from_le_bytes(
                    <[u8; 4]>::try_from(
                        plain
                            .get(
                                pos.checked_add(32)
                                    .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?
                                    ..pos
                                        .checked_add(36)
                                        .ok_or_else(|| PqcError::Crypto("v0x04 overflow".into()))?,
                            )
                            .ok_or_else(|| PqcError::Crypto("v0x04 cnt truncated".into()))?,
                    )
                    .map_err(|_e| PqcError::Crypto("cnt parse".into()))?,
                );
                rcv.insert(sender, cnt);
                pos = pos
                    .checked_add(36)
                    .ok_or_else(|| PqcError::Crypto("v0x04 pos overflow".into()))?;
            }
            (enc_cnt, pqg, history, rcv)
        } else {
            (0u32, 0u16, VecDeque::new(), HashMap::new())
        };

        // == 开始重建 ==

        // 1. 重建 backend
        let backend = OpenMlsRustCrypto::default();
        {
            let storage_values: Vec<(Vec<u8>, Vec<u8>)> = serde_json::from_slice(storage_json)
                .map_err(|e| PqcError::Format(format!("storage json: {e}")))?;
            let mut values = backend
                .storage()
                .values
                .write()
                .map_err(|_e| PqcError::Crypto("MLS storage lock poisoned".into()))?;
            for (k, v) in storage_values {
                values.insert(k, v);
            }
        }

        // 2. 重建 signer 并存入 backend
        let signer = SignatureKeyPair::tls_deserialize(&mut &signer_bytes[..])
            .map_err(|e| PqcError::Crypto(format!("signer deserialize: {e:?}")))?;
        signer
            .store(backend.storage())
            .map_err(|e| PqcError::Crypto(format!("signer store: {e:?}")))?;

        // 3. 重建 key_package
        let kp_in = KeyPackageIn::tls_deserialize(&mut &kp_bytes[..])
            .map_err(|e| PqcError::Crypto(format!("KP deserialize: {e:?}")))?;
        let key_package = kp_in
            .validate(backend.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| PqcError::Crypto(format!("KP validate: {e:?}")))?;

        // 4. 重建 group
        let group: Option<MlsGroup> = match &group_id {
            Some(gid) => {
                let loaded = MlsGroup::load(backend.storage(), &GroupId::from_slice(gid))
                    .map_err(|e| PqcError::Crypto(format!("MlsGroup load: {e:?}")))?;
                Some(loaded.ok_or_else(|| PqcError::Crypto("group not in storage".into()))?)
            }
            None => None,
        };

        Ok(Self {
            group,
            backend,
            signer,
            key_package,
            pq_room_key,
            is_creator,
            invite_policy,
            approval_required,
            key_rotation_interval_secs,
            max_file_size,
            encrypt_counter,
            recv_counters,
            pq_gen,
            pq_key_history,
        })
    }

    /// 加密应用消息（双层：消息级密钥内层 + MLS 外层）
    /// MLS application plaintext 格式:
    /// [counter:4][pq_gen:2][sealed_box(msg_key, payload)]
    /// `sealed_box` 自带 nonce；header 仅放在外层，不再重复塞入密文内部。
    pub fn encrypt_message(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PqcError> {
        use openmls::prelude::tls_codec::Serialize as _;
        let group = get_group(&mut self.group)?;
        let epoch_id = group
            .epoch()
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("epoch 序列化失败: {e:?}")))?;

        let inner = if let Some(ref mut pqk) = self.pq_room_key {
            let counter = self.encrypt_counter;
            self.encrypt_counter = self.encrypt_counter.wrapping_add(1);

            // 方案B: 每 ROOM_RATCHET_INTERVAL 条消息自推 pq_key
            if counter > 0 && counter.is_multiple_of(ROOM_RATCHET_INTERVAL) {
                let old_pqk = std::mem::take(&mut **pqk);
                let old_gen = self.pq_gen;
                self.pq_gen = self.pq_gen.wrapping_add(1);
                let new_pq_key = kdf::derive_room_ratchet_key(&old_pqk)?;
                **pqk = *new_pq_key;
                // 保留历史
                if self.pq_key_history.len() >= ROOM_RATCHET_HISTORY {
                    self.pq_key_history.pop_front();
                }
                self.pq_key_history
                    .push_back((old_gen, Zeroizing::new(old_pqk)));
            }

            // 方案A: 消息级密钥派生
            let msg_key = kdf::derive_room_message_key(&**pqk, &epoch_id, counter)?;
            let payload_ct = sealed_box::seal(&msg_key, plaintext);

            // 构建 MLS 应用明文: [counter:4][pq_gen:2][sealed_box(payload)]
            let cap = 6_usize.saturating_add(payload_ct.len());
            let mut outer_plain = Vec::with_capacity(cap);
            outer_plain.extend_from_slice(&counter.to_le_bytes());
            outer_plain.extend_from_slice(&self.pq_gen.to_le_bytes());
            outer_plain.extend_from_slice(&payload_ct);

            outer_plain
        } else {
            // 无 pq_key 时直接发送明文
            plaintext.to_vec()
        };

        // 外层: MLS 加密
        let msg = group
            .create_message(&self.backend, &self.signer, &inner)
            .map_err(|e| PqcError::Crypto(format!("消息加密失败: {e:?}")))?;
        msg.tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("消息序列化失败: {e:?}")))
    }

    /// 解密应用消息（外层 MLS 解密 + 内层 `PqRoomKey` 解密）
    pub fn decrypt_message(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, PqcError> {
        let group = get_group(&mut self.group)?;
        // 外层: MLS 解密
        let mls_msg = MlsMessageIn::tls_deserialize(&mut &ciphertext[..])
            .map_err(|e| PqcError::Crypto(format!("消息反序列化失败: {e:?}")))?;
        let body = mls_msg.extract();
        let processed = match body {
            MlsMessageBodyIn::PrivateMessage(pm) => catch_unwind(AssertUnwindSafe(|| {
                group.process_message(&self.backend, pm)
            }))
            .map_err(|_e| PqcError::Crypto("MLS 密文解密失败".into()))?
            .map_err(|e| PqcError::Crypto(format!("消息处理失败: {e:?}")))?,
            MlsMessageBodyIn::PublicMessage(pm) => catch_unwind(AssertUnwindSafe(|| {
                group.process_message(&self.backend, pm)
            }))
            .map_err(|_e| PqcError::Crypto("MLS 密文解密失败".into()))?
            .map_err(|e| PqcError::Crypto(format!("消息处理失败: {e:?}")))?,
            _ => return Err(PqcError::Format("不支持的消息格式".into())),
        };

        let plaintext = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app_msg) => app_msg.into_bytes(),
            ProcessedMessageContent::StagedCommitMessage(_staged) => {
                group
                    .merge_pending_commit(&self.backend)
                    .map_err(|e| PqcError::Crypto(format!("合并 commit 失败: {e:?}")))?;
                return Ok(b"_COMMIT_ACK_".to_vec());
            }
            _ => return Ok(Vec::new()),
        };

        // 内层: 消息级密钥解密 + 内层棘轮追赶
        if let Some(ref mut pqk) = self.pq_room_key {
            if plaintext.len() < 6 + 24 {
                return Err(PqcError::Crypto("内层密文太短（需>=30字节）".into()));
            }
            // 提取 counter 和 pq_gen（MLS 应用明文头部，在 sealed_box 外部）
            let msg_counter = u32::from_le_bytes(
                plaintext
                    .get(..4)
                    .ok_or_else(|| PqcError::Crypto("counter 解析失败".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Crypto("counter 解析失败".into()))?,
            );
            let msg_pq_gen = u16::from_le_bytes(
                plaintext
                    .get(4..6)
                    .ok_or_else(|| PqcError::Crypto("pq_gen 解析失败".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Crypto("pq_gen 解析失败".into()))?,
            );
            let inner_ct = plaintext
                .get(6..)
                .ok_or_else(|| PqcError::Crypto("内层密文截断".into()))?;
            let sender_key = replay_sender_key();

            if let Some(last_counter) = self.recv_counters.get(&sender_key) {
                if msg_counter <= *last_counter {
                    return Err(PqcError::Crypto("检测到重复或回退的消息 counter".into()));
                }
            }

            // 方案B: 如果对方代次更先进，追赶
            if msg_pq_gen > self.pq_gen {
                let steps = msg_pq_gen.wrapping_sub(self.pq_gen);
                if steps > 100 {
                    return Err(PqcError::Crypto("pq_gen 差距过大".into()));
                }
                for _ in 0..steps {
                    let old_pqk = std::mem::take(&mut **pqk);
                    let old_gen = self.pq_gen;
                    self.pq_gen = self.pq_gen.wrapping_add(1);
                    let new_pq_key = kdf::derive_room_ratchet_key(&old_pqk)?;
                    **pqk = *new_pq_key;
                    if self.pq_key_history.len() >= ROOM_RATCHET_HISTORY {
                        self.pq_key_history.pop_front();
                    }
                    self.pq_key_history
                        .push_back((old_gen, Zeroizing::new(old_pqk)));
                }
            }

            // 方案A: 查找正确的 pq_key（可能来自历史）
            let dec_key = if msg_pq_gen == self.pq_gen {
                Zeroizing::new(**pqk)
            } else if msg_pq_gen < self.pq_gen {
                // 在历史中查找
                match self.pq_key_history.iter().find(|(g, _)| *g == msg_pq_gen) {
                    Some((_, k)) => Zeroizing::new(**k),
                    None => {
                        return Err(PqcError::Crypto(format!(
                            "pq_gen {} 已不在历史中",
                            msg_pq_gen
                        )))
                    }
                }
            } else {
                return Err(PqcError::Crypto("pq_gen 追赶失败".into()));
            };

            use openmls::prelude::tls_codec::Serialize as _;
            let epoch_id = group
                .epoch()
                .tls_serialize_detached()
                .map_err(|e| PqcError::Crypto(format!("epoch 序列化失败: {e:?}")))?;

            let msg_key = kdf::derive_room_message_key(&*dec_key, &epoch_id, msg_counter)?;

            let payload = sealed_box::open(&msg_key, inner_ct)
                .map_err(|e| PqcError::Crypto(format!("消息密钥解密失败: {e:?}")))?;

            self.recv_counters.insert(sender_key, msg_counter);

            Ok(payload)
        } else {
            Ok(plaintext)
        }
    }

    pub fn produce_welcome(
        &mut self,
        joiner_key_package: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), PqcError> {
        let group = get_group(&mut self.group)?;

        // 反序列化并验证新成员的 KeyPackage
        let kp_in = KeyPackageIn::tls_deserialize(&mut &joiner_key_package[..])
            .map_err(|e| PqcError::Format(format!("KeyPackage 反序列化失败: {e:?}")))?;

        let joiner_kp = kp_in
            .validate(self.backend.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| PqcError::Format(format!("KeyPackage 验证失败: {e:?}")))?;

        // 将新成员添加到群组
        let (_commit, welcome, _group_info) = group
            .add_members(&self.backend, &self.signer, &[joiner_kp])
            .map_err(|e| PqcError::Crypto(format!("添加成员失败: {e:?}")))?;

        // 合并 pending commit
        group
            .merge_pending_commit(&self.backend)
            .map_err(|e| PqcError::Crypto(format!("合并 commit 失败: {e:?}")))?;

        // 序列化 Welcome 消息
        let welcome_bytes = welcome
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("Welcome 序列化失败: {e:?}")))?;

        // 导出 RatchetTree（新成员加入需要）
        let tree = group.export_ratchet_tree();
        let tree_bytes = tree
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("RatchetTree 序列化失败: {e:?}")))?;

        Ok((welcome_bytes, tree_bytes))
    }

    /// 通过 Welcome 加入群组（0.8: 使用 `StagedWelcome` API）
    pub fn join_from_welcome(
        &mut self,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: &[u8],
    ) -> Result<(), PqcError> {
        // 反序列化 Welcome
        let mls_msg_in = MlsMessageIn::tls_deserialize(&mut &welcome_bytes[..])
            .map_err(|e| PqcError::Crypto(format!("Welcome 反序列化失败: {e:?}")))?;

        let welcome = match mls_msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(PqcError::Format("不是 Welcome 消息".into())),
        };

        // 反序列化 RatchetTree
        let tree_in = RatchetTreeIn::tls_deserialize(&mut &ratchet_tree_bytes[..])
            .map_err(|e| PqcError::Crypto(format!("RatchetTree 反序列化失败: {e:?}")))?;

        // 0.8: 使用 StagedWelcome + MlsGroupJoinConfig
        let join_config = MlsGroupJoinConfig::builder().build();
        let staged_join =
            StagedWelcome::new_from_welcome(&self.backend, &join_config, welcome, Some(tree_in))
                .map_err(|e| PqcError::Crypto(format!("加入群组失败: {e:?}")))?;

        let group = staged_join
            .into_group(&self.backend)
            .map_err(|e| PqcError::Crypto(format!("加入群组失败: {e:?}")))?;

        self.group = Some(group);
        Ok(())
    }

    /// 导出自身 KeyPackage（用于发给群主邀请）
    pub fn export_key_package(&self) -> Result<Vec<u8>, PqcError> {
        self.key_package
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("KeyPackage 序列化失败: {e:?}")))
    }

    /// 设置 PqRoomKey（加入者收到群主分发的密钥后调用）
    pub fn set_pq_room_key(&mut self, key: [u8; 32]) {
        self.pq_room_key = Some(Zeroizing::new(key));
        self.pq_gen = 0;
        self.pq_key_history.clear();
        self.recv_counters.clear();
    }

    /// 获取 PqRoomKey（群主分发给新成员）
    pub fn pq_room_key_bytes(&self) -> Option<[u8; 32]> {
        self.pq_room_key.as_ref().map(|k| **k)
    }

    /// 是否有 `PqRoomKey`
    pub const fn has_pq_room_key(&self) -> bool {
        self.pq_room_key.is_some()
    }

    /// 是否尚未加入群组（group 为 None）
    pub const fn is_pending_join(&self) -> bool {
        self.group.is_none()
    }

    /// 轮转 PqRoomKey：生成新 32 字节随机密钥
    /// 返回新密钥，调用方需用 `EpochKey` 加密后广播给其他成员
    pub fn rotate_pq_room_key(&mut self) -> Option<[u8; 32]> {
        let mut new_key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *new_key);
        self.pq_room_key = Some(new_key);
        self.pq_room_key.as_ref().map(|k| **k)
    }

    /// 成员主动离开群组
    /// 执行 MLS `leave_group` → commit，然后自动轮转 `PqRoomKey`
    /// 返回 (新密钥, 序列化后的 MLS commit 消息)
    pub fn leave_group(&mut self) -> Result<(Option<[u8; 32]>, Vec<u8>), PqcError> {
        let group = get_group(&mut self.group)?;
        let mls_msg = group
            .leave_group(&self.backend, &self.signer)
            .map_err(|e| PqcError::Crypto(format!("离开群组失败: {e:?}")))?;

        let commit_bytes = mls_msg
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("commit 序列化失败: {e:?}")))?;

        // 离开后自动轮转 PqRoomKey（防止离开者继续解密）
        let new_key = self.rotate_pq_room_key();
        Ok((new_key, commit_bytes))
    }

    /// 踢出指定成员（仅群主可调用）
    /// 参数: 被踢成员在树中的 `LeafNodeIndex`
    /// 执行 MLS `remove_members` → commit，然后自动轮转 `PqRoomKey`
    /// 返回 (新密钥, 序列化后的 MLS commit 消息)
    pub fn remove_member(
        &mut self,
        member_index: LeafNodeIndex,
    ) -> Result<(Option<[u8; 32]>, Vec<u8>), PqcError> {
        let group = get_group(&mut self.group)?;
        let (commit, _, _) = group
            .remove_members(&self.backend, &self.signer, &[member_index])
            .map_err(|e| PqcError::Crypto(format!("移除成员失败: {e:?}")))?;

        let commit_bytes = commit
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("commit 序列化失败: {e:?}")))?;

        // 踢出后自动轮转 PqRoomKey
        let new_key = self.rotate_pq_room_key();
        Ok((new_key, commit_bytes))
    }
}

// ---- 持久化辅助 ----

pub(crate) fn derive_room_key(room_id: &[u8; 32]) -> Result<[u8; 32], PqcError> {
    let master = crate::auth::passphrase::get_data_key()?;
    let mut key = [0u8; 32];
    let info = format!("nyarl-rooms-v1:{}", hex::encode(room_id));
    kdf::hkdf_expand_into(&master, info.as_bytes(), &mut key)?;
    Ok(key)
}

/// 将 `MlsGroupState` 保存到存储（加密）
pub fn save_room_state(
    storage: &AppStorage,
    room_id: &[u8; 32],
    state: &MlsGroupState,
) -> Result<(), PqcError> {
    let key = derive_room_key(room_id)?;
    let data = state.serialize_encrypted(&key)?;
    let db_key = format!("room:state:{}", hex::encode(room_id));
    AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
        tx.insert(ks, db_key.as_bytes(), &data);
        Ok(())
    })?;
    Ok(())
}

/// 从存储加载 MlsGroupState（解密）
pub fn load_room_state(
    storage: &AppStorage,
    room_id: &[u8; 32],
) -> Result<Option<MlsGroupState>, PqcError> {
    let db_key = format!("room:state:{}", hex::encode(room_id));
    AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
        match snap
            .get(ks, db_key.as_bytes())
            .map_err(|e| PqcError::Storage(format!("room state get: {e}")))?
        {
            Some(data) => {
                let rt_key = derive_room_key(room_id)?;
                let state = MlsGroupState::deserialize_encrypted(&rt_key, data.as_ref())?;
                Ok(Some(state))
            }
            None => Ok(None),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_group_pair() -> (MlsGroupState, MlsGroupState) {
        let group_id = vec![0x55u8; 32];
        let mut creator = MlsGroupState::create(group_id, "creator", 0, false).unwrap();
        let mut joiner = MlsGroupState::prepare_joiner("joiner").unwrap();
        let joiner_kp = joiner.export_key_package().unwrap();
        let (welcome, tree) = creator.produce_welcome(&joiner_kp).unwrap();
        joiner.join_from_welcome(&welcome, &tree).unwrap();
        let pq_key = creator.pq_room_key_bytes().unwrap();
        joiner.set_pq_room_key(pq_key);
        (creator, joiner)
    }

    #[test]
    fn test_create_and_encrypt() {
        let group_id = vec![0x10u8; 32];
        let mut state = MlsGroupState::create(group_id.clone(), "test-group", 0, false).unwrap();
        let plain = b"hello mls group";
        let ct = state.encrypt_message(plain).unwrap();
        assert!(!ct.is_empty());
    }

    #[test]
    fn test_export_key_package() {
        let group_id = vec![0x20u8; 32];
        let state = MlsGroupState::create(group_id, "test-kp", 0, false).unwrap();
        let kp = state.export_key_package().unwrap();
        assert!(!kp.is_empty());
    }

    #[test]
    fn test_prepare_joiner() {
        let state = MlsGroupState::prepare_joiner("test-joiner").unwrap();
        assert!(state.group.is_none());
        assert!(!state.export_key_package().unwrap().is_empty());
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let (mut creator, mut joiner) = setup_group_pair();
        let plain = b"hello secure room";
        let ct = creator.encrypt_message(plain).unwrap();
        let dec = joiner.decrypt_message(&ct).unwrap();
        assert_eq!(dec, plain);
    }

    #[test]
    fn test_decrypt_tampered_ciphertext_fails() {
        let (mut creator, mut joiner) = setup_group_pair();
        let plain = b"tamper me";
        let mut ct = creator.encrypt_message(plain).unwrap();
        let last = ct.len().saturating_sub(1);
        if let Some(byte) = ct.get_mut(last) {
            *byte ^= 0x01;
        }
        assert!(joiner.decrypt_message(&ct).is_err());
    }

    #[test]
    fn test_replay_same_message_fails() {
        let (mut creator, mut joiner) = setup_group_pair();
        let ct = creator.encrypt_message(b"replay test").unwrap();
        let first = joiner.decrypt_message(&ct).unwrap();
        assert_eq!(first, b"replay test");
        assert!(joiner.decrypt_message(&ct).is_err());
    }
}

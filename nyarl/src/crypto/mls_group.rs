//! MLS（RFC 9420）群组加密 — 基于 openmls 0.8
//!
//! 群聊加密基于 MLS 协议 + `PqRoomKey` 双层包裹。
//! `PqRoomKey` 通过 1v1 PQ 三棘轮分发，即使 MLS 被量子破解也无法解密。

use crate::crypto::kdf;
use crate::crypto::sealed_box;
use crate::error::PqcError;
use crate::room_protocol::{
    DevelopmentRoomGenesisCore, DevelopmentRoomInvite, DevelopmentRoomInviteCore,
    SignedDevelopmentRoomGenesis,
};

use crate::store::storage::AppStorage;
use blake2::{Blake2s256, Digest as _};
use ed25519_dalek::SigningKey;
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

/// 房间密钥（`PqRoomKey`）轮换后保留的代次数。
///
/// 历史消息密钥由「代次对应的房间密钥」派生，所以读旧代条目需要旧代密钥。
/// 保留最近 `ROOM_KEY_RETENTION` 代，更早的密钥被丢弃，对应条目只报错不误读。
pub const ROOM_KEY_RETENTION: usize = 5;

/// 房间密钥交接负载的线格式版本
pub const PQ_HANDOFF_VERSION: u8 = 1;
/// 交接负载里最多携带的接收计数器条数（防止对端塞入超大负载）
pub const PQ_HANDOFF_MAX_RECV_COUNTERS: usize = 256;

/// 房间层密钥交接负载（H1）
///
/// 创建者把 `PqRoomKey` 交给新成员时，必须同时交出内层棘轮状态。
/// 只给密钥会让加入者的 `pq_gen`/计数器从 0 开始，与创建者已推进的代次错位，
/// 之后创建者发出的消息加入者永远解不开（反向也永远对不上）。
#[derive(Clone)]
pub struct PqRoomKeyHandoff {
    /// 房间密钥轮换代次
    pub generation: u32,
    /// 内层 pq 棘轮代次
    pub pq_gen: u16,
    /// 发送计数器（接收方从同一计数继续，避免落代/跳代）
    pub encrypt_counter: u32,
    /// 历史 pq_key（旧代次，用于解密仍在途的延迟消息）
    pub pq_key_history: Vec<(u16, [u8; 32])>,
    /// 接收计数器（发送者 key → 最后 counter）
    pub recv_counters: Vec<([u8; 32], u32)>,
    /// 密钥本体
    pub key: [u8; 32],
}

fn handoff_field<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], PqcError> {
    data.get(offset..offset + N)
        .ok_or_else(|| PqcError::Format("交接负载截断".into()))?
        .try_into()
        .map_err(|_e| PqcError::Format("交接负载字段长度不符".into()))
}

impl PqRoomKeyHandoff {
    /// 序列化：[ver:1][gen:4][pq_gen:2][counter:4][hist_len:1][hist(gen:2,key:32)*][recv_len:2][recv(key:32,counter:4)*][key:32]
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let skip = self.pq_key_history.len().saturating_sub(ROOM_RATCHET_HISTORY);
        let history: Vec<&(u16, [u8; 32])> = self.pq_key_history.iter().skip(skip).collect();
        let recv: Vec<&([u8; 32], u32)> = self
            .recv_counters
            .iter()
            .take(PQ_HANDOFF_MAX_RECV_COUNTERS)
            .collect();
        let mut out = Vec::with_capacity(12 + history.len() * 34 + 2 + recv.len() * 36 + 32);
        out.push(PQ_HANDOFF_VERSION);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.pq_gen.to_le_bytes());
        out.extend_from_slice(&self.encrypt_counter.to_le_bytes());
        out.push(u8::try_from(history.len()).unwrap_or(0));
        for (generation, key) in &history {
            out.extend_from_slice(&generation.to_le_bytes());
            out.extend_from_slice(key.as_slice());
        }
        out.extend_from_slice(&u16::try_from(recv.len()).unwrap_or(0).to_le_bytes());
        for (sender_key, counter) in &recv {
            out.extend_from_slice(sender_key.as_slice());
            out.extend_from_slice(&counter.to_le_bytes());
        }
        out.extend_from_slice(&self.key);
        out
    }

    /// 解析并校验交接负载
    ///
    /// # Errors
    ///
    /// 版本不符、长度不符、历史条数超限或历史代次不早于当前代次时返回错误。
    pub fn decode(data: &[u8]) -> Result<Self, PqcError> {
        let version = *data
            .first()
            .ok_or_else(|| PqcError::Format("交接负载为空".into()))?;
        if version != PQ_HANDOFF_VERSION {
            return Err(PqcError::Format(format!(
                "交接负载版本 {version} 不受支持（只认 {PQ_HANDOFF_VERSION}）"
            )));
        }
        let generation = u32::from_le_bytes(handoff_field::<4>(data, 1)?);
        let pq_gen = u16::from_le_bytes(handoff_field::<2>(data, 5)?);
        let encrypt_counter = u32::from_le_bytes(handoff_field::<4>(data, 7)?);
        let hist_len = usize::from(*data.get(11).ok_or_else(|| PqcError::Format("交接负载截断".into()))?);
        if hist_len > ROOM_RATCHET_HISTORY {
            return Err(PqcError::Format(format!(
                "交接负载历史条数 {hist_len} 超过上限 {ROOM_RATCHET_HISTORY}"
            )));
        }
        let mut offset = 12usize;
        let mut pq_key_history = Vec::with_capacity(hist_len);
        for _ in 0..hist_len {
            let generation = u16::from_le_bytes(handoff_field::<2>(data, offset)?);
            let key = handoff_field::<32>(data, offset + 2)?;
            pq_key_history.push((generation, key));
            offset += 34;
        }
        let recv_len = usize::from(u16::from_le_bytes(handoff_field::<2>(data, offset)?));
        offset += 2;
        if recv_len > PQ_HANDOFF_MAX_RECV_COUNTERS {
            return Err(PqcError::Format(format!(
                "交接负载接收计数器 {recv_len} 条超过上限 {PQ_HANDOFF_MAX_RECV_COUNTERS}"
            )));
        }
        let mut recv_counters = Vec::with_capacity(recv_len);
        for _ in 0..recv_len {
            let sender_key = handoff_field::<32>(data, offset)?;
            let counter = u32::from_le_bytes(handoff_field::<4>(data, offset + 32)?);
            recv_counters.push((sender_key, counter));
            offset += 36;
        }
        let key = handoff_field::<32>(data, offset)?;
        offset += 32;
        if offset != data.len() {
            return Err(PqcError::Format("交接负载长度不符".into()));
        }
        if let Some((generation, _)) = pq_key_history.iter().find(|(g, _)| *g >= pq_gen) {
            return Err(PqcError::Format(format!(
                "交接负载历史代次 {generation} 不早于当前代次 {pq_gen}"
            )));
        }
        Ok(Self {
            generation,
            pq_gen,
            encrypt_counter,
            pq_key_history,
            recv_counters,
            key,
        })
    }
}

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
    /// 方案A：接收方记录每个 MLS epoch + member leaf 的上次 counter
    pub recv_counters: HashMap<[u8; 32], u32>,
    /// 房间密钥轮换代次：成员移除/主动退群后递增，接收方只接受严格更大的代号
    pq_room_key_gen: u32,
    /// 已退役的房间密钥（代次, 密钥），由旧到新，用来读旧代次的历史条目。
    ///
    /// 只在内存与本地房间状态里存在，不进任何线协议；离开/被移除时清空。
    pq_room_key_prev: VecDeque<(u32, Zeroizing<[u8; 32]>)>,
    /// 方案B：当前 pq_key 代次
    pub pq_gen: u16,
    /// 方案B：历史 pq_key（用于解密使用旧代次的延迟消息）
    pub pq_key_history: VecDeque<(u16, Zeroizing<[u8; 32]>)>,
    /// 被拒绝的越界 pq_gen 次数（H2：发送方自称代次不得越过本地代次+1）
    pub pq_gen_rejects: u64,
    room_auth_signing_seed: Zeroizing<[u8; 32]>,
    development_room_genesis: Option<SignedDevelopmentRoomGenesis>,
}

fn generate_room_auth_signing_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *seed);
    seed
}

/// 内部辅助：获取 group 的可变引用
fn get_group(group: &mut Option<MlsGroup>) -> Result<&mut MlsGroup, PqcError> {
    group
        .as_mut()
        .ok_or_else(|| PqcError::Crypto("尚未加入群组".into()))
}

fn replay_sender_key(sender: &Sender, epoch: GroupEpoch) -> Result<[u8; 32], PqcError> {
    let Sender::Member(leaf_index) = sender else {
        return Err(PqcError::Crypto(
            "MLS application message sender is not a group member".into(),
        ));
    };
    let mut hasher = Blake2s256::new();
    hasher.update(b"nyarl-mls-replay-sender-v2");
    hasher.update(epoch.as_u64().to_le_bytes());
    hasher.update(leaf_index.u32().to_le_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    Ok(key)
}

fn check_replay_counter(
    recv_counters: &HashMap<[u8; 32], u32>,
    sender_key: &[u8; 32],
    msg_counter: u32,
) -> Result<(), PqcError> {
    if recv_counters
        .get(sender_key)
        .is_some_and(|last_counter| msg_counter <= *last_counter)
    {
        return Err(PqcError::Crypto("检测到重复或回退的消息 counter".into()));
    }
    Ok(())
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
            pq_room_key_gen: 0,
            pq_room_key_prev: VecDeque::with_capacity(ROOM_KEY_RETENTION),
            pq_gen: 0,
            pq_key_history: VecDeque::with_capacity(ROOM_RATCHET_HISTORY),
            pq_gen_rejects: 0,
            room_auth_signing_seed: generate_room_auth_signing_seed(),
            development_room_genesis: None,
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
            pq_room_key_gen: 0,
            pq_room_key_prev: VecDeque::with_capacity(ROOM_KEY_RETENTION),
            pq_gen: 0,
            pq_key_history: VecDeque::with_capacity(ROOM_RATCHET_HISTORY),
            pq_gen_rejects: 0,
            room_auth_signing_seed: generate_room_auth_signing_seed(),
            development_room_genesis: None,
        })
    }

    #[must_use]
    pub fn room_auth_public_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.room_auth_signing_seed)
            .verifying_key()
            .to_bytes()
    }

    pub fn sign_and_bind_development_room_genesis(
        &mut self,
        core: DevelopmentRoomGenesisCore,
    ) -> Result<SignedDevelopmentRoomGenesis, PqcError> {
        if !self.is_creator {
            return Err(PqcError::Crypto(
                "only the room creator can sign development genesis".into(),
            ));
        }
        if core.creator_room_auth_public_key != self.room_auth_public_key() {
            return Err(PqcError::Crypto(
                "development genesis creator room key mismatch".into(),
            ));
        }
        let signer = SigningKey::from_bytes(&self.room_auth_signing_seed);
        let signed =
            SignedDevelopmentRoomGenesis::sign(core, &signer).map_err(PqcError::Crypto)?;
        self.bind_development_room_genesis(signed.clone())?;
        Ok(signed)
    }

    pub fn bind_development_room_genesis(
        &mut self,
        signed: SignedDevelopmentRoomGenesis,
    ) -> Result<(), PqcError> {
        signed.verify().map_err(PqcError::Crypto)?;
        if self.is_creator
            && signed.core.creator_room_auth_public_key != self.room_auth_public_key()
        {
            return Err(PqcError::Crypto(
                "development genesis is not bound to this creator state".into(),
            ));
        }
        if let Some(group) = &self.group {
            if group.group_id().as_slice() != signed.core.room_id {
                return Err(PqcError::Crypto(
                    "development genesis room id does not match MLS group id".into(),
                ));
            }
        }
        if let Some(existing) = &self.development_room_genesis {
            if existing != &signed {
                return Err(PqcError::Crypto(
                    "development room genesis is immutable once bound".into(),
                ));
            }
            return Ok(());
        }
        self.development_room_genesis = Some(signed);
        Ok(())
    }

    #[must_use]
    pub fn development_room_genesis(&self) -> Option<&SignedDevelopmentRoomGenesis> {
        self.development_room_genesis.as_ref()
    }

    pub fn sign_development_room_invite(
        &self,
        core: DevelopmentRoomInviteCore,
    ) -> Result<DevelopmentRoomInvite, PqcError> {
        if !self.is_creator {
            return Err(PqcError::Crypto(
                "development profile only permits creator-signed invitations".into(),
            ));
        }
        let genesis = self
            .development_room_genesis
            .clone()
            .ok_or_else(|| PqcError::Crypto("development room genesis is missing".into()))?;
        let signer = SigningKey::from_bytes(&self.room_auth_signing_seed);
        DevelopmentRoomInvite::sign(genesis, core, &signer).map_err(PqcError::Crypto)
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
        buf.extend_from_slice(&0x07u8.to_le_bytes());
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

        // v0x05: per-room authentication signing seed and immutable development genesis.
        buf.extend_from_slice(&self.room_auth_signing_seed[..]);
        let genesis = self
            .development_room_genesis
            .as_ref()
            .map(SignedDevelopmentRoomGenesis::encode)
            .unwrap_or_default();
        buf.extend_from_slice(
            &u16::try_from(genesis.len())
                .map_err(|_| PqcError::Crypto("development genesis is too long".into()))?
                .to_le_bytes(),
        );
        buf.extend_from_slice(&genesis);

        // v0x06: 房间密钥轮换代次（接收方按严格单调规则校验）
        buf.extend_from_slice(&self.pq_room_key_gen.to_le_bytes());

        // v0x07: 退役房间密钥（代次, 密钥），供旧代次历史条目按代读取
        let retained = u8::try_from(self.pq_room_key_prev.len()).unwrap_or(u8::MAX);
        buf.push(retained);
        for (generation, key) in self.pq_room_key_prev.iter().take(usize::from(retained)) {
            buf.extend_from_slice(&generation.to_le_bytes());
            buf.extend_from_slice(&key[..]);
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
        if !(0x05..=0x07).contains(&version) {
            return Err(PqcError::Crypto(format!(
                "legacy or unsupported room state version: {version}"
            )));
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
        pos = pos
            .checked_add(16)
            .ok_or_else(|| PqcError::Crypto("config position overflow".into()))?;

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
                    return Err(PqcError::Crypto(
                        "v0x04 pq key history is truncated".into(),
                    ));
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
                    return Err(PqcError::Crypto(
                        "v0x04 receive counter table is truncated".into(),
                    ));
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

        if pos
            .checked_add(34)
            .ok_or_else(|| PqcError::Crypto("v0x05 metadata overflow".into()))?
            > plain.len()
        {
            return Err(PqcError::Crypto("v0x05 metadata is truncated".into()));
        }
        let mut room_auth_signing_seed = Zeroizing::new([0u8; 32]);
        room_auth_signing_seed.copy_from_slice(
            plain
                .get(
                    pos..pos
                        .checked_add(32)
                        .ok_or_else(|| PqcError::Crypto("v0x05 seed overflow".into()))?,
                )
                .ok_or_else(|| PqcError::Crypto("v0x05 seed is truncated".into()))?,
        );
        if room_auth_signing_seed.iter().all(|byte| *byte == 0) {
            return Err(PqcError::Crypto(
                "v0x05 room authentication seed is invalid".into(),
            ));
        }
        pos = pos
            .checked_add(32)
            .ok_or_else(|| PqcError::Crypto("v0x05 seed position overflow".into()))?;
        let genesis_len = usize::from(u16::from_le_bytes(
            plain
                .get(
                    pos..pos
                        .checked_add(2)
                        .ok_or_else(|| PqcError::Crypto("v0x05 genesis length overflow".into()))?,
                )
                .ok_or_else(|| PqcError::Crypto("v0x05 genesis length is truncated".into()))?
                .try_into()
                .map_err(|_| PqcError::Crypto("v0x05 genesis length is invalid".into()))?,
        ));
        pos = pos
            .checked_add(2)
            .ok_or_else(|| PqcError::Crypto("v0x05 genesis position overflow".into()))?;
        let genesis_end = pos
            .checked_add(genesis_len)
            .ok_or_else(|| PqcError::Crypto("v0x05 genesis overflow".into()))?;
        let genesis_bytes = plain
            .get(pos..genesis_end)
            .ok_or_else(|| PqcError::Crypto("v0x05 genesis is truncated".into()))?;
        let development_room_genesis = if genesis_bytes.is_empty() {
            None
        } else {
            Some(
                SignedDevelopmentRoomGenesis::decode(genesis_bytes)
                    .map_err(PqcError::Crypto)?,
            )
        };
        pos = genesis_end;
        // v0x06: 房间密钥轮换代次；旧 v0x05 记录没有该字段，视为代号 0
        let pq_room_key_gen = if version >= 0x06 {
            let generation_end = pos
                .checked_add(4)
                .ok_or_else(|| PqcError::Crypto("v0x06 generation overflow".into()))?;
            if generation_end > plain.len() {
                return Err(PqcError::Crypto("v0x06 generation is truncated".into()));
            }
            let generation = u32::from_le_bytes(
                <[u8; 4]>::try_from(
                    plain
                        .get(pos..generation_end)
                        .ok_or_else(|| PqcError::Crypto("v0x06 generation is truncated".into()))?,
                )
                .map_err(|_| PqcError::Crypto("v0x06 generation parse".into()))?,
            );
            pos = generation_end;
            generation
        } else {
            0
        };
        // v0x07: 退役房间密钥（代次, 密钥）；旧 v0x06 记录没有该段，视为空
        let mut pq_room_key_prev = VecDeque::with_capacity(ROOM_KEY_RETENTION);
        if version >= 0x07 {
            let count = usize::from(
                *plain
                    .get(pos)
                    .ok_or_else(|| PqcError::Crypto("v0x07 retained count is truncated".into()))?,
            );
            pos = pos
                .checked_add(1)
                .ok_or_else(|| PqcError::Crypto("v0x07 pos overflow".into()))?;
            if count > ROOM_KEY_RETENTION {
                return Err(PqcError::Crypto(format!(
                    "v0x07 retained key count {count} exceeds {ROOM_KEY_RETENTION}"
                )));
            }
            for _ in 0..count {
                let end = pos
                    .checked_add(36)
                    .ok_or_else(|| PqcError::Crypto("v0x07 retained key overflow".into()))?;
                let chunk = plain
                    .get(pos..end)
                    .ok_or_else(|| PqcError::Crypto("v0x07 retained key is truncated".into()))?;
                let generation = u32::from_le_bytes(
                    <[u8; 4]>::try_from(&chunk[..4])
                        .map_err(|_| PqcError::Crypto("v0x07 generation parse".into()))?,
                );
                let mut key = [0u8; 32];
                key.copy_from_slice(&chunk[4..]);
                pq_room_key_prev.push_back((generation, Zeroizing::new(key)));
                pos = end;
            }
        }
        if pos != plain.len() {
            return Err(PqcError::Crypto(
                "room state contains trailing bytes".into(),
            ));
        }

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

        if let Some(genesis) = &development_room_genesis {
            if group_id.as_deref() != Some(genesis.core.room_id.as_slice()) {
                return Err(PqcError::Crypto(
                    "development genesis room id does not match persisted MLS group id".into(),
                ));
            }
            if is_creator
                && SigningKey::from_bytes(&room_auth_signing_seed)
                    .verifying_key()
                    .to_bytes()
                    != genesis.core.creator_room_auth_public_key
            {
                return Err(PqcError::Crypto(
                    "development genesis creator key does not match persisted room key".into(),
                ));
            }
        }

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
            pq_room_key_gen,
            pq_room_key_prev,
            pq_gen,
            pq_key_history,
            pq_gen_rejects: 0,
            room_auth_signing_seed,
            development_room_genesis,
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
            // H3: 没有房间层密钥时必须失败，不得降级为明文
            return Err(PqcError::Crypto(
                "房间未安装 PqRoomKey，拒绝以明文发送（fail-closed）".into(),
            ));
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

        let sender_key = if matches!(
            processed.content(),
            ProcessedMessageContent::ApplicationMessage(_)
        ) {
            Some(replay_sender_key(processed.sender(), processed.epoch())?)
        } else {
            None
        };
        let plaintext = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app_msg) => app_msg.into_bytes(),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // 收到的是其他成员发起的提交，必须合并这个暂存提交本身。
                // 旧实现调用 merge_pending_commit，在 Operational 状态下是空操作，
                // 会让本地 epoch 与房间其余成员分叉，成员变更永远不落地。
                group
                    .merge_staged_commit(&self.backend, *staged)
                    .map_err(|e| PqcError::Crypto(format!("合并 commit 失败: {e:?}")))?;
                if !group.is_active() {
                    // 本次提交把本成员移出了群组：立即丢弃房间层密钥，停止解密。
                    self.pq_room_key = None;
                    self.pq_room_key_prev.clear();
                    self.pq_key_history.clear();
                    self.recv_counters.clear();
                }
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
            let sender_key = sender_key.ok_or_else(|| {
                PqcError::Crypto("MLS application message sender is missing".into())
            })?;
            check_replay_counter(&self.recv_counters, &sender_key, msg_counter)?;

            // 在临时状态上追赶。只有内层认证成功后才提交，避免恶意成员用有效 MLS
            // 外层包裹无效高代密文，永久污染接收方的 PQ 棘轮状态。
            let mut candidate_pqk = Zeroizing::new(**pqk);
            let mut candidate_pq_gen = self.pq_gen;
            let mut candidate_history: VecDeque<(u16, Zeroizing<[u8; 32]>)> = self
                .pq_key_history
                .iter()
                .map(|(generation, key)| (*generation, Zeroizing::new(**key)))
                .collect();

            // H2: pq_gen 由发送方在密文头自称。本地只允许「当前代」或「当前代+1」：
            // 一步以上的跳跃等于让发送方自行推进棘轮并让其他成员状态错位，直接拒绝并计数。
            // 落后于当前的代次不是越界：它只能用保留的历史密钥解，且不推进本地状态。
            let next_gen = candidate_pq_gen.wrapping_add(1);
            if msg_pq_gen > next_gen {
                self.pq_gen_rejects = self.pq_gen_rejects.saturating_add(1);
                return Err(PqcError::Crypto(format!(
                    "pq_gen {msg_pq_gen} 越界（本地 {candidate_pq_gen}，只接受当前或当前+1），已拒绝并计数 {}",
                    self.pq_gen_rejects
                )));
            }
            // 方案B: 只前进一代（若对方恰好是下一代）
            if msg_pq_gen == next_gen {
                let old_pqk = std::mem::take(&mut *candidate_pqk);
                let old_gen = candidate_pq_gen;
                candidate_pq_gen = next_gen;
                let new_pq_key = kdf::derive_room_ratchet_key(&old_pqk)?;
                *candidate_pqk = *new_pq_key;
                if candidate_history.len() >= ROOM_RATCHET_HISTORY {
                    candidate_history.pop_front();
                }
                candidate_history.push_back((old_gen, Zeroizing::new(old_pqk)));
            }

            // 方案A: 查找正确的 pq_key（可能来自历史）
            let dec_key = if msg_pq_gen == candidate_pq_gen {
                Zeroizing::new(*candidate_pqk)
            } else if msg_pq_gen < candidate_pq_gen {
                // 在历史中查找
                match candidate_history.iter().find(|(g, _)| *g == msg_pq_gen) {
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

            **pqk = *candidate_pqk;
            self.pq_gen = candidate_pq_gen;
            self.pq_key_history = candidate_history;
            self.recv_counters.insert(sender_key, msg_counter);

            Ok(payload)
        } else {
            // H3: 没有房间层密钥时必须失败，不得把 MLS 明文当成用户消息交付
            return Err(PqcError::Crypto(
                "房间未安装 PqRoomKey，拒绝解密（fail-closed）".into(),
            ));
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

    /// 安装初始 PqRoomKey（加入者从 Welcome 收到群主分发的密钥后调用）
    /// 新密钥开启新的内层棘轮支线，因此代号与历史一并归零。
    ///
    /// 仅适用于「全新密钥支线」（轮换、全新房间）。从已有房间交接密钥时必须用
    /// `install_pq_room_key_handoff`，否则会丢掉对端的内层棘轮状态。
    pub fn install_initial_pq_room_key(&mut self, key: [u8; 32]) {
        self.pq_room_key = Some(Zeroizing::new(key));
        self.pq_room_key_gen = 0;
        self.pq_room_key_prev.clear();
        self.pq_gen = 0;
        self.pq_key_history.clear();
        self.recv_counters.clear();
    }

    /// 将当前房间密钥（如果有）记入退役序列，供旧代次历史条目按代读取。
    fn retire_current_pq_room_key(&mut self) {
        if let Some(current) = self.pq_room_key.as_ref() {
            let entry = (self.pq_room_key_gen, Zeroizing::new(**current));
            self.pq_room_key_prev.push_back(entry);
            while self.pq_room_key_prev.len() > ROOM_KEY_RETENTION {
                self.pq_room_key_prev.pop_front();
            }
        }
    }

    /// 已退役的房间密钥（代次, 密钥），由旧到新，最多 `ROOM_KEY_RETENTION` 代
    #[must_use]
    pub fn retired_pq_room_keys(&self) -> Vec<(u32, [u8; 32])> {
        self.pq_room_key_prev
            .iter()
            .map(|(generation, key)| (*generation, **key))
            .collect()
    }

    /// 指定代次的房间密钥：当前代或保留代；已丢弃的代次返回 None
    #[must_use]
    pub fn pq_room_key_at(&self, generation: u32) -> Option<[u8; 32]> {
        if generation == self.pq_room_key_gen {
            return self.pq_room_key_bytes();
        }
        self.pq_room_key_prev
            .iter()
            .find(|(retired, _)| *retired == generation)
            .map(|(_, key)| **key)
    }

    /// 构建房间密钥交接负载（创建者调用，H1）
    ///
    /// # Errors
    ///
    /// 本地尚未安装 `PqRoomKey` 时返回错误。
    pub fn pq_room_key_handoff(&self) -> Result<PqRoomKeyHandoff, PqcError> {
        let key = self.pq_room_key.as_ref().ok_or_else(|| {
            PqcError::Crypto("房间尚未安装 PqRoomKey，无法交接给新成员".into())
        })?;
        Ok(PqRoomKeyHandoff {
            generation: self.pq_room_key_gen,
            pq_gen: self.pq_gen,
            encrypt_counter: self.encrypt_counter,
            pq_key_history: self
                .pq_key_history
                .iter()
                .map(|(generation, key)| (*generation, **key))
                .collect(),
            recv_counters: self
                .recv_counters
                .iter()
                .map(|(sender_key, counter)| (*sender_key, *counter))
                .collect(),
            key: **key,
        })
    }

    /// 安装交接来的房间密钥与其内层棘轮状态（加入者调用，H1）
    ///
    /// 与 `install_initial_pq_room_key` 的区别：代次、发送计数器、历史密钥与
    /// 接收计数器全部同步安装，加入者从创建者的当前位置继续，而不是从 0 重来。
    ///
    /// # Errors
    ///
    /// 历史代次不早于当前代次或历史条数超限时返回错误（拒绝被构造的负载）。
    pub fn install_pq_room_key_handoff(
        &mut self,
        handoff: &PqRoomKeyHandoff,
    ) -> Result<(), PqcError> {
        if handoff.pq_key_history.len() > ROOM_RATCHET_HISTORY {
            return Err(PqcError::Format(format!(
                "交接历史 {} 条超过上限 {ROOM_RATCHET_HISTORY}",
                handoff.pq_key_history.len()
            )));
        }
        if let Some((generation, _)) = handoff
            .pq_key_history
            .iter()
            .find(|(generation, _)| *generation >= handoff.pq_gen)
        {
            return Err(PqcError::Format(format!(
                "交接历史代次 {generation} 不早于当前代次 {}",
                handoff.pq_gen
            )));
        }
        self.pq_room_key = Some(Zeroizing::new(handoff.key));
        self.pq_room_key_gen = handoff.generation;
        self.pq_gen = handoff.pq_gen;
        self.encrypt_counter = handoff.encrypt_counter;
        self.pq_key_history.clear();
        for (generation, key) in &handoff.pq_key_history {
            self.pq_key_history
                .push_back((*generation, Zeroizing::new(*key)));
        }
        self.recv_counters = handoff
            .recv_counters
            .iter()
            .take(PQ_HANDOFF_MAX_RECV_COUNTERS)
            .map(|(sender_key, counter)| (*sender_key, *counter))
            .collect();
        Ok(())
    }

    /// 被拒绝的越界 pq_gen 次数（H2）
    #[must_use]
    pub const fn pq_gen_reject_count(&self) -> u64 {
        self.pq_gen_rejects
    }

    /// 当前房间密钥轮换代次
    #[must_use]
    pub const fn pq_room_key_gen(&self) -> u32 {
        self.pq_room_key_gen
    }

    /// 按严格单调规则接受房间密钥更新：只有 `generation` 大于当前代号才写入。
    /// 返回 true 表示已覆盖旧密钥并推进代号；false 表示代号过旧（重放/降级），已丢弃。
    pub fn set_pq_room_key(&mut self, key: [u8; 32], generation: u32) -> bool {
        if generation <= self.pq_room_key_gen {
            return false;
        }
        self.retire_current_pq_room_key();
        self.install_initial_pq_room_key(key);
        self.pq_room_key_gen = generation;
        true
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

    /// Whether this state was created as the room's initial MLS member.
    pub const fn is_creator(&self) -> bool {
        self.is_creator
    }

    /// 轮转 PqRoomKey：生成新 32 字节随机密钥并推进轮换代次
    /// 返回新密钥，调用方需用 1v1 PQ 会话分发后覆盖其余成员的密钥
    pub fn rotate_pq_room_key(&mut self) -> Option<[u8; 32]> {
        let mut new_key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *new_key);
        self.retire_current_pq_room_key();
        self.pq_room_key = Some(new_key);
        self.pq_room_key_gen = self.pq_room_key_gen.saturating_add(1);
        // 新密钥开启新的内层棘轮支线：旧代次/历史与它无继承关系
        self.pq_gen = 0;
        self.pq_key_history.clear();
        self.recv_counters.clear();
        self.pq_room_key.as_ref().map(|k| **k)
    }

    /// 群内成员数（包含自身）
    #[must_use]
    pub fn member_count(&self) -> u32 {
        self.group.as_ref().map_or(0, |group| {
            u32::try_from(group.members().count()).unwrap_or(u32::MAX)
        })
    }

    /// 可从 MLS 凭据映射到 peer id 的成员（含自身）
    ///
    /// 加入时以自身 peer id（64 位 hex）作为 MLS 凭据写入叶子，因此叶子凭据就是 peer id。
    /// 旧房间的凭据可能是历史占位串，这类成员不出现在结果里，由调用方单独提示。
    #[must_use]
    pub fn member_peer_ids(&self) -> Vec<String> {
        let Some(group) = self.group.as_ref() else {
            return Vec::new();
        };
        group
            .members()
            .filter_map(|member| {
                let identity = member.credential.serialized_content();
                let text = std::str::from_utf8(identity).ok()?;
                if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Some(text.to_ascii_lowercase())
                } else {
                    None
                }
            })
            .collect()
    }

    /// 按 peer id 在 MLS 树中唯一定位叶子
    ///
    /// 0 个或多个匹配都返回错误：不按位置序号推测，避免移除错人。
    pub fn leaf_index_for_peer(&self, peer_id_hex: &str) -> Result<LeafNodeIndex, PqcError> {
        let group = self
            .group
            .as_ref()
            .ok_or_else(|| PqcError::Crypto("尚未加入群组".into()))?;
        let mut hits: Vec<LeafNodeIndex> = group
            .members()
            .filter(|member| member.credential.serialized_content() == peer_id_hex.as_bytes())
            .map(|member| member.index)
            .collect();
        match hits.len() {
            1 => hits
                .pop()
                .ok_or_else(|| PqcError::Crypto("MLS 成员定位失败".into())),
            0 => Err(PqcError::Crypto(format!(
                "MLS 树中没有凭据为 {peer_id_hex} 的成员"
            ))),
            _ => Err(PqcError::Crypto(format!(
                "MLS 树中凭据为 {peer_id_hex} 的成员不唯一"
            ))),
        }
    }

    /// 读取 `KeyPackage` 里声明的凭据内容（加入前用它把 KeyPackage 绑定到已认证 peer id）
    ///
    /// 这里只读未验证的声明值；签名有效性仍由 `produce_welcome` 内部的 `validate` 把关。
    pub fn key_package_credential_identity(data: &[u8]) -> Result<Vec<u8>, PqcError> {
        let key_package = KeyPackageIn::tls_deserialize(&mut &data[..])
            .map_err(|e| PqcError::Format(format!("KeyPackage 反序列化失败: {e:?}")))?;
        Ok(key_package
            .unverified_credential()
            .credential
            .serialized_content()
            .to_vec())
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

        // 发起方必须自己合并待定提交，否则本地 epoch 停在 PendingCommit，后续无法加解密
        group
            .merge_pending_commit(&self.backend)
            .map_err(|e| PqcError::Crypto(format!("合并 commit 失败: {e:?}")))?;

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

        // 发起方必须自己合并待定提交，否则本地 epoch 停在 PendingCommit，后续无法加解密
        group
            .merge_pending_commit(&self.backend)
            .map_err(|e| PqcError::Crypto(format!("合并 commit 失败: {e:?}")))?;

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
        joiner.install_initial_pq_room_key(pq_key);
        (creator, joiner)
    }

    fn merge_received_commit(state: &mut MlsGroupState, commit_bytes: &[u8]) {
        let message = MlsMessageIn::tls_deserialize(&mut &commit_bytes[..])
            .expect("deserialize MLS commit")
            .extract();
        let group = state.group.as_mut().expect("joined group");
        let processed = match message {
            MlsMessageBodyIn::PrivateMessage(message) => group
                .process_message(&state.backend, message)
                .expect("process private MLS commit"),
            MlsMessageBodyIn::PublicMessage(message) => group
                .process_message(&state.backend, message)
                .expect("process public MLS commit"),
            _ => panic!("expected MLS commit message"),
        };
        let ProcessedMessageContent::StagedCommitMessage(staged_commit) = processed.into_content()
        else {
            panic!("expected staged MLS commit");
        };
        group
            .merge_staged_commit(&state.backend, *staged_commit)
            .expect("merge staged MLS commit");
    }

    fn setup_three_member_group() -> (MlsGroupState, MlsGroupState, MlsGroupState) {
        let (mut creator, mut first_joiner) = setup_group_pair();
        let mut second_joiner = MlsGroupState::prepare_joiner("second-joiner").unwrap();
        let key_package_bytes = second_joiner.export_key_package().unwrap();
        let key_package = KeyPackageIn::tls_deserialize(&mut &key_package_bytes[..])
            .expect("deserialize second joiner key package")
            .validate(creator.backend.crypto(), ProtocolVersion::Mls10)
            .expect("validate second joiner key package");

        let (commit, welcome, _) = creator
            .group
            .as_mut()
            .expect("creator group")
            .add_members(&creator.backend, &creator.signer, &[key_package])
            .expect("add second joiner");
        let commit_bytes = commit
            .tls_serialize_detached()
            .expect("serialize add commit");
        creator
            .group
            .as_mut()
            .expect("creator group")
            .merge_pending_commit(&creator.backend)
            .expect("merge creator add commit");
        merge_received_commit(&mut first_joiner, &commit_bytes);

        let welcome_bytes = welcome
            .tls_serialize_detached()
            .expect("serialize second welcome");
        let tree_bytes = creator
            .group
            .as_ref()
            .expect("creator group")
            .export_ratchet_tree()
            .tls_serialize_detached()
            .expect("serialize ratchet tree");
        second_joiner
            .join_from_welcome(&welcome_bytes, &tree_bytes)
            .expect("second joiner joins");
        second_joiner.install_initial_pq_room_key(creator.pq_room_key_bytes().expect("room key"));

        (creator, first_joiner, second_joiner)
    }

    fn encrypt_raw_application(state: &mut MlsGroupState, plaintext: &[u8]) -> Vec<u8> {
        state
            .group
            .as_mut()
            .expect("joined group")
            .create_message(&state.backend, &state.signer, plaintext)
            .expect("encrypt raw MLS application message")
            .tls_serialize_detached()
            .expect("serialize raw MLS application message")
    }

    fn pq_history_snapshot(state: &MlsGroupState) -> Vec<(u16, [u8; 32])> {
        state
            .pq_key_history
            .iter()
            .map(|(generation, key)| (*generation, **key))
            .collect()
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
    fn invalid_high_generation_inner_ciphertext_does_not_commit_pq_state() {
        let (mut sender, mut receiver) = setup_group_pair();
        let original_key = receiver.pq_room_key_bytes();
        let original_generation = receiver.pq_gen;
        let original_history = pq_history_snapshot(&receiver);
        let original_counters = receiver.recv_counters.clone();

        let wrong_key = [0xA5; 32];
        let invalid_inner = sealed_box::seal(&wrong_key, b"invalid high generation payload");
        let mut malicious_plaintext = Vec::with_capacity(6 + invalid_inner.len());
        malicious_plaintext.extend_from_slice(&0u32.to_le_bytes());
        malicious_plaintext.extend_from_slice(&3u16.to_le_bytes());
        malicious_plaintext.extend_from_slice(&invalid_inner);
        let malicious_ciphertext = encrypt_raw_application(&mut sender, &malicious_plaintext);

        assert!(receiver.decrypt_message(&malicious_ciphertext).is_err());
        assert_eq!(receiver.pq_room_key_bytes(), original_key);
        assert_eq!(receiver.pq_gen, original_generation);
        assert_eq!(pq_history_snapshot(&receiver), original_history);
        assert_eq!(receiver.recv_counters, original_counters);

        let valid_ciphertext = sender
            .encrypt_message(b"valid message after rejected high generation")
            .expect("encrypt valid follow-up");
        assert_eq!(
            receiver
                .decrypt_message(&valid_ciphertext)
                .expect("decrypt valid follow-up"),
            b"valid message after rejected high generation"
        );
        assert_eq!(receiver.pq_gen, original_generation);
        assert_eq!(receiver.pq_room_key_bytes(), original_key);
    }

    #[test]
    fn test_replay_same_message_fails() {
        let (mut creator, mut joiner) = setup_group_pair();
        let ct = creator.encrypt_message(b"replay test").unwrap();
        let first = joiner.decrypt_message(&ct).unwrap();
        assert_eq!(first, b"replay test");
        assert!(joiner.decrypt_message(&ct).is_err());
    }

    #[test]
    fn replay_counter_keys_include_member_leaf_and_message_epoch() {
        let (creator, _joiner) = setup_group_pair();
        let group = creator.group.as_ref().expect("joined group");
        let epoch = group.epoch();
        let sender_keys: Vec<[u8; 32]> = group
            .members()
            .map(|member| replay_sender_key(&Sender::Member(member.index), epoch).unwrap())
            .collect();
        assert_eq!(sender_keys.len(), 2);
        assert_ne!(sender_keys[0], sender_keys[1]);
        assert_ne!(
            sender_keys[0],
            replay_sender_key(
                &Sender::Member(LeafNodeIndex::new(0)),
                (epoch.as_u64() + 1).into()
            )
            .expect("next epoch sender key")
        );
        assert!(replay_sender_key(&Sender::NewMemberProposal, epoch).is_err());

        let mut counters = HashMap::new();
        check_replay_counter(&counters, &sender_keys[0], 0).expect("first sender counter zero");
        counters.insert(sender_keys[0], 0);
        check_replay_counter(&counters, &sender_keys[1], 0)
            .expect("second sender counter zero is independent");
        assert!(check_replay_counter(&counters, &sender_keys[0], 0).is_err());
    }

    #[test]
    fn two_members_can_each_send_counter_zero_and_each_replay_is_rejected() {
        let (mut receiver, mut first_sender, mut second_sender) = setup_three_member_group();
        assert_eq!(first_sender.encrypt_counter, 0);
        assert_eq!(second_sender.encrypt_counter, 0);

        let first_ciphertext = first_sender
            .encrypt_message(b"first sender counter zero")
            .unwrap();
        let second_ciphertext = second_sender
            .encrypt_message(b"second sender counter zero")
            .unwrap();
        assert_eq!(first_sender.encrypt_counter, 1);
        assert_eq!(second_sender.encrypt_counter, 1);

        assert_eq!(
            receiver.decrypt_message(&first_ciphertext).unwrap(),
            b"first sender counter zero"
        );
        assert_eq!(
            receiver.decrypt_message(&second_ciphertext).unwrap(),
            b"second sender counter zero"
        );
        assert_eq!(receiver.recv_counters.len(), 2);
        assert!(receiver.decrypt_message(&first_ciphertext).is_err());
        assert!(receiver.decrypt_message(&second_ciphertext).is_err());

        first_sender.encrypt_counter = 0;
        second_sender.encrypt_counter = 0;
        let first_counter_reuse = first_sender
            .encrypt_message(b"first counter replay")
            .unwrap();
        let second_counter_reuse = second_sender
            .encrypt_message(b"second counter replay")
            .unwrap();
        assert!(receiver.decrypt_message(&first_counter_reuse).is_err());
        assert!(receiver.decrypt_message(&second_counter_reuse).is_err());
    }

    fn peer_id_hex(seed: u8) -> String {
        hex::encode([seed; 32])
    }

    /// 凭据即 peer id 的两人房间（模拟 join_room 以自身 peer id 作 MLS 凭据）
    fn setup_peer_identified_pair() -> (MlsGroupState, MlsGroupState, String, String) {
        let creator_peer = peer_id_hex(0xAA);
        let joiner_peer = peer_id_hex(0xBB);
        let group_id = vec![0x66u8; 32];
        let mut creator = MlsGroupState::create(group_id, &creator_peer, 0, false).unwrap();
        let mut joiner = MlsGroupState::prepare_joiner(&joiner_peer).unwrap();
        let joiner_kp = joiner.export_key_package().unwrap();
        let (welcome, tree) = creator.produce_welcome(&joiner_kp).unwrap();
        joiner.join_from_welcome(&welcome, &tree).unwrap();
        joiner.install_initial_pq_room_key(creator.pq_room_key_bytes().unwrap());
        (creator, joiner, creator_peer, joiner_peer)
    }

    #[test]
    fn room_key_generation_is_strictly_monotonic() {
        let (mut creator, mut joiner) = setup_group_pair();
        let old_key = joiner.pq_room_key_bytes().expect("joiner key");
        assert_eq!(joiner.pq_room_key_gen(), 0);

        let rotated = creator.rotate_pq_room_key().expect("rotated key");
        assert_eq!(creator.pq_room_key_gen(), 1);
        assert_ne!(rotated, old_key);

        // 代号 0 不大于当前 0：丢弃，密钥与代号都不变
        assert!(!joiner.set_pq_room_key(rotated, 0));
        assert_eq!(joiner.pq_room_key_bytes().expect("joiner key"), old_key);
        assert_eq!(joiner.pq_room_key_gen(), 0);

        // 代号 1 更大：覆盖旧密钥并推进代号
        assert!(joiner.set_pq_room_key(rotated, 1));
        assert_eq!(joiner.pq_room_key_bytes().expect("joiner key"), rotated);
        assert_eq!(joiner.pq_room_key_gen(), 1);

        // 重放同一代号：丢弃
        assert!(!joiner.set_pq_room_key([0x42; 32], 1));
        assert_eq!(joiner.pq_room_key_bytes().expect("joiner key"), rotated);

        // 更高代号：生效
        assert!(joiner.set_pq_room_key([0x43; 32], 2));
        assert_eq!(joiner.pq_room_key_gen(), 2);
        assert_eq!(joiner.pq_room_key_bytes().expect("joiner key"), [0x43; 32]);
    }

    #[test]
    fn rotated_room_key_starts_a_fresh_inner_ratchet() {
        let (mut creator, mut joiner) = setup_group_pair();
        for _ in 0..3 {
            let ciphertext = creator.encrypt_message(b"before rotation").unwrap();
            assert_eq!(joiner.decrypt_message(&ciphertext).unwrap(), b"before rotation");
        }
        // 轮换前产生的一条密文：安装新密钥后必须解不开（旧内层密钥链已切断）
        let pre_rotation = creator.encrypt_message(b"stale").unwrap();

        let new_key = creator.rotate_pq_room_key().expect("rotated key");
        assert_eq!(creator.pq_gen, 0);
        assert_eq!(creator.pq_room_key_gen(), 1);
        assert!(joiner.set_pq_room_key(new_key, creator.pq_room_key_gen()));
        assert_eq!(joiner.pq_gen, 0);
        assert!(joiner.decrypt_message(&pre_rotation).is_err());

        let ciphertext = creator.encrypt_message(b"after rotation").unwrap();
        assert_eq!(joiner.decrypt_message(&ciphertext).unwrap(), b"after rotation");
    }

    #[test]
    fn removal_resolves_leaf_by_peer_credential_and_advances_key_generation() {
        let (mut creator, mut joiner, creator_peer, joiner_peer) = setup_peer_identified_pair();
        assert_eq!(creator.member_count(), 2);
        let mut actual = creator.member_peer_ids();
        actual.sort();
        let mut expected = vec![creator_peer.clone(), joiner_peer.clone()];
        expected.sort();
        assert_eq!(actual, expected);
        assert!(creator.leaf_index_for_peer(&peer_id_hex(0xCC)).is_err());

        let leaf = creator
            .leaf_index_for_peer(&joiner_peer)
            .expect("leaf by peer credential");
        let old_key = creator.pq_room_key_bytes().expect("creator key");
        let (new_key, commit_bytes) = creator.remove_member(leaf).expect("remove member");
        let new_key = new_key.expect("rotated key");
        assert_ne!(new_key, old_key);
        assert_eq!(creator.pq_room_key_gen(), 1);
        assert_eq!(creator.member_count(), 1);
        assert_eq!(creator.member_peer_ids(), vec![creator_peer]);
        assert!(!commit_bytes.is_empty());

        // 发起方已合并 commit，仍能加密
        let ciphertext = creator.encrypt_message(b"after kick").expect("creator active");
        // 被移除方处理 commit 后丢弃房间层密钥，无法再解密
        assert_eq!(
            joiner.decrypt_message(&commit_bytes).expect("commit ack"),
            b"_COMMIT_ACK_"
        );
        assert!(!joiner.has_pq_room_key());
        assert!(joiner.decrypt_message(&ciphertext).is_err());
    }

    #[test]
    fn key_package_credential_identity_is_the_declared_peer_id() {
        let peer = peer_id_hex(0xBB);
        let joiner = MlsGroupState::prepare_joiner(&peer).unwrap();
        let key_package = joiner.export_key_package().unwrap();
        assert_eq!(
            MlsGroupState::key_package_credential_identity(&key_package).unwrap(),
            peer.as_bytes()
        );
        assert!(MlsGroupState::key_package_credential_identity(b"not-a-key-package").is_err());
    }

    #[test]
    fn room_key_generation_survives_state_serialization() {
        let (mut creator, _joiner, _creator_peer, _joiner_peer) = setup_peer_identified_pair();
        creator.rotate_pq_room_key().expect("rotate key");
        let enc_key = [0x5Au8; 32];
        let data = creator.serialize_encrypted(&enc_key).expect("serialize state");
        let restored = MlsGroupState::deserialize_encrypted(&enc_key, &data)
            .expect("deserialize state");
        assert_eq!(restored.pq_room_key_gen(), 1);
        assert_eq!(restored.pq_room_key_bytes(), creator.pq_room_key_bytes());
    }

    #[test]
    fn retired_room_keys_survive_state_serialization() {
        let (mut creator, _joiner, _creator_peer, _joiner_peer) = setup_peer_identified_pair();
        let gen0 = creator.pq_room_key_bytes().expect("gen0 key");
        creator.rotate_pq_room_key().expect("rotate to 1");
        let gen1 = creator.pq_room_key_bytes().expect("gen1 key");
        creator.rotate_pq_room_key().expect("rotate to 2");
        let gen2 = creator.pq_room_key_bytes().expect("gen2 key");

        assert_eq!(creator.pq_room_key_at(0), Some(gen0));
        assert_eq!(creator.pq_room_key_at(1), Some(gen1));
        assert_eq!(creator.pq_room_key_at(2), Some(gen2));
        assert_eq!(creator.pq_room_key_at(9), None);

        let enc_key = [0x5Bu8; 32];
        let data = creator.serialize_encrypted(&enc_key).expect("serialize state");
        let restored =
            MlsGroupState::deserialize_encrypted(&enc_key, &data).expect("deserialize state");
        // 重启后旧代次仍可用来读旧历史条目
        assert_eq!(restored.pq_room_key_at(0), Some(gen0));
        assert_eq!(restored.pq_room_key_at(1), Some(gen1));
        assert_eq!(restored.pq_room_key_at(2), Some(gen2));
        assert_eq!(restored.pq_room_key_gen(), 2);
        assert_eq!(restored.retired_pq_room_keys(), vec![(0, gen0), (1, gen1)]);
    }

    #[test]
    fn retired_room_keys_are_capped_by_retention() {
        let (mut creator, _joiner, _creator_peer, _joiner_peer) = setup_peer_identified_pair();
        for _ in 0..(ROOM_KEY_RETENTION + 3) {
            creator.rotate_pq_room_key().expect("rotate");
        }
        let retired = creator.retired_pq_room_keys();
        assert_eq!(retired.len(), ROOM_KEY_RETENTION, "保留代数封顶");
        let current = creator.pq_room_key_gen();
        let oldest_kept = current - u32::try_from(ROOM_KEY_RETENTION).expect("fits");
        assert_eq!(
            retired.first().map(|(generation, _)| *generation),
            Some(oldest_kept)
        );
        assert_eq!(creator.pq_room_key_at(oldest_kept - 1), None, "更老的代次已丢");
    }

    #[test]
    fn cleared_room_key_does_not_come_back_after_reload() {
        let peer = peer_id_hex(0xCC);
        let pending = MlsGroupState::prepare_joiner(&peer).unwrap();
        assert!(pending.pq_room_key_bytes().is_none());
        let enc_key = [0x5Du8; 32];
        let blob = pending.serialize_encrypted(&enc_key).expect("serialize");
        let restored = MlsGroupState::deserialize_encrypted(&enc_key, &blob).expect("deserialize");
        assert!(restored.pq_room_key_bytes().is_none(), "重启不得凭空多出房间密钥");
        assert_eq!(restored.pq_room_key_at(0), None);
        assert!(restored.retired_pq_room_keys().is_empty());
    }

    #[test]
    fn legacy_v0x06_room_state_still_loads_without_retired_keys() {
        let (creator, _joiner, _creator_peer, _joiner_peer) = setup_peer_identified_pair();
        assert!(creator.retired_pq_room_keys().is_empty());
        let enc_key = [0x5Cu8; 32];
        let blob = creator.serialize_encrypted(&enc_key).expect("serialize");
        let mut plain = sealed_box::open(&enc_key, &blob).expect("open");
        assert_eq!(plain.first().copied(), Some(0x07));
        plain[0] = 0x06;
        plain.pop(); // 去掉 v0x07 退役段（0 条 = 1 字节）
        let downgraded = sealed_box::seal(&enc_key, &plain);
        let restored = MlsGroupState::deserialize_encrypted(&enc_key, &downgraded)
            .expect("v0x06 状态应仍可读");
        assert!(restored.retired_pq_room_keys().is_empty());
        assert_eq!(restored.pq_room_key_bytes(), creator.pq_room_key_bytes());
    }

    #[test]
    fn handoff_payload_roundtrips_and_rejects_malformed_state() {
        let handoff = PqRoomKeyHandoff {
            generation: 3,
            pq_gen: 2,
            encrypt_counter: 27,
            pq_key_history: vec![(0, [0x01; 32]), (1, [0x02; 32])],
            recv_counters: vec![([0x0A; 32], 5), ([0x0B; 32], 9)],
            key: [0x42; 32],
        };
        let encoded = handoff.encode();
        let decoded = PqRoomKeyHandoff::decode(&encoded).expect("decode handoff");
        assert_eq!(decoded.generation, 3);
        assert_eq!(decoded.pq_gen, 2);
        assert_eq!(decoded.encrypt_counter, 27);
        assert_eq!(
            decoded.pq_key_history,
            vec![(0, [0x01; 32]), (1, [0x02; 32])]
        );
        assert_eq!(decoded.recv_counters, vec![([0x0A; 32], 5), ([0x0B; 32], 9)]);
        assert_eq!(decoded.key, [0x42; 32]);

        // 截断、版本不符、历史代次不早于当前代次都必须拒绝
        assert!(PqRoomKeyHandoff::decode(&encoded[..encoded.len() - 1]).is_err());
        let mut wrong_version = encoded.clone();
        wrong_version[0] = 0x7F;
        assert!(PqRoomKeyHandoff::decode(&wrong_version).is_err());
        let mut forged = handoff.clone();
        forged.pq_key_history = vec![(5, [0x33; 32])];
        assert!(PqRoomKeyHandoff::decode(&forged.encode()).is_err());
    }

    #[test]
    fn creator_handoff_keeps_new_member_in_sync_after_a_full_ratchet_interval() {
        let group_id = vec![0x77u8; 32];
        let mut creator = MlsGroupState::create(group_id, "creator", 0, false).unwrap();
        // 创建者在欢迎新人之前已经发满一个棘轮周期：内层 pq_gen 与发送计数器都已推进
        for i in 0..12 {
            let _ = creator
                .encrypt_message(format!("pre-join {i}").as_bytes())
                .expect("pre-join encrypt");
        }
        assert_eq!(creator.pq_gen, 1, "pre-join traffic must advance the ratchet");
        assert_eq!(creator.encrypt_counter, 12);

        let mut joiner = MlsGroupState::prepare_joiner("joiner").unwrap();
        let joiner_kp = joiner.export_key_package().unwrap();
        // 交接负载走线格式（与 MlsWelcome 一致：encode → 线 → decode）
        let handoff_bytes = creator.pq_room_key_handoff().expect("handoff").encode();
        let (welcome, tree) = creator.produce_welcome(&joiner_kp).unwrap();
        joiner.join_from_welcome(&welcome, &tree).unwrap();
        let handoff = PqRoomKeyHandoff::decode(&handoff_bytes).expect("decode handoff");
        joiner
            .install_pq_room_key_handoff(&handoff)
            .expect("install handoff");
        assert_eq!(joiner.pq_gen, creator.pq_gen);
        assert_eq!(joiner.encrypt_counter, 12);
        assert_eq!(joiner.pq_room_key_gen(), creator.pq_room_key_gen());

        // 创建者 → 加入者：跨过两个棘轮周期仍能解开
        for i in 0..12 {
            let ct = creator
                .encrypt_message(format!("post-join {i}").as_bytes())
                .expect("post-join encrypt");
            assert_eq!(
                joiner.decrypt_message(&ct).expect("joiner decrypt"),
                format!("post-join {i}").into_bytes()
            );
        }
        // 加入者 → 创建者
        for i in 0..12 {
            let ct = joiner
                .encrypt_message(format!("reply {i}").as_bytes())
                .expect("joiner encrypt");
            assert_eq!(
                creator.decrypt_message(&ct).expect("creator decrypt"),
                format!("reply {i}").into_bytes()
            );
        }
    }

    #[test]
    fn raw_key_only_install_desyncs_a_new_member() {
        // 回归反证：旧的「只交接 32 字节密钥」路径在创建者已推进代次后必然解不开，
        // 这正是 H1 要修的缺陷；本用例证明上面那条测试确实能抓到这个错误。
        let group_id = vec![0x7Au8; 32];
        let mut creator = MlsGroupState::create(group_id, "creator", 0, false).unwrap();
        for i in 0..12 {
            let _ = creator
                .encrypt_message(format!("pre-join {i}").as_bytes())
                .expect("pre-join encrypt");
        }
        assert_eq!(creator.pq_gen, 1);

        let mut joiner = MlsGroupState::prepare_joiner("joiner").unwrap();
        let joiner_kp = joiner.export_key_package().unwrap();
        let raw_key = creator.pq_room_key_bytes().expect("room key");
        let (welcome, tree) = creator.produce_welcome(&joiner_kp).unwrap();
        joiner.join_from_welcome(&welcome, &tree).unwrap();
        joiner.install_initial_pq_room_key(raw_key);
        assert_eq!(joiner.pq_gen, 0);

        let ct = creator.encrypt_message(b"after join").expect("encrypt");
        assert!(
            joiner.decrypt_message(&ct).is_err(),
            "只交接原始密钥时加入者必然解不开（H1）"
        );
    }

    #[test]
    fn forged_large_pq_gen_is_rejected_and_leaves_pq_state_untouched() {
        // 三人房间：攻击者（成员，拿得到密钥链）、受害者（创建者）、
        // 无辜成员（代次仍为 0）。
        let (mut victim, mut attacker, mut innocent) = setup_three_member_group();
        let original_key = victim.pq_room_key_bytes();
        let original_gen = victim.pq_gen;
        let original_history = pq_history_snapshot(&victim);
        let original_counters = victim.recv_counters.clone();
        assert_eq!(original_gen, 0);

        // 攻击者自己把密钥链推到第 100 代（对成员来说只是 100 次哈希），
        // 然后用第 100 代的密钥封一条真正的消息，在密文头里自称 pq_gen=100。
        let mut key = Zeroizing::new(attacker.pq_room_key_bytes().expect("attacker key"));
        for _ in 0..100 {
            key = kdf::derive_room_ratchet_key(&*key).expect("derive ratchet key");
        }
        use openmls::prelude::tls_codec::Serialize as _;
        let epoch_id = attacker
            .group
            .as_ref()
            .expect("attacker group")
            .epoch()
            .tls_serialize_detached()
            .expect("epoch serialize");
        let counter = 0u32;
        let msg_key = kdf::derive_room_message_key(&*key, &epoch_id, counter).expect("msg key");
        let inner = sealed_box::seal(&msg_key, b"forged high generation payload");
        let mut malicious_plaintext = Vec::with_capacity(6 + inner.len());
        malicious_plaintext.extend_from_slice(&counter.to_le_bytes());
        malicious_plaintext.extend_from_slice(&100u16.to_le_bytes());
        malicious_plaintext.extend_from_slice(&inner);
        let malicious = encrypt_raw_application(&mut attacker, &malicious_plaintext);

        let err = victim
            .decrypt_message(&malicious)
            .expect_err("forged pq_gen must be rejected");
        assert!(err.to_string().contains("越界"), "unexpected: {err}");
        assert_eq!(victim.pq_gen_reject_count(), 1);
        // 状态完全不变：密钥、代次、历史、接收计数器
        assert_eq!(victim.pq_gen, original_gen);
        assert_eq!(victim.pq_room_key_bytes(), original_key);
        assert_eq!(pq_history_snapshot(&victim), original_history);
        assert_eq!(victim.recv_counters, original_counters);

        // 关键回归：被拒后，仍待在 0 代的无辜成员发来的消息必须还能解开。
        // 旧实现会在这里已经把本地代次推到 100（历史只留 5 代），两边永久错位。
        let innocent_ct = innocent
            .encrypt_message(b"innocent still at generation zero")
            .expect("innocent encrypt");
        assert_eq!(
            victim.decrypt_message(&innocent_ct).expect("innocent decrypt"),
            b"innocent still at generation zero"
        );
        assert_eq!(victim.pq_gen_reject_count(), 1);
    }

    #[test]
    fn missing_room_key_fails_closed_for_encrypt_and_decrypt() {
        let (mut sender, mut receiver) = setup_group_pair();
        receiver.pq_room_key = None;

        // 加密侧：无密钥直接报错，不产生任何输出
        let err = receiver
            .encrypt_message(b"must not leave in the clear")
            .expect_err("encrypt without room key must fail");
        assert!(err.to_string().contains("PqRoomKey"), "unexpected: {err}");
        assert!(!err.to_string().contains("must not leave"));

        // 解密侧：对端发来的裸明文（没有内层包裹）不得被当成用户消息交付
        let raw_plain = encrypt_raw_application(&mut sender, b"bare plaintext from peer");
        let err = receiver
            .decrypt_message(&raw_plain)
            .expect_err("decrypt without room key must fail");
        assert!(err.to_string().contains("PqRoomKey"), "unexpected: {err}");

        // 正常包裹的消息同样拒绝
        let wrapped = sender.encrypt_message(b"wrapped message").expect("encrypt");
        let err = receiver
            .decrypt_message(&wrapped)
            .expect_err("wrapped must fail too");
        assert!(err.to_string().contains("PqRoomKey"), "unexpected: {err}");
    }
}

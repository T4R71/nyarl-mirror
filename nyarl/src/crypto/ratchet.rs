use crate::crypto::kdf;
use crate::crypto::sealed_box;
use crate::error::PqcError;
use dryoc::dryocsecretbox::Nonce;
use zeroize::Zeroizing;

use std::collections::{HashSet, VecDeque};
use zeroize::Zeroize as _;

/// KEM 棘轮间隔（每 N 条消息推进一代 ML-KEM-1024 密钥对）
/// 较大值降低 CPU 开销，较小值获得更强后量子前向安全
/// Signal PQXDH 仅在握手时做一次 PQ；本实现按消息节奏持续换新密钥对
const PQ_INTERVAL: u32 = 10;

/// 棘轮帧线格式版本。v4 = KEM 棘轮帧（显式版本 + 长度前缀 + 方向绑定）。
///
/// v1 帧的首字节是 flags，取值只能是 `0x00..=0x03`；`0x04` 因此不会与旧帧混淆：
/// 本版本收到任何非 `0x04` 首字节一律判「版本不符」，要求重新握手，不回退静态 KEM。
const RATCHET_FRAME_VERSION: u8 = 0x04;

/// 棘轮状态序列化版本（明文前缀）
const RATCHET_STATE_VERSION: u8 = 0x04;

/// 方向位：initiator→responder（只有这一方向携带 KEM 封装密文）
const DIR_INITIATOR_TO_RESPONDER: u8 = 0x01;
/// 方向位：responder→initiator（只有这一方向携带新 KEM 公钥）
const DIR_RESPONDER_TO_INITIATOR: u8 = 0x02;

/// 帧标志位
const FLAG_NEW_DH: u8 = 0x01;
const FLAG_KEM_PK: u8 = 0x02;
const FLAG_KEM_CT: u8 = 0x04;
const FRAME_FLAGS_MASK: u8 = FLAG_NEW_DH | FLAG_KEM_PK | FLAG_KEM_CT;

/// 解封装私钥保留窗口：最多同时留 2 个「未用」代（当前代 + 上一代），首解即销毁
const KEM_DK_WINDOW: usize = 2;

/// 已销毁代次的记忆长度（只记代次，不含密钥材料，用来说明失败原因）
const KEM_DESTROYED_MEMORY: usize = 4;

/// 对称棘轮：每次派生 `msg_key` 后自推进 `chain_key`
/// `HKDF(chain_key`, "nyarl-chain-sym-next-v3") → `new_chain_key`
/// 确保攻击者获得当前 `chain_key` 后无法推算之前的 `msg_key`
const SYM_RATCHET_INFO: &[u8] = b"nyarl-chain-sym-next-v3";

/// 随机重验证间隔范围（消息数）
const REHANDSHAKE_MIN: u32 = 50;
const REHANDSHAKE_MAX: u32 = 150;

/// `应用层重放保护：seen_ids` 滑动窗口最大容量
const MAX_SEEN_IDS: usize = 1000;

/// 每次重放保护清理时的裁剪数量（保留最近 500 个）
const TRIM_SEEN_IDS: usize = 500;

/// 帧头里参与承诺的 KEM 字段
#[derive(Clone, Copy)]
struct KemHeader<'a> {
    gen: u32,
    public_key: Option<&'a [u8]>,
    ciphertext: Option<&'a [u8]>,
}

/// 头部承诺：把 AEAD 之外的字段绑定进消息密钥派生。
///
/// 这些字段不能放进密文内部（接收方要先解密才知道链密钥是否推进），因此必须
/// 参与 KDF：否则链路上的主动攻击者只改帧头字段，就能让接收方混入攻击者已知
/// 的 DH/KEM 共享密钥，永久破坏会话同步。
///
/// v4 额外绑定 `dir`（方向）与 `kem_gen`（代次），等于把方向与代次放进 envelope 的
/// AAD：反射回来的帧、跨代重放的帧算出的承诺都不同，解不开。
fn header_commitment(
    dir: u8,
    flags: u8,
    new_dh_pk: Option<&[u8; 32]>,
    kem: KemHeader<'_>,
) -> [u8; 32] {
    use blake2::Digest as _;
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(b"nyarl-ratchet-header-v4");
    hasher.update([dir, flags]);
    hasher.update(kem.gen.to_le_bytes());
    for field in [kem.public_key, kem.ciphertext] {
        match field {
            Some(bytes) => {
                hasher.update([1u8]);
                hasher.update((u16::try_from(bytes.len()).unwrap_or(u16::MAX)).to_le_bytes());
                hasher.update(bytes);
            }
            None => hasher.update([0u8]),
        }
    }
    match new_dh_pk {
        Some(pk) => {
            hasher.update([1u8]);
            hasher.update(pk);
        }
        None => hasher.update([0u8]),
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.get(..32).unwrap_or(&[0u8; 32]));
    out
}

/// v4 棘轮帧解析结果（只借用，不复制）
struct WireFrame<'a> {
    dir: u8,
    flags: u8,
    kem_gen: u32,
    kem_pk: Option<&'a [u8]>,
    kem_ct: Option<&'a [u8]>,
    new_dh_pk: Option<[u8; 32]>,
    /// `[nonce:24][AEAD 密文]`
    body: &'a [u8],
}

impl<'a> WireFrame<'a> {
    fn take(
        data: &'a [u8],
        pos: &mut usize,
        len: usize,
        what: &str,
    ) -> Result<&'a [u8], PqcError> {
        let end = pos
            .checked_add(len)
            .ok_or_else(|| PqcError::Crypto(format!("棘轮帧 {what} 长度溢出")))?;
        let slice = data
            .get(*pos..end)
            .ok_or_else(|| PqcError::Crypto(format!("棘轮帧 {what} 截断")))?;
        *pos = end;
        Ok(slice)
    }

    fn take_u16_prefixed(
        data: &'a [u8],
        pos: &mut usize,
        what: &str,
    ) -> Result<&'a [u8], PqcError> {
        let raw = Self::take(data, pos, 2, what)?;
        let len = usize::from(u16::from_le_bytes(raw.try_into().map_err(|_e| {
            PqcError::Crypto(format!("棘轮帧 {what} 长度解析失败"))
        })?));
        Self::take(data, pos, len, what)
    }

    fn parse(data: &'a [u8]) -> Result<Self, PqcError> {
        let version = *data
            .first()
            .ok_or_else(|| PqcError::Crypto("棘轮帧为空".into()))?;
        if version != RATCHET_FRAME_VERSION {
            return Err(PqcError::Crypto(format!(
                "棘轮帧版本不符（收到 0x{version:02x}，本端要求 0x{RATCHET_FRAME_VERSION:02x}）：旧版本会话必须重新握手，不回退静态 KEM"
            )));
        }
        let mut pos = 1usize;
        let dir = *Self::take(data, &mut pos, 1, "方向位")?
            .first()
            .ok_or_else(|| PqcError::Crypto("棘轮帧方向位缺失".into()))?;
        if dir != DIR_INITIATOR_TO_RESPONDER && dir != DIR_RESPONDER_TO_INITIATOR {
            return Err(PqcError::Crypto(format!("棘轮帧方向位非法: 0x{dir:02x}")));
        }
        let flags = *Self::take(data, &mut pos, 1, "flags")?
            .first()
            .ok_or_else(|| PqcError::Crypto("棘轮帧 flags 缺失".into()))?;
        if flags & !FRAME_FLAGS_MASK != 0 {
            return Err(PqcError::Crypto("未知的棘轮帧 flags".into()));
        }
        let kem_gen = u32::from_le_bytes(
            Self::take(data, &mut pos, 4, "kem_gen")?
                .try_into()
                .map_err(|_e| PqcError::Crypto("棘轮帧 kem_gen 解析失败".into()))?,
        );
        let kem_pk = if flags & FLAG_KEM_PK != 0 {
            Some(Self::take_u16_prefixed(data, &mut pos, "KEM 公钥")?)
        } else {
            None
        };
        let kem_ct = if flags & FLAG_KEM_CT != 0 {
            Some(Self::take_u16_prefixed(data, &mut pos, "KEM 密文")?)
        } else {
            None
        };
        let new_dh_pk = if flags & FLAG_NEW_DH != 0 {
            let raw = Self::take(data, &mut pos, 32, "DH 公钥")?;
            Some(
                raw.try_into()
                    .map_err(|_e| PqcError::Crypto("棘轮帧 DH 公钥解析失败".into()))?,
            )
        } else {
            None
        };
        let body = data
            .get(pos..)
            .ok_or_else(|| PqcError::Crypto("棘轮帧密文截断".into()))?;
        if body.len() < 24 + 16 {
            return Err(PqcError::Crypto("棘轮帧密文太短".into()));
        }
        Ok(Self {
            dir,
            flags,
            kem_gen,
            kem_pk,
            kem_ct,
            new_dh_pk,
            body,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RatchetRole {
    Initiator,
    Responder,
}

/// v4 一代表次的解封装私钥：只存 64 字节种子，首解即销毁（随 `Zeroizing` 清零丢弃）
#[derive(Clone)]
struct KemDkSlot {
    gen: u32,
    seed: Zeroizing<[u8; crate::crypto::pq_kem::PQ_DK_SEED_LEN]>,
}

#[derive(Clone)]
pub struct RatchetState {
    pub root_key: Zeroizing<[u8; 32]>,
    pub chain_key_send: Zeroizing<[u8; 32]>,
    pub chain_key_recv: Zeroizing<[u8; 32]>,
    pub dh_sk: Zeroizing<[u8; 32]>,
    pub dh_pk: [u8; 32],
    pub peer_dh_pk: [u8; 32],
    /// 是否已知道对端 DH 公钥（替代全零哨兵检查，防止伪造攻击）
    peer_dh_known: bool,
    pub send_counter: u32,
    pub recv_counter: u32,
    pub prev_send_counter: u32,
    pq_ss: Zeroizing<[u8; 32]>,
    /// 本会话在 KEM 棘轮里的方向：只有 Initiator 封装、只有 Responder 解封
    role: RatchetRole,
    /// 会话 KEM 是否已按 v4 语义安装（未安装时帧里不带 KEM 字段）
    kem_armed: bool,
    /// 当前 KEM 代次。与 `pq_send_counter`/`pq_recv_counter` 的「消息计数」正交，
    /// 也与房间层 `mls_group` 的 `pq_gen` 无关：不复用、不复位。
    /// responder = 最新创建的密钥对代次；initiator = 最近接受通告的代次。
    kem_gen: u32,
    /// responder 的解封装私钥槽（最多 `KEM_DK_WINDOW` 个未用代，首解即销毁）
    kem_dk: Vec<KemDkSlot>,
    /// responder 已销毁的代次记忆（只记代次，不含密钥）
    kem_destroyed: VecDeque<u32>,
    /// responder 待随下一帧通告的新公钥（代次, 公钥）
    kem_pending_advert: Option<(u32, Vec<u8>)>,
    /// initiator 已收到、未消费的对端公钥（代次, 公钥）；一个公钥只封装一次
    kem_peer_pk: Option<(u32, Vec<u8>)>,
    /// initiator 已接受的最新通告代次（拒绝代次回退的公钥通告）
    kem_advertised_gen: Option<u32>,
    pq_send_counter: u32,
    pq_recv_counter: u32,
    /// 应用层重放保护（P2-2）：发送方单调递增消息 ID
    send_msg_id: u64,
    /// 应用层重放保护（P2-2）：接收方滑动窗口，存已见消息 ID
    seen_msg_ids: VecDeque<u64>,
    seen_set: HashSet<u64>,
    /// 随机重验证：下次触发 KEM 棘轮的计数器阈值
    rehandshake_at: u32,
}

pub struct RatchetOutput {
    pub ciphertext: Vec<u8>,
    pub new_dh_pk: Option<[u8; 32]>,
    /// 本帧通告的会话 KEM 公钥（只出现在 responder→initiator 方向）
    pub kem_pk: Option<Vec<u8>>,
    /// 本帧携带的 KEM 封装密文（只出现在 initiator→responder 方向）
    pub kem_ct: Option<Vec<u8>>,
    /// 本帧引用的 KEM 代次
    pub kem_gen: u32,
    /// 本帧方向位
    pub dir: u8,
}

impl RatchetState {
    /// Compatibility constructor for callers that only create a one-sided state.
    /// Production handshakes must use `new_with_role` so TX/RX chains are paired.
    pub fn new(
        root_key: Zeroizing<[u8; 32]>,
        chain_key: Zeroizing<[u8; 32]>,
        our_dh_sk: Zeroizing<[u8; 32]>,
        our_dh_pk: [u8; 32],
        peer_dh_pk: [u8; 32],
    ) -> Result<Self, PqcError> {
        Self::new_with_role(
            root_key,
            chain_key,
            our_dh_sk,
            our_dh_pk,
            peer_dh_pk,
            RatchetRole::Initiator,
        )
    }

    pub fn new_with_role(
        root_key: Zeroizing<[u8; 32]>,
        chain_key: Zeroizing<[u8; 32]>,
        our_dh_sk: Zeroizing<[u8; 32]>,
        our_dh_pk: [u8; 32],
        peer_dh_pk: [u8; 32],
        role: RatchetRole,
    ) -> Result<Self, PqcError> {
        let mut initiator_to_responder = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(
            &*chain_key,
            b"nyarl-chain-initiator-to-responder-v3",
            &mut *initiator_to_responder,
        )?;
        let mut responder_to_initiator = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(
            &*chain_key,
            b"nyarl-chain-responder-to-initiator-v3",
            &mut *responder_to_initiator,
        )?;
        let (chain_key_send, chain_key_recv) = match role {
            RatchetRole::Initiator => (initiator_to_responder, responder_to_initiator),
            RatchetRole::Responder => (responder_to_initiator, initiator_to_responder),
        };
        let peer_dh_known = peer_dh_pk.iter().any(|&b| b != 0);
        Ok(Self {
            root_key,
            chain_key_send,
            chain_key_recv,
            dh_sk: our_dh_sk,
            dh_pk: our_dh_pk,
            peer_dh_pk,
            peer_dh_known,
            send_counter: 0,
            recv_counter: 0,
            prev_send_counter: 0,
            pq_ss: Zeroizing::new([0u8; 32]),
            role,
            kem_armed: false,
            kem_gen: 0,
            kem_dk: Vec::new(),
            kem_destroyed: VecDeque::new(),
            kem_pending_advert: None,
            kem_peer_pk: None,
            kem_advertised_gen: None,
            pq_send_counter: 0,
            pq_recv_counter: 0,
            // P2-2: 重放保护 —— send_msg_id 从随机值开始，防重放攻击者预判
            send_msg_id: rand::random::<u64>(),
            seen_msg_ids: VecDeque::with_capacity(MAX_SEEN_IDS),
            seen_set: HashSet::with_capacity(MAX_SEEN_IDS),
            rehandshake_at: rand::random_range(REHANDSHAKE_MIN..REHANDSHAKE_MAX),
        })
    }

    /// 安装握手确认的「会话 KEM」材质（v4）。
    ///
    /// - responder：传入由 prekey 解出的 PQ 共享密钥派生（掺入本地 CSPRNG）的 64 字节
    ///   会话 KEM 私钥种子，直接作为 `kem_gen = 0` 的解封装私钥；prekey 私钥此后不参与
    ///   任何一代解封。
    /// - initiator：不持有会话 KEM 私钥，只等 responder 在第一帧里带内通告公钥。
    ///
    /// `peer_public_key` 只接受空值：会话 KEM 公钥一律带内传递。非空值（旧版静态 KEM
    /// 安装方式）直接报错，不静默降级。
    ///
    /// # Errors
    /// 种子长度不符、方向与入参不匹配时返回 `PqcError`。
    pub fn initialize_pq(
        &mut self,
        our_dk_seed: &[u8],
        peer_public_key: &[u8],
    ) -> Result<(), PqcError> {
        if !peer_public_key.is_empty() {
            return Err(PqcError::Crypto(
                "会话 KEM 公钥必须带内传递：拒绝安装静态 KEM 公钥（需要重新握手）".into(),
            ));
        }
        match self.role {
            RatchetRole::Responder => {
                if our_dk_seed.len() != crate::crypto::pq_kem::PQ_DK_SEED_LEN {
                    return Err(PqcError::Crypto(
                        "invalid session KEM decapsulation seed length".into(),
                    ));
                }
                let mut seed = Zeroizing::new([0u8; crate::crypto::pq_kem::PQ_DK_SEED_LEN]);
                seed.copy_from_slice(our_dk_seed);
                let public_key = crate::crypto::pq_kem::pq_public_from_seed(&*seed)?;
                self.kem_dk.clear();
                self.kem_destroyed.clear();
                self.kem_gen = 0;
                self.kem_dk.push(KemDkSlot {
                    gen: self.kem_gen,
                    seed,
                });
                // 第一代公钥随下一帧出去：initiator 收到后才能开始封装
                self.kem_pending_advert = Some((self.kem_gen, public_key));
            }
            RatchetRole::Initiator => {
                if !our_dk_seed.is_empty() {
                    return Err(PqcError::Crypto(
                        "initiator 不得持有会话 KEM 私钥（v4 只有 responder 解封）".into(),
                    ));
                }
            }
        }
        self.kem_armed = true;
        Ok(())
    }

    pub fn is_pq_initialized(&self) -> bool {
        self.kem_armed
    }

    /// 本端发帧的方向位
    fn direction_out(&self) -> u8 {
        match self.role {
            RatchetRole::Initiator => DIR_INITIATOR_TO_RESPONDER,
            RatchetRole::Responder => DIR_RESPONDER_TO_INITIATOR,
        }
    }

    /// 本端收帧时期望的对端方向位
    fn direction_in(&self) -> u8 {
        match self.role {
            RatchetRole::Initiator => DIR_RESPONDER_TO_INITIATOR,
            RatchetRole::Responder => DIR_INITIATOR_TO_RESPONDER,
        }
    }

    /// 记录已接收的消息 ID，查重 + 滑动窗口
    fn record_seen(&mut self, id: u64) -> Result<(), PqcError> {
        if !self.seen_set.insert(id) {
            return Err(PqcError::Crypto(
                "replay attack: message ID already seen".into(),
            ));
        }
        self.seen_msg_ids.push_back(id);
        if self.seen_msg_ids.len() > MAX_SEEN_IDS {
            // 丢弃最老的 TRIM_SEEN_IDS 个（滑动窗口）
            while self.seen_msg_ids.len() > TRIM_SEEN_IDS {
                if let Some(old) = self.seen_msg_ids.pop_front() {
                    self.seen_set.remove(&old);
                }
            }
        }
        Ok(())
    }

    /// # Errors
    /// 加密或密钥派生失败时返回 `PqcError`
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetOutput, PqcError> {
        // P2-2: 在 plaintext 头部嵌入 8 字节 message_id（小端序）
        let id = self.send_msg_id;
        self.send_msg_id = self.send_msg_id.wrapping_add(1);
        let cap = 8_usize
            .checked_add(plaintext.len())
            .ok_or_else(|| PqcError::Crypto("plaintext too large".into()))?;
        let mut msg_plain = Vec::with_capacity(cap);
        msg_plain.extend_from_slice(&id.to_le_bytes());
        msg_plain.extend_from_slice(plaintext);

        // 头部字段（方向/flags/代次/新 DH 公钥/KEM 公钥/KEM 密文）只能放在 AEAD 之外，
        // 先把它们算出来，绑定进消息密钥派生，再加密。接收方用自己解析到的相同字段重算。
        let send_counter_after = self.send_counter.wrapping_add(1);
        let pq_counter_after = self.pq_send_counter.wrapping_add(1);
        let dir = self.direction_out();

        // KEM 棘轮：只有 initiator 封装。没有可用对端公钥时本帧不推进代次——
        // 既不重用旧公钥（那会破坏「首解即销毁」），也不回退到静态 KEM（fail-closed）。
        let mut kem_ct: Option<Vec<u8>> = None;
        let mut kem_ss: Option<Zeroizing<[u8; 32]>> = None;
        let mut frame_kem_gen = self.kem_gen;
        let mut kem_advanced = false;
        if self.kem_armed && self.role == RatchetRole::Initiator {
            let rehandshake_due = send_counter_after >= self.rehandshake_at;
            let kem_due = rehandshake_due || pq_counter_after >= PQ_INTERVAL;
            if kem_due {
                if let Some((gen, peer_kem_pk)) = self.kem_peer_pk.take() {
                    let (ct, ss) = crate::crypto::pq_kem::pq_encapsulate(&peer_kem_pk)?;
                    frame_kem_gen = gen;
                    kem_ct = Some(ct);
                    kem_ss = Some(ss);
                    kem_advanced = true;
                }
            }
        }
        // responder 侧：把待通告的新公钥随本帧带出去（initiator 拿到后才能封装下一代）
        let mut kem_pk: Option<Vec<u8>> = None;
        if self.kem_armed && self.role == RatchetRole::Responder {
            if let Some((gen, public_key)) = self.kem_pending_advert.take() {
                frame_kem_gen = gen;
                kem_pk = Some(public_key);
            }
        }

        let new_dh = if self.peer_dh_known {
            let (new_sk, new_pk) = crate::crypto::random_x25519_keypair();
            Some((new_sk, new_pk))
        } else {
            None
        };
        let mut flags = 0u8;
        if new_dh.is_some() {
            flags |= FLAG_NEW_DH;
        }
        if kem_pk.is_some() {
            flags |= FLAG_KEM_PK;
        }
        if kem_ct.is_some() {
            flags |= FLAG_KEM_CT;
        }
        let commitment = header_commitment(
            dir,
            flags,
            new_dh.as_ref().map(|(_, pk)| pk),
            KemHeader {
                gen: frame_kem_gen,
                public_key: kem_pk.as_deref(),
                ciphertext: kem_ct.as_deref(),
            },
        );

        // 从 send_chain 派生 msg_key + nonce（带对称棘轮自推进）
        let (msg_key, nonce) = self.derive_message_key_send(&commitment)?;
        let ciphertext = sealed_box::seal_with_nonce(&msg_key, &nonce, &msg_plain);

        self.send_counter = send_counter_after;
        self.pq_send_counter = pq_counter_after;

        if kem_advanced {
            // 本代已封装：消息计数归零、代次前移、重验证阈值重排
            self.pq_send_counter = 0;
            self.kem_gen = frame_kem_gen;
            self.rehandshake_at = send_counter_after
                .saturating_add(rand::random_range(REHANDSHAKE_MIN..REHANDSHAKE_MAX));
        }

        let new_dh_pk = new_dh.as_ref().map(|(_, pk)| *pk);
        if let Some((new_sk, new_pk)) = new_dh {
            self.dh_ratchet(*new_sk, new_pk)?;
        }
        if let Some(ss) = kem_ss {
            self.kem_ratchet(&ss[..], frame_kem_gen)?;
        }

        Ok(RatchetOutput {
            ciphertext,
            new_dh_pk,
            kem_pk,
            kem_ct,
            kem_gen: frame_kem_gen,
            dir,
        })
    }

    /// # Errors
    /// 解密或密钥派生失败时返回 `PqcError`
    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, PqcError> {
        // 所有接收侧状态变更都在候选副本上跑：AEAD 失败、版本/方向不符、重放、KEM 代次
        // 越界都不得消费链密钥或 KEM 私钥，也不得把后续合法消息顶掉。
        let mut candidate = self.clone();
        let plaintext = candidate.decrypt_inner(data)?;
        *self = candidate;
        Ok(plaintext)
    }

    fn decrypt_inner(&mut self, data: &[u8]) -> Result<Vec<u8>, PqcError> {
        let frame = WireFrame::parse(data)?;
        // 方向绑定：只接受对端方向的帧。反射回来的帧承诺算出来就不同，这里再显式拒绝一次。
        if frame.dir != self.direction_in() {
            return Err(PqcError::Crypto(format!(
                "棘轮帧方向不符（收到 0x{:02x}，本端期望 0x{:02x}）：反射或错向帧，已拒绝",
                frame.dir,
                self.direction_in()
            )));
        }
        // 方向独占：KEM 公钥只从 responder 来，KEM 密文只从 initiator 来
        if frame.kem_pk.is_some() && frame.dir != DIR_RESPONDER_TO_INITIATOR {
            return Err(PqcError::Crypto(
                "initiator 方向的帧不得通告会话 KEM 公钥".into(),
            ));
        }
        if frame.kem_ct.is_some() && frame.dir != DIR_INITIATOR_TO_RESPONDER {
            return Err(PqcError::Crypto(
                "responder 方向的帧不得携带 KEM 封装密文".into(),
            ));
        }

        let commitment = header_commitment(
            frame.dir,
            frame.flags,
            frame.new_dh_pk.as_ref(),
            KemHeader {
                gen: frame.kem_gen,
                public_key: frame.kem_pk,
                ciphertext: frame.kem_ct,
            },
        );
        // 用旧 chain_key_recv 派生 msg_key + nonce（带对称棘轮自推进）
        let (msg_key, nonce) = self.derive_message_key_recv(&commitment)?;
        let nonce_bytes: &[u8] = nonce.as_ref();
        let nonce_arr: [u8; 24] = nonce_bytes
            .try_into()
            .map_err(|_e| PqcError::Crypto("nonce 解析失败".into()))?;
        let ct_body = frame
            .body
            .get(24..)
            .ok_or(PqcError::Crypto("ciphertext too short".into()))?;
        // 先认证、再动机密材料：帧没解开之前既不消费链密钥，也不消耗 KEM 私钥
        let mut plaintext = sealed_box::open_with_nonce(&msg_key, &nonce_arr, ct_body)?;
        self.recv_counter = self.recv_counter.wrapping_add(1);
        self.pq_recv_counter = self.pq_recv_counter.wrapping_add(1);

        // P2-2: 提取 message_id 并查重
        let msg_id = {
            let id_bytes: [u8; 8] = plaintext
                .get(..8)
                .ok_or(PqcError::Crypto("msg_id parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Crypto("msg_id parse".into()))?;
            u64::from_le_bytes(id_bytes)
        };
        self.record_seen(msg_id)?;
        plaintext.drain(..8);

        // 解密成功后再执行 DH 棘轮（携带新 DH pk 的消息是用旧链密钥加密的）
        if let Some(peer_pk_bytes) = frame.new_dh_pk {
            if peer_pk_bytes != self.peer_dh_pk {
                let dh_output = x25519_dalek::x25519(*self.dh_sk, peer_pk_bytes);
                self.dh_mix(dh_output, false)?;
                self.peer_dh_pk = peer_pk_bytes;
                self.recv_counter = 0;
                self.pq_recv_counter = 0;
                let (new_sk, new_pk) = crate::crypto::random_x25519_keypair();
                self.dh_sk = new_sk;
                self.dh_pk = new_pk;
            }
        }

        // KEM 棘轮：initiator 收公钥、responder 解封（解封后立刻销毁该代私钥）
        if let Some(public_key) = frame.kem_pk {
            self.accept_kem_public_key(frame.kem_gen, public_key)?;
        }
        if let Some(ct) = frame.kem_ct {
            let ss = self.kem_decapsulate(frame.kem_gen, ct)?;
            self.kem_ratchet(&ss[..], frame.kem_gen)?;
            self.pq_recv_counter = 0;
        }

        Ok(plaintext)
    }

    /// 序列化为 v4 帧：
    /// `[ver:1=0x04][dir:1][flags:1][kem_gen:4]`
    /// `[KEM 公钥长度:2][KEM 公钥]?[KEM 密文长度:2][KEM 密文]?[新 DH 公钥:32]?[ciphertext...]`
    ///
    /// 所有变长字段都带长度前缀并排在密文前面，密文固定是剩余部分（不再从帧尾倒着解析）。
    pub fn serialize_output(out: &RatchetOutput) -> Vec<u8> {
        let mut flags = 0u8;
        if out.new_dh_pk.is_some() {
            flags |= FLAG_NEW_DH;
        }
        if out.kem_pk.is_some() {
            flags |= FLAG_KEM_PK;
        }
        if out.kem_ct.is_some() {
            flags |= FLAG_KEM_CT;
        }
        let headroom = out.kem_pk.as_ref().map_or(0, Vec::len)
            + out.kem_ct.as_ref().map_or(0, Vec::len)
            + out.ciphertext.len()
            + 39;
        let mut data = Vec::with_capacity(headroom);
        data.push(RATCHET_FRAME_VERSION);
        data.push(out.dir);
        data.push(flags);
        data.extend_from_slice(&out.kem_gen.to_le_bytes());
        for field in [out.kem_pk.as_deref(), out.kem_ct.as_deref()] {
            if let Some(bytes) = field {
                data.extend_from_slice(
                    &(u16::try_from(bytes.len()).unwrap_or(u16::MAX)).to_le_bytes(),
                );
                data.extend_from_slice(bytes);
            }
        }
        if let Some(ref pk) = out.new_dh_pk {
            data.extend_from_slice(pk);
        }
        data.extend_from_slice(&out.ciphertext);
        data
    }

    /// 对称棘轮自推进：从 `send_chain` 派生 `msg_key` + nonce 后推进 `chain_key`
    fn derive_message_key_send(
        &mut self,
        commitment: &[u8; 32],
    ) -> Result<(Zeroizing<[u8; 32]>, Nonce), PqcError> {
        let (msg_key, nonce) =
            Self::derive_msg_key_impl(&self.chain_key_send, self.send_counter, commitment)?;
        // 对称棘轮自推进：HKDF(chain_key) → new_chain_key
        self.chain_key_send = Self::sym_ratchet(&self.chain_key_send)?;
        Ok((msg_key, nonce))
    }

    /// 对称棘轮自推进：从 `recv_chain` 派生 `msg_key` + nonce 后推进 `chain_key`
    fn derive_message_key_recv(
        &mut self,
        commitment: &[u8; 32],
    ) -> Result<(Zeroizing<[u8; 32]>, Nonce), PqcError> {
        let (msg_key, nonce) =
            Self::derive_msg_key_impl(&self.chain_key_recv, self.recv_counter, commitment)?;
        // 对称棘轮自推进：HKDF(chain_key) → new_chain_key
        self.chain_key_recv = Self::sym_ratchet(&self.chain_key_recv)?;
        Ok((msg_key, nonce))
    }

    /// 基础 `msg_key` + nonce 派生（纯函数，无副作用）
    /// salt = counter || 头部承诺，把 AEAD 之外的 flags/DH 公钥/PQ 密文绑进密钥
    fn derive_msg_key_impl(
        chain_key: &[u8; 32],
        counter: u32,
        commitment: &[u8; 32],
    ) -> Result<(Zeroizing<[u8; 32]>, Nonce), PqcError> {
        let mut salt = [0u8; 36];
        salt[..4].copy_from_slice(&counter.to_le_bytes());
        salt[4..].copy_from_slice(commitment);
        let mut msg_key = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_salted_into(chain_key, &salt, b"nyarl-msg-key-v3", &mut *msg_key)?;
        // FIX P0-3: 构造完整 24 字节 Nonce: [counter:4][HKDF 派生 20 字节]
        // 确保 Nonce 唯一性，防止 XChaCha20-Poly1305 复用
        let mut nonce_deriver = [0u8; 20];
        kdf::hkdf_expand_salted_into(chain_key, &salt, b"nyarl-nonce-v3", &mut nonce_deriver)?;
        let mut nonce_bytes = [0u8; 24];
        nonce_bytes[..4].copy_from_slice(&counter.to_le_bytes());
        nonce_bytes[4..].copy_from_slice(&nonce_deriver);
        Ok((msg_key, Nonce::from(nonce_bytes)))
    }

    /// `对称棘轮：HKDF(chain_key`, `SYM_RATCHET_INFO`) → `new_chain_key`
    fn sym_ratchet(chain_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        let mut new_key = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(chain_key, SYM_RATCHET_INFO, &mut *new_key)?;
        Ok(new_key)
    }

    fn dh_ratchet(&mut self, new_sk: [u8; 32], new_pk: [u8; 32]) -> Result<(), PqcError> {
        let dh_output = x25519_dalek::x25519(new_sk, self.peer_dh_pk);
        self.dh_mix(dh_output, true)?;
        self.dh_sk = Zeroizing::new(new_sk);
        self.dh_pk = new_pk;
        self.prev_send_counter = self.send_counter;
        self.send_counter = 0;
        Ok(())
    }

    /// initiator 收到 responder 通告的会话 KEM 公钥
    fn accept_kem_public_key(&mut self, gen: u32, public_key: &[u8]) -> Result<(), PqcError> {
        if !self.kem_armed {
            return Err(PqcError::Crypto(
                "收到会话 KEM 公钥但本会话未启用 KEM 棘轮，拒绝".into(),
            ));
        }
        if self.role != RatchetRole::Initiator {
            return Err(PqcError::Crypto("只有 initiator 接收会话 KEM 公钥".into()));
        }
        crate::crypto::pq_kem::pq_validate_public_key(public_key)?;
        if let Some(last) = self.kem_advertised_gen {
            if gen <= last {
                return Err(PqcError::Crypto(format!(
                    "会话 KEM 公钥代次回退（收到 {gen}，已接受 {last}）：拒绝重用旧公钥"
                )));
            }
        }
        self.kem_advertised_gen = Some(gen);
        self.kem_gen = gen;
        // 一个公钥只封装一次：未消费的旧公钥在这里作废，不参与后续任何一代
        self.kem_peer_pk = Some((gen, public_key.to_vec()));
        Ok(())
    }

    /// responder 用持有的一代私钥解封，并在首解时立刻销毁该代私钥
    fn kem_decapsulate(&mut self, gen: u32, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        if self.role != RatchetRole::Responder {
            return Err(PqcError::Crypto("只有 responder 解封会话 KEM 密文".into()));
        }
        if self.kem_destroyed.contains(&gen) {
            return Err(PqcError::Crypto(format!(
                "会话 KEM 代次 {gen} 的私钥已在首解时销毁，拒绝再次解封（fail-closed）"
            )));
        }
        let index = self
            .kem_dk
            .iter()
            .position(|slot| slot.gen == gen)
            .ok_or_else(|| {
                PqcError::Crypto(format!(
                    "会话 KEM 代次 {gen} 不在保留窗口内（当前代 {}，最多保留 {KEM_DK_WINDOW} 代），需要重新握手",
                    self.kem_gen
                ))
            })?;
        // 取走槽位 = 首解即销毁：解封后种子随 Zeroizing 清零丢弃，不再回到状态里
        let slot = self.kem_dk.remove(index);
        let ss = crate::crypto::pq_kem::pq_decapsulate(&*slot.seed, ct)?;
        drop(slot);
        self.kem_destroyed.push_back(gen);
        while self.kem_destroyed.len() > KEM_DESTROYED_MEMORY {
            self.kem_destroyed.pop_front();
        }
        // 只在消费的是最新一代时补下一代；乱序到达的旧代不影响管线
        if gen >= self.kem_gen {
            self.kem_gen = gen.wrapping_add(1);
            self.kem_create_generation()?;
        }
        Ok(ss)
    }

    /// 生成下一代密钥对（responder），并把公钥排进下一帧通告
    fn kem_create_generation(&mut self) -> Result<(), PqcError> {
        let (seed, public_key) = crate::crypto::pq_kem::pq_generate_keypair()?;
        let mut seed_arr = Zeroizing::new([0u8; crate::crypto::pq_kem::PQ_DK_SEED_LEN]);
        if seed.len() != seed_arr.len() {
            return Err(PqcError::Crypto("会话 KEM 种子长度不符".into()));
        }
        seed_arr.copy_from_slice(&seed);
        self.kem_dk.push(KemDkSlot {
            gen: self.kem_gen,
            seed: seed_arr,
        });
        while self.kem_dk.len() > KEM_DK_WINDOW {
            // 淘汰最老的未用代：超出窗口的乱序帧必须重握手，不能无界留私钥
            self.kem_dk.remove(0);
        }
        self.kem_pending_advert = Some((self.kem_gen, public_key));
        Ok(())
    }

    /// KEM 棘轮混合：`root' = HKDF(root || pq_ss || ss, "nyarl-kem-ratchet-v4" || kem_gen)`
    fn kem_ratchet(&mut self, ss: &[u8], gen: u32) -> Result<(), PqcError> {
        let mut combined = Zeroizing::new(Vec::with_capacity(100));
        combined.extend_from_slice(&*self.root_key);
        combined.extend_from_slice(&*self.pq_ss);
        combined.extend_from_slice(ss);
        let mut root_info = Vec::with_capacity(24);
        root_info.extend_from_slice(b"nyarl-kem-ratchet-v4");
        root_info.extend_from_slice(&gen.to_le_bytes());
        let mut new_root = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(&combined[..], &root_info, &mut *new_root)?;
        let mut ss_info = Vec::with_capacity(19);
        ss_info.extend_from_slice(b"nyarl-kem-ss-v4");
        ss_info.extend_from_slice(&gen.to_le_bytes());
        let mut new_pq_ss = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(&combined[..], &ss_info, &mut *new_pq_ss)?;
        self.root_key = new_root;
        self.pq_ss = new_pq_ss;
        Ok(())
    }

    /// DH `混合密钥更新：HKDF(root_key` || `dh_output` || `pq_ss`) → `new_root` + `new_chain`
    ///
    /// `assign_send` = true 时赋值给 `chain_key_send，false` 时赋值给 `chain_key_recv`
    fn dh_mix(&mut self, dh_output: [u8; 32], assign_send: bool) -> Result<(), PqcError> {
        let mut combined = Vec::with_capacity(96);
        combined.extend_from_slice(&*self.root_key);
        combined.extend_from_slice(&dh_output);
        combined.extend_from_slice(&*self.pq_ss);
        let mut new_root = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(&combined, b"nyarl-ratchet-root-v3", &mut *new_root)?;
        let mut new_chain = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(&combined, b"nyarl-ratchet-chain-v3", &mut *new_chain)?;
        self.root_key = new_root;
        if assign_send {
            self.chain_key_send = new_chain;
        } else {
            self.chain_key_recv = new_chain;
        }
        Ok(())
    }

    /// 安全序列化：用包装密钥加密整个棘轮状态（含私钥）后再导出
    ///
    /// 明文布局（v4）：`[ver:1][role:1][kem_armed:1]` 后接固定宽度密钥与计数器，
    /// 每个可空/变长字段都带显式存在位与长度前缀。
    ///
    /// # Errors
    /// 加密或序列化失败时返回 `PqcError`
    pub fn serialize_encrypted(&self, wrap_key: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
        let mut data = Vec::new();
        data.push(RATCHET_STATE_VERSION);
        data.push(match self.role {
            RatchetRole::Initiator => DIR_INITIATOR_TO_RESPONDER,
            RatchetRole::Responder => DIR_RESPONDER_TO_INITIATOR,
        });
        data.push(u8::from(self.kem_armed));
        data.extend_from_slice(&*self.root_key);
        data.extend_from_slice(&*self.chain_key_send);
        data.extend_from_slice(&*self.chain_key_recv);
        data.extend_from_slice(&*self.dh_sk);
        data.extend_from_slice(&self.dh_pk);
        data.extend_from_slice(&self.peer_dh_pk);
        data.extend_from_slice(&self.send_counter.to_le_bytes());
        data.extend_from_slice(&self.recv_counter.to_le_bytes());
        data.extend_from_slice(&self.prev_send_counter.to_le_bytes());
        data.extend_from_slice(&*self.pq_ss);
        data.extend_from_slice(&self.kem_gen.to_le_bytes());
        data.push(u8::try_from(self.kem_dk.len()).unwrap_or(u8::MAX));
        for slot in &self.kem_dk {
            data.extend_from_slice(&slot.gen.to_le_bytes());
            data.extend_from_slice(&*slot.seed);
        }
        data.push(u8::try_from(self.kem_destroyed.len()).unwrap_or(u8::MAX));
        for gen in &self.kem_destroyed {
            data.extend_from_slice(&gen.to_le_bytes());
        }
        for entry in [self.kem_pending_advert.as_ref(), self.kem_peer_pk.as_ref()] {
            match entry {
                Some((gen, bytes)) => {
                    data.push(1);
                    data.extend_from_slice(&gen.to_le_bytes());
                    data.extend_from_slice(
                        &(u16::try_from(bytes.len()).unwrap_or(u16::MAX)).to_le_bytes(),
                    );
                    data.extend_from_slice(bytes);
                }
                None => data.push(0),
            }
        }
        match self.kem_advertised_gen {
            Some(gen) => {
                data.push(1);
                data.extend_from_slice(&gen.to_le_bytes());
            }
            None => data.push(0),
        }
        data.extend_from_slice(&self.pq_send_counter.to_le_bytes());
        data.extend_from_slice(&self.pq_recv_counter.to_le_bytes());
        data.extend_from_slice(&self.send_msg_id.to_le_bytes());
        data.extend_from_slice(
            &(u32::try_from(self.seen_msg_ids.len()).unwrap_or(u32::MAX)).to_le_bytes(),
        );
        for id in &self.seen_msg_ids {
            data.extend_from_slice(&id.to_le_bytes());
        }
        data.extend_from_slice(&self.rehandshake_at.to_le_bytes());

        // 加密完成后立即清零明文缓冲区，防止私钥材料残留在内存中
        let out = sealed_box::seal(wrap_key, &data);
        data.zeroize();
        Ok(out)
    }

    /// 安全反序列化：用包装密钥解密后还原棘轮状态
    ///
    /// 版本不符（旧状态）一律拒绝并要求重新握手，绝不按旧布局猜着读。
    ///
    /// # Errors
    /// 版本不符、解密失败或数据损坏时返回 `PqcError`
    pub fn deserialize_encrypted(wrap_key: &[u8; 32], encrypted: &[u8]) -> Result<Self, PqcError> {
        fn take<'a>(
            data: &'a [u8],
            pos: &mut usize,
            len: usize,
            what: &str,
        ) -> Result<&'a [u8], PqcError> {
            let end = pos
                .checked_add(len)
                .ok_or_else(|| PqcError::Format(format!("棘轮状态解析: {what} 溢出")))?;
            let slice = data
                .get(*pos..end)
                .ok_or_else(|| PqcError::Format(format!("棘轮状态解析: {what} 数据不足")))?;
            *pos = end;
            Ok(slice)
        }
        fn read_u8(data: &[u8], pos: &mut usize, what: &str) -> Result<u8, PqcError> {
            let raw = take(data, pos, 1, what)?;
            raw.first()
                .copied()
                .ok_or_else(|| PqcError::Format(format!("棘轮状态解析: {what} 缺失")))
        }
        fn read_u16(data: &[u8], pos: &mut usize, what: &str) -> Result<u16, PqcError> {
            let raw = take(data, pos, 2, what)?;
            let bytes: [u8; 2] = raw
                .try_into()
                .map_err(|_e| PqcError::Format(format!("棘轮状态解析: {what} 转换失败")))?;
            Ok(u16::from_le_bytes(bytes))
        }
        fn read_u32(data: &[u8], pos: &mut usize, what: &str) -> Result<u32, PqcError> {
            let raw = take(data, pos, 4, what)?;
            let bytes: [u8; 4] = raw
                .try_into()
                .map_err(|_e| PqcError::Format(format!("棘轮状态解析: {what} 转换失败")))?;
            Ok(u32::from_le_bytes(bytes))
        }
        fn read_u64(data: &[u8], pos: &mut usize, what: &str) -> Result<u64, PqcError> {
            let raw = take(data, pos, 8, what)?;
            let bytes: [u8; 8] = raw
                .try_into()
                .map_err(|_e| PqcError::Format(format!("棘轮状态解析: {what} 转换失败")))?;
            Ok(u64::from_le_bytes(bytes))
        }
        fn read32(data: &[u8], pos: &mut usize, what: &str) -> Result<[u8; 32], PqcError> {
            let raw = take(data, pos, 32, what)?;
            raw.try_into()
                .map_err(|_e| PqcError::Format(format!("棘轮状态解析: {what} 转换失败")))
        }
        fn read_seed(
            data: &[u8],
            pos: &mut usize,
            what: &str,
        ) -> Result<Zeroizing<[u8; crate::crypto::pq_kem::PQ_DK_SEED_LEN]>, PqcError> {
            let raw = take(data, pos, crate::crypto::pq_kem::PQ_DK_SEED_LEN, what)?;
            let mut seed = Zeroizing::new([0u8; crate::crypto::pq_kem::PQ_DK_SEED_LEN]);
            seed.copy_from_slice(raw);
            Ok(seed)
        }

        let data = sealed_box::open(wrap_key, encrypted)?;
        let mut pos = 0usize;
        let version = read_u8(&data, &mut pos, "版本")?;
        if version != RATCHET_STATE_VERSION {
            return Err(PqcError::Format(format!(
                "棘轮状态版本不符（收到 0x{version:02x}，本端要求 0x{RATCHET_STATE_VERSION:02x}）：需要重新握手"
            )));
        }
        let role = match read_u8(&data, &mut pos, "方向")? {
            DIR_INITIATOR_TO_RESPONDER => RatchetRole::Initiator,
            DIR_RESPONDER_TO_INITIATOR => RatchetRole::Responder,
            other => {
                return Err(PqcError::Format(format!("棘轮状态方向位非法: 0x{other:02x}")));
            }
        };
        let kem_armed = read_u8(&data, &mut pos, "kem_armed")? != 0;
        let root_key = Zeroizing::new(read32(&data, &mut pos, "root_key")?);
        let chain_key_send = Zeroizing::new(read32(&data, &mut pos, "chain_key_send")?);
        let chain_key_recv = Zeroizing::new(read32(&data, &mut pos, "chain_key_recv")?);
        let dh_sk = Zeroizing::new(read32(&data, &mut pos, "dh_sk")?);
        let dh_pk = read32(&data, &mut pos, "dh_pk")?;
        let peer_dh_pk = read32(&data, &mut pos, "peer_dh_pk")?;
        let send_counter = read_u32(&data, &mut pos, "send_counter")?;
        let recv_counter = read_u32(&data, &mut pos, "recv_counter")?;
        let prev_send_counter = read_u32(&data, &mut pos, "prev_send_counter")?;
        if send_counter > 1_000_000 || recv_counter > 1_000_000 || prev_send_counter > 1_000_000 {
            return Err(PqcError::Format(
                "棘轮计数器异常（超过 1,000,000 上限，疑似状态损坏或攻击）".into(),
            ));
        }
        let pq_ss = Zeroizing::new(read32(&data, &mut pos, "pq_ss")?);
        let kem_gen = read_u32(&data, &mut pos, "kem_gen")?;
        let dk_count = usize::from(read_u8(&data, &mut pos, "kem_dk 数量")?);
        if dk_count > KEM_DK_WINDOW {
            return Err(PqcError::Format(format!(
                "会话 KEM 私钥槽数量越界（{dk_count} > {KEM_DK_WINDOW}）"
            )));
        }
        let mut kem_dk = Vec::with_capacity(dk_count);
        for _ in 0..dk_count {
            let gen = read_u32(&data, &mut pos, "kem_dk 代次")?;
            let seed = read_seed(&data, &mut pos, "kem_dk 种子")?;
            kem_dk.push(KemDkSlot { gen, seed });
        }
        let destroyed_count = usize::from(read_u8(&data, &mut pos, "已销毁数量")?);
        if destroyed_count > KEM_DESTROYED_MEMORY {
            return Err(PqcError::Format("已销毁代次记录越界".into()));
        }
        let mut kem_destroyed = VecDeque::with_capacity(destroyed_count);
        for _ in 0..destroyed_count {
            kem_destroyed.push_back(read_u32(&data, &mut pos, "已销毁代次")?);
        }
        let read_optional =
            |pos: &mut usize, what: &str| -> Result<Option<(u32, Vec<u8>)>, PqcError> {
                if read_u8(&data, pos, what)? == 0 {
                    return Ok(None);
                }
                let gen = read_u32(&data, pos, what)?;
                let len = usize::from(read_u16(&data, pos, what)?);
                let bytes = take(&data, pos, len, what)?.to_vec();
                Ok(Some((gen, bytes)))
            };
        let kem_pending_advert = read_optional(&mut pos, "待通告 KEM 公钥")?;
        let kem_peer_pk = read_optional(&mut pos, "对端 KEM 公钥")?;
        let kem_advertised_gen = if read_u8(&data, &mut pos, "已接受代次")? == 0 {
            None
        } else {
            Some(read_u32(&data, &mut pos, "已接受代次")?)
        };
        let pq_send_counter = read_u32(&data, &mut pos, "pq_send_counter")?;
        let pq_recv_counter = read_u32(&data, &mut pos, "pq_recv_counter")?;
        let send_msg_id = read_u64(&data, &mut pos, "send_msg_id")?;
        let seen_len = usize::try_from(read_u32(&data, &mut pos, "seen_len")?).unwrap_or(0);
        let mut seen_msg_ids = VecDeque::with_capacity(seen_len.min(MAX_SEEN_IDS));
        let mut seen_set = HashSet::with_capacity(seen_len.min(MAX_SEEN_IDS));
        for _ in 0..seen_len.min(MAX_SEEN_IDS) {
            let id = read_u64(&data, &mut pos, "seen_msg_id")?;
            seen_set.insert(id);
            seen_msg_ids.push_back(id);
        }
        let rehandshake_at = read_u32(&data, &mut pos, "rehandshake_at")?;
        let peer_dh_known = peer_dh_pk.iter().any(|&b| b != 0);

        // 语义自检：状态内部不一致时直接拒绝，不猜
        match role {
            RatchetRole::Responder => {
                if kem_armed && kem_dk.is_empty() && kem_destroyed.is_empty() {
                    return Err(PqcError::Format(
                        "会话 KEM 状态不一致: responder 无任何私钥槽".into(),
                    ));
                }
                if !kem_dk.is_empty() && !kem_armed {
                    return Err(PqcError::Format(
                        "会话 KEM 状态不一致: 未启用却持有私钥".into(),
                    ));
                }
            }
            RatchetRole::Initiator => {
                if !kem_dk.is_empty() {
                    return Err(PqcError::Format(
                        "会话 KEM 状态不一致: initiator 不得持有解封装私钥".into(),
                    ));
                }
            }
        }
        if pos != data.len() {
            return Err(PqcError::Format(
                "棘轮状态尾部有未解析字节（疑似格式不符）".into(),
            ));
        }

        Ok(Self {
            root_key,
            chain_key_send,
            chain_key_recv,
            dh_sk,
            dh_pk,
            peer_dh_pk,
            peer_dh_known,
            send_counter,
            recv_counter,
            prev_send_counter,
            pq_ss,
            role,
            kem_armed,
            kem_gen,
            kem_dk,
            kem_destroyed,
            kem_pending_advert,
            kem_peer_pk,
            kem_advertised_gen,
            pq_send_counter,
            pq_recv_counter,
            send_msg_id,
            seen_msg_ids,
            seen_set,
            rehandshake_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    /// 测试棘轮初始化与 key 分离
    #[test]
    fn test_ratchet_new() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let our_sk = Zeroizing::new([0x01u8; 32]);
        let our_pk = [0x02u8; 32];
        let peer_pk = [0x03u8; 32];
        let r = RatchetState::new_with_role(
            root,
            chain,
            our_sk,
            our_pk,
            peer_pk,
            RatchetRole::Initiator,
        )
        .unwrap();
        assert_ne!(
            r.chain_key_send, r.chain_key_recv,
            "send/recv chain keys must differ"
        );
        assert!(r.peer_dh_known);
        assert_eq!(r.dh_pk, our_pk);
        assert_eq!(r.send_counter, 0);
        assert_eq!(r.recv_counter, 0);
        // P2-2: 初始 send_msg_id 应非零（随机起始）
        assert!(r.send_msg_id != 0, "send_msg_id should be random");
    }

    /// 测试 `encrypt` 不报错，输出含有效密文
    #[test]
    fn test_ratchet_encrypt_ok() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x00u8; 32]; // 全零=不触发 DH 棘轮
        let mut state =
            RatchetState::new_with_role(root, chain, sk, pk, peer_pk, RatchetRole::Initiator)
                .unwrap();

        let plain = b"Hello Nyarl!";
        let out = state.encrypt(plain).unwrap();
        assert!(!out.ciphertext.is_empty());
        assert!(
            out.new_dh_pk.is_none(),
            "peer_dh_known=false 时不应有新 DH pk"
        );

        // 验证序列化/反序列化不 panic
        let wire = RatchetState::serialize_output(&out);
        assert_ne!(wire.len(), 0);
    }

    /// 测试对称棘轮：连续两次加密生不同的 `msg_key` 和 `chain_key`
    #[test]
    fn test_sym_ratchet_advance() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x00u8; 32];
        let mut state =
            RatchetState::new_with_role(root, chain, sk, pk, peer_pk, RatchetRole::Initiator)
                .unwrap();

        let save = Zeroizing::new(*state.chain_key_send);
        _ = state.encrypt(b"msg1").unwrap();
        assert_ne!(*state.chain_key_send, *save, "对称棘轮应推进 send_chain");
        // P2-2: send_msg_id 也应递增
        assert!(state.send_msg_id != 0);
    }

    /// 测试对称棘轮加解密往返（无 `DH` 棘轮干扰）
    /// 使用全零 `peer_pk` 避免 `DH` 棘轮触发
    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x00u8; 32]; // 全零 = 不触发 DH 棘轮

        let mut alice = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new(*sk),
            pk,
            peer_pk,
            RatchetRole::Initiator,
        )
        .unwrap();

        let mut bob = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new(*sk),
            pk,
            peer_pk,
            RatchetRole::Responder,
        )
        .unwrap();
        assert_eq!(alice.chain_key_send, bob.chain_key_recv);
        assert_eq!(alice.chain_key_recv, bob.chain_key_send);

        let msg1 = b"Hello Bob!";
        let out1 = alice.encrypt(msg1).unwrap();
        let wire1 = RatchetState::serialize_output(&out1);
        let decrypted = bob.decrypt(&wire1).unwrap();
        assert_eq!(decrypted, msg1);

        let reply = bob.encrypt(b"Hello Alice!").unwrap();
        let reply_wire = RatchetState::serialize_output(&reply);
        assert_eq!(alice.decrypt(&reply_wire).unwrap(), b"Hello Alice!");
    }

    /// P2-2: 测试 `record_seen` 查重逻辑
    #[test]
    fn test_replay_rejection() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x00u8; 32];
        let mut bob = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new(*sk),
            pk,
            peer_pk,
            RatchetRole::Responder,
        )
        .unwrap();

        // 首次记录应成功
        assert!(bob.record_seen(42).is_ok());
        // 同一 ID 再次记录应拒绝（重放）
        assert!(bob.record_seen(42).is_err());
        // 不同 ID 应成功
        assert!(bob.record_seen(43).is_ok());
    }

    /// 测试序列化/反序列化往返（含 P2-2 字段）
    #[test]
    fn test_serialize_roundtrip() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x03u8; 32];
        let state =
            RatchetState::new_with_role(root, chain, sk, pk, peer_pk, RatchetRole::Initiator)
                .unwrap();

        let wrap_key = [0xDEu8; 32];
        let enc = state.serialize_encrypted(&wrap_key).unwrap();
        let restored = RatchetState::deserialize_encrypted(&wrap_key, &enc).unwrap();

        assert_eq!(restored.root_key, state.root_key);
        assert_eq!(restored.chain_key_send, state.chain_key_send);
        assert_eq!(restored.chain_key_recv, state.chain_key_recv);
        assert_eq!(restored.dh_sk, state.dh_sk);
        assert_eq!(restored.dh_pk, state.dh_pk);
        assert_eq!(restored.peer_dh_pk, state.peer_dh_pk);
        assert_eq!(restored.send_counter, state.send_counter);
        assert_eq!(restored.recv_counter, state.recv_counter);
        // P2-2: 验证重放保护字段序列化正确
        assert_eq!(restored.send_msg_id, state.send_msg_id);
        assert_eq!(restored.seen_msg_ids, state.seen_msg_ids);
    }

    #[test]
    fn failed_authentication_does_not_advance_receive_state() {
        let root = Zeroizing::new([0x11u8; 32]);
        let chain = Zeroizing::new([0x22u8; 32]);
        let sk = Zeroizing::new([0x33u8; 32]);
        let peer_pk = [0u8; 32];
        let mut alice = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new(*sk),
            [0x44u8; 32],
            peer_pk,
            RatchetRole::Initiator,
        )
        .unwrap();
        let mut bob = RatchetState::new_with_role(
            root,
            chain,
            sk,
            [0x55u8; 32],
            peer_pk,
            RatchetRole::Responder,
        )
        .unwrap();

        let wire = RatchetState::serialize_output(&alice.encrypt(b"valid").unwrap());
        let mut tampered = wire.clone();
        // 帧头 7 字节 + 24 字节 nonce：AEAD 密文体从第 31 字节开始，必须改这一区域才能被认证拒绝
        let byte = tampered.get_mut(31 + 5).expect("ciphertext byte");
        *byte ^= 0x80;

        let recv_chain_before = *bob.chain_key_recv;
        let recv_counter_before = bob.recv_counter;
        assert!(bob.decrypt(&tampered).is_err());
        assert_eq!(*bob.chain_key_recv, recv_chain_before);
        assert_eq!(bob.recv_counter, recv_counter_before);
        assert_eq!(bob.decrypt(&wire).unwrap(), b"valid");
    }

    /// 一对已安装 v4 会话 KEM 的棘轮：bob 是 responder（持有 gen 0 私钥），
    /// 双方 `peer_dh_pk` 全零 → 不触发 DH 棘轮，本组测试只看 KEM 棘轮。
    fn kem_pair() -> (RatchetState, RatchetState) {
        let root = Zeroizing::new([0x71u8; 32]);
        let chain = Zeroizing::new([0x72u8; 32]);
        let (responder_seed, _responder_pk) = crate::crypto::pq_kem::pq_generate_keypair().unwrap();
        let mut alice = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new([0x73u8; 32]),
            [0x74u8; 32],
            [0u8; 32],
            RatchetRole::Initiator,
        )
        .unwrap();
        let mut bob = RatchetState::new_with_role(
            root,
            chain,
            Zeroizing::new([0x76u8; 32]),
            [0x77u8; 32],
            [0u8; 32],
            RatchetRole::Responder,
        )
        .unwrap();
        alice.initialize_pq(&[], &[]).unwrap();
        bob.initialize_pq(&responder_seed, &[]).unwrap();
        (alice, bob)
    }

    fn wire(state: &mut RatchetState, plain: &[u8]) -> Vec<u8> {
        let out = state.encrypt(plain).expect("encrypt");
        RatchetState::serialize_output(&out)
    }

    fn slot_public_key(state: &RatchetState, gen: u32) -> Vec<u8> {
        let slot = state
            .kem_dk
            .iter()
            .find(|slot| slot.gen == gen)
            .expect("要用的代次必须在保留窗口内");
        crate::crypto::pq_kem::pq_public_from_seed(&*slot.seed).unwrap()
    }

    /// 两代会话正常往返：每代一个新密钥对 + 一个新封装密文，双方 root_key 同步推进。
    #[test]
    fn kem_ratchet_two_generations_roundtrip() {
        let (mut alice, mut bob) = kem_pair();
        // bob 先把 gen 0 公钥通告给 alice
        let advert = wire(&mut bob, b"gen0-advert");
        assert_eq!(advert[0], RATCHET_FRAME_VERSION);
        assert_eq!(alice.kem_advertised_gen, None);
        assert_eq!(alice.decrypt(&advert).unwrap(), b"gen0-advert");
        assert_eq!(alice.kem_advertised_gen, Some(0));
        assert!(slot_public_key(&bob, 0).len() == crate::crypto::pq_kem::PQ_PK_LEN);

        // 第一代：alice 连发 PQ_INTERVAL 条，最后一条封装 gen 0
        for index in 0..PQ_INTERVAL {
            let payload = format!("pq-{index}");
            let out = alice.encrypt(payload.as_bytes()).unwrap();
            let last = index + 1 == PQ_INTERVAL;
            assert_eq!(out.kem_ct.is_some(), last, "只有第 {PQ_INTERVAL} 条封装");
            assert_eq!(out.kem_gen, 0);
            assert_eq!(
                bob.decrypt(&RatchetState::serialize_output(&out)).unwrap(),
                payload.as_bytes()
            );
        }
        assert_eq!(alice.root_key, bob.root_key, "KEM 混合后根密钥必须同步");
        // responder 首解后销毁 gen 0、生成 gen 1 并等下一帧通告
        assert!(
            bob.kem_dk.iter().all(|slot| slot.gen != 0),
            "gen 0 私钥必须已销毁"
        );
        assert!(bob.kem_destroyed.contains(&0));
        assert_eq!(bob.kem_gen, 1);
        assert_eq!(bob.kem_pending_advert.as_ref().map(|(gen, _)| *gen), Some(1));

        // 第二代：bob 通告 gen 1 公钥，alice 再推一代
        let advert = wire(&mut bob, b"gen1-advert");
        assert_eq!(alice.decrypt(&advert).unwrap(), b"gen1-advert");
        assert_eq!(alice.kem_advertised_gen, Some(1));
        for index in 0..PQ_INTERVAL {
            let payload = format!("pq2-{index}");
            let out = alice.encrypt(payload.as_bytes()).unwrap();
            let last = index + 1 == PQ_INTERVAL;
            assert_eq!(out.kem_ct.is_some(), last);
            assert_eq!(out.kem_gen, 1);
            assert_eq!(
                bob.decrypt(&RatchetState::serialize_output(&out)).unwrap(),
                payload.as_bytes()
            );
        }
        assert_eq!(alice.root_key, bob.root_key);
        assert_eq!(bob.kem_gen, 2);
        assert!(bob.kem_destroyed.contains(&1));
    }

    /// 2 代窗口：两个未用代同时在手时，后一代先到、前一代迟到仍可解。
    #[test]
    fn kem_window_keeps_two_generations_for_out_of_order_delivery() {
        let (_alice, mut bob) = kem_pair();
        // 把管线推到「两个未用代」（gen 0 与 gen 1 同时在手）
        bob.kem_gen = 1;
        bob.kem_create_generation().unwrap();
        assert_eq!(bob.kem_dk.len(), KEM_DK_WINDOW);
        let pk0 = slot_public_key(&bob, 0);
        let pk1 = slot_public_key(&bob, 1);
        let (ct1, ss1) = crate::crypto::pq_kem::pq_encapsulate(&pk1).unwrap();
        let (ct0, ss0) = crate::crypto::pq_kem::pq_encapsulate(&pk0).unwrap();

        // 后一代先到
        let got1 = bob.kem_decapsulate(1, &ct1).unwrap();
        assert_eq!(*got1, *ss1);
        // 前一代迟到一样能解（窗口容忍乱序）
        let got0 = bob.kem_decapsulate(0, &ct0).unwrap();
        assert_eq!(*got0, *ss0);

        // 再补两代：最早的未用代被淘汰，窗口不会无界长大
        bob.kem_gen = 5;
        bob.kem_create_generation().unwrap();
        bob.kem_create_generation().unwrap();
        assert_eq!(bob.kem_dk.len(), KEM_DK_WINDOW);
        assert!(bob.kem_dk.iter().all(|slot| slot.gen >= 5));
    }

    /// 首解即销毁：已解封的旧代私钥不可再次解封同一 ct；判据用 ss 相等性。
    #[test]
    fn kem_decapsulation_key_destroyed_after_first_use() {
        let (_alice, mut bob) = kem_pair();
        let pk0 = slot_public_key(&bob, 0);
        let seed_before = *bob.kem_dk[0].seed;
        let (ct, ss_encap) = crate::crypto::pq_kem::pq_encapsulate(&pk0).unwrap();
        // 用首解前的私钥自己解一遍：这是「正确 ss」的判据来源
        let ss_reference = crate::crypto::pq_kem::pq_decapsulate(&seed_before, &ct).unwrap();
        assert_eq!(*ss_reference, *ss_encap);

        let ss_first = bob.kem_decapsulate(0, &ct).unwrap();
        assert_eq!(*ss_first, *ss_reference, "首解必须解出正确 ss");
        assert!(
            bob.kem_dk.iter().all(|slot| slot.gen != 0),
            "首解后该代私钥必须从状态里消失"
        );
        // 同一代第二次解封：明确报错，不是悄悄解出一个错 ss 继续跑
        let err = bob.kem_decapsulate(0, &ct).expect_err("已销毁的代次必须拒绝");
        assert!(format!("{err}").contains("销毁"), "错误需点名已销毁: {err}");
        // ss 相等性判据：用已销毁（清零）的材料再解，得不到同一 ss
        let destroyed = Zeroizing::new([0u8; crate::crypto::pq_kem::PQ_DK_SEED_LEN]);
        let ss_destroyed = crate::crypto::pq_kem::pq_decapsulate(&*destroyed, &ct).unwrap();
        assert_ne!(
            *ss_destroyed, *ss_reference,
            "已销毁的私钥不得再解出正确 ss（ML-KEM 隐式拒绝，不会报错）"
        );
        // 序列化后的状态里也不再有这一代私钥
        let wrap = [0x5Au8; 32];
        let blob = bob.serialize_encrypted(&wrap).unwrap();
        let restored = RatchetState::deserialize_encrypted(&wrap, &blob).unwrap();
        assert!(restored.kem_dk.iter().all(|slot| slot.gen != 0));
        assert!(restored.kem_destroyed.contains(&0));
    }

    /// 泄露当前代私钥：旧的已销毁代的密文解不出正确 ss（前向保密判据）。
    #[test]
    fn leaked_current_generation_key_cannot_open_destroyed_generation() {
        let (_alice, mut bob) = kem_pair();
        let pk0 = slot_public_key(&bob, 0);
        let (ct0, ss0) = crate::crypto::pq_kem::pq_encapsulate(&pk0).unwrap();
        // bob 正常首解 gen 0 → 私钥销毁、gen 1 生成
        let _ = bob.kem_decapsulate(0, &ct0).unwrap();
        assert_eq!(bob.kem_gen, 1);

        // 「泄露当前代私钥」：攻击者拿到设备上现存的 gen 1 私钥
        let leaked_current = *bob
            .kem_dk
            .iter()
            .find(|slot| slot.gen == 1)
            .expect("gen 1 是当前代")
            .seed;
        let ss_leaked = crate::crypto::pq_kem::pq_decapsulate(&leaked_current, &ct0).unwrap();
        assert_ne!(
            *ss_leaked, *ss0,
            "当前代私钥不得解出已销毁代的正确 ss"
        );

        // 同一把泄露的当前代私钥对当前代密文仍然有效：说明判据是 ss 不同，而非解不动
        let pk1 = slot_public_key(&bob, 1);
        let (ct1, ss1) = crate::crypto::pq_kem::pq_encapsulate(&pk1).unwrap();
        let ss_leaked_current =
            crate::crypto::pq_kem::pq_decapsulate(&leaked_current, &ct1).unwrap();
        assert_eq!(*ss_leaked_current, *ss1);
    }

    /// 版本不符返回明确错误、要求重新握手、且不降级不迁就。
    #[test]
    fn old_frame_version_is_rejected_and_requires_rehandshake() {
        let (mut alice, mut bob) = kem_pair();
        let advert = wire(&mut bob, b"live");
        assert_eq!(alice.decrypt(&advert).unwrap(), b"live");
        let chain_before = *alice.chain_key_recv;
        let recv_before = alice.recv_counter;

        // 旧版 v1 帧：首字节是 flags（0x00..=0x03），后面直接跟密文
        let mut v1_frame = vec![0x03u8];
        v1_frame.extend_from_slice(&[0xAAu8; 64]);
        let err = alice.decrypt(&v1_frame).expect_err("v1 帧必须被拒绝");
        let text = format!("{err}");
        assert!(text.contains("版本不符"), "错误必须点名版本不符: {text}");
        assert!(text.contains("重新握手"), "错误必须要求重新握手: {text}");
        // 不降级、不动状态：合法帧仍能继续解
        assert_eq!(*alice.chain_key_recv, chain_before);
        assert_eq!(alice.recv_counter, recv_before);
        let next = wire(&mut bob, b"after");
        assert_eq!(alice.decrypt(&next).unwrap(), b"after");
    }

    /// 旧版本状态（未带 v4 版本前缀）必须被明确拒绝。
    #[test]
    fn old_state_version_is_rejected_and_requires_rehandshake() {
        let wrap = [0x6Bu8; 32];
        let mut legacy_plain = vec![0x03u8];
        legacy_plain.extend_from_slice(&[0u8; 400]);
        let legacy = sealed_box::seal(&wrap, &legacy_plain);
        let err = RatchetState::deserialize_encrypted(&wrap, &legacy)
            .err()
            .expect("旧版本状态必须被拒绝");
        let text = format!("{err}");
        assert!(text.contains("版本不符"), "错误必须点名版本不符: {text}");
        assert!(text.contains("重新握手"), "错误必须要求重新握手: {text}");
    }

    /// kem_gen 与 pq 消息计数互不影响：后者按消息涨，前者只在代次推进时变化。
    #[test]
    fn kem_gen_and_pq_message_counters_are_independent() {
        let (mut alice, mut bob) = kem_pair();
        let advert = wire(&mut bob, b"advert");
        alice.decrypt(&advert).unwrap();
        let gen_before = alice.kem_gen;

        for _ in 0..(PQ_INTERVAL - 1) {
            let out = alice.encrypt(b"warm").unwrap();
            assert!(out.kem_ct.is_none());
            assert!(alice.pq_send_counter > 0, "消息计数在涨");
            assert_eq!(alice.kem_gen, gen_before, "未封装时 KEM 代次不动");
            assert_eq!(bob.kem_gen, 0, "未收到封装密文时 responder 代次不动");
            bob.decrypt(&RatchetState::serialize_output(&out)).unwrap();
        }

        let advance = alice.encrypt(b"advance").unwrap();
        assert!(advance.kem_ct.is_some());
        assert_eq!(alice.pq_send_counter, 0, "封装后发送消息计数归零");
        assert_eq!(
            alice.kem_gen, gen_before,
            "initiator 的 kem_gen 由通告推进，不由消息计数推进"
        );
        bob.decrypt(&RatchetState::serialize_output(&advance)).unwrap();
        assert_eq!(bob.kem_gen, 1, "responder 每消费一代只推进一次 kem_gen");
        assert_eq!(bob.pq_recv_counter, 0);
    }

    /// KEM 状态经加密序列化往返后完全保留；未启用 KEM 的状态也照常往返。
    #[test]
    fn kem_state_survives_encrypted_roundtrip() {
        let (mut alice, mut bob) = kem_pair();
        let advert = wire(&mut bob, b"advert");
        alice.decrypt(&advert).unwrap();
        let wrap = [0x5Bu8; 32];

        let blob = bob.serialize_encrypted(&wrap).unwrap();
        let restored = RatchetState::deserialize_encrypted(&wrap, &blob).unwrap();
        assert_eq!(restored.role, RatchetRole::Responder);
        assert!(restored.kem_armed);
        assert_eq!(restored.kem_gen, bob.kem_gen);
        assert_eq!(restored.kem_dk.len(), bob.kem_dk.len());
        assert_eq!(restored.kem_pending_advert, bob.kem_pending_advert);

        let blob = alice.serialize_encrypted(&wrap).unwrap();
        let restored = RatchetState::deserialize_encrypted(&wrap, &blob).unwrap();
        assert_eq!(restored.role, RatchetRole::Initiator);
        assert!(restored.kem_dk.is_empty(), "initiator 不得持有解封装私钥");
        assert_eq!(restored.kem_advertised_gen, alice.kem_advertised_gen);
        assert_eq!(restored.kem_gen, alice.kem_gen);
    }
}


//! 内层 PqRoomKey 棘轮与交接负载：常量、线格式、按代次读写密钥与轮换。

use super::message::check_replay_counter;
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

/// 交接负载默认携带的历史 `pq_key` 代数（H2/L7）
///
/// 从 5 代降到 1 代（当前代 + 紧邻的上一代）。加入者因此解不开加入之前更早代次的流量：
/// 那些消息属于它不在场时的历史，一并交出去等于让每一位新成员都持有全量历史解密能力。
/// 留 1 代是为了让交接瞬间仍在途的延迟消息还能解。
///
/// 调大这个常量会放宽上一条限制；上限受 `ROOM_RATCHET_HISTORY`（本地保留代数）约束。
pub const HANDOFF_HISTORY_GENERATIONS: usize = 1;

/// 带绑定的交接负载线格式版本（v2：加 `group_id` 与 `epoch` 两段）
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub const PQ_HANDOFF_BOUND_VERSION: u8 = 2;

/// 旧版交接负载线格式版本（v1：无房间/代次绑定，历史最多 `ROOM_RATCHET_HISTORY` 代）
///
/// v1 只留读取路径（旧数据与诊断）：读得出来但装不上——没有绑定就证明不了「同一房间
/// 同一代次」，接受它等于把 H2 修掉的口子重新打开。
pub const PQ_HANDOFF_LEGACY_VERSION: u8 = PQ_HANDOFF_VERSION;

/// 被安装侧拒收的交接负载累计次数（旧格式、跨房间、跨代次）
///
/// 进程内累计，不随房间状态持久化。
static HANDOFF_REJECTS: AtomicU64 = AtomicU64::new(0);

/// 记一次拒收，并返回带上累计次数的错误
fn reject_handoff(reason: impl core::fmt::Display) -> PqcError {
    let total = HANDOFF_REJECTS
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    PqcError::Format(format!("{reason}（累计拒收 {total} 次）"))
}

/// 交接负载的绑定目标：MLS 群标识 + 房间状态代次（H2/L7）
///
/// `group_id` 是本状态 MLS 群标识的 32 字节摘要：durable 房间每次轮换都新建一个 MLS 群
/// （`rotate_inheriting` 用随机 nonce 当 group id），一个群标识只属于一个房间的一代，
/// 「群标识不符」同时挡住跨房间与跨代次两种错投；`epoch` 是调用方给的代次（durable 的
/// `Epoch.n`），把同一群内的新旧倒挂也挡住。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandoffBinding {
    /// MLS 群标识的 32 字节摘要
    pub group_id: [u8; 32],
    /// 房间状态代次（durable 的 `Epoch.n`）
    pub epoch: u64,
}

/// 房间层密钥交接负载（H1；H2/L7 加房间与代次绑定）
///
/// 创建者把 `PqRoomKey` 交给新成员时，必须同时交出内层棘轮状态。
/// 只给密钥会让加入者的 `pq_gen`/计数器从 0 开始，与创建者已推进的代次错位，
/// 之后创建者发出的消息加入者永远解不开（反向也永远对不上）。
///
/// 传输与签名：这份负载不单独经 MLS 应用消息传输——durable 把整份 MLS 状态快照
/// （`serialize_encrypted`）装进 `Update` 包加密下发，控制帧只带 `gen` + `key`（设计 §4.3），
/// `encode`/`decode` 的线格式目前只有测试在走。若改为经 MLS 应用消息传输，可以不另加签名：
/// MLS 外层已经认证发送者（`decrypt_inner_payload` 的 `sender_key` 取自 MLS 的 `Sender`，
/// 消息本身由 MLS 认证加密），身份不必在这里再签一遍。
/// 但绑定校验仍然只在安装侧做：发送者可信不等于这份负载属于本房间本代次。
#[derive(Clone)]
pub struct PqRoomKeyHandoff {
    /// 绑定目标；`None` 只可能来自旧版 v1 负载（无绑定，安装侧拒收）
    pub binding: Option<HandoffBinding>,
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

/// MLS 群标识的 32 字节摘要：交接绑定里「房间 + 群实例」那一段
fn group_id_digest(group_id: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(b"nyarl/pq-handoff/group-v2");
    hasher.update(group_id);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn handoff_field<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], PqcError> {
    data.get(offset..offset + N)
        .ok_or_else(|| PqcError::Format("交接负载截断".into()))?
        .try_into()
        .map_err(|_e| PqcError::Format("交接负载字段长度不符".into()))
}

impl PqRoomKeyHandoff {
    /// 交接负载被安装侧拒收的累计次数（旧格式、跨房间、跨代次）
    #[cfg(test)]
    #[must_use]
    pub(crate) fn reject_count() -> u64 {
        HANDOFF_REJECTS.load(Ordering::Relaxed)
    }

    /// 序列化（v2 带绑定）：
    /// [ver:1][group_id:32][epoch:8][gen:4][pq_gen:2][counter:4][hist_len:1][hist(gen:2,key:32)*]
    /// [recv_len:2][recv(key:32,counter:4)*][key:32]
    ///
    /// 历史只带最近 [`HANDOFF_HISTORY_GENERATIONS`] 代（H2/L7）。
    /// `binding` 为 `None` 时按旧版 v1 回写（去掉 `group_id`/`epoch` 段，历史最多
    /// `ROOM_RATCHET_HISTORY` 代），只用于旧格式的诊断与测试。
    #[must_use]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn encode(&self) -> Vec<u8> {
        let history_limit = if self.binding.is_some() {
            HANDOFF_HISTORY_GENERATIONS
        } else {
            ROOM_RATCHET_HISTORY
        };
        let skip = self.pq_key_history.len().saturating_sub(history_limit);
        let history: Vec<&(u16, [u8; 32])> = self.pq_key_history.iter().skip(skip).collect();
        let recv: Vec<&([u8; 32], u32)> = self
            .recv_counters
            .iter()
            .take(PQ_HANDOFF_MAX_RECV_COUNTERS)
            .collect();
        let mut out = Vec::with_capacity(64 + history.len() * 34 + 2 + recv.len() * 36 + 32);
        match self.binding {
            Some(binding) => {
                out.push(PQ_HANDOFF_BOUND_VERSION);
                out.extend_from_slice(&binding.group_id);
                out.extend_from_slice(&binding.epoch.to_le_bytes());
            }
            None => out.push(PQ_HANDOFF_LEGACY_VERSION),
        }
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
    /// v2 按 [`HANDOFF_HISTORY_GENERATIONS`] 限历史条数；v1（旧格式）没有绑定段，历史按
    /// `ROOM_RATCHET_HISTORY` 读，读出来的 `binding` 是 `None`，安装侧会拒收。
    ///
    /// # Errors
    ///
    /// 版本不符、长度不符、历史条数超限或历史代次不早于当前代次时返回错误。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn decode(data: &[u8]) -> Result<Self, PqcError> {
        let version = *data
            .first()
            .ok_or_else(|| PqcError::Format("交接负载为空".into()))?;
        let (binding, header_len, history_limit) = match version {
            PQ_HANDOFF_BOUND_VERSION => (
                Some(HandoffBinding {
                    group_id: handoff_field::<32>(data, 1)?,
                    epoch: u64::from_le_bytes(handoff_field::<8>(data, 33)?),
                }),
                41,
                HANDOFF_HISTORY_GENERATIONS,
            ),
            PQ_HANDOFF_LEGACY_VERSION => (None, 1, ROOM_RATCHET_HISTORY),
            other => {
                return Err(PqcError::Format(format!(
                    "交接负载版本 {other} 不受支持（只认 {PQ_HANDOFF_LEGACY_VERSION} 与 {PQ_HANDOFF_BOUND_VERSION}）"
                )))
            }
        };
        let generation = u32::from_le_bytes(handoff_field::<4>(data, header_len)?);
        let pq_gen = u16::from_le_bytes(handoff_field::<2>(data, header_len + 4)?);
        let encrypt_counter = u32::from_le_bytes(handoff_field::<4>(data, header_len + 6)?);
        let mut offset = header_len + 10;
        let hist_len = usize::from(
            *data
                .get(offset)
                .ok_or_else(|| PqcError::Format("交接负载截断".into()))?,
        );
        if hist_len > history_limit {
            return Err(PqcError::Format(format!(
                "交接负载历史条数 {hist_len} 超过上限 {history_limit}"
            )));
        }
        offset += 1;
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
            binding,
            generation,
            pq_gen,
            encrypt_counter,
            pq_key_history,
            recv_counters,
            key,
        })
    }
}

impl MlsGroupState {
    /// 构造内层载荷：`[counter:4][pq_gen:2][sealed_box(msg_key, payload)]`
    ///
    /// `encrypt_message` 与 `seal_board_message` 共用这一份构造，避免两套格式漂移。
    /// 没有房间层密钥时失败，不得降级为明文（H3）。
    pub(super) fn encrypt_inner_payload(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PqcError> {
        use openmls::prelude::tls_codec::Serialize as _;
        let group = get_group(&mut self.group)?;
        let epoch_id = group
            .epoch()
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("epoch 序列化失败: {e:?}")))?;

        let Some(ref mut pqk) = self.pq_room_key else {
            // H3: 没有房间层密钥时必须失败，不得降级为明文
            return Err(PqcError::Crypto(
                "房间未安装 PqRoomKey，拒绝以明文发送（fail-closed）".into(),
            ));
        };
        let counter = self.encrypt_counter;
        self.encrypt_counter = self
            .encrypt_counter
            .checked_add(1)
            .ok_or_else(|| PqcError::Crypto("room send counter exhausted".into()))?;

        // 方案B: 每 ROOM_RATCHET_INTERVAL 条消息自推 pq_key
        if counter > 0 && counter.is_multiple_of(ROOM_RATCHET_INTERVAL) {
            let next_gen = self
                .pq_gen
                .checked_add(1)
                .ok_or_else(|| PqcError::Crypto("room key generation exhausted".into()))?;
            let old_pqk = std::mem::take(&mut **pqk);
            let old_gen = self.pq_gen;
            self.pq_gen = next_gen;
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

        Ok(outer_plain)
    }

    /// 加密应用消息（双层：消息级密钥内层 + MLS 外层）
    /// MLS application plaintext 格式:
    /// [counter:4][pq_gen:2][sealed_box(msg_key, payload)]
    /// `sealed_box` 自带 nonce；header 仅放在外层，不再重复塞入密文内部。
    #[cfg(test)]
    pub(crate) fn encrypt_message(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PqcError> {
        use openmls::prelude::tls_codec::Serialize as _;
        let inner = self.encrypt_inner_payload(plaintext)?;

        // 外层: MLS 加密
        let group = get_group(&mut self.group)?;
        let msg = group
            .create_message(&self.backend, &self.signer, &inner)
            .map_err(|e| PqcError::Crypto(format!("消息加密失败: {e:?}")))?;
        msg.tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("消息序列化失败: {e:?}")))
    }

    /// 解密应用消息（外层 MLS 解密 + 内层 `PqRoomKey` 解密）
    ///
    /// 只在测试里存在：生产接收走 `open_board_message` → `BoardPlain`，明文留在
    /// `Zeroizing` 里交给上层，不从加解密层回吐 `Vec<u8>`。这里保留是为了让测试
    /// 直接观察 counter、pq_gen、棘轮追赶与提交确认这些生产逻辑的实际结果。
    #[cfg(test)]
    pub fn decrypt_message(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, PqcError> {
        match self.receive_payload(ciphertext)? {
            RoomPayload::Text { bytes } => Ok(bytes),
            RoomPayload::Commit => Ok(b"_COMMIT_ACK_".to_vec()),
            RoomPayload::LeaveRequest => Err(PqcError::Crypto("收到成员退群请求".into())),
        }
    }

    /// 解内层载荷：`[counter:4][pq_gen:2][sealed_box(msg_key, payload)]`
    ///
    /// 棘轮与接收计数器只在认证成功后提交，失败不改本地状态。
    pub(super) fn decrypt_inner_payload(
        &mut self,
        plaintext: &[u8],
        sender_key: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, PqcError> {
        let Some(ref mut pqk) = self.pq_room_key else {
            // H3: 没有房间层密钥时必须失败，不得把 MLS 明文当成用户消息交付
            return Err(PqcError::Crypto(
                "房间未安装 PqRoomKey，拒绝解密（fail-closed）".into(),
            ));
        };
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
        let sender_key = sender_key
            .ok_or_else(|| PqcError::Crypto("MLS application message sender is missing".into()))?;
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

        // H2: pq_gen 由发送方在密文头自称，本地按「当前代 + 保留窗口」设上界：窗口外的
        // 跳跃会让接收方为一条尚未认证的消息派发任意多代密钥，直接拒绝并计数。
        // H12a: 窗口内允许逐代追赶。原实现只认「当前代」或「当前代+1」，发送方每
        // ROOM_RATCHET_INTERVAL 条消息就自推进一代，接收方错过两次以上轮换后每条新消息
        // 都被判越界且没有补救路径，等于永久失联。
        // 落后于当前的代次不是越界：它只能用保留的历史密钥解，且不推进本地状态。
        let max_forward_gen = candidate_pq_gen.saturating_add(PQ_GEN_CATCHUP_LIMIT);
        if msg_pq_gen > max_forward_gen {
            self.pq_gen_rejects = self.pq_gen_rejects.saturating_add(1);
            return Err(PqcError::Crypto(format!(
                "pq_gen {msg_pq_gen} 越界（本地 {candidate_pq_gen}，最多接到 {max_forward_gen}），已拒绝并计数 {}",
                self.pq_gen_rejects
            )));
        }
        // 方案B/H12a: 逐代追赶，被跨过的代次照常进历史，追赶后仍能解乱序到达的旧代消息。
        while candidate_pq_gen < msg_pq_gen {
            let old_pqk = std::mem::take(&mut *candidate_pqk);
            let old_gen = candidate_pq_gen;
            candidate_pq_gen = old_gen
                .checked_add(1)
                .ok_or_else(|| PqcError::Crypto("pq_gen 溢出".into()))?;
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
        } else {
            // 落后于当前的代次：只能用保留的历史密钥解
            match candidate_history.iter().find(|(g, _)| *g == msg_pq_gen) {
                Some((_, k)) => Zeroizing::new(**k),
                None => {
                    return Err(PqcError::Crypto(format!(
                        "pq_gen {} 已不在历史中",
                        msg_pq_gen
                    )))
                }
            }
        };

        use openmls::prelude::tls_codec::Serialize as _;
        let epoch_id = {
            let group = get_group(&mut self.group)?;
            group
                .epoch()
                .tls_serialize_detached()
                .map_err(|e| PqcError::Crypto(format!("epoch 序列化失败: {e:?}")))?
        };

        let msg_key = kdf::derive_room_message_key(&*dec_key, &epoch_id, msg_counter)?;

        let payload = sealed_box::open(&msg_key, inner_ct)
            .map_err(|e| PqcError::Crypto(format!("消息密钥解密失败: {e:?}")))?;

        **pqk = *candidate_pqk;
        self.pq_gen = candidate_pq_gen;
        self.pq_key_history = candidate_history;
        self.recv_counters.insert(sender_key, msg_counter);

        Ok(payload)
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
    #[cfg(test)]
    #[must_use]
    pub(crate) fn retired_pq_room_keys(&self) -> Vec<(u32, [u8; 32])> {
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

    /// 本状态的交接绑定目标：MLS 群标识摘要 + 代次（H2/L7）
    ///
    /// # Errors
    ///
    /// 尚未加入群组时返回错误：没有群就没有可绑定的标识。
    pub fn handoff_binding(&self, epoch: u64) -> Result<HandoffBinding, PqcError> {
        let group = self
            .group
            .as_ref()
            .ok_or_else(|| PqcError::Crypto("尚未加入群组，算不出交接绑定".into()))?;
        Ok(HandoffBinding {
            group_id: group_id_digest(group.group_id().as_slice()),
            epoch,
        })
    }

    /// 构建房间密钥交接负载（创建者调用，H1；H2/L7 绑定到 `epoch` 这一代的本房间）
    ///
    /// # Errors
    ///
    /// 本地尚未安装 `PqRoomKey`，或尚未加入群组时返回错误。
    pub fn pq_room_key_handoff(&self, epoch: u64) -> Result<PqRoomKeyHandoff, PqcError> {
        let key = self
            .pq_room_key
            .as_ref()
            .ok_or_else(|| PqcError::Crypto("房间尚未安装 PqRoomKey，无法交接给新成员".into()))?;
        Ok(PqRoomKeyHandoff {
            binding: Some(self.handoff_binding(epoch)?),
            generation: self.pq_room_key_gen,
            pq_gen: self.pq_gen,
            encrypt_counter: self.encrypt_counter,
            pq_key_history: self
                .pq_key_history
                .iter()
                .skip(
                    self.pq_key_history
                        .len()
                        .saturating_sub(HANDOFF_HISTORY_GENERATIONS),
                )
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

    /// 交接负载的绑定是否指向本状态这一代：不符就拒收并计数（H2/L7）
    ///
    /// 旧格式（`binding` 为 `None`）一律拒收：没有绑定就无法证明同房间同代次。
    ///
    /// # Errors
    ///
    /// 旧格式、群标识不符、代次不符或尚未加入群组时返回错误。
    fn check_handoff_binding(
        &self,
        handoff: &PqRoomKeyHandoff,
        epoch: u64,
    ) -> Result<(), PqcError> {
        let Some(bound) = handoff.binding else {
            return Err(reject_handoff(format!(
                "交接负载是旧版 v{PQ_HANDOFF_LEGACY_VERSION}（无房间/代次绑定），拒绝安装"
            )));
        };
        let expect = self.handoff_binding(epoch)?;
        if bound.group_id != expect.group_id {
            return Err(reject_handoff("交接负载的群标识不属于本房间，拒绝安装"));
        }
        if bound.epoch != expect.epoch {
            return Err(reject_handoff(format!(
                "交接负载代次 {} 不是本状态代次 {}，拒绝安装",
                bound.epoch, expect.epoch
            )));
        }
        Ok(())
    }

    /// 交接负载的内部一致性校验：历史条数与代次关系
    ///
    /// # Errors
    ///
    /// 历史条数超过 [`HANDOFF_HISTORY_GENERATIONS`] 或历史代次不早于当前代次时返回错误。
    fn validate_pq_room_key_handoff(handoff: &PqRoomKeyHandoff) -> Result<(), PqcError> {
        if handoff.pq_key_history.len() > HANDOFF_HISTORY_GENERATIONS {
            return Err(PqcError::Format(format!(
                "交接历史 {} 条超过上限 {HANDOFF_HISTORY_GENERATIONS}",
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
        Ok(())
    }

    /// 安装交接来的房间密钥与其内层棘轮状态（加入者调用，H1）
    ///
    /// 与 `install_initial_pq_room_key` 的区别：代次、发送计数器、历史密钥与
    /// 接收计数器全部同步安装，加入者从创建者的当前位置继续，而不是从 0 重来。
    ///
    /// `epoch` 是本代的代次（durable 的 `Epoch.n`），必须与负载绑定的代次一致。
    ///
    /// # Errors
    ///
    /// 绑定不符（旧格式、跨房间、跨代次）、历史条数超限或历史代次越界时返回错误；
    /// 绑定拒收计入 `PqRoomKeyHandoff::reject_count`。
    pub fn install_pq_room_key_handoff(
        &mut self,
        handoff: &PqRoomKeyHandoff,
        epoch: u64,
    ) -> Result<(), PqcError> {
        self.check_handoff_binding(handoff, epoch)?;
        Self::validate_pq_room_key_handoff(handoff)?;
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

    /// 采用交接来的房间密钥：代次严格单调 + 同代次幂等（设计 §5）
    ///
    /// - `generation` 小于本地：拒绝（回滚/重放）；
    /// - 等于本地：本地有密钥时必须同钥，同钥直接返回（重复投递不改本地状态），异钥拒绝；
    /// - 大于本地：把当前密钥退役进 `pq_room_key_prev` 后再整体安装交接状态。
    ///
    /// 所有校验都在写入之前完成，失败不改本地状态。
    ///
    /// # Errors
    ///
    /// 代次回滚、同代次异钥、历史条数或历史代次越界时返回错误。
    pub fn adopt_pq_room_key_handoff(
        &mut self,
        handoff: &PqRoomKeyHandoff,
        epoch: u64,
    ) -> Result<(), PqcError> {
        self.check_handoff_binding(handoff, epoch)?;
        if handoff.generation < self.pq_room_key_gen {
            return Err(PqcError::Crypto(format!(
                "房间密钥代次回滚：交接 {} 早于本地 {}",
                handoff.generation, self.pq_room_key_gen
            )));
        }
        if handoff.generation == self.pq_room_key_gen {
            if let Some(current) = self.pq_room_key.as_ref() {
                if **current == handoff.key {
                    return Ok(());
                }
                return Err(PqcError::Crypto(format!(
                    "房间密钥代次 {} 未推进且密钥不同，拒绝覆盖",
                    handoff.generation
                )));
            }
        }
        Self::validate_pq_room_key_handoff(handoff)?;
        self.retire_current_pq_room_key();
        self.install_pq_room_key_handoff(handoff, epoch)
    }

    /// 把上一代的交接负载带进本代（轮换继承，设计 §3.1）
    ///
    /// 轮换会新建 MLS 群，群标识随之改变，所以这里不能按群标识校验；能校验的是
    /// 「负载绑在紧邻的上一代」：`epoch - 1`。校验通过后把群标识改绑到本状态自己的群，
    /// 再按 [`Self::install_pq_room_key_handoff`] 安装。
    ///
    /// # Errors
    ///
    /// 旧格式（无绑定）、代次不是本代的上代、或安装校验失败时返回错误。
    pub fn inherit_pq_room_key_handoff(
        &mut self,
        handoff: &PqRoomKeyHandoff,
        epoch: u64,
    ) -> Result<(), PqcError> {
        let Some(bound) = handoff.binding else {
            return Err(reject_handoff(format!(
                "交接负载是旧版 v{PQ_HANDOFF_LEGACY_VERSION}（无房间/代次绑定），拒绝继承"
            )));
        };
        let previous = epoch
            .checked_sub(1)
            .ok_or_else(|| reject_handoff(format!("代次 {epoch} 没有上一代，无法继承交接负载")))?;
        if bound.epoch != previous {
            return Err(reject_handoff(format!(
                "交接负载代次 {} 不是本代 {epoch} 的上一代，拒绝继承",
                bound.epoch
            )));
        }
        let mut carried = handoff.clone();
        carried.binding = Some(self.handoff_binding(epoch)?);
        self.install_pq_room_key_handoff(&carried, epoch)
    }

    /// 被拒绝的越界 pq_gen 次数（H2）
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn pq_gen_reject_count(&self) -> u64 {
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
}

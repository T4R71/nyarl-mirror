//! 内层 PqRoomKey 棘轮与交接负载：常量、线格式、按代次读写密钥与轮换。

use super::message::check_replay_counter;
use super::*;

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

impl MlsGroupState {
    /// 构造内层载荷：`[counter:4][pq_gen:2][sealed_box(msg_key, payload)]`
    ///
    /// `encrypt_message` 与 `seal_board_message` 共用这一份构造，避免两套格式漂移。
    /// 没有房间层密钥时失败，不得降级为明文（H3）。
    pub(super) fn encrypt_inner_payload(
        &mut self,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, PqcError> {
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
    pub fn encrypt_message(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PqcError> {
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
    fn validate_pq_room_key_handoff(handoff: &PqRoomKeyHandoff) -> Result<(), PqcError> {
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
        Ok(())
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
    ) -> Result<(), PqcError> {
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
        self.install_pq_room_key_handoff(handoff)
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

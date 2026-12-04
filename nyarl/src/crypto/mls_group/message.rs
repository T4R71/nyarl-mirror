//! MLS 应用消息收发（生产唯一路径）、重放守卫与离线投递配置。

use super::*;

pub(super) fn replay_sender_key(sender: &Sender, epoch: GroupEpoch) -> Result<[u8; 32], PqcError> {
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

pub(super) fn check_replay_counter(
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
    pub(crate) fn is_active_member(&self) -> bool {
        self.group.as_ref().is_some_and(MlsGroup::is_active)
    }

    /// Durable queues are ordered. A member returning after expiry may have skipped many sends.
    pub(crate) fn configure_offline_delivery(&mut self) -> Result<(), PqcError> {
        // M4 乱序容忍：每个发送者最多保留多少条「被跳过的过去密钥」。0 表示任何重排都直接
        // 判 TooDistantInThePast，离线队列乱序补投的消息永远解不开；64 与内层棘轮每
        // ROOM_RATCHET_INTERVAL（10）条自推进一代同量级，够覆盖一轮离线积压，且内存上限固定。
        const OUT_OF_ORDER_TOLERANCE: u32 = 64;
        // L5 最大前进距离：单条消息最多允许跳过多少代。原值 65_536 让恶意成员用一条消息
        // 就逼接收方为未认证消息派发 65536 个密钥（CPU/内存放大）；1024 仍远大于真实离线
        // 缺口，又把单条消息的派发上限压到千级。
        const MAX_FORWARD_DISTANCE: u32 = 1_024;
        let config = MlsGroupJoinConfig::builder()
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                OUT_OF_ORDER_TOLERANCE,
                MAX_FORWARD_DISTANCE,
            ))
            .build();
        get_group(&mut self.group)?
            .set_configuration(self.backend.storage(), &config)
            .map_err(|e| PqcError::Crypto(format!("MLS receive configuration: {e:?}")))
    }

    pub(crate) fn encrypt_board_text(&mut self, text: &[u8]) -> Result<Vec<u8>, PqcError> {
        let group = get_group(&mut self.group)?;
        let msg = group
            .create_message(&self.backend, &self.signer, text)
            .map_err(|e| PqcError::Crypto(format!("MLS application: {e:?}")))?;
        msg.tls_serialize_detached()
            .map_err(|e| PqcError::Format(format!("MLS serialization: {e:?}")))
    }

    /// 只接受旧格式载荷（wiring 测试用）：Sealed 载荷不当作旧格式交付
    #[cfg(test)]
    pub(crate) fn receive_board_text(
        &mut self,
        ciphertext: &[u8],
        expected_author: &str,
    ) -> Result<Zeroizing<Vec<u8>>, PqcError> {
        match self.open_board_message(ciphertext, expected_author)? {
            BoardPlain::Legacy(bytes) => Ok(bytes),
            BoardPlain::Sealed(_) => Err(PqcError::Format("内层帧尚未接线".into())),
        }
    }

    /// 发送一条群聊消息：内层帧 + MLS 外层
    ///
    /// 有房间密钥时按帧布局加内层；没有房间密钥时只放行调用方声明的控制帧
    /// （迁移与自愈必须先于房间密钥可用，设计 §10 决策 2）。
    pub(crate) fn seal_board_message(
        &mut self,
        plaintext: &[u8],
        kind: BoardKind,
    ) -> Result<Vec<u8>, PqcError> {
        if self.has_pq_room_key() {
            let body = self.encrypt_inner_payload(plaintext)?;
            let mut frame = Vec::with_capacity(7 + body.len());
            frame.extend_from_slice(&BOARD_FRAME_MAGIC);
            frame.push(BOARD_FRAME_VERSION);
            frame.extend_from_slice(&body);
            return self.encrypt_board_text(&frame);
        }
        if kind == BoardKind::Control {
            return self.encrypt_board_text(plaintext);
        }
        // H3: 没有房间层密钥时用户内容必须失败，不得降级为明文
        Err(PqcError::Crypto(
            "房间未安装 PqRoomKey，拒绝以明文发送（fail-closed）".into(),
        ))
    }

    /// 打开一条群聊消息：MLS 外层 staged 解密 + 帧版本判别 + 内层解密
    ///
    /// 旧格式（无内层帧）照读为 `BoardPlain::Legacy`；版本号大于本机支持时直接报错，
    /// 不回退明文（设计 §2.3）。
    pub(crate) fn open_board_message(
        &mut self,
        ciphertext: &[u8],
        expected_author: &str,
    ) -> Result<BoardPlain, PqcError> {
        let (plaintext, sender_key) =
            self.receive_board_application(ciphertext, expected_author)?;
        let frame = plaintext.as_slice();
        if frame.len() >= 7 && frame.starts_with(&BOARD_FRAME_MAGIC) {
            let version = frame[6];
            if version != BOARD_FRAME_VERSION {
                return Err(PqcError::Format(format!(
                    "消息版本过新：内层帧版本 {version}，本机支持 {BOARD_FRAME_VERSION}"
                )));
            }
            if frame.len() < BOARD_FRAME_MIN_LEN {
                return Err(PqcError::Crypto(format!(
                    "内层密文太短（需>={BOARD_FRAME_MIN_LEN}字节）"
                )));
            }
            let bytes = self.decrypt_inner_payload(&frame[7..], Some(sender_key))?;
            return Ok(BoardPlain::Sealed(Zeroizing::new(bytes)));
        }
        Ok(BoardPlain::Legacy(plaintext))
    }

    /// MLS 外层 staged 解密 + 发送者绑定，并给出重放保护用的发送者键。
    fn receive_board_application(
        &mut self,
        ciphertext: &[u8],
        expected_author: &str,
    ) -> Result<(Zeroizing<Vec<u8>>, [u8; 32]), PqcError> {
        let message = MlsMessageIn::tls_deserialize_exact(ciphertext)
            .map_err(|_| PqcError::Format("invalid MLS message".into()))?
            .try_into_protocol_message()
            .map_err(|_| PqcError::Format("expected MLS content".into()))?;
        let current = self
            .group
            .as_ref()
            .ok_or_else(|| PqcError::Crypto("尚未入群".into()))?;
        if message.wire_format() != WireFormat::PrivateMessage
            || message.content_type() != ContentType::Application
            || message.epoch() != current.epoch()
            || message.group_id() != current.group_id()
        {
            return Err(PqcError::Format(
                "需要当前群和代次的 MLS 私有应用消息".into(),
            ));
        }
        // OpenMLS consumes a sender generation during decryption. Stage only its
        // storage and group so a mismatched second identity cannot consume it.
        let candidate = OpenMlsRustCrypto::default();
        {
            let storage = self
                .backend
                .storage()
                .values
                .read()
                .map_err(|_| PqcError::Crypto("MLS storage lock poisoned".into()))?;
            candidate
                .storage()
                .values
                .write()
                .map_err(|_| PqcError::Crypto("MLS storage lock poisoned".into()))?
                .clone_from(&storage);
        }
        let mut group = MlsGroup::load(candidate.storage(), current.group_id())
            .map_err(|e| PqcError::Crypto(format!("MLS load: {e:?}")))?
            .ok_or_else(|| PqcError::Crypto("缺少群状态".into()))?;
        let processed = catch_unwind(AssertUnwindSafe(|| {
            group.process_message(&candidate, message)
        }))
        .map_err(|_| PqcError::Crypto("MLS 密文解密失败".into()))?
        .map_err(|e| PqcError::Crypto(format!("MLS application: {e:?}")))?;
        let sender_key = replay_sender_key(processed.sender(), processed.epoch())?;
        let same_author = processed.credential().serialized_content() == expected_author.as_bytes();
        let ProcessedMessageContent::ApplicationMessage(msg) = processed.into_content() else {
            return Err(PqcError::Format("expected MLS application data".into()));
        };
        let bytes = Zeroizing::new(msg.into_bytes());
        if !same_author {
            return Err(PqcError::Crypto("两份签名的发送者不一致".into()));
        }
        self.group = Some(group);
        self.backend = candidate;
        Ok((bytes, sender_key))
    }

    pub(crate) fn receive_payload(&mut self, ciphertext: &[u8]) -> Result<RoomPayload, PqcError> {
        let group = get_group(&mut self.group)?;
        // 外层: MLS 解密
        let mls_msg = MlsMessageIn::tls_deserialize_exact(ciphertext)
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
        // 凭据必须是合法 UTF-8，无效凭据一律拒绝
        if std::str::from_utf8(processed.credential().serialized_content()).is_err() {
            return Err(PqcError::Crypto("invalid MLS credential".into()));
        }
        let sender = processed.sender().clone();
        let plaintext = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app_msg) => app_msg.into_bytes(),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // 收到的是其他成员发起的提交，必须合并这个暂存提交本身。
                // 旧实现调用 merge_pending_commit，在 Operational 状态下是空操作，
                // 会让本地 epoch 与房间其余成员分叉，成员变更永远不落地。
                // Leaf zero is the founding owner. This protocol permits no ownership transfer.
                if sender != Sender::Member(LeafNodeIndex::new(0))
                    || staged
                        .remove_proposals()
                        .any(|p| p.remove_proposal().removed() == LeafNodeIndex::new(0))
                {
                    return Err(PqcError::Crypto(
                        "unauthorized room membership commit".into(),
                    ));
                }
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
                return Ok(RoomPayload::Commit);
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                if let (Sender::Member(index), Proposal::Remove(remove)) =
                    (&sender, proposal.proposal())
                {
                    if *index == remove.removed() && index.u32() != 0 {
                        return Ok(RoomPayload::LeaveRequest);
                    }
                }
                return Err(PqcError::Crypto("unsupported room proposal".into()));
            }
            _ => return Err(PqcError::Crypto("unsupported MLS content".into())),
        };

        // 内层: 消息级密钥解密 + 内层棘轮追赶
        //
        // 应用消息的生产接收路径是 `open_board_message`（`BoardPlain`）；这条分支只
        // 服务测试用的 `decrypt_message`，所以只在测试构建里存在。生产构建立即拒绝，
        // 也不推进内层棘轮与接收计数器。
        #[cfg(test)]
        {
            let payload = self.decrypt_inner_payload(&plaintext, sender_key)?;
            return Ok(RoomPayload::Text { bytes: payload });
        }
        #[cfg(not(test))]
        {
            let _ = (plaintext, sender_key);
            return Err(PqcError::Format(
                "应用消息不走成员变更路径，接收请走 open_board_message".into(),
            ));
        }
    }
}

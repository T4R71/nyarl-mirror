//! 本地快照的字节契约：serialize_encrypted 写与 deserialize_encrypted 读（含全部旧版本兼容）。

use super::*;

impl MlsGroupState {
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
        let mut buf = Zeroizing::new(Vec::new());

        // 1. group_id
        let group_id = self.group.as_ref().map(|g| g.group_id().to_vec());
        let has_group = u32::from(group_id.is_some());
        let has_pq = u32::from(self.pq_room_key.is_some());

        // 2. TLS 序列化 signer
        let signer_bytes = Zeroizing::new(
            self.signer
                .tls_serialize_detached()
                .map_err(|e| PqcError::Crypto(format!("signer TLS: {e:?}")))?,
        );

        // 3. TLS 序列化 key_package
        let kp_bytes = self
            .key_package
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("KP TLS: {e:?}")))?;

        // 4. 导出 MemoryStorage 的 values HashMap
        let storage_json = {
            let values = self
                .backend
                .storage()
                .values
                .read()
                .map_err(|_| PqcError::Crypto("MLS storage lock poisoned".into()))?;
            let entries: Vec<_> = values.iter().collect();
            Zeroizing::new(
                serde_json::to_vec(&entries)
                    .map_err(|e| PqcError::Format(format!("storage json: {e}")))?,
            )
        };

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
        let plain = Zeroizing::new(sealed_box::open(enc_key, data)?);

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

}

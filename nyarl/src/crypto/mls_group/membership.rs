//! 成员增删、Welcome、凭据定位与 KeyPackage 批处理。

use super::*;

/// 成员变更提交的三段输出：commit 帧、Welcome 帧、提交后的树。
pub(crate) type CommitOutput = (Vec<u8>, Vec<u8>, Vec<u8>);

impl MlsGroupState {
    #[cfg(test)]
    pub(crate) fn produce_welcome(
        &mut self,
        joiner_key_package: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), PqcError> {
        let (_, welcome, tree) = self.add_member_commit(joiner_key_package)?;
        Ok((welcome, tree))
    }

    pub(crate) fn add_member_commit(
        &mut self,
        joiner_key_package: &[u8],
    ) -> Result<CommitOutput, PqcError> {
        self.add_board_packages(&[joiner_key_package])
    }

    pub(crate) fn add_board_packages<T: AsRef<[u8]>>(
        &mut self,
        packages: &[T],
    ) -> Result<CommitOutput, PqcError> {
        if !self.is_creator {
            return Err(PqcError::Crypto("only the owner may add members".into()));
        }
        let group = get_group(&mut self.group)?;
        let mut verified = Vec::with_capacity(packages.len());
        for package in packages {
            let kp = KeyPackageIn::tls_deserialize_exact(package.as_ref())
                .map_err(|e| PqcError::Format(format!("KeyPackage 反序列化失败: {e:?}")))?;
            verified.push(
                kp.validate(self.backend.crypto(), ProtocolVersion::Mls10)
                    .map_err(|e| PqcError::Format(format!("KeyPackage 验证失败: {e:?}")))?,
            );
        }
        // L8: 一个凭据只允许对应一个叶子。恶意成员提交与现有成员同凭据的 KeyPackage，
        // 会让 leaf_index_for_peer 命中多个叶子（群主既不能定向移除，也不会被当成错误），
        // 还能让群主把房间密钥交给冒充者。这里按「先出现者保留」判定：与既有成员或批内
        // 前一个包重复的那个包，整批拒绝；不静默丢弃，否则调用方会以为人已经加进去了。
        let mut taken: HashSet<Vec<u8>> = group
            .members()
            .map(|member| member.credential.serialized_content().to_vec())
            .collect();
        for kp in &verified {
            let identity = kp.leaf_node().credential().serialized_content();
            if !taken.insert(identity.to_vec()) {
                return Err(PqcError::Crypto(format!(
                    "KeyPackage 凭据重复（{}）：同一凭据已有成员或在本批中重复，拒绝添加",
                    String::from_utf8_lossy(identity)
                )));
            }
        }
        // 将新成员添加到群组
        let (commit, welcome, _group_info) = group
            .add_members(&self.backend, &self.signer, &verified)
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

        let commit = commit
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("serialize add commit: {e:?}")))?;
        Ok((commit, welcome_bytes, tree_bytes))
    }

    /// 通过 Welcome 加入群组（0.8: 使用 `StagedWelcome` API）
    pub fn join_from_welcome(
        &mut self,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: &[u8],
    ) -> Result<(), PqcError> {
        self.join_from_welcome_by(welcome_bytes, ratchet_tree_bytes, None)
    }

    pub(crate) fn join_from_welcome_by(
        &mut self,
        welcome_bytes: &[u8],
        ratchet_tree_bytes: &[u8],
        expected_creator: Option<&str>,
    ) -> Result<(), PqcError> {
        // 反序列化 Welcome
        let mls_msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|e| PqcError::Crypto(format!("Welcome 反序列化失败: {e:?}")))?;

        let welcome = match mls_msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(PqcError::Format("不是 Welcome 消息".into())),
        };

        // 反序列化 RatchetTree
        let tree_in = RatchetTreeIn::tls_deserialize_exact(ratchet_tree_bytes)
            .map_err(|e| PqcError::Crypto(format!("RatchetTree 反序列化失败: {e:?}")))?;

        // 0.8: 使用 StagedWelcome + MlsGroupJoinConfig
        let join_config = MlsGroupJoinConfig::builder().build();
        let staged_join =
            StagedWelcome::new_from_welcome(&self.backend, &join_config, welcome, Some(tree_in))
                .map_err(|e| PqcError::Crypto(format!("加入群组失败: {e:?}")))?;

        let group = staged_join
            .into_group(&self.backend)
            .map_err(|e| PqcError::Crypto(format!("加入群组失败: {e:?}")))?;

        if let Some(genesis) = &self.development_room_genesis {
            if group.group_id().as_slice() != genesis.core.room_id {
                return Err(PqcError::Crypto(
                    "Welcome group does not match invitation".into(),
                ));
            }
        }
        if let Some(expected) = expected_creator {
            if !group.members().any(|member| {
                member.index == LeafNodeIndex::new(0)
                    && member.credential.serialized_content() == expected.as_bytes()
            }) {
                return Err(PqcError::Crypto(
                    "Welcome founding member does not match invitation".into(),
                ));
            }
        }
        self.group = Some(group);
        Ok(())
    }

    /// 导出自身 KeyPackage（用于发给群主邀请）
    pub fn export_key_package(&self) -> Result<Vec<u8>, PqcError> {
        self.key_package
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("KeyPackage 序列化失败: {e:?}")))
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
        let key_package = KeyPackageIn::tls_deserialize_exact(data)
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
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn leave_group(&mut self) -> Result<(Option<[u8; 32]>, Vec<u8>), PqcError> {
        let group = get_group(&mut self.group)?;
        let mls_msg = group
            .leave_group(&self.backend, &self.signer)
            .map_err(|e| PqcError::Crypto(format!("离开群组失败: {e:?}")))?;

        let commit_bytes = mls_msg
            .tls_serialize_detached()
            .map_err(|e| PqcError::Crypto(format!("commit 序列化失败: {e:?}")))?;

        // A self-removal is a proposal. Only the owner can commit it.
        Ok((None, commit_bytes))
    }

    /// 踢出指定成员（仅群主可调用）
    /// 参数: 被踢成员在树中的 `LeafNodeIndex`
    /// 执行 MLS `remove_members` → commit，然后自动轮转 `PqRoomKey`
    /// 返回 (新密钥, 序列化后的 MLS commit 消息)
    pub fn remove_member(
        &mut self,
        member_index: LeafNodeIndex,
    ) -> Result<(Option<[u8; 32]>, Vec<u8>), PqcError> {
        if !self.is_creator || member_index == LeafNodeIndex::new(0) {
            return Err(PqcError::Crypto("unauthorized removal".into()));
        }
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

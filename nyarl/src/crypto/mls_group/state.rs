//! MlsGroupState 的构造器与纯读访问器：create / prepare_joiner / 成员数 / 阶段判断。

use super::*;

/// 内部辅助：获取 group 的可变引用
pub(super) fn get_group(group: &mut Option<MlsGroup>) -> Result<&mut MlsGroup, PqcError> {
    group
        .as_mut()
        .ok_or_else(|| PqcError::Crypto("尚未加入群组".into()))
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

    /// 是否尚未加入群组（group 为 None）
    pub const fn is_pending_join(&self) -> bool {
        self.group.is_none()
    }

    /// Whether this state was created as the room's initial MLS member.
    pub const fn is_creator(&self) -> bool {
        self.is_creator
    }

    /// 群内成员数（包含自身）
    #[cfg(test)]
    #[must_use]
    pub(crate) fn member_count(&self) -> u32 {
        self.group.as_ref().map_or(0, |group| {
            u32::try_from(group.members().count()).unwrap_or(u32::MAX)
        })
    }

}

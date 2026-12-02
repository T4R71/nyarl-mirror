use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevelopmentRoomInviteCore {
    pub room_genesis_hash: [u8; 32],
    pub room_id: [u8; 32],
    pub transport_policy: TransportPolicy,
    /// 中继证书指纹集合：主指纹 + 备用位。
    pub relay_tls_fingerprints: FingerprintSet,
    pub relay_signing_public_key: [u8; 32],
    pub relay_host: String,
    pub relay_port: u16,
    pub invite_token: [u8; 16],
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// v2：创建者的网络身份公钥（peer_id 由它派生）；旧码为 `None`
    pub creator_identity_pk: Option<[u8; 32]>,
    /// v2：可达地址 + 该地址应归属的 peer_id（必须等于创建者）；旧码为空
    pub endpoints: Vec<(String, [u8; 32])>,
}

impl DevelopmentRoomInviteCore {
    pub fn new(
        genesis: &SignedDevelopmentRoomGenesis,
        relay_host: String,
        relay_port: u16,
        relay_tls_fingerprint: [u8; 32],
        invite_token: [u8; 16],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, String> {
        genesis.verify()?;
        let core = Self {
            room_genesis_hash: genesis.hash(),
            room_id: genesis.core.room_id,
            transport_policy: genesis.core.transport_policy,
            relay_tls_fingerprints: FingerprintSet::single(relay_tls_fingerprint),
            relay_signing_public_key: genesis.core.relay_signing_public_key,
            relay_host,
            relay_port,
            invite_token,
            issued_at_ms,
            expires_at_ms,
            creator_identity_pk: None,
            endpoints: Vec::new(),
        };
        core.validate_against(genesis, now_ms()?)?;
        Ok(core)
    }

    /// 带指纹集合的邀请核心（主 + 备用位）。
    ///
    /// # Errors
    ///
    /// 集合与 genesis 不一致、或 token/时效非法时返回错误。
    pub fn new_with_fingerprints(
        genesis: &SignedDevelopmentRoomGenesis,
        relay_host: String,
        relay_port: u16,
        relay_tls_fingerprints: FingerprintSet,
        invite_token: [u8; 16],
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, String> {
        genesis.verify()?;
        let core = Self {
            room_genesis_hash: genesis.hash(),
            room_id: genesis.core.room_id,
            transport_policy: genesis.core.transport_policy,
            relay_tls_fingerprints,
            relay_signing_public_key: genesis.core.relay_signing_public_key,
            relay_host,
            relay_port,
            invite_token,
            issued_at_ms,
            expires_at_ms,
            creator_identity_pk: None,
            endpoints: Vec::new(),
        };
        core.validate_against(genesis, now_ms()?)?;
        Ok(core)
    }

    /// 将主指纹与备用指纹写成集合（备用位即「下一张证书」）。
    ///
    /// # Errors
    ///
    /// 集合与 genesis 不一致时返回错误。
    pub fn with_relay_tls_fingerprints(
        mut self,
        fingerprints: FingerprintSet,
    ) -> Result<Self, String> {
        self.relay_tls_fingerprints = fingerprints;
        Ok(self)
    }

    /// 附上直连地址（写入邀请码 v2）。地址数量上限 `MAX_INVITE_DIRECT_ENDPOINTS`。
    pub fn with_direct_endpoints(
        mut self,
        creator_identity_pk: [u8; 32],
        endpoints: Vec<(String, [u8; 32])>,
    ) -> Result<Self, String> {
        if endpoints.len() > MAX_INVITE_DIRECT_ENDPOINTS {
            return Err(format!(
                "a room invite carries at most {MAX_INVITE_DIRECT_ENDPOINTS} direct endpoints"
            ));
        }
        for (addr, _) in &endpoints {
            validate_direct_endpoint(addr)?;
        }
        self.creator_identity_pk = Some(creator_identity_pk);
        self.endpoints = endpoints;
        Ok(self)
    }

    /// 创建者的网络 peer id（v2 才有；旧码无法校验地址归属）。
    #[must_use]
    pub fn creator_peer_id(&self) -> Option<[u8; 32]> {
        self.creator_identity_pk
            .map(|pk| crate::crypto::kdf::peer_id_from_pk(&pk))
    }

    /// 可用直连候选：只保留 peer_id 与创建者一致的条目。
    ///
    /// 不符的条目在这里被拒（不会进入连接候选集），而不是让整张邀请码失效。
    #[must_use]
    pub fn direct_endpoints(&self) -> Vec<(String, [u8; 32])> {
        let Some(creator_peer_id) = self.creator_peer_id() else {
            return Vec::new();
        };
        self.endpoints
            .iter()
            .filter(|(_, peer_id)| peer_id == &creator_peer_id)
            .cloned()
            .collect()
    }

    /// 因 peer_id 与创建者不符而被拒的地址条数。
    #[must_use]
    pub fn rejected_endpoint_count(&self) -> usize {
        self.endpoints.len() - self.direct_endpoints().len()
    }

    pub fn validate_against(
        &self,
        genesis: &SignedDevelopmentRoomGenesis,
        now_ms: u64,
    ) -> Result<(), String> {
        genesis.verify()?;
        validate_endpoint_for_policy(
            &self.relay_host,
            self.relay_port,
            self.transport_policy,
        )?;
        validate_fingerprint_set(&self.relay_tls_fingerprints)?;
        validate_relay_signing_public_key(&self.relay_signing_public_key)?;
        validate_room_id(&self.room_id)?;
        if self.room_genesis_hash != genesis.hash()
            || self.room_id != genesis.core.room_id
            || self.transport_policy != genesis.core.transport_policy
            || self.relay_tls_fingerprints != genesis.core.relay_tls_fingerprints
            || self.relay_signing_public_key != genesis.core.relay_signing_public_key
        {
            return Err("room invite does not match its authenticated genesis".into());
        }
        if self.invite_token.iter().all(|byte| *byte == 0) {
            return Err("room invite token must not be all zero".into());
        }
        if self.expires_at_ms
            != checked_deadline(self.issued_at_ms, DEVELOPMENT_INVITE_TTL_MS)?
        {
            return Err("room invite does not have the required 30-minute lifetime".into());
        }
        validate_issue_window(self.issued_at_ms, now_ms, "room invite")?;
        if self.expires_at_ms <= now_ms {
            return Err("room invite has expired".into());
        }
        if self.endpoints.len() > MAX_INVITE_DIRECT_ENDPOINTS {
            return Err(format!(
                "a room invite carries at most {MAX_INVITE_DIRECT_ENDPOINTS} direct endpoints"
            ));
        }
        if self.creator_identity_pk.is_none() && !self.endpoints.is_empty() {
            return Err("room invite endpoints require the creator identity key".into());
        }
        for (addr, _) in &self.endpoints {
            validate_direct_endpoint(addr)?;
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, String> {
        validate_relay_endpoint(&self.relay_host, self.relay_port)?;
        if self.endpoints.len() > MAX_INVITE_DIRECT_ENDPOINTS {
            return Err(format!(
                "a room invite carries at most {MAX_INVITE_DIRECT_ENDPOINTS} direct endpoints"
            ));
        }
        let mut out = Vec::with_capacity(180 + FINGERPRINT_SET_SLOT_LEN + self.relay_host.len());
        out.extend_from_slice(&INVITE_CORE_SCHEMA_V3.to_be_bytes());
        out.extend_from_slice(&self.room_genesis_hash);
        out.extend_from_slice(&self.room_id);
        out.push(self.transport_policy.to_wire());
        out.extend_from_slice(&self.relay_tls_fingerprints.encode_slot());
        out.extend_from_slice(&self.relay_signing_public_key);
        push_u16(&mut out, self.relay_host.len(), "relay host")?;
        out.extend_from_slice(self.relay_host.as_bytes());
        out.extend_from_slice(&self.relay_port.to_be_bytes());
        out.extend_from_slice(&self.invite_token);
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        // v3 固定携带创建者身份公钥（全零 = 未携带，旧码语义）与地址列表。
        out.extend_from_slice(&self.creator_identity_pk.unwrap_or([0u8; 32]));
        out.push(
            u8::try_from(self.endpoints.len())
                .map_err(|_| "direct endpoint count overflow".to_owned())?,
        );
        for (addr, peer_id) in &self.endpoints {
            validate_direct_endpoint(addr)?;
            push_u16(&mut out, addr.len(), "direct endpoint address")?;
            out.extend_from_slice(addr.as_bytes());
            out.extend_from_slice(peer_id);
        }
        Ok(out)
    }

    pub(super) fn decode(input: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(input);
        let schema = reader.u16("invite core schema")?;
        if schema == LEGACY_INVITE_CORE_SCHEMA {
            return Err(legacy_code_error("development room invite"));
        }
        if schema != INVITE_CORE_SCHEMA
            && schema != INVITE_CORE_SCHEMA_V2
            && schema != INVITE_CORE_SCHEMA_V3
        {
            return Err("unsupported development room invite schema".into());
        }
        let room_genesis_hash = reader.array("room genesis hash")?;
        let room_id = reader.array("room id")?;
        let transport_policy = TransportPolicy::from_wire(reader.u8("transport policy")?)
            .map_err(|error| error.to_string())?;
        // v1/v2 只带一个指纹，按单元素集合读；v3 带固定指纹槽。
        let relay_tls_fingerprints = if schema == INVITE_CORE_SCHEMA_V3 {
            FingerprintSet::decode_slot(reader.take(FINGERPRINT_SET_SLOT_LEN, "relay TLS fingerprints")?)
                .map_err(|error| error.to_string())?
        } else {
            FingerprintSet::single(reader.array("relay TLS fingerprint")?)
        };
        let relay_signing_public_key = reader.array("relay signing public key")?;
        let host_len = usize::from(reader.u16("relay host length")?);
        let relay_host = String::from_utf8(reader.take(host_len, "relay host")?.to_vec())
            .map_err(|_| "relay host is not UTF-8".to_owned())?;
        let relay_port = reader.u16("relay port")?;
        let invite_token = reader.array("invite token")?;
        let issued_at_ms = reader.u64("invite issue time")?;
        let expires_at_ms = reader.u64("invite expiry")?;
        let (creator_identity_pk, endpoints) = if schema != INVITE_CORE_SCHEMA {
            let creator_identity_pk: [u8; 32] = reader.array("invite creator identity key")?;
            let count = usize::from(reader.u8("invite endpoint count")?);
            if count > MAX_INVITE_DIRECT_ENDPOINTS {
                return Err(format!(
                    "a room invite carries at most {MAX_INVITE_DIRECT_ENDPOINTS} direct endpoints"
                ));
            }
            let mut endpoints = Vec::with_capacity(count);
            for _ in 0..count {
                let addr_len = usize::from(reader.u16("invite endpoint address length")?);
                let addr = String::from_utf8(
                    reader.take(addr_len, "invite endpoint address")?.to_vec(),
                )
                .map_err(|_| "invite endpoint address is not UTF-8".to_owned())?;
                let peer_id = reader.array("invite endpoint peer id")?;
                endpoints.push((addr, peer_id));
            }
            // 全零的创建者公钥当作未携带（v3 固定字段的占位值）。
            let creator_identity_pk = if creator_identity_pk.iter().all(|byte| *byte == 0) {
                None
            } else {
                Some(creator_identity_pk)
            };
            (creator_identity_pk, endpoints)
        } else {
            (None, Vec::new())
        };
        reader.finish()?;
        Ok(Self {
            room_genesis_hash,
            room_id,
            transport_policy,
            relay_tls_fingerprints,
            relay_signing_public_key,
            relay_host,
            relay_port,
            invite_token,
            issued_at_ms,
            expires_at_ms,
            creator_identity_pk,
            endpoints,
        })
    }

    fn signature_message(&self) -> Result<Vec<u8>, String> {
        let encoded = self.encode()?;
        let mut message = Vec::with_capacity(INVITE_SIGN_DOMAIN.len() + encoded.len());
        message.extend_from_slice(INVITE_SIGN_DOMAIN);
        message.extend_from_slice(&encoded);
        Ok(message)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevelopmentRoomInvite {
    pub genesis: SignedDevelopmentRoomGenesis,
    pub core: DevelopmentRoomInviteCore,
    pub author_room_signature: [u8; 64],
    /// 一次性加入凭据。**不参与签名与二进制编码**：它只出现在邀请码文本的 `#` 后缀里，
    /// 因此中继永远看不到它，创建者只以自己保存的待用集合为准。
    pub join_secret: Option<[u8; 32]>,
}

impl DevelopmentRoomInvite {
    pub fn sign(
        genesis: SignedDevelopmentRoomGenesis,
        core: DevelopmentRoomInviteCore,
        signing_key: &SigningKey,
    ) -> Result<Self, String> {
        if signing_key.verifying_key().to_bytes()
            != genesis.core.creator_room_auth_public_key
        {
            return Err("invite signer is not the creator room authentication key".into());
        }
        core.validate_against(&genesis, now_ms()?)?;
        let author_room_signature = signing_key.sign(&core.signature_message()?).to_bytes();
        Ok(Self {
            genesis,
            core,
            author_room_signature,
            join_secret: None,
        })
    }

    pub fn verify_at(&self, now_ms: u64) -> Result<(), String> {
        self.genesis.verify()?;
        self.core.validate_against(&self.genesis, now_ms)?;
        let verifying_key = VerifyingKey::from_bytes(
            &self.genesis.core.creator_room_auth_public_key,
        )
        .map_err(|_| "creator room authentication public key is invalid".to_owned())?;
        let signature = Signature::from_bytes(&self.author_room_signature);
        verifying_key
            .verify(&self.core.signature_message()?, &signature)
            .map_err(|_| "development room invite signature is invalid".to_owned())
    }

    fn encode(&self) -> Result<Vec<u8>, String> {
        self.verify_at(now_ms()?)?;
        let genesis = self.genesis.encode();
        let core = self.core.encode()?;
        let mut out = Vec::with_capacity(8 + genesis.len() + core.len() + 64);
        out.extend_from_slice(&INVITE_CODE_SCHEMA.to_be_bytes());
        push_u16(&mut out, genesis.len(), "signed genesis")?;
        out.extend_from_slice(&genesis);
        push_u16(&mut out, core.len(), "invite core")?;
        out.extend_from_slice(&core);
        out.extend_from_slice(&self.author_room_signature);
        Ok(out)
    }

    fn decode(input: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(input);
        if reader.u16("invite-code schema")? != INVITE_CODE_SCHEMA {
            return Err("unsupported development room invite container".into());
        }
        let genesis_len = usize::from(reader.u16("signed genesis length")?);
        if genesis_len != SIGNED_GENESIS_LEN && genesis_len != SIGNED_GENESIS_LEN_V3 {
            // 旧邀请码的 genesis 不含 relay 签名公钥（正好少 32 字节），只能重新生成。
            if genesis_len.checked_add(32) == Some(SIGNED_GENESIS_LEN) {
                return Err(legacy_code_error("development room invite"));
            }
            return Err("signed development room genesis length is not canonical".into());
        }
        let genesis = SignedDevelopmentRoomGenesis::decode(
            reader.take(genesis_len, "signed room genesis")?,
        )?;
        let core_len = usize::from(reader.u16("invite core length")?);
        let core = DevelopmentRoomInviteCore::decode(reader.take(core_len, "invite core")?)?;
        let author_room_signature = reader.array("author room signature")?;
        reader.finish()?;
        let invite = Self {
            genesis,
            core,
            author_room_signature,
            join_secret: None,
        };
        invite.verify_at(now_ms()?)?;
        Ok(invite)
    }
}
fn encode_join_secret(secret: &[u8; 32]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret)
}

fn decode_join_secret(encoded: &str) -> Result<[u8; JOIN_SECRET_LEN], String> {
    if encoded.is_empty() || encoded.len() > 64 {
        return Err("邀请码中的加入凭据长度无效".into());
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "邀请码中的加入凭据不是规范 base64url".to_owned())?;
    let secret: [u8; JOIN_SECRET_LEN] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "邀请码中的加入凭据长度无效".to_owned())?;
    if base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret) != encoded {
        return Err("邀请码中的加入凭据不是规范 base64url".into());
    }
    Ok(secret)
}

/// 格式化邀请码。`invite.join_secret` 为 `Some` 时附带 `#<base64url(secret)>` 后缀，
/// 邀请码主体格式不变。
pub fn format_room_invite_code(invite: &DevelopmentRoomInvite) -> Result<String, String> {
    invite.verify_at(now_ms()?)?;
    let payload = invite.encode()?;
    let code = format!(
        "{INVITE_CODE_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    );
    match invite.join_secret.as_ref() {
        Some(secret) => Ok(format!(
            "{code}{INVITE_SECRET_SEPARATOR}{}",
            encode_join_secret(secret)
        )),
        None => Ok(code),
    }
}

/// 解析邀请码；`#` 后缀的一次性加入凭据会被解析进 `DevelopmentRoomInvite::join_secret`。
pub fn parse_room_invite(input: &str) -> Result<ParsedRoomCode, String> {
    let (code, join_secret) = match input.split_once(INVITE_SECRET_SEPARATOR) {
        Some((code, secret)) => (code, Some(decode_join_secret(secret)?)),
        None => (input, None),
    };
    let (kind, encoded) = if let Some(encoded) = code.strip_prefix(CREATE_CODE_PREFIX) {
        (0u8, encoded)
    } else if let Some(encoded) = code.strip_prefix(INVITE_CODE_PREFIX) {
        (1u8, encoded)
    } else {
        return Err("legacy or unknown room-code format is disabled".into());
    };
    if kind == 0 && join_secret.is_some() {
        return Err("room creation code must not carry a join secret".into());
    }
    if encoded.is_empty() || encoded.len() > MAX_ROOM_CODE_ENCODED_BYTES {
        return Err("room code encoded length is invalid".into());
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "room code is not canonical base64url".to_owned())?;
    if raw.is_empty() || raw.len() > MAX_ROOM_CODE_BYTES {
        return Err("room code length is invalid".into());
    }
    if base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw) != encoded {
        return Err("room code is not canonical base64url".into());
    }
    match kind {
        0 => Ok(ParsedRoomCode::DevelopmentCreate(
            DevelopmentRoomCreateCapability::decode(&raw)?,
        )),
        1 => {
            let mut invite = DevelopmentRoomInvite::decode(&raw)?;
            invite.join_secret = join_secret;
            Ok(ParsedRoomCode::DevelopmentInvite(invite))
        }
        _ => Err("unknown room-code type".into()),
    }
}

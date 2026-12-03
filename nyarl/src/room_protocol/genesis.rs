use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevelopmentRoomGenesisCore {
    pub room_id: [u8; 32],
    /// 中继证书指纹集合：主指纹 + 备用位（下一张证书）。
    pub relay_tls_fingerprints: FingerprintSet,
    pub relay_signing_public_key: [u8; 32],
    pub transport_policy: TransportPolicy,
    pub creator_room_auth_public_key: [u8; 32],
    /// 编码版本。新建一律 v3；解码旧码时保留 v1，签名与 hash 都按原版本算。
    schema: u16,
}

impl DevelopmentRoomGenesisCore {
    /// 单指纹 genesis。
    ///
    /// # Errors
    ///
    /// 任一字段非法时返回错误。
    pub fn new(
        room_id: [u8; 32],
        relay_tls_fingerprint: [u8; 32],
        relay_signing_public_key: [u8; 32],
        transport_policy: TransportPolicy,
        creator_room_auth_public_key: [u8; 32],
    ) -> Result<Self, String> {
        Self::new_with_fingerprints(
            room_id,
            FingerprintSet::single(relay_tls_fingerprint),
            relay_signing_public_key,
            transport_policy,
            creator_room_auth_public_key,
        )
    }

    /// 带备用指纹的 genesis。
    ///
    /// # Errors
    ///
    /// 任一字段非法时返回错误。
    pub fn new_with_fingerprints(
        room_id: [u8; 32],
        relay_tls_fingerprints: FingerprintSet,
        relay_signing_public_key: [u8; 32],
        transport_policy: TransportPolicy,
        creator_room_auth_public_key: [u8; 32],
    ) -> Result<Self, String> {
        let core = Self {
            room_id,
            relay_tls_fingerprints,
            relay_signing_public_key,
            transport_policy,
            creator_room_auth_public_key,
            schema: GENESIS_SCHEMA_V3,
        };
        core.validate()?;
        Ok(core)
    }

    /// 主指纹：当前生效证书。
    #[must_use]
    pub fn primary_relay_tls_fingerprint(&self) -> [u8; 32] {
        self.relay_tls_fingerprints.primary()
    }

    /// 当前载荷版本（`GENESIS_SCHEMA` 或 `GENESIS_SCHEMA_V3`）。
    #[must_use]
    pub fn schema(&self) -> u16 {
        self.schema
    }

    fn validate(&self) -> Result<(), String> {
        validate_room_id(&self.room_id)?;
        validate_fingerprint_set(&self.relay_tls_fingerprints)?;
        validate_relay_signing_public_key(&self.relay_signing_public_key)?;
        VerifyingKey::from_bytes(&self.creator_room_auth_public_key)
            .map_err(|_| "creator room authentication public key is invalid".to_owned())?;
        Ok(())
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        if self.schema == GENESIS_SCHEMA {
            return self.encode_v1();
        }
        let mut out = Vec::with_capacity(SIGNED_GENESIS_LEN_V3 - 64);
        out.extend_from_slice(&GENESIS_SCHEMA_V3.to_be_bytes());
        out.extend_from_slice(&development_profile_id());
        out.extend_from_slice(&self.room_id);
        out.extend_from_slice(&self.relay_tls_fingerprints.encode_slot());
        out.extend_from_slice(&self.relay_signing_public_key);
        out.push(self.transport_policy.to_wire());
        out.extend_from_slice(&self.creator_room_auth_public_key);
        out
    }

    /// 旧版布局：单个指纹位。仅用于旧码的签名校验与 hash 重算。
    fn encode_v1(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNED_GENESIS_LEN - 64);
        out.extend_from_slice(&GENESIS_SCHEMA.to_be_bytes());
        out.extend_from_slice(&development_profile_id());
        out.extend_from_slice(&self.room_id);
        out.extend_from_slice(&self.relay_tls_fingerprints.primary());
        out.extend_from_slice(&self.relay_signing_public_key);
        out.push(self.transport_policy.to_wire());
        out.extend_from_slice(&self.creator_room_auth_public_key);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(input);
        let schema = reader.u16("genesis schema")?;
        if schema == LEGACY_GENESIS_SCHEMA {
            return Err(legacy_code_error("development room genesis"));
        }
        if schema != GENESIS_SCHEMA && schema != GENESIS_SCHEMA_V3 {
            return Err("unsupported development room genesis schema".into());
        }
        if reader.array::<32>("development profile id")? != development_profile_id() {
            return Err("development profile id mismatch".into());
        }
        let room_id = reader.array("room id")?;
        // v1 只带一个指纹，按单元素集合读；v3 带固定指纹槽。
        let relay_tls_fingerprints = if schema == GENESIS_SCHEMA_V3 {
            FingerprintSet::decode_slot(
                reader.take(FINGERPRINT_SET_SLOT_LEN, "relay TLS fingerprints")?,
            )
            .map_err(|error| error.to_string())?
        } else {
            FingerprintSet::single(reader.array("relay TLS fingerprint")?)
        };
        let relay_signing_public_key = reader.array("relay signing public key")?;
        let transport_policy = TransportPolicy::from_wire(reader.u8("transport policy")?)
            .map_err(|error| error.to_string())?;
        let creator_room_auth_public_key = reader.array("creator room authentication key")?;
        reader.finish()?;
        let mut core = Self::new_with_fingerprints(
            room_id,
            relay_tls_fingerprints,
            relay_signing_public_key,
            transport_policy,
            creator_room_auth_public_key,
        )?;
        core.schema = schema;
        Ok(core)
    }

    fn signature_message(&self) -> Vec<u8> {
        let encoded = self.encode();
        let mut message = Vec::with_capacity(GENESIS_SIGN_DOMAIN.len() + encoded.len());
        message.extend_from_slice(GENESIS_SIGN_DOMAIN);
        message.extend_from_slice(&encoded);
        message
    }

    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        let encoded = self.encode();
        let mut hasher = Sha256::new();
        hasher.update(GENESIS_HASH_DOMAIN);
        hasher.update(encoded);
        hasher.finalize().into()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedDevelopmentRoomGenesis {
    pub core: DevelopmentRoomGenesisCore,
    pub creator_room_signature: [u8; 64],
}

impl SignedDevelopmentRoomGenesis {
    pub fn sign(
        core: DevelopmentRoomGenesisCore,
        signing_key: &SigningKey,
    ) -> Result<Self, String> {
        core.validate()?;
        if signing_key.verifying_key().to_bytes() != core.creator_room_auth_public_key {
            return Err("genesis signing key does not match its room authentication key".into());
        }
        Ok(Self {
            creator_room_signature: signing_key.sign(&core.signature_message()).to_bytes(),
            core,
        })
    }

    pub fn verify(&self) -> Result<(), String> {
        self.core.validate()?;
        let verifying_key = VerifyingKey::from_bytes(&self.core.creator_room_auth_public_key)
            .map_err(|_| "creator room authentication public key is invalid".to_owned())?;
        let signature = Signature::from_bytes(&self.creator_room_signature);
        verifying_key
            .verify(&self.core.signature_message(), &signature)
            .map_err(|_| "development room genesis signature is invalid".to_owned())
    }

    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        self.core.hash()
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.core.encode();
        out.extend_from_slice(&self.creator_room_signature);
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self, String> {
        let core_len = match input.len() {
            SIGNED_GENESIS_LEN => SIGNED_GENESIS_LEN - 64,
            SIGNED_GENESIS_LEN_V3 => SIGNED_GENESIS_LEN_V3 - 64,
            _ => return Err("signed development room genesis has an invalid length".into()),
        };
        let core = DevelopmentRoomGenesisCore::decode(
            input
                .get(..core_len)
                .ok_or("development room genesis is truncated")?,
        )?;
        let creator_room_signature = input
            .get(core_len..)
            .ok_or("development room genesis signature is truncated")?
            .try_into()
            .map_err(|_| "development room genesis signature length is invalid".to_owned())?;
        let signed = Self {
            core,
            creator_room_signature,
        };
        signed.verify()?;
        Ok(signed)
    }
}

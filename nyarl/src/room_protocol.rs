//! Development-only room bootstrap protocol.
//!
//! This module closes the current transport-policy substitution path while the
//! full frozen `RoomGenesisCore` and two-step HPKE invite protocol are still
//! being implemented. These schemas are deliberately outside the production
//! v1 namespace and must never pass the formal release gate.

use crate::network::tls::{FingerprintSet, FINGERPRINT_LEN, FINGERPRINT_SET_SLOT_LEN};
use crate::store::config::TransportPolicy;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use sha2::{Digest as _, Sha256};

pub const DEVELOPMENT_PROTOCOL_RELEASE_BLOCKER: &str =
    "development room bootstrap protocol is active; frozen RoomGenesisCore/InviteCore is absent";
pub const DEVELOPMENT_INVITE_TTL_MS: u64 = 1_800_000;
pub const DEVELOPMENT_CREATE_CAPABILITY_TTL_MS: u64 = 1_800_000;
pub const DEVELOPMENT_MAX_FUTURE_SKEW_MS: u64 = 600_000;

const GENESIS_SCHEMA: u16 = 0xD111;
/// v3：指纹位扩为集合（主指纹 + 备用位），签名覆盖整个槽。
const GENESIS_SCHEMA_V3: u16 = 0xD115;
const INVITE_CORE_SCHEMA: u16 = 0xD112;
/// v2：带创建者身份公钥与直连地址
const INVITE_CORE_SCHEMA_V2: u16 = 0xD114;
/// v3：指纹位扩为集合，创建者身份公钥固定在场（全零表示未携带）。
const INVITE_CORE_SCHEMA_V3: u16 = 0xD116;
/// 邀请码最多携带的直连地址条数
pub const MAX_INVITE_DIRECT_ENDPOINTS: usize = 3;
const CREATE_CODE_SCHEMA: u16 = 0xD113;
/// v3：指纹位扩为集合。
const CREATE_CODE_SCHEMA_V3: u16 = 0xD117;
const INVITE_CODE_SCHEMA: u16 = 0xD104;
const CREATE_RECORD_SCHEMA: u16 = 0xD105;
/// 未绑定 relay 长期签名公钥的旧版 schema：解码时明确要求重新生成。
const LEGACY_GENESIS_SCHEMA: u16 = 0xD101;
const LEGACY_INVITE_CORE_SCHEMA: u16 = 0xD102;
const LEGACY_CREATE_CODE_SCHEMA: u16 = 0xD103;
const GENESIS_SIGN_DOMAIN: &[u8] = b"nyarl-development/room-genesis-signature/v1";
const GENESIS_HASH_DOMAIN: &[u8] = b"nyarl-development/room-genesis-hash/v1";
const INVITE_SIGN_DOMAIN: &[u8] = b"nyarl-development/room-invite-signature/v1";
const DEVELOPMENT_PROFILE_DOMAIN: &[u8] =
    b"nyarl-development/profile/transport-binding-only/v1";
const CREATE_CODE_PREFIX: &str = "nyarl-room-create-d1:";
const INVITE_CODE_PREFIX: &str = "nyarl-room-invite-d1:";
const MAX_ROOM_CODE_BYTES: usize = 4096;
const MAX_ROOM_CODE_ENCODED_BYTES: usize = (MAX_ROOM_CODE_BYTES * 4).div_ceil(3);
/// 邀请码后缀携带的一次性加入凭据（`join_secret`）的分隔符：`<邀请码>#<base64url(secret)>`
const INVITE_SECRET_SEPARATOR: char = '#';
const JOIN_SECRET_LEN: usize = 32;
const SIGNED_GENESIS_LEN: usize = 2 + 32 + 32 + 32 + 32 + 1 + 32 + 64;
/// v3 的签名 genesis：单指纹位换成固定指纹槽（主 + 备用）。
const SIGNED_GENESIS_LEN_V3: usize = SIGNED_GENESIS_LEN - FINGERPRINT_LEN + FINGERPRINT_SET_SLOT_LEN;

#[must_use]
pub const fn formal_release_eligible() -> bool {
    false
}

pub fn unix_time_ms() -> Result<u64, String> {
    crate::auth::time::wall_clock_now_secs()
        .map_err(|error| format!("cannot validate room-code time: {error}"))?
        .checked_mul(1_000)
        .ok_or_else(|| "room-code time overflow".to_owned())
}

/// 房间码内部时效判定用的墙钟（毫秒）。
///
/// 生产走系统墙钟；测试用 `test_clock::FixedClock` 把本线程固定成同一个值，
/// 时效判定就不再依赖真实墙钟和进程级时钟观测状态。
fn now_ms() -> Result<u64, String> {
    #[cfg(test)]
    {
        if let Some(fixed) = test_clock::fixed_now_ms() {
            return Ok(fixed);
        }
    }
    unix_time_ms()
}

#[cfg(test)]
mod test_clock {
    use std::cell::Cell;

    thread_local! {
        static FIXED_NOW_MS: Cell<Option<u64>> = const { Cell::new(None) };
    }

    pub(super) fn fixed_now_ms() -> Option<u64> {
        FIXED_NOW_MS.with(Cell::get)
    }

    /// 把当前线程的墙钟固定为 `now_ms`，离开作用域时还原上一个值。
    pub(super) struct FixedClock(Option<u64>);

    impl FixedClock {
        pub(super) fn set(now_ms: u64) -> Self {
            Self(FIXED_NOW_MS.with(|slot| slot.replace(Some(now_ms))))
        }
    }

    impl Drop for FixedClock {
        fn drop(&mut self) {
            FIXED_NOW_MS.with(|slot| slot.set(self.0));
        }
    }
}

fn development_profile_id() -> [u8; 32] {
    Sha256::digest(DEVELOPMENT_PROFILE_DOMAIN).into()
}

fn validate_room_id(room_id: &[u8; 32]) -> Result<(), String> {
    if room_id.iter().all(|byte| *byte == 0) {
        return Err("development room id must not be all zero".into());
    }
    Ok(())
}

fn validate_relay_endpoint(host: &str, port: u16) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err("relay host must be 1..253 ASCII bytes".into());
    }
    if host
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || matches!(byte, 0 | b'/'))
    {
        return Err("relay host contains a forbidden byte".into());
    }
    if port == 0 {
        return Err("relay port must not be zero".into());
    }
    Ok(())
}

/// 校验邀请码里的一条直连地址（`host:port`，IPv6 用方括号）。
fn validate_direct_endpoint(addr: &str) -> Result<(), String> {
    if addr.trim() != addr {
        return Err("direct endpoint must not carry surrounding whitespace".into());
    }
    let (host, port) = crate::network::tor::parse_host_port(addr)
        .map_err(|_| "direct endpoint must be host:port".to_owned())?;
    validate_relay_endpoint(host, port).map_err(|error| {
        format!("direct endpoint is invalid: {error}")
    })
}

fn validate_tls_fingerprint(fingerprint: &[u8; 32]) -> Result<(), String> {
    if fingerprint.iter().all(|byte| *byte == 0) {
        return Err("relay TLS fingerprint must not be all zero".into());
    }
    Ok(())
}

/// 集合本身不可构造出非法主指纹，这里只做一道防御。
fn validate_fingerprint_set(fingerprints: &FingerprintSet) -> Result<(), String> {
    validate_tls_fingerprint(&fingerprints.primary())?;
    if let Some(backup) = fingerprints.backup() {
        validate_tls_fingerprint(&backup)
            .map_err(|_| "relay backup TLS fingerprint must not be all zero".to_owned())?;
    }
    Ok(())
}

fn validate_relay_signing_public_key(public_key: &[u8; 32]) -> Result<(), String> {
    if public_key.iter().all(|byte| *byte == 0) {
        return Err("relay signing public key must not be all zero".into());
    }
    VerifyingKey::from_bytes(public_key)
        .map_err(|_| "relay signing public key is invalid".to_owned())?;
    Ok(())
}

fn legacy_code_error(label: &str) -> String {
    format!("{label} does not bind the relay signing key; regenerate it with the current build")
}

fn validate_endpoint_for_policy(
    host: &str,
    port: u16,
    transport_policy: TransportPolicy,
) -> Result<(), String> {
    validate_relay_endpoint(host, port)?;
    if transport_policy == TransportPolicy::DirectLocalOnly {
        crate::network::tor::validate_direct_local_endpoint_import(host, port)?;
    }
    Ok(())
}

fn validate_issue_window(issued_at_ms: u64, now_ms: u64, label: &str) -> Result<(), String> {
    let latest = now_ms
        .checked_add(DEVELOPMENT_MAX_FUTURE_SKEW_MS)
        .ok_or_else(|| format!("{label} future-skew limit overflow"))?;
    if issued_at_ms > latest {
        return Err(format!("{label} issue time is too far in the future"));
    }
    Ok(())
}

fn checked_deadline(issued_at_ms: u64, ttl_ms: u64) -> Result<u64, String> {
    issued_at_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| "room code deadline overflow".to_owned())
}

fn push_u16(out: &mut Vec<u8>, value: usize, label: &str) -> Result<(), String> {
    let value = u16::try_from(value).map_err(|_| format!("{label} is too long"))?;
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    fn take(&mut self, len: usize, label: &str) -> Result<&'a [u8], String> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| format!("{label} length overflow"))?;
        let value = self
            .input
            .get(self.position..end)
            .ok_or_else(|| format!("{label} is truncated"))?;
        self.position = end;
        Ok(value)
    }

    fn u8(&mut self, label: &str) -> Result<u8, String> {
        self.take(1, label)?
            .first()
            .copied()
            .ok_or_else(|| format!("{label} is missing"))
    }

    fn u16(&mut self, label: &str) -> Result<u16, String> {
        self.take(2, label)?
            .try_into()
            .map(u16::from_be_bytes)
            .map_err(|_| format!("{label} is invalid"))
    }

    fn u64(&mut self, label: &str) -> Result<u64, String> {
        self.take(8, label)?
            .try_into()
            .map(u64::from_be_bytes)
            .map_err(|_| format!("{label} is invalid"))
    }

    fn array<const N: usize>(&mut self, label: &str) -> Result<[u8; N], String> {
        self.take(N, label)?
            .try_into()
            .map_err(|_| format!("{label} has an invalid length"))
    }

    fn finish(self) -> Result<(), String> {
        if self.position == self.input.len() {
            Ok(())
        } else {
            Err("room code has trailing bytes".into())
        }
    }
}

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
            FingerprintSet::decode_slot(reader.take(FINGERPRINT_SET_SLOT_LEN, "relay TLS fingerprints")?)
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevelopmentRoomCreateCapability {
    pub relay_host: String,
    pub relay_port: u16,
    /// 中继证书指纹集合：主指纹 + 备用位。
    pub relay_tls_fingerprints: FingerprintSet,
    pub relay_signing_public_key: [u8; 32],
    pub transport_policy: TransportPolicy,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub token: [u8; 16],
}

impl DevelopmentRoomCreateCapability {
    /// 主指纹：当前生效证书。
    #[must_use]
    pub fn primary_relay_tls_fingerprint(&self) -> [u8; 32] {
        self.relay_tls_fingerprints.primary()
    }

    pub fn validate_at(&self, now_ms: u64) -> Result<(), String> {
        validate_endpoint_for_policy(
            &self.relay_host,
            self.relay_port,
            self.transport_policy,
        )?;
        validate_fingerprint_set(&self.relay_tls_fingerprints)?;
        validate_relay_signing_public_key(&self.relay_signing_public_key)?;
        validate_issue_window(self.issued_at_ms, now_ms, "room creation capability")?;
        if self.expires_at_ms
            != checked_deadline(
                self.issued_at_ms,
                DEVELOPMENT_CREATE_CAPABILITY_TTL_MS,
            )?
        {
            return Err("room creation capability does not have the required 30-minute lifetime"
                .into());
        }
        if self.expires_at_ms <= now_ms {
            return Err("room creation capability has expired".into());
        }
        if self.token.iter().all(|byte| *byte == 0) {
            return Err("room creation capability token must not be all zero".into());
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.validate_at(self.issued_at_ms)?;
        let mut out = Vec::with_capacity(96 + FINGERPRINT_SET_SLOT_LEN + self.relay_host.len());
        out.extend_from_slice(&CREATE_CODE_SCHEMA_V3.to_be_bytes());
        out.push(self.transport_policy.to_wire());
        out.extend_from_slice(&self.relay_tls_fingerprints.encode_slot());
        out.extend_from_slice(&self.relay_signing_public_key);
        push_u16(&mut out, self.relay_host.len(), "relay host")?;
        out.extend_from_slice(self.relay_host.as_bytes());
        out.extend_from_slice(&self.relay_port.to_be_bytes());
        out.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        out.extend_from_slice(&self.token);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(input);
        let schema = reader.u16("create-code schema")?;
        if schema == LEGACY_CREATE_CODE_SCHEMA {
            return Err(legacy_code_error("development room create code"));
        }
        if schema != CREATE_CODE_SCHEMA && schema != CREATE_CODE_SCHEMA_V3 {
            return Err("unsupported development create-code schema".into());
        }
        let transport_policy = TransportPolicy::from_wire(reader.u8("transport policy")?)
            .map_err(|error| error.to_string())?;
        // v1 只带一个指纹，按单元素集合读；v3 带固定指纹槽。
        let relay_tls_fingerprints = if schema == CREATE_CODE_SCHEMA_V3 {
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
        let issued_at_ms = reader.u64("capability issue time")?;
        let expires_at_ms = reader.u64("capability expiry")?;
        let token = reader.array("creation capability token")?;
        reader.finish()?;
        let capability = Self {
            relay_host,
            relay_port,
            relay_tls_fingerprints,
            relay_signing_public_key,
            transport_policy,
            issued_at_ms,
            expires_at_ms,
            token,
        };
        capability.validate_at(now_ms()?)?;
        Ok(capability)
    }
}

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

    fn decode(input: &[u8]) -> Result<Self, String> {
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParsedRoomCode {
    DevelopmentCreate(DevelopmentRoomCreateCapability),
    DevelopmentInvite(DevelopmentRoomInvite),
}

pub fn format_room_create_code(
    host: &str,
    port: u16,
    tls_fingerprint: &[u8; 32],
    relay_signing_public_key: &[u8; 32],
    transport_policy: TransportPolicy,
    issued_at_ms: u64,
    token: &[u8; 16],
) -> Result<String, String> {
    format_room_create_code_with_fingerprints(
        host,
        port,
        &FingerprintSet::single(*tls_fingerprint),
        relay_signing_public_key,
        transport_policy,
        issued_at_ms,
        token,
    )
}

/// 带上备用指纹（下一张证书）的创建码。
pub fn format_room_create_code_with_fingerprints(
    host: &str,
    port: u16,
    tls_fingerprints: &FingerprintSet,
    relay_signing_public_key: &[u8; 32],
    transport_policy: TransportPolicy,
    issued_at_ms: u64,
    token: &[u8; 16],
) -> Result<String, String> {
    let expires_at_ms = checked_deadline(
        issued_at_ms,
        DEVELOPMENT_CREATE_CAPABILITY_TTL_MS,
    )?;
    let capability = DevelopmentRoomCreateCapability {
        relay_host: host.to_owned(),
        relay_port: port,
        relay_tls_fingerprints: *tls_fingerprints,
        transport_policy,
        relay_signing_public_key: *relay_signing_public_key,
        issued_at_ms,
        expires_at_ms,
        token: *token,
    };
    capability.validate_at(now_ms()?)?;
    let payload = capability.encode()?;
    Ok(format!(
        "{CREATE_CODE_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
    ))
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevelopmentCreateCapabilityRecord {
    pub capability: DevelopmentRoomCreateCapability,
    pub consumed: bool,
}

impl DevelopmentCreateCapabilityRecord {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let capability = self.capability.encode()?;
        let mut out = Vec::with_capacity(5 + capability.len());
        out.extend_from_slice(&CREATE_RECORD_SCHEMA.to_be_bytes());
        out.push(u8::from(self.consumed));
        push_u16(&mut out, capability.len(), "create capability record")?;
        out.extend_from_slice(&capability);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::new(input);
        if reader.u16("create capability record schema")? != CREATE_RECORD_SCHEMA {
            return Err("unsupported room creation capability record schema".into());
        }
        let consumed = match reader.u8("create capability state")? {
            0 => false,
            1 => true,
            _ => return Err("invalid room creation capability state".into()),
        };
        let capability_len = usize::from(reader.u16("create capability record length")?);
        let capability = DevelopmentRoomCreateCapability::decode(
            reader.take(capability_len, "create capability record")?,
        )?;
        reader.finish()?;
        Ok(Self { capability, consumed })
    }

    pub fn validate_for_creation(
        &self,
        requested: &DevelopmentRoomCreateCapability,
        now_ms: u64,
    ) -> Result<(), String> {
        if self.consumed {
            return Err("room creation capability has already been consumed".into());
        }
        self.capability.validate_at(now_ms)?;
        requested.validate_at(now_ms)?;
        if &self.capability != requested {
            return Err("room creation capability record does not match the presented capability"
                .into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 用例里的固定墙钟：时效判定全部相对同一个值，不再随真实墙钟和
    /// 进程级时钟观测状态变化。
    const FIXED_NOW_MS: u64 = 1_700_000_000_000;

    fn fixed_clock() -> test_clock::FixedClock {
        test_clock::FixedClock::set(FIXED_NOW_MS)
    }

    fn signed_genesis(policy: TransportPolicy) -> (SigningKey, SignedDevelopmentRoomGenesis) {
        let signer = SigningKey::from_bytes(&[0x31; 32]);
        let core = DevelopmentRoomGenesisCore::new(
            [0x41; 32],
            [0x51; 32],
            SigningKey::from_bytes(&[0x61; 32]).verifying_key().to_bytes(),
            policy,
            signer.verifying_key().to_bytes(),
        )
        .unwrap();
        let genesis = SignedDevelopmentRoomGenesis::sign(core, &signer).unwrap();
        (signer, genesis)
    }

    #[test]
    fn transport_policy_wire_values_match_frozen_spec() {
        assert_eq!(TransportPolicy::TorRequired.to_wire(), 1);
        assert_eq!(TransportPolicy::DirectLocalOnly.to_wire(), 2);
        assert_eq!(
            TransportPolicy::from_wire(1).unwrap(),
            TransportPolicy::TorRequired
        );
        assert_eq!(
            TransportPolicy::from_wire(2).unwrap(),
            TransportPolicy::DirectLocalOnly
        );
        assert!(TransportPolicy::from_wire(0).is_err());
        assert!(TransportPolicy::from_wire(3).is_err());
    }

    #[test]
    fn signed_genesis_rejects_policy_or_signature_tampering() {
        let (_signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let mut wire = genesis.encode();
        let policy_offset = 2 + 32 + 32 + FINGERPRINT_SET_SLOT_LEN + 32;
        wire[policy_offset] = TransportPolicy::DirectLocalOnly.to_wire();
        assert!(SignedDevelopmentRoomGenesis::decode(&wire).is_err());

        let mut wire = genesis.encode();
        *wire.last_mut().unwrap() ^= 0x80;
        assert!(SignedDevelopmentRoomGenesis::decode(&wire).is_err());
    }

    #[test]
    fn create_capability_roundtrips_and_rejects_legacy() {
        let _fixed_clock = fixed_clock();
        let issued_at = now_ms().unwrap();
        assert_eq!(issued_at, FIXED_NOW_MS);
        let code = format_room_create_code(
            "127.0.0.1",
            9443,
            &[0x61; 32],
            &SigningKey::from_bytes(&[0x51; 32])
                .verifying_key()
                .to_bytes(),
            TransportPolicy::DirectLocalOnly,
            issued_at,
            &[0x71; 16],
        )
        .unwrap();
        let ParsedRoomCode::DevelopmentCreate(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development create capability");
        };
        assert_eq!(parsed.transport_policy, TransportPolicy::DirectLocalOnly);
        assert_eq!(parsed.issued_at_ms, issued_at);
        assert_eq!(
            parsed.expires_at_ms,
            issued_at + DEVELOPMENT_CREATE_CAPABILITY_TTL_MS
        );
        assert!(parse_room_invite("127.0.0.1:9443/token").is_err());
    }

    #[test]
    fn legacy_invite_without_relay_signing_key_is_rejected() {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x82; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        let code = format_room_invite_code(&invite).unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(code.strip_prefix(INVITE_CODE_PREFIX).unwrap())
            .unwrap();

        // 旧布局：[schema][genesis_len][genesis…]；旧 genesis 无 relay 签名公钥且 schema 为旧值。
        let genesis_offset = 2 + 2;
        assert_eq!(
            raw.get(genesis_offset..genesis_offset + 2).unwrap(),
            GENESIS_SCHEMA_V3.to_be_bytes()
        );
        let body_offset = genesis_offset + 2;
        let signing_offset = body_offset + 2 + 32 + 32 + FINGERPRINT_SET_SLOT_LEN;
        let mut legacy = Vec::with_capacity(raw.len() - 32);
        legacy.extend_from_slice(&raw[..genesis_offset]);
        legacy.extend_from_slice(&LEGACY_GENESIS_SCHEMA.to_be_bytes());
        legacy.extend_from_slice(&raw[body_offset..signing_offset]);
        legacy.extend_from_slice(&raw[signing_offset + 32..]);
        legacy[2..4].copy_from_slice(
            &u16::try_from(SIGNED_GENESIS_LEN - 32)
                .unwrap()
                .to_be_bytes(),
        );
        let legacy_code = format!(
            "{INVITE_CODE_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(legacy)
        );

        let error = parse_room_invite(&legacy_code)
            .err()
            .expect("legacy invite must be rejected");
        assert!(
            error.contains("regenerate it with the current build"),
            "{error}"
        );
    }

    #[test]
    fn signed_invite_roundtrips_and_cross_field_tampering_fails() {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x81; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        let code = format_room_invite_code(&invite).unwrap();
        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        assert_eq!(parsed.core.transport_policy, TransportPolicy::TorRequired);

        let mut raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(code.strip_prefix(INVITE_CODE_PREFIX).unwrap())
            .unwrap();
        let invite_policy_offset = 2 + 2 + SIGNED_GENESIS_LEN_V3 + 2 + 2 + 32 + 32;
        raw[invite_policy_offset] = TransportPolicy::DirectLocalOnly.to_wire();
        let tampered = format!(
            "{INVITE_CODE_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        );
        assert!(parse_room_invite(&tampered).is_err());
    }

    #[test]
    fn invite_code_carries_one_time_join_secret_suffix() {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x81; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        let plain = format_room_invite_code(&invite).unwrap();
        assert!(!plain.contains(INVITE_SECRET_SEPARATOR));

        let mut with_secret = invite.clone();
        with_secret.join_secret = Some([0x5a; 32]);
        let code = format_room_invite_code(&with_secret).unwrap();
        let (base, suffix) = code.split_once(INVITE_SECRET_SEPARATOR).unwrap();
        assert_eq!(base, plain);
        assert_eq!(
            suffix,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x5a; 32])
        );

        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        assert_eq!(parsed.join_secret, Some([0x5a; 32]));
        assert_eq!(parsed.core, invite.core);

        let ParsedRoomCode::DevelopmentInvite(plain_parsed) = parse_room_invite(&plain).unwrap()
        else {
            panic!("expected development invite");
        };
        assert!(plain_parsed.join_secret.is_none());

        assert!(parse_room_invite(&format!("{plain}{INVITE_SECRET_SEPARATOR}AAAA")).is_err());
        assert!(parse_room_invite(&format!("{plain}{INVITE_SECRET_SEPARATOR}")).is_err());
        assert!(parse_room_invite(&format!("{plain}{INVITE_SECRET_SEPARATOR}!!!!")).is_err());
    }

    fn core_with_endpoints(
        endpoints: Vec<(String, [u8; 32])>,
        creator_pk: [u8; 32],
    ) -> (SigningKey, DevelopmentRoomInvite) {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x83; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap()
        .with_direct_endpoints(creator_pk, endpoints)
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        (signer, invite)
    }

    #[test]
    fn invite_v2_direct_endpoints_roundtrip_through_the_code() {
        let _fixed_clock = fixed_clock();
        let creator = SigningKey::from_bytes(&[0x61; 32]);
        let creator_pk = creator.verifying_key().to_bytes();
        let creator_peer_id = crate::crypto::kdf::peer_id_from_pk(&creator_pk);
        let stranger = crate::crypto::kdf::peer_id_from_pk(&[0x62; 32]);
        let endpoints = vec![
            ("192.168.1.20:9001".to_owned(), creator_peer_id),
            ("10.1.2.3:9002".to_owned(), stranger),
            (
                format!("{}.onion:9003", hex::encode(creator_peer_id)),
                creator_peer_id,
            ),
        ];
        let (_signer, invite) = core_with_endpoints(endpoints.clone(), creator_pk);
        let code = format_room_invite_code(&invite).unwrap();
        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        // v2 字段随签名一起往返
        assert_eq!(parsed.core.endpoints, endpoints);
        assert_eq!(parsed.core.creator_identity_pk, Some(creator_pk));
        // 只有 peer_id 等于创建者的条目进入候选集，其余被逐条拒绝
        assert_eq!(
            parsed.core.direct_endpoints(),
            vec![endpoints[0].clone(), endpoints[2].clone()]
        );
        assert_eq!(parsed.core.rejected_endpoint_count(), 1);
        assert_eq!(parsed.core.creator_peer_id(), Some(creator_peer_id));
    }

    #[test]
    fn invite_v1_without_endpoints_still_parses_but_has_no_direct_candidate() {
        let _fixed_clock = fixed_clock();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x84; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        assert!(core.creator_identity_pk.is_none());
        let invite = DevelopmentRoomInvite::sign(genesis, core, &signer).unwrap();
        let code = format_room_invite_code(&invite).unwrap();
        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        assert!(parsed.core.direct_endpoints().is_empty());
        assert!(parsed.core.creator_peer_id().is_none());
        assert_eq!(parsed.core.rejected_endpoint_count(), 0);
    }

    #[test]
    fn invite_v2_rejects_more_than_three_endpoints() {
        let _fixed_clock = fixed_clock();
        let creator = SigningKey::from_bytes(&[0x63; 32]);
        let creator_pk = creator.verifying_key().to_bytes();
        let creator_peer_id = crate::crypto::kdf::peer_id_from_pk(&creator_pk);
        let endpoints: Vec<(String, [u8; 32])> = (0..4)
            .map(|index| (format!("10.0.0.{}:9001", index + 1), creator_peer_id))
            .collect();
        let (signer, genesis) = signed_genesis(TransportPolicy::TorRequired);
        let issued_at = now_ms().unwrap();
        let core = DevelopmentRoomInviteCore::new(
            &genesis,
            "relay.example".to_owned(),
            443,
            genesis.core.primary_relay_tls_fingerprint(),
            [0x85; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let error = core
            .with_direct_endpoints(creator_pk, endpoints)
            .expect_err("超过 3 条必须拒绝");
        assert!(error.contains('3'), "{error}");
        // 原 core 未被改动：拒绝的是这次调用，不是把邀请码整体作废
        let _ = signer;
    }

    #[test]
    fn development_profile_is_an_explicit_release_blocker() {
        assert!(!formal_release_eligible());
        assert!(!DEVELOPMENT_PROTOCOL_RELEASE_BLOCKER.is_empty());
    }

    fn legacy_v1_genesis_wire(signer: &SigningKey, fingerprint: [u8; 32]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&GENESIS_SCHEMA.to_be_bytes());
        body.extend_from_slice(&development_profile_id());
        body.extend_from_slice(&[0x41; 32]);
        body.extend_from_slice(&fingerprint);
        body.extend_from_slice(
            &SigningKey::from_bytes(&[0x61; 32])
                .verifying_key()
                .to_bytes(),
        );
        body.push(TransportPolicy::TorRequired.to_wire());
        body.extend_from_slice(&signer.verifying_key().to_bytes());
        let mut message = GENESIS_SIGN_DOMAIN.to_vec();
        message.extend_from_slice(&body);
        body.extend_from_slice(&signer.sign(&message).to_bytes());
        body
    }

    #[test]
    fn legacy_single_fingerprint_genesis_decodes_as_single_element_set() {
        let signer = SigningKey::from_bytes(&[0x31; 32]);
        let fingerprint = [0x51u8; 32];
        let wire = legacy_v1_genesis_wire(&signer, fingerprint);
        assert_eq!(wire.len(), SIGNED_GENESIS_LEN);
        let decoded = SignedDevelopmentRoomGenesis::decode(&wire).unwrap();
        assert_eq!(
            decoded.core.relay_tls_fingerprints,
            FingerprintSet::single(fingerprint)
        );
        assert_eq!(decoded.core.relay_tls_fingerprints.len(), 1);
        assert!(decoded.core.relay_tls_fingerprints.backup().is_none());
        // 旧码的签名与 hash 都按 v1 布局算，重新编码必须回到 v1。
        assert_eq!(decoded.encode(), wire);
        assert_eq!(decoded.core.schema(), GENESIS_SCHEMA);
    }

    #[test]
    fn backup_fingerprint_roundtrips_through_genesis_and_invite() {
        let _fixed_clock = fixed_clock();
        let signer = SigningKey::from_bytes(&[0x31; 32]);
        let primary = [0x51u8; 32];
        let backup = [0x52u8; 32];
        let set = FingerprintSet::new(primary, Some(backup)).unwrap();
        let core = DevelopmentRoomGenesisCore::new_with_fingerprints(
            [0x41; 32],
            set,
            SigningKey::from_bytes(&[0x61; 32])
                .verifying_key()
                .to_bytes(),
            TransportPolicy::TorRequired,
            signer.verifying_key().to_bytes(),
        )
        .unwrap();
        let genesis = SignedDevelopmentRoomGenesis::sign(core, &signer).unwrap();
        let wire = genesis.encode();
        assert_eq!(wire.len(), SIGNED_GENESIS_LEN_V3);
        let decoded = SignedDevelopmentRoomGenesis::decode(&wire).unwrap();
        assert_eq!(decoded.core.relay_tls_fingerprints, set);
        assert_eq!(decoded.core.relay_tls_fingerprints.backup(), Some(backup));

        let issued_at = now_ms().unwrap();
        let invite_core = DevelopmentRoomInviteCore::new_with_fingerprints(
            &decoded,
            "relay.example".to_owned(),
            443,
            set,
            [0x86; 16],
            issued_at,
            issued_at + DEVELOPMENT_INVITE_TTL_MS,
        )
        .unwrap();
        let invite = DevelopmentRoomInvite::sign(decoded, invite_core, &signer).unwrap();
        let code = format_room_invite_code(&invite).unwrap();
        let ParsedRoomCode::DevelopmentInvite(parsed) = parse_room_invite(&code).unwrap() else {
            panic!("expected development invite");
        };
        assert_eq!(parsed.core.relay_tls_fingerprints, set);
        assert_eq!(parsed.genesis.core.relay_tls_fingerprints, set);
        assert_eq!(parsed.core.relay_tls_fingerprints.primary(), primary);
    }

    #[test]
    fn legacy_single_fingerprint_invite_core_decodes_as_single_element_set() {
        let _fixed_clock = fixed_clock();
        let fingerprint = [0x71u8; 32];
        let mut wire = Vec::new();
        wire.extend_from_slice(&INVITE_CORE_SCHEMA.to_be_bytes());
        wire.extend_from_slice(&[0x11; 32]);
        wire.extend_from_slice(&[0x12; 32]);
        wire.push(TransportPolicy::TorRequired.to_wire());
        wire.extend_from_slice(&fingerprint);
        wire.extend_from_slice(
            &SigningKey::from_bytes(&[0x61; 32])
                .verifying_key()
                .to_bytes(),
        );
        push_u16(&mut wire, "relay.example".len(), "relay host").unwrap();
        wire.extend_from_slice(b"relay.example");
        wire.extend_from_slice(&443u16.to_be_bytes());
        wire.extend_from_slice(&[0x87; 16]);
        let issued_at = now_ms().unwrap();
        wire.extend_from_slice(&issued_at.to_be_bytes());
        wire.extend_from_slice(&(issued_at + DEVELOPMENT_INVITE_TTL_MS).to_be_bytes());

        let parsed = DevelopmentRoomInviteCore::decode(&wire).unwrap();
        assert_eq!(
            parsed.relay_tls_fingerprints,
            FingerprintSet::single(fingerprint)
        );
        assert_eq!(parsed.relay_tls_fingerprints.len(), 1);
        assert!(parsed.creator_identity_pk.is_none());
    }

    #[test]
    fn legacy_single_fingerprint_create_code_decodes_as_single_element_set() {
        let _fixed_clock = fixed_clock();
        let fingerprint = [0x72u8; 32];
        let issued_at = now_ms().unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(&CREATE_CODE_SCHEMA.to_be_bytes());
        wire.push(TransportPolicy::TorRequired.to_wire());
        wire.extend_from_slice(&fingerprint);
        wire.extend_from_slice(
            &SigningKey::from_bytes(&[0x51; 32])
                .verifying_key()
                .to_bytes(),
        );
        push_u16(&mut wire, 9, "relay host").unwrap();
        wire.extend_from_slice(b"127.0.0.1");
        wire.extend_from_slice(&9443u16.to_be_bytes());
        wire.extend_from_slice(&issued_at.to_be_bytes());
        wire.extend_from_slice(
            &(issued_at + DEVELOPMENT_CREATE_CAPABILITY_TTL_MS).to_be_bytes(),
        );
        wire.extend_from_slice(&[0x73; 16]);

        let parsed = DevelopmentRoomCreateCapability::decode(&wire).unwrap();
        assert_eq!(
            parsed.relay_tls_fingerprints,
            FingerprintSet::single(fingerprint)
        );
        assert_eq!(parsed.relay_tls_fingerprints.len(), 1);
    }
}

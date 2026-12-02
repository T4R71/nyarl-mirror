//! Development-only room bootstrap protocol.
//!
//! This module closes the current transport-policy substitution path while the
//! full frozen `RoomGenesisCore` and two-step HPKE invite protocol are still
//! being implemented. These schemas are deliberately outside the production
//! v1 namespace and must never pass the formal release gate.

use crate::network::tls::{FingerprintSet, FINGERPRINT_LEN, FINGERPRINT_SET_SLOT_LEN};
use crate::transport_policy::TransportPolicy;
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
    let (host, port) = crate::network::endpoint::parse_host_port(addr)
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
        crate::network::endpoint::validate_direct_local_endpoint_import(host, port)?;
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


mod genesis;
pub use self::genesis::{DevelopmentRoomGenesisCore, SignedDevelopmentRoomGenesis};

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


mod invite;
pub use self::invite::{
    DevelopmentRoomInvite, DevelopmentRoomInviteCore, format_room_invite_code, parse_room_invite,
};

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
mod tests;

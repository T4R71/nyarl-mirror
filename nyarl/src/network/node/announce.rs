//! 地址通告（`UserMsg::AddressAnnounce`，wire 0x09）。
//!
//! 通告只能在已认证 1v1 会话内被接受：发布者身份取自会话握手时的身份公钥，
//! 签名覆盖「发布者 peer_id + 时间窗 + 地址列表」，地址项里的 peer_id 必须等于
//! 发布者 peer_id，否则该条被拒。过期或来源不明的通告一律丢弃。
//!
//! 每个地址项带 scope 标记（`EndpointScope`）：默认只通告同网段可直连的私网地址
//! 与中继 / Tor 端点，公网出口地址必须显式允许（`allow_public_endpoint`）才通告；
//! 接收侧同样默认丢弃公网条目，避免把成员的出口 IP 暴露给同一房间的其他人。

use crate::crypto::identity::Identity;
use crate::crypto::kdf::peer_id_from_pk;
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 签名域，避免与其他通告的签名互换
const ADDRESS_ANNOUNCE_DOMAIN: &[u8] = b"nyarl-development/address-announce/v1";
/// 通告有效期
pub const ADDRESS_ANNOUNCE_TTL_MS: u64 = 600_000;
/// 允许的签发时间前偏
pub const ADDRESS_ANNOUNCE_MAX_FUTURE_SKEW_MS: u64 = 300_000;
/// 每个 peer 最多保留的地址条数（超出拒绝）
pub const MAX_ANNOUNCED_ENDPOINTS: usize = 3;

/// 地址的作用域标记。它是通告的一部分：发送侧据此决定发不发，
/// 接收侧据此决定纳不纳入直连候选、排在第几位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EndpointScope {
    /// 同网段可直连：10/8、172.16/12、192.168/16、169.254/16、fc00::/7、fe80::/10
    Private,
    /// 公网可达地址：默认不通告、默认不接受
    Public,
    /// 中继端点：只有调用方显式标记才出现，不按网段判定
    Relay,
    /// Tor 隐藏服务地址（`.onion`）
    Tor,
}

impl EndpointScope {
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Private => 1,
            Self::Public => 2,
            Self::Relay => 3,
            Self::Tor => 4,
        }
    }

    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Private),
            2 => Some(Self::Public),
            3 => Some(Self::Relay),
            4 => Some(Self::Tor),
            _ => None,
        }
    }

    /// 连接尝试顺序：私网 → 中继 → Tor → 公网。
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::Private => 0,
            Self::Relay => 1,
            Self::Tor => 2,
            Self::Public => 3,
        }
    }

    /// 不受 `allow_public_endpoint` 限制、默认就可以通告的类别。
    #[must_use]
    pub const fn is_announced_by_default(self) -> bool {
        !matches!(self, Self::Public)
    }
}

/// 一份通告里的一个地址项：地址 + 归属 peer_id + scope。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncedEndpoint {
    pub addr: String,
    pub peer_id: [u8; 32],
    pub scope: EndpointScope,
}

/// 按地址网段判定 scope。
///
/// 回环、未指定、组播、广播地址不可通告，返回 `None`（不参与通告，也不进候选）。
/// 主机名无法按网段判定，一律按 `Public` 处理：只有显式允许时才通告。
/// `.onion` 是 Tor 隐藏服务地址，单独一类。
#[must_use]
pub fn classify_endpoint(addr: &str) -> Option<EndpointScope> {
    let (host, _port) = crate::network::tor::parse_host_port(addr).ok()?;
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.ends_with(".onion") {
        return Some(EndpointScope::Tor);
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => classify_ip(ip),
        Err(_) => Some(EndpointScope::Public),
    }
}

/// 按网段判定一个 IP 的 scope；不可通告的地址返回 `None`。
#[must_use]
pub fn classify_ip(ip: IpAddr) -> Option<EndpointScope> {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || classify_ipv6(v6),
            |v4| classify_ipv4(v4),
        ),
    }
}

fn classify_ipv4(ip: Ipv4Addr) -> Option<EndpointScope> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return None;
    }
    let [first, second, ..] = ip.octets();
    let private = first == 10
        || (first == 172 && (16..=31).contains(&second))
        || (first == 192 && second == 168)
        || (first == 169 && second == 254);
    Some(if private {
        EndpointScope::Private
    } else {
        EndpointScope::Public
    })
}

fn classify_ipv6(ip: Ipv6Addr) -> Option<EndpointScope> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    let octets = ip.octets();
    let unique_local = octets[0] & 0xfe == 0xfc; // fc00::/7
    let link_local = octets[0] == 0xfe && octets[1] & 0xc0 == 0x80; // fe80::/10
    Some(if unique_local || link_local {
        EndpointScope::Private
    } else {
        EndpointScope::Public
    })
}

/// 给本机地址打 scope 标记，并丢掉这次通告不该发的条目：
/// 回环与不可通告地址永远不发；公网地址只在 `allow_public` 为真时发。
/// 返回顺序按 `EndpointScope::priority()`（私网在前），调用方可以直接截断。
#[must_use]
pub fn tag_announceable(addrs: &[String], allow_public: bool) -> Vec<(String, EndpointScope)> {
    let mut tagged: Vec<(String, EndpointScope)> = addrs
        .iter()
        .filter_map(|addr| {
            let scope = classify_endpoint(addr)?;
            if scope == EndpointScope::Public && !allow_public {
                return None;
            }
            Some((addr.clone(), scope))
        })
        .collect();
    tagged.sort_by_key(|(_, scope)| scope.priority());
    tagged
}

/// 接收侧过滤与排序：`allow_public` 为假时丢弃 `Public` 条目并返回丢弃条数；
/// 留下来的按「私网 → 中继 → Tor → 公网」排序。
#[must_use]
pub fn filter_received(
    endpoints: &[AnnouncedEndpoint],
    allow_public: bool,
) -> (Vec<AnnouncedEndpoint>, usize) {
    let mut kept = Vec::with_capacity(endpoints.len());
    let mut ignored_public = 0usize;
    for endpoint in endpoints {
        if endpoint.scope == EndpointScope::Public && !allow_public {
            ignored_public += 1;
            continue;
        }
        kept.push(endpoint.clone());
    }
    kept.sort_by_key(|endpoint| endpoint.scope.priority());
    (kept, ignored_public)
}

/// 直连候选：只取私网与中继地址（私网在前）；Tor 与公网不进直连列表。
#[must_use]
pub fn direct_candidate_addrs(endpoints: &[AnnouncedEndpoint]) -> Vec<String> {
    let mut direct: Vec<&AnnouncedEndpoint> = endpoints
        .iter()
        .filter(|endpoint| {
            matches!(
                endpoint.scope,
                EndpointScope::Private | EndpointScope::Relay
            )
        })
        .collect();
    direct.sort_by_key(|endpoint| endpoint.scope.priority());
    direct
        .into_iter()
        .map(|endpoint| endpoint.addr.clone())
        .collect()
}

/// Tor 候选：`.onion` 地址。默认排在私网与中继之后。
#[must_use]
pub fn tor_candidate_addrs(endpoints: &[AnnouncedEndpoint]) -> Vec<String> {
    endpoints
        .iter()
        .filter(|endpoint| endpoint.scope == EndpointScope::Tor)
        .map(|endpoint| endpoint.addr.clone())
        .collect()
}

fn parse_endpoint(addr: &str) -> Result<(), String> {
    if addr.trim() != addr {
        return Err("地址不能带首尾空白".into());
    }
    let (host, port) = crate::network::tor::parse_host_port(addr)?;
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return Err("地址主机名必须是 1..253 个 ASCII 字节".into());
    }
    if host
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || matches!(byte, 0 | b'/'))
    {
        return Err("地址主机名含禁用字节".into());
    }
    if port == 0 {
        return Err("地址端口不能为 0".into());
    }
    Ok(())
}

/// 编码被签名的字段部分：
/// `issued:8 | expires:8 | count:1 | (scope:1 | len:2 | addr | peer_id:32)*`
pub fn encode_fields(
    issued_at_ms: u64,
    expires_at_ms: u64,
    endpoints: &[AnnouncedEndpoint],
) -> Result<Vec<u8>, String> {
    if endpoints.len() > MAX_ANNOUNCED_ENDPOINTS {
        return Err(format!(
            "一次最多通告 {MAX_ANNOUNCED_ENDPOINTS} 个地址，收到 {}",
            endpoints.len()
        ));
    }
    let mut out = Vec::with_capacity(17 + endpoints.len() * 49);
    out.extend_from_slice(&issued_at_ms.to_le_bytes());
    out.extend_from_slice(&expires_at_ms.to_le_bytes());
    out.push(u8::try_from(endpoints.len()).map_err(|_| "地址数量溢出".to_owned())?);
    for endpoint in endpoints {
        parse_endpoint(&endpoint.addr)?;
        out.push(endpoint.scope.to_byte());
        let bytes = endpoint.addr.as_bytes();
        out.extend_from_slice(
            &u16::try_from(bytes.len())
                .map_err(|_| "地址过长".to_owned())?
                .to_le_bytes(),
        );
        out.extend_from_slice(bytes);
        out.extend_from_slice(&endpoint.peer_id);
    }
    Ok(out)
}

fn read_header(fields: &[u8]) -> Result<(u64, u64, usize), String> {
    if fields.len() < 17 {
        return Err("地址通告被截断".into());
    }
    let issued_at_ms = u64::from_le_bytes(
        fields
            .get(..8)
            .ok_or("地址通告签发时间缺失")?
            .try_into()
            .map_err(|_| "地址通告签发时间无效")?,
    );
    let expires_at_ms = u64::from_le_bytes(
        fields
            .get(8..16)
            .ok_or("地址通告失效时间缺失")?
            .try_into()
            .map_err(|_| "地址通告失效时间无效")?,
    );
    let count = usize::from(*fields.get(16).ok_or("地址数量缺失")?);
    if count > MAX_ANNOUNCED_ENDPOINTS {
        return Err(format!(
            "一次最多通告 {MAX_ANNOUNCED_ENDPOINTS} 个地址，收到 {count}"
        ));
    }
    Ok((issued_at_ms, expires_at_ms, count))
}

fn read_address(fields: &[u8], position: usize) -> Result<(String, usize), String> {
    let len_end = position.checked_add(2).ok_or("地址长度溢出")?;
    let addr_len = usize::from(u16::from_le_bytes(
        fields
            .get(position..len_end)
            .ok_or("地址长度缺失")?
            .try_into()
            .map_err(|_| "地址长度无效")?,
    ));
    if addr_len == 0 {
        return Err("地址长度不能为 0".into());
    }
    let addr_end = len_end.checked_add(addr_len).ok_or("地址长度溢出")?;
    let addr = String::from_utf8(
        fields
            .get(len_end..addr_end)
            .ok_or("地址数据缺失")?
            .to_vec(),
    )
    .map_err(|_| "地址不是 UTF-8".to_owned())?;
    parse_endpoint(&addr)?;
    Ok((addr, addr_end))
}

fn read_peer_id(fields: &[u8], position: usize) -> Result<([u8; 32], usize), String> {
    let peer_end = position.checked_add(32).ok_or("地址长度溢出")?;
    let peer_id: [u8; 32] = fields
        .get(position..peer_end)
        .ok_or("地址归属 peer_id 缺失")?
        .try_into()
        .map_err(|_| "地址归属 peer_id 长度无效")?;
    Ok((peer_id, peer_end))
}

/// 新格式：每个地址项前多一个 scope 字节。
fn decode_fields_scoped(fields: &[u8]) -> Result<Vec<AnnouncedEndpoint>, String> {
    let (_, _, count) = read_header(fields)?;
    let mut position = 17usize;
    let mut endpoints = Vec::with_capacity(count);
    for _ in 0..count {
        let scope = EndpointScope::from_byte(*fields.get(position).ok_or("地址 scope 缺失")?)
            .ok_or("地址 scope 不在已知取值内")?;
        position = position.checked_add(1).ok_or("地址长度溢出")?;
        let (addr, next) = read_address(fields, position)?;
        let (peer_id, next) = read_peer_id(fields, next)?;
        endpoints.push(AnnouncedEndpoint {
            addr,
            peer_id,
            scope,
        });
        position = next;
    }
    if position != fields.len() {
        return Err("地址通告字段有多余字节".into());
    }
    Ok(endpoints)
}

/// 旧格式：没有 scope 字节，解析为 `Public`（默认被接收侧忽略）。
fn decode_fields_legacy(fields: &[u8]) -> Result<Vec<AnnouncedEndpoint>, String> {
    let (_, _, count) = read_header(fields)?;
    let mut position = 17usize;
    let mut endpoints = Vec::with_capacity(count);
    for _ in 0..count {
        let (addr, next) = read_address(fields, position)?;
        let (peer_id, next) = read_peer_id(fields, next)?;
        endpoints.push(AnnouncedEndpoint {
            addr,
            peer_id,
            scope: EndpointScope::Public,
        });
        position = next;
    }
    if position != fields.len() {
        return Err("地址通告字段有多余字节".into());
    }
    Ok(endpoints)
}

/// 解析字段部分，兼容没有 scope 字节的旧格式。
///
/// 版本号不变，按长度区分：先按新格式解析，不成立再按旧格式。这个判别是确定的：
/// 旧格式的 scope 位置上是地址长度的低字节，紧接着两字节按新格式会被读成
/// `(0x00, 地址首字节)`，即长度 ≥ 0x3000，必然越界失败；新格式的 scope 字节是
/// 1..=4，旧格式解析会把 `(scope, len_lo)` 当成地址长度 256..=1279，同样越界。
fn decode_fields(fields: &[u8]) -> Result<(u64, u64, Vec<AnnouncedEndpoint>), String> {
    let (issued_at_ms, expires_at_ms, _) = read_header(fields)?;
    let endpoints = decode_fields_scoped(fields)
        .or_else(|scoped_error| decode_fields_legacy(fields).map_err(|_| scoped_error))?;
    Ok((issued_at_ms, expires_at_ms, endpoints))
}

fn signature_message(publisher_peer_id: &[u8; 32], fields: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(ADDRESS_ANNOUNCE_DOMAIN.len() + 32 + fields.len());
    message.extend_from_slice(ADDRESS_ANNOUNCE_DOMAIN);
    message.extend_from_slice(publisher_peer_id);
    message.extend_from_slice(fields);
    message
}

/// 一份可直接放进 `UserMsg::AddressAnnounce` 的已签名通告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAddressAnnounce {
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub endpoints: Vec<AnnouncedEndpoint>,
    pub signature: [u8; 64],
}

/// 用本机身份为本机地址签名。
pub fn sign(
    identity: &Identity,
    endpoints: &[AnnouncedEndpoint],
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Result<SignedAddressAnnounce, String> {
    if expires_at_ms <= issued_at_ms {
        return Err("地址通告失效时间必须晚于签发时间".into());
    }
    let fields = encode_fields(issued_at_ms, expires_at_ms, endpoints)?;
    let publisher_peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
    let signature = identity.sign(&signature_message(&publisher_peer_id, &fields));
    Ok(SignedAddressAnnounce {
        issued_at_ms,
        expires_at_ms,
        endpoints: endpoints.to_vec(),
        signature: signature.to_bytes(),
    })
}

/// 用本机身份为「本机可达地址 + 本机 peer_id」签名，得到一条可发送的通告。
///
/// 地址先按网段打 scope 并过滤：公网地址只在 `allow_public_endpoint` 为真时通告
/// （见 [`tag_announceable`]）。没有任何可通告地址时返回 `None`（不发送空通告）。
#[must_use]
pub fn local_announce(
    identity: &Identity,
    addrs: &[String],
    now_ms: u64,
) -> Option<crate::network::node::types::UserMsg> {
    let tagged = tag_announceable(addrs, crate::store::config::allow_public_endpoint());
    local_announce_tagged(identity, &tagged, now_ms)
}

/// 用已打标的地址签名；`tagged` 为空时不发通告。
#[must_use]
pub fn local_announce_tagged(
    identity: &Identity,
    tagged: &[(String, EndpointScope)],
    now_ms: u64,
) -> Option<crate::network::node::types::UserMsg> {
    if tagged.is_empty() {
        return None;
    }
    let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
    let endpoints: Vec<AnnouncedEndpoint> = tagged
        .iter()
        .take(MAX_ANNOUNCED_ENDPOINTS)
        .map(|(addr, scope)| AnnouncedEndpoint {
            addr: addr.clone(),
            peer_id,
            scope: *scope,
        })
        .collect();
    let expires_at_ms = now_ms.checked_add(ADDRESS_ANNOUNCE_TTL_MS)?;
    let signed = sign(identity, &endpoints, now_ms, expires_at_ms).ok()?;
    Some(crate::network::node::types::UserMsg::AddressAnnounce {
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
        endpoints: signed.endpoints,
        signature: signed.signature,
    })
}

/// 编码为 wire 载荷（不含 0x09 类型字节）。
pub fn encode_payload(announce: &SignedAddressAnnounce) -> Vec<u8> {
    let mut out = encode_fields(
        announce.issued_at_ms,
        announce.expires_at_ms,
        &announce.endpoints,
    )
    .unwrap_or_default();
    out.extend_from_slice(&announce.signature);
    out
}

/// 把 wire 载荷切成「被签名的字段」与「签名」。
fn split_payload(body: &[u8]) -> Result<(&[u8], [u8; 64]), String> {
    if body.len() < 17 + 64 {
        return Err("地址通告被截断".into());
    }
    let fields_len = body.len() - 64;
    let fields = body.get(..fields_len).ok_or("地址通告字段缺失")?;
    let signature: [u8; 64] = body
        .get(fields_len..)
        .ok_or("地址通告签名缺失")?
        .try_into()
        .map_err(|_| "地址通告签名长度无效")?;
    Ok((fields, signature))
}

/// 解析 wire 载荷（不含 0x09 类型字节），做精确长度校验。
pub fn decode_payload(body: &[u8]) -> Result<SignedAddressAnnounce, String> {
    let (fields, signature) = split_payload(body)?;
    let (issued_at_ms, expires_at_ms, endpoints) = decode_fields(fields)?;
    Ok(SignedAddressAnnounce {
        issued_at_ms,
        expires_at_ms,
        endpoints,
        signature,
    })
}

/// 在已认证会话内校验一份通告。
///
/// `publisher_pk` 必须是本次会话握手确认过的对端身份公钥；返回值只含
/// 「地址项 peer_id == 发布者 peer_id」的条目。
pub fn accept(
    publisher_pk: &[u8; 32],
    body: &[u8],
    now_ms: u64,
) -> Result<SignedAddressAnnounce, String> {
    let (fields, signature) = split_payload(body)?;
    let announce = decode_payload(body)?;
    if announce.expires_at_ms <= now_ms {
        return Err("地址通告已过期".into());
    }
    let latest = now_ms
        .checked_add(ADDRESS_ANNOUNCE_MAX_FUTURE_SKEW_MS)
        .ok_or("地址通告时间上限溢出")?;
    if announce.issued_at_ms > latest {
        return Err("地址通告签发时间过于靠后".into());
    }
    let publisher_peer_id = peer_id_from_pk(publisher_pk);
    let verifying_key =
        VerifyingKey::from_bytes(publisher_pk).map_err(|_| "地址通告发布者公钥无效".to_owned())?;
    // 验签用收到的原始字段字节：旧格式没有 scope 字节，重编码会得到不同的字节。
    verifying_key
        .verify_strict(
            &signature_message(&publisher_peer_id, fields),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| "地址通告签名无效".to_owned())?;
    Ok(announce)
}

/// 只保留 peer_id 与发布者一致的地址条目（其余被拒）。
#[must_use]
pub fn bound_endpoints(
    announce: &SignedAddressAnnounce,
    publisher_pk: &[u8; 32],
) -> Vec<AnnouncedEndpoint> {
    let publisher_peer_id = peer_id_from_pk(publisher_pk);
    announce
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.peer_id == publisher_peer_id)
        .cloned()
        .collect()
}

/// 每个 peer 最多保留 `MAX_ANNOUNCED_ENDPOINTS` 条地址通告。
#[derive(Default)]
pub struct PeerAddressBook {
    entries: HashMap<String, Vec<AnnouncedEndpoint>>,
}

impl PeerAddressBook {
    /// 合并通告的地址；返回该 peer 当前保留的条数。超出上限时整份拒绝。
    pub fn insert(
        &mut self,
        peer_id_hex: &str,
        endpoints: Vec<AnnouncedEndpoint>,
    ) -> Result<usize, String> {
        let entry = self.entries.entry(peer_id_hex.to_owned()).or_default();
        let mut merged = entry.clone();
        for candidate in endpoints {
            if !merged
                .iter()
                .any(|existing| existing.addr == candidate.addr)
            {
                merged.push(candidate);
            }
        }
        merged.sort_by_key(|endpoint| endpoint.scope.priority());
        if merged.len() > MAX_ANNOUNCED_ENDPOINTS {
            return Err(format!(
                "每个 peer 最多保留 {MAX_ANNOUNCED_ENDPOINTS} 个地址，{} 已满",
                &peer_id_hex[..12.min(peer_id_hex.len())]
            ));
        }
        *entry = merged;
        Ok(entry.len())
    }

    #[must_use]
    pub fn get(&self, peer_id_hex: &str) -> &[AnnouncedEndpoint] {
        self.entries
            .get(peer_id_hex)
            .map_or(&[][..], |entry| entry.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Identity {
        Identity::from_seed(&[byte; 32]).expect("identity")
    }

    fn endpoint(addr: &str, peer_id: [u8; 32]) -> AnnouncedEndpoint {
        AnnouncedEndpoint {
            addr: addr.to_owned(),
            peer_id,
            scope: EndpointScope::Private,
        }
    }

    fn scoped(addr: &str, peer_id: [u8; 32], scope: EndpointScope) -> AnnouncedEndpoint {
        AnnouncedEndpoint {
            addr: addr.to_owned(),
            peer_id,
            scope,
        }
    }

    #[test]
    fn address_announce_roundtrips_through_the_codec() {
        let identity = key(0x21);
        let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
        let endpoints = vec![
            endpoint("192.168.1.9:9001", peer_id),
            scoped("[fd00::1]:9002", peer_id, EndpointScope::Private),
        ];
        let announce = sign(&identity, &endpoints, 1_000, 61_000).expect("sign");
        let body = encode_payload(&announce);
        let decoded = decode_payload(&body).expect("decode");
        assert_eq!(decoded, announce);
        let accepted = accept(identity.verifying_key.as_bytes(), &body, 30_000).expect("accept");
        assert_eq!(accepted.endpoints, endpoints);
    }

    #[test]
    fn private_ranges_are_classified_as_private() {
        for private in [
            "10.0.0.5:9001",
            "10.255.255.254:9001",
            "172.16.0.1:9001",
            "172.31.255.254:9001",
            "192.168.0.1:9001",
            "192.168.255.255:9001",
            "169.254.10.10:9001",
            "[fc00::1]:9001",
            "[fd12:3456:789a::1]:9001",
            "[fe80::1]:9001",
            "[::ffff:192.168.1.10]:9001",
        ] {
            assert_eq!(
                classify_endpoint(private),
                Some(EndpointScope::Private),
                "{private} 必须判为私网"
            );
        }
        for public in [
            "8.8.8.8:9001",
            "1.1.1.1:9001",
            "172.32.0.1:9001",
            "172.15.255.255:9001",
            "192.169.0.1:9001",
            "100.64.0.1:9001",
            "169.253.0.1:9001",
            "[2001:4860:4860::8888]:9001",
            "[fec0::1]:9001",
            "relay.example.com:9001",
        ] {
            assert_eq!(
                classify_endpoint(public),
                Some(EndpointScope::Public),
                "{public} 必须判为公网"
            );
        }
        for tor in ["peer.onion:9001", "abcdef.onion:9001"] {
            assert_eq!(classify_endpoint(tor), Some(EndpointScope::Tor), "{tor}");
        }
        for rejected in [
            "127.0.0.1:9001",
            "[::1]:9001",
            "0.0.0.0:9001",
            "[::]:9001",
            "224.0.0.1:9001",
            "255.255.255.255:9001",
            "[ff02::1]:9001",
        ] {
            assert_eq!(
                classify_endpoint(rejected),
                None,
                "{rejected} 不可通告"
            );
        }
    }

    #[test]
    fn default_announce_omits_public_endpoints() {
        let identity = key(0x31);
        let addrs = vec![
            "8.8.8.8:9001".to_owned(),
            "192.168.1.9:9001".to_owned(),
            "203.0.113.7:9002".to_owned(),
        ];
        let tagged = tag_announceable(&addrs, false);
        assert_eq!(
            tagged,
            vec![("192.168.1.9:9001".to_owned(), EndpointScope::Private)]
        );
        let announce = local_announce_tagged(&identity, &tagged, 1_000).expect("announce");
        let crate::network::node::types::UserMsg::AddressAnnounce { endpoints, .. } = &announce
        else {
            panic!("必须是地址通告");
        };
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].addr, "192.168.1.9:9001");
        assert_eq!(endpoints[0].scope, EndpointScope::Private);
        assert!(!endpoints.iter().any(|e| e.scope == EndpointScope::Public));
        // 全是公网地址时默认一条都不发
        assert!(tag_announceable(&addrs[..1], false).is_empty());
        assert!(local_announce_tagged(&identity, &[], 1_000).is_none());
    }

    #[test]
    fn allow_public_endpoint_includes_public_endpoints() {
        let identity = key(0x32);
        let addrs = vec![
            "8.8.8.8:9001".to_owned(),
            "192.168.1.9:9001".to_owned(),
            "abcdef.onion:9002".to_owned(),
        ];
        let tagged = tag_announceable(&addrs, true);
        // 私网在前，Tor 次之，公网最后
        assert_eq!(
            tagged,
            vec![
                ("192.168.1.9:9001".to_owned(), EndpointScope::Private),
                ("abcdef.onion:9002".to_owned(), EndpointScope::Tor),
                ("8.8.8.8:9001".to_owned(), EndpointScope::Public),
            ]
        );
        let announce = local_announce_tagged(&identity, &tagged, 1_000).expect("announce");
        let crate::network::node::types::UserMsg::AddressAnnounce { endpoints, .. } = &announce
        else {
            panic!("必须是地址通告");
        };
        assert_eq!(endpoints.len(), 3);
        assert!(endpoints.iter().any(|e| e.scope == EndpointScope::Public));
        // 允许公网时签出来的字节能被对端解析回同样的 scope
        let body = encode_payload(&SignedAddressAnnounce {
            issued_at_ms: 1_000,
            expires_at_ms: 61_000,
            endpoints: endpoints.clone(),
            signature: [0u8; 64],
        });
        let decoded = decode_payload(&body).expect("decode");
        assert_eq!(decoded.endpoints, *endpoints);
    }

    #[test]
    fn legacy_announce_without_scope_is_treated_as_public() {
        let identity = key(0x33);
        let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
        let addrs = ["192.168.1.9:9001", "a:1"];
        let mut fields = Vec::new();
        fields.extend_from_slice(&1_000u64.to_le_bytes());
        fields.extend_from_slice(&61_000u64.to_le_bytes());
        fields.push(u8::try_from(addrs.len()).expect("count"));
        for addr in addrs {
            let bytes = addr.as_bytes();
            fields.extend_from_slice(&u16::try_from(bytes.len()).expect("len").to_le_bytes());
            fields.extend_from_slice(bytes);
            fields.extend_from_slice(&peer_id);
        }
        let signature = identity.sign(&signature_message(&peer_id, &fields)).to_bytes();
        let mut body = fields.clone();
        body.extend_from_slice(&signature);

        let accepted = accept(identity.verifying_key.as_bytes(), &body, 30_000)
            .expect("旧格式仍可解析并验签");
        assert_eq!(accepted.endpoints.len(), 2);
        assert!(accepted
            .endpoints
            .iter()
            .all(|e| e.scope == EndpointScope::Public));

        let bound = bound_endpoints(&accepted, identity.verifying_key.as_bytes());
        let (kept, ignored) = filter_received(&bound, false);
        assert!(kept.is_empty(), "旧格式默认一条都不接受: {kept:?}");
        assert_eq!(ignored, 2);
        assert!(direct_candidate_addrs(&kept).is_empty());
        // 本地显式允许公网时才保留
        let (kept, ignored) = filter_received(&bound, true);
        assert_eq!(kept.len(), 2);
        assert_eq!(ignored, 0);
    }

    /// 旧客户端只能读「没有 scope 字节」的条目。新帧在旧读法下 scope 字节与长度
    /// 低字节错位，长度会变成 ≥ 0x3000 而越界 —— 必须被旧读法明确拒绝（不是误读成别的地址）。
    #[test]
    fn legacy_reader_rejects_the_scoped_frame() {
        fn legacy_reader(fields: &[u8]) -> Result<Vec<String>, String> {
            let (_, _, count) = read_header(fields)?;
            let mut position = 17usize;
            let mut addrs = Vec::new();
            for _ in 0..count {
                let (addr, next) = read_address(fields, position)?;
                let (_, next) = read_peer_id(fields, next)?;
                addrs.push(addr);
                position = next;
            }
            if position != fields.len() {
                return Err("多余字节".into());
            }
            Ok(addrs)
        }

        let identity = key(0x34);
        let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
        let announce = sign(
            &identity,
            &[endpoint("192.168.1.9:9001", peer_id)],
            1_000,
            61_000,
        )
        .expect("sign");
        let body = encode_payload(&announce);
        let fields = body
            .get(..body.len().checked_sub(64).expect("signature"))
            .expect("fields");
        assert_eq!(
            legacy_reader(fields),
            Err("地址数据缺失".to_owned()),
            "旧读法必须拒绝带 scope 的新帧"
        );
        // 同一个旧读法能读自己那一代帧（对照，证明拒绝的原因是格式差异而不是读法写错）
        let mut legacy_fields = Vec::new();
        legacy_fields.extend_from_slice(&1_000u64.to_le_bytes());
        legacy_fields.extend_from_slice(&61_000u64.to_le_bytes());
        legacy_fields.push(1);
        let legacy_addr = b"192.168.1.9:9001";
        legacy_fields.extend_from_slice(
            &u16::try_from(legacy_addr.len())
                .expect("地址长度")
                .to_le_bytes(),
        );
        legacy_fields.extend_from_slice(legacy_addr);
        legacy_fields.extend_from_slice(&peer_id);
        assert_eq!(
            legacy_reader(&legacy_fields),
            Ok(vec!["192.168.1.9:9001".to_owned()])
        );
        // 新读法对旧帧仍然可用（回落分支）
        assert_eq!(
            decode_fields(&legacy_fields).expect("旧帧必须能读").2[0].scope,
            EndpointScope::Public
        );
    }

    #[test]
    fn received_candidates_are_filtered_and_ordered() {
        let peer_id = [0x11; 32];
        let endpoints = vec![
            scoped("8.8.8.8:9001", peer_id, EndpointScope::Public),
            scoped("peer.onion:9002", peer_id, EndpointScope::Tor),
            scoped("relay.example.com:9003", peer_id, EndpointScope::Relay),
            scoped("10.0.0.5:9004", peer_id, EndpointScope::Private),
        ];
        // 默认：丢掉公网，其余按 私网 → 中继 → Tor 排序
        let (kept, ignored) = filter_received(&endpoints, false);
        assert_eq!(ignored, 1);
        assert_eq!(
            kept.iter()
                .map(|e| (e.addr.as_str(), e.scope))
                .collect::<Vec<_>>(),
            vec![
                ("10.0.0.5:9004", EndpointScope::Private),
                ("relay.example.com:9003", EndpointScope::Relay),
                ("peer.onion:9002", EndpointScope::Tor),
            ]
        );
        // 直连候选只要私网与中继，Tor 与公网不进直连列表
        assert_eq!(
            direct_candidate_addrs(&kept),
            vec!["10.0.0.5:9004".to_owned(), "relay.example.com:9003".to_owned()]
        );
        assert_eq!(tor_candidate_addrs(&kept), vec!["peer.onion:9002".to_owned()]);
        // 允许公网后公网条目排在最后，仍不进直连候选
        let (kept, ignored) = filter_received(&endpoints, true);
        assert_eq!(ignored, 0);
        assert_eq!(kept.last().map(|e| e.scope), Some(EndpointScope::Public));
        assert_eq!(direct_candidate_addrs(&kept).len(), 2);
    }

    #[test]
    fn announce_from_a_forged_publisher_is_rejected() {
        let real = key(0x21);
        let attacker = key(0x22);
        let real_peer_id = peer_id_from_pk(real.verifying_key.as_bytes());
        // 攻击者用自己的私钥签名，但谎称是 real 的地址通告
        let announce = sign(
            &attacker,
            &[endpoint("10.0.0.5:9001", real_peer_id)],
            1_000,
            61_000,
        )
        .expect("sign");
        let body = encode_payload(&announce);
        let error = accept(real.verifying_key.as_bytes(), &body, 30_000)
            .expect_err("伪造来源必须被丢弃");
        assert!(error.contains("签名"), "{error}");
    }

    #[test]
    fn expired_announce_is_dropped() {
        let identity = key(0x23);
        let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
        let announce = sign(&identity, &[endpoint("10.0.0.5:9001", peer_id)], 1_000, 2_000)
            .expect("sign");
        let body = encode_payload(&announce);
        let error = accept(identity.verifying_key.as_bytes(), &body, 2_000)
            .expect_err("过期通告必须丢弃");
        assert!(error.contains("过期"), "{error}");
    }

    #[test]
    fn endpoints_not_bound_to_the_publisher_are_dropped() {
        let identity = key(0x24);
        let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
        let stranger = [0x7f; 32];
        let endpoints = vec![
            endpoint("10.0.0.5:9001", peer_id),
            endpoint("10.0.0.6:9002", stranger),
        ];
        let announce = sign(&identity, &endpoints, 1_000, 61_000).expect("sign");
        let body = encode_payload(&announce);
        let accepted = accept(identity.verifying_key.as_bytes(), &body, 30_000).expect("accept");
        let bound = bound_endpoints(&accepted, identity.verifying_key.as_bytes());
        assert_eq!(bound, vec![endpoint("10.0.0.5:9001", peer_id)]);
    }

    #[test]
    fn more_than_three_endpoints_are_rejected() {
        let identity = key(0x25);
        let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
        let endpoints = vec![
            endpoint("10.0.0.5:9001", peer_id),
            endpoint("10.0.0.6:9002", peer_id),
            endpoint("10.0.0.7:9003", peer_id),
            endpoint("10.0.0.8:9004", peer_id),
        ];
        let error = sign(&identity, &endpoints, 1_000, 61_000).expect_err("超过 3 条必须拒绝");
        assert!(error.contains('3'), "{error}");
    }

    #[test]
    fn truncated_or_padded_payloads_are_rejected() {
        let identity = key(0x26);
        let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
        let announce = sign(&identity, &[endpoint("10.0.0.5:9001", peer_id)], 1_000, 61_000)
            .expect("sign");
        let body = encode_payload(&announce);
        let mut short = body.clone();
        short.pop();
        assert!(decode_payload(&short).is_err());
        let mut long = body;
        long.push(0x00);
        // 尾部多出的字节会被当作签名的一部分，长度校验必须拒绝
        assert!(decode_payload(&long).is_err());
    }

    #[test]
    fn peer_address_book_caps_at_three_and_ignores_duplicates() {
        let mut book = PeerAddressBook::default();
        let peer = "a".repeat(64);
        let peer_id = [0x01; 32];
        assert_eq!(
            book.insert(
                &peer,
                vec![
                    endpoint("10.0.0.5:9001", peer_id),
                    endpoint("10.0.0.6:9002", peer_id),
                ]
            )
            .expect("insert"),
            2
        );
        assert_eq!(
            book.insert(&peer, vec![endpoint("10.0.0.5:9001", peer_id)])
                .expect("duplicate"),
            2
        );
        assert_eq!(
            book.insert(&peer, vec![endpoint("10.0.0.7:9003", peer_id)])
                .expect("third"),
            3
        );
        let error = book
            .insert(&peer, vec![endpoint("10.0.0.8:9004", peer_id)])
            .expect_err("第四条必须拒绝");
        assert!(error.contains('3'), "{error}");
        assert_eq!(book.get(&peer).len(), 3);
    }
}

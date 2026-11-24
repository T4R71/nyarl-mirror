//! 地址通告（`UserMsg::AddressAnnounce`，wire 0x09）。
//!
//! 通告只能在已认证 1v1 会话内被接受：发布者身份取自会话握手时的身份公钥，
//! 签名覆盖「发布者 peer_id + 时间窗 + 地址列表」，地址项里的 peer_id 必须等于
//! 发布者 peer_id，否则该条被拒。过期或来源不明的通告一律丢弃。

use crate::crypto::identity::Identity;
use crate::crypto::kdf::peer_id_from_pk;
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::HashMap;

/// 签名域，避免与其他通告的签名互换
const ADDRESS_ANNOUNCE_DOMAIN: &[u8] = b"nyarl-development/address-announce/v1";
/// 通告有效期
pub const ADDRESS_ANNOUNCE_TTL_MS: u64 = 600_000;
/// 允许的签发时间前偏
pub const ADDRESS_ANNOUNCE_MAX_FUTURE_SKEW_MS: u64 = 300_000;
/// 每个 peer 最多保留的地址条数（超出拒绝）
pub const MAX_ANNOUNCED_ENDPOINTS: usize = 3;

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

/// 编码被签名的字段部分：`issued:8 | expires:8 | count:1 | (len:2|addr|peer_id:32)*`
pub fn encode_fields(
    issued_at_ms: u64,
    expires_at_ms: u64,
    endpoints: &[(String, [u8; 32])],
) -> Result<Vec<u8>, String> {
    if endpoints.len() > MAX_ANNOUNCED_ENDPOINTS {
        return Err(format!(
            "一次最多通告 {MAX_ANNOUNCED_ENDPOINTS} 个地址，收到 {}",
            endpoints.len()
        ));
    }
    let mut out = Vec::with_capacity(17 + endpoints.len() * 48);
    out.extend_from_slice(&issued_at_ms.to_le_bytes());
    out.extend_from_slice(&expires_at_ms.to_le_bytes());
    out.push(u8::try_from(endpoints.len()).map_err(|_| "地址数量溢出".to_owned())?);
    for (addr, peer_id) in endpoints {
        parse_endpoint(addr)?;
        let bytes = addr.as_bytes();
        out.extend_from_slice(
            &u16::try_from(bytes.len())
                .map_err(|_| "地址过长".to_owned())?
                .to_le_bytes(),
        );
        out.extend_from_slice(bytes);
        out.extend_from_slice(peer_id);
    }
    Ok(out)
}

fn decode_fields(fields: &[u8]) -> Result<(u64, u64, Vec<(String, [u8; 32])>), String> {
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
    let mut position = 17usize;
    let mut endpoints = Vec::with_capacity(count);
    for _ in 0..count {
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
        let peer_end = addr_end.checked_add(32).ok_or("地址长度溢出")?;
        let peer_id: [u8; 32] = fields
            .get(addr_end..peer_end)
            .ok_or("地址归属 peer_id 缺失")?
            .try_into()
            .map_err(|_| "地址归属 peer_id 长度无效")?;
        endpoints.push((addr, peer_id));
        position = peer_end;
    }
    if position != fields.len() {
        return Err("地址通告字段有多余字节".into());
    }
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
    pub endpoints: Vec<(String, [u8; 32])>,
    pub signature: [u8; 64],
}

/// 用本机身份为本机地址签名。
pub fn sign(
    identity: &Identity,
    endpoints: &[(String, [u8; 32])],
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
/// 没有任何可达地址时返回 `None`（不发送空通告）。
#[must_use]
pub fn local_announce(
    identity: &Identity,
    addrs: &[String],
    now_ms: u64,
) -> Option<crate::network::node::types::UserMsg> {
    if addrs.is_empty() {
        return None;
    }
    let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
    let endpoints: Vec<(String, [u8; 32])> = addrs
        .iter()
        .take(MAX_ANNOUNCED_ENDPOINTS)
        .map(|addr| (addr.clone(), peer_id))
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

/// 解析 wire 载荷（不含 0x09 类型字节），做精确长度校验。
pub fn decode_payload(body: &[u8]) -> Result<SignedAddressAnnounce, String> {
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
    let fields = encode_fields(
        announce.issued_at_ms,
        announce.expires_at_ms,
        &announce.endpoints,
    )?;
    let verifying_key = VerifyingKey::from_bytes(publisher_pk)
        .map_err(|_| "地址通告发布者公钥无效".to_owned())?;
    verifying_key
        .verify_strict(
            &signature_message(&publisher_peer_id, &fields),
            &Signature::from_bytes(&announce.signature),
        )
        .map_err(|_| "地址通告签名无效".to_owned())?;
    Ok(announce)
}

/// 只保留 peer_id 与发布者一致的地址条目（其余被拒）。
#[must_use]
pub fn bound_endpoints(
    announce: &SignedAddressAnnounce,
    publisher_pk: &[u8; 32],
) -> Vec<(String, [u8; 32])> {
    let publisher_peer_id = peer_id_from_pk(publisher_pk);
    announce
        .endpoints
        .iter()
        .filter(|(_, peer_id)| peer_id == &publisher_peer_id)
        .cloned()
        .collect()
}

/// 每个 peer 最多保留 `MAX_ANNOUNCED_ENDPOINTS` 条地址通告。
#[derive(Default)]
pub struct PeerAddressBook {
    entries: HashMap<String, Vec<(String, [u8; 32])>>,
}

impl PeerAddressBook {
    /// 合并通告的地址；返回该 peer 当前保留的条数。超出上限时整份拒绝。
    pub fn insert(
        &mut self,
        peer_id_hex: &str,
        endpoints: Vec<(String, [u8; 32])>,
    ) -> Result<usize, String> {
        let entry = self.entries.entry(peer_id_hex.to_owned()).or_default();
        let mut merged = entry.clone();
        for candidate in endpoints {
            if !merged.iter().any(|existing| existing.0 == candidate.0) {
                merged.push(candidate);
            }
        }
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
    pub fn get(&self, peer_id_hex: &str) -> &[(String, [u8; 32])] {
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

    fn endpoint(addr: &str, peer_id: [u8; 32]) -> (String, [u8; 32]) {
        (addr.to_owned(), peer_id)
    }

    #[test]
    fn address_announce_roundtrips_through_the_codec() {
        let identity = key(0x21);
        let peer_id = peer_id_from_pk(identity.verifying_key.as_bytes());
        let endpoints = vec![
            endpoint("192.168.1.9:9001", peer_id),
            endpoint("[fd00::1]:9002", peer_id),
        ];
        let announce = sign(&identity, &endpoints, 1_000, 61_000).expect("sign");
        let body = encode_payload(&announce);
        let decoded = decode_payload(&body).expect("decode");
        assert_eq!(decoded, announce);
        let accepted =
            accept(identity.verifying_key.as_bytes(), &body, 30_000).expect("accept");
        assert_eq!(accepted.endpoints, endpoints);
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

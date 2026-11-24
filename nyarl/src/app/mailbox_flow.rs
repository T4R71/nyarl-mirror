//! mailbox_flow — 1v1 信箱的客户端编排
//!
//! 这一层把「谁有信箱密钥、用哪个中继、什么时候投递/拉取」串起来，
//! 真正的网络动作交给节点（`NetCmd::MailboxSend` / `MailboxPoll`）。
//!
//! - PMK 由 1v1 握手派生（`NetEvent::PeerMailboxPmk`），按 peer 持久化在
//!   auth 键空间的 `mbox_pmk:<peer_id_hex>` 下；重启后可直接读回。
//! - 中继取「与该 peer 共享的房间」上的中继（房间成员的房间），
//!   没有共享房间就没有邮箱：那是明确的降级路径，会给出可见提示。
//! - 收到在线消息后先拉信箱再继续；ACK 由节点在取回后立即做。

use crate::app::types::App;
use crate::network::node::{NetCmd, UserMsg};
use crate::store::storage::AppStorage;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// PMK 在 auth 键空间里的键前缀
const PMK_KEY_PREFIX: &str = "mbox_pmk:";
/// 同一对端两次自动拉取的最小间隔（毫秒）：避免每来一条在线消息就打一次中继
const AUTO_POLL_COOLDOWN_MS: u64 = 30_000;

/// 一个对端的信箱路由：共享房间决定中继与信任锚
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxRoute {
    /// 与对端共享的房间（用于取中继长期签名公钥）
    pub room_id: [u8; 32],
    /// 中继管理端口地址
    pub relay_addr: String,
    /// 中继 TLS 指纹
    pub tls_fingerprint: [u8; 32],
    /// 该房间是否要求走 Tor
    pub use_tor: bool,
}

fn pmk_key(peer_id_hex: &str) -> String {
    format!("{PMK_KEY_PREFIX}{peer_id_hex}")
}

/// 持久化一把 PMK。
///
/// # Errors
///
/// 存储不可用或写入失败时返回错误（调用方负责给出可见提示）。
pub fn store_pmk(app: &App, peer_id_hex: &str, pmk: &[u8; 32]) -> Result<(), String> {
    let storage = app
        .storage
        .as_ref()
        .ok_or_else(|| "本地存储未解锁，信箱密钥无法保存".to_owned())?;
    let key = pmk_key(peer_id_hex);
    AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
        tx.insert(ks, key.as_bytes(), pmk);
        Ok(())
    })
    .map_err(|e| format!("写入信箱密钥失败: {e}"))
}

/// 读回一把 PMK。
#[must_use]
pub fn load_pmk(app: &App, peer_id_hex: &str) -> Option<[u8; 32]> {
    let storage = app.storage.as_ref()?;
    let key = pmk_key(peer_id_hex);
    AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
        snap.get(ks, key.as_bytes())
            .map(|opt| opt.map(|value| value.as_ref().to_vec()))
            .map_err(|e| crate::error::PqcError::Storage(format!("get: {e}")))
    })
    .ok()
    .flatten()
    .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
}

/// 列出全部已持久化的 PMK（重启后按标签补拉的入口）。
#[must_use]
pub fn list_pmks(app: &App) -> Vec<(String, [u8; 32])> {
    let Some(storage) = app.storage.as_ref() else {
        return Vec::new();
    };
    let prefix = PMK_KEY_PREFIX.as_bytes().to_vec();
    let rows = AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
        Ok(snap
            .prefix(ks, prefix.as_slice())
            .filter_map(|item| item.into_inner().ok())
            .map(|(key, value)| (key.to_vec(), value.to_vec()))
            .collect::<Vec<_>>())
    })
    .unwrap_or_default();
    rows.into_iter()
        .filter_map(|(key, value)| {
            let peer = std::str::from_utf8(key.get(PMK_KEY_PREFIX.len()..)?)
                .ok()?
                .to_owned();
            let pmk = <[u8; 32]>::try_from(value.as_slice()).ok()?;
            Some((peer, pmk))
        })
        .collect()
}

/// 找与该 peer 共享的中继：房间必须是已知成员、且有中继地址与指纹。
///
/// 按 room_id 排序取第一个，保证收发两侧重启后选到同一个中继。
#[must_use]
pub fn relay_for_peer(app: &mut App, peer_id_hex: &str) -> Option<MailboxRoute> {
    let mut rooms: Vec<[u8; 32]> = app
        .room
        .authorized_mls_peers
        .keys()
        .filter(|(_room, peer)| peer == peer_id_hex)
        .map(|(room, _peer)| *room)
        .collect();
    rooms.sort_unstable();
    rooms.dedup();
    for room_id in rooms {
        let Some(relay_addr) = app.room.room_relays.get(&room_id).cloned() else {
            continue;
        };
        if relay_addr.is_empty() {
            continue;
        }
        let Some(tls_fingerprint) = app.room.room_relay_fingerprints.get(&room_id).copied() else {
            continue;
        };
        let use_tor = crate::service::room::required_room_transport_policy(app, &room_id)
            .map_or(false, |policy| policy.requires_tor());
        return Some(MailboxRoute {
            room_id,
            relay_addr,
            tls_fingerprint,
            use_tor,
        });
    }
    None
}

/// 把一条消息按标签投递到对端信箱。
///
/// # Errors
///
/// 没有 PMK、没有共享中继、或节点命令通道不可用时返回错误。
pub fn deposit(app: &mut App, peer_id_hex: &str, msg: &UserMsg) -> Result<(), String> {
    let pmk = load_pmk(app, peer_id_hex).ok_or_else(|| {
        format!(
            "对端 {} 没有信箱密钥（未曾完成 1v1 握手），只能在线投递",
            short(peer_id_hex)
        )
    })?;
    let route = relay_for_peer(app, peer_id_hex).ok_or_else(|| {
        format!(
            "与对端 {} 没有共享房间，找不到承载信箱的中继，只能在线投递",
            short(peer_id_hex)
        )
    })?;
    let cmd_tx = app
        .net
        .cmd_tx
        .as_ref()
        .ok_or_else(|| "网络节点未启动，信箱投递不可用".to_owned())?;
    cmd_tx
        .send(NetCmd::MailboxSend {
            peer_id_hex: peer_id_hex.to_owned(),
            pmk,
            room_id: route.room_id,
            relay_addr: route.relay_addr,
            tls_fingerprint: route.tls_fingerprint,
            plaintext: crate::network::node::encode_user_payload(msg),
            use_tor: route.use_tor,
        })
        .map_err(|_e| "网络节点已停止，信箱投递不可用".to_owned())
}

/// 请求节点拉取并 ACK 对端信箱里的行。
///
/// # Errors
///
/// 没有 PMK、没有共享中继、或节点命令通道不可用时返回错误。
pub fn poll(app: &mut App, peer_id_hex: &str) -> Result<(), String> {
    let pmk = load_pmk(app, peer_id_hex)
        .ok_or_else(|| format!("对端 {} 没有信箱密钥，跳过拉取", short(peer_id_hex)))?;
    let route = relay_for_peer(app, peer_id_hex)
        .ok_or_else(|| format!("与对端 {} 没有共享中继，跳过拉取", short(peer_id_hex)))?;
    let cmd_tx = app
        .net
        .cmd_tx
        .as_ref()
        .ok_or_else(|| "网络节点未启动，信箱拉取不可用".to_owned())?;
    cmd_tx
        .send(NetCmd::MailboxPoll {
            peer_id_hex: peer_id_hex.to_owned(),
            pmk,
            room_id: route.room_id,
            relay_addr: route.relay_addr,
            tls_fingerprint: route.tls_fingerprint,
            use_tor: route.use_tor,
        })
        .map_err(|_e| "网络节点已停止，信箱拉取不可用".to_owned())
}

fn cooldowns() -> &'static Mutex<HashMap<String, u64>> {
    static COOLDOWNS: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    COOLDOWNS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_ms() -> u64 {
    crate::room_protocol::unix_time_ms().unwrap_or(0)
}

/// 同一句提示是否该显示：同一文本第一次返回 true，随后返回 false。
///
/// 用于「离线投递不可用」这类会对每条消息重复出现的原因，避免刷屏。
pub fn notice_once(reason: &str) -> bool {
    static NOTICED: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
    let list = NOTICED.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = match list.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.iter().any(|seen| seen == reason) {
        return false;
    }
    if guard.len() < 64 {
        guard.push(reason.to_owned());
    }
    true
}

/// 自动拉取（带冷却）：同一对端 30 秒内只拉一次。
///
/// 返回是否真的发出了拉取命令。
pub fn poll_throttled(app: &mut App, peer_id_hex: &str) -> bool {
    let now = now_ms();
    {
        let mut guard = match cooldowns().lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(last) = guard.get(peer_id_hex) {
            if now.saturating_sub(*last) < AUTO_POLL_COOLDOWN_MS {
                return false;
            }
        }
        guard.insert(peer_id_hex.to_owned(), now);
    }
    poll(app, peer_id_hex).is_ok()
}

/// 启动后按已持久化的 PMK 补拉一轮（跨重启不丢信箱里的消息）。
///
/// 返回成功发出的拉取请求数。
pub fn poll_all_known(app: &mut App) -> usize {
    let mut sent = 0usize;
    for (peer, _pmk) in list_pmks(app) {
        if poll_throttled(app, &peer) {
            sent = sent.saturating_add(1);
        }
    }
    sent
}

fn short(peer_id_hex: &str) -> &str {
    peer_id_hex.get(..16).unwrap_or(peer_id_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmk_key_is_prefixed_by_peer() {
        assert_eq!(pmk_key("ab"), "mbox_pmk:ab");
        assert!(pmk_key("ab").starts_with(PMK_KEY_PREFIX));
    }

    #[test]
    fn short_peer_id_is_truncated_to_16_chars() {
        let peer = "0123456789abcdef0123456789abcdef";
        assert_eq!(short(peer), "0123456789abcdef");
        assert_eq!(short("ab"), "ab");
    }
}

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
use crate::network::mailbox::{self, MailboxError};
use crate::network::node::{NetCmd, UserMsg};
use crate::store::storage::AppStorage;
use std::collections::{HashMap, HashSet};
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
    pub tls_fingerprint: crate::network::tls::FingerprintSet,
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

// ── 房间（群）消息的离线扇出 ──

/// 一份房间离线投递计划：同一条房间密文要写进哪些成员的信箱。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomFanoutPlan {
    /// 实际收件人 `(peer_id, PMK)`，长度不会超过单次扇出上限
    pub recipients: Vec<([u8; 32], [u8; 32])>,
    /// 与收件人一一对应的标签（按天派生，同一成员只算一个）
    pub tags: Vec<[u8; mailbox::TAG_LEN]>,
    /// 没有 PMK 而被跳过的成员（从未建立 1v1，不得用可预测值代替）
    pub skipped_without_pmk: Vec<String>,
    /// 参与本次扇出的成员数（不含自身，含跳过的与超限的）
    pub group_size: usize,
    /// 超过单次上限而未覆盖的成员数
    pub over_cap: usize,
}

impl RoomFanoutPlan {
    /// 降级错误：超限时给出明确的机器可读结果，不靠“少投几个”静默收场。
    #[must_use]
    pub fn degrade_error(&self) -> Option<MailboxError> {
        if self.over_cap == 0 {
            return None;
        }
        Some(MailboxError::RoomFanoutDegraded {
            covered: self.recipients.len(),
            total: self.group_size,
        })
    }
}

/// 算一份扇出计划：成员列表来自 MLS 树，PMK 来自持久化存储。
///
/// 规则：
/// - 成员按 peer id 排序后依次取，**前 N 个人** 的取法在每次发送时一致；
/// - 没有 PMK 的成员跳过并单独计数，不用任何可预测值顶替；
/// - 超过 [`mailbox::MAX_TAGS_PER_PUT`] 只覆盖前 N 人，并把差额记在 `over_cap` 上。
///
/// # Errors
///
/// 成员 peer id 不是 32 字节 hex、或标签派生失败时返回错误。
pub fn plan_room_fanout(
    self_peer_id_hex: &str,
    room_id: &[u8; 32],
    now_ms: u64,
    members: &[String],
    pmks: &HashMap<String, [u8; 32]>,
) -> Result<RoomFanoutPlan, MailboxError> {
    let mut ordered: Vec<String> = members
        .iter()
        .filter(|member| member.as_str() != self_peer_id_hex)
        .cloned()
        .collect();
    ordered.sort_unstable();
    ordered.dedup();

    let mut skipped_without_pmk: Vec<String> = Vec::new();
    let mut candidates: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(ordered.len());
    for member in &ordered {
        let Some(pmk) = pmks.get(member) else {
            skipped_without_pmk.push(member.clone());
            continue;
        };
        let peer = mailbox::peer_id_from_hex(member)?;
        candidates.push((peer, *pmk));
    }

    let group_size = ordered.len();
    let over_cap = candidates.len().saturating_sub(mailbox::MAX_TAGS_PER_PUT);
    candidates.truncate(mailbox::MAX_TAGS_PER_PUT);

    let self_peer_id = mailbox::peer_id_from_hex(self_peer_id_hex)?;
    let tags = mailbox::room_deposit_tags(&self_peer_id, room_id, now_ms, &candidates)?;
    Ok(RoomFanoutPlan {
        recipients: candidates,
        tags,
        skipped_without_pmk,
        group_size,
        over_cap,
    })
}

/// 一次房间离线扇出的结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomFanoutOutcome {
    /// 已按标签发出：`tags` 个标签共用同一份密文
    Delivered {
        /// 写出的标签数
        tags: usize,
        /// 没有 PMK 而跳过的成员数
        skipped_without_pmk: usize,
    },
    /// 降级：成员超过上限，只覆盖前 N 人，错误本身随结果返回
    Degraded {
        /// 明确的降级错误
        error: MailboxError,
        /// 实际写出的标签数
        tags: usize,
        /// 没有 PMK 而跳过的成员数
        skipped_without_pmk: usize,
    },
    /// 同一 `(room_id, message_seq)` 已经扇出过，本次不重复投递
    Duplicate,
    /// 没投出去：附原因
    Unavailable(String),
}

/// 已扇出过的 `(room_id, message_seq)`：同一个键只投一次。
fn delivered_rooms() -> &'static Mutex<HashSet<([u8; 32], u64)>> {
    static DELIVERED: OnceLock<Mutex<HashSet<([u8; 32], u64)>>> = OnceLock::new();
    DELIVERED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// 登记一次扇出；返回 `true` 表示这是第一次（可以投），`false` 表示已投过。
///
/// 表有上限：超过 [`DELIVERY_LEDGER_CAP`] 时清空重计（只在内存里，重启不保留）。
fn mark_delivered(room_id: &[u8; 32], message_seq: u64) -> bool {
    let mut guard = match delivered_rooms().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.len() >= DELIVERY_LEDGER_CAP {
        guard.clear();
    }
    guard.insert((*room_id, message_seq))
}

/// 已投递记录的容量上限
pub const DELIVERY_LEDGER_CAP: usize = 4096;

/// 该成员现在是否有活跃 1v1 会话（房间消息的“在线”判据）。
fn peer_online(app: &App, peer_id_hex: &str) -> bool {
    app.net
        .user_tx
        .as_ref()
        .is_some_and(|router| router.has_peer(peer_id_hex))
}

/// 房间消息的离线扇出：把同一份房间密文按每个**不在线**成员的 PMK 生成标签，
/// 一次 0x20 多标签投递。
///
/// `message_seq` 是该条消息在房间内的序号（`MlsGroupState::encrypt_counter`），
/// 与 `room_id` 一起作为去重键：同一条消息重复调用只投递一次。
/// 本函数只算与发命令，界面提示由 [`room_fanout_notice`] 统一给。
pub fn fanout_room_message(
    app: &mut App,
    room_id: &[u8; 32],
    message_seq: u64,
    ciphertext: &[u8],
) -> RoomFanoutOutcome {
    if ciphertext.is_empty() {
        return RoomFanoutOutcome::Unavailable("房间密文为空，跳过离线投递".to_owned());
    }
    let Some(members) = app.room.room_keys.get(room_id).map(|state| state.member_peer_ids()) else {
        return RoomFanoutOutcome::Unavailable("本地没有该房间的 MLS 成员列表，跳过离线投递".to_owned());
    };
    if members.len() <= 1 {
        return RoomFanoutOutcome::Unavailable("房间里没有其他成员，跳过离线投递".to_owned());
    }
    let offline: Vec<String> = members
        .into_iter()
        .filter(|member| member != &app.net.peer_id_hex && !peer_online(app, member))
        .collect();
    if offline.is_empty() {
        return RoomFanoutOutcome::Unavailable("成员都在线，不需要离线投递".to_owned());
    }
    let Some(relay_addr) = app.room.room_relays.get(room_id).cloned() else {
        return RoomFanoutOutcome::Unavailable("房间 Relay 地址缺失，找不到承载信箱的中继".to_owned());
    };
    if relay_addr.is_empty() {
        return RoomFanoutOutcome::Unavailable("房间 Relay 地址缺失，找不到承载信箱的中继".to_owned());
    }
    let Some(tls_fingerprint) = app.room.room_relay_fingerprints.get(room_id).copied() else {
        return RoomFanoutOutcome::Unavailable("房间 TLS 指纹缺失，找不到承载信箱的中继".to_owned());
    };
    let Some(transport_policy) = crate::service::room::required_room_transport_policy(app, room_id)
    else {
        return RoomFanoutOutcome::Unavailable("房间传输策略未确定，跳过离线投递".to_owned());
    };
    let use_tor = transport_policy.requires_tor();
    let now_ms = now_ms();
    let pmks: HashMap<String, [u8; 32]> = list_pmks(app).into_iter().collect();
    let self_peer_id_hex = app.net.peer_id_hex.clone();
    let plan = match plan_room_fanout(&self_peer_id_hex, room_id, now_ms, &offline, &pmks) {
        Ok(plan) => plan,
        Err(error) => return RoomFanoutOutcome::Unavailable(error.to_string()),
    };
    if plan.recipients.is_empty() {
        return RoomFanoutOutcome::Unavailable(format!(
            "{} 名离线成员都没有信箱密钥（未曾完成 1v1 握手）",
            plan.skipped_without_pmk.len()
        ));
    }
    if !mark_delivered(room_id, message_seq) {
        return RoomFanoutOutcome::Duplicate;
    }
    let Some(cmd_tx) = app.net.cmd_tx.as_ref() else {
        return RoomFanoutOutcome::Unavailable("网络节点未启动，房间离线投递不可用".to_owned());
    };
    let send = cmd_tx.send(NetCmd::MailboxSendRoom {
        room_id: *room_id,
        relay_addr,
        tls_fingerprint,
        recipients: plan.recipients.clone(),
        ciphertext: ciphertext.to_vec(),
        use_tor,
    });
    if send.is_err() {
        return RoomFanoutOutcome::Unavailable("网络节点已停止，房间离线投递不可用".to_owned());
    }
    let skipped = plan.skipped_without_pmk.len();
    if let Some(error) = plan.degrade_error() {
        return RoomFanoutOutcome::Degraded {
            error,
            tags: plan.tags.len(),
            skipped_without_pmk: skipped,
        };
    }
    RoomFanoutOutcome::Delivered {
        tags: plan.tags.len(),
        skipped_without_pmk: skipped,
    }
}

/// 把一次扇出结果翻成可见的系统消息（成功/降级/失败都有提示）。
pub fn room_fanout_notice(app: &mut App, room_id: &[u8; 32], outcome: &RoomFanoutOutcome) {
    let room = hex::encode(room_id);
    let room: String = room.chars().take(12).collect();
    match outcome {
        RoomFanoutOutcome::Delivered {
            tags,
            skipped_without_pmk,
        } => {
            let mut text = format!(
                "房间 {room} 有成员不在线：已把本条消息按标签投到 {tags} 人的信箱（中继保留 23-24 小时）"
            );
            if *skipped_without_pmk > 0 {
                text.push_str(&format!(
                    "；另有 {skipped_without_pmk} 人没有信箱密钥（未曾完成 1v1 握手），未投递"
                ));
            }
            app.add_msg(crate::app::MsgDir::System, "", &text);
        }
        RoomFanoutOutcome::Degraded {
            error,
            skipped_without_pmk,
            ..
        } => {
            let mut text = format!("群成员过多，离线投递只覆盖前 {} 人：{error}", error_covered(error));
            if *skipped_without_pmk > 0 {
                text.push_str(&format!("；另有 {skipped_without_pmk} 人没有信箱密钥，未投递"));
            }
            app.add_msg(crate::app::MsgDir::System, "", &text);
        }
        RoomFanoutOutcome::Duplicate => {}
        RoomFanoutOutcome::Unavailable(reason) => {
            // 同一原因只提示一次，避免每条房间消息都刷屏
            if notice_once(reason) {
                app.add_msg(
                    crate::app::MsgDir::System,
                    "",
                    &format!("房间 {room} 的离线投递未进行：{reason}"),
                );
            }
        }
    }
}

fn error_covered(error: &MailboxError) -> usize {
    match error {
        MailboxError::RoomFanoutDegraded { covered, .. } => *covered,
        _ => mailbox::MAX_TAGS_PER_PUT,
    }
}

/// 按已持久化的 PMK 拉一轮某房间的信箱（冷却由 [`poll_all_rooms`] 负责）。
///
/// 返回参与拉取的成员数。
///
/// # Errors
///
/// 房间不在本地、没有可用成员标签、中继地址缺失或节点未启动时返回错误。
pub fn poll_room(app: &mut App, room_id: &[u8; 32]) -> Result<usize, String> {
    let Some(members) = app.room.room_keys.get(room_id).map(|state| state.member_peer_ids()) else {
        return Err("本地没有该房间的成员列表".to_owned());
    };
    let self_peer_id_hex = app.net.peer_id_hex.clone();
    let pmks: HashMap<String, [u8; 32]> = list_pmks(app).into_iter().collect();
    let mut peers: Vec<([u8; 32], [u8; 32])> = Vec::new();
    for member in &members {
        if member == &self_peer_id_hex {
            continue;
        }
        let Some(pmk) = pmks.get(member) else { continue };
        let Ok(peer) = mailbox::peer_id_from_hex(member) else {
            continue;
        };
        peers.push((peer, *pmk));
    }
    if peers.is_empty() {
        return Err("没有可用的成员标签".to_owned());
    }
    let relay_addr = app
        .room
        .room_relays
        .get(room_id)
        .cloned()
        .filter(|addr| !addr.is_empty())
        .ok_or_else(|| "房间 Relay 地址缺失".to_owned())?;
    let tls_fingerprint = app
        .room
        .room_relay_fingerprints
        .get(room_id)
        .copied()
        .ok_or_else(|| "房间 TLS 指纹缺失".to_owned())?;
    let use_tor = crate::service::room::required_room_transport_policy(app, room_id)
        .is_some_and(|policy| policy.requires_tor());
    let cmd_tx = app
        .net
        .cmd_tx
        .as_ref()
        .ok_or_else(|| "网络节点未启动".to_owned())?;
    let count = peers.len();
    cmd_tx
        .send(NetCmd::MailboxPollRoom {
            room_id: *room_id,
            relay_addr,
            tls_fingerprint,
            peers,
            use_tor,
        })
        .map_err(|_e| "网络节点已停止".to_owned())?;
    Ok(count)
}

/// 每个房间 30 秒内最多自动拉一次。
fn poll_room_throttled(app: &mut App, room_id: &[u8; 32]) -> bool {
    let key = format!("room:{}", hex::encode(room_id));
    let now = now_ms();
    {
        let mut guard = match cooldowns().lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(last) = guard.get(&key) {
            if now.saturating_sub(*last) < AUTO_POLL_COOLDOWN_MS {
                return false;
            }
        }
        guard.insert(key, now);
    }
    poll_room(app, room_id).is_ok()
}

/// 所有已加入房间各拉一轮（启动后、拿到新 PMK 后调用）。
///
/// 返回成功发出拉取请求的房间数。
pub fn poll_all_rooms(app: &mut App) -> usize {
    let rooms: Vec<[u8; 32]> = app.room.room_keys.keys().copied().collect();
    let mut sent = 0usize;
    for room_id in rooms {
        if poll_room_throttled(app, &room_id) {
            sent = sent.saturating_add(1);
        }
    }
    sent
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

    #[test]
    fn room_fanout_plans_one_tag_per_member_skipping_self_and_no_pmk() {
        let self_hex = hex::encode([0xAA; 32]);
        let a = hex::encode([0x11; 32]);
        let b = hex::encode([0x22; 32]);
        let c = hex::encode([0x33; 32]);
        let members = vec![self_hex.clone(), a.clone(), b.clone(), c.clone()];
        let mut pmks = HashMap::new();
        pmks.insert(a.clone(), [0x41; 32]);
        pmks.insert(b.clone(), [0x42; 32]);
        let plan = plan_room_fanout(&self_hex, &[0x55; 32], 1_700_000_000_000, &members, &pmks)
            .expect("plan room fanout");
        assert_eq!(plan.recipients.len(), 2);
        assert_eq!(plan.tags.len(), 2);
        assert_ne!(plan.tags[0], plan.tags[1]);
        assert_eq!(plan.skipped_without_pmk, vec![c]);
        assert_eq!(plan.group_size, 3);
        assert_eq!(plan.over_cap, 0);
    }

    #[test]
    fn room_fanout_over_cap_reports_shortfall() {
        let self_hex = hex::encode([0xAA; 32]);
        let mut members = vec![self_hex.clone()];
        let mut pmks = HashMap::new();
        for i in 0..40u8 {
            let peer = hex::encode([i; 32]);
            members.push(peer.clone());
            pmks.insert(peer, [i.wrapping_add(1); 32]);
        }
        let plan = plan_room_fanout(&self_hex, &[0x55; 32], 1_700_000_000_000, &members, &pmks)
            .expect("plan room fanout");
        assert_eq!(
            plan.recipients.len(),
            crate::network::mailbox::MAX_TAGS_PER_PUT
        );
        assert_eq!(
            plan.over_cap,
            40 - crate::network::mailbox::MAX_TAGS_PER_PUT
        );
    }

    #[test]
    fn delivered_ledger_deduplicates_same_room_and_seq() {
        let room = [0x77; 32];
        assert!(mark_delivered(&room, 7));
        assert!(!mark_delivered(&room, 7));
        assert!(mark_delivered(&room, 8));
    }
}

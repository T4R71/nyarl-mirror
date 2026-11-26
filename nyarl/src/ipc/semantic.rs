//! 语义通道的类型、状态快照与事件构造（契约 `I:\K\.plan\20261126-semantic-ipc.md` §2.4–§2.6）。
//!
//! 与 [`crate::ipc::proto`] 的镜像通道并列：镜像客户端收整份可渲染快照，语义客户端
//! 收命令结果与增量事件。前端按 `Hello.kind` 选通道（见 `daemon/server.rs`）。

use crate::app::{App, Message};
use crate::network::node::PathKind;
use serde::{Deserialize, Serialize};

/// 口令：只活在内存与发送帧里。
///
/// `Debug` 是手写的（打印 `<redacted>`），`Drop` 时把缓冲清零：这条类型的值会进
/// `SemanticCmd`、进 `{:?}` 日志、进 mpsc 队列，任何一处原样打印都是泄露。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Passphrase(String);

impl Passphrase {
    #[must_use]
    pub fn new(passphrase: impl Into<String>) -> Self {
        Self(passphrase.into())
    }

    /// 取原文：只有做口令派生与校验的地方需要。
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase(<redacted>)")
    }
}

impl Drop for Passphrase {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.0.zeroize();
    }
}

/// 前端 → daemon 的命令。`id` 由前端自增，随 `ClientMsg::Cmd { id, cmd }` 发出，
/// daemon 在 [`SemanticEvt::Done`] 里原样回传。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticCmd {
    SendText {
        room: Option<String>,
        text: String,
    },
    CreateRoom {
        name: String,
        /// 中继管理员签发的创建码（`/createroom` 与 TUI 创建房间弹窗收的同一串）。
        ///
        /// 建房需要它：`service::room::create_room` 的首参是
        /// [`crate::room_protocol::DevelopmentRoomCreateCapability`]，里面带着中继地址、
        /// TLS 指纹与中继签名公钥，本机造不出来。缺省（旧前端只发房间名）时 daemon 回
        /// `unsupported` 并说明缺什么。
        #[serde(default)]
        create_code: Option<String>,
    },
    JoinRoom {
        invite: String,
    },
    GenerateInvite {
        room: String,
    },
    Kick {
        room: String,
        peer: String,
    },
    Leave {
        room: String,
    },
    Pin {
        room: String,
        pinned: bool,
    },
    SetConfig {
        key: String,
        value: String,
    },
    Connect {
        target: String,
    },
    Disconnect,
    Refresh,
    Quit,
    /// 首次初始化：在空档案上设口令并建身份。
    ///
    /// 口令派生是同步的，身份与网络在后台建：这条命令的 `Done` 要等
    /// [`SemanticEvt::State`] 的 `auth` 变成 `ready` 才带最终结果。
    Setup {
        passphrase: Passphrase,
    },
    /// 用口令解锁已有档案（重启后的登录入口）。
    Unlock {
        passphrase: Passphrase,
    },
}

/// daemon → 前端的语义事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticEvt {
    Ready {
        state: SemanticState,
    },
    State {
        state: SemanticState,
    },
    Message {
        room: String,
        sender: String,
        text: String,
        ts: u64,
        mine: bool,
    },
    /// 完整邀请码原文（含 `#` 之后的一次性加入凭据），可整段发给对方。
    ///
    /// 只发给发起 [`SemanticCmd::GenerateInvite`] 的那个客户端：码要等中继签名回来才成形，
    /// 所以 `Done` 只表示「请求已发出」，码本身走这条事件。
    Invite {
        room: String,
        code: String,
    },
    System {
        text: String,
    },
    Error {
        code: String,
        message: String,
    },
    Done {
        id: u64,
        ok: bool,
        detail: String,
    },
}

/// 前端渲染所需的整份语义状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticState {
    pub peer_id: String,
    pub port: u16,
    /// "hardware" | "software" | "unknown"
    pub anchor: String,
    pub connected: bool,
    /// "direct" | "relay" | "none"
    pub current_path: String,
    pub rooms: Vec<RoomInfo>,
    pub peers: Vec<PeerInfo>,
    /// 口令状态：[`auth::READY`] / [`auth::NEEDS_SETUP`] / [`auth::LOCKED`]。
    ///
    /// 缺省是 `needs_setup`（不是 `ready`）：前端在拿到第一份真实状态前不能把
    /// 「还没连上」当成「可以用了」。
    #[serde(default = "default_auth")]
    pub auth: String,
}

impl Default for SemanticState {
    fn default() -> Self {
        Self {
            peer_id: String::new(),
            port: 0,
            anchor: String::new(),
            connected: false,
            current_path: String::new(),
            rooms: Vec::new(),
            peers: Vec::new(),
            auth: auth::NEEDS_SETUP.to_owned(),
        }
    }
}

fn default_auth() -> String {
    auth::NEEDS_SETUP.to_owned()
}

/// [`SemanticState::auth`] 的三个取值。
pub mod auth {
    /// 已解锁，身份可用
    pub const READY: &str = "ready";
    /// 还没有口令档案：前端要显示「创建口令」引导页
    pub const NEEDS_SETUP: &str = "needs_setup";
    /// 有档案但内存里没有数据密钥：前端要显示解锁页
    pub const LOCKED: &str = "locked";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomInfo {
    /// 房间 id 的 hex
    pub id: String,
    pub name: String,
    pub members: u32,
    pub pinned: bool,
    /// "direct" | "relay" | "none"
    pub path: String,
    pub unread: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// peer id 的 hex
    pub id: String,
    /// "direct" | "relay" | "none"
    pub path: String,
    pub online: bool,
}

/// 失败事件的稳定短串（契约 §2.6）
pub mod code {
    pub const NOT_CONNECTED: &str = "not_connected";
    pub const NO_ROOM: &str = "no_room";
    pub const NOT_MEMBER: &str = "not_member";
    pub const IO: &str = "io";
    pub const UNSUPPORTED: &str = "unsupported";
    /// [`SemanticCmd::Setup`]：这个数据根已经设过口令
    pub const ALREADY_INITIALIZED: &str = "already_initialized";
    /// [`SemanticCmd::Unlock`]：这个数据根还没有口令档案
    pub const NOT_INITIALIZED: &str = "not_initialized";
    /// 新口令不满足规则（至少 10 位、至少两类字符）
    pub const WEAK_PASSPHRASE: &str = "weak_passphrase";
    /// 口令不对。文案对「口令错」与「没有这个档案」是同一条，不区分
    pub const BAD_PASSPHRASE: &str = "bad_passphrase";
    /// 失败次数过多，被阶梯锁定；`message` 是剩余秒数
    pub const LOCKED_OUT: &str = "locked_out";
}

/// [`PathKind`] → 契约里的路径串
#[must_use]
pub const fn path_code(kind: PathKind) -> &'static str {
    match kind {
        PathKind::Direct => "direct",
        PathKind::Relay => "relay",
        PathKind::Unknown => "none",
    }
}

impl SemanticState {
    /// 从 `App` 现有字段取出一份状态。
    ///
    /// `peers` 按 peer id 排序：`peer_paths` 是 `HashMap`，不排序会让两次快照因遍历顺序
    /// 不同而「看起来变了」，语义客户端会收到无意义的 `State`。
    #[must_use]
    pub fn from_app(app: &App) -> Self {
        let peers = peers_from(&app.net.peer_paths);
        let rooms = app
            .room
            .rooms
            .iter()
            .map(|(room_id, name)| RoomInfo {
                id: hex::encode(room_id),
                name: name.clone(),
                // 没有 MLS 群组状态（本地默认房间）时无从得知成员数，报 0 而不是猜 1。
                members: app
                    .room
                    .room_keys
                    .get(room_id)
                    .map_or(0, crate::crypto::mls_group::MlsGroupState::member_count),
                pinned: app.room.is_pinned(room_id),
                // 房间消息当前只经中继收发：有中继地址就是 relay，没有（本地房间）就是 none。
                path: if app
                    .room
                    .room_relays
                    .get(room_id)
                    .is_some_and(|relay| !relay.is_empty())
                {
                    "relay"
                } else {
                    "none"
                }
                .to_owned(),
                // TODO(契约 §三.6)：还没有未读计数，先固定 0。
                unread: 0,
            })
            .collect();

        let anchor = if app.cfg.cfg_device_anchor.is_empty() {
            "unknown".to_owned()
        } else {
            app.cfg.cfg_device_anchor.clone()
        };

        Self {
            peer_id: app.net.peer_id_hex.clone(),
            port: app.net.port,
            anchor,
            connected: app.net.has_1v1,
            current_path: path_code(app.net.current_path).to_owned(),
            rooms,
            peers,
            auth: auth_value(app).to_owned(),
        }
    }


    /// 两份状态是否相同：用来「变化才推」（契约 §2.6）。
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        self == other
    }
}

/// 档案此刻的口令状态（[`SemanticState::auth`] 的唯一来源）。
///
/// 三态判定只看两件事：档案有没有口令，以及内存里有没有数据密钥（`is_unlocked`）。
///
/// - 未初始化（或存储句柄不在手上）→ `needs_setup`；
/// - 已初始化但没解锁 → `locked`；
/// - 已解锁且没有正在跑的身份初始化 → `ready`。
///
/// 初始化在跑的时候不给 `ready`：那一刻身份种子还在后台线程里、`peer_id` 还是空的，
/// 先报可用会让界面闪过一帧空身份。
#[must_use]
pub fn auth_value(app: &App) -> &'static str {
    use crate::auth::passphrase::{is_unlocked, login_mode, LoginMode};

    let mode = app.storage.as_ref().map(|storage| login_mode(storage));
    let initialized = matches!(mode, Some(Ok(LoginMode::Passphrase)));
    if !initialized {
        return match mode {
            // 存储句柄被初始化线程暂时拿走时也只能说「还没准备好」
            Some(Ok(LoginMode::Uninitialized)) | None => auth::NEEDS_SETUP,
            // 旧格式或读不出策略：有档案但用不了，走解锁页（具体原因由 Unlock 回）
            _ => auth::LOCKED,
        };
    }
    if app.setup_pending || !is_unlocked() {
        return auth::LOCKED;
    }
    auth::READY
}

/// `peer_paths` → 排好序的 peer 列表（顺序稳定，见 [`SemanticState::from_app`]）
#[must_use]
pub fn peers_from(peer_paths: &std::collections::HashMap<String, PathKind>) -> Vec<PeerInfo> {
    let mut peers: Vec<PeerInfo> = peer_paths
        .iter()
        .map(|(peer_id, kind)| PeerInfo {
            id: peer_id.clone(),
            path: path_code(*kind).to_owned(),
            // TODO(契约 §三.6)：现在没有真实的在线信号，peer_paths 里有该对端的
            // 路径记录就当作在线；接上 presence 后改这里。
            online: !matches!(kind, PathKind::Unknown),
        })
        .collect();
    peers.sort_by(|a, b| a.id.cmp(&b.id));
    peers
}

/// 当前 Unix 毫秒时间；取不到时间时给 0（不编造时间戳）。
#[must_use]
pub fn now_ms() -> u64 {
    crate::room_protocol::unix_time_ms().unwrap_or(0)
}

/// 一条 [`Message`] → 语义事件：系统提示走 [`SemanticEvt::System`]，其余走 [`SemanticEvt::Message`]。
///
/// 1v1 消息的 `room` 是空串（契约里 `room` 是房间 id 的 hex，1v1 没有房间）。
#[must_use]
pub fn message_evt(msg: &Message, ts: u64) -> SemanticEvt {
    if msg.dir == "System" {
        return SemanticEvt::System {
            text: msg.text.clone(),
        };
    }
    SemanticEvt::Message {
        room: msg.room_id.clone().unwrap_or_default(),
        sender: msg.sender.clone(),
        text: msg.text.clone(),
        ts,
        mine: msg.dir == "Sent",
    }
}

/// 消息水位：`handle_net_event` 之前记一份，之后只把新增的消息报上去。
///
/// 为什么不逐条匹配 `NetEvent`：房间密文要在 `handle_net_event` 里解密后才成为一条
/// 可读消息，1v1 消息与系统提示的落点也分散在多个分支里；按「消息表新增了什么」
/// 取，三种来源共用一条出口，也不会漏掉某个分支。
///
/// 当前房间的消息进 `ui.messages`，其余房间进 `message_cache`，两边都记水位。
/// 每房间有 500 条上限，满后推消息会把最老的挤掉、长度不再增长，所以除了长度
/// 还记一条尾指纹，用来认出「窗口移位」而不是「没新消息」。
#[derive(Clone, Default)]
struct Watermark {
    len: usize,
    last: Option<Message>,
}

pub struct MessageCursor {
    ui: Watermark,
    rooms: Vec<([u8; 32], Watermark)>,
}

impl MessageCursor {
    #[must_use]
    pub fn new(app: &App) -> Self {
        Self {
            ui: watermark(&app.ui.messages),
            rooms: room_lists(app)
                .into_iter()
                .map(|(rid, list)| (rid, watermark(list)))
                .collect(),
        }
    }

    /// 取走自上次以来新增的消息事件（按出现顺序）
    #[must_use]
    pub fn drain(&mut self, app: &App, ts: u64) -> Vec<SemanticEvt> {
        let mut evts = Vec::new();

        let start = new_start(&app.ui.messages, &self.ui);
        for msg in app.ui.messages.get(start..).unwrap_or_default() {
            evts.push(message_evt(msg, ts));
        }
        self.ui = watermark(&app.ui.messages);

        let previous: std::collections::HashMap<[u8; 32], Watermark> =
            self.rooms.iter().cloned().collect();
        let lists = room_lists(app);
        let mut rooms = Vec::with_capacity(lists.len());
        for (rid, list) in lists {
            let prev = previous.get(&rid).cloned().unwrap_or_default();
            let start = new_start(list, &prev);
            for msg in list.get(start..).unwrap_or_default() {
                evts.push(message_evt(msg, ts));
            }
            rooms.push((rid, watermark(list)));
        }
        self.rooms = rooms;
        evts
    }
}

fn watermark(list: &[Message]) -> Watermark {
    Watermark {
        len: list.len(),
        last: list.last().cloned(),
    }
}

/// 各房间缓存的消息表（按房间 id 排序，两次取出顺序一致）
fn room_lists(app: &App) -> Vec<([u8; 32], &[Message])> {
    let mut lists: Vec<([u8; 32], &[Message])> = app
        .room
        .message_cache
        .iter()
        .map(|(rid, msgs)| (*rid, msgs.as_slice()))
        .collect();
    lists.sort_by(|a, b| a.0.cmp(&b.0));
    lists
}

/// 新增消息的起点：长度涨了按长度；长度没涨（撞上限把老的挤掉了）按尾指纹定位
fn new_start(list: &[Message], prev: &Watermark) -> usize {
    if list.len() > prev.len {
        return prev.len;
    }
    let Some(tail) = &prev.last else {
        return list.len();
    };
    list.iter()
        .rposition(|m| same_message(m, tail))
        .map_or(list.len(), |idx| idx + 1)
}

fn same_message(a: &Message, b: &Message) -> bool {
    a.dir == b.dir
        && a.sender == b.sender
        && a.text == b.text
        && a.time == b.time
        && a.room_id == b.room_id
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 口令不得经 `{:?}` 漏出去：命令会进日志、进断言失败信息。
    #[test]
    fn debug_output_never_carries_the_passphrase() {
        let secret = "CorrectHorse9";
        for cmd in [
            SemanticCmd::Setup {
                passphrase: Passphrase::new(secret),
            },
            SemanticCmd::Unlock {
                passphrase: Passphrase::new(secret),
            },
        ] {
            let printed = format!("{cmd:?}");
            assert!(
                !printed.contains(secret),
                "命令的 Debug 输出带出了口令: {printed}"
            );
            assert!(printed.contains("redacted"), "该标明被遮蔽: {printed}");
        }
        let printed = format!("{:?}", Passphrase::new(secret));
        assert!(!printed.contains(secret), "Passphrase 的 Debug 带出了口令: {printed}");
    }

    /// 口令帧的线上形状不变（一个字符串），且能原样读回。
    #[test]
    fn passphrase_commands_round_trip_as_plain_strings() {
        let cmd = SemanticCmd::Unlock {
            passphrase: Passphrase::new("CorrectHorse9"),
        };
        let json = serde_json::to_string(&cmd).expect("encode");
        assert_eq!(json, r#"{"unlock":{"passphrase":"CorrectHorse9"}}"#);
        let back: SemanticCmd = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, cmd);
    }

    /// 新客户端拿到的缺省状态必须说「还没准备好」，不能当成可用。
    #[test]
    fn default_state_says_needs_setup() {
        assert_eq!(SemanticState::default().auth, auth::NEEDS_SETUP);
        // 旧帧（没有 auth 字段）读进来也是 needs_setup，不是 ready
        let old = r#"{"peer_id":"","port":0,"anchor":"","connected":false,"current_path":"","rooms":[],"peers":[]}"#;
        let state: SemanticState = serde_json::from_str(old).expect("decode old frame");
        assert_eq!(state.auth, auth::NEEDS_SETUP);
    }

    #[test]
    fn path_codes_are_the_contract_strings() {
        assert_eq!(path_code(PathKind::Direct), "direct");
        assert_eq!(path_code(PathKind::Relay), "relay");
        assert_eq!(path_code(PathKind::Unknown), "none");
    }

    #[test]
    fn peer_order_is_stable_independent_of_hash_order() {
        // peer_paths 是 HashMap：不排序时两次遍历顺序不同，会让「变化才推」误报
        let mut paths = std::collections::HashMap::new();
        paths.insert("ff".to_owned(), PathKind::Direct);
        paths.insert("00".to_owned(), PathKind::Relay);
        paths.insert("7f".to_owned(), PathKind::Unknown);
        let peers = peers_from(&paths);
        assert_eq!(
            peers.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(),
            vec!["00", "7f", "ff"],
            "peer 列表必须按 id 排序"
        );
        assert_eq!(peers.first().map(|p| p.path.as_str()), Some("relay"));
        assert!(
            !peers.get(1).is_some_and(|p| p.online),
            "路径不可判定的 peer 不算在线"
        );
        assert_eq!(
            peers_from(&paths),
            peers_from(&paths),
            "同一份集合两次取出的列表必须完全相等"
        );
    }

    #[test]
    fn watermark_handles_cap_shift() {
        let msg = |t: &str| Message::from_parts(crate::app::MsgDir::Received, "a", t, String::new());
        let list = vec![msg("1"), msg("2")];
        let prev = watermark(&list);
        // 正常增长：从旧长度往后报
        let grown = vec![msg("1"), msg("2"), msg("3")];
        assert_eq!(new_start(&grown, &prev), 2);
        // 矞到上限把最老的挤掉：长度不变，但新的那条仍要报
        let shifted = vec![msg("2"), msg("3")];
        assert_eq!(new_start(&shifted, &prev), 1);
        // 完全没变：什么都不报
        assert_eq!(new_start(&list, &prev), 2);
    }

    #[test]
    fn system_messages_become_system_events_and_sent_messages_are_mine() {
        let ts = 42;
        let system = Message::from_parts(crate::app::MsgDir::System, "", "提示", String::new());
        assert_eq!(
            message_evt(&system, ts),
            SemanticEvt::System {
                text: "提示".to_owned()
            }
        );
        let mut sent = Message::from_parts(crate::app::MsgDir::Sent, "Me", "hi", String::new());
        sent.room_id = Some("abcd".to_owned());
        assert_eq!(
            message_evt(&sent, ts),
            SemanticEvt::Message {
                room: "abcd".to_owned(),
                sender: "Me".to_owned(),
                text: "hi".to_owned(),
                ts,
                mine: true
            }
        );
    }
}

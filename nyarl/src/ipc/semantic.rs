//! 语义通道的类型、状态快照与事件构造（契约 `I:\K\.plan\20261126-semantic-ipc.md` §2.4–§2.6）。
//!
//! 与 [`crate::ipc::proto`] 的镜像通道并列：镜像客户端收整份可渲染快照，语义客户端
//! 收命令结果与增量事件。前端按 `Hello.kind` 选通道（见 `daemon/server.rs`）。

use crate::app::{App, Message};
use crate::network::node::PathKind;
use serde::{Deserialize, Serialize};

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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
        }
    }

    /// 两份状态是否相同：用来「变化才推」（契约 §2.6）。
    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        self == other
    }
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

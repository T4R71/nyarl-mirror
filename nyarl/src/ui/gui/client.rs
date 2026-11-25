//! 语义通道的客户端。
//!
//! 界面只认 [`Backend`] 这一层：发命令、收事件，不关心对面是假后端还是真 daemon。
//! 现在接的是 [`FakeBackend`]（本地生成示例数据），真实 TCP 客户端等 daemon 侧的语义
//! 协议落地后再照下面 `TODO(协议对接)` 那段写的对接点补上。
//!
//! 契约：`I:\K\.plan\20261126-semantic-ipc.md` 第二章。

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

// ── 契约 §2.4 的类型（镜像） ──
//
// TODO(协议对接): daemon 侧把类型写进 `src/ipc/semantic.rs` 之后，删掉这一组镜像，
// 改成 `use crate::ipc::semantic::{PeerInfo, RoomInfo, SemanticCmd, SemanticEvt, SemanticState};`。
// 字段名、顺序与 serde 属性与契约逐字一致，届时界面与假后端都不用改。

/// 前端 → daemon（契约 §2.4）。`id` 由前端自增，随 `Cmd { id, cmd }` 发出，
/// daemon 在 [`SemanticEvt::Done`] 里原样回传。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)] // 部分变体（Kick/Leave/Quit…）等界面接上对应操作后才构造
pub enum SemanticCmd {
    SendText {
        room: Option<String>,
        text: String,
    },
    CreateRoom {
        name: String,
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

/// daemon → 前端（契约 §2.4）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)] // 见 `SemanticCmd` 上的说明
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

/// 一份完整状态（契约 §2.4）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticState {
    pub peer_id: String,
    pub port: u16,
    /// `"hardware"` / `"software"` / `"unknown"`
    pub anchor: String,
    pub connected: bool,
    /// `"direct"` / `"relay"` / `"none"`
    pub current_path: String,
    pub rooms: Vec<RoomInfo>,
    pub peers: Vec<PeerInfo>,
}

/// 房间（契约 §2.4）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomInfo {
    pub id: String,
    pub name: String,
    pub members: u32,
    pub pinned: bool,
    /// `"direct"` / `"relay"` / `"none"`
    pub path: String,
    pub unread: u32,
}

/// 连接（契约 §2.4）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: String,
    /// `"direct"` / `"relay"` / `"none"`
    pub path: String,
    pub online: bool,
}

// ── 界面与后端之间的接口 ──

/// 界面与后端之间唯一的接口。
///
/// - [`Backend::dispatch`]：发一条命令，同步返回这条命令直接产生的事件
///   （`Done` / `State` / `Error`），调用方据此立刻反馈；
/// - [`Backend::poll`]：取走异步到达的事件（对方的消息、路径切换、连接断开）。
///
/// 两者都由界面每帧各调一次，因此都不许阻塞。真实实现把命令写进 socket、
/// 从 mpsc 里 `try_recv` 排空，见下面 `TODO(协议对接)` 那段。
pub trait Backend {
    fn dispatch(&mut self, id: u64, cmd: SemanticCmd) -> Vec<SemanticEvt>;
    fn poll(&mut self) -> Vec<SemanticEvt>;
}

// TODO(协议对接): 真实 TCP 客户端（第一版不做，写在这里给下一支照做）。
//
// `src/ipc/semantic.rs` 与 daemon 侧的 `Hello.kind` 就绪后新建 `TcpBackend`
// 实现 [`Backend`]，要点：
//
// - 地址来源：`crate::ipc::token::read_state(&brand::data_dir_for_port(port))`
//   取出 `DaemonState { port, token, pid }`（与 `crate::daemon::client::connect_or_spawn`
//   同一套路径逻辑），连 `127.0.0.1:<port>`。
// - 握手：首帧写 `ClientMsg::Hello { token, kind: Some("semantic".into()) }`，
//   5 秒内要收到 `Ready`；daemon 没在跑就按 `connect_or_spawn` 的思路拉起再重试。
// - 收发：一行一帧 JSON、单帧上限 8 MiB；读端按 LF 切行并容忍 CR，
//   写端用 `ClientMsg::Cmd { id, cmd }`。
// - 线程：`std::thread` 里跑阻塞 `TcpStream`，收到 `DaemonMsg::Evt(evt)` 就经
//   `std::sync::mpsc` 交给界面；界面每帧在 `poll()` 里 `try_recv` 排空后重绘，
//   读端 `set_read_timeout` 用短超时以便响应退出信号。
// - `dispatch` 只把帧塞进发件队列，不在界面线程里写 socket，避免界面卡在写上。

/// 每多少次 `poll` 模拟一次路径切换（60 fps 下约 2 秒）。
const PATH_SWITCH_EVERY: u64 = 120;
/// 自己发出一条消息后，隔多少次 `poll` 收到对方的回信（约 1/3 秒）。
const REPLY_DELAY: u64 = 20;

/// 本地假后端：不发网络，按契约的事件形状造数据，用来把界面与交互跑通。
///
/// 行为：
/// - 启动就回 `Ready`，带两个房间、两条连接和几行示例消息（见 [`FakeBackend::greet`]）；
/// - `SendText` 立刻回一条 `mine = true` 的 `Message`，并在稍后的 `poll` 里回一条对方消息；
/// - `CreateRoom` 立刻建房并回 `State` + `Done { ok: true }`；
/// - `JoinRoom` 校验邀请码（16 位以上十六进制），不合格回 `Done { ok: false }` + `Error`；
/// - `GenerateInvite` 回一个假的邀请码（在 `Done.detail` 里）加一条系统提示；
/// - 每 [`PATH_SWITCH_EVERY`] 次 `poll` 在直连与中继之间切一次，配套推 `State`。
pub struct FakeBackend {
    state: SemanticState,
    polls: u64,
    /// `(到期的 poll 次数, 事件)`：到点才吐出来，模拟网络延迟
    pending: VecDeque<(u64, SemanticEvt)>,
    replies: usize,
    invites: u64,
}

impl FakeBackend {
    #[must_use]
    pub fn new() -> Self {
        let peer_id = "9f3c0d7a41b2e856".to_owned();
        let other = "a1b2c3d4e5f60718".to_owned();
        let mut backend = Self {
            state: SemanticState {
                peer_id,
                port: 45555,
                anchor: "software".to_owned(),
                connected: true,
                current_path: "direct".to_owned(),
                rooms: vec![
                    RoomInfo {
                        id: "3f9a2c81".to_owned(),
                        name: "老地方".to_owned(),
                        members: 3,
                        pinned: true,
                        path: "direct".to_owned(),
                        unread: 0,
                    },
                    RoomInfo {
                        id: "7d21b0ee".to_owned(),
                        name: "备份组".to_owned(),
                        members: 2,
                        pinned: false,
                        path: "relay".to_owned(),
                        unread: 2,
                    },
                ],
                peers: vec![
                    PeerInfo {
                        id: other,
                        path: "direct".to_owned(),
                        online: true,
                    },
                    PeerInfo {
                        id: "ff22aa01".to_owned(),
                        path: "relay".to_owned(),
                        online: true,
                    },
                ],
            },
            polls: 0,
            pending: VecDeque::new(),
            replies: 0,
            invites: 0,
        };
        // 握手事件与示例消息：第 0 次 poll 就到期，界面建好第一帧前已全部到达
        for evt in backend.greet() {
            backend.pending.push_back((0, evt));
        }
        backend
    }

    /// 连上就会先到的整批事件：`Ready` 加几行示例消息（假数据，只为把界面填满）。
    fn greet(&self) -> Vec<SemanticEvt> {
        let room = self.room_id(0);
        let other = self.peer_id_of(0);
        let now = now_ts();
        vec![
            SemanticEvt::Ready {
                state: self.state.clone(),
            },
            SemanticEvt::System {
                text: "已连上假后端，以下是示例数据".to_owned(),
            },
            SemanticEvt::Message {
                room: room.clone(),
                sender: other.clone(),
                text: "晚上八点老地方见".to_owned(),
                ts: now,
                mine: false,
            },
            SemanticEvt::Message {
                room: room.clone(),
                sender: self.state.peer_id.clone(),
                text: "收到，我带硬盘".to_owned(),
                ts: now,
                mine: true,
            },
            SemanticEvt::System {
                text: format!("房间 {room} 密钥已轮换到第 2 代，已发给 3 人"),
            },
            SemanticEvt::Message {
                room,
                sender: other,
                text: "到门口给我发消息".to_owned(),
                ts: now,
                mine: false,
            },
        ]
    }

    fn room_id(&self, index: usize) -> String {
        self.state
            .rooms
            .get(index)
            .map(|room| room.id.clone())
            .unwrap_or_default()
    }

    fn peer_id_of(&self, index: usize) -> String {
        self.state
            .peers
            .get(index)
            .map(|peer| peer.id.clone())
            .unwrap_or_default()
    }

    fn queue(&mut self, delay: u64, evt: SemanticEvt) {
        self.pending.push_back((self.polls + delay, evt));
    }

    /// 当前状态的一份快照，用于发 `State`。
    fn state_evt(&self) -> SemanticEvt {
        SemanticEvt::State {
            state: self.state.clone(),
        }
    }

    /// 排一条「对方过一会儿回一句」的假消息。
    fn queue_reply(&mut self, room: String) {
        const REPLIES: [&str; 4] = [
            "收到，我看看",
            "好，那我先过去",
            "路上小心",
            "这条是假后端自动回的消息",
        ];
        let reply = REPLIES[self.replies % REPLIES.len()];
        self.replies += 1;
        let sender = self.peer_id_of(0);
        self.queue(
            REPLY_DELAY,
            SemanticEvt::Message {
                room,
                sender,
                text: reply.to_owned(),
                ts: now_ts(),
                mine: false,
            },
        );
    }
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for FakeBackend {
    fn dispatch(&mut self, id: u64, cmd: SemanticCmd) -> Vec<SemanticEvt> {
        match cmd {
            SemanticCmd::SendText { room, text } => {
                let room = room.unwrap_or_else(|| self.room_id(0));
                let ts = now_ts();
                self.queue_reply(room.clone());
                vec![SemanticEvt::Message {
                    room,
                    sender: self.state.peer_id.clone(),
                    text,
                    ts,
                    mine: true,
                }]
            }
            SemanticCmd::CreateRoom { name } => {
                let room_id = fake_hex(&name);
                self.state.rooms.push(RoomInfo {
                    id: room_id.clone(),
                    name: name.clone(),
                    members: 1,
                    pinned: false,
                    path: "none".to_owned(),
                    unread: 0,
                });
                self.queue(
                    60,
                    SemanticEvt::System {
                        text: "房间里只有你，把邀请码发给对方就能进来".to_owned(),
                    },
                );
                vec![
                    self.state_evt(),
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: format!("房间「{name}」已创建（{room_id}）"),
                    },
                ]
            }
            SemanticCmd::JoinRoom { invite } => {
                let invite = invite.trim().to_owned();
                if invite.len() < 16 || !invite.chars().all(|ch| ch.is_ascii_hexdigit()) {
                    return vec![
                        SemanticEvt::Done {
                            id,
                            ok: false,
                            detail: "邀请码无效".to_owned(),
                        },
                        SemanticEvt::Error {
                            code: "not_member".to_owned(),
                            message: "邀请码无效：应为 16 位以上的十六进制串".to_owned(),
                        },
                    ];
                }
                let room_id: String = invite.chars().take(8).collect();
                self.state.rooms.push(RoomInfo {
                    id: room_id.clone(),
                    name: "邀请加入的房间".to_owned(),
                    members: 2,
                    pinned: false,
                    path: "direct".to_owned(),
                    unread: 0,
                });
                vec![
                    self.state_evt(),
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: format!("已加入房间 {room_id}"),
                    },
                ]
            }
            SemanticCmd::GenerateInvite { room } => {
                self.invites += 1;
                let code = fake_hex(&format!("{room}-invite-{}", self.invites));
                vec![
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: format!("邀请码 {code}"),
                    },
                    SemanticEvt::System {
                        text: format!("邀请码 {code} 已生成，可以直接发给对方（假数据）"),
                    },
                ]
            }
            SemanticCmd::Kick { room, peer } => {
                let Some(name) = self
                    .state
                    .rooms
                    .iter_mut()
                    .find(|info| info.id == room)
                    .map(|info| {
                        info.members = info.members.saturating_sub(1);
                        info.name.clone()
                    })
                else {
                    return vec![
                        SemanticEvt::Done {
                            id,
                            ok: false,
                            detail: "没有这个房间".to_owned(),
                        },
                        SemanticEvt::Error {
                            code: "no_room".to_owned(),
                            message: format!("房间 {room} 不存在"),
                        },
                    ];
                };
                vec![
                    self.state_evt(),
                    SemanticEvt::System {
                        text: format!("已把 {peer} 移出「{name}」"),
                    },
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: "已移出".to_owned(),
                    },
                ]
            }
            SemanticCmd::Leave { room } => {
                self.state.rooms.retain(|info| info.id != room);
                vec![
                    self.state_evt(),
                    SemanticEvt::System {
                        text: format!("已离开房间 {room}"),
                    },
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: "已离开房间".to_owned(),
                    },
                ]
            }
            SemanticCmd::Pin { room, pinned } => {
                for info in &mut self.state.rooms {
                    if info.id == room {
                        info.pinned = pinned;
                    }
                }
                vec![
                    self.state_evt(),
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: if pinned { "已固定" } else { "已取消固定" }.to_owned(),
                    },
                ]
            }
            SemanticCmd::SetConfig { key, value } => vec![SemanticEvt::Done {
                id,
                ok: true,
                detail: format!("{key} = {value}"),
            }],
            SemanticCmd::Connect { target } => {
                self.state.connected = true;
                self.state.current_path = "direct".to_owned();
                vec![
                    self.state_evt(),
                    SemanticEvt::System {
                        text: format!("已连接到 {target}（假数据）"),
                    },
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: "已连接".to_owned(),
                    },
                ]
            }
            SemanticCmd::Disconnect => {
                self.state.connected = false;
                self.state.current_path = "none".to_owned();
                vec![
                    self.state_evt(),
                    SemanticEvt::System {
                        text: "已断开当前连接".to_owned(),
                    },
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: "已断开".to_owned(),
                    },
                ]
            }
            SemanticCmd::Refresh => vec![self.state_evt()],
            SemanticCmd::Quit => vec![
                SemanticEvt::System {
                    text: "已离开（假数据，界面还在跑）".to_owned(),
                },
                SemanticEvt::Done {
                    id,
                    ok: true,
                    detail: "已退出".to_owned(),
                },
            ],
        }
    }

    fn poll(&mut self) -> Vec<SemanticEvt> {
        self.polls += 1;
        let mut out = Vec::new();
        while let Some((due, _)) = self.pending.front() {
            if *due > self.polls {
                break;
            }
            if let Some((_, evt)) = self.pending.pop_front() {
                out.push(evt);
            }
        }
        if self.polls % PATH_SWITCH_EVERY == 0 {
            let next = if self.state.current_path == "direct" {
                "relay"
            } else {
                "direct"
            };
            self.state.current_path = next.to_owned();
            for info in &mut self.state.rooms {
                if info.path != "none" {
                    info.path = next.to_owned();
                }
            }
            if let Some(peer) = self.state.peers.first_mut() {
                peer.path = next.to_owned();
            }
            out.push(self.state_evt());
            out.push(SemanticEvt::System {
                text: format!("路径切换到{}", path_label(next)),
            });
        }
        out
    }
}

/// `"direct"` / `"relay"` / `"none"` → 界面上的中文说法。
#[must_use]
pub fn path_label(path: &str) -> &'static str {
    match path {
        "direct" => "直连",
        "relay" => "中继",
        _ => "无",
    }
}

/// `"hardware"` / `"software"` / 其它 → 界面上的中文说法。
#[must_use]
pub fn anchor_label(anchor: &str) -> &'static str {
    match anchor {
        "hardware" => "硬件",
        "software" => "软件",
        _ => "未知",
    }
}

fn now_ts() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 由字符串造一个稳定的 16 位十六进制串（FNV-1a），给假房间 id / 邀请码用。
fn fake_hex(seed: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in seed.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hex::encode(hash.to_be_bytes())
}

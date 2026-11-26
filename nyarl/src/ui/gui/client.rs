//! 语义通道的客户端。
//!
//! 界面只认 [`Backend`] 这一层：发命令、收事件，不关心对面是谁。
//!
//! - [`IpcBackend`]：真客户端。后台线程按契约（`I:\K\.plan\20261126-semantic-ipc.md`
//!   §2.2–§2.6）连 `nyarl-daemon`：首帧 `Hello { kind: Some("semantic") }`，
//!   命令经发件队列写进 socket，事件经 `std::sync::mpsc` 回界面，断线自动重连。
//! - [`FakeBackend`]：本地假数据，给无窗口的界面测试用。
//!
//! 契约类型就是 `crate::ipc::semantic` 那一份（daemon 侧同一份定义），这里不再镜像。

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crate::brand;
use crate::daemon::client::DaemonClient;
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::ipc::token;

pub use crate::ipc::semantic::{
    Passphrase, PeerInfo, RoomInfo, SemanticCmd, SemanticEvt, SemanticState,
};
// ── 界面与后端之间的接口 ──

/// 界面与后端之间唯一的接口。
///
/// - [`Backend::dispatch`]：发一条命令，同步返回这条命令直接产生的事件
///   （`Done` / `State` / `Error`），调用方据此立刻反馈；
/// - [`Backend::poll`]：取走异步到达的事件（对方的消息、路径切换、连接断开）。
///
/// 两者都由界面每帧各调一次，因此都不许阻塞（[`IpcBackend`] 只是塞队列、排空 mpsc）。
pub trait Backend {
    fn dispatch(&mut self, id: u64, cmd: SemanticCmd) -> Vec<SemanticEvt>;
    fn poll(&mut self) -> Vec<SemanticEvt>;
}

// ── 真客户端 ──

/// 读循环的轮转间隔：收帧、发件、看界面还在不在都靠它。
const POLL_INTERVAL: Duration = Duration::from_millis(15);
/// 断线后第一次重试前等多久；之后逐次翻倍到 [`MAX_RETRY`]。
const FIRST_RETRY: Duration = Duration::from_millis(500);
const MAX_RETRY: Duration = Duration::from_secs(10);
/// 拉起 daemon 后等它就绪的上限（daemon 要打开存储、起 Tor 后台任务）。
const SPAWN_TIMEOUT: Duration = Duration::from_secs(30);

/// 真客户端：连 `nyarl-daemon` 的语义通道。
///
/// 界面线程只做两件不阻塞的事：把命令塞进发件队列（[`Backend::dispatch`]）、
/// 从 mpsc 里排空事件（[`Backend::poll`]）；连接、握手、收帧、重连都在一个后台线程里。
pub struct IpcBackend {
    commands: Sender<ClientMsg>,
    events: Receiver<SemanticEvt>,
}

impl IpcBackend {
    /// 连 `port` 对应的 daemon；没在跑就按 `daemon::client` 的逻辑拉起。
    ///
    /// 立刻返回：界面第一帧就能画出来，连接进展与失败都以 `System` / `Error` 事件到达。
    #[must_use]
    pub fn start(port: u16) -> Self {
        let (commands, command_rx) = mpsc::channel();
        let (event_tx, events) = mpsc::channel();
        if let Err(error) = thread::Builder::new()
            .name("gui-ipc".to_owned())
            .spawn(move || supervise(port, command_rx, event_tx))
        {
            // 线程都起不来就别撑着了：发件队列对端已挂，dispatch 会回一条 io 错误
            eprintln!("起 IPC 线程失败: {error}");
        }
        Self { commands, events }
    }
}

impl Backend for IpcBackend {
    fn dispatch(&mut self, id: u64, cmd: SemanticCmd) -> Vec<SemanticEvt> {
        match self.commands.send(ClientMsg::Cmd { id, cmd }) {
            Ok(()) => Vec::new(),
            Err(_) => vec![SemanticEvt::Error {
                code: "io".to_owned(),
                message: "与守护进程的连接已经断开，这条命令没有发出去".to_owned(),
            }],
        }
    }

    fn poll(&mut self) -> Vec<SemanticEvt> {
        self.events.try_iter().collect()
    }
}

/// 连接管理：连上就跑读循环，断了等一会儿重连（界面在就继续，界面没了就退出）。
fn supervise(port: u16, commands: Receiver<ClientMsg>, events: Sender<SemanticEvt>) {
    let mut backoff = FIRST_RETRY;
    let mut last_notice: Option<String> = None;
    loop {
        let reason = match connect(port) {
            Ok(mut client) => {
                // 连上了：重试间隔与「同一句提示不刷屏」都归零
                backoff = FIRST_RETRY;
                last_notice = None;
                match session(&mut client, &commands, &events) {
                    None => return,
                    Some(reason) => reason,
                }
            }
            Err(error) => error,
        };
        if !notice(&events, &mut last_notice, &reason) {
            return;
        }
        thread::sleep(backoff);
        backoff = (backoff * 2).min(MAX_RETRY);
    }
}

/// 连一次：状态文件在就直接握语义通道，不行就拉起 daemon 再等它就绪。
fn connect(port: u16) -> Result<DaemonClient, String> {
    let data_dir = brand::data_dir_for_port(port);
    if let Some(state) = token::read_state(&data_dir) {
        if let Ok(client) = DaemonClient::connect_semantic(&state) {
            return Ok(client);
        }
    }

    crate::daemon::client::spawn_daemon(port)?;
    let deadline = Instant::now() + SPAWN_TIMEOUT;
    let mut last = String::from("状态文件未出现");
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
        let Some(state) = token::read_state(&data_dir) else {
            continue;
        };
        match DaemonClient::connect_semantic(&state) {
            Ok(client) => return Ok(client),
            Err(error) => last = error,
        }
    }
    Err(format!("守护进程未在 {SPAWN_TIMEOUT:?} 内就绪: {last}"))
}

/// 一条连接的读循环：发件、收帧、把 `Evt` 交给界面。
///
/// 返回 `None` 表示界面已经不听了（渠道断了），`Some(reason)` 是这条连接结束的原因。
fn session(
    client: &mut DaemonClient,
    commands: &Receiver<ClientMsg>,
    events: &Sender<SemanticEvt>,
) -> Option<String> {
    loop {
        // 发件：界面线程塞进来的帧在这里落到 socket
        while let Ok(frame) = commands.try_recv() {
            if let Err(error) = client.send(&frame) {
                return Some(error);
            }
        }
        match client.poll() {
            Ok(frames) => {
                for frame in frames {
                    match frame {
                        DaemonMsg::Evt(evt) => {
                            if events.send(*evt).is_err() {
                                return None;
                            }
                        }
                        // 语义客户端不发空 Ready，也不该收到快照；收到就忽略
                        DaemonMsg::Ready | DaemonMsg::Snapshot(_) => {}
                        DaemonMsg::Error { message } => {
                            return Some(format!("守护进程拒绝这条连接: {message}"));
                        }
                        DaemonMsg::Exit { message } => {
                            return Some(format!("守护进程结束了会话: {message}"));
                        }
                    }
                }
            }
            Err(error) => return Some(error),
        }
        thread::sleep(POLL_INTERVAL);
    }
}

/// 把一条连接结束的原因变成界面上的系统行；同一句不重复刷屏。
///
/// 返回 `false` 表示界面那边已经没人听了（渠道断了）。
fn notice(events: &Sender<SemanticEvt>, last: &mut Option<String>, reason: &str) -> bool {
    let text = format!("{reason}；正在重连");
    if last.as_deref() == Some(text.as_str()) {
        return true;
    }
    *last = Some(text.clone());
    events.send(SemanticEvt::System { text }).is_ok()
}

/// 每多少次 `poll` 模拟一次路径切换（60 fps 下约 2 秒）。
const PATH_SWITCH_EVERY: u64 = 120;
/// 自己发出一条消息后，隔多少次 `poll` 收到对方的回信（约 1/3 秒）。
const REPLY_DELAY: u64 = 20;

/// 本地假后端：不发网络，按契约的事件形状造数据，用来把界面与交互跑通。
///
/// 行为：
/// - 启动就回 `Ready`，带两个房间、两条连接和几行示例消息（见 [`FakeBackend::greet`]）；
/// - `SendText` 立刻回一条 `mine = true` 的 `Message`，并在稍后的 `poll` 里回一条对方消息；
/// - `CreateRoom` 先校验创建码：没有创建码回 `Done { ok: false }` + `Error { code: "unsupported" }`，
///   有就建房并回 `State` + `Done { ok: true, detail: 房间 hex }`；
/// - `JoinRoom` 校验邀请码（16 位以上十六进制），不合格回 `Done { ok: false }` + `Error`；
/// - `GenerateInvite` 先回 `Done { ok: true }`，随后（下一次 `poll`）吐一个假的 `Invite`
///   事件——与真 daemon 一样：码要等中继回来才成形；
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
                // 假数据直接是「已就绪」：界面测试要看的是主界面
                auth: crate::ipc::semantic::auth::READY.to_owned(),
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
            SemanticCmd::CreateRoom { name, create_code } => {
                if create_code
                    .as_deref()
                    .is_none_or(|code| code.trim().is_empty())
                {
                    return vec![
                        SemanticEvt::Done {
                            id,
                            ok: false,
                            detail: "缺少创建码".to_owned(),
                        },
                        SemanticEvt::Error {
                            code: "unsupported".to_owned(),
                            message: "创建房间需要中继管理员签发的创建码（假数据）".to_owned(),
                        },
                    ];
                }
                // 真 daemon 回的是完整的 64 位十六进制房间 id，假后端也照这个形状造
                let room_id: String = (0..4)
                    .map(|part| fake_hex(&format!("{name}-{part}")))
                    .collect();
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
                        detail: room_id,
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
                let code = format!(
                    "nyarl-room-invite:{}#fake{}",
                    fake_hex(&room),
                    self.invites
                );
                let room = room.clone();
                self.queue(1, SemanticEvt::Invite { room: room.clone(), code });
                vec![SemanticEvt::Done {
                    id,
                    ok: true,
                    detail: format!("已请求为房间 {room} 生成邀请码"),
                }]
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
            SemanticCmd::Setup { passphrase } => {
                if passphrase.expose().len() < 10 {
                    return vec![
                        SemanticEvt::Done {
                            id,
                            ok: false,
                            detail: "口令至少 10 位".to_owned(),
                        },
                        SemanticEvt::Error {
                            code: "weak_passphrase".to_owned(),
                            message: "口令至少 10 位，且至少包含小写字母、大写字母、数字中的两类"
                                .to_owned(),
                        },
                    ];
                }
                self.state.auth = crate::ipc::semantic::auth::READY.to_owned();
                vec![
                    self.state_evt(),
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: "身份已就绪".to_owned(),
                    },
                ]
            }
            SemanticCmd::Unlock { passphrase } => {
                if passphrase.expose().is_empty() {
                    return vec![
                        SemanticEvt::Done {
                            id,
                            ok: false,
                            detail: "口令不正确".to_owned(),
                        },
                        SemanticEvt::Error {
                            code: "bad_passphrase".to_owned(),
                            message: "口令不正确".to_owned(),
                        },
                    ];
                }
                self.state.auth = crate::ipc::semantic::auth::READY.to_owned();
                vec![
                    self.state_evt(),
                    SemanticEvt::Done {
                        id,
                        ok: true,
                        detail: "身份已就绪".to_owned(),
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

//! 界面状态与事件归并：后端来的一切都先进这里，再由 `views` 画出来。
//!
//! 这一层不碰 `egui` 的绘图细节，只持状态；`views::render` 只读这里的状态、
//! 把用户操作折成 [`views::FrameOut`] 交回来，由 [`GuiApp::route`] 落到命令上。
//! 这样点击路径可以在没有窗口的情况下用 `egui::Context::run_ui` 驱动（见本文件测试）。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::brand;
use crate::ipc::semantic::auth;

use super::client::{
    anchor_label, path_label, Backend, Passphrase, SemanticCmd, SemanticEvt, SemanticState,
};
use super::views::{self, FrameOut};

/// 截图那一帧的序号：窗口起来、字体装好、排版稳定之后再截。
const SHOT_FRAME: u64 = 10;
/// 等真数据（口令结果 / 真实 peer id / 房间）最多再等这么久：到点按现状截，不无限等。
const SHOT_TIMEOUT: Duration = Duration::from_secs(180);

/// 口令命令的命令名：结果提示与「在飞」判断都按它认。
const AUTH_CMD_SETUP: &str = "创建口令";
const AUTH_CMD_UNLOCK: &str = "解锁";

/// 提交后可以关掉弹窗的命令（其它命令成功不关弹窗，比如设置里的开关）。
const DIALOG_COMMANDS: [&str; 2] = ["创建房间", "加入房间"];

/// 口令页：新档案是「创建口令」，老档案是「解锁」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthPage {
    Setup,
    Unlock,
}

/// 弹窗。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dialog {
    CreateRoom,
    JoinRoom,
    Settings,
}

/// 消息列表里的一行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ChatLine {
    /// 自己发的
    Mine { text: String, ts: u64 },
    /// 对方发的
    Peer { sender: String, text: String, ts: u64 },
    /// 系统提示（居中的灰字）
    System { text: String },
}

/// 截图计划（`NYARL_SHOT` 环境变量）：截完就关窗口。
#[derive(Debug, Clone)]
pub(super) struct ShotPlan {
    pub(super) path: PathBuf,
    pub(super) dialog: Option<Dialog>,
    /// 截之前先用界面自己的一套方法做一件事（真机联调时没有人在点鼠标）
    pub(super) script: ShotScript,
}

/// 截图前的动作：走的是点击路径调用的同一批方法（见 `GuiApp::route` 与弹窗提交）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ShotScript {
    /// 什么都不做，截当前界面
    None,
    /// 略过口令页：等后端状态到齐就截（截的是创建口令页 / 解锁页）
    AuthPage,
    /// 走一遍口令流程：填 `NYARL_SHOT_PASS`（确认框同值）→ 提交 → 等就绪 →
    /// 有房间名/创建码时再建一个房间 → 截建成后的主界面
    SignIn,
    /// 填创建码与房间名 → 提交「创建房间」，截建成后的界面
    Create,
    /// 对当前房间生成邀请码，截邀请码框
    Invite,
    /// 往当前房间发一条消息，截自己那条消息
    Send,
}

impl ShotPlan {
    /// `NYARL_SHOT` 有值就截图；`create` / `join` / `settings` 会先打开对应弹窗，
    /// 其它值（例如 `1`）截主界面。落盘路径默认 `I:/K/scratch/gui-shot.png`，
    /// 可用 `NYARL_SHOT_OUT` 覆盖。
    ///
    /// 真机联调用的三个值会先做一次动作再截：`created`（建房）/ `invite`（邀请码）/
    /// `sent`（发消息）；房间名、创建码、消息文本分别从 `NYARL_SHOT_NAME` /
    /// `NYARL_SHOT_CODE` / `NYARL_SHOT_TEXT` 读。
    pub(super) fn from_env() -> Option<Self> {
        let value = std::env::var("NYARL_SHOT").ok()?;
        let path = std::env::var_os("NYARL_SHOT_OUT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("I:/K/scratch/gui-shot.png"));
        let (dialog, script) = match value.trim() {
            "create" => (Some(Dialog::CreateRoom), ShotScript::None),
            "join" => (Some(Dialog::JoinRoom), ShotScript::None),
            "settings" => (Some(Dialog::Settings), ShotScript::None),
            "created" => (None, ShotScript::Create),
            "invite" => (None, ShotScript::Invite),
            "sent" => (None, ShotScript::Send),
            // 口令页：截当前口令页（不填不改），等后端状态到齐
            "auth" => (None, ShotScript::AuthPage),
            // 口令流程：填口令 → 就绪 →（给了房间名就）建房 → 截主界面
            "signin" => (None, ShotScript::SignIn),
            _ => (None, ShotScript::None),
        };
        Some(Self {
            path,
            dialog,
            script,
        })
    }

    /// 脚本要用的三样输入（只有对应的脚本才读）。
    pub(super) fn script_input(&self) -> (String, String, String) {
        let env = |key: &str| std::env::var(key).unwrap_or_default();
        (
            env("NYARL_SHOT_NAME"),
            env("NYARL_SHOT_CODE"),
            env("NYARL_SHOT_TEXT"),
        )
    }
}

/// 界面状态。后端事件进来后一切都在这里落定，`views` 只负责画。
pub(super) struct GuiApp {
    backend: Box<dyn Backend>,
    pub(super) state: SemanticState,
    pub(super) current_room: Option<String>,
    /// 房间 id → 该房间的消息（系统提示也落在这里，键是当前房间）
    transcripts: HashMap<String, Vec<ChatLine>>,
    pub(super) input: String,
    pub(super) dialog: Option<Dialog>,
    pub(super) create_name: String,
    /// 创建码（中继管理员签发；建房必需，同 TUI 创建房间弹窗收的那一串）
    pub(super) create_code: String,
    pub(super) join_invite: String,
    pub(super) allow_public_endpoint: bool,
    /// `(code, message)`：非空就弹错误提示
    pub(super) error: Option<(String, String)>,
    /// 已解锁但没有身份时的提示（身份初始化失败一类的异常）
    pub(super) init_hint: Option<String>,
    /// 口令页上的就地错误（不弹模态框：解锁前看不到主界面）
    pub(super) auth_error: Option<String>,
    /// 「创建口令」页的输入
    pub(super) auth_passphrase: String,
    /// 「创建口令」页的确认输入
    pub(super) auth_confirm: String,
    /// 口令命令在飞：等后台初始化回来
    auth_busy: bool,
    /// 在飞时停在哪个页上（中间态不换页）
    busy_page: Option<AuthPage>,
    /// 阶梯锁定到什么时候
    auth_lock_until: Option<Instant>,
    /// 后端给过至少一份状态（截图等真数据用）
    got_state: bool,
    /// 生成邀请码后要显示在可复制框里的文本（daemon 给了什么就显什么）
    pub(super) invite_text: Option<String>,
    /// 系统字体里找不到中文字体：状态栏挂一行小字
    pub(super) font_missing: bool,
    /// 已发出、还没收到 `Done` 的命令：id → 命令名（结果提示里用）
    pending_cmds: HashMap<u64, &'static str>,
    next_cmd: u64,
    frames: u64,
    shot: Option<ShotPlan>,
    shot_requested: bool,
    shot_done: Arc<AtomicBool>,
    /// 截图前的动作只做一次
    shot_script_ran: bool,
    /// 多步脚本走到第几步（口令 → 就绪 → 建房）
    shot_phase: u8,
    /// 脚本开始等的时刻（到 #SHOT_TIMEOUT 就不再等，按现状截）
    shot_started: Instant,
}

impl GuiApp {
    /// 建界面并立刻收下后端的第一批事件（`Ready` 与示例消息）。
    pub(super) fn new(backend: Box<dyn Backend>) -> Self {
        let mut app = Self {
            backend,
            state: SemanticState::default(),
            current_room: None,
            transcripts: HashMap::new(),
            input: String::new(),
            dialog: None,
            create_name: String::new(),
            create_code: String::new(),
            join_invite: String::new(),
            allow_public_endpoint: false,
            error: None,
            init_hint: None,
            auth_error: None,
            auth_passphrase: String::new(),
            auth_confirm: String::new(),
            auth_busy: false,
            busy_page: None,
            auth_lock_until: None,
            got_state: false,
            invite_text: None,
            font_missing: false,
            pending_cmds: HashMap::new(),
            next_cmd: 0,
            frames: 0,
            shot: None,
            shot_requested: false,
            shot_done: Arc::new(AtomicBool::new(false)),
            shot_script_ran: false,
            shot_phase: 0,
            shot_started: Instant::now(),
        };
        for evt in app.backend.poll() {
            app.apply_evt(evt);
        }
        app
    }

    pub(super) fn set_font_missing(&mut self, missing: bool) {
        self.font_missing = missing;
    }

    /// 装好截图计划；带弹窗的话先把弹窗打开，截出来的图才有它。
    pub(super) fn set_shot(&mut self, plan: Option<ShotPlan>) {
        if let Some(plan) = &plan {
            self.dialog = plan.dialog;
        }
        if plan.is_some() {
            self.shot_started = Instant::now();
        }
        self.shot = plan;
    }

    // ── 后端事件 → 界面状态 ──

    /// 把一条后端事件并进界面状态。
    pub(super) fn apply_evt(&mut self, evt: SemanticEvt) {
        match evt {
            SemanticEvt::Ready { state } | SemanticEvt::State { state } => self.apply_state(state),
            SemanticEvt::Message {
                room,
                sender,
                text,
                ts,
                mine,
            } => self.push_message(&room, &sender, &text, ts, mine),
            SemanticEvt::System { text } => self.push_system(&text),
            SemanticEvt::Invite { room, code } => self.apply_invite(&room, &code),
            SemanticEvt::Error { code, message } => self.apply_error(&code, &message),
            SemanticEvt::Done { id, ok, detail } => self.apply_cmd_result(id, ok, &detail),
        }
    }

    /// 错误事件：口令页上就地显示，主界面上弹模态框。
    ///
    /// 口令相关的错误必须就地显示：解锁前整页都是口令页，弹窗会把它挡住，
    /// 还会让「锁定还剩几秒」看不见。
    fn apply_error(&mut self, code: &str, message: &str) {
        let auth_code = matches!(
            code,
            "bad_passphrase" | "locked_out" | "weak_passphrase" | "already_initialized"
                | "not_initialized"
        );
        if auth_code || self.auth_page().is_some() {
            self.auth_busy = false;
            if code == "locked_out" {
                if let Ok(secs) = message.trim().parse::<u64>() {
                    self.auth_lock_until = Some(Instant::now() + Duration::from_secs(secs));
                    self.auth_error = Some(format!("尝试次数过多，锁定 {secs} 秒"));
                    return;
                }
            }
            self.auth_error = Some(message.to_owned());
            return;
        }
        self.error = Some((code.to_owned(), message.to_owned()));
    }

    /// 整份状态覆盖：房间、状态栏字段、当前房间、口令状态。
    fn apply_state(&mut self, state: SemanticState) {
        self.got_state = true;
        // 口令页负责「没初始化 / 没过口令」，这里只留「报告已就绪但身份是空的」这种异常
        self.init_hint = if state.auth == auth::READY && state.peer_id.is_empty() {
            Some(missing_identity_hint())
        } else {
            None
        };
        if state.auth == auth::READY {
            // 进主界面就把口令丢掉：它只该活在口令页的输入框与发送帧里
            self.auth_busy = false;
            self.busy_page = None;
            self.auth_error = None;
            self.auth_lock_until = None;
            self.auth_passphrase.clear();
            self.auth_confirm.clear();
        }
        self.state = state;
        let still_there = self
            .current_room
            .as_ref()
            .is_some_and(|room| self.state.rooms.iter().any(|info| &info.id == room));
        if !still_there {
            self.current_room = self.state.rooms.first().map(|info| info.id.clone());
        }
    }

    /// 追加一条消息。不是当前房间的对方消息会把未读数加一。
    pub(super) fn push_message(
        &mut self,
        room: &str,
        sender: &str,
        text: &str,
        ts: u64,
        mine: bool,
    ) {
        let line = if mine {
            ChatLine::Mine {
                text: text.to_owned(),
                ts,
            }
        } else {
            ChatLine::Peer {
                sender: sender.to_owned(),
                text: text.to_owned(),
                ts,
            }
        };
        self.transcripts
            .entry(room.to_owned())
            .or_default()
            .push(line);
        if !mine && self.current_room.as_deref() != Some(room) {
            if let Some(info) = self.state.rooms.iter_mut().find(|info| info.id == room) {
                info.unread = info.unread.saturating_add(1);
            }
        }
    }

    /// 往当前房间追加一条系统提示。
    pub(super) fn push_system(&mut self, text: &str) {
        let key = self.current_key().to_owned();
        self.transcripts
            .entry(key)
            .or_default()
            .push(ChatLine::System {
                text: text.to_owned(),
            });
    }

    /// 命令结果：成功就记成一行系统提示、并在命令来自弹窗时关掉弹窗；失败就弹错误。
    ///
    /// `id` 对上 [`GuiApp::dispatch`] 时记下的命令名，所以提示里能写清是哪条命令的结果。
    pub(super) fn apply_cmd_result(&mut self, id: u64, ok: bool, detail: &str) {
        let name = self.pending_cmds.remove(&id).unwrap_or("命令");
        // 口令页上的失败就地显示（不换模态框）
        if !ok && self.auth_page().is_some() {
            self.auth_busy = false;
            self.auth_error = Some(detail.to_owned());
            return;
        }
        if ok {
            // 只有弹窗自身提交的命令才关弹窗；设置里的开关成功也留在弹窗里
            if DIALOG_COMMANDS.contains(&name) {
                self.dialog = None;
            }
            if name == "创建房间" {
                // daemon 回的是房间 id hex：建成后直接切过去，房间列表里的新房间就是当前房间
                let room_id = detail.trim().to_owned();
                if is_room_id(&room_id) {
                    self.current_room = Some(room_id);
                }
                let room_name = self.create_name.trim().to_owned();
                self.create_name.clear();
                self.create_code.clear();
                if !room_name.is_empty() {
                    self.push_system(&format!("房间「{room_name}」已创建，把邀请码发给对方就能进来"));
                }
                return;
            }
            if !detail.is_empty() {
                self.push_system(&format!("{name}：{detail}"));
            }
        } else {
            self.error = Some(("cmd".to_owned(), format!("{name}失败：{detail}")));
        }
    }

    // ── 界面操作 → 命令 ──

    /// 发一条命令给后端，并把同步回来的事件并进状态。
    pub(super) fn dispatch(&mut self, name: &'static str, cmd: SemanticCmd) {
        self.next_cmd += 1;
        let id = self.next_cmd;
        self.pending_cmds.insert(id, name);
        for evt in self.backend.dispatch(id, cmd) {
            self.apply_evt(evt);
        }
    }

    /// 取走后端异步到达的事件（每帧一次）。
    pub(super) fn drain_backend(&mut self) {
        for evt in self.backend.poll() {
            self.apply_evt(evt);
        }
    }

    /// 邀请码就到：填进可复制框，并把界面切到码所属的房间。
    ///
    /// 码是完整原文（含 `#` 后的一次性加入凭据），不做截断：换行与空格会把码拆裱。
    fn apply_invite(&mut self, room: &str, code: &str) {
        self.invite_text = Some(code.trim().to_owned());
        if !room.is_empty() {
            self.current_room = Some(room.to_owned());
        }
        self.push_system(&format!("邀请码已生成（房间 {}）", short_room(room)));
    }

    /// 把输入框里的文字发出去（房间按当前选中的）。
    pub(super) fn send_input(&mut self) {
        let text = self.input.trim().to_owned();
        if text.is_empty() {
            return;
        }
        if self.current_room.is_none() {
            self.error = Some(("no_room".to_owned(), "先在左边选一个房间".to_owned()));
            return;
        }
        self.input.clear();
        self.dispatch(
            "发送消息",
            SemanticCmd::SendText {
                room: self.current_room.clone(),
                text,
            },
        );
    }

    pub(super) fn select_room(&mut self, room: &str) {
        self.current_room = Some(room.to_owned());
        if let Some(info) = self.state.rooms.iter_mut().find(|info| info.id == room) {
            info.unread = 0;
        }
    }

    /// 「创建房间」弹窗的确定。
    ///
    /// 房间名与创建码一起下发：建房要中继签发的创建码（`DevelopmentRoomCreateCapability`），
    /// 本机造不出来。码留空也发（daemon 会回一条清楚的 `unsupported`），错误弹窗里直接看得到。
    pub(super) fn create_room_submit(&mut self) {
        let name = self.create_name.trim().to_owned();
        if name.is_empty() {
            self.error = Some(("no_room".to_owned(), "房间名不能为空".to_owned()));
            return;
        }
        let code = self.create_code.trim().to_owned();
        self.dispatch(
            "创建房间",
            SemanticCmd::CreateRoom {
                name,
                create_code: (!code.is_empty()).then_some(code),
            },
        );
    }

    /// 「加入房间」弹窗的确定。
    pub(super) fn join_room_submit(&mut self) {
        let invite = self.join_invite.trim().to_owned();
        if invite.is_empty() {
            self.error = Some(("not_member".to_owned(), "先粘贴邀请码".to_owned()));
            return;
        }
        self.join_invite.clear();
        self.dispatch("加入房间", SemanticCmd::JoinRoom { invite });
    }

    /// 「生成邀请码」按钮：给当前房间要一个邀请码。
    pub(super) fn generate_invite(&mut self) {
        let Some(room) = self.current_room.clone() else {
            self.error = Some(("no_room".to_owned(), "先在左边选一个房间".to_owned()));
            return;
        };
        self.dispatch("生成邀请码", SemanticCmd::GenerateInvite { room });
    }

    /// 设置里的 `allow_public_endpoint` 开关：改动即下发。
    ///
    /// TODO(协议对接): 契约的 `SemanticState` 里没有配置项，第一版开关只活在界面里；
    /// daemon 侧能回配置之后，从 `State` 里回填初值。
    pub(super) fn set_allow_public_endpoint(&mut self, allowed: bool) {
        self.allow_public_endpoint = allowed;
        self.dispatch(
            "修改设置",
            SemanticCmd::SetConfig {
                key: "allow_public_endpoint".to_owned(),
                value: allowed.to_string(),
            },
        );
    }

    // ── 读状态的小工具（给 `views` 用） ──

    fn current_key(&self) -> &str {
        self.current_room.as_deref().unwrap_or("")
    }

    pub(super) fn current_room_name(&self) -> Option<&str> {
        let room = self.current_room.as_deref()?;
        self.state
            .rooms
            .iter()
            .find(|info| info.id == room)
            .map(|info| info.name.as_str())
    }

    pub(super) fn current_room_pinned(&self) -> bool {
        self.current_room
            .as_deref()
            .and_then(|room| self.state.rooms.iter().find(|info| info.id == room))
            .is_some_and(|info| info.pinned)
    }

    /// 当前房间的消息（系统提示也在里面，排在时间顺序上）。
    pub(super) fn current_transcript(&self) -> &[ChatLine] {
        self.transcripts
            .get(self.current_key())
            .map_or(&[], Vec::as_slice)
    }

    // ── 每帧 ──

    /// 画一帧：`views` 只画不决，操作折成 [`FrameOut`] 回来由 [`GuiApp::route`] 执行。
    fn frame(&mut self, ui: &mut egui::Ui) {
        self.auth_tick();
        if self.auth_page().is_some() {
            // 口令页是整页的：没有房间列表、没有输入框，也就没有可路由的主界面操作
            views::render_auth(self, ui);
            return;
        }
        let out = views::render(self, ui);
        self.route(out);
    }

    /// 把这一帧的用户操作落到命令上。
    pub(super) fn route(&mut self, out: FrameOut) {
        if let Some(room) = out.room_clicked {
            self.select_room(&room);
        }
        if out.create_room.clicked() {
            self.create_name.clear();
            self.create_code.clear();
            self.dialog = Some(Dialog::CreateRoom);
        }
        if out.generate_invite.clicked() {
            self.generate_invite();
        }
        if out.settings.clicked() {
            self.dialog = Some(Dialog::Settings);
        }
        if out.send_requested {
            self.send_input();
            // 回车发送会让输入框失焦，这里要回来，方便接着敲下一条
            out.input.request_focus();
        }
    }

    /// 状态栏上「路径」「锚」这类字符串。
    pub(super) fn status_path(&self) -> &'static str {
        path_label(&self.state.current_path)
    }

    // ── 口令页（创建口令 / 解锁） ──

    /// 现在该画哪个口令页；`None` = 已就绪，走主界面。
    pub(super) fn auth_page(&self) -> Option<AuthPage> {
        if self.state.auth == auth::READY {
            return None;
        }
        // 命令在飞时留在原来那一页上：中间态（口令已落盘、身份还在后台）不该换页
        if self.auth_busy {
            if let Some(page) = self.busy_page {
                return Some(page);
            }
        }
        Some(if self.state.auth == auth::NEEDS_SETUP {
            AuthPage::Setup
        } else {
            AuthPage::Unlock
        })
    }

    /// 阶梯锁定还剩几秒（0 = 没锁）。
    pub(super) fn lockout_remaining(&self) -> u64 {
        let Some(until) = self.auth_lock_until else {
            return 0;
        };
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            0
        } else {
            left.as_secs() + 1
        }
    }

    /// 每帧清掉过期的锁定截止时刻（倒计时走完按钮自己就活了）。
    fn auth_tick(&mut self) {
        if self
            .auth_lock_until
            .is_some_and(|until| Instant::now() >= until)
        {
            self.auth_lock_until = None;
        }
    }

    /// 「创建口令」页的确定：两次输入一致且过规则才发命令。
    pub(super) fn setup_submit(&mut self) {
        if self.auth_busy {
            return;
        }
        if self.auth_passphrase != self.auth_confirm {
            self.auth_error = Some("两次输入的口令不一致".to_owned());
            return;
        }
        if let Err(reason) = passphrase_rule(&self.auth_passphrase) {
            self.auth_error = Some(reason);
            return;
        }
        self.auth_error = None;
        self.auth_busy = true;
        self.busy_page = Some(AuthPage::Setup);
        self.dispatch(
            AUTH_CMD_SETUP,
            SemanticCmd::Setup {
                passphrase: Passphrase::new(self.auth_passphrase.clone()),
            },
        );
    }

    /// 「解锁」页的确定：锁定倒计时没走完不发命令（也不做派生）。
    pub(super) fn unlock_submit(&mut self) {
        if self.auth_busy || self.lockout_remaining() > 0 {
            return;
        }
        let passphrase = self.auth_passphrase.clone();
        if passphrase.is_empty() {
            self.auth_error = Some("先输入口令".to_owned());
            return;
        }
        self.auth_error = None;
        self.auth_busy = true;
        self.busy_page = Some(AuthPage::Unlock);
        self.dispatch(
            AUTH_CMD_UNLOCK,
            SemanticCmd::Unlock {
                passphrase: Passphrase::new(passphrase),
            },
        );
    }

    /// 口令命令在飞（页面上显示进度、按钮置灰）。
    pub(super) fn auth_busy(&self) -> bool {
        self.auth_busy
    }

    /// 后端是否已经给过真数据（截图用：没有真数据时多等几帧）。
    fn has_backend_data(&self) -> bool {
        !self.state.peer_id.is_empty() || !self.state.rooms.is_empty()
    }

    /// 截图前的动作：到第 `SHOT_FRAME` 帧、后端已经连上就做一次。
    ///
    /// 走的是界面自己的方法（`create_room_submit` / `generate_invite` / `send_input`），
    /// 与鼠标点出来的效果一模一样，只是没有人去点。
    fn run_shot_script(&mut self) {
        let Some(plan) = self.shot.clone() else {
            return;
        };
        if self.frames < SHOT_FRAME {
            return;
        }
        if plan.script == ShotScript::SignIn {
            self.run_signin_script(&plan);
            return;
        }
        if self.shot_script_ran
            || matches!(plan.script, ShotScript::None | ShotScript::AuthPage)
            || !self.has_backend_data()
        {
            return;
        }
        let (name, code, text) = plan.script_input();
        // 邀请码 / 发消息都要先站到指定房间里（等于在左侧列表里点一下）。
        // 房间还没进列表就等下一帧：首帧的状态可能还不带房间（daemon 懒加载）。
        if !name.is_empty() {
            let Some(id) = self
                .state
                .rooms
                .iter()
                .find(|info| info.name == name)
                .map(|info| info.id.clone())
            else {
                return;
            };
            self.select_room(&id);
        }
        self.shot_script_ran = true;
        match plan.script {
            ShotScript::Create => {
                self.create_name = name;
                self.create_code = code;
                self.create_room_submit();
            }
            ShotScript::Invite => self.generate_invite(),
            ShotScript::Send => {
                self.input = text;
                self.send_input();
            }
            // 口令脚本不走这条路（见 run_signin_script），口令页自己不填不截
            ShotScript::None | ShotScript::AuthPage | ShotScript::SignIn => {}
        }
    }

    /// 口令脚本：提交口令 → 等就绪 → （给了房间名/创建码就）建一个房间。
    ///
    /// 每一步都等上一段落定：口令在飞时不提交第二次，身份没就绪不建房。
    fn run_signin_script(&mut self, plan: &ShotPlan) {
        match self.shot_phase {
            0 => {
                // 先等后端给过一份真状态：缺省状态是 needs_setup，不能据此就往空档案里设口令
                if !self.got_state {
                    return;
                }
                let passphrase = shot_passphrase();
                if passphrase.is_empty() {
                    return;
                }
                match self.auth_page() {
                    Some(AuthPage::Setup) => {
                        self.auth_passphrase = passphrase.clone();
                        self.auth_confirm = passphrase;
                        self.setup_submit();
                        self.shot_phase = 1;
                    }
                    Some(AuthPage::Unlock) => {
                        self.auth_passphrase = passphrase;
                        self.unlock_submit();
                        self.shot_phase = 1;
                    }
                    // 已经就绪（同一份档案第二次进来）：直接去建房那一步
                    None => self.shot_phase = 2,
                }
            }
            1 => {
                if self.auth_page().is_none() {
                    self.shot_phase = 2;
                }
            }
            2 => {
                let (name, code, _) = plan.script_input();
                if name.is_empty() || self.state.rooms.iter().any(|info| info.name == name) {
                    return;
                }
                self.create_name = name;
                self.create_code = code;
                self.create_room_submit();
                self.shot_phase = 3;
            }
            _ => {}
        }
    }

    /// 这个脚本要的东西到齐了没（没到就不截，等下一帧）。
    fn shot_script_ready(&self, plan: &ShotPlan) -> bool {
        match plan.script {
            ShotScript::None => true,
            // 口令页：后端状态到了、确实还没就绪（否则截到的是主界面）
            ShotScript::AuthPage => self.got_state && self.state.auth != auth::READY,
            ShotScript::SignIn => {
                let (name, _, _) = plan.script_input();
                let room_ready =
                    name.is_empty() || self.state.rooms.iter().any(|info| info.name == name);
                self.got_state
                    && self.state.auth == auth::READY
                    && !self.state.peer_id.is_empty()
                    && self.error.is_none()
                    && room_ready
            }
            ShotScript::Create => {
                let (name, _, _) = plan.script_input();
                self.current_room.is_some()
                    && self.state.rooms.iter().any(|info| info.name == name)
                    && self.error.is_none()
            }
            ShotScript::Invite => self.invite_text.is_some() && self.error.is_none(),
            ShotScript::Send => {
                let (_, _, text) = plan.script_input();
                self.current_transcript().iter().any(|line| {
                    matches!(line, ChatLine::Mine { text: sent, .. } if sent.trim() == text.trim())
                })
            }
        }
    }

    pub(super) fn status_anchor(&self) -> &'static str {
        if self.anchor_degraded() {
            return anchor_label("software");
        }
        anchor_label(&self.state.anchor)
    }

    /// 本轮实际在用软件锚？
    ///
    /// 状态里的 `anchor` 是 daemon 启动时的判断：TPM 在建立口令那一刻才密封失败、
    /// 当场降级时，daemon 不会重写配置，状态里仍写着 `hardware`。此时数据根下已经
    /// 写下软件锚密钥文件，所以两个信号取或。
    pub(super) fn anchor_degraded(&self) -> bool {
        self.anchor_notice().is_some()
    }

    /// 降级时状态栏那行提示（未降级为 `None`）。
    pub(super) fn anchor_notice(&self) -> Option<&'static str> {
        anchor_notice_for(
            &self.state.anchor,
            crate::auth::anchor::software_anchor_bound(&brand::data_root()),
        )
    }

    fn take_shot_if_due(&mut self, ctx: &egui::Context) {
        let Some(plan) = self.shot.clone() else {
            return;
        };
        if self.frames < SHOT_FRAME || self.shot_requested {
            return;
        }
        // 真后端的数据是异步来的：等真数据再截，否则截到的是空界面。带动作的脚本还要等
        // 命令的回车（房间出现在列表里 / 邀请码到手 / 自己那条消息进列表 / 口令算完）。
        // 等太久（SHOT_TIMEOUT）就按现状截，不无限等。
        if !self.shot_script_ready(&plan) && self.shot_started.elapsed() < SHOT_TIMEOUT {
            return;
        }
        self.shot_requested = true;
        let done = Arc::clone(&self.shot_done);
        let path = plan.path;
        ctx.request_screenshot(move |image| {
            let width = u32::try_from(image.size[0]).unwrap_or(0);
            let height = u32::try_from(image.size[1]).unwrap_or(0);
            let mut rgba = Vec::with_capacity(image.pixels.len() * 4);
            for pixel in &image.pixels {
                rgba.extend_from_slice(&[pixel.r(), pixel.g(), pixel.b(), pixel.a()]);
            }
            match super::write_png(&path, width, height, &rgba) {
                Ok(()) => println!("SHOT_SAVED {path:?} {width}x{height}"),
                Err(error) => eprintln!("截图写盘失败 {path:?}: {error}"),
            }
            done.store(true, Ordering::SeqCst);
        });
    }
}

impl eframe::App for GuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.frames += 1;
        self.drain_backend();
        self.run_shot_script();
        self.frame(ui);

        let ctx = ui.ctx().clone();
        self.take_shot_if_due(&ctx);
        if self.shot_done.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.shot.is_some() {
            ctx.request_repaint();
        } else {
            // 事件是从后台线程经 mpsc 来的，25 ms 轮询一次就够跟手，不用满帧空转
            ctx.request_repaint_after(Duration::from_millis(25));
        }
    }
}

/// 房间 id 的 hex：64 位十六进制才算一个真房间号（`Done.detail` 里就这一串）。
fn is_room_id(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|ch| ch.is_ascii_hexdigit())
}

/// 房间号只显示前 8 位（与房间列表一致）。
fn short_room(room: &str) -> String {
    room.chars().take(8).collect()
}

/// 口令规则（与 daemon 侧 `validate_login_passphrase` 同一套），错时给一句能照做的说明。
fn passphrase_rule(passphrase: &str) -> Result<(), String> {
    crate::auth::passphrase::validate_login_passphrase(passphrase)
        .map_err(|_| "口令至少 10 位，且至少包含小写字母、大写字母、数字中的两类".to_owned())
}

/// 口令脚本用的口令：只从环境变量读，不落盘、不打日志。
fn shot_passphrase() -> String {
    std::env::var("NYARL_SHOT_PASS").unwrap_or_default()
}

/// 报告已解锁、但身份是空的：这是异常（身份初始化失败），界面上没有自己修的办法。
///
/// 「没设口令」「没过口令」都由 `SemanticState::auth` 单独表达，不再落到这句提示上。
fn missing_identity_hint() -> String {
    let root = brand::data_root();
    format!(
        "守护进程报告已解锁，却没有可用身份（身份初始化可能失败）。数据根：{}\n看该目录下 daemon 的日志，再重开这个界面。",
        root.display()
    )
}

/// 降级时给用户看的一行提示（未降级为 `None`）。
///
/// 两个信号都要看，而且它们说的是两回事：
/// - 状态码 `software`：daemon 启动时就选了软件锚（本机无 TPM，或数据根已绑定软件锚）；
/// - 状态码还是 `hardware`、但数据根下已经有软件锚密钥：硬件锚开局可用，建口令那一刻
///   密封失败、当场降级。
///
/// 前者说「已降级 / 硬件锚不可用」是不准确的（TPM 可能好好的，只是本数据根用的是软件锚），
/// 因此两种情形分开给句。纯函数，不碰全局状态，单测直接给参数。
pub(super) fn anchor_notice_for(
    anchor_code: &str,
    software_anchor_bound: bool,
) -> Option<&'static str> {
    match (anchor_code, software_anchor_bound) {
        // 开局硬件锚、密封时才掉下来：这是真正的降级
        ("hardware", true) => Some(crate::auth::anchor::SOFTWARE_FALLBACK_NOTICE),
        // daemon 一开始就用软件锚
        ("software", _) => Some(crate::auth::anchor::SOFTWARE_ANCHOR_NOTICE),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::gui::client::FakeBackend;

    #[test]
    fn degraded_anchor_shows_one_warning_line() {
        // daemon 启动时就选了软件锚：说的是「正在使用软件锚」，不是说「刚被降级」
        assert_eq!(
            anchor_notice_for("software", false),
            Some(crate::auth::anchor::SOFTWARE_ANCHOR_NOTICE)
        );
        // 硬件锚开局可用、建口令时才失败并当场降级：状态码还写着 hardware，
        // 但数据根下已经写了软件锚密钥
        assert_eq!(
            anchor_notice_for("hardware", true),
            Some(crate::auth::anchor::SOFTWARE_FALLBACK_NOTICE)
        );
        // 真的在用硬件锚：不该报警
        assert_eq!(anchor_notice_for("hardware", false), None);
        assert_eq!(anchor_notice_for("unknown", false), None);
        assert!(
            crate::auth::anchor::SOFTWARE_FALLBACK_NOTICE.contains("安全等级降低"),
            "提示要点明安全等级降低"
        );
    }

    #[test]
    fn create_room_command_reports_done_and_new_room() {
        let mut backend = FakeBackend::new();
        // 第一次 poll 应该把握手与示例消息一起带过来
        let greeting = backend.poll();
        assert!(
            greeting
                .iter()
                .any(|evt| matches!(evt, SemanticEvt::Ready { .. })),
            "第一次 poll 没有 Ready: {greeting:?}"
        );
        let evts = backend.dispatch(
            7,
            SemanticCmd::CreateRoom {
                name: "测试".to_owned(),
                create_code: Some("nyarl-room-create:fake".to_owned()),
            },
        );
        assert!(
            evts.iter().any(
                |evt| matches!(evt, SemanticEvt::Done { id, ok, .. } if *id == 7 && *ok)
            ),
            "没有 Done {{ id: 7, ok: true }}: {evts:?}"
        );
        assert!(
            evts.iter().any(|evt| matches!(
                evt,
                SemanticEvt::State { state } if state.rooms.iter().any(|room| room.name == "测试")
            )),
            "没有带新房间的 State: {evts:?}"
        );
    }

    #[test]
    fn join_room_rejects_a_bad_invite() {
        let mut backend = FakeBackend::new();
        let evts = backend.dispatch(
            1,
            SemanticCmd::JoinRoom {
                invite: "abc".to_owned(),
            },
        );
        assert!(evts
            .iter()
            .any(|evt| matches!(evt, SemanticEvt::Done { ok: false, .. })));
        assert!(evts.iter().any(
            |evt| matches!(evt, SemanticEvt::Error { code, .. } if code == "not_member")
        ));
    }

    #[test]
    fn greeting_fills_state_and_messages() {
        let app = GuiApp::new(Box::new(FakeBackend::new()));
        assert_eq!(app.state.rooms.len(), 2);
        assert_eq!(app.current_room.as_deref(), Some("3f9a2c81"));
        assert!(app.current_transcript().len() >= 4);
        assert!(!app.font_missing);
        assert!(app.error.is_none());
    }

    #[test]
    fn sending_text_lands_in_the_transcript_and_clears_the_input() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.input = "  你好  ".to_owned();
        app.send_input();
        assert_eq!(app.input, "");
        assert!(app.current_transcript().iter().any(
            |line| matches!(line, ChatLine::Mine { text, .. } if text == "你好")
        ));
    }

    #[test]
    fn unread_increments_for_other_rooms_only() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.current_room = Some("3f9a2c81".to_owned());
        app.push_message("7d21b0ee", "a1b2c3d4e5f60718", "别处的消息", 1, false);
        let unread = app
            .state
            .rooms
            .iter()
            .find(|room| room.id == "7d21b0ee")
            .map(|room| room.unread)
            .unwrap_or(0);
        assert_eq!(unread, 3, "原有 2 条未读，再来一条应为 3");
        let here = app
            .state
            .rooms
            .iter()
            .find(|room| room.id == "3f9a2c81")
            .map(|room| room.unread)
            .unwrap_or(1);
        assert_eq!(here, 0);
    }

    #[test]
    fn failed_command_opens_the_error_notice() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.dialog = Some(Dialog::JoinRoom);
        app.join_invite = "zzz".to_owned();
        app.join_room_submit();
        let (code, message) = app.error.clone().expect("失败要有错误提示");
        assert_eq!(code, "not_member", "{message}");
        assert_eq!(app.dialog, Some(Dialog::JoinRoom), "失败时弹窗不关");
    }

    #[test]
    fn create_room_without_code_reports_what_is_missing() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.dialog = Some(Dialog::CreateRoom);
        app.create_name = "新房间".to_owned();
        app.create_room_submit();
        let (code, message) = app.error.clone().expect("没创建码要有错误提示");
        assert_eq!(code, "unsupported", "{message}");
        assert_eq!(app.dialog, Some(Dialog::CreateRoom), "失败时弹窗不关");
        assert_eq!(app.create_name, "新房间", "失败后不能把已经填好的房间名清掉");
    }

    #[test]
    fn successful_dialog_command_closes_the_dialog() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.dialog = Some(Dialog::CreateRoom);
        app.create_name = "新房间".to_owned();
        app.create_code = "nyarl-room-create:fake".to_owned();
        app.create_room_submit();
        assert!(app.dialog.is_none(), "创建成功后应关掉弹窗");
        assert!(app.error.is_none(), "没有失败不该有错误提示");
        let new_room = app
            .state
            .rooms
            .iter()
            .find(|room| room.name == "新房间")
            .map(|room| room.id.clone())
            .expect("State 里要有新房间");
        assert_eq!(app.current_room.as_deref(), Some(new_room.as_str()), "建成后要切到新房间");
        assert!(app
            .current_transcript()
            .iter()
            .any(|line| matches!(line, ChatLine::System { text } if text.contains("已创建"))));
    }

    /// 「没设口令」「没过口令」现在由口令页自己负责，不再让用户去开终端。
    /// 终端提示只留给「报告已解锁却没有身份」这种异常。
    #[test]
    fn missing_identity_hint_only_fires_when_unlocked() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        assert!(app.init_hint.is_none(), "有 peer id 时不该有提示");

        app.apply_evt(SemanticEvt::Ready {
            state: SemanticState::default(),
        });
        assert!(
            app.init_hint.is_none(),
            "没设口令时由口令页负责，不该再给终端提示: {:?}",
            app.init_hint
        );
        assert_eq!(app.auth_page(), Some(AuthPage::Setup), "空档案要显示创建口令页");

        let unlocked = SemanticState {
            auth: auth::READY.to_owned(),
            ..SemanticState::default()
        };
        app.apply_evt(SemanticEvt::Ready { state: unlocked });
        let hint = app.init_hint.clone().expect("已解锁又没身份要有提示");
        assert!(!hint.contains("--data-root="), "不再要求用户开终端: {hint}");
        assert!(hint.contains("日志"), "提示要指向 daemon 日志: {hint}");
    }

    /// 口令页：两次不一致 / 不合规则都在本地拦下，不发命令。
    #[test]
    fn setup_page_validates_before_dispatching() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.apply_evt(SemanticEvt::Ready {
            state: SemanticState::default(),
        });

        app.auth_passphrase = "CorrectHorse9".to_owned();
        app.auth_confirm = "CorrectHorse8".to_owned();
        app.setup_submit();
        assert_eq!(app.auth_error.as_deref(), Some("两次输入的口令不一致"));
        assert_eq!(app.auth_page(), Some(AuthPage::Setup), "没发命令就还在口令页");

        app.auth_passphrase = "short".to_owned();
        app.auth_confirm = "short".to_owned();
        app.setup_submit();
        assert!(
            app.auth_error
                .as_deref()
                .is_some_and(|error| error.contains("至少 10 位")),
            "规则不过要给规则提示: {:?}",
            app.auth_error
        );

        app.auth_passphrase = "CorrectHorse9".to_owned();
        app.auth_confirm = "CorrectHorse9".to_owned();
        app.setup_submit();
        assert_eq!(app.auth_page(), None, "口令流程走完要进主界面");
        assert!(app.auth_passphrase.is_empty(), "进主界面后口令要从内存里丢掉");
        assert!(app.auth_confirm.is_empty(), "确认框也要清掉");
        assert!(app.auth_error.is_none());
    }

    /// 锁定期间：不发命令、不显示进度，错误就地留在口令页上。
    #[test]
    fn lockout_keeps_the_unlock_button_disabled() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        let locked = SemanticState {
            auth: auth::LOCKED.to_owned(),
            ..SemanticState::default()
        };
        app.apply_evt(SemanticEvt::Ready { state: locked });
        assert_eq!(app.auth_page(), Some(AuthPage::Unlock), "有档案没解锁要显示解锁页");

        app.apply_error("locked_out", "9");
        assert_eq!(app.lockout_remaining(), 9);
        assert!(app
            .auth_error
            .as_deref()
            .is_some_and(|error| error.contains("9 秒")));
        assert!(!app.auth_busy(), "被锁定不是在飞");

        app.auth_passphrase = "CorrectHorse9".to_owned();
        app.unlock_submit();
        assert!(!app.auth_busy(), "锁定期间不该发命令");
        assert_eq!(app.auth_page(), Some(AuthPage::Unlock));
    }

    #[test]
    fn invite_result_lands_in_the_copyable_box() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.generate_invite();
        assert!(app.invite_text.is_none(), "码要等 Invite 事件，Done 不直接给码");
        app.apply_evt(SemanticEvt::Invite {
            room: "3f9a2c81".to_owned(),
            code: "nyarl-room-invite:abc#def".to_owned(),
        });
        assert_eq!(
            app.invite_text.as_deref(),
            Some("nyarl-room-invite:abc#def"),
            "邀请码原文要整串进可复制框"
        );
        assert_eq!(app.current_room.as_deref(), Some("3f9a2c81"), "切到码所属的房间");
    }

    #[test]
    fn settings_toggle_keeps_the_dialog_open() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.dialog = Some(Dialog::Settings);
        app.set_allow_public_endpoint(true);
        assert!(app.allow_public_endpoint);
        assert_eq!(app.dialog, Some(Dialog::Settings), "设置弹窗不该被开关关掉");
    }
}

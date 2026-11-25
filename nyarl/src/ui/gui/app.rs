//! 界面状态与事件归并：后端来的一切都先进这里，再由 `views` 画出来。
//!
//! 这一层不碰 `egui` 的绘图细节，只持状态；`views::render` 只读这里的状态、
//! 把用户操作折成 [`views::FrameOut`] 交回来，由 [`GuiApp::route`] 落到命令上。
//! 这样点击路径可以在没有窗口的情况下用 `egui::Context::run_ui` 驱动（见本文件测试）。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::brand;

use super::client::{
    anchor_label, path_label, Backend, SemanticCmd, SemanticEvt, SemanticState,
};
use super::views::{self, FrameOut};

/// 截图那一帧的序号：窗口起来、字体装好、排版稳定之后再截。
const SHOT_FRAME: u64 = 10;
/// 等真数据（真实 peer id / 房间）最多再等这么多帧：到点按现状截，不无限等。
const SHOT_WAIT_FRAMES: u64 = 240;

/// 提交后可以关掉弹窗的命令（其它命令成功不关弹窗，比如设置里的开关）。
const DIALOG_COMMANDS: [&str; 2] = ["创建房间", "加入房间"];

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
}

impl ShotPlan {
    /// `NYARL_SHOT` 有值就截图；`create` / `join` / `settings` 会先打开对应弹窗，
    /// 其它值（例如 `1`）截主界面。落盘路径默认 `I:/K/scratch/gui-shot.png`，
    /// 可用 `NYARL_SHOT_OUT` 覆盖。
    pub(super) fn from_env() -> Option<Self> {
        let value = std::env::var("NYARL_SHOT").ok()?;
        let path = std::env::var_os("NYARL_SHOT_OUT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("I:/K/scratch/gui-shot.png"));
        let dialog = match value.trim() {
            "create" => Some(Dialog::CreateRoom),
            "join" => Some(Dialog::JoinRoom),
            "settings" => Some(Dialog::Settings),
            _ => None,
        };
        Some(Self { path, dialog })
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
    pub(super) join_invite: String,
    pub(super) allow_public_endpoint: bool,
    /// `(code, message)`：非空就弹错误提示
    pub(super) error: Option<(String, String)>,
    /// 守护进程没有可用身份时的提示（数据根还没初始化 / 还没过口令）
    pub(super) init_hint: Option<String>,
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
            join_invite: String::new(),
            allow_public_endpoint: false,
            error: None,
            init_hint: None,
            invite_text: None,
            font_missing: false,
            pending_cmds: HashMap::new(),
            next_cmd: 0,
            frames: 0,
            shot: None,
            shot_requested: false,
            shot_done: Arc::new(AtomicBool::new(false)),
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
            SemanticEvt::Error { code, message } => self.error = Some((code, message)),
            SemanticEvt::Done { id, ok, detail } => self.apply_cmd_result(id, ok, &detail),
        }
    }

    /// 整份状态覆盖：房间、状态栏字段、当前房间、未初始化提示。
    fn apply_state(&mut self, state: SemanticState) {
        // `peer_id` 为空 = daemon 那边没有可用身份（没初始化，或初始化了但还没过口令）
        self.init_hint = if state.peer_id.is_empty() {
            Some(missing_identity_hint())
        } else {
            None
        };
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
        if ok {
            // 只有弹窗自身提交的命令才关弹窗；设置里的开关成功也留在弹窗里
            if DIALOG_COMMANDS.contains(&name) {
                self.dialog = None;
            }
            if name == "生成邀请码" {
                self.invite_text = Some(detail.to_owned());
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
    pub(super) fn create_room_submit(&mut self) {
        let name = self.create_name.trim().to_owned();
        if name.is_empty() {
            self.error = Some(("no_room".to_owned(), "房间名不能为空".to_owned()));
            return;
        }
        self.create_name.clear();
        self.dispatch("创建房间", SemanticCmd::CreateRoom { name });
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

    /// 后端是否已经给过真数据（截图用：没有真数据时多等几帧）。
    fn has_backend_data(&self) -> bool {
        !self.state.peer_id.is_empty() || !self.state.rooms.is_empty()
    }

    pub(super) fn status_anchor(&self) -> &'static str {
        anchor_label(&self.state.anchor)
    }

    fn take_shot_if_due(&mut self, ctx: &egui::Context) {
        let Some(plan) = self.shot.clone() else {
            return;
        };
        if self.frames < SHOT_FRAME || self.shot_requested {
            return;
        }
        // 真后端的数据是异步来的：等一会儿再截，否则截到的是空界面
        if self.frames < SHOT_FRAME + SHOT_WAIT_FRAMES && !self.has_backend_data() {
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

/// 没有可用身份时的提示：写清要在哪个数据根、用什么命令补一次口令。
///
/// 语义状态里只有 `peer_id` 一个可用信号，「没初始化」与「初始化了但还没过口令」
/// 在这份状态里长得一样（见 `SemanticState`），所以这句谎不能说得比事实更具体。
fn missing_identity_hint() -> String {
    let root = brand::data_root();
    let exe = format!("{}{}", brand::BINARY_NAME, std::env::consts::EXE_SUFFIX);
    format!(
        "守护进程还没有可用身份（数据根 {} 未初始化，或已初始化但需要口令）。请先在终端运行一次：\n{exe} --data-root={} 完成初始化/登录，然后重开这个界面。",
        root.display(),
        root.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::gui::client::FakeBackend;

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
        let evts = backend.dispatch(7, SemanticCmd::CreateRoom { name: "测试".to_owned() });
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
    fn successful_dialog_command_closes_the_dialog() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.dialog = Some(Dialog::CreateRoom);
        app.create_name = "新房间".to_owned();
        app.create_room_submit();
        assert!(app.dialog.is_none(), "创建成功后应关掉弹窗");
        assert!(app.error.is_none(), "没有失败不该有错误提示");
        assert!(app
            .current_transcript()
            .iter()
            .any(|line| matches!(line, ChatLine::System { text } if text.contains("已创建"))));
    }

    #[test]
    fn state_without_identity_asks_for_a_terminal_setup() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        assert!(app.init_hint.is_none(), "有 peer id 时不该有未初始化提示");
        app.apply_evt(SemanticEvt::Ready {
            state: SemanticState::default(),
        });
        let hint = app.init_hint.clone().expect("peer id 为空要有提示");
        assert!(hint.contains("--data-root="), "提示要给出初始化命令: {hint}");
        assert!(hint.contains("nyarl"), "提示要指名前端可执行文件: {hint}");
    }

    #[test]
    fn invite_result_lands_in_the_copyable_box() {
        let mut app = GuiApp::new(Box::new(FakeBackend::new()));
        app.generate_invite();
        let text = app.invite_text.clone().expect("生成邀请码后要有可复制文本");
        assert!(text.starts_with("邀请码 "), "{text}");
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

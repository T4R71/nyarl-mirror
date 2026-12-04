//! Live group window. Session data lives only in this window's memory.
mod approval;
mod clip;
mod files;
mod pulls;
mod view;

use crate::network::board::{self, BoardEvent, BoardInput};
use board::{Attachment, WaitEntry};
use pulls::CardView;
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, Receiver, TryRecvError};
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};

use board::limits::{route, Route};

enum Output {
    Event(BoardEvent),
    End(Result<(), String>),
}
struct Session {
    input: mpsc::Sender<BoardInput>,
    cancel: oneshot::Sender<()>,
    output: Receiver<Output>,
}

#[derive(Default)]
enum Page {
    #[default]
    Chat,
    Members,
    Leave,
    Remove(String),
}

struct Member {
    id: String,
    number: usize,
    owner: bool,
}
impl Member {
    fn name(&self) -> String {
        if self.owner {
            "群主".into()
        } else {
            format!("成员 {}", self.number)
        }
    }
}
struct Message {
    author: Option<(String, usize)>,
    text: String,
    file: Option<Attachment>,
    delivery: Option<Delivery>,
    display_token: Option<String>,
}

struct Delivery {
    digest: [u8; 32],
    total: usize,
    confirmed: usize,
}

#[derive(Default)]
struct Room {
    persistent: bool,
    painted: Option<String>,
    connected: bool,
    pending: bool,
    issuing: bool,
    owner: bool,
    device: String,
    members: Vec<Member>,
    unconfirmed: Vec<String>,
    next_number: usize,
    messages: VecDeque<Message>,
    file_task: Option<files::Task>,
    file_path: String,
    choose_path: Option<Option<Attachment>>,
    draft: String,
    page: Page,
    cards: Vec<CardView>,
    /// 房主的待批申请；空列表时界面不占空间。
    waiting: Vec<WaitEntry>,
    /// 上次向中继要待批列表的时刻：房主会话每 5 秒刷新一次。
    pending_at: Option<Instant>,
    /// 房间已解散时的提示；`None` 表示房间仍在。
    dissolved: Option<approval::Dissolved>,
    /// 本机 /offer 过的 cid：只有这些卡片显示「撤销」。
    offered: HashSet<String>,
    /// 发出 /offer 但还没被 Card 事件认领的文件：事件不带作者，只能按 (名字, 大小) 认领一次。
    pending_offers: Vec<(String, u64)>,
    /// 正在拉的 cid，按点击顺序；只用来画「下载中…」，失败归属靠事件自带的 cid。
    pulling: Vec<String>,
}

impl Room {
    fn roster(&mut self, ids: Vec<String>) {
        self.unconfirmed = ids
            .iter()
            .filter(|id| *id != &self.device)
            .cloned()
            .collect();
        let mut old = std::mem::take(&mut self.members);
        for (index, id) in ids.into_iter().enumerate() {
            let member = if let Some(i) = old.iter().position(|m| m.id == id) {
                old.swap_remove(i)
            } else {
                if index > 0 {
                    self.next_number += 1;
                }
                Member {
                    id,
                    number: self.next_number,
                    owner: index == 0,
                }
            };
            self.members.push(member);
        }
    }
}

#[derive(Default)]
pub(super) struct BoardWindow {
    session: Option<Session>,
    room: Room,
    status: String,
    /// 复制出去的邀请码租约：到期只在剪贴板仍是它时清空。
    clipboard: Option<clip::Lease>,
    custom: bool,
    address: String,
    pin: String,
    bridge: String,
    join_form: bool,
    saved: Vec<String>,
    forget_id: Option<String>,
    code: String,
    /// 加入方的申请阶段：决定「正在连接」页显示等待、被拒还是已解散。
    join: approval::JoinPhase,
}

impl BoardWindow {
    pub(super) fn new() -> Self {
        let mut view = Self {
            saved: board::saved_rooms(),
            ..Self::default()
        };
        if let Ok(data) = std::fs::read(crate::brand::data_root().join("room-service.json")) {
            if let Ok((addr, pin)) = serde_json::from_slice::<(String, String)>(&data) {
                view.address = addr;
                view.pin = pin;
            }
        }
        view
    }

    pub(super) fn launch(ctx: egui::Context, create: bool, join: bool) -> Self {
        let mut view = Self::new();
        view.join_form = join;
        if create {
            view.create(ctx);
        }
        view
    }

    fn create(&mut self, ctx: egui::Context) {
        let address = self.address.trim().to_owned();
        if board::RelayEndpoint::parse(&address).is_err()
            || crate::network::tls::FingerprintSet::parse_hex(self.pin.trim()).is_err()
        {
            self.custom = true;
            self.status = "首次建群，请填写你使用的服务地址和校验码。".into();
            return;
        }
        self.start(ctx, vec!["create".into(), address, self.pin.trim().into()]);
    }
    fn join_code(&mut self, ctx: egui::Context) {
        if let Err(error) = board::address_for_invite(&self.code) {
            self.status = error.to_string();
            return;
        }
        let code = std::mem::take(&mut self.code);
        self.start(ctx, vec!["join-code".into(), code]);
    }
    fn start(&mut self, ctx: egui::Context, mut args: Vec<String>) {
        let (input, rx) = mpsc::channel(8);
        let (tx, output) = sync_channel(64);
        let (cancel, stop) = oneshot::channel();
        let bridge = self.bridge.trim().to_owned();
        self.room = Room::default();
        self.join = approval::JoinPhase::Idle;
        self.status.clear();
        self.session = Some(Session {
            input,
            cancel,
            output,
        });
        std::thread::spawn(move || {
            let result=tokio::runtime::Runtime::new().map_err(|e|e.to_string()).and_then(|rt|rt.block_on(async{
                let address=if args[0]=="join-code"{board::address_for_invite(&args[1]).map_err(|e|e.to_string())?}else if args[0]=="open"{board::saved_address(&args[1]).map_err(|e|e.to_string())?}else{args[1].clone()};
                let tor=board::RelayEndpoint::parse(&address)?.via_tor();
                if tor && !bridge.is_empty(){args.extend(["--bridge-file".into(),bridge]);}
                tokio::select!{
                    result=board::run_session(args,rx,|event|{
                        let _=tx.send(Output::Event(event));
                        ctx.request_repaint();
                    })=>result,
                    _=stop=>{if tor{crate::network::tor::shutdown_tor_client().await;}Ok(())}
                }
            }));
            let _ = tx.send(Output::End(result));
            ctx.request_repaint();
        });
    }

    fn action(&mut self, action: BoardInput) -> bool {
        let sent = self
            .session
            .as_ref()
            .is_some_and(|s| s.input.try_send(action).is_ok());
        if !sent {
            self.status = "操作较多，请稍后再试。".into();
        }
        sent
    }

    fn send(&mut self) {
        if self.room.dissolved.is_some() {
            self.status = "房间已解散，无法发送。".into();
            return;
        }
        if self.room.draft.trim().is_empty() {
            return;
        }
        if self.room.draft.len() > board::MAX_TEXT {
            self.status = "这条消息太长，请分两次发送。".into();
        } else if self.action(BoardInput::Say(self.room.draft.clone())) {
            self.room.draft.clear();
            self.status.clear();
        }
    }

    fn leave(&mut self) {
        if let Some(s) = self.session.take() {
            let _ = s.cancel.send(());
        }
        self.reset("已离开群聊。");
    }

    fn reset(&mut self, status: &str) {
        self.room = Room::default();
        self.join = approval::JoinPhase::Idle;
        self.saved = board::saved_rooms();
        self.session = None;
        self.code.clear();
        self.join_form = false;
        self.status = status.into();
    }

    fn add_message(&mut self, author: Option<String>, text: String, file: Option<Attachment>) {
        let author = author.map(|id| {
            self.room
                .members
                .iter()
                .find(|m| m.id == id)
                .map(|m| (m.name(), m.number))
                .unwrap_or_else(|| (format!("成员 {}", &id[..8]), 0))
        });
        if self.room.messages.len() >= 128 {
            self.room.messages.pop_front();
        }
        self.room.messages.push_back(Message {
            author,
            text,
            file,
            delivery: None,
            display_token: None,
        });
        // Keep only the most recent 16 MiB of completed attachments. Text stays readable.
        let mut size = 0;
        for msg in self.room.messages.iter_mut().rev() {
            if let Some(file) = &msg.file {
                if size + file.data.len() > board::FILE_LIMIT * 2 {
                    msg.file = None;
                    msg.text.push_str("（已释放）");
                } else {
                    size += file.data.len();
                }
            }
        }
    }
    fn issue(&mut self) {
        if self.room.dissolved.is_some() {
            self.status = "房间已解散，无法邀请。".into();
            return;
        }
        if !self.room.issuing && self.action(BoardInput::Invite) {
            self.room.issuing = true;
            self.status = "正在生成邀请码…".into();
        }
    }
    fn pick(&mut self, ctx: egui::Context, file: Option<Attachment>) {
        if self.room.file_task.is_some() {
            return;
        }
        if cfg!(windows) {
            self.room.file_task = Some(files::start(ctx, file, None));
        } else {
            self.room.file_path = file.as_ref().map_or_else(String::new, |f| f.name.clone());
            self.room.choose_path = Some(file);
        }
    }
    /// 选中的路径只在这里读一次元数据：≤8 MiB 单帧、8–128 MiB 分块、128 MiB–64 GiB 做种子，更大拒绝。
    fn send_picked(&mut self, path: PathBuf) {
        if self.room.dissolved.is_some() {
            self.status = "房间已解散，无法发送。".into();
            return;
        }
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(e) => {
                self.status = format!("读取 {} 失败：{e}", path.display());
                return;
            }
        };
        if !meta.is_file() {
            self.status = "请选择一个普通文件。".into();
            return;
        }
        let size = meta.len();
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        match route(size) {
            Route::Single => match Attachment::load(&path) {
                Ok(file) => {
                    self.action(BoardInput::File(file));
                }
                Err(e) => self.status = e.to_string(),
            },
            Route::Chunked => {
                if self.action(BoardInput::SendFile {
                    path: path.to_string_lossy().into_owned(),
                }) {
                    self.status = format!("将分块发送：{name} · {size} 字节");
                }
            }
            Route::Seed => {
                // 后端没有 BoardInput::Offer，拉取通道的入口是 CLI 字符串。
                if self.action(BoardInput::Terminal(format!("/offer {}", path.display()))) {
                    self.room.pending_offers.push((name.clone(), size));
                    self.status =
                        format!("将作为种子提供：{name} · {size} 字节（对方下载时直连本机）");
                }
            }
            Route::TooBig => self.status = board::limits::too_big(),
        }
    }
    fn apply(&mut self, event: BoardEvent, ctx: &egui::Context) {
        match event {
            BoardEvent::DisplayToken(key) => {
                if let Some(msg) = self
                    .room
                    .messages
                    .iter_mut()
                    .rev()
                    .find(|m| m.author.is_some())
                {
                    msg.display_token = Some(key);
                }
            }
            BoardEvent::RoomReady {
                room: _,
                device,
                address,
                pin,
                members,
            } => {
                self.room.persistent = true;
                self.room.connected = true;
                self.room.pending = false;
                self.room.owner = members.is_some();
                // 批准之后就是正常房间：等待页必须让位给聊天。
                self.join = approval::JoinPhase::Idle;
                self.room.device = device;
                if let Some(ids) = members {
                    self.room.roster(ids);
                    self.room.unconfirmed.clear();
                }
                if self.room.owner {
                    self.request_pending();
                }
                if self.room.owner {
                    let root = crate::brand::data_root();
                    if let Ok(mut t) = tempfile::NamedTempFile::new_in(&root) {
                        if serde_json::to_writer(&mut t, &(address, pin)).is_ok() {
                            let _ = t.persist(root.join("room-service.json"));
                        }
                    }
                }
                self.status.clear();
            }
            BoardEvent::Connected {
                device,
                members,
                request,
                address,
                pin,
                ..
            } => {
                self.room.connected = true;
                self.room.pending = request.is_some();
                self.room.owner = !self.room.pending;
                self.room.device = device;
                self.room.roster(members);
                self.join = approval::JoinPhase::Idle;
                if self.room.owner {
                    let root = crate::brand::data_root();
                    if let Ok(mut t) = tempfile::NamedTempFile::new_in(&root) {
                        if serde_json::to_writer(&mut t, &(address, pin)).is_ok() {
                            let _ = t.persist(root.join("room-service.json"));
                        }
                    }
                }
            }
            BoardEvent::Message { author, text } => self.add_message(author, text, None),
            BoardEvent::File { author, file } => {
                let mine = author.is_none();
                self.add_message(
                    author,
                    format!("{} · {} 字节", file.name, file.data.len()),
                    Some(file),
                );
                if mine {
                    self.status = "文件已发出。".into();
                }
            }
            BoardEvent::Members(ids) => {
                self.room.roster(ids);
                self.room.pending = !self.room.members.iter().any(|m| m.id == self.room.device);
            }
            BoardEvent::Pending(items) => self.approval_list(items),
            BoardEvent::Sync(ids) => self.room.unconfirmed = ids,
            BoardEvent::Submitted { digest, total } => {
                if let Some(msg) = self.room.messages.back_mut().filter(|m| m.author.is_none()) {
                    msg.delivery = Some(Delivery {
                        digest,
                        total,
                        confirmed: 0,
                    });
                }
            }
            BoardEvent::Delivered { digests, .. } => {
                for delivery in self
                    .room
                    .messages
                    .iter_mut()
                    .filter_map(|m| m.delivery.as_mut())
                {
                    if digests.contains(&delivery.digest) {
                        delivery.confirmed += 1;
                    }
                }
            }
            BoardEvent::Invite(code) => {
                ctx.copy_text(code.clone());
                self.clipboard = Some(clip::Lease::start(code, Instant::now()));
                ctx.request_repaint_after(clip::TICK);
                self.room.issuing = false;
                self.status =
                    "邀请码已复制。发给一位朋友，有效期见邀请码（默认 24 小时），只能使用一次；对方提交申请后需要你批准。邀请码将在 60 秒后从剪贴板清除。"
                        .into();
            }
            BoardEvent::Problem(s) => {
                self.room.issuing = false;
                self.status = s;
            }
            BoardEvent::Removed => self.reset("你已被移出群聊。"),
            BoardEvent::Card {
                name,
                size,
                cid,
                seeds,
            } => self.room.card_seen(cid, name, size, seeds),
            BoardEvent::Pull { name, done, total } => self.room.card_progress(&name, done, total),
            BoardEvent::PullDone { name, path, size } => {
                self.room.card_finished(&name, format!("已存到 {path}"));
                self.status = format!("已下载 {name} · {size} 字节\n已存到 {path}");
            }
            BoardEvent::PullFailed {
                cid,
                direction,
                reason,
            } => {
                let line = format!("{}失败：{reason}", direction.label());
                // 只复位事件里那一张卡片：同时刻在拉的别的卡片照旧。
                if self.room.card_failed(&cid, direction, &reason) {
                    self.status = line;
                } else {
                    // 卡片已被撤销：留一条带 cid 的提示，不把失败按到别的卡片头上。
                    let short = cid.get(..12).unwrap_or(&cid);
                    self.status = format!("{line}（卡片 cid {short}…）");
                }
            }
            BoardEvent::SeedFallback { name, size } => {
                // 分块没走通，后端已经把同一份文件改成 /offer：先把待认领的名额摆上，
                // 随后到的 Card 事件靠 (名字, 大小) 认领，卡片才有「撤回」按钮。
                self.room.pending_offers.push((name.clone(), size));
                self.status =
                    format!("房间空间不足，改为直传：{name} · {size} 字节（对方下载时需本机在线）");
            }
            BoardEvent::Info(s) => self.info(s),
        }
    }
    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(result) = self
            .room
            .file_task
            .as_ref()
            .and_then(|task| task.try_recv().ok())
        {
            self.room.file_task = None;
            match result {
                Ok(files::Picked::Send(path)) => self.send_picked(path),
                Ok(files::Picked::Saved) => self.status = "文件已保存。".into(),
                Ok(files::Picked::Cancel) => {}
                Err(e) => self.status = e,
            }
        }
        while let Some(session) = &self.session {
            match session.output.try_recv() {
                Ok(Output::Event(e)) => self.apply(e, ctx),
                Err(TryRecvError::Empty) => break,
                Ok(Output::End(Ok(()))) => self.finished(None),
                Ok(Output::End(Err(e))) => self.finished(Some(e)),
                _ => self.finished(Some("连接已断开。请检查网络，再创建或加入群聊。".into())),
            }
        }
        self.request_pending_tick(ctx);
        self.sweep(ctx);
    }

    /// 邀请码租约到期：只在剪贴板仍是它时清空。
    ///
    /// 读剪贴板只能借 `RequestPaste`：本帧发出请求，集成层帧末读一次系统剪贴板，下一帧以
    /// `Event::Paste` 送回。送回来那份读完就从输入里摘掉，免得它顺带被粘进用户的输入框。
    fn sweep(&mut self, ctx: &egui::Context) {
        let Some(lease) = self.clipboard.as_mut() else {
            return;
        };
        let pasted = ctx.input(|input| {
            input.events.iter().find_map(|event| match event {
                egui::Event::Paste(text) => Some(text.clone()),
                _ => None,
            })
        });
        let awaiting = lease.awaiting();
        let step = lease.sweep(Instant::now(), pasted.as_deref());
        if awaiting && pasted.is_some() {
            ctx.input_mut(|input| {
                input
                    .events
                    .retain(|event| !matches!(event, egui::Event::Paste(_)));
            });
        }
        match step {
            clip::Step::Wait => ctx.request_repaint_after(clip::TICK),
            clip::Step::Probe => {
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                ctx.request_repaint();
            }
            clip::Step::Clear => {
                ctx.copy_text(String::new());
                self.clipboard = None;
                self.status = "邀请码已从剪贴板清除。".into();
            }
            clip::Step::Keep => self.clipboard = None,
        }
    }
}

impl eframe::App for BoardWindow {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll(ui.ctx());
        self.render(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roster_changes_clear_old_confirmations_without_disabling_chat() {
        let mut view = BoardWindow::default();
        let me = "a".repeat(64);
        let peer = "b".repeat(64);
        let ctx = egui::Context::default();
        view.room.device = me.clone();
        view.apply(BoardEvent::Members(vec![me.clone(), peer.clone()]), &ctx);
        assert!(!view.room.pending);
        assert_eq!(view.room.unconfirmed, vec![peer.clone()]);
        view.apply(BoardEvent::Sync(Vec::new()), &ctx);
        assert!(view.room.unconfirmed.is_empty());
        view.apply(BoardEvent::Members(vec![me, peer.clone()]), &ctx);
        assert_eq!(view.room.unconfirmed, vec![peer.clone()]);
        view.apply(
            BoardEvent::Message {
                author: None,
                text: "消息".into(),
            },
            &ctx,
        );
        view.apply(
            BoardEvent::Submitted {
                digest: [1; 32],
                total: 1,
            },
            &ctx,
        );
        view.apply(
            BoardEvent::Delivered {
                author: peer.clone(),
                digests: vec![[2; 32]],
            },
            &ctx,
        );
        assert_eq!(
            view.room.messages[0].delivery.as_ref().unwrap().confirmed,
            0
        );
        view.apply(
            BoardEvent::Delivered {
                author: peer,
                digests: vec![[1; 32]],
            },
            &ctx,
        );
        assert_eq!(
            view.room.messages[0].delivery.as_ref().unwrap().confirmed,
            1
        );
    }

    #[test]
    fn leaving_clears_messages_identity_draft_and_invitations() {
        let mut view = BoardWindow::new();
        view.room.draft = "未发送".into();
        view.code = "test invitation".into();
        view.apply(
            BoardEvent::Message {
                author: None,
                text: "私人消息".into(),
            },
            &egui::Context::default(),
        );
        view.leave();
        assert!(view.room.messages.is_empty() && view.room.draft.is_empty());
        assert!(view.code.is_empty() && view.room.members.is_empty());
    }

    #[test]
    fn sending_slash_text_uses_the_chat_channel() {
        let (input, mut rx) = mpsc::channel(1);
        let (cancel, _) = oneshot::channel();
        let mut view = BoardWindow::new();
        view.session = Some(Session {
            input,
            cancel,
            output: sync_channel(1).1,
        });
        view.room.draft = "/quit".into();
        view.send();
        assert!(matches!(rx.try_recv().unwrap(), BoardInput::Say(s) if s == "/quit"));
    }

    #[test]
    fn picked_files_route_by_size_at_the_backend_limits() {
        assert_eq!(route(0), Route::Single);
        assert_eq!(route(board::FILE_LIMIT as u64), Route::Single);
        assert_eq!(route(board::FILE_LIMIT as u64 + 1), Route::Chunked);
        // 分块档维持 128 MiB；再大一律走种子直传，种子档到 64 GiB 为止
        assert_eq!(route(128 * 1024 * 1024), Route::Chunked);
        assert_eq!(route(128 * 1024 * 1024 + 1), Route::Seed);
        assert_eq!(route(64 * 1024 * 1024 * 1024), Route::Seed);
        assert_eq!(route(64 * 1024 * 1024 * 1024 + 1), Route::TooBig);
        assert!(board::limits::too_big().contains("64 GiB"));
    }

    #[test]
    fn card_events_upsert_by_cid_and_progress_follows_the_name() {
        let mut view = BoardWindow::default();
        let ctx = egui::Context::default();
        let card = |cid: &str, seeds: usize| BoardEvent::Card {
            name: "a.bin".into(),
            size: 1024,
            cid: cid.into(),
            seeds,
        };
        view.apply(card("c1", 1), &ctx);
        view.apply(card("c1", 3), &ctx);
        assert_eq!(view.room.cards.len(), 1);
        assert_eq!(view.room.cards[0].seeds, 3);
        view.apply(
            BoardEvent::Pull {
                name: "a.bin".into(),
                done: 256,
                total: 1024,
            },
            &ctx,
        );
        assert_eq!(view.room.cards[0].progress, Some((256, 1024)));
        view.apply(
            BoardEvent::PullDone {
                name: "a.bin".into(),
                path: "/tmp/a.bin".into(),
                size: 1024,
            },
            &ctx,
        );
        assert_eq!(view.room.cards[0].progress, None);
        assert_eq!(
            view.room.cards[0].state.as_deref(),
            Some("已存到 /tmp/a.bin")
        );
        assert!(view.status.contains("已存到 /tmp/a.bin"));
    }

    #[test]
    fn own_offer_claims_its_card_so_the_undo_button_can_appear() {
        let mut view = BoardWindow::default();
        let ctx = egui::Context::default();
        view.room.pending_offers.push(("big.iso".into(), 4096));
        view.apply(
            BoardEvent::Card {
                name: "big.iso".into(),
                size: 4096,
                cid: "mine".into(),
                seeds: 1,
            },
            &ctx,
        );
        assert!(view.room.offered.contains("mine"));
        assert!(view.room.pending_offers.is_empty());
        view.apply(
            BoardEvent::Card {
                name: "other.iso".into(),
                size: 4096,
                cid: "peer".into(),
                seeds: 2,
            },
            &ctx,
        );
        assert!(!view.room.offered.contains("peer"));
    }

    /// 两条并发传输，只报其中一条失败：只有那个 cid 的卡片回落到可重试，另一条不受影响。
    #[test]
    fn a_failed_transfer_only_resets_the_card_it_names() {
        let mut view = BoardWindow::default();
        let ctx = egui::Context::default();
        for (cid, name) in [("c1", "a.bin"), ("c2", "b.bin")] {
            view.apply(
                BoardEvent::Card {
                    name: name.into(),
                    size: 1024,
                    cid: cid.into(),
                    seeds: 2,
                },
                &ctx,
            );
            view.room.pulling.push(cid.into());
            view.apply(
                BoardEvent::Pull {
                    name: name.into(),
                    done: 512,
                    total: 1024,
                },
                &ctx,
            );
        }
        view.apply(
            BoardEvent::PullFailed {
                cid: "c2".into(),
                direction: board::Direction::Download,
                reason: "种子未响应".into(),
            },
            &ctx,
        );
        assert_eq!(
            view.room.pulling,
            vec!["c1".to_owned()],
            "只有失败的那张摘出在拉队列，按钮回到可重试"
        );
        let card = |cid: &str| view.room.cards.iter().find(|card| card.cid == cid).unwrap();
        assert_eq!(card("c2").state.as_deref(), Some("下载失败：种子未响应"));
        assert_eq!(card("c2").progress, None, "失败的卡片不再显示进度");
        assert_eq!(card("c1").state, None, "另一条传输不受影响");
        assert_eq!(card("c1").progress, Some((512, 1024)), "另一条的进度照旧");
        assert!(view.status.starts_with("下载失败：种子未响应"));
    }

    /// 卡片已被撤销：失败只留一条带 cid 的提示，不按到别的卡片头上。
    #[test]
    fn a_failure_for_a_withdrawn_card_leaves_the_others_alone() {
        let mut view = BoardWindow::default();
        let ctx = egui::Context::default();
        view.apply(
            BoardEvent::Card {
                name: "a.bin".into(),
                size: 1024,
                cid: "c1".into(),
                seeds: 2,
            },
            &ctx,
        );
        view.room.pulling.push("c1".into());
        view.apply(
            BoardEvent::PullFailed {
                cid: "gone".into(),
                direction: board::Direction::Upload,
                reason: "源文件已不在".into(),
            },
            &ctx,
        );
        assert_eq!(view.room.pulling, vec!["c1".to_owned()]);
        assert_eq!(view.room.cards[0].state, None);
        assert!(
            view.status.contains("上传失败：源文件已不在"),
            "{}",
            view.status
        );
        assert!(view.status.contains("卡片 cid gone"), "{}", view.status);
    }

    #[test]
    fn sizes_render_in_binary_units_with_one_decimal() {
        assert_eq!(pulls::human_size(512), "512 字节");
        assert_eq!(pulls::human_size(1536), "1.5 KiB");
        assert_eq!(pulls::human_size(8 * 1024 * 1024), "8.0 MiB");
        assert_eq!(pulls::human_size(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn copying_an_invite_starts_the_sixty_second_clipboard_lease() {
        let mut view = BoardWindow::default();
        view.room.issuing = true;
        view.apply(
            BoardEvent::Invite("nyarl://invite/AAAA".into()),
            &egui::Context::default(),
        );
        let lease = view.clipboard.as_ref().expect("复制后应留下租约");
        assert!(lease.remaining(Instant::now()) >= 59);
        assert!(!view.room.issuing);
        assert!(view.status.contains("邀请码将在 60 秒后从剪贴板清除"));
    }

    /// 跑一帧并返回输出；贴图增量直接丢掉，免得 `Drop` 里的断言炸掉。
    fn frame(
        view: &mut BoardWindow,
        ctx: &egui::Context,
        input: egui::RawInput,
    ) -> egui::FullOutput {
        let mut output = ctx.run_pass(input, |ctx| view.poll(ctx));
        output.textures_delta.clear();
        output
    }

    /// 端到端走一遍 egui 输出：到期发读取请求，下一帧拿到粘贴内容，仍是邀请码就写空串清掉。
    #[test]
    fn an_expired_lease_reads_the_clipboard_through_egui_and_clears_it() {
        let code = "nyarl://invite/AAAA".to_owned();
        let mut view = BoardWindow {
            clipboard: Some(clip::Lease::expired(code.clone(), Instant::now())),
            ..BoardWindow::default()
        };
        let ctx = egui::Context::default();

        let first = frame(&mut view, &ctx, egui::RawInput::default());
        let asked = first
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .is_some_and(|output| {
                output
                    .commands
                    .iter()
                    .any(|command| matches!(command, egui::ViewportCommand::RequestPaste))
            });
        assert!(asked, "到期时应当请求读一次剪贴板");

        // 集成层把剪贴板内容作为 Paste 送回；这一帧里读掉之后，输入里不该再留着它。
        let mut kept = true;
        let mut second = ctx.run_pass(
            egui::RawInput {
                events: vec![egui::Event::Paste(code)],
                ..Default::default()
            },
            |ctx| {
                view.poll(ctx);
                kept = ctx.input(|input| {
                    input
                        .events
                        .iter()
                        .any(|event| matches!(event, egui::Event::Paste(_)))
                });
            },
        );
        second.textures_delta.clear();
        assert!(!kept, "用掉的那份粘贴要从输入里摘掉，别让它被粘进输入框");
        assert!(view.clipboard.is_none(), "租约处理完就结束");
        let cleared = second.platform_output.commands.iter().any(|command| {
            matches!(
                command,
                egui::OutputCommand::CopyText(text) if text.is_empty()
            )
        });
        assert!(cleared, "剪贴板里仍是邀请码，应当写空串清掉");
    }

    #[test]
    fn an_expired_lease_leaves_a_later_copy_alone() {
        let mut view = BoardWindow {
            clipboard: Some(clip::Lease::expired(
                "nyarl://invite/AAAA".to_owned(),
                Instant::now(),
            )),
            ..BoardWindow::default()
        };
        let ctx = egui::Context::default();
        let _first = frame(&mut view, &ctx, egui::RawInput::default());
        let second = frame(
            &mut view,
            &ctx,
            egui::RawInput {
                events: vec![egui::Event::Paste("用户后来复制的".to_owned())],
                ..Default::default()
            },
        );
        assert!(view.clipboard.is_none());
        assert!(
            !second
                .platform_output
                .commands
                .iter()
                .any(|command| matches!(command, egui::OutputCommand::CopyText(_))),
            "剪贴板已换成别的内容，不能动"
        );
    }
}

//! Live group window. Session data lives only in this window's memory.
mod files;
mod view;

use crate::network::board::{self, BoardEvent, BoardInput};
use board::Attachment;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, Receiver, TryRecvError};
use tokio::sync::{mpsc, oneshot};

/// 分块通道的单文件上限，与网络侧 `file::MAX_TOTAL` 一致：超过这个大小直接拒绝。
const CHUNKED_LIMIT: u64 = 128 * 1024 * 1024;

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
    custom: bool,
    address: String,
    pin: String,
    bridge: String,
    join_form: bool,
    saved: Vec<String>,
    forget_id: Option<String>,
    code: String,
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
    /// 选中的路径只在这里读一次元数据：≤8 MiB 走旧单帧，8 MiB–128 MiB 走分块，更大直接拒绝。
    fn send_picked(&mut self, path: PathBuf) {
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
        if size <= board::FILE_LIMIT as u64 {
            match Attachment::load(&path) {
                Ok(file) => {
                    self.action(BoardInput::File(file));
                }
                Err(e) => self.status = e.to_string(),
            }
        } else if size <= CHUNKED_LIMIT {
            let name = path.file_name().map_or_else(
                || path.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            if self.action(BoardInput::SendFile {
                path: path.to_string_lossy().into_owned(),
            }) {
                self.status = format!("将分块发送：{name} · {size} 字节");
            }
        } else {
            self.status = format!("文件 {size} 字节，超过 128 MiB 上限，暂不支持发送。");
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
                self.room.device = device;
                if let Some(ids) = members {
                    self.room.roster(ids);
                    self.room.unconfirmed.clear();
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
                ctx.copy_text(code);
                self.room.issuing = false;
                self.status = "邀请码已复制。发给一位朋友，10 分钟内有效。".into();
            }
            BoardEvent::Problem(s) => {
                self.room.issuing = false;
                self.status = s;
            }
            BoardEvent::Removed => self.reset("你已被移出群聊。"),
            BoardEvent::Info(s) => self.status = s,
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
                Ok(Output::End(Ok(()))) => self.reset("本次群聊已结束。"),
                Ok(Output::End(Err(e))) => self.reset(&format!("会话已结束。{e}")),
                _ => self.reset("连接已断开。请检查网络，再创建或加入群聊。"),
            }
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
}

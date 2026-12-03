use super::super::{Attachment, BoardEvent as Ev, BoardInput as Input};
use super::{
    cipher::{self, Epoch, JoinKeys, Joiner, Keys, Member, Payload, Public},
    local::{StorageFailure, Store},
    *,
};
use super::pull_client::{self, PullEvent, Pulls};
use crate::network::board::group::handoff as ctl;
use crate::network::tls::FingerprintSet;
use super::super::terminal::{transfer_text, Notice};
use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::Arc,
};
use tokio::sync::mpsc;

mod gap;
use gap::Lost;

#[derive(Serialize, Deserialize)]
struct Admin {
    members: BTreeMap<Id, Member>,
    tickets: BTreeMap<Id, (Invitation, u64)>,
    txn: Option<Txn>,
    registered: bool,
}
#[derive(Serialize, Deserialize)]
struct Txn {
    cmd: Command,
    next: BTreeMap<Id, Member>,
}
#[derive(Serialize, Deserialize)]
struct Joining {
    invite: Invitation,
    keys: JoinKeys,
    request: String,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Disk {
    room: Id,
    address: String,
    pin: String,
    keys: Keys,
    who: Id,
    owner: Option<Public>,
    epoch: Option<Epoch>,
    chain: [u8; 32],
    joining: Option<Joining>,
    admin: Option<Admin>,
    ack: Option<Id>,
}
impl Disk {
    fn new(address: &str, pin: &str, invite: Option<Invitation>) -> Result<Self> {
        RelayEndpoint::parse(address)?;
        FingerprintSet::parse_hex(pin)?;
        let keys = Keys::new();
        let public = keys.public();
        let who = public.ed.clone();
        let chain = nonce();
        let (room, owner, admin, joining) = if let Some(i) = invite {
            let jk = JoinKeys::new()?;
            let request = jk.request(&keys, &i)?;
            (
                i.room.clone(),
                None,
                None,
                Some(Joining {
                    keys: jk,
                    invite: i,
                    request,
                }),
            )
        } else {
            let ad = Admin {
                members: [(
                    who.clone(),
                    Member {
                        author: public.clone(),
                        chain,
                    },
                )]
                .into(),
                tickets: Default::default(),
                txn: None,
                registered: false,
            };
            (public.room()?, Some(public), Some(ad), None)
        };
        Ok(Self {
            room,
            address: address.into(),
            pin: pin.into(),
            keys,
            who,
            owner,
            epoch: None,
            chain,
            joining,
            admin,
            ack: None,
        })
    }
    fn n(&self) -> u64 {
        self.epoch.as_ref().map_or(0, |e| e.n)
    }
    fn roster(&self) -> Option<Vec<String>> {
        self.admin.as_ref().map(|a| {
            std::iter::once(self.who.clone())
                .chain(a.members.keys().filter(|id| *id != &self.who).cloned())
                .collect()
        })
    }
    fn ready(&self) -> Ev {
        Ev::RoomReady {
            room: self.room.clone(),
            device: self.who.clone(),
            address: self.address.clone(),
            pin: self.pin.clone(),
            members: self.roster(),
        }
    }
    fn prepare(&mut self, join: Option<(Id, Joiner)>, remove: Option<Id>) -> Result<()> {
        let n = self.n();
        // 轮换不换房间密钥：把当代那把带进新代（设计 §3.1）
        let inherited = self.epoch.as_ref().and_then(|e| e.handoff().ok());
        let a = self.admin.as_mut().ok_or("只有群主可以更改成员")?;
        let mut next = a.members.clone();
        if let Some(old) = &remove {
            if old == &self.who || next.remove(old).is_none() {
                return Err("不能移出此设备".into());
            }
        }
        if let Some((_, j)) = &join {
            if next
                .insert(
                    j.author.ed.clone(),
                    Member {
                        author: j.author.clone(),
                        chain: [0; 32],
                    },
                )
                .is_some()
            {
                return Err("设备已加入".into());
            }
        }
        let packets = cipher::rotate_inheriting(
            &self.keys,
            n.checked_add(1).ok_or("群代数已满")?,
            &mut next,
            join.as_ref().map(|x| &x.1),
            inherited.as_ref(),
        )?;
        let cmd = Command::Rotate {
            previous: n,
            token: hex::encode(nonce()),
            add: join.map(|(tag, j)| (tag, j.author.ed)),
            remove,
            packets,
        };
        a.txn = Some(Txn { cmd, next });
        Ok(())
    }
    /// 原子「读并推进」（L6）：同一把锁内解出一条投递，并把推进后的读取位置整份落盘。
    ///
    /// 崩溃只可能落在这两步之前或之后：之前位置没动，重投还能读出（at-least-once）；
    /// 之后位置已在盘上，同一条重投由 `Epoch::seen` 认出来（`Ok(None)`），调用方确认掉即可，
    /// 不再当新消息投一次。落盘失败直接把会话打断（`StorageFailure`），不会留下盘上盘下不一致。
    fn deliver(&mut self, store: &Store, epoch: u64, blob: &str) -> Result<Option<Payload>> {
        let key = id(blob.as_bytes());
        let state = self
            .epoch
            .as_mut()
            .filter(|e| e.n == epoch)
            .ok_or("缺少本代入群凭据")?;
        if state.seen(&key) {
            return Ok(None);
        }
        let owner = self.owner.as_ref().ok_or("缺少群主身份")?;
        let payload = state.read(&self.room, owner, blob)?;
        store.save(self)?;
        Ok(Some(payload))
    }
}
#[derive(Debug)]
struct Denied(String);
impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Denied {}
async fn rpc(d: &Disk, cmd: Command) -> Result<Reply> {
    let ep = RelayEndpoint::parse(&d.address)?;
    let pin = FingerprintSet::parse_hex(&d.pin)?;
    let mut stream = ep.connect_protocol(pin, MAGIC).await?;
    let wait = matches!(cmd, Command::Next | Command::NextAfter { .. });
    tokio::time::timeout(super::super::LIMIT, async {
        let mut challenge = [0; 32];
        stream.read_exact(&mut challenge).await?;
        let sig = d.keys.ed_sign(&proof(&challenge, &d.room, &cmd)?);
        write_json(
            &mut stream,
            &Request {
                room: d.room.clone(),
                who: d.who.clone(),
                cmd,
                sig,
            },
        )
        .await
    })
    .await??;
    // A pending delivery has no idle timeout. Once a reply starts, its frame must finish promptly.
    if wait {
        use tokio::io::AsyncBufReadExt;
        let mut reader = tokio::io::BufReader::new(stream);
        if reader.fill_buf().await?.is_empty() {
            return Err("连接已关闭".into());
        }
        checked(tokio::time::timeout(super::super::LIMIT, read_json(&mut reader)).await??)
    } else {
        checked(tokio::time::timeout(super::super::LIMIT, read_json(&mut stream)).await??)
    }
}
/// 用户输入里的（文件名, 正文）：文字用空文件名，文件必须是安全名字且不超限
fn input_payload(input: &Input) -> Result<(&str, &[u8])> {
    match input {
        Input::Say(s) if !s.trim().is_empty() && s.len() <= super::super::MAX_TEXT => {
            Ok(("", s.as_bytes()))
        }
        Input::File(f)
            if f.data.len() <= super::super::FILE_LIMIT
                && f.name.len() <= 255
                && crate::basename::sanitize_download_basename(&f.name)? == f.name =>
        {
            Ok((f.name.as_str(), f.data.as_slice()))
        }
        _ => Err("消息或文件无效".into()),
    }
}
fn checked(r: Reply) -> Result<Reply> {
    if let Reply::Error(s) = r {
        Err(Box::new(Denied(s)))
    } else {
        Ok(r)
    }
}
async fn accept(d: &Disk, c: Command) -> Result<()> {
    match rpc(d, c).await? {
        Reply::Ok => Ok(()),
        _ => Err("中继回复无效".into()),
    }
}

async fn commit_admin(d: &mut Disk, store: &Store) -> Result<()> {
    let cmd = d
        .admin
        .as_ref()
        .and_then(|a| a.txn.as_ref())
        .ok_or("缺少成员变更")?
        .cmd
        .clone();
    if let Err(e) = accept(d, cmd.clone()).await {
        if e.downcast_ref::<Denied>().is_some() {
            d.admin.as_mut().unwrap().txn = None;
            store.save(d)?;
        }
        return Err(e);
    }
    let a = d.admin.as_mut().unwrap();
    let txn = a.txn.take().unwrap();
    if let Command::Rotate { add, remove, .. } = cmd {
        if let Some((tag, _)) = add {
            a.tickets.remove(&tag);
        }
        if remove.is_some() {
            a.tickets.clear();
        }
    }
    a.members = txn.next;
    store.save(d)
}
enum Event {
    Net(Result<Reply>),
    Ack(Result<()>),
    Input(Option<Input>),
    Pull(Option<PullEvent>),
}
struct Chat<'a, F: FnMut(Ev)> {
    d: Disk,
    store: Store,
    emit: &'a mut F,
    shown: Option<Id>,
    skip: Option<Id>,
    deferred: VecDeque<Input>,
    last_file: Option<Attachment>,
    /// 缺房间密钥时暂存的用户消息，拿到 op 1 后重试一次（设计 §4.4）
    waiting: Option<Input>,
    /// 大文件接收目录；打不开时大文件帧一律不确认，会话照常
    incoming: Option<incoming::Incoming>,
    /// 拉取通道的卡片表（设计 §1）
    pulls: Pulls,
    /// 拉取通道的事件：会话主循环的第三条分支
    pulls_inbox: mpsc::UnboundedReceiver<PullEvent>,
    /// L28：读不出来的那一段（只报一次，见 gap.rs）
    lost: Lost,
}
impl<F: FnMut(Ev)> Chat<'_, F> {
    async fn ack(&mut self) -> Result<()> {
        if let Some(key) = self.d.ack.clone() {
            accept(&self.d, Command::Ack { key }).await?;
            self.d.ack = None;
            self.store.save(&self.d)?;
        }
        Ok(())
    }
    async fn incoming(&mut self, r: Reply) -> Result<()> {
        match r {
            Reply::Join { tag, who, request } => {
                let d = &mut self.d;
                let maybe = d
                    .admin
                    .as_ref()
                    .and_then(|a| a.tickets.get(&tag))
                    .filter(|(_, end)| *end > now())
                    .and_then(|(i, _)| cipher::open_request(&request, i, &who).ok());
                let Some(j) = maybe else {
                    accept(d, Command::Dismiss { tag }).await?;
                    return Ok(());
                };
                d.prepare(Some((tag, j)), None)?;
                self.store.save(d)?;
                commit_admin(d, &self.store).await?;
            }
            Reply::Departure { who } => {
                let d = &mut self.d;
                d.prepare(None, Some(who))?;
                self.store.save(d)?;
                commit_admin(d, &self.store).await?;
            }
            Reply::Entry {
                key,
                epoch,
                control,
                blob,
            } => {
                if key != id(blob.as_bytes()) {
                    return Err("投递摘要无效".into());
                }
                if control {
                    // L28：已越过的代次直接确认、缺代的这一段降级；只有相邻代要装
                    if self.control_skip(&key, epoch)? {
                        return Ok(());
                    }
                    let installed = cipher::install(
                        &self.d.room,
                        &self.d.who,
                        epoch,
                        &blob,
                        self.d.chain,
                        self.d.joining.as_ref().map(|j| &j.keys),
                    );
                    let (state, owner, chain) = match installed {
                        Ok(installed) => installed,
                        // 相邻代却装不上（链密钥对不上、包已损坏）：同样只降级、不断连
                        Err(e) => return self.hole(key, Some(e.to_string())),
                    };
                    let d = &mut self.d;
                    d.owner = Some(owner);
                    d.chain = chain;
                    d.epoch = Some(state);
                    d.joining = None;
                    d.ack = Some(key);
                    self.store.save(d)?;
                    (self.emit)(d.ready());
                    // 成员变更之后房主补发一次本代的 op 1（幂等，设计 §4.4）
                    self.announce_room_key().await;
                } else {
                    let payload = match self.d.deliver(&self.store, epoch, &blob) {
                        Ok(Some(payload)) => payload,
                        // 崩溃前已读过、位置也落了盘：同一条重投直接确认掉，不再投一次
                        Ok(None) => {
                            self.d.ack = Some(key);
                            return Ok(());
                        }
                        Err(e) if e.is::<StorageFailure>() => return Err(e),
                        Err(_) => return self.rejected(epoch, key).await,
                    };
                    if payload.control() {
                        return self.control(key, payload).await;
                    }
                    if payload.name == file::SENTINEL {
                        // 大文件分块：不进 UI、不落历史，收到即确认（设计 §3.2）
                        let step = match self.incoming.as_mut() {
                            Some(inc) => inc.receive(&payload.author, &payload.data[..], now()),
                            None => incoming::Step {
                                ack: false,
                                notices: vec![Notice::Problem("大文件接收目录不可用".into())],
                            },
                        };
                        for notice in step.notices {
                            self.announce(notice);
                        }
                        // 读取位置已由 deliver 先落盘：这里只决定确认还是跳过
                        if step.ack {
                            self.d.ack = Some(key);
                        } else {
                            // 不确认但要跳过，否则同一条投递会被反复取到
                            self.skip = Some(key);
                        }
                        return Ok(());
                    }
                    if pull_client::is_pull(&payload.data[..]) {
                        // 拉取控制面：不进界面、不落历史，收下即确认（设计 §1.1）
                        let mut out: Vec<Vec<u8>> = Vec::new();
                        let author = super::pipe::id32(&payload.author);
                        if let (Some(msg), Ok(author)) =
                            (pull_client::decode(&payload.data[..]), author)
                        {
                            self.pulls.on_msg(author, msg, &mut |bytes| {
                                out.push(bytes.to_vec());
                                Ok(())
                            });
                        }
                        self.d.ack = Some(key);
                        for bytes in out {
                            // 应答发不出去不能拖垮房间：报一句就继续（设计 §5）
                            if let Err(e) = self.commit("", &bytes).await {
                                (self.emit)(Ev::Problem(format!("拉取应答发送失败：{e}")));
                            }
                        }
                        return Ok(());
                    }
                    if payload.name.is_empty() {
                        (self.emit)(Ev::Message {
                            author: Some(payload.author),
                            text: std::str::from_utf8(&payload.data)?.to_owned(),
                        })
                    } else {
                        let file = Attachment {
                            name: payload.name,
                            data: Arc::new(payload.data),
                        };
                        self.last_file = Some(file.clone());
                        (self.emit)(Ev::File {
                            author: Some(payload.author),
                            file,
                        })
                    }
                    self.shown = Some(key.clone());
                    (self.emit)(Ev::DisplayToken(key));
                }
            }
            Reply::Removed => return Err("这台设备已被移出，或入群邀请已失效".into()),
            _ => return Err("无法识别中继投递".into()),
        }
        Ok(())
    }
    /// 把拉取通道的事件翻成界面文本：`BoardEvent` 加新变体会让 `src/ui/gui/board.rs` 的
    /// 穷尽 match 编译不过（该文件不在本次可改范围），所以走既有的 Info/Problem。
    fn pull_event(&mut self, event: PullEvent) {
        let ev = match event {
            PullEvent::Card(card) => Ev::Card {
                name: card.name,
                size: card.size,
                cid: card.cid,
                seeds: card.seeds.len(),
            },
            PullEvent::Progress { name, done, total, .. } => Ev::Pull { name, done, total },
            PullEvent::Done { name, path, size, .. } => Ev::PullDone {
                name,
                path: path.display().to_string(),
                size,
            },
            PullEvent::Failed { reason, .. } => Ev::PullFailed { reason },
            PullEvent::Seed { name, sent, total, .. } => {
                Ev::Pull { name, done: sent, total }
            }
        };
        (self.emit)(ev);
    }
    /// 读不开的投递：缺房间密钥就请房主补发 op 1，否则按旧做法跳过并不确认（设计 §4.4）
    async fn rejected(&mut self, epoch: u64, key: Id) -> Result<()> {
        // L28：代次比本机新——这一段的成员更新包已经不在中继上了，这些消息永远解不开
        if epoch > self.d.n() {
            return self.hole(key, None);
        }
        self.skip = Some(key);
        if self.d.epoch.as_ref().is_some_and(|e| !e.has_room_key()) {
            (self.emit)(Ev::Problem("房间密钥未安装，已向房主请求重发。".into()));
            let _ = self.request_room_key().await;
        } else {
            (self.emit)(Ev::Problem(
                "有一条消息未通过校验，已跳过，未发送确认。".into(),
            ));
        }
        Ok(())
    }
    /// 房间密钥控制帧：op 1 只认房主，op 2 只由房主响应（设计 §4.3）
    async fn control(&mut self, key: Id, payload: Payload) -> Result<()> {
        // 控制帧不展示给用户，进来就确认掉，否则队列永远停在它上面
        self.d.ack = Some(key);
        let owner = self.d.owner.as_ref().ok_or("缺少群主身份")?.ed.clone();
        let Some(op) = cipher::admit_control(payload.author == owner, &payload.data) else {
            // 非房主发来的 op 1：一律丢弃，不装密钥（设计 §4.3）
            return Ok(());
        };
        if op == ctl::OP_REQUEST {
            self.announce_room_key().await;
            return Ok(());
        }
        let Ok(delivery) = ctl::parse_delivery(&payload.data) else {
            (self.emit)(Ev::Problem("房间密钥交付帧损坏，已丢弃。".into()));
            return Ok(());
        };
        let (generation, room_key) = match cipher::open_delivery(&delivery, &self.d.chain) {
            Ok(opened) => opened,
            Err(_) => {
                // 所有封装都打不开：不安装、不报成功（设计 §4.4）
                (self.emit)(Ev::Problem(
                    "交付帧里没有本机的房间密钥，已向房主请求重发。".into(),
                ));
                self.request_room_key().await?;
                return Ok(());
            }
        };
        let changed = match self
            .d
            .epoch
            .as_mut()
            .ok_or("缺少本代入群凭据")?
            .adopt_room_key(generation, room_key)
        {
            Ok(changed) => changed,
            Err(e) => {
                (self.emit)(Ev::Problem(e.to_string()));
                return Ok(());
            }
        };
        self.store.save(&self.d)?;
        if changed {
            (self.emit)(Ev::Info("已收到房间密钥".into()));
        }
        self.resume().await;
        Ok(())
    }
    /// 拿到 op 1 之后重试暂存的那条消息；仍不行就报「房间密钥未安装」（设计 §4.4）
    async fn resume(&mut self) {
        let Some(pending) = self.waiting.take() else {
            return;
        };
        if !self.d.epoch.as_ref().is_some_and(|e| e.has_room_key()) {
            (self.emit)(Ev::Problem("房间密钥未安装".into()));
            return;
        }
        let sent = match input_payload(&pending) {
            Ok((name, data)) => self.commit(name, data).await,
            Err(e) => Err(e),
        };
        match sent {
            Ok(()) => {
                match pending {
                    Input::Say(text) => (self.emit)(Ev::Message { author: None, text }),
                    Input::File(file) => (self.emit)(Ev::File { author: None, file }),
                    _ => {}
                }
                (self.emit)(Ev::Info("已提交投递".into()));
            }
            Err(e) => (self.emit)(Ev::Problem(e.to_string())),
        }
    }
    /// 房主补发本代的 op 1：同一把 key、新 nonce（绕开中继按内容去重，设计 §4.4）
    async fn announce_room_key(&mut self) {
        if let Err(e) = self.publish_room_key().await {
            (self.emit)(Ev::Problem(e.to_string()));
        }
    }
    async fn publish_room_key(&mut self) -> Result<()> {
        let Some((epoch, blob)) = self.room_key_frame()? else {
            return Ok(());
        };
        self.publish(epoch, blob).await
    }
    /// 本代 op 1 的密文；不是房主或本代还没有房间密钥时返回 None
    fn room_key_frame(&mut self) -> Result<Option<(u64, String)>> {
        let d = &mut self.d;
        let Some(members) = d.admin.as_ref().map(|a| &a.members) else {
            return Ok(None);
        };
        let Some(epoch) = d.epoch.as_mut() else {
            return Ok(None);
        };
        let Ok(handoff) = epoch.handoff() else {
            return Ok(None);
        };
        let frame = cipher::control_delivery(members, handoff.generation, &handoff.key)?;
        let blob = epoch.post_control(&d.keys, &d.room, &frame)?;
        Ok(Some((epoch.n, blob)))
    }
    /// op 2：任何成员可发、body 空、不含秘密（设计 §4.3）
    async fn request_room_key(&mut self) -> Result<()> {
        let (epoch, blob) = {
            let d = &mut self.d;
            let state = d.epoch.as_mut().ok_or("尚未加入房间")?;
            (
                state.n,
                state.post_control(&d.keys, &d.room, &ctl::request())?,
            )
        };
        self.publish(epoch, blob).await
    }
    /// 发一条用户内容：先落盘再入网，回复丢失时用同一密文重发一次
    async fn commit(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let (epoch, blob) = {
            let d = &mut self.d;
            let state = d.epoch.as_mut().ok_or("尚未加入房间")?;
            (state.n, state.post(&d.keys, &d.room, name, data)?)
        };
        self.publish(epoch, blob).await
    }
    async fn publish(&mut self, epoch: u64, blob: String) -> Result<()> {
        // Reserve the MLS sender generation on disk before its ciphertext can reach the relay.
        self.store.save(&self.d)?;
        let cmd = Command::Post { epoch, blob };
        if let Err(err) = accept(&self.d, cmd.clone()).await {
            if err.is::<Denied>() {
                return Err(err);
            }
            // A lost reply may follow a successful commit. Reuse the exact ciphertext.
            accept(&self.d, cmd)
                .await
                .map_err(|_| "中继未确认提交，请检查连接。")?;
        }
        Ok(())
    }
    async fn input(&mut self, action: Input, inbox: &mut mpsc::Receiver<Input>) -> Result<bool> {
        let action = match action {
            Input::Displayed(key) => {
                if self.shown.as_ref() == Some(&key) {
                    self.shown = None;
                    self.d.ack = Some(key);
                    self.store.save(&self.d)?;
                }
                return Ok(true);
            }
            Input::Terminal(s) if s == "/quit" => return Ok(false),
            Input::Terminal(s) if s == "/leave" => Input::Forget,
            Input::Terminal(s) if s == "/invite" => Input::Invite,
            Input::Terminal(s) if s.starts_with("/file ") => {
                Input::File(Attachment::load(std::path::Path::new(s[6..].trim()))?)
            }
            Input::Terminal(s) if s.starts_with("/send ") => Input::SendFile {
                path: s[6..].trim().to_owned(),
            },
            Input::Terminal(s) if s.starts_with("/incoming") => {
                match self.incoming.as_ref() {
                    Some(_) => (self.emit)(Ev::Info("大文件接收目录已就绪".into())),
                    None => (self.emit)(Ev::Info("大文件接收目录不可用".into())),
                }
                return Ok(true);
            }
            Input::Terminal(s) if s.starts_with("/save ") => {
                self.last_file
                    .as_ref()
                    .ok_or("还没有收到文件")?
                    .save(std::path::Path::new(s[6..].trim()))?;
                (self.emit)(Ev::Info("文件已保存".into()));
                return Ok(true);
            }
            Input::Terminal(s)
                if s.trim() == "/cards"
                    || s.starts_with("/offer ")
                    || s.starts_with("/pull ")
                    || s.starts_with("/drop ") =>
            {
                let mut out = Vec::new();
                let answer = self.pulls.command(s.trim(), &mut |bytes| {
                    out.push(bytes.to_vec());
                    Ok(())
                });
                for bytes in out {
                    self.commit("", &bytes).await?;
                }
                match answer {
                    Some(Ok(text)) => (self.emit)(Ev::Info(text)),
                    Some(Err(error)) => (self.emit)(Ev::Problem(error.to_string())),
                    None => (self.emit)(Ev::Info("/offer 路径 | /cards | /pull CID | /drop CID".into())),
                }
                return Ok(true);
            }
            Input::Terminal(s) if s.starts_with("/kick ") => Input::Remove(s[6..].trim().into()),
            Input::Terminal(s) if s == "/members" => {
                if let Some(m) = self.d.roster() {
                    for id in m {
                        (self.emit)(Ev::Info(id))
                    }
                } else {
                    (self.emit)(Ev::Info("普通成员只能看到消息的发言人".into()))
                }
                return Ok(true);
            }
            Input::Terminal(s) if s.starts_with('/') => {
                (self.emit)(Ev::Info("/invite /file 路径(≤8MiB) /send 大文件路径(≤128MiB) /save 新路径 /incoming /cards /offer 路径 /pull CID /drop CID /members /kick 设备 /quit 关闭 /leave 退出群组".into()));
                return Ok(true);
            }
            Input::Terminal(s) => Input::Say(s),
            a => a,
        };
        if matches!(action, Input::Forget) {
            match rpc(&self.d, Command::Depart).await {
                Ok(Reply::Ok | Reply::Removed) => {}
                _ => return Err("退出尚未确认，请恢复网络后重试".into()),
            }
            self.store.forget()?;
            return Ok(false);
        }
        if self.shown.is_some() {
            if self.deferred.len() >= 8 {
                return Err("请先打开待收消息".into());
            }
            self.deferred.push_back(action);
            return Ok(true);
        }
        let d = &mut self.d;
        match action {
            Input::Invite => {
                let invite = Invitation {
                    room: d.room.clone(),
                    address: d.address.clone(),
                    pin: d.pin.clone(),
                    secret: nonce(),
                };
                let tag = invite.tag();
                let a = d.admin.as_mut().ok_or("只有群主能邀请")?;
                a.tickets.retain(|_, (_, end)| *end > now());
                if a.tickets.len() >= 16 {
                    return Err("待使用的邀请码过多".into());
                }
                let code = invite.encode()?;
                a.tickets.insert(tag.clone(), (invite, now() + 600));
                self.store.save(d)?;
                accept(d, Command::Ticket { tag }).await?;
                (self.emit)(Ev::Invite(code));
            }
            Input::Remove(who) => {
                d.prepare(None, Some(who))?;
                self.store.save(d)?;
                commit_admin(d, &self.store).await?;
            }
            Input::Say(_) | Input::File(_) => {
                if !self
                    .d
                    .epoch
                    .as_ref()
                    .ok_or("尚未加入房间")?
                    .has_room_key()
                {
                    if self.waiting.is_some() {
                        return Err("正在等待房间密钥，请稍后再发".into());
                    }
                    self.request_room_key().await?;
                    self.waiting = Some(action);
                    (self.emit)(Ev::Info(
                        "本机缺少房间密钥，已向房主请求，消息暂存待发".into(),
                    ));
                    return Ok(true);
                }
                let (name, data) = input_payload(&action)?;
                self.commit(name, data).await?;
                match action {
                    Input::Say(text) => (self.emit)(Ev::Message { author: None, text }),
                    Input::File(file) => (self.emit)(Ev::File { author: None, file }),
                    _ => {}
                }
                (self.emit)(Ev::Info("已提交投递".into()));
            }
            Input::SendFile { path } => {
                // 房间内串行，一次一个传输：发送期间主循环不做 Next（设计 §2.6）
                let mut deferred = std::mem::take(&mut self.deferred);
                outgoing::send(self, Path::new(&path), file::new_xfer(), inbox, &mut deferred).await;
                self.deferred = deferred;
            }
            _ => {}
        }
        Ok(true)
    }
    /// 传输通知 → 界面事件
    fn announce(&mut self, notice: Notice) {
        let event = match notice {
            Notice::Transfer {
                xfer_id,
                name,
                done,
                total,
                state,
            } => Ev::Info(transfer_text(&xfer_id, &name, done, total, &state)),
            Notice::Ready {
                author,
                name,
                path,
                size,
            } => {
                let who = author
                    .as_deref()
                    .map_or_else(|| "对方".to_owned(), |id| id.chars().take(12).collect());
                Ev::Info(format!(
                    "{who} 发来的文件 {name} · {size} 字节\n已存到 {}",
                    path.display()
                ))
            }
            Notice::Problem(text) => Ev::Problem(text),
        };
        (self.emit)(event);
    }
}

impl<F: FnMut(Ev)> outgoing::Transport for Chat<'_, F> {
    fn epoch(&self) -> u64 {
        self.d.n()
    }
    async fn post_frame(&mut self, frame: &[u8]) -> Result<()> {
        self.commit(file::SENTINEL, frame).await
    }
    fn notice(&mut self, notice: Notice) {
        self.announce(notice);
    }
}

pub(in crate::network::board) async fn session(
    args: &[String],
    mut input: mpsc::Receiver<Input>,
    mut emit: impl FnMut(Ev),
) -> Result<()> {
    let (mut d, store) = match args {
        [m, address, pin] if m == "create" => {
            let mut d = Disk::new(address, pin, None)?;
            let store = Store::open(&d.room)?;
            d.prepare(None, None)?;
            store.save(&d)?;
            (d, store)
        }
        [m, code] if m == "join-code" => {
            let i = Invitation::decode(code)?;
            let store = Store::open(&i.room)?;
            if store.exists() {
                (store.load()?, store)
            } else {
                let d = Disk::new(&i.address.clone(), &i.pin.clone(), Some(i))?;
                store.save(&d)?;
                (d, store)
            }
        }
        [m, id] if m == "open" => {
            let store = Store::open(id)?;
            (store.load()?, store)
        }
        _ => return Err("房间操作无效".into()),
    };
    if d.admin.as_ref().is_some_and(|a| !a.registered) {
        accept(
            &d,
            Command::Create {
                owner: d.keys.public(),
            },
        )
        .await?;
        d.admin.as_mut().unwrap().registered = true;
        store.save(&d)?;
    }
    if let Some(j) = &d.joining {
        accept(
            &d,
            Command::Join {
                tag: j.invite.tag(),
                request: j.request.clone(),
            },
        )
        .await?;
    }
    if d.admin.as_ref().is_some_and(|a| a.txn.is_some()) {
        commit_admin(&mut d, &store).await?
    }
    if d.epoch.is_some() {
        emit(d.ready())
    } else {
        emit(Ev::Info("正在加入房间…".into()))
    }
    let incoming = match incoming::Incoming::open() {
        Ok(inc) => Some(inc),
        Err(e) => {
            emit(Ev::Problem(format!("大文件接收目录不可用：{e}")));
            None
        }
    };
    let (pulls, pulls_inbox) = Pulls::open(
        super::pipe::id32(&d.room)?,
        d.address.clone(),
        d.pin.clone(),
        d.keys.ed_key(),
        super::local::root()?,
    )?;
    let mut c = Chat {
        d,
        store,
        emit: &mut emit,
        shown: None,
        skip: None,
        deferred: VecDeque::new(),
        last_file: None,
        waiting: None,
        incoming,
        pulls,
        pulls_inbox,
        lost: Lost::default(),
    };
    // 房主在会话开始时补发一次本代的 op 1（幂等，设计 §4.4）
    c.announce_room_key().await;
    let mut backoff = 1;
    // 拉取通道的事件通道是否还值得轮询（只在对端那次发送端被释放时翻转）
    let mut pulls_open = true;
    loop {
        // 太久没有新片的传输报「未收全」，数据保留等补发（设计 §3.2）
        let stale = c
            .incoming
            .as_mut()
            .map(|inc| inc.sweep(now()))
            .unwrap_or_default();
        for notice in stale {
            c.announce(notice);
        }
        let e = if c.d.ack.is_some() {
            Event::Ack(c.ack().await)
        } else if c.shown.is_some() {
            Event::Input(input.recv().await)
        } else if let Some(a) = c.deferred.pop_front() {
            Event::Input(Some(a))
        } else {
            let next = c
                .skip
                .as_ref()
                .map_or(Command::Next, |key| Command::NextAfter { key: key.clone() });
            tokio::select! {x=rpc(&c.d,next)=>Event::Net(x),a=input.recv()=>Event::Input(a),p=c.pulls_inbox.recv(),if pulls_open=>Event::Pull(p)}
        };
        match e {
            Event::Pull(Some(event)) => c.pull_event(event),
            // 发送端与 Chat 同生共死；真收到 None 就不再把这一支投进 select，免得空转
            Event::Pull(None) => pulls_open = false,
            Event::Input(None) => return Ok(()),
            Event::Input(Some(a)) => match c.input(a, &mut input).await {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(e) => {
                    if e.is::<super::local::StorageFailure>()
                        || c.d.ack.is_some()
                        || c.d.admin.as_ref().is_some_and(|a| a.txn.is_some())
                    {
                        return Err(e);
                    }
                    (c.emit)(Ev::Problem(e.to_string()))
                }
            },
            Event::Net(Ok(r)) => {
                backoff = 1;
                c.incoming(r).await?
            }
            Event::Ack(Ok(())) => {
                backoff = 1;
            }
            Event::Net(Err(e)) | Event::Ack(Err(e))
                if e.is::<Denied>() || e.is::<super::local::StorageFailure>() =>
            {
                return Err(e)
            }
            Event::Net(Err(_)) | Event::Ack(Err(_)) => {
                (c.emit)(Ev::Info("连接中断，正在重连…".into()));
                tokio::select! {
                    _=tokio::time::sleep(Duration::from_secs(backoff))=>{},
                    action=input.recv()=>match action{
                        None=>return Ok(()),
                        Some(Input::Terminal(s)) if s=="/quit"=>return Ok(()),
                        Some(a) if c.deferred.len()<8=>c.deferred.push_back(a),
                        Some(_)=>(c.emit)(Ev::Problem("待处理操作已满，请稍后再试。".into())),
                    }
                }
                backoff = (backoff * 2).min(15);
            }
        }
    }
}

pub(super) fn saved_address(id: &str) -> Result<String> {
    Ok(Store::open(id)?.load()?.address)
}

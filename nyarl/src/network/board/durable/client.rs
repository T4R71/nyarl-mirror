use super::super::terminal::{transfer_text, Notice};
use super::super::{Attachment, BoardEvent as Ev, BoardInput as Input};
use super::pull_client::{self, PullEvent, Pulls};
use super::{
    cipher::{self, Epoch, JoinKeys, Joiner, Keys, Member, Payload, Public},
    local::{StorageFailure, Store},
    *,
};
use crate::network::board::group::handoff as ctl;
use crate::network::tls::FingerprintSet;
use std::{
    collections::{BTreeMap, VecDeque},
    path::Path,
    sync::Arc,
};
use tokio::sync::mpsc;

mod disk;
mod gap;
mod journal;
mod layout;
pub(in crate::network::board::durable) mod migrate;
mod pending;
#[cfg(test)]
mod tests;
mod wipe;
mod writer;
pub(in crate::network::board::durable) use disk::{Disk, Saved};
use gap::Lost;
pub(in crate::network::board::durable) use layout::Split;

/// 一次启动最多撤回几张上次留下的卡片：每一条都是一次中继往返，账上正常就一两张。
const STALE_PER_START: usize = 16;
/// 入群申请已经提交、房主还没批时的界面文案（CLI、GUI、Android 共用这一句）。
const WAITING_APPROVAL: &str = "已提交申请，等待房主批准";
/// 申请被房主拒绝、或那张码过期作废时的提示：说清下一步，别让人以为只能重装。
const REJECTED: &str = "房主未批准入群申请（已拒绝或邀请码已过期），请向房主重新索取邀请码";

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
    let wait = matches!(
        cmd,
        Command::Next | Command::NextAfter { .. } | Command::Pending { .. }
    );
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
/// 建房 / 入群时的回复：房间已经不在了（解散或回收）就地清掉本机副本，会话带一条人话结束。
///
/// 其余回复照旧：`Ok` 往下走，别的都是协议错。
fn gone(dir: &Path, id: &str, reply: Reply) -> Result<()> {
    match reply {
        Reply::Ok => Ok(()),
        Reply::Dissolved { reason } => Err(wipe::ending(dir, id, &reason).into()),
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

/// 本地还停在「等批准」、手上的码却换了一张：上一份申请已被房主拒绝或作废。
///
/// 这时要用新码重建申请，否则旧 state 里那张废码会被一直重发，用户永远卡在「邀请码无效」。
fn replaced_application(d: &Disk, invite: &Invitation) -> bool {
    d.epoch.is_none()
        && d.joining
            .as_ref()
            .is_some_and(|old| old.invite.tag() != invite.tag())
}
enum Event {
    Net(Result<Reply>),
    Ack(Result<()>),
    Input(Option<Input>),
    Pull(Option<PullEvent>),
    /// 装代退避到点：把那一代再装一次（不发网络请求，包就在内存里）
    Retry,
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
    /// 房主本代 op 1 还欠着一次补发：装代之后置位，等这一段读完再发（见 announce_room_key）
    room_key_pending: bool,
}
impl<F: FnMut(Ev)> Chat<'_, F> {
    /// 回执：先持久后确认——日志里那条 `Recv` 落盘之后，才让中继把这条从队列里划掉。
    ///
    /// 待确认位本身只在内存（设计 §3.6）：崩了只是多一轮重投，重投由 `seen` 吃掉。
    async fn ack(&mut self) -> Result<()> {
        if let Some(key) = self.d.ack.clone() {
            self.store.persist_ack(&self.d)?;
            accept(&self.d, Command::Ack { key }).await?;
            self.d.ack = None;
        }
        Ok(())
    }
    async fn incoming(&mut self, r: Reply) -> Result<()> {
        match r {
            Reply::Join {
                tag, who, request, ..
            } => {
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
                    // C2：摘要不符只跳过这一条（下一轮 NextAfter 越过去），不结束会话
                    self.mismatch(key);
                    return Ok(());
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
                    let installed = match installed {
                        Ok(installed) => installed,
                        // 相邻代却装不上（链密钥对不上、包已损坏）：这一代只有这一条副本，
                        // 先不确认、退避重试几次（见 gap.rs 的 Retry），用尽就停下来等重启。
                        Err(_) => {
                            self.lost.defer(key, epoch, blob);
                            return Ok(());
                        }
                    };
                    self.adopt(key, installed).await?;
                } else {
                    if self.room_key_pending {
                        // 这一段补读完了（第一条正常投递）：本代的 op 1 这时候才发得出去
                        self.announce_room_key().await;
                    }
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
            // 房间被解散（房主长期未上线）或被回收：按 reason 决定删不删本机副本，
            // 然后用一条人话结束会话（设计 §2.5）
            Reply::Dissolved { reason } => return self.dissolved(&reason),
            Reply::Removed if self.d.joining.is_some() => {
                // 等批准时收到 Removed：房主拒绝了申请，或那张码已过期 / 被作废。
                // 会话到此结束；用户拿新房主的码重跑 join-code 会用新码重建申请（见 session）。
                return Err(REJECTED.into());
            }
            Reply::Removed => return Err("这台设备已被移出，或入群邀请已失效".into()),
            _ => return Err("无法识别中继投递".into()),
        }
        Ok(())
    }
    /// 装上了一代成员更新包：换上新代次并确认掉这一条（正常路径与退避重试共用）。
    async fn adopt(&mut self, key: Id, installed: (Epoch, Public, [u8; 32])) -> Result<()> {
        let (state, owner, chain) = installed;
        let d = &mut self.d;
        d.owner = Some(owner);
        d.chain = chain;
        d.epoch = Some(state);
        d.joining = None;
        d.ack = Some(key);
        self.store.save(d)?;
        (self.emit)(d.ready());
        // 成员变更之后房主补发一次本代的 op 1（幂等，设计 §4.4）：补读期间先欠着，
        // 等这一段读完再发（见 announce_room_key）
        self.room_key_pending = true;
        Ok(())
    }
    /// 拉取通道的事件 → 界面事件：失败带 cid 与方向原样上去，界面按 cid 定位卡片。
    fn pull_event(&mut self, event: PullEvent) {
        let ev = match event {
            PullEvent::Card(card) => Ev::Card {
                name: card.name,
                size: card.size,
                cid: card.cid,
                seeds: card.seeds.len(),
            },
            PullEvent::Progress {
                name, done, total, ..
            } => Ev::Pull { name, done, total },
            PullEvent::Done {
                name, path, size, ..
            } => Ev::PullDone {
                name,
                path: path.display().to_string(),
                size,
            },
            PullEvent::Failed {
                cid,
                direction,
                reason,
            } => Ev::PullFailed {
                cid,
                direction,
                reason,
            },
            PullEvent::Warned { cid, reason } => Ev::Info(pull_client::warned_text(&cid, &reason)),
            PullEvent::Seed {
                name, sent, total, ..
            } => Ev::Pull {
                name,
                done: sent,
                total,
            },
        };
        (self.emit)(ev);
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
    /// 上次退出留下的卡片：本机的种子表已经不在了，中继上那张卡却还能活 24 h。
    /// 启动时逐条撤回 —— 宁可让报价消失，也不让用户看到一张点了也拉不动的卡。
    /// 一次启动最多撤 [`STALE_PER_START`] 张：每条都是一次中继往返，账上正常就一两张。
    async fn withdraw_stale_cards(&mut self) {
        for (cid, name) in self.pulls.stale_cards().into_iter().take(STALE_PER_START) {
            let bytes = match self.pulls.withdrawal(&cid) {
                Ok(bytes) => bytes,
                Err(error) => {
                    (self.emit)(Ev::Problem(format!("旧卡片记账有误，已舍弃：{error}")));
                    self.pulls.forgot(&cid);
                    continue;
                }
            };
            if let Err(error) = self.commit("", &bytes).await {
                (self.emit)(Ev::Problem(format!(
                    "撤回上次留下的卡片失败，下次启动再试：{error}"
                )));
                return;
            }
            self.pulls.forgot(&cid);
            (self.emit)(Ev::Info(format!(
                "已撤回上次留下的卡片 {name}（{}…）：本机重启后不再供种",
                super::pull_client::short_cid(&cid)
            )));
        }
    }

    /// 房主补发本代的 op 1：同一把 key、新 nonce（绕开中继按内容去重，设计 §4.4）
    ///
    /// 这条 `Post` 必须与中继当前代同代，否则被拒成 `Denied`（`server.rs` 的
    /// `epoch != r.epoch`）。补读会连着装上好几代，中间那几代的通告本来也送不出去（每发
    /// 一次还要整份落一次盘），所以装代时只欠着，等这一段读完再发一次（设计 §5.2）。
    async fn announce_room_key(&mut self) {
        self.room_key_pending = false;
        match self.publish_room_key().await {
            Err(e) if !e.is::<Denied>() => (self.emit)(Ev::Problem(e.to_string())),
            _ => {}
        }
    }
    async fn publish_room_key(&mut self) -> Result<()> {
        let Some((epoch, counter, blob)) = self.room_key_frame()? else {
            return Ok(());
        };
        self.publish(epoch, counter, blob).await
    }
    /// 本代 op 1 的密文与这次发送占用的代内计数；不是房主或本代还没有房间密钥时返回 None
    fn room_key_frame(&mut self) -> Result<Option<(u64, u32, String)>> {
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
        let counter = epoch.encrypt_counter()?;
        let blob = epoch.post_control(&d.keys, &d.room, &frame)?;
        Ok(Some((epoch.n, counter, blob)))
    }
    /// op 2：任何成员可发、body 空、不含秘密（设计 §4.3）
    async fn request_room_key(&mut self) -> Result<()> {
        let (epoch, counter, blob) = {
            let d = &mut self.d;
            let state = d.epoch.as_mut().ok_or("尚未加入房间")?;
            let counter = state.encrypt_counter()?;
            (
                state.n,
                counter,
                state.post_control(&d.keys, &d.room, &ctl::request())?,
            )
        };
        self.publish(epoch, counter, blob).await
    }
    /// 发一条用户内容：先落盘再入网，回复丢失时用同一密文重发一次
    async fn commit(&mut self, name: &str, data: &[u8]) -> Result<()> {
        let (epoch, counter, blob) = {
            let d = &mut self.d;
            let state = d.epoch.as_mut().ok_or("尚未加入房间")?;
            // 这次发送要占用的代内计数：先算出来，日志里那条 Send 记录写的就是它
            let counter = state.encrypt_counter()?;
            (state.n, counter, state.post(&d.keys, &d.room, name, data)?)
        };
        self.publish(epoch, counter, blob).await
    }
    async fn publish(&mut self, epoch: u64, counter: u32, blob: String) -> Result<()> {
        // 发送代次先落盘：日志里一条 Send 记录 + sync_data（旧布局照旧整份落盘），
        // 崩在中继收下之前也不会复用 generation + nonce（设计 §2.3、§3.4）。
        self.store.reserve_send(&self.d, epoch, counter)?;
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
                    // 欠中继一次确认只记在内存：丢了重投一次，`seen` 会拦住重复展示（§3.6）
                    self.d.ack = Some(key);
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
                    None => (self.emit)(Ev::Info(
                        "/offer 路径 | /cards | /pull CID | /drop CID".into(),
                    )),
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
            Input::Terminal(s) if s == "/pending" => {
                if let Err(e) = self.list_pending().await {
                    (self.emit)(Ev::Problem(format!("读取待批申请失败：{e}")));
                }
                return Ok(true);
            }
            Input::Terminal(s) if s.starts_with("/approve ") || s.starts_with("/reject ") => {
                let (approve, arg) = match s.strip_prefix("/approve ") {
                    Some(arg) => (true, arg.trim()),
                    None => (false, s["/reject ".len()..].trim()),
                };
                if let Err(e) = self.decide(approve, arg).await {
                    (self.emit)(Ev::Problem(e.to_string()));
                }
                return Ok(true);
            }
            Input::Terminal(s) if s.starts_with('/') => {
                (self.emit)(Ev::Info("/invite /pending /approve 序号 /reject 序号 /file 路径(≤8MiB) /send 大文件路径(≤128MiB，更大请用 /offer) /save 新路径 /incoming /cards /offer 路径(种子直传，≤64GiB) /pull CID /drop CID /members /kick 设备 /quit 关闭 /leave 退出群组".into()));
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
                let invite =
                    Invitation::issue(d.room.clone(), d.address.clone(), d.pin.clone(), nonce());
                let tag = invite.tag();
                let a = d.admin.as_mut().ok_or("只有群主能邀请")?;
                a.tickets.retain(|_, (_, end)| *end > now());
                if a.tickets.len() >= MAX_TICKETS {
                    return Err("待使用的邀请码过多".into());
                }
                let code = invite.encode()?;
                let ttl_secs = invite.ttl();
                // 本地 until 与码里声明的时效取同一个值（默认 24 小时），
                // 界面剩余时间与中继的判定不会差一截；钳制已在码里做过。
                let until = invite.created_at.saturating_add(u64::from(ttl_secs));
                a.tickets.insert(tag.clone(), (invite, until));
                self.store.save(d)?;
                // 时效交给中继：它按自己的时钟记 `until = now + ttl_secs`，房主只申报。
                accept(d, Command::Ticket { tag, ttl_secs }).await?;
                (self.emit)(Ev::Invite(code));
            }
            Input::Remove(who) => {
                d.prepare(None, Some(who))?;
                self.store.save(d)?;
                commit_admin(d, &self.store).await?;
            }
            Input::Say(_) | Input::File(_) => {
                if !self.d.epoch.as_ref().ok_or("尚未加入房间")?.has_room_key() {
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
                outgoing::send(
                    self,
                    Path::new(&path),
                    file::new_xfer(),
                    inbox,
                    &mut deferred,
                )
                .await;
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
            Notice::Fallback { name, size } => Ev::SeedFallback { name, size },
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
    // 上个进程没删完的解散房间：启动时接着删（幂等，设计 §2.5）
    for left in wipe::retry_pending() {
        emit(Ev::Problem(left));
    }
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
            if i.old {
                // 旧格式码按中继默认的 600 秒走：不硬拒（旧房主 + 新房客不至于互踢），只如实提示。
                emit(Ev::Info("旧版邀请码：10 分钟内有效".into()));
            }
            let store = Store::open(&i.room)?;
            if store.exists() {
                let d = store.load()?;
                if replaced_application(&d, &i) {
                    let d = Disk::new(&i.address.clone(), &i.pin.clone(), Some(i))?;
                    store.save(&d)?;
                    (d, store)
                } else {
                    (d, store)
                }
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
    // 旧房间迁到新布局失败：旧文件照旧能开，这里报一句（错误里带着旧文件路径）
    if let Some(note) = store.take_note() {
        emit(Ev::Problem(note));
    }
    if d.admin.as_ref().is_some_and(|a| !a.registered) {
        let create = rpc(
            &d,
            Command::Create {
                owner: d.keys.public(),
            },
        )
        .await?;
        gone(store.dir(), &d.room, create)?;
        d.admin.as_mut().unwrap().registered = true;
        store.save(&d)?;
    }
    // 申请提交之后中继只把它记进待批队列：入群要等房主批准，不会自动放行（v7 票）。
    let mut submitted = false;
    if let Some(j) = &d.joining {
        let join = Command::Join {
            tag: j.invite.tag(),
            request: j.request.clone(),
        };
        gone(store.dir(), &d.room, rpc(&d, join).await?)?;
        submitted = true;
    }
    if d.admin.as_ref().is_some_and(|a| a.txn.is_some()) {
        commit_admin(&mut d, &store).await?
    }
    if d.epoch.is_some() {
        emit(d.ready())
    } else if submitted {
        emit(Ev::Info(WAITING_APPROVAL.into()))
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
        room_key_pending: false,
    };
    // 房主在会话开始时补发一次本代的 op 1（幂等，设计 §4.4）
    c.announce_room_key().await;
    // 上一进程报出去的卡片：本机已经不在供种，启动时撤回
    c.withdraw_stale_cards().await;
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
        } else if let Some(at) = c.retry_due() {
            // 装代退避期间不再向中继要下一条：没确认的那一条还在队头，再要只会立刻重投
            tokio::select! {_=tokio::time::sleep_until(at)=>Event::Retry,a=input.recv()=>Event::Input(a),p=c.pulls_inbox.recv(),if pulls_open=>Event::Pull(p)}
        } else if c.blocked() {
            // C1：这一代装不上且不确认，停止消费——没确认的那一条留在队头等重启再试
            tokio::select! {a=input.recv()=>Event::Input(a),p=c.pulls_inbox.recv(),if pulls_open=>Event::Pull(p)}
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
            Event::Retry => c.retry_install().await?,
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

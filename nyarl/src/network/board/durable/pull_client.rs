//! NYB4 拉取通道的会话层：控制面消息、卡片表、拉取与种子任务（设计 §1/§3/§5/§7.2）。
//!
//! 分工：pipe.rs 只是帧与纯逻辑；本文件把「房间里的一条 Post」接到「一条中继管道」上：
//! 控制面是 PULL_TAG + JSON 的普通 Post，传输面是 RelayEndpoint 连出来的 NYB4 连接。
//! 卡片大小上限 MAX_OFFER 与中继单次传输上限一致（relay.rs 的 MAX_TRANSFER_BYTES）。

use super::pipe::{
    self, abort_parse, hello_body, hello_ok_parse, id32, id_hex, paired_parse, pong, puller,
    reject_parse, seed, state, Card, CardWithdraw, Frame, Hello, PullAccept, PullReject,
    PullRequest, ABORT, HEADER, HELLO_OK, K_ACC, K_CARD, K_REJ, K_REQ, K_WD, MAX_SEEDS, PAIRED,
    PING, PONG, REJECT, ROLE_PULLER, ROLE_SEED,
};
use super::PULL_TAG;
use super::*;
use crate::network::{
    board::terminal::Direction, endpoint::AsyncStream as Stream, tls::FingerprintSet,
};
use ed25519_dalek::{Signer as _, SigningKey};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, MutexGuard,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender},
    task::JoinHandle,
    time::timeout,
};

mod ledger;
mod tasks;

use ledger::Ledger;

use tasks::{
    check_offer_size, expire_req, failed_event, once_pull, once_seed, seed_at, seed_order, JobKey,
    Pending, Role,
};

/// 卡片有效期：7 天。
const CARD_TTL: u64 = 7 * 86_400;
/// 拉取侧退避节奏（设计 §5）：用完就报失败。
const BACKOFF: [u64; 5] = [1, 2, 4, 8, 15];
/// 一条管道连接的空闲超时。
const IDLE: Duration = Duration::from_secs(30);
/// 单张卡片的大小上限：协议天花板（board::limits 的 SEED，64 GiB = `pipe::MAX_CHUNKS` x 1 MiB）。
const MAX_OFFER: u64 = crate::network::board::limits::SEED;
/// 请求发出后等 Acc 的时限：到期没有 Acc 就报「种子未响应」（设计 §5 的 seed_gone）。
const REQ_WAIT: Duration = Duration::from_secs(30);

/// 控制面五种消息，形状全部来自 pipe.rs（字段与短键在那边定死，这里只加前缀）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum Msg {
    Card(Card),
    Req(PullRequest),
    Acc(PullAccept),
    Rej(PullReject),
    Wd(CardWithdraw),
}

/// 给界面看的事件；client.rs 用 pull_event 把它翻成 BoardEvent。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum PullEvent {
    Card(Card),
    Progress {
        cid: String,
        name: String,
        done: u64,
        total: u64,
    },
    Done {
        cid: String,
        name: String,
        path: PathBuf,
        size: u64,
    },
    /// 传输失败：哪个方向、哪张卡片（完整 cid）、原因
    Failed {
        cid: String,
        direction: Direction,
        reason: String,
    },
    /// 卡片表本身的警告（例如他人冒名的撤销）：不是传输失败，没有方向。
    Warned {
        cid: String,
        reason: String,
    },
    Seed {
        cid: String,
        name: String,
        sent: u64,
        total: u64,
    },
}

/// 是不是本通道的控制消息：client.rs 在「文件帧」判断之后用它一次。
pub(super) fn is_pull(data: &[u8]) -> bool {
    data.starts_with(PULL_TAG)
}

/// 事件 → 一行文案：Ok 进 Info，Err 进 Problem。
pub(super) fn describe(event: &PullEvent) -> std::result::Result<String, String> {
    Ok(match event {
        PullEvent::Card(card) => format!(
            "卡片 {} · {} 字节 · cid {}… · {} 个种子",
            card.name,
            card.size,
            short_cid(&card.cid),
            card.seeds.len()
        ),
        PullEvent::Progress {
            name, done, total, ..
        } => {
            format!("拉取 {name} · {done}/{total} 字节")
        }
        PullEvent::Done {
            name, path, size, ..
        } => {
            format!("已下载 {name} · {size} 字节\n已存到 {}", path.display())
        }
        PullEvent::Failed {
            cid,
            direction,
            reason,
        } => {
            return Err(format!(
                "{}失败：{reason}（卡片 cid {}…）",
                direction.label(),
                short_cid(cid)
            ))
        }
        PullEvent::Warned { cid, reason } => warned_text(cid, reason),
        PullEvent::Seed {
            name, sent, total, ..
        } => format!("分享 {name} · {sent}/{total} 字节"),
    })
}

/// 编出一条控制消息的明文：PULL_TAG + JSON。
pub(super) fn encode(msg: &Msg) -> Result<Vec<u8>> {
    let body = match msg {
        Msg::Card(card) => card.json()?,
        Msg::Req(req) => serde_json::to_string(req)?,
        Msg::Acc(acc) => serde_json::to_string(acc)?,
        Msg::Rej(rej) => serde_json::to_string(rej)?,
        Msg::Wd(wd) => serde_json::to_string(wd)?,
    };
    if body.len() > pipe::MAX_CONTROL {
        return Err(format!(
            "拉取控制消息超过 {} 字节上限（实际 {} 字节）",
            pipe::MAX_CONTROL,
            body.len()
        )
        .into());
    }
    let mut out = Vec::with_capacity(PULL_TAG.len() + body.len());
    out.extend_from_slice(PULL_TAG);
    out.extend_from_slice(body.as_bytes());
    Ok(out)
}

/// 认出一条控制消息：前缀不对、JSON 坏、字段不合格一律 None，绝不 panic。
pub(super) fn decode(data: &[u8]) -> Option<Msg> {
    let body = data.strip_prefix(PULL_TAG)?;
    if body.len() > pipe::MAX_CONTROL {
        return None;
    }
    let head: serde_json::Value = serde_json::from_slice(body).ok()?;
    let kind = head.get("k")?.as_str()?;
    if kind == K_CARD {
        return Card::parse(body).ok().map(Msg::Card);
    }
    if kind == K_REQ {
        let msg: PullRequest = serde_json::from_slice(body).ok()?;
        id32(&msg.cid).ok()?;
        id32(&msg.seed).ok()?;
        id32(&msg.nonce).ok()?;
        return Some(Msg::Req(msg));
    }
    if kind == K_ACC {
        let msg: PullAccept = serde_json::from_slice(body).ok()?;
        id32(&msg.cid).ok()?;
        id32(&msg.puller).ok()?;
        return Some(Msg::Acc(msg));
    }
    if kind == K_REJ {
        let msg: PullReject = serde_json::from_slice(body).ok()?;
        id32(&msg.cid).ok()?;
        id32(&msg.puller).ok()?;
        if !(1..=4).contains(&msg.code) {
            return None;
        }
        return Some(Msg::Rej(msg));
    }
    if kind == K_WD {
        let msg: CardWithdraw = serde_json::from_slice(body).ok()?;
        id32(&msg.cid).ok()?;
        return Some(Msg::Wd(msg));
    }
    None
}

/// 卡片表的警告文案：带 cid 前缀，但不写成「失败」——这张卡片本身没有失败。
pub(super) fn warned_text(cid: &str, reason: &str) -> String {
    format!("卡片 {}…：{reason}", short_cid(cid))
}

/// cid 前 12 位：界面上的短号（完整 cid 是 64 位十六进制）。
pub(super) fn short_cid(cid: &str) -> &str {
    cid.get(..12).unwrap_or(cid)
}

/// 一条管道连接要用的会话参数（含设备私钥）。
#[derive(Clone)]
struct Net {
    room: [u8; 32],
    address: String,
    pin: String,
    device: SigningKey,
    root: PathBuf,
}

/// 本机报出去的卡片：源文件、展示名与作者 id（撤卡与种子回调都要回到它）。
#[derive(Clone, Debug)]
struct Owned {
    path: PathBuf,
    name: String,
    /// 卡片作者（= 本机）：他人的撤销靠它挡。
    seed: [u8; 32],
}

/// 卡片表 + 我报的卡片 + 在跑的任务。
pub(super) struct Pulls {
    /// 本机设备 id（ed25519 公钥）：跳过「自己就是种子」的卡片。
    me: [u8; 32],
    cards: HashMap<[u8; 32], Card>,
    seeds: HashMap<[u8; 32], Vec<[u8; 32]>>,
    mine: HashMap<[u8; 32], Owned>,
    /// 本机报过的卡片：重启后靠它把上次留下的卡片救回来（只能撤，不能接着当下）。
    ledger: Ledger,
    reqs: Pending,
    waits: HashMap<[u8; 32], JoinHandle<()>>,
    jobs: HashMap<JobKey, JoinHandle<()>>,
    /// 已经提示过「忽略了他人对卡片的撤销」的 cid：同一张卡片只报一次。
    warned: HashSet<[u8; 32]>,
    /// 等 Acc 的时限（单测可调，生产固定 REQ_WAIT）。
    req_wait: Duration,
    offers: seed::Cards,
    net: Option<Net>,
    events: UnboundedSender<PullEvent>,
}

impl Pulls {
    /// 只有卡片表：单测与「通道未就绪」的会话都从这里开始。
    pub(super) fn new(me: [u8; 32]) -> (Self, UnboundedReceiver<PullEvent>) {
        let (events, inbox) = unbounded_channel();
        let pulls = Self {
            me,
            cards: HashMap::new(),
            seeds: HashMap::new(),
            mine: HashMap::new(),
            ledger: Ledger::none(),
            reqs: Pending::default(),
            waits: HashMap::new(),
            jobs: HashMap::new(),
            warned: HashSet::new(),
            req_wait: REQ_WAIT,
            offers: seed::Cards::new(me),
            net: None,
            events,
        };
        (pulls, inbox)
    }

    /// 会话启动：清一次过期 .part 残片，接上中继参数与设备私钥。root 是 local::root()。
    pub(super) fn open(
        room: [u8; 32],
        address: String,
        pin: String,
        device: SigningKey,
        root: PathBuf,
    ) -> Result<(Self, UnboundedReceiver<PullEvent>)> {
        if root.exists() {
            state::sweep(&root, now())?;
        }
        let me = device.verifying_key().to_bytes();
        let (mut pulls, inbox) = Self::new(me);
        // 账要赶在 root 被拿进 Net 之前读：它跟房间编号同目录
        pulls.ledger = Ledger::load(&root, room);
        pulls.net = Some(Net {
            room,
            address,
            pin,
            device,
            root,
        });
        Ok((pulls, inbox))
    }

    /// 会话退场：后台任务全部 abort。
    pub(super) fn close(&mut self) {
        for (_, job) in self.jobs.drain() {
            job.abort();
        }
        for (_, wait) in self.waits.drain() {
            wait.abort();
        }
    }

    /// 收到一条控制消息。要发的东西先经 post 攒起来，由调用方在循环外统一投递。
    pub(super) fn on_msg(
        &mut self,
        author: [u8; 32],
        msg: Msg,
        post: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) {
        match msg {
            Msg::Card(card) => self.remember(author, card),
            Msg::Req(req) => self.accepted(author, &req, post),
            Msg::Acc(acc) => self.arrived(author, &acc),
            Msg::Rej(rej) => self.rejected(&rej),
            Msg::Wd(wd) => self.withdrawn(author, &wd),
        }
    }

    /// 拉取通道的 CLI：/cards、/offer PATH、/pull CID、/drop CID。None 表示不是本通道的命令。
    pub(super) fn command(
        &mut self,
        line: &str,
        post: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Option<Result<String>> {
        let line = line.trim();
        if line == "/cards" {
            return Some(Ok(self.cards_text()));
        }
        if let Some(rest) = line.strip_prefix("/offer ") {
            return Some(self.offer(Path::new(rest.trim()), post));
        }
        if let Some(rest) = line.strip_prefix("/pull ") {
            return Some(self.request(rest.trim(), post));
        }
        if let Some(rest) = line.strip_prefix("/drop ") {
            return Some(self.drop_card(rest.trim(), post));
        }
        None
    }

    /// 报一张卡片：算 cid 与清单，存进 mine，Post 出去。
    pub(super) fn offer(
        &mut self,
        path: &Path,
        post: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<String> {
        check_offer_size(std::fs::metadata(path)?.len())?;
        let key: [u8; 32] = rand::random();
        let mut card = self.offers.offer(path, &key, now() + CARD_TTL)?;
        card.seeds = vec![id_hex(&self.me)];
        let cid = id32(&card.cid)?;
        self.mine.insert(
            cid,
            Owned {
                path: path.to_path_buf(),
                name: card.name.clone(),
                seed: self.me,
            },
        );
        self.remember(self.me, card.clone());
        // 先记账再投：卡在中继上能活 24 h，而本机的种子表活不过进程。
        self.ledger.add(&card.cid, &card.name)?;
        post(&encode(&Msg::Card(card.clone()))?)?;
        Ok(format!(
            "已报卡片 {} · {} 字节 · cid {}…",
            card.name,
            card.size,
            short_cid(&card.cid)
        ))
    }

    /// 撤自己报的卡片：Post 撤销消息，本机同步清干净。
    pub(super) fn drop_card(
        &mut self,
        prefix: &str,
        post: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<String> {
        let cid = self.resolve(prefix)?;
        if !self.mine.contains_key(&id32(&cid)?) {
            return Err("这张卡片不是我报的，撤不了".into());
        }
        let wd = CardWithdraw {
            k: K_WD.to_string(),
            cid: cid.clone(),
        };
        post(&encode(&Msg::Wd(wd.clone()))?)?;
        let _ = self.offers.withdraw(&cid);
        self.withdrawn(self.me, &wd);
        Ok(format!("已撤销卡片 {}…", short_cid(&cid)))
    }

    /// 上次留下的卡片（cid, 展示名）：启动时要把它们撤回。卡片表已经不在，中继上那张却还活着。
    pub(super) fn stale_cards(&self) -> Vec<(String, String)> {
        self.ledger.pending()
    }

    /// 一条自撤控制帧。不碰卡片表：进程刚起，表里还没有这张卡。
    pub(super) fn withdrawal(&self, cid: &str) -> Result<Vec<u8>> {
        id32(cid)?;
        encode(&Msg::Wd(CardWithdraw {
            k: K_WD.to_string(),
            cid: cid.to_owned(),
        }))
    }

    /// 撤回成功之后再划账：投失败就留着，下次启动再试。
    pub(super) fn forgot(&mut self, cid: &str) {
        let _ = self.ledger.remove(cid);
    }

    /// 请一颗种子把 cid 给我：挑一颗不是我自己的种子，Post 一条请求。
    pub(super) fn request(
        &mut self,
        prefix: &str,
        post: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<String> {
        let cid = self.resolve(prefix)?;
        let key = id32(&cid)?;
        let seed = self
            .seeds
            .get(&key)
            .into_iter()
            .flatten()
            .copied()
            .find(|seed| *seed != self.me)
            .ok_or("这张卡片只有本机一颗种子，没有别的设备可拉")?;
        let req = PullRequest {
            k: K_REQ.to_string(),
            cid: cid.clone(),
            seed: id_hex(&seed),
            from: 0,
            nonce: id_hex(&rand::random::<[u8; 32]>()),
        };
        post(&encode(&Msg::Req(req.clone()))?)?;
        self.reqs.lock().insert(key, req.clone());
        self.watch(key, req);
        Ok(format!("已请求 {}… 的种子接受", short_cid(&cid)))
    }

    /// 把 cid 前缀解析成完整 cid：至少 12 位十六进制、必须唯一。
    pub(super) fn resolve(&self, prefix: &str) -> Result<String> {
        let prefix = prefix.trim();
        if prefix.len() < 12 {
            return Err("cid 前缀至少 12 位".into());
        }
        if !prefix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("cid 前缀只能是十六进制".into());
        }
        let mut hits = self
            .cards
            .values()
            .map(|card| card.cid.clone())
            .filter(|cid| cid.starts_with(prefix));
        let Some(first) = hits.next() else {
            return Err(format!("没有以 {prefix} 开头的卡片").into());
        };
        if hits.next().is_some() {
            return Err(format!("有不止一张卡片以 {prefix} 开头").into());
        }
        Ok(first)
    }

    /// /cards 用：按 cid 排好的卡片快照。
    pub(super) fn list(&self) -> Vec<Card> {
        let mut cards: Vec<Card> = self.cards.values().cloned().collect();
        cards.sort_by(|a, b| a.cid.cmp(&b.cid));
        cards
    }

    fn cards_text(&self) -> String {
        if self.cards.is_empty() {
            return "还没有收到卡片".into();
        }
        let mut out = String::new();
        for card in self.list() {
            if let Ok(line) = describe(&PullEvent::Card(card)) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out.trim_end().to_string()
    }

    /// 卡片入库：只收作者本人发的卡片（作者即 card.seed），同 cid 只允许原作者续发；
    /// seeds 只由原作者的卡片贡献，作者排在首位，外人既覆盖不了卡片也塞不进种子。
    fn remember(&mut self, author: [u8; 32], card: Card) {
        let Ok(cid) = id32(&card.cid) else { return };
        let Ok(seed) = id32(&card.seed) else { return };
        if seed != author {
            return;
        }
        if let Some(old) = self.cards.get(&cid) {
            if id32(&old.seed).ok() != Some(seed) {
                return;
            }
        }
        let seeds = self.seeds.entry(cid).or_default();
        for hexed in std::iter::once(&card.seed).chain(card.seeds.iter()) {
            let Ok(each) = id32(hexed) else { continue };
            if seeds.len() < MAX_SEEDS && !seeds.contains(&each) {
                seeds.push(each);
            }
        }
        let mut shown = card;
        shown.seeds = seeds.iter().map(id_hex).collect();
        self.cards.insert(cid, shown.clone());
        let _ = self.events.send(PullEvent::Card(shown));
    }

    /// 有人要我的卡片：请求指向的种子必须就是本机（回 Acc 的人），文件还在就回 acc，再起种子任务。
    fn accepted(
        &mut self,
        author: [u8; 32],
        req: &PullRequest,
        post: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) {
        let Ok(cid) = id32(&req.cid) else { return };
        // 请求指向的是别的设备（种子表被换过）：不抢答，也不起种子任务。
        if req.seed != id_hex(&self.me) {
            return;
        }
        let Some(owned) = self.mine.get(&cid) else {
            return;
        };
        if !owned.path.exists() {
            return self.failed(&cid, Direction::Upload, "源文件已不在，卡片作废");
        }
        if self.net.is_none() {
            return self.failed(
                &cid,
                Direction::Upload,
                "本机没有接上中继通道，无法提供种子",
            );
        }
        // 同一拉取方重复的 req：旧连接还在跑就不回 Acc、也不再起一条 —— 回了 Acc 等于让它另开局，
        // 重起还会把在传的传输丢掉。旧任务结束之后才按正常的 Acc 重来。
        if self.seed_running(cid, author) {
            return;
        }
        let acc = PullAccept {
            k: K_ACC.to_string(),
            cid: req.cid.clone(),
            puller: id_hex(&author),
            transfer: 0,
        };
        match encode(&Msg::Acc(acc)) {
            Ok(bytes) => {
                if let Err(error) = post(&bytes) {
                    return self.failed(&cid, Direction::Upload, &format!("回应接受失败：{error}"));
                }
            }
            Err(error) => return self.failed(&cid, Direction::Upload, &error.to_string()),
        }
        self.spawn_seed(cid, author);
    }

    /// 有人接受了我的请求：种子对得上就起拉取任务。
    fn arrived(&mut self, author: [u8; 32], acc: &PullAccept) {
        let Ok(cid) = id32(&acc.cid) else { return };
        if acc.puller != id_hex(&self.me) {
            return;
        }
        let gone = self.reqs.lock().remove(&cid);
        let Some(req) = gone else { return };
        self.cancel_wait(cid);
        if req.seed != id_hex(&author) {
            return;
        }
        let Some(card) = self.cards.get(&cid).cloned() else {
            return;
        };
        self.spawn_pull(cid, card, author);
    }

    fn rejected(&mut self, rej: &PullReject) {
        let Ok(cid) = id32(&rej.cid) else { return };
        let why = match rej.code {
            1 => "种子正忙",
            2 => "种子没有这张卡片",
            3 => "源文件已变",
            4 => "没有拉取权限",
            _ => "未知原因",
        };
        self.reqs.lock().remove(&cid);
        self.cancel_wait(cid);
        self.failed(&cid, Direction::Download, &format!("种子拒绝：{why}"));
    }

    /// 撤卡片：只认作者的撤销（作者即 card.seed）；他人的撤销忽略，同一 cid 只提示一次。
    fn withdrawn(&mut self, author: [u8; 32], wd: &CardWithdraw) {
        let Ok(cid) = id32(&wd.cid) else { return };
        let Some(owner) = self.owner(&cid) else {
            return;
        };
        if owner != author {
            // 他人的 wd：卡片、种子表、mine 与在跑的任务一律不动。
            if self.warned.insert(cid) {
                self.warn(&cid, "忽略了他人对卡片的撤销");
            }
            return;
        }
        self.cards.remove(&cid);
        self.seeds.remove(&cid);
        self.mine.remove(&cid);
        // 卡片已经不在了，账上也不该留着它
        let _ = self.ledger.remove(&wd.cid);
        self.reqs.lock().remove(&cid);
        self.cancel_wait(cid);
        self.warned.remove(&cid);
        self.clear_jobs(cid);
    }

    fn failed(&mut self, cid: &[u8; 32], direction: Direction, reason: &str) {
        failed_event(&self.events, &id_hex(cid), direction, reason);
    }

    /// 卡片表的警告：不归任何一次传输，界面只提示一句。
    fn warn(&mut self, cid: &[u8; 32], reason: &str) {
        let _ = self.events.send(PullEvent::Warned {
            cid: id_hex(cid),
            reason: reason.to_string(),
        });
    }

    /// 撤掉一条任务：只动这一条，同 cid 的其它任务照旧。
    fn stop(&mut self, key: JobKey) {
        if let Some(job) = self.jobs.remove(&key) {
            job.abort();
        }
    }

    /// 清掉同一 cid、同一角色的旧任务：拉取一个 .part 只能有一个写者。
    fn clear_role(&mut self, cid: [u8; 32], role: Role) {
        let keys: Vec<JobKey> = self
            .jobs
            .keys()
            .filter(|(job_cid, job_role, _)| *job_cid == cid && *job_role == role)
            .copied()
            .collect();
        for key in keys {
            self.stop(key);
        }
    }

    /// 同一个 cid 的全部任务：撤卡与退场才整批清。
    fn clear_jobs(&mut self, cid: [u8; 32]) {
        let keys: Vec<JobKey> = self
            .jobs
            .keys()
            .filter(|(job_cid, _, _)| *job_cid == cid)
            .copied()
            .collect();
        for key in keys {
            self.stop(key);
        }
    }

    /// 卡片作者：我报的卡片作者就是本机，别人报的取卡片里的 seed。
    fn owner(&self, cid: &[u8; 32]) -> Option<[u8; 32]> {
        match self.mine.get(cid) {
            Some(owned) => Some(owned.seed),
            None => self.cards.get(cid).and_then(|card| id32(&card.seed).ok()),
        }
    }

    /// 撤回一条请求的等待：收到 Acc/Rej、撤卡时都不该再等到超时。
    fn cancel_wait(&mut self, cid: [u8; 32]) {
        if let Some(wait) = self.waits.remove(&cid) {
            wait.abort();
        }
    }

    /// 起一条请求超时任务：req_wait 内没有 Acc 就清掉请求并报「种子未响应」。
    fn watch(&mut self, cid: [u8; 32], req: PullRequest) {
        let (reqs, events, wait) = (self.reqs.clone(), self.events.clone(), self.req_wait);
        let job = tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            expire_req(&reqs, &events, cid, &req);
        });
        if let Some(old) = self.waits.insert(cid, job) {
            old.abort();
        }
    }

    /// 起一条拉取任务：连中继 → 一次 Puller::run → 按 Outcome 决定要不要再来。
    /// 重试按卡片 seeds 顺序换下一颗种子；同一 cid 只留最新一条拉取任务（一个 .part 只能一个写者）。
    fn spawn_pull(&mut self, cid: [u8; 32], card: Card, seed: [u8; 32]) {
        let Some(net) = self.net.clone() else {
            return self.failed(&cid, Direction::Download, "本机没有接上中继通道，无法拉取");
        };
        let target = match downloads(&net.root) {
            Ok(dir) => dir,
            Err(error) => {
                return self.failed(
                    &cid,
                    Direction::Download,
                    &format!("下载目录不可用：{error}"),
                )
            }
        };
        let order = seed_order(&card, &self.me);
        if order.is_empty() {
            return self.failed(
                &cid,
                Direction::Download,
                "这张卡片只有本机一颗种子，没有别的设备可拉",
            );
        }
        let events = self.events.clone();
        let (hexed, name, total) = (id_hex(&cid), card.name.clone(), card.size);
        self.clear_role(cid, Role::Pull);
        let job = tokio::spawn(async move {
            let got = Arc::new(AtomicU64::new(0));
            // 末轮（attempt == BACKOFF.len()）再试一次就放弃，占位的 0 不会被用到
            for (attempt, delay) in BACKOFF.iter().copied().chain([0]).enumerate() {
                let Some(current) = seed_at(&order, seed, attempt) else {
                    return failed_event(
                        &events,
                        &hexed,
                        Direction::Download,
                        "这张卡片没有可用的种子",
                    );
                };
                let (tx, mut rx) = unbounded_channel::<puller::Event>();
                let watch = {
                    let (got, events) = (got.clone(), events.clone());
                    let (cid, name) = (hexed.clone(), name.clone());
                    tokio::spawn(async move {
                        while let Some(event) = rx.recv().await {
                            if let puller::Event::Progress { recv_bytes, .. } = event {
                                got.store(recv_bytes, Ordering::Relaxed);
                                let _ = events.send(PullEvent::Progress {
                                    cid: cid.clone(),
                                    name: name.clone(),
                                    done: recv_bytes,
                                    total,
                                });
                            }
                        }
                    })
                };
                let outcome = once_pull(&net, card.clone(), current, target.clone(), &tx).await;
                drop(tx);
                let _ = watch.await;
                match outcome {
                    Ok(puller::Outcome::Done { path, size }) => {
                        let _ = events.send(PullEvent::Done {
                            cid: hexed.clone(),
                            name: name.clone(),
                            path,
                            size,
                        });
                        return;
                    }
                    Ok(puller::Outcome::Removed) => {
                        return failed_event(
                            &events,
                            &hexed,
                            Direction::Download,
                            "这台设备已被移出房间",
                        );
                    }
                    Ok(puller::Outcome::Failed { reason }) => {
                        return failed_event(&events, &hexed, Direction::Download, &reason);
                    }
                    Ok(puller::Outcome::Paused { reason, retry }) => {
                        if !retry || attempt == BACKOFF.len() {
                            return failed_event(&events, &hexed, Direction::Download, &reason);
                        }
                    }
                    Err(error) => {
                        return failed_event(
                            &events,
                            &hexed,
                            Direction::Download,
                            &error.to_string(),
                        )
                    }
                }
                // 重连之前先把已知进度报一次
                let _ = events.send(PullEvent::Progress {
                    cid: hexed.clone(),
                    name: name.clone(),
                    done: got.load(Ordering::Relaxed),
                    total,
                });
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
        });
        self.jobs.insert((cid, Role::Pull, seed), job);
    }

    /// 起一条种子任务：连中继做 HELLO/PAIRED，再把连接交给 seed::serve。
    fn spawn_seed(&mut self, cid: [u8; 32], puller_id: [u8; 32]) {
        // 同一拉取方的旧任务还活着：不重起。它手上那条连接还在传，换一条就等于把它丢掉。
        if self.seed_running(cid, puller_id) {
            return;
        }
        let Some(net) = self.net.clone() else { return };
        let Some(name) = self.mine.get(&cid).map(|own| own.name.clone()) else {
            return;
        };
        let cards = self.offers.clone();
        let events = self.events.clone();
        let job = tokio::spawn(async move {
            if let Err(error) = once_seed(&net, cards, cid, puller_id, name, &events).await {
                failed_event(
                    &events,
                    &id_hex(&cid),
                    Direction::Upload,
                    &format!("种子连接被拒：{error}"),
                );
            }
        });
        // 每次 Acc 一条独立连接：同 cid 的多个拉取方并存；走到这里说明旧任务已经收场，直接换新。
        if let Some(old) = self.jobs.insert((cid, Role::Seed, puller_id), job) {
            old.abort();
        }
    }

    /// 某个拉取方的种子任务是否还在跑（起了、还没结束）。
    fn seed_running(&self, cid: [u8; 32], puller_id: [u8; 32]) -> bool {
        self.jobs
            .get(&(cid, Role::Seed, puller_id))
            .is_some_and(|job| !job.is_finished())
    }
}

impl Drop for Pulls {
    fn drop(&mut self) {
        self.close();
    }
}

/// 下载目录：<rooms-v6>/downloads，不存在就建，仅本账号可读。
fn downloads(root: &Path) -> Result<PathBuf> {
    let dir = root.join("downloads");
    std::fs::create_dir_all(&dir)?;
    crate::file_permissions::restrict_to_owner(&dir)?;
    Ok(dir)
}

/// 连中继并读出它的 32 字节 challenge（NYB4 magic）。
async fn admit(net: &Net) -> Result<(Box<dyn Stream>, [u8; 32])> {
    let endpoint = RelayEndpoint::parse(&net.address).map_err(Error::from)?;
    let pins = FingerprintSet::parse_hex(&net.pin)?;
    // NYB4 没有 4 字节就绪回显：建连后中继直接发 32 字节 challenge，由下面自己读。
    let mut stream = endpoint.connect_pipe(pins).await?;
    let mut challenge = [0u8; 32];
    read_full(&mut stream, &mut challenge).await?;
    Ok((stream, challenge))
}

/// 种子侧准入：发 HELLO，等 HELLO_OK 与 PAIRED（设计 §2.1 第一段）。
async fn handshake_seed<S>(
    stream: &mut S,
    challenge: &[u8; 32],
    room: &[u8; 32],
    me: &[u8; 32],
    device: &SigningKey,
    cid: &[u8; 32],
    puller: &[u8; 32],
) -> Result<u32>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let body = hello_body(challenge, room, me, ROLE_SEED, cid, puller);
    let hello = Hello {
        room: *room,
        who: *me,
        role: ROLE_SEED,
        cid: *cid,
        peer: *puller,
        sig: device.sign(&body).to_bytes(),
    };
    write_all(stream, &hello.encode()?).await?;
    let mut transfer = 0u32;
    loop {
        let frame = read_control(stream).await?;
        match frame.kind {
            HELLO_OK => transfer = hello_ok_parse(&frame)?,
            PAIRED => {
                if paired_parse(&frame)? != ROLE_PULLER {
                    return Err("配对到的不是拉取方".into());
                }
                return Ok(transfer);
            }
            PING => write_all(stream, &pong(frame.transfer)?).await?,
            REJECT => return Err(format!("中继拒绝（码 {}）", reject_parse(&frame)?).into()),
            ABORT => {
                let (code, message) = abort_parse(&frame)?;
                return Err(format!("中继中止（码 {code}）：{message}").into());
            }
            other => return Err(format!("准入阶段收到意外帧 0x{other:02x}").into()),
        }
    }
}

/// 准入阶段的控制帧：载荷长度由帧类型定死（ABORT 另读一段文案）。
async fn read_control<S>(stream: &mut S) -> Result<Frame>
where
    S: AsyncRead + Unpin,
{
    let mut head = [0u8; HEADER];
    read_full(stream, &mut head).await?;
    let kind = head[0];
    let len = match kind {
        HELLO_OK => 4,
        PAIRED | REJECT => 1,
        PING | PONG => 0,
        ABORT => 3,
        _ => return Err(format!("准入阶段收到意外帧 0x{kind:02x}").into()),
    };
    let mut raw = head.to_vec();
    let mut body = vec![0u8; len];
    read_full(stream, &mut body).await?;
    raw.extend_from_slice(&body);
    if kind == ABORT {
        let text = u16::from_be_bytes([body[1], body[2]]) as usize;
        let mut tail = vec![0u8; text];
        read_full(stream, &mut tail).await?;
        raw.extend_from_slice(&tail);
    }
    pipe::parse_frame(&raw, 0)
}

async fn read_full<S>(stream: &mut S, buf: &mut [u8]) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    match timeout(IDLE, stream.read_exact(buf)).await {
        Err(_) => Err("等中继回帧超时".into()),
        Ok(Err(error)) => Err(format!("读帧失败：{error}").into()),
        Ok(Ok(_)) => Ok(()),
    }
}

async fn write_all<S>(stream: &mut S, bytes: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    match timeout(IDLE, stream.write_all(bytes)).await {
        Err(_) => Err("写帧超时：对端不收".into()),
        Ok(Err(error)) => Err(format!("写帧失败：{error}").into()),
        Ok(Ok(_)) => Ok(()),
    }
}

#[cfg(test)]
mod tests;

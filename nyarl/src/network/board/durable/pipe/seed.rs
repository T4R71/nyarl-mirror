//! NYB4 种子侧：卡片表与「服务一条已配对的管道连接」（设计 §2.1/§2.2/§6）。
//!
//! 中继做完 HELLO 配对、把两端字节对接好之后，种子只剩两件事：让对端证明它持有 puller
//! 私钥（PROOF_REQ -> PROOF），然后按请求发清单段与数据片。不碰中继、不碰拉取侧、不依赖
//! terminal.rs。符号此刻还没有调用方，整文件放行 dead_code；接完线的那一步应当删掉下面这行。
use super::super::{cipher::verify_ed, enc, now, Result};
use super::{
    abort, abort_parse, ack_parse, advances, chunk_count, chunk_for, chunk_offset, cid_hex,
    done_parse, fingerprint, id32, id_hex, pong, proof_body, proof_parse, proof_req, reject,
    seal_chunk, Card, Frame, Manifest, ABORT, ACK, DATA, DONE, HEADER, K_CARD, MANIFEST, MAX_ABORT,
    MODE_PIPE, PING, PONG, PROGRESS_TIMEOUT, PROOF,
};
use crate::basename::sanitize_download_basename;
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    io::{ErrorKind, Read as _, Seek as _, SeekFrom},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::mpsc::UnboundedSender,
    time::timeout,
};

/// ABORT 码。设计 §5 只给了名字、没给数值：种子侧用到的取值在这里定下，拉取侧照同一张表读。
pub(super) const ABORT_SOURCE_CHANGED: u8 = 1;
pub(super) const ABORT_SOURCE_UNAVAILABLE: u8 = 2;
pub(super) const ABORT_OUT_OF_RANGE: u8 = 3;
pub(super) const ABORT_EXPIRED: u8 = 4;
pub(super) const ABORT_IDLE: u8 = 5;
pub(super) const ABORT_FRAME: u8 = 6;
/// REJECT 码，沿用设计 §1.3 的取值：1=忙 2=无此 cid 3=源已变 4=权限 5=无种子。
pub(super) const REJECT_NO_CID: u8 = 2;
pub(super) const REJECT_PERMISSION: u8 = 4;

/// 给界面看的事件。本文件不依赖 terminal.rs，接线留在第 6 步。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(in crate::network::board::durable) enum Event {
    Progress { cid: String, sent_bytes: u64, total: u64 },
    Done { cid: String },
    Failed { cid: String, reason: String },
}

/// 一次传输的配对上下文，由中继在 PAIRED 时给出：`(room, cid, seed, puller)` 四元组唯一。
#[derive(Clone, Copy, Debug)]
pub(in crate::network::board::durable) struct Pairing {
    pub room: [u8; 32],
    pub cid: [u8; 32],
    pub seed: [u8; 32],
    pub puller: [u8; 32],
    pub transfer: u32,
}

/// 一张卡片背后的分发状态。`Arc` 让每条连接只克隆指针，不复制清单（最大 2 MiB）。
#[derive(Debug)]
pub(super) struct Entry {
    path: PathBuf,
    size: u64,
    chunk: u32,
    seed: [u8; 32],
    key: [u8; 32],
    manifest: Manifest,
    expires: u64,
}

/// 种子侧卡片表：cid -> 分发状态。进程重启即失效；卡片本身靠 Post 队列活着。
#[derive(Clone)]
pub(in crate::network::board::durable) struct Cards {
    seed: [u8; 32],
    inner: Arc<Mutex<BTreeMap<[u8; 32], Arc<Entry>>>>,
}

impl Cards {
    pub(in crate::network::board::durable) fn new(seed: [u8; 32]) -> Self {
        Self { seed, inner: Arc::new(Mutex::new(BTreeMap::new())) }
    }

    /// 建卡片：算出 cid 与清单并登记，返回要 Post 出去的那张卡片。清单流式算，不整份读文件。
    pub(in crate::network::board::durable) fn offer(&self, path: &Path, file_key: &[u8; 32], expires: u64) -> Result<Card> {
        let name = path.file_name().and_then(|name| name.to_str()).ok_or("路径没有可用的文件名")?;
        let name = sanitize_download_basename(name)?;
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() {
            return Err("只能发普通文件".into());
        }
        let size = meta.len();
        let chunk = chunk_for(size);
        let chunks = chunk_count(size, chunk)?;
        let hashes = scan_hashes(path, size, chunk, chunks)?;
        let cid = id32(&cid_hex(&name, size, chunk, chunks, &hashes))?;
        let created = now();
        if expires < created {
            return Err("卡片过期时间不能早于当前时间".into());
        }
        let card = Card {
            v: 1,
            k: K_CARD.to_string(),
            cid: id_hex(&cid),
            root: id_hex(&cid),
            name,
            size,
            chunk,
            chunks,
            key: id_hex(file_key),
            seed: id_hex(&self.seed),
            seeds: Vec::new(),
            mode: MODE_PIPE,
            created,
            expires,
        };
        card.json()?;
        let manifest = Manifest { cid, size, chunk, chunks, hashes };
        let entry = Entry { path: path.to_path_buf(), size, chunk, seed: self.seed, key: *file_key, manifest, expires };
        self.inner.lock().insert(cid, Arc::new(entry));
        Ok(card)
    }

    /// 撤卡片：之后的连接一律 REJECT(no_cid)。返回是否真撤掉了一张。
    pub(in crate::network::board::durable) fn withdraw(&self, cid: &str) -> Result<bool> {
        Ok(self.inner.lock().remove(&id32(cid)?).is_some())
    }

    fn lookup(&self, cid: &[u8; 32]) -> Option<Arc<Entry>> {
        self.inner.lock().get(cid).cloned()
    }
}

/// 清单扫描缓冲：固定 4 MiB，不随文件大小增长（最大一片 1 MiB，装得下）。
const SCAN_BUF: usize = 4 * 1024 * 1024;

/// 第 index 片的明文长度：除最后一片外都等于 chunk。
fn chunk_len(size: u64, chunk: u32, index: u32) -> usize {
    size.saturating_sub(chunk_offset(index, chunk)).min(u64::from(chunk)) as usize
}

/// 流式算清单：任何时刻只在一个固定缓冲里持有一片明文。
fn scan_hashes(path: &Path, size: u64, chunk: u32, chunks: u32) -> Result<Vec<[u8; 32]>> {
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; SCAN_BUF];
    let mut hashes = Vec::with_capacity(chunks as usize);
    for index in 0..chunks {
        let want = chunk_len(size, chunk, index);
        let body = buf.get_mut(..want).ok_or("片长度超过扫描缓冲")?;
        file.read_exact(body).map_err(|error| format!("读源文件第 {index} 片失败：{error}"))?;
        hashes.push(fingerprint(body));
    }
    Ok(hashes)
}

/// 服务一条已配对的管道连接。`Ok` 覆盖「被拒 / 已撤 / 过期 / 空闲超时 / 对端断开」这些
/// 正常收场，`Err` 只留给写不出去这类种子侧故障；调用方两种都只需关连接。
pub(in crate::network::board::durable) async fn serve<S>(
    mut stream: S,
    cards: &Cards,
    pairing: Pairing,
    idle: Duration,
    events: Option<&UnboundedSender<Event>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(entry) = cards.lookup(&pairing.cid) else {
        return refuse(&mut stream, &pairing, events, true, REJECT_NO_CID, "卡片已撤销或不存在").await;
    };
    if entry.seed != pairing.seed {
        return refuse(&mut stream, &pairing, events, true, REJECT_PERMISSION, "这张卡片不是本成员报的")
            .await;
    }
    if entry.expires < now() {
        return refuse(&mut stream, &pairing, events, false, ABORT_EXPIRED, "卡片已过期").await;
    }
    let file = match std::fs::File::open(&entry.path) {
        Ok(file) => file,
        Err(error) => {
            // 卡片背后已经没有源文件：撤掉它，别让 /cards 一直留一张永远拉不到的卡。
            let _ = cards.withdraw(&id_hex(&pairing.cid));
            let reason = format!("打不开源文件：{error}");
            return refuse(&mut stream, &pairing, events, false, ABORT_SOURCE_UNAVAILABLE, &reason)
                .await;
        }
    };
    let buf = vec![0u8; entry.chunk as usize];
    let mut pipe = Pipe {
        stream, pairing, entry, file, buf, idle,
        life: PROGRESS_TIMEOUT, moved: Instant::now(), cards, events, sent: 0,
    };
    pipe.run().await
}

/// 还没进数据面就要拒：发一帧 REJECT / ABORT 再关，并报一次 Failed。
async fn refuse<S>(
    stream: &mut S,
    pairing: &Pairing,
    events: Option<&UnboundedSender<Event>>,
    use_reject: bool,
    code: u8,
    reason: &str,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let bytes = if use_reject {
        reject(pairing.transfer, code)?
    } else {
        abort(pairing.transfer, code, &short(reason))?
    };
    // 对端已经断掉时写失败不算种子侧故障：这条管道本来就要关。
    let _ = stream.write_all(&bytes).await;
    if let Some(tx) = events {
        let _ = tx.send(Event::Failed { cid: id_hex(&pairing.cid), reason: reason.to_string() });
    }
    Ok(())
}

/// ABORT 文案受帧长限制：超长就截断，不让一帧因为文案发不出去。
fn short(reason: &str) -> String {
    reason.chars().take(96).collect()
}

/// 服务循环的继续 / 收场。收场时帧与事件都已经发过了。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Go,
    Stop,
}

/// 一条管道连接的服务状态：请求串行处理，不并发写同一条流。
struct Pipe<'a, S> {
    stream: S,
    pairing: Pairing,
    entry: Arc<Entry>,
    file: std::fs::File,
    buf: Vec<u8>,
    idle: Duration,
    /// 无进展死线（生产值 = [`PROGRESS_TIMEOUT`]，单测可以缩短）。
    life: Duration,
    /// 上次有进展（DATA / MANIFEST 请求、ACK）的时刻。PING 只探活、不续命。
    moved: Instant,
    cards: &'a Cards,
    events: Option<&'a UnboundedSender<Event>>,
    sent: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Pipe<'_, S> {
    /// 跑完一条管道：先验对端持有 puller 私钥，再循环应答请求。
    async fn run(&mut self) -> Result<()> {
        if self.prove().await? == Step::Stop {
            return Ok(());
        }
        loop {
            if self.step().await? == Step::Stop {
                return Ok(());
            }
        }
    }

    /// 单次读的时间上限：min(空闲超时, 距上次进展剩下的时间)。后者就是无进展看门狗：不论
    /// 对端发多少 PING/PONG，`moved` 不动，剩余时间一路减到 0 就收场。
    fn wait(&self) -> Duration {
        self.life.saturating_sub(self.moved.elapsed()).min(self.idle)
    }

    /// 读超时收场的原因：无进展死线先到就说清「只有 PING/PONG」。
    fn idle_reason(&self) -> &'static str {
        if self.moved.elapsed() >= self.life {
            "只有 PING/PONG，没有进展"
        } else {
            "空闲超时"
        }
    }

    /// 第二段 challenge：种子发 PROOF_REQ，拉取方必须用 puller 私钥签回（设计 §2.1）。
    async fn prove(&mut self) -> Result<Step> {
        let challenge = rand::random::<[u8; 32]>();
        self.write(&proof_req(self.pairing.transfer, &challenge)?).await?;
        let wait = self.wait();
        let frame = match read_frame(&mut self.stream, wait).await {
            Ok(Incoming::Frame(frame)) => frame,
            Ok(Incoming::Idle) => return self.stop_with(false, ABORT_IDLE, self.idle_reason()).await,
            Ok(Incoming::Closed) => {
                self.failed("对端在 PROOF 之前断开");
                return Ok(Step::Stop);
            }
            Err(error) => return self.stop_with(false, ABORT_FRAME, &error.to_string()).await,
        };
        if frame.kind != PROOF {
            return self.stop_with(true, REJECT_PERMISSION, "握手没有回 PROOF").await;
        }
        let sig = proof_parse(&frame)?;
        let body = proof_body(
            &challenge,
            &self.pairing.room,
            &self.pairing.cid,
            &self.pairing.seed,
            &self.pairing.puller,
        );
        if verify_ed(&id_hex(&self.pairing.puller), &body, &enc(sig)).is_err() {
            return self.stop_with(true, REJECT_PERMISSION, "对端证明不了拉取方私钥").await;
        }
        Ok(Step::Go)
    }

    /// 处理一个请求帧。顺序模型：按请求发，不并发写，也不记「已发到哪」。
    async fn step(&mut self) -> Result<Step> {
        let wait = self.wait();
        let frame = match read_frame(&mut self.stream, wait).await {
            Ok(Incoming::Frame(frame)) => frame,
            Ok(Incoming::Idle) => return self.stop_with(false, ABORT_IDLE, self.idle_reason()).await,
            Ok(Incoming::Closed) => {
                self.failed("对端断开");
                return Ok(Step::Stop);
            }
            Err(error) => return self.stop_with(false, ABORT_FRAME, &error.to_string()).await,
        };
        // 只有 DATA / MANIFEST 请求与 ACK 算进展；PING/PONG 只探活，不续命。
        if advances(frame.kind) {
            self.moved = Instant::now();
        }
        match frame.kind {
            DATA | MANIFEST => {
                let id = match request_id(&frame) {
                    Ok(id) => id,
                    Err(error) => return self.stop_with(false, ABORT_FRAME, &error.to_string()).await,
                };
                if frame.kind == DATA {
                    self.send_chunk(id).await
                } else {
                    self.send_manifest(id).await
                }
            }
            // 进度回执：只用来刷进展，种子按请求发片，不据此推进任何状态；载荷形状不对就收场。
            ACK => match ack_parse(&frame) {
                Ok(_) => Ok(Step::Go),
                Err(error) => self.stop_with(false, ABORT_FRAME, &error.to_string()).await,
            },
            PING => {
                self.write(&pong(self.pairing.transfer)?).await?;
                Ok(Step::Go)
            }
            PONG => Ok(Step::Go),
            DONE => {
                let (ok, code) = done_parse(&frame)?;
                if ok {
                    self.emit(Event::Done { cid: self.cid() });
                } else {
                    self.failed(&format!("拉取方以失败收场：码 {code}"));
                }
                Ok(Step::Stop)
            }
            ABORT => {
                let (code, msg) = abort_parse(&frame)?;
                self.failed(&format!("拉取方中止：{msg}（码 {code}）"));
                Ok(Step::Stop)
            }
            _ => self.stop_with(false, ABORT_FRAME, "请求帧类型不符").await,
        }
    }

    /// 按片号发一片：每次现读现验，所以「offer 之后文件被改」在发片前一定抓得到。
    async fn send_chunk(&mut self, index: u32) -> Result<Step> {
        let Some(want_hash) = self.entry.manifest.hashes.get(index as usize).copied() else {
            return self.stop_with(false, ABORT_OUT_OF_RANGE, "片号越界").await;
        };
        if index >= self.entry.manifest.chunks {
            return self.stop_with(false, ABORT_OUT_OF_RANGE, "片号越界").await;
        }
        let offset = chunk_offset(index, self.entry.chunk);
        let want = chunk_len(self.entry.size, self.entry.chunk, index);
        self.buf.resize(want, 0);
        if let Err(error) = self.read_at(offset, want) {
            let reason = format!("读源文件第 {index} 片失败：{error}");
            return self.drop_source(ABORT_SOURCE_UNAVAILABLE, &reason).await;
        }
        if fingerprint(&self.buf) != want_hash {
            return self.drop_source(ABORT_SOURCE_CHANGED, "源文件在 offer 之后被改动").await;
        }
        let payload = seal_chunk(&self.entry.key, self.entry.chunk, index, offset, &self.buf)?;
        let frame = Frame::new(DATA, self.pairing.transfer, payload).encode(self.entry.chunk)?;
        self.write(&frame).await?;
        self.sent += want as u64;
        self.emit(Event::Progress {
            cid: self.cid(),
            sent_bytes: self.sent,
            total: self.entry.size,
        });
        Ok(Step::Go)
    }

    /// 按段号发一段清单：段内最多 HASHES_PER_PART 个哈希，单独用片密钥封。
    async fn send_manifest(&mut self, part: u32) -> Result<Step> {
        if part >= self.entry.manifest.parts() {
            return self.stop_with(false, ABORT_OUT_OF_RANGE, "清单段号越界").await;
        }
        let payload = match self.entry.manifest.part_payload(&self.entry.key, part) {
            Ok(payload) => payload,
            Err(error) => return self.stop_with(false, ABORT_FRAME, &error.to_string()).await,
        };
        let frame = Frame::new(MANIFEST, self.pairing.transfer, payload).encode(self.entry.chunk)?;
        self.write(&frame).await?;
        Ok(Step::Go)
    }

    /// 在同一个复用缓冲里读一片，避免每片新分配。
    fn read_at(&mut self, offset: u64, want: usize) -> std::io::Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut self.buf[..want])
    }

    /// 主动收场：发一帧就结束，并报一次 Failed。
    async fn stop_with(&mut self, use_reject: bool, code: u8, reason: &str) -> Result<Step> {
        refuse(&mut self.stream, &self.pairing, self.events, use_reject, code, reason).await?;
        Ok(Step::Stop)
    }

    /// 源文件再也发不了（被读不到 / 被改过）：先撤卡片再用 ABORT 收场。不撤的话 `/cards` 会
    /// 一直留着一张永远拉不到的卡，别人还会反复请求它。
    async fn drop_source(&mut self, code: u8, reason: &str) -> Result<Step> {
        if let Err(error) = self.cards.withdraw(&self.cid()) {
            self.failed(&format!("撤卡片失败：{error}"));
        }
        self.stop_with(false, code, reason).await
    }

    fn cid(&self) -> String {
        id_hex(&self.pairing.cid)
    }

    fn emit(&self, event: Event) {
        if let Some(tx) = self.events {
            let _ = tx.send(event);
        }
    }

    fn failed(&self, reason: &str) {
        self.emit(Event::Failed { cid: self.cid(), reason: reason.to_string() });
    }

    /// 写一整帧并 flush：对端不收就按空闲超时收场，不让种子挂在写里。
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        match timeout(self.idle, self.stream.write_all(bytes)).await {
            Err(_) => return Err("写帧超时：对端不收".into()),
            Ok(Err(error)) => return Err(format!("写帧失败：{error}").into()),
            Ok(Ok(_)) => {}
        }
        self.stream.flush().await.map_err(|error| format!("写帧刷新失败：{error}"))?;
        Ok(())
    }
}

/// 读到的结果：一帧、空闲超时、对端断开。
enum Incoming {
    Frame(Frame),
    Idle,
    Closed,
}

/// MANIFEST / DATA 请求只有 4 字节载荷：段号或片号（设计 §2.2 的段号/片号前缀）。
fn request_id(frame: &Frame) -> Result<u32> {
    let bytes = frame.payload.get(..4).ok_or("请求帧载荷不足 4 字节")?;
    Ok(u32::from_be_bytes(bytes.try_into().map_err(|_| "请求帧载荷长度不符")?))
}

/// 种子侧能收到的帧的定长前缀：PROOF 64 字节；ABORT 的文案变长，单独续读。
fn request_len(kind: u8) -> Result<usize> {
    Ok(match kind {
        // 请求与响应同形：MANIFEST = [段号][段总数=0][长度=0]，DATA = [片号][偏移=0][长度=0]。
        // 中继按同一张 shape 表切帧，请求少了这几个零字节就会两边互等到空闲超时。
        MANIFEST => 12,
        DATA => 16,
        ACK => 4,
        DONE => 2,
        PING | PONG => 0,
        PROOF => 64,
        ABORT => 3,
        _ => return Err(format!("种子侧不该收到 0x{kind:02x} 帧").into()),
    })
}

/// 读满 `buf`。`Ok(false)` 是空闲超时（对端暂时没动静），`Err` 是断了或读坏。
async fn read_full<S>(stream: &mut S, buf: &mut [u8], idle: Duration) -> Result<bool>
where
    S: AsyncRead + Unpin,
{
    match timeout(idle, stream.read_exact(buf)).await {
        Err(_) => Ok(false),
        Ok(Err(error)) => Err(format!("读帧失败：{error}").into()),
        Ok(Ok(_)) => Ok(true),
    }
}

/// 读一整帧：先 5 字节头，再按类型读定长载荷；ABORT 续读文案。
async fn read_frame<S>(stream: &mut S, idle: Duration) -> Result<Incoming>
where
    S: AsyncRead + Unpin,
{
    let mut head = [0u8; HEADER];
    match timeout(idle, stream.read_exact(&mut head)).await {
        Err(_) => return Ok(Incoming::Idle),
        Ok(Err(error)) if error.kind() == ErrorKind::UnexpectedEof => return Ok(Incoming::Closed),
        Ok(Err(error)) => return Err(format!("读帧头失败：{error}").into()),
        Ok(Ok(_)) => {}
    }
    let kind = head[0];
    let transfer = u32::from_be_bytes(head[1..HEADER].try_into()?);
    let mut payload = vec![0u8; request_len(kind)?];
    if !read_full(stream, &mut payload, idle).await? {
        return Ok(Incoming::Idle);
    }
    if kind == ABORT {
        let len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
        if len > MAX_ABORT {
            return Err(format!("ABORT 文案超过 {MAX_ABORT} 字节上限：{len}").into());
        }
        let mut msg = vec![0u8; len];
        if !read_full(stream, &mut msg, idle).await? {
            return Ok(Incoming::Idle);
        }
        payload.extend_from_slice(&msg);
    }
    Ok(Incoming::Frame(Frame::new(kind, transfer, payload)))
}

#[cfg(test)]
mod tests {
    use super::super::{
        done, expected_parts, manifest_root, open_chunk, open_manifest_part, proof, proof_req_parse,
        reject_parse, ManifestBuilder, CHUNK_1M, CHUNK_64K, HASHES_PER_PART, PROOF_REQ, REJECT,
    };
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};
    use std::io::Write as _;
    use tokio::{sync::mpsc, task::JoinHandle};

    const FLOW: Duration = Duration::from_secs(10);

    /// 造一个确定内容的临时文件：字节 i = (i * 31 + 7) % 251。
    fn sample(dir: &Path, name: &str, size: usize) -> PathBuf {
        let path = dir.join(name);
        let bytes: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        path
    }

    fn seed_id() -> [u8; 32] {
        SigningKey::from_bytes(&[3u8; 32]).verifying_key().to_bytes()
    }

    fn puller_key() -> SigningKey {
        SigningKey::from_bytes(&[5u8; 32])
    }

    /// 按设计 §2.4 手工重算清单：整份读进内存的做法只出现在测试里。
    fn manual_hashes(path: &Path, chunk: u32) -> Vec<[u8; 32]> {
        let data = std::fs::read(path).unwrap();
        let step = chunk as usize;
        let mut hashes = Vec::new();
        let mut at = 0;
        while at < data.len() {
            let end = (at + step).min(data.len());
            hashes.push(fingerprint(&data[at..end]));
            at = end;
        }
        hashes
    }

    /// 拉取方一侧：读种子发来的帧，按需回 PROOF 与请求。
    struct Far {
        io: tokio::io::DuplexStream,
        transfer: u32,
        chunk: u32,
        room: [u8; 32],
        cid: [u8; 32],
        seed: [u8; 32],
        puller: [u8; 32],
        key: SigningKey,
    }

    impl Far {
        /// 读一整帧：MANIFEST / DATA 的密文长度、ABORT 的文案长度都在载荷头里。
        async fn frame(&mut self) -> Frame {
            let mut head = [0u8; HEADER];
            self.io.read_exact(&mut head).await.expect("种子应发来帧头");
            let kind = head[0];
            let transfer = u32::from_be_bytes(head[1..HEADER].try_into().unwrap());
            let fixed = match kind {
                PROOF_REQ => 32,
                MANIFEST => 12,
                DATA => 16,
                REJECT => 1,
                ABORT => 3,
                DONE => 2,
                PONG => 0,
                other => panic!("意外帧类型 0x{other:02x}"),
            };
            let mut payload = vec![0u8; fixed];
            self.io.read_exact(&mut payload).await.expect("种子应发来整帧");
            let extra = match kind {
                MANIFEST => u32::from_be_bytes(payload[8..12].try_into().unwrap()) as usize,
                DATA => u32::from_be_bytes(payload[12..16].try_into().unwrap()) as usize,
                ABORT => u16::from_be_bytes(payload[1..3].try_into().unwrap()) as usize,
                _ => 0,
            };
            let mut rest = vec![0u8; extra];
            self.io.read_exact(&mut rest).await.expect("种子应发来帧尾");
            payload.extend_from_slice(&rest);
            Frame::new(kind, transfer, payload)
        }

        async fn send(&mut self, bytes: Vec<u8>) {
            self.io.write_all(&bytes).await.unwrap();
            self.io.flush().await.unwrap();
        }

        /// PROOF 段：收 PROOF_REQ，用自己的私钥签回 PROOF。
        async fn prove(&mut self) {
            let frame = self.frame().await;
            let challenge = proof_req_parse(&frame).unwrap();
            let body = proof_body(&challenge, &self.room, &self.cid, &self.seed, &self.puller);
            self.send(proof(self.transfer, &self.key.sign(&body).to_bytes()).unwrap()).await;
        }

        /// 请求帧：MANIFEST 带段号、DATA 带片号，都是 4 字节载荷。
        async fn request(&mut self, kind: u8, id: u32) {
            let mut payload = id.to_be_bytes().to_vec();
            match kind {
                DATA => {
                    payload.extend_from_slice(&0u64.to_be_bytes());
                    payload.extend_from_slice(&0u32.to_be_bytes());
                }
                MANIFEST => {
                    payload.extend_from_slice(&0u32.to_be_bytes());
                    payload.extend_from_slice(&0u32.to_be_bytes());
                }
                _ => {}
            }
            let frame = Frame::new(kind, self.transfer, payload);
            self.send(frame.encode(self.chunk).unwrap()).await;
        }
    }

    struct Case {
        /// 只为活着：临时目录一掉，case 里的路径全失效。
        _dir: tempfile::TempDir,
        cards: Cards,
        pairing: Pairing,
        far: Far,
        handle: JoinHandle<Result<()>>,
        path: PathBuf,
        chunk: u32,
        key: [u8; 32],
    }

    /// 起一条管道：种子跑在独立任务里，`Far` 拿拉取方一端。
    fn spawn(
        cards: Cards,
        pairing: Pairing,
        chunk: u32,
        idle: Duration,
        events: Option<UnboundedSender<Event>>,
    ) -> (Far, JoinHandle<Result<()>>) {
        let (far_io, seed_io) = tokio::io::duplex(4 * 1024 * 1024);
        let task_cards = cards.clone();
        let handle =
            tokio::spawn(async move { serve(seed_io, &task_cards, pairing, idle, events.as_ref()).await });
        let far = Far {
            io: far_io,
            transfer: pairing.transfer,
            chunk,
            room: pairing.room,
            cid: pairing.cid,
            seed: pairing.seed,
            puller: pairing.puller,
            key: puller_key(),
        };
        (far, handle)
    }

    /// 常规用例：报一张卡片并起一条管道。
    fn start(size: usize, idle: Duration, events: Option<UnboundedSender<Event>>) -> Case {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path(), "源文件.bin", size);
        let cards = Cards::new(seed_id());
        let key = [9u8; 32];
        let card = cards.offer(&path, &key, now() + 600).unwrap();
        let pairing = Pairing {
            room: [1u8; 32],
            cid: id32(&card.cid).unwrap(),
            seed: seed_id(),
            puller: puller_key().verifying_key().to_bytes(),
            transfer: 7,
        };
        let (far, handle) = spawn(cards.clone(), pairing, card.chunk, idle, events);
        Case { _dir: dir, cards, pairing, far, handle, path, chunk: card.chunk, key }
    }

    #[test]
    fn offer_card_matches_manual_root() {
        let dir = tempfile::tempdir().unwrap();
        let size = 1_200_000usize;
        let path = sample(dir.path(), "报告.bin", size);
        let cards = Cards::new(seed_id());
        let key = [9u8; 32];
        let card = cards.offer(&path, &key, now() + 600).unwrap();
        let chunk = chunk_for(size as u64);
        let chunks = chunk_count(size as u64, chunk).unwrap();
        assert!(chunks > 16, "1 MiB+ 的文件应当切出足够多片：{chunks}");
        assert_eq!((card.chunk, card.chunks), (chunk, chunks));
        let hashes = manual_hashes(&path, card.chunk);
        assert_eq!(hashes.len(), chunks as usize);
        assert_eq!(card.cid, id_hex(&manifest_root("报告.bin", size as u64, chunk, chunks, &hashes)));
        assert_eq!(card.root, card.cid);
        assert_eq!(card.seed, id_hex(&seed_id()));
        assert_eq!(card.key, id_hex(&key));
        assert_eq!(card.size, size as u64);
        assert_eq!((card.v, card.k.as_str(), card.mode), (1, K_CARD, MODE_PIPE));
        assert!(card.seeds.is_empty());
        card.json().unwrap();
    }

    #[tokio::test]
    async fn serves_from_index_37_byte_exact() {
        let size = 4_300_000usize;
        let mut case = start(size, FLOW, None);
        let chunks = chunk_count(size as u64, case.chunk).unwrap();
        assert_eq!(case.chunk, CHUNK_64K);
        assert!(chunks >= 64, "要 >=64 片才能从 37 开始拉：{chunks}");
        let data = std::fs::read(&case.path).unwrap();
        let hashes = manual_hashes(&case.path, case.chunk);
        case.far.prove().await;
        for index in 37..chunks {
            case.far.request(DATA, index).await;
            let frame = case.far.frame().await;
            let got = open_chunk(&case.key, case.chunk, index, &frame).unwrap();
            let offset = chunk_offset(index, case.chunk) as usize;
            let end = (offset + case.chunk as usize).min(data.len());
            assert_eq!(got.body, data[offset..end], "第 {index} 片字节不符");
            assert_eq!(got.sha, hashes[index as usize], "第 {index} 片哈希与清单不符");
        }
        case.far.send(done(case.far.transfer, true, 0).unwrap()).await;
        assert!(case.handle.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn manifest_parts_rebuild_root() {
        let size = 4_300_000usize;
        let mut case = start(size, FLOW, None);
        let chunks = chunk_count(size as u64, case.chunk).unwrap();
        let parts = expected_parts(chunks);
        let mut builder = ManifestBuilder::new(case.pairing.cid, size as u64, case.chunk, chunks).unwrap();
        case.far.prove().await;
        for part in 0..parts {
            case.far.request(MANIFEST, part).await;
            let frame = case.far.frame().await;
            builder.accept(open_manifest_part(&case.key, case.chunk, &frame).unwrap()).unwrap();
        }
        let manifest = builder.finish("源文件.bin").unwrap();
        assert_eq!(manifest.cid, case.pairing.cid);
        assert_eq!(manifest.hashes, manual_hashes(&case.path, case.chunk));
        case.far.send(done(case.far.transfer, true, 0).unwrap()).await;
        assert!(case.handle.await.unwrap().is_ok());
    }

    /// 两段清单 + 源文件比清单短：段能解开，片读不到就是 ABORT(source_unavailable)。
    #[tokio::test]
    async fn two_part_manifest_and_short_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path(), "短源.bin", 200_000);
        let chunk = CHUNK_1M;
        let chunks = HASHES_PER_PART as u32 + 5;
        let size = u64::from(chunks) * u64::from(chunk);
        let hashes: Vec<[u8; 32]> =
            (0..chunks).map(|index| fingerprint(&index.to_be_bytes())).collect();
        let cid = id32(&cid_hex("短源.bin", size, chunk, chunks, &hashes)).unwrap();
        let cards = Cards::new(seed_id());
        let manifest = Manifest { cid, size, chunk, chunks, hashes: hashes.clone() };
        let entry = Entry {
            path: path.clone(),
            size,
            chunk,
            seed: seed_id(),
            key: [9u8; 32],
            manifest,
            expires: now() + 600,
        };
        cards.inner.lock().insert(cid, Arc::new(entry));
        let pairing = Pairing {
            room: [1u8; 32],
            cid,
            seed: seed_id(),
            puller: puller_key().verifying_key().to_bytes(),
            transfer: 7,
        };
        let (mut far, handle) = spawn(cards, pairing, chunk, FLOW, None);
        far.prove().await;
        far.request(MANIFEST, 0).await;
        let first = open_manifest_part(&[9u8; 32], chunk, &far.frame().await).unwrap();
        assert_eq!((first.part, first.parts), (0, 2));
        assert_eq!(first.hashes.as_slice(), &hashes[..HASHES_PER_PART]);
        far.request(MANIFEST, 1).await;
        let second = open_manifest_part(&[9u8; 32], chunk, &far.frame().await).unwrap();
        assert_eq!(second.hashes.as_slice(), &hashes[HASHES_PER_PART..]);
        far.request(DATA, 0).await;
        let (code, _msg) = abort_parse(&far.frame().await).unwrap();
        assert_eq!(code, ABORT_SOURCE_UNAVAILABLE);
        assert!(handle.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn changed_source_aborts_source_changed() {
        let mut case = start(200_000, FLOW, None);
        case.far.prove().await;
        let mut file = std::fs::OpenOptions::new().write(true).open(&case.path).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&[0xEE]).unwrap();
        file.flush().unwrap();
        drop(file);
        case.far.request(DATA, 0).await;
        let (code, msg) = abort_parse(&case.far.frame().await).unwrap();
        assert_eq!(code, ABORT_SOURCE_CHANGED);
        assert!(msg.contains("改动"), "{msg}");
        // M5：卡片已经撤掉，再撤一次就没东西可撤了（之后的请求一律 REJECT(no_cid)）。
        assert!(!case.cards.withdraw(&id_hex(&case.pairing.cid)).unwrap());
        assert!(case.handle.await.unwrap().is_ok());
    }

    /// H4：完成 PROOF 之后只发 PONG：不续命，进展死线一到就发 ABORT_IDLE 收场（返回 Ok）。
    #[tokio::test]
    async fn pong_does_not_extend_seed_life() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path(), "源文件.bin", 200_000);
        let cards = Cards::new(seed_id());
        let card = cards.offer(&path, &[9u8; 32], now() + 600).unwrap();
        let pairing = Pairing {
            room: [1u8; 32], cid: id32(&card.cid).unwrap(), seed: seed_id(),
            puller: puller_key().verifying_key().to_bytes(), transfer: 7,
        };
        let entry = cards.lookup(&pairing.cid).unwrap();
        let file = std::fs::File::open(&entry.path).unwrap();
        let (far_io, seed_io) = tokio::io::duplex(64 * 1024);
        let mut pipe = Pipe {
            stream: seed_io, pairing, entry, file, buf: vec![0u8; 1024],
            idle: Duration::from_secs(30), life: Duration::from_millis(120),
            moved: Instant::now(), cards: &cards, events: None, sent: 0,
        };
        let mut far = Far {
            io: far_io, transfer: 7, chunk: card.chunk, room: [1u8; 32],
            cid: id32(&card.cid).unwrap(), seed: seed_id(),
            puller: puller_key().verifying_key().to_bytes(), key: puller_key(),
        };
        // 同一个 task 里并排跑（Pipe 持着 &cards，不送 spawn）。
        let served = async move { pipe.run().await };
        let driven = async move {
            far.prove().await;
            // 之后只发 PONG：PING/PONG 不刷进展，所以死线一到种子侧就收场。
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let frame = Frame::new(PONG, 7, Vec::new()).encode(card.chunk).unwrap();
                far.send(frame).await;
                assert!(tokio::time::Instant::now() < deadline, "只发 PONG 的连接必须被种子侧关掉");
                match tokio::time::timeout(Duration::from_millis(30), far.frame()).await {
                    Ok(frame) => {
                        let (code, _msg) = abort_parse(&frame).unwrap();
                        assert_eq!(code, ABORT_IDLE);
                        return;
                    }
                    Err(_) => continue,
                }
            }
        };
        let (outcome, ()) = tokio::join!(served, driven);
        assert!(outcome.is_ok(), "无进展收场不算错误");
    }

    #[tokio::test]
    async fn wrong_proof_key_is_rejected() {
        let mut case = start(200_000, FLOW, None);
        let frame = case.far.frame().await;
        let challenge = proof_req_parse(&frame).unwrap();
        let other = SigningKey::from_bytes(&[42u8; 32]);
        let body = proof_body(&challenge, &case.far.room, &case.far.cid, &case.far.seed, &case.far.puller);
        case.far.send(proof(case.far.transfer, &other.sign(&body).to_bytes()).unwrap()).await;
        let code = reject_parse(&case.far.frame().await).unwrap();
        assert_eq!(code, REJECT_PERMISSION);
        assert!(case.handle.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn out_of_range_requests_abort() {
        let mut case = start(200_000, FLOW, None);
        let chunks = chunk_count(200_000, case.chunk).unwrap();
        case.far.prove().await;
        case.far.request(DATA, chunks).await;
        let (code, _msg) = abort_parse(&case.far.frame().await).unwrap();
        assert_eq!(code, ABORT_OUT_OF_RANGE);
        assert!(case.handle.await.unwrap().is_ok());
        let mut case = start(200_000, FLOW, None);
        let parts = expected_parts(chunk_count(200_000, case.chunk).unwrap());
        case.far.prove().await;
        case.far.request(MANIFEST, parts).await;
        let (code, _msg) = abort_parse(&case.far.frame().await).unwrap();
        assert_eq!(code, ABORT_OUT_OF_RANGE);
        assert!(case.handle.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn withdrawn_card_is_rejected() {
        let mut case = start(200_000, FLOW, None);
        assert!(case.cards.withdraw(&id_hex(&case.pairing.cid)).unwrap());
        let code = reject_parse(&case.far.frame().await).unwrap();
        assert_eq!(code, REJECT_NO_CID);
        assert!(!case.cards.withdraw(&id_hex(&case.pairing.cid)).unwrap());
        assert!(case.handle.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn progress_and_done_events() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut case = start(200_000, FLOW, Some(tx));
        case.far.prove().await;
        for index in 0..3 {
            case.far.request(DATA, index).await;
            case.far.frame().await;
        }
        case.far.send(done(case.far.transfer, true, 0).unwrap()).await;
        assert!(case.handle.await.unwrap().is_ok());
        let mut sent = 0u64;
        let mut done_seen = false;
        while let Some(event) = rx.recv().await {
            match event {
                Event::Progress { cid, sent_bytes, total } => {
                    assert_eq!(cid, id_hex(&case.pairing.cid));
                    assert_eq!(total, 200_000);
                    assert!(sent_bytes > sent);
                    sent = sent_bytes;
                }
                Event::Done { cid } => {
                    assert_eq!(cid, id_hex(&case.pairing.cid));
                    done_seen = true;
                }
                Event::Failed { reason, .. } => panic!("不该失败：{reason}"),
            }
        }
        assert_eq!(sent, 3 * u64::from(case.chunk));
        assert!(done_seen);
    }

    #[tokio::test]
    async fn idle_pipe_aborts() {
        let mut case = start(200_000, Duration::from_millis(80), None);
        case.far.prove().await;
        let (code, _msg) = abort_parse(&case.far.frame().await).unwrap();
        assert_eq!(code, ABORT_IDLE);
        assert!(case.handle.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn card_of_another_seed_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path(), "源文件.bin", 200_000);
        let cards = Cards::new(seed_id());
        let card = cards.offer(&path, &[9u8; 32], now() + 600).unwrap();
        let pairing = Pairing {
            room: [1u8; 32],
            cid: id32(&card.cid).unwrap(),
            seed: [77u8; 32],
            puller: puller_key().verifying_key().to_bytes(),
            transfer: 7,
        };
        let (mut far, handle) = spawn(cards, pairing, card.chunk, FLOW, None);
        let code = reject_parse(&far.frame().await).unwrap();
        assert_eq!(code, REJECT_PERMISSION);
        assert!(handle.await.unwrap().is_ok());
        drop(dir);
    }
}

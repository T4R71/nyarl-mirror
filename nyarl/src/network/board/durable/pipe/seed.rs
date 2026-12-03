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
    Progress {
        cid: String,
        sent_bytes: u64,
        total: u64,
    },
    Done {
        cid: String,
    },
    Failed {
        cid: String,
        reason: String,
    },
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
        Self {
            seed,
            inner: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// 建卡片：算出 cid 与清单并登记，返回要 Post 出去的那张卡片。清单流式算，不整份读文件。
    pub(in crate::network::board::durable) fn offer(
        &self,
        path: &Path,
        file_key: &[u8; 32],
        expires: u64,
    ) -> Result<Card> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("路径没有可用的文件名")?;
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
        let manifest = Manifest {
            cid,
            size,
            chunk,
            chunks,
            hashes,
        };
        let entry = Entry {
            path: path.to_path_buf(),
            size,
            chunk,
            seed: self.seed,
            key: *file_key,
            manifest,
            expires,
        };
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
    size.saturating_sub(chunk_offset(index, chunk))
        .min(u64::from(chunk)) as usize
}

/// 流式算清单：任何时刻只在一个固定缓冲里持有一片明文。
fn scan_hashes(path: &Path, size: u64, chunk: u32, chunks: u32) -> Result<Vec<[u8; 32]>> {
    let mut file = std::fs::File::open(path)?;
    let mut buf = vec![0u8; SCAN_BUF];
    let mut hashes = Vec::with_capacity(chunks as usize);
    for index in 0..chunks {
        let want = chunk_len(size, chunk, index);
        let body = buf.get_mut(..want).ok_or("片长度超过扫描缓冲")?;
        file.read_exact(body)
            .map_err(|error| format!("读源文件第 {index} 片失败：{error}"))?;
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
        return refuse(
            &mut stream,
            &pairing,
            events,
            true,
            REJECT_NO_CID,
            "卡片已撤销或不存在",
        )
        .await;
    };
    if entry.seed != pairing.seed {
        return refuse(
            &mut stream,
            &pairing,
            events,
            true,
            REJECT_PERMISSION,
            "这张卡片不是本成员报的",
        )
        .await;
    }
    if entry.expires < now() {
        return refuse(
            &mut stream,
            &pairing,
            events,
            false,
            ABORT_EXPIRED,
            "卡片已过期",
        )
        .await;
    }
    let file = match std::fs::File::open(&entry.path) {
        Ok(file) => file,
        Err(error) => {
            // 卡片背后已经没有源文件：撤掉它，别让 /cards 一直留一张永远拉不到的卡。
            let _ = cards.withdraw(&id_hex(&pairing.cid));
            let reason = format!("打不开源文件：{error}");
            return refuse(
                &mut stream,
                &pairing,
                events,
                false,
                ABORT_SOURCE_UNAVAILABLE,
                &reason,
            )
            .await;
        }
    };
    let buf = vec![0u8; entry.chunk as usize];
    let mut pipe = Pipe {
        stream,
        pairing,
        entry,
        file,
        buf,
        idle,
        life: PROGRESS_TIMEOUT,
        moved: Instant::now(),
        cards,
        events,
        sent: 0,
        acked: 0,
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
        let _ = tx.send(Event::Failed {
            cid: id_hex(&pairing.cid),
            reason: reason.to_string(),
        });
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
    /// 已确认到的片数上界（ACK 水位，只增不减）。种子按请求发片，没有发送队列可以推进，
    /// 水位只用来卡「不可能的 ACK」与观测（N17）。
    acked: u32,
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
        self.life
            .saturating_sub(self.moved.elapsed())
            .min(self.idle)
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
        self.write(&proof_req(self.pairing.transfer, &challenge)?)
            .await?;
        let wait = self.wait();
        let frame = match read_frame(&mut self.stream, wait).await {
            Ok(Incoming::Frame(frame)) => frame,
            Ok(Incoming::Idle) => {
                return self.stop_with(false, ABORT_IDLE, self.idle_reason()).await
            }
            Ok(Incoming::Closed) => {
                self.failed("对端在 PROOF 之前断开");
                return Ok(Step::Stop);
            }
            Err(error) => return self.stop_with(false, ABORT_FRAME, &error.to_string()).await,
        };
        if frame.kind != PROOF {
            return self
                .stop_with(true, REJECT_PERMISSION, "握手没有回 PROOF")
                .await;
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
            return self
                .stop_with(true, REJECT_PERMISSION, "对端证明不了拉取方私钥")
                .await;
        }
        Ok(Step::Go)
    }

    /// 处理一个请求帧。顺序模型：按请求发，不并发写，也不记「已发到哪」；只有 ACK 留下一个
    /// 只增不减的已确认水位（N17）。
    async fn step(&mut self) -> Result<Step> {
        let wait = self.wait();
        let frame = match read_frame(&mut self.stream, wait).await {
            Ok(Incoming::Frame(frame)) => frame,
            Ok(Incoming::Idle) => {
                return self.stop_with(false, ABORT_IDLE, self.idle_reason()).await
            }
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
                    Err(error) => {
                        return self.stop_with(false, ABORT_FRAME, &error.to_string()).await
                    }
                };
                if frame.kind == DATA {
                    self.send_chunk(id).await
                } else {
                    self.send_manifest(id).await
                }
            }
            // 进度回执：种子按请求发片，没有发送队列可推进，所以 ACK 只维护「已确认到第几片」
            // 的水位（min_acked，只增不减，N17）。越过片数是协议错 —— 这一侧没有东西能被确认
            // 到那里；载荷形状不对同样收场。
            ACK => match ack_parse(&frame) {
                Ok(next) if next > self.entry.manifest.chunks => {
                    let reason = format!("ACK 越过片数：{next} > {}", self.entry.manifest.chunks);
                    self.stop_with(false, ABORT_FRAME, &reason).await
                }
                Ok(next) => {
                    self.acked = self.acked.max(next);
                    Ok(Step::Go)
                }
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
            return self
                .drop_source(ABORT_SOURCE_CHANGED, "源文件在 offer 之后被改动")
                .await;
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
            return self
                .stop_with(false, ABORT_OUT_OF_RANGE, "清单段号越界")
                .await;
        }
        let payload = match self.entry.manifest.part_payload(&self.entry.key, part) {
            Ok(payload) => payload,
            Err(error) => return self.stop_with(false, ABORT_FRAME, &error.to_string()).await,
        };
        let frame =
            Frame::new(MANIFEST, self.pairing.transfer, payload).encode(self.entry.chunk)?;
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
        refuse(
            &mut self.stream,
            &self.pairing,
            self.events,
            use_reject,
            code,
            reason,
        )
        .await?;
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
        self.emit(Event::Failed {
            cid: self.cid(),
            reason: reason.to_string(),
        });
    }

    /// 写一整帧并 flush：对端不收就按空闲超时收场，不让种子挂在写里。
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        match timeout(self.idle, self.stream.write_all(bytes)).await {
            Err(_) => return Err("写帧超时：对端不收".into()),
            Ok(Err(error)) => return Err(format!("写帧失败：{error}").into()),
            Ok(Ok(_)) => {}
        }
        self.stream
            .flush()
            .await
            .map_err(|error| format!("写帧刷新失败：{error}"))?;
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
    Ok(u32::from_be_bytes(
        bytes.try_into().map_err(|_| "请求帧载荷长度不符")?,
    ))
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
mod tests;

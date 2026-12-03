//! NYB4 拉取侧：在一条（已由中继准入、或直连的）管道连接上把一个 cid 拉到本地
//! （设计 §2.1/§2.2/§2.4/§3、失败语义见 §5）。
//!
//! 一次尝试 = 一次 `Puller::run`：准入 -> PROOF -> 清单验收 -> 顺序收片写 .part -> ACK ->
//! 终检 -> 落盘。**退避重试不在本文件里做**：run() 只跑一次尝试并返回 [`Outcome`]，由调用方
//! （第 6 步的会话接线）按 1/2/4/8/15 s 的节奏决定要不要再来一次。这样「重试策略」与「一次传输
//! 的协议」互不纠缠，每条失败语义也都能单测。
//!
//! 符号此刻还没有调用方，整文件放行 dead_code；接完线的那一步应当删掉下面这行。
use super::super::{local, Result};
use super::seed::{
    ABORT_EXPIRED, ABORT_FRAME, ABORT_IDLE, ABORT_OUT_OF_RANGE, ABORT_SOURCE_CHANGED,
    ABORT_SOURCE_UNAVAILABLE, REJECT_NO_CID, REJECT_PERMISSION,
};
use super::{
    abort, abort_parse, ack, advances, done, done_parse, hello_body, hello_ok_parse, id32, id_hex,
    manifest_root, open_chunk, open_manifest_part, pong, proof, proof_body, proof_req_parse,
    reject_parse, Card, Frame, Hello, Manifest, ManifestBuilder, ABORT, ACK, DATA, DONE, HEADER,
    HELLO_OK, MANIFEST, MAX_ABORT, MAX_MANIFEST, PAIRED, PING, PONG, PROGRESS_TIMEOUT, PROOF_REQ,
    REJECT, ROLE_PULLER,
};
use super::{expected_parts, state};
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::mpsc::UnboundedSender,
    time::timeout,
};

/// 默认空闲超时：与种子侧的 LIMIT 同量级（board.rs 的 30 s）。
const DEFAULT_IDLE: Duration = Duration::from_secs(30);
/// 拉取方自己发 ABORT 时用的码：本机落盘出错，对端只需知道别再发了。
pub(super) const ABORT_PULLER_LOCAL: u8 = 8;
/// §5 的 removed（被移出房间）。种子侧码表到 6 为止（seed.rs 的 ABORT_*），中继那一步落地时
/// 必须用同一个数值；认不出来也只会落到 Failed，不会静默当作可以继续。
pub(super) const ABORT_REMOVED: u8 = 7;
/// REJECT 码，沿用设计 §1.3 的取值。
const REJECT_BUSY: u8 = 1;
const REJECT_SOURCE_CHANGED: u8 = 3;
const REJECT_NO_SEED: u8 = 5;
/// 每多少片回一个 ACK（设计 §2.3）。
const ACK_EVERY: u32 = 32;
/// 终检的读缓冲（设计 §2.4 第 ③ 步）。
const CHECK_BUF: usize = 64 * 1024;

/// 一次尝试的结局。只有 `Paused` 值得退避重来；`Failed` 与 `Removed` 是这一趟的终点。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(in crate::network::board::durable) enum Outcome {
    /// 已落盘。`path` 是实际落点（重名时不是卡片上的名字）。
    Done { path: PathBuf, size: u64 },
    /// 可以再来一次；`retry` 说明这次是不是「等一等就好」。
    Paused { reason: String, retry: bool },
    /// 已被移出房间。
    Removed,
    /// 这一趟不可恢复：协议错、终检不过、卡片被撤。
    Failed { reason: String },
}

/// 给界面看的事件，与 seed.rs 的 Event 同一风格；本文件不依赖 terminal.rs。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(in crate::network::board::durable) enum Event {
    Progress {
        cid: String,
        recv_bytes: u64,
        total: u64,
    },
    Done {
        cid: String,
        path: PathBuf,
    },
    Failed {
        cid: String,
        reason: String,
    },
}

/// 流水线的一步：继续，或者已经收场。
enum Flow {
    Go,
    Stop(Outcome),
}

/// 收一帧的结果：帧，或者「空闲 / 断开」折算出的结局（设计 §5）。
enum Reply {
    Frame(Frame),
    Outcome(Outcome),
}

/// 一条拉取尝试的全部输入。第 6 步接线时由会话侧填。
pub(in crate::network::board::durable) struct Puller {
    card: Card,
    room: [u8; 32],
    cid: [u8; 32],
    /// 卡片里的文件密钥。
    key: [u8; 32],
    seed: [u8; 32],
    /// 本机 ed25519 公钥（HELLO 的 who、PROOF 的 puller）。
    puller: [u8; 32],
    device: SigningKey,
    /// 落盘目录。
    target: PathBuf,
    /// 续传点根目录：`<root>/<room>.parts/`。
    root: PathBuf,
    /// 中继给的 challenge：Some 就先做 HELLO 准入，None 表示已配对（直连）。
    relay: Option<[u8; 32]>,
    idle: Duration,
    events: Option<UnboundedSender<Event>>,
}

impl Puller {
    /// 接线用的入口：续传点落在 `<local::root()>/<room>.parts/`（设计 §3.2）。
    pub(in crate::network::board::durable) fn new(
        card: Card,
        room: [u8; 32],
        device: SigningKey,
        target: PathBuf,
    ) -> Result<Self> {
        let puller = device.verifying_key().to_bytes();
        Ok(Self {
            cid: id32(&card.cid)?,
            key: id32(&card.key)?,
            seed: id32(&card.seed)?,
            room,
            puller,
            device,
            target,
            root: local::root()?,
            card,
            relay: None,
            idle: DEFAULT_IDLE,
            events: None,
        })
    }

    /// 续传根目录（单测用；也留给「把续传点放到别处」的将来）。接线目前只用 [`Self::new`]。
    #[cfg(test)]
    pub(in crate::network::board::durable) fn with_root(mut self, root: PathBuf) -> Self {
        self.root = root;
        self
    }

    /// 走中继：先发 HELLO，等 HELLO_OK（设计 §2.1 第一段）。
    pub(in crate::network::board::durable) fn through_relay(mut self, challenge: [u8; 32]) -> Self {
        self.relay = Some(challenge);
        self
    }

    /// 换一颗种子：同一个 cid 可能有多颗，调用方按退避顺序挑（设计 §5）。
    pub(in crate::network::board::durable) fn with_seed(mut self, seed: [u8; 32]) -> Self {
        self.seed = seed;
        self
    }

    /// 读超时 / 空闲超时。
    pub(in crate::network::board::durable) fn with_idle(mut self, idle: Duration) -> Self {
        self.idle = idle;
        self
    }

    /// 进度事件出口。
    pub(in crate::network::board::durable) fn with_events(
        mut self,
        events: UnboundedSender<Event>,
    ) -> Self {
        self.events = Some(events);
        self
    }

    /// 跑一次尝试，**不做退避循环**（见模块注释）。
    pub(in crate::network::board::durable) async fn run<S>(mut self, stream: S) -> Result<Outcome>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut pipe = Pipe {
            stream,
            transfer: 0,
            chunk: self.card.chunk,
            idle: self.idle,
            life: PROGRESS_TIMEOUT,
            moved: Instant::now(),
        };
        let outcome = self.drive(&mut pipe).await?;
        match &outcome {
            Outcome::Done { path, .. } => {
                let path = path.clone();
                self.emit(Event::Done {
                    cid: self.card.cid.clone(),
                    path,
                });
            }
            Outcome::Failed { reason } => {
                let reason = reason.clone();
                self.emit(Event::Failed {
                    cid: self.card.cid.clone(),
                    reason,
                });
            }
            _ => {}
        }
        Ok(outcome)
    }

    /// 一条流水线：准入 -> PROOF -> 清单 -> 收片 -> 终检。
    async fn drive<S>(&mut self, pipe: &mut Pipe<S>) -> Result<Outcome>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if let Some(challenge) = self.relay {
            match self.admit(pipe, &challenge).await? {
                Flow::Go => {}
                Flow::Stop(outcome) => return Ok(outcome),
            }
        }
        match self.prove(pipe).await? {
            Flow::Go => {}
            Flow::Stop(outcome) => return Ok(outcome),
        }
        // 续传点：盘上已有的进度优先，抽验不过就退。
        let room = id_hex(&self.room);
        let device = self.device.to_bytes();
        let mut store =
            state::Resumable::open(&self.root, &self.card, &room, &id_hex(&self.seed), &device)?;
        // 上一趟已经落盘、只是 sidecar 删不掉：同一个 cid 直接收场，不再下第二份（N14）。
        if let Some(path) = store.completed() {
            return Ok(Outcome::Done {
                path,
                size: self.card.size,
            });
        }
        if store.manifest().is_none() {
            match self.manifest(pipe, &mut store).await? {
                Flow::Go => {}
                Flow::Stop(outcome) => return Ok(outcome),
            }
        }
        let manifest = store.manifest().ok_or("清单没有通过 cid 验收")?;
        let start = store.recover(Some(&manifest))?;
        self.emit(Event::Progress {
            cid: self.card.cid.clone(),
            recv_bytes: store.wrote(),
            total: self.card.size,
        });
        match self.data(pipe, &mut store, &manifest, start).await? {
            Flow::Go => {}
            Flow::Stop(outcome) => return Ok(outcome),
        }
        // 全片到齐：流式复核整份 root（设计 §2.4 第 ③ 步）。
        if self.check_root(&store, &manifest)? {
            let path = store.finish(&self.target)?;
            // 落盘已经成功，DONE 只是通知：对端断了不影响这次的结果。
            let _ = pipe.write(&done(pipe.transfer, true, 0)?).await;
            Ok(Outcome::Done {
                path,
                size: self.card.size,
            })
        } else {
            let bad = store.mark_bad()?;
            let _ = pipe.write(&done(pipe.transfer, false, 1)?).await;
            Ok(Outcome::Failed {
                reason: format!("终检不过：根哈希与 cid 不符，已改名 {}", bad.display()),
            })
        }
    }

    /// 第一段 challenge：向中继自报身份并换 transfer（设计 §2.1）。
    async fn admit<S>(&mut self, pipe: &mut Pipe<S>, challenge: &[u8; 32]) -> Result<Flow>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let body = hello_body(
            challenge,
            &self.room,
            &self.puller,
            ROLE_PULLER,
            &self.cid,
            &self.seed,
        );
        let hello = Hello {
            room: self.room,
            who: self.puller,
            role: ROLE_PULLER,
            cid: self.cid,
            peer: self.seed,
            sig: self.device.sign(&body).to_bytes(),
        };
        pipe.write(&hello.encode()?).await?;
        loop {
            let frame = match reply(pipe).await? {
                Reply::Frame(frame) => frame,
                Reply::Outcome(outcome) => return Ok(Flow::Stop(outcome)),
            };
            match frame.kind {
                HELLO_OK => {
                    pipe.transfer = hello_ok_parse(&frame)?;
                    return Ok(Flow::Go);
                }
                PAIRED => continue,
                REJECT => {
                    let code = reject_parse(&frame)?;
                    return self.rejected(code, None).map(Flow::Stop);
                }
                ABORT => {
                    let (code, msg) = abort_parse(&frame)?;
                    return Ok(Flow::Stop(abort_outcome(code, &msg)));
                }
                _ => {
                    if !heartbeat(pipe, &frame).await? {
                        return Ok(Flow::Stop(Outcome::Failed {
                            reason: format!("准入阶段收到意外帧 0x{:02x}", frame.kind),
                        }));
                    }
                }
            }
        }
    }

    /// 第二段 challenge：种子发 PROOF_REQ，我们用设备私钥签回（设计 §2.1）。
    async fn prove<S>(&mut self, pipe: &mut Pipe<S>) -> Result<Flow>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            let frame = match reply(pipe).await? {
                Reply::Frame(frame) => frame,
                Reply::Outcome(outcome) => return Ok(Flow::Stop(outcome)),
            };
            match frame.kind {
                PROOF_REQ => {
                    // 直连（没有中继）时 transfer 只有种子知道：这一帧就给出来了。
                    pipe.transfer = frame.transfer;
                    let challenge = proof_req_parse(&frame)?;
                    let body =
                        proof_body(&challenge, &self.room, &self.cid, &self.seed, &self.puller);
                    let sig = self.device.sign(&body).to_bytes();
                    pipe.write(&proof(frame.transfer, &sig)?).await?;
                    return Ok(Flow::Go);
                }
                PAIRED => continue,
                REJECT => {
                    let code = reject_parse(&frame)?;
                    return self.rejected(code, None).map(Flow::Stop);
                }
                ABORT => {
                    let (code, msg) = abort_parse(&frame)?;
                    return Ok(Flow::Stop(abort_outcome(code, &msg)));
                }
                _ => {
                    if !heartbeat(pipe, &frame).await? {
                        return Ok(Flow::Stop(Outcome::Failed {
                            reason: format!("握手阶段收到意外帧 0x{:02x}", frame.kind),
                        }));
                    }
                }
            }
        }
    }
}

impl Puller {
    /// 分 part 拉清单并验收（设计 §2.4 的 ①）：段内哈希拼齐后重算 root，对不上立刻 ABORT。
    async fn manifest<S>(
        &mut self,
        pipe: &mut Pipe<S>,
        store: &mut state::Resumable,
    ) -> Result<Flow>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut builder =
            ManifestBuilder::new(self.cid, self.card.size, self.card.chunk, self.card.chunks)?;
        for part in 0..expected_parts(self.card.chunks) {
            pipe.write(&request(pipe.transfer, MANIFEST, part, pipe.chunk)?)
                .await?;
            let frame = loop {
                let frame = match reply(pipe).await? {
                    Reply::Frame(frame) => frame,
                    Reply::Outcome(outcome) => return Ok(Flow::Stop(outcome)),
                };
                match frame.kind {
                    MANIFEST => break frame,
                    ABORT => {
                        let (code, msg) = abort_parse(&frame)?;
                        return Ok(Flow::Stop(abort_outcome(code, &msg)));
                    }
                    REJECT => {
                        let code = reject_parse(&frame)?;
                        return self.rejected(code, Some(store)).map(Flow::Stop);
                    }
                    _ => {
                        if !heartbeat(pipe, &frame).await? {
                            return Ok(Flow::Stop(Outcome::Failed {
                                reason: format!("取清单时收到意外帧 0x{:02x}", frame.kind),
                            }));
                        }
                    }
                }
            };
            // 段解不开、段头与卡片不符、段数不对：都当「源已变」。
            let got = match open_manifest_part(&self.key, self.card.chunk, &frame) {
                Ok(got) => got,
                Err(error) => return self.give_up(pipe, error.to_string()).await,
            };
            if let Err(error) = builder.accept(got) {
                return self.give_up(pipe, error.to_string()).await;
            }
        }
        let manifest = match builder.finish(&self.card.name) {
            Ok(manifest) => manifest,
            Err(error) => return self.give_up(pipe, error.to_string()).await,
        };
        store.set_manifest(&manifest)?;
        Ok(Flow::Go)
    }

    /// 清单验收不过：ABORT(source_changed) 并暂停 —— 源变了或卡片被换过，等下一趟还有救。
    async fn give_up<S>(&self, pipe: &mut Pipe<S>, reason: String) -> Result<Flow>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let _ = pipe
            .write(&abort(
                pipe.transfer,
                ABORT_SOURCE_CHANGED,
                "清单与 cid 不符",
            )?)
            .await;
        Ok(Flow::Stop(Outcome::Paused {
            reason: format!("清单验收不通过：{reason}"),
            retry: true,
        }))
    }

    /// REJECT 收场：removed 要落 removed 状态（清 .part、留 sidecar，设计 §5），其余码原样交回。
    ///
    /// `store` 为 None 表示续传点还没打开（准入/握手阶段就被拒）：那时单独开一份，只为了清掉
    /// 上一趟留下的 .part 并把 sidecar 标成 removed —— 被移出房间之后再续传没有意义。
    fn rejected(&self, code: u8, store: Option<&mut state::Resumable>) -> Result<Outcome> {
        let outcome = reject_outcome(code);
        if !matches!(outcome, Outcome::Removed) {
            return Ok(outcome);
        }
        match store {
            Some(store) => store.mark_removed()?,
            None => {
                let room = id_hex(&self.room);
                let device = self.device.to_bytes();
                let mut fresh = state::Resumable::open(
                    &self.root,
                    &self.card,
                    &room,
                    &id_hex(&self.seed),
                    &device,
                )?;
                fresh.mark_removed()?;
            }
        }
        Ok(outcome)
    }

    /// 顺序收片：请求一片、验一片、写一片、落一次 sidecar；每 32 片回一个 ACK（设计 §2.3）。
    async fn data<S>(
        &mut self,
        pipe: &mut Pipe<S>,
        store: &mut state::Resumable,
        manifest: &Manifest,
        start: u32,
    ) -> Result<Flow>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        for index in start..manifest.chunks {
            pipe.write(&request(pipe.transfer, DATA, index, pipe.chunk)?)
                .await?;
            let chunk = loop {
                let frame = match reply(pipe).await? {
                    Reply::Frame(frame) => frame,
                    Reply::Outcome(outcome) => return Ok(Flow::Stop(outcome)),
                };
                match frame.kind {
                    DATA => match open_chunk(&self.key, self.card.chunk, index, &frame) {
                        Ok(chunk) => {
                            // 片哈希与清单不符：这一片不落盘，源已变。
                            if chunk.sha != manifest.hashes[index as usize] {
                                let _ = pipe
                                    .write(&abort(
                                        pipe.transfer,
                                        ABORT_SOURCE_CHANGED,
                                        "片哈希与清单不符",
                                    )?)
                                    .await;
                                return Ok(Flow::Stop(Outcome::Paused {
                                    reason: format!("第 {index} 片哈希与清单不符"),
                                    retry: true,
                                }));
                            }
                            break chunk;
                        }
                        Err(error) => {
                            let _ = pipe
                                .write(&abort(pipe.transfer, ABORT_FRAME, "数据帧不符")?)
                                .await;
                            return Ok(Flow::Stop(Outcome::Failed {
                                reason: format!("第 {index} 片解不开：{error}"),
                            }));
                        }
                    },
                    ABORT => {
                        let (code, msg) = abort_parse(&frame)?;
                        let outcome = abort_outcome(code, &msg);
                        if matches!(outcome, Outcome::Removed) {
                            store.mark_removed()?;
                        } else if code == ABORT_SOURCE_CHANGED || code == ABORT_SOURCE_UNAVAILABLE {
                            store.persist(state::Phase::PausedSource)?;
                        } else {
                            store.persist(state::Phase::PausedOffline)?;
                        }
                        return Ok(Flow::Stop(outcome));
                    }
                    REJECT => {
                        let code = reject_parse(&frame)?;
                        return self.rejected(code, Some(store)).map(Flow::Stop);
                    }
                    DONE => {
                        let (ok, code) = done_parse(&frame)?;
                        return Ok(Flow::Stop(Outcome::Failed {
                            reason: format!("种子提前收场（ok={ok}，码 {code}）"),
                        }));
                    }
                    _ => {
                        if !heartbeat(pipe, &frame).await? {
                            let _ = pipe
                                .write(&abort(pipe.transfer, ABORT_FRAME, "收到意外帧")?)
                                .await;
                            return Ok(Flow::Stop(Outcome::Failed {
                                reason: format!("数据阶段收到意外帧 0x{:02x}", frame.kind),
                            }));
                        }
                    }
                }
            };
            // 写失败就 ABORT 并保留 sidecar：下一趟从这一片重来。
            if let Err(error) = store.write_chunk(&chunk) {
                let _ = pipe
                    .write(&abort(
                        pipe.transfer,
                        ABORT_PULLER_LOCAL,
                        "本机写续传文件失败",
                    )?)
                    .await;
                return Err(error);
            }
            store.persist(state::Phase::PausedOffline)?;
            self.emit(Event::Progress {
                cid: self.card.cid.clone(),
                recv_bytes: store.wrote(),
                total: manifest.size,
            });
            if (index + 1) % ACK_EVERY == 0 || index + 1 == manifest.chunks {
                pipe.write(&ack(pipe.transfer, index + 1)?).await?;
            }
        }
        Ok(Flow::Go)
    }

    /// 终检（设计 §2.4 第 ③ 步）：64 KiB 缓冲流式重算整份清单与 root，与 cid 比对。
    ///
    /// 这一步防的是「清单与数据同源伪造」和盘上字节被改：逐片哈希已经挡掉了前者的大半，
    /// 但只有整份重算才能把「清单某一片被换成另一片的内容」这类互换也钉死。
    fn check_root(&self, store: &state::Resumable, manifest: &Manifest) -> Result<bool> {
        let mut file = std::fs::File::open(store.part())?;
        let mut buf = vec![0u8; CHECK_BUF];
        let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(manifest.chunks as usize);
        for index in 0..manifest.chunks {
            let mut left = state::chunk_len(manifest.size, manifest.chunk, index);
            let mut hasher = Sha256::new();
            while left > 0 {
                let take = left.min(CHECK_BUF);
                let body = buf.get_mut(..take).ok_or("终检缓冲不足")?;
                std::io::Read::read_exact(&mut file, body)
                    .map_err(|error| format!("终检读盘失败：{error}"))?;
                hasher.update(body);
                left -= take;
            }
            hashes.push(hasher.finalize().into());
        }
        Ok(manifest_root(
            &self.card.name,
            manifest.size,
            manifest.chunk,
            manifest.chunks,
            &hashes,
        ) == self.cid)
    }

    fn emit(&self, event: Event) {
        if let Some(events) = &self.events {
            let _ = events.send(event);
        }
    }
}

/// ABORT 码 -> 结局（设计 §5）。removed 与 source_changed 必须稳定分开判。
fn abort_outcome(code: u8, msg: &str) -> Outcome {
    match code {
        ABORT_REMOVED => Outcome::Removed,
        ABORT_SOURCE_CHANGED => Outcome::Paused {
            reason: format!("源已变：{msg}"),
            retry: true,
        },
        ABORT_SOURCE_UNAVAILABLE => Outcome::Paused {
            reason: format!("源暂时读不到：{msg}"),
            retry: true,
        },
        ABORT_IDLE => Outcome::Paused {
            reason: format!("种子空闲超时：{msg}"),
            retry: true,
        },
        ABORT_EXPIRED => Outcome::Failed {
            reason: format!("卡片已过期：{msg}"),
        },
        ABORT_OUT_OF_RANGE | ABORT_FRAME => Outcome::Failed {
            reason: format!("协议错误（码 {code}）：{msg}"),
        },
        other => Outcome::Failed {
            reason: format!("对端中止（码 {other}）：{msg}"),
        },
    }
}

/// REJECT 码 -> 结局（设计 §1.3/§5）。
fn reject_outcome(code: u8) -> Outcome {
    match code {
        REJECT_BUSY => Outcome::Paused {
            reason: "种子忙".into(),
            retry: true,
        },
        REJECT_NO_CID => Outcome::Failed {
            reason: "种子没有这张卡片（已撤销）".into(),
        },
        REJECT_SOURCE_CHANGED => Outcome::Paused {
            reason: "种子报告源已变".into(),
            retry: true,
        },
        // 被移出房间：与 ABORT_REMOVED 同一条路 —— 清掉 .part、留 removed 的 sidecar、不再重试。
        // 「没有权限」这句只留在日志里，界面上的文案走 Removed 的既有说法。
        REJECT_PERMISSION => {
            eprintln!("种子拒绝：没有权限，按已被移出房间收场");
            Outcome::Removed
        }
        REJECT_NO_SEED => Outcome::Paused {
            reason: "没有在线的成员提供这个 cid".into(),
            retry: true,
        },
        other => Outcome::Failed {
            reason: format!("中继拒绝（码 {other}）"),
        },
    }
}

/// 一条连接的帧读写：读写都带空闲超时，读到的帧都过 [`super::parse_frame`] 的上限检查。
struct Pipe<S> {
    stream: S,
    transfer: u32,
    chunk: u32,
    idle: Duration,
    /// 无进展死线（生产值 = [`PROGRESS_TIMEOUT`]，单测可以缩短）。
    life: Duration,
    /// 上次有进展（收到 DATA / MANIFEST / PROOF）的时刻。PING 只探活、不续命。
    moved: Instant,
}

/// 读到的结果：一帧、空闲超时、对端断开、或帧长超过卡片这一档的上限。
enum Incoming {
    Frame(Frame),
    Idle,
    Closed,
    /// 对端声明的帧尾超过卡片这一档允许的上限（典型：种子按 1 MiB 档发，卡片是 64 KiB 档）。
    Oversize {
        kind: u8,
        tail: usize,
        limit: usize,
    },
}

impl<S: AsyncRead + AsyncWrite + Unpin> Pipe<S> {
    /// 单次读的时间上限：min(空闲超时, 距上次进展剩下的时间)。后者就是无进展看门狗：不论
    /// 对端发多少 PING/PONG，`moved` 不动，剩余时间减到 0 就转 Paused。
    fn wait(&self) -> Duration {
        self.life
            .saturating_sub(self.moved.elapsed())
            .min(self.idle)
    }

    /// 已经越过无进展死线：一路只有 PING/PONG 走过。
    fn stalled(&self) -> bool {
        self.moved.elapsed() >= self.life
    }

    /// 写一整帧并 flush：对端不收就按空闲超时收场，不挂在写里。
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        match timeout(self.idle, self.stream.write_all(bytes)).await {
            Err(_) => return Err("写帧超时：对端不收".into()),
            Ok(Err(error)) => return Err(format!("写帧失败：{error}").into()),
            Ok(Ok(())) => {}
        }
        self.stream
            .flush()
            .await
            .map_err(|error| format!("写帧刷新失败：{error}"))?;
        Ok(())
    }

    /// 读一整帧：先 5 字节头，再按类型的定长前缀与变长尾巴；最后统一交给 parse_frame 验上限。
    async fn frame(&mut self) -> Result<Incoming> {
        let wait = self.wait();
        let mut raw = vec![0u8; HEADER];
        match timeout(wait, self.stream.read_exact(&mut raw)).await {
            Err(_) => return Ok(Incoming::Idle),
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(Incoming::Closed)
            }
            Ok(Err(error)) => return Err(format!("读帧头失败：{error}").into()),
            Ok(Ok(_)) => {}
        }
        let kind = raw[0];
        let fixed = fixed_len(kind)?;
        let at = raw.len();
        raw.resize(at + fixed, 0);
        if !read_full(&mut self.stream, &mut raw[at..], wait).await? {
            return Ok(Incoming::Idle);
        }
        let payload = raw.get(HEADER..).ok_or("帧头不足")?;
        let tail = match kind {
            MANIFEST => be32(payload, 8)? as usize,
            DATA => be32(payload, 12)? as usize,
            ABORT => u16::from_be_bytes([payload[1], payload[2]]) as usize,
            _ => 0,
        };
        let limit = tail_limit(kind, self.chunk);
        if tail > limit {
            return Ok(Incoming::Oversize { kind, tail, limit });
        }
        let at = raw.len();
        raw.resize(at + tail, 0);
        if !read_full(&mut self.stream, &mut raw[at..], wait).await? {
            return Ok(Incoming::Idle);
        }
        let frame = super::parse_frame(&raw, self.chunk)?;
        // 只有 DATA / MANIFEST / PROOF 算进展；PING/PONG（与 PAIRED）不续命。
        if advances(frame.kind) {
            self.moved = Instant::now();
        }
        Ok(Incoming::Frame(frame))
    }
}

/// 拉取侧会收到的帧的定长前缀（设计 §2.2）。
fn fixed_len(kind: u8) -> Result<usize> {
    Ok(match kind {
        PROOF_REQ => 32,
        HELLO_OK => 4,
        ACK => 4,
        REJECT | PAIRED => 1,
        DONE => 2,
        PING | PONG => 0,
        MANIFEST => 12,
        DATA => 16,
        ABORT => 3,
        other => return Err(format!("拉取侧不该收到 0x{other:02x} 帧").into()),
    })
}

/// 变长帧的续读上限：先量再分配，不让对端的声明长度变成我们的内存。
/// DATA 的尾巴是密文：片明文（chunk + 48B 内头）再加 sealed_box 的 24B nonce 与 16B tag。
/// 这里用的是**卡片自己的 chunk**，所以比中继的 CHUNK_1M 上限严：别档的帧在 [`reply`] 里
/// 折成可重试的暂停（N16）。
fn tail_limit(kind: u8, chunk: u32) -> usize {
    match kind {
        DATA => chunk as usize + super::DATA_FIXED - HEADER - 16,
        MANIFEST => MAX_MANIFEST,
        ABORT => MAX_ABORT,
        _ => 0,
    }
}

/// 载荷里从第 `at` 字节起的 4 字节大端整数。
fn be32(payload: &[u8], at: usize) -> Result<u32> {
    let bytes = payload.get(at..at + 4).ok_or("帧载荷不足 4 字节")?;
    Ok(u32::from_be_bytes(
        bytes.try_into().map_err(|_| "帧载荷长度不符")?,
    ))
}

/// 读满缓冲。`Ok(false)` 是空闲超时（对端暂时没动静），`Err` 是断了或读坏。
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

/// 收一帧；空闲 / 断开折算成结局（设计 §5 的「读超时」「流断开」）。
async fn reply<S>(pipe: &mut Pipe<S>) -> Result<Reply>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    Ok(match pipe.frame().await? {
        Incoming::Frame(frame) => Reply::Frame(frame),
        Incoming::Idle => Reply::Outcome(Outcome::Paused {
            reason: if pipe.stalled() {
                format!("{} 秒没有进展：只收到 PING/PONG", pipe.life.as_secs())
            } else {
                format!("读超时：{} 秒没有动静", pipe.idle.as_secs())
            },
            retry: true,
        }),
        Incoming::Closed => Reply::Outcome(Outcome::Paused {
            reason: "连接断开了".into(),
            retry: true,
        }),
        Incoming::Oversize { kind, tail, limit } => {
            // 中继看不到卡片的分档（chunk 在 MLS 密文里），DATA 只能按 CHUNK_1M 的上限放行，
            // 所以「帧比我们这一档能吃的还大」只能在拉取侧判（N16）。这是对端的协议错，不是
            // 本机的故障：换一颗种子还有救，按可重试的暂停收场，不把整份文件判死。
            let bytes = abort(pipe.transfer, ABORT_FRAME, "帧超过卡片的分片大小")?;
            let _ = pipe.write(&bytes).await;
            Reply::Outcome(Outcome::Paused {
                reason: format!(
                    "对端发的帧超过卡片上限：0x{kind:02x} 声明 {tail} 字节 > {limit} 字节"
                ),
                retry: true,
            })
        }
    })
}

/// 心跳：PING 回 PONG；返回 true 表示这一帧已经处理完，应继续等下一帧。
async fn heartbeat<S>(pipe: &mut Pipe<S>, frame: &Frame) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match frame.kind {
        PING => {
            pipe.write(&pong(frame.transfer)?).await?;
            Ok(true)
        }
        PONG => Ok(true),
        _ => Ok(false),
    }
}

/// MANIFEST / DATA 请求与响应同形状：段号/片号 + 定长尾巴，尾巴里的长度字段恒为 0。
///
/// 中继与种子都按同一张 shape 表切帧（MANIFEST 12 字节、DATA 16 字节定长前缀）：请求只要
/// 少那几个零字节，中继就会一直等永远不会到的尾巴、拉取方在等应答，两边互等到空闲超时。
fn request(transfer: u32, kind: u8, id: u32, chunk: u32) -> Result<Vec<u8>> {
    let mut payload = id.to_be_bytes().to_vec();
    match kind {
        // [片号][偏移=0][长度=0]：偏移由种子按片号算，请求不带密文。
        DATA => {
            payload.extend_from_slice(&0u64.to_be_bytes());
            payload.extend_from_slice(&0u32.to_be_bytes());
        }
        // [段号][段总数=0][长度=0]：段总数由种子按清单算。
        MANIFEST => {
            payload.extend_from_slice(&0u32.to_be_bytes());
            payload.extend_from_slice(&0u32.to_be_bytes());
        }
        _ => {}
    }
    Frame::new(kind, transfer, payload).encode(chunk)
}

#[cfg(test)]
mod tests;

//! NYB4 中继侧：准入、配对、白名单转发、限速与记账（设计 §2.1/§2.2/§2.3/§4/§5）。
//!
//! 一条连接只服务一次传输：中继发 32 字节 challenge，对端回 HELLO，查名册后回
//! HELLO_OK[transfer]；同一 `(room, cid, seed, puller)` 的第二方到达时两侧各收一条 PAIRED，
//! 之后这里只做三件事 —— 按 5 字节头做白名单、按方向限速、按 DATA 的密文长度记账。
//! 不读卡片、不写 .part、不改 NYB3 的任何字节；对面怎么用这条管道见 `pipe/seed.rs` 与
//! `pipe/puller.rs`。Limits/Registry/RoomUsage/new/sweep/serve 放宽到 board 可见，供接线用；
//! room_usage/global/slots 只是观测口，目前只被测试用，所以按测试用编译。
use super::super::server::Hub;
use super::super::{cipher::verify_ed, enc, now, Result};
use super::{
    abort, advances, hello_body, hello_ok, id_hex, paired, parse_frame, reject, Hello, ABORT, ACK,
    CHUNK_1M, DATA, DONE, HEADER, HELLO_OK, MANIFEST, PAIRED, PING, PONG, PROGRESS_TIMEOUT, PROOF,
    PROOF_REQ, ROLE_SEED,
};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::{mpsc, oneshot},
    time::timeout,
};

/// ABORT 码沿用 seed.rs / puller.rs 的同一张表：5 = 空闲超时，6 = 帧错，7 = 已被移出房间。
const ABORT_IDLE: u8 = 5;
const ABORT_FRAME: u8 = 6;
const ABORT_REMOVED: u8 = 7;
/// REJECT 码，取值与 pipe.rs 的注释、设计 §1.3 一致（3 = 源已变，中继侧不产出）。
pub(super) const REJECT_BUSY: u8 = 1;
pub(super) const REJECT_NO_CID: u8 = 2;
pub(super) const REJECT_PERMISSION: u8 = 4;
pub(super) const REJECT_NO_SEED: u8 = 5;

/// HELLO 载荷长度（与 pipe.rs 的私有 HELLO_LEN 同值）；DATA 的余量 `chunk + 4 KiB`；
/// MANIFEST / ABORT 的整帧上限（同样是 pipe.rs 私有常量的同值副本，只用于限制读缓冲）。
const HELLO_BODY: usize = 32 + 32 + 1 + 32 + 32 + 64;
const DATA_SLACK: usize = 4 * 1024;
const MAX_MANIFEST: usize = 300 * 1024;
const MAX_ABORT: usize = 512;
/// 单房 / 单成员并发传输上限（设计 §4.2）。**只数已配对的传输**：挂着等对端的连接不占
/// 额度（另有 MEMBER_WAITING 限一个成员能同时挂几条，防单人刷表）。
const ROOM_PIPES: u8 = 4;
const MEMBER_PIPES: u8 = 4;
/// 单成员同时挂起的等待连接上限。
const MEMBER_WAITING: u8 = 8;
/// 单次传输 64 GiB、单房累计 64 GiB。64 GiB 就是卡片能表达的最大体积（pipe.rs 的
/// `MAX_CHUNKS` x `CHUNK_1M`）。
///
/// 前者比卡片上限多留 `FRAME_SLACK`：它数的是**转发字节**（每片带着明文头、AEAD 标签与
/// 帧头，还有清单段），64 GiB 的有效载荷按 1 MiB 一片算光封装就多出几 MiB。不留余量，
/// 恰好 64 GiB 的合法卡片会在快收尾时被这里 ABORT。后者仍是口径上的单房 24 h 预算。
/// 计数只增不落盘：中继重启即清零（设计 §4.4）。
const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024 * 1024 + FRAME_SLACK;
const MAX_ROOM_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// 64 GiB 有效载荷的封装开销上限：65536 片 x ~80 字节 + 2 MiB 清单，实测不到 8 MiB。
const FRAME_SLACK: u64 = 256 * 1024 * 1024;
/// 挂起项与在跑项的超时（秒）：挂起复用 board.rs 的 LIMIT 语义，在跑项按 §4.2 的 120 s。
const PAIR_TTL_SECS: u64 = 30;
const IDLE_SECS: u64 = 120;
/// 房间记账的保留时长（秒）：没有连接、且最后一次记账已经过去这么久，房间条目就清掉 ——
/// `bytes_24h` / `transfers_24h` 本来就是 24 h 窗口，过期不清就是随房间数单调涨的内存。
const ROOM_IDLE_SECS: u64 = 24 * 60 * 60;
/// 每多少帧重查一次名册（设计 §5）。
const RECHECK_EVERY: u32 = 64;

/// 一条管道连接的中继参数。
#[derive(Clone, Copy, Debug)]
pub(in crate::network::board) struct Limits {
    /// 片大小：DATA 整帧最多 `chunk + 4 KiB`。中继看不到卡片（chunk 在 MLS 密文里），
    /// 接线时传上限 [`CHUNK_1M`]；单测可以传更小的档。
    pub chunk: u32,
    /// 挂起的最长等待，超时回 REJECT(no_seed)。
    pub pair: Duration,
    /// 任一方向无字节多久判定死连接。
    pub idle: Duration,
    /// 无进展看门狗：连续这么久没有 DATA / MANIFEST / ACK / PROOF 就关连接。PING 只探活，
    /// 不续命。
    pub progress: Duration,
    /// 单帧写超时。
    pub write: Duration,
    /// 每方向令牌桶：6 MiB/s，突发 1 MiB。全局出向：48 MiB/s，突发 8 MiB。
    pub rate: u64,
    pub burst: u64,
    pub global_rate: u64,
    pub global_burst: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            chunk: CHUNK_1M,
            pair: Duration::from_secs(PAIR_TTL_SECS),
            idle: Duration::from_secs(IDLE_SECS),
            progress: PROGRESS_TIMEOUT,
            write: Duration::from_secs(30),
            rate: 6 * 1024 * 1024,
            burst: 1024 * 1024,
            global_rate: 48 * 1024 * 1024,
            global_burst: 8 * 1024 * 1024,
        }
    }
}

/// 配对键：`(room, cid, seed, puller)`。同一键重复 HELLO 得到同一个 transfer（幂等）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) struct PairKey {
    pub room: [u8; 32],
    pub cid: [u8; 32],
    pub seed: [u8; 32],
    pub puller: [u8; 32],
}

impl PairKey {
    /// role 决定 who 填进 seed 还是 puller：两侧各自算出的键必须相等。
    fn from_hello(hello: &Hello) -> Self {
        let (seed, puller) = if hello.role == ROLE_SEED {
            (hello.who, hello.peer)
        } else {
            (hello.peer, hello.who)
        };
        Self {
            room: hello.room,
            cid: hello.cid,
            seed,
            puller,
        }
    }
}

/// 房间级记账。`active` / `waiting` 不落表：它们是读出时按 `slots` 现算的视图（已配对的
/// 传输数 / 挂起连接数），所以挂起超时、断开、正常收场之后账目自动跟着走，不存在漏回退。
/// 表里存 `bytes_24h` / `transfers_24h` 与最后一次记账的时刻。
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(in crate::network::board) struct RoomUsage {
    pub active: u8,
    pub waiting: u8,
    pub bytes_24h: u64,
    pub transfers_24h: u32,
    /// 最后一次配对 / 记账 / 有帧流动的时刻（秒）：[`Registry::sweep`] 靠它判房间条目该不该清。
    pub touched: u64,
}

/// 全局记账。
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) struct GlobalUsage {
    pub active: u64,
    pub bytes: u64,
    pub timeouts: u64,
}

/// 一条连接留给对端的两个端：本侧读到的帧经 `out` 送到对侧的 `inp`，容量 1 = 在途只一帧。
struct Half {
    out: mpsc::Sender<Vec<u8>>,
    inp: mpsc::Receiver<Vec<u8>>,
}

/// 一对反向通道：先到的一方拿 `mine`，后到的一方经配对表拿 `theirs`。
fn channels() -> (Half, Half) {
    let (mine_out, theirs_in) = mpsc::channel(1);
    let (theirs_out, mine_in) = mpsc::channel(1);
    (
        Half {
            out: mine_out,
            inp: mine_in,
        },
        Half {
            out: theirs_out,
            inp: theirs_in,
        },
    )
}

/// 挂起中的一侧：对端到达时取走 [`Half`] 并回一个角色把它唤醒。
struct Waiter {
    half: Half,
    ready: oneshot::Sender<u8>,
}

/// 配对表里的一条登记：先到者的角色（后到者眼中的「对面是谁」）、已登记连接数（正常 1..=2；
/// 同键同角色接替时旧连接还没收场会短暂更大，每条连接收场各减一，减到 0 才摘掉登记）、
/// 最后活动时刻（秒）：挂起项用它判 30 s，在跑项用它判 120 s。
struct Slot {
    transfer: u32,
    first: u8,
    live: u8,
    touched: u64,
    wait: Option<Waiter>,
}

/// 登记的结果。
enum Place {
    Wait {
        transfer: u32,
        half: Half,
        ready: oneshot::Receiver<u8>,
    },
    Paired {
        transfer: u32,
        peer: u8,
        half: Half,
    },
    Duplicate {
        transfer: u32,
    },
    Denied {
        code: u8,
    },
}

/// 这一侧就位的状态：对端已在等，或自己还要挂着等对端。
enum Side {
    Here(u8),
    Waiting(oneshot::Receiver<u8>),
}

struct Inner {
    slots: BTreeMap<PairKey, Slot>,
    rooms: BTreeMap<[u8; 32], RoomUsage>,
    global: GlobalUsage,
    next: u32,
    out: Bucket,
}

/// transfer 0 留给 HELLO 的占位，所以从 1 开始分配。
fn next_transfer(inner: &mut Inner) -> u32 {
    inner.next = inner.next.wrapping_add(1).max(1);
    inner.next
}

/// 配对表 + 房间记账 + 全局出向闸门。锁只覆盖改表的那几行，持锁区内没有 await。
pub(in crate::network::board) struct Registry {
    inner: Mutex<Inner>,
}

impl Registry {
    pub(in crate::network::board) fn new(limits: Limits) -> Self {
        let out = Bucket::new(limits.global_rate, limits.global_burst);
        let (slots, rooms) = (BTreeMap::new(), BTreeMap::new());
        let global = GlobalUsage::default();
        let inner = Inner {
            slots,
            rooms,
            global,
            next: 0,
            out,
        };
        Self {
            inner: Mutex::new(inner),
        }
    }

    /// 登记一方：某个已等待键的第二侧直接配对（不再占新传输额度）；只有新传输才过配额，
    /// 而配额只数**已配对**的传输 —— 挂起等对端的连接不吃 4 条的额度，否则几个人同时点下载
    /// 就能把整房锁死一个 PAIR_TTL。
    fn place(&self, key: PairKey, who: [u8; 32], role: u8) -> Place {
        let mut inner = self.inner.lock();
        let state = inner
            .slots
            .get(&key)
            .map(|s| (s.transfer, s.first, s.wait.is_some(), s.live));
        if let Some((transfer, first, true, _)) = state {
            if first != role {
                // 唯一的例外：房间 24 h 字节已经用完，就不再开新传输。
                if over_bytes(&inner, &key.room) {
                    return Place::Denied { code: REJECT_BUSY };
                }
                let Some(waiter) = inner.slots.get_mut(&key).and_then(|slot| slot.wait.take())
                else {
                    return Place::Duplicate { transfer };
                };
                if let Some(slot) = inner.slots.get_mut(&key) {
                    slot.live = slot.live.saturating_add(1);
                    slot.touched = now();
                }
                let ledger = inner.rooms.entry(key.room).or_default();
                ledger.transfers_24h = ledger.transfers_24h.saturating_add(1);
                ledger.touched = now();
                inner.global.active = inner.global.active.saturating_add(1);
                // 唤醒先到的一方：告诉它对面是什么角色。它已经不在了也算收场。
                let _ = waiter.ready.send(role);
                return Place::Paired {
                    transfer,
                    peer: first,
                    half: waiter.half,
                };
            }
        }
        if let Some((transfer, _, true, _)) = state {
            // 同一个键、同一个角色又报了一次 HELLO（多半是对端的上一条连接死在没察觉的时候）：
            // 让旧的那条让位、新连接接替等待，transfer 照旧（N18）。这里不占新额度 —— 挂起
            // 项本来就按槽计数，接替不改变槽数；旧连接的 ready 通道在这里被丢掉，它的
            // `timeout(pair, ready)` 立刻返回 Ok(Err)，回一帧 REJECT(no_seed) 后关掉。
            let (mine, theirs) = channels();
            let (ready, waiting) = oneshot::channel();
            if let Some(slot) = inner.slots.get_mut(&key) {
                slot.wait = Some(Waiter {
                    half: theirs,
                    ready,
                });
                slot.live = slot.live.saturating_add(1);
                slot.touched = now();
            }
            inner.global.active = inner.global.active.saturating_add(1);
            inner.rooms.entry(key.room).or_default().touched = now();
            return Place::Wait {
                transfer,
                half: mine,
                ready: waiting,
            };
        }
        {
            let (active, _) = tally(&inner, &key.room, None);
            let (mine, hanging) = tally(&inner, &key.room, Some(who));
            if active >= ROOM_PIPES
                || mine >= MEMBER_PIPES
                || hanging >= MEMBER_WAITING
                || over_bytes(&inner, &key.room)
            {
                return Place::Denied { code: REJECT_BUSY };
            }
        }
        // 同一个键上一次传输已经配对在跑：一条连接只服务一次传输，回 BUSY。收场过（live == 0）
        // 就沿用 transfer 重开一次等待。
        if let Some((transfer, _, _, live)) = state {
            if live > 0 {
                return Place::Duplicate { transfer };
            }
        }
        let transfer = match state {
            Some((transfer, ..)) => transfer,
            None => next_transfer(&mut inner),
        };
        let (mine, theirs) = channels();
        let (ready, waiting) = oneshot::channel();
        inner.global.active = inner.global.active.saturating_add(1);
        let wait = Some(Waiter {
            half: theirs,
            ready,
        });
        let slot = Slot {
            transfer,
            first: role,
            wait,
            live: 1,
            touched: now(),
        };
        inner.slots.insert(key, slot);
        // 房间从「有人要传」这一刻入账：只等配对、还没跑数据的房间也有 touched 可判，
        // 挂起项被清掉之后它的空账目不会一直留在表里。
        inner.rooms.entry(key.room).or_default().touched = now();
        Place::Wait {
            transfer,
            half: mine,
            ready: waiting,
        }
    }

    /// 收场：累计字节、清全局计数、摘掉登记。房间与成员的活动/等待数由 [`tally`] 现算，
    /// 所以挂起超时、断开、正常收场都不需要在这里回退任何配额。
    fn leave(&self, key: PairKey, data: u64, timed_out: bool) {
        let mut inner = self.inner.lock();
        let usage = inner.rooms.entry(key.room).or_default();
        usage.bytes_24h = usage.bytes_24h.saturating_add(data);
        usage.touched = now();
        inner.global.active = inner.global.active.saturating_sub(1);
        inner.global.bytes = inner.global.bytes.saturating_add(data);
        if timed_out {
            inner.global.timeouts = inner.global.timeouts.saturating_add(1);
        }
        let last = match inner.slots.get_mut(&key) {
            Some(slot) => {
                slot.live = slot.live.saturating_sub(1);
                slot.live == 0
            }
            None => false,
        };
        if last {
            inner.slots.remove(&key);
        }
    }

    /// 清掉过期挂起项、超时空闲项与过期的房间记账；由 board.rs 现有的 2 s evict tick 调用
    /// （接线那一步）。
    pub(in crate::network::board) fn sweep(&self, now: u64) {
        let mut inner = self.inner.lock();
        inner.slots.retain(|_, slot| {
            let limit = if slot.wait.is_some() {
                PAIR_TTL_SECS
            } else {
                IDLE_SECS
            };
            now.saturating_sub(slot.touched) <= limit
        });
        // 房间记账：还有 slot 的房间（含挂起等配对的）一律留着 —— 它的配额还算在角色上。
        // 没有 slot 了才可能清：空账（从没人跑过数据）或最后一次记账超过 24 h。
        let Inner { slots, rooms, .. } = &mut *inner;
        rooms.retain(|room, usage| {
            if slots.keys().any(|key| &key.room == room) {
                return true;
            }
            let empty = usage.bytes_24h == 0 && usage.transfers_24h == 0;
            !empty && now.saturating_sub(usage.touched) <= ROOM_IDLE_SECS
        });
    }

    /// 全局出向：返回要等的时长（超过 48 MiB/s 时降速，不打断已在跑的传输）。
    pub(super) fn reserve_out(&self, bytes: usize) -> Duration {
        self.inner.lock().out.reserve(bytes as u64)
    }

    fn touch(&self, key: &PairKey) {
        let mut inner = self.inner.lock();
        if let Some(slot) = inner.slots.get_mut(key) {
            slot.touched = now();
        }
        if let Some(usage) = inner.rooms.get_mut(&key.room) {
            usage.touched = now();
        }
    }

    /// 房间用量。`active` / `waiting` 是现算的视图（已配对传输数 / 挂起连接数）。
    #[cfg(test)]
    pub(in crate::network::board) fn room_usage(&self, room: &[u8; 32]) -> RoomUsage {
        let inner = self.inner.lock();
        let (active, waiting) = tally(&inner, room, None);
        RoomUsage {
            active,
            waiting,
            ..inner.rooms.get(room).copied().unwrap_or_default()
        }
    }

    #[cfg(test)]
    pub(super) fn global(&self) -> GlobalUsage {
        self.inner.lock().global
    }

    /// 现存的登记数（挂起 + 在跑）。
    #[cfg(test)]
    pub(in crate::network::board) fn slots(&self) -> usize {
        self.inner.lock().slots.len()
    }

    /// 现存的房间记账条目数。
    #[cfg(test)]
    pub(super) fn rooms(&self) -> usize {
        self.inner.lock().rooms.len()
    }
}

/// 房间或成员名下的「已配对传输数」与「挂起连接数」，按 `slots` 现算：`wait` 摘掉即已配对。
fn tally(inner: &Inner, room: &[u8; 32], who: Option<[u8; 32]>) -> (u8, u8) {
    let (mut active, mut waiting) = (0u8, 0u8);
    for (key, slot) in &inner.slots {
        if &key.room != room {
            continue;
        }
        if let Some(who) = who {
            if key.seed != who && key.puller != who {
                continue;
            }
        }
        if slot.wait.is_some() {
            waiting = waiting.saturating_add(1);
        } else if slot.live > 0 {
            active = active.saturating_add(1);
        }
    }
    (active, waiting)
}

/// 房间 24 h 的转发字节已经用完：连已配对的第二侧也不该再放进来。
fn over_bytes(inner: &Inner, room: &[u8; 32]) -> bool {
    inner
        .rooms
        .get(room)
        .is_some_and(|usage| usage.bytes_24h >= MAX_ROOM_BYTES)
}

/// 一次已登记连接的收场守卫：正常、超时、出错三条路径都走 Drop。
struct Ticket<'a> {
    registry: &'a Registry,
    key: PairKey,
    /// 本连接的 who（HELLO 报的身份），每 RECHECK_EVERY 帧重查名册用它。
    who: [u8; 32],
    /// 本连接转出的 DATA 密文字节。
    data: u64,
    timed_out: bool,
}

impl<'a> Ticket<'a> {
    fn new(registry: &'a Registry, key: PairKey, who: [u8; 32]) -> Self {
        Self {
            registry,
            key,
            who,
            data: 0,
            timed_out: false,
        }
    }

    /// 记一笔转发字节；超过单次传输上限即收场。
    fn spent(&mut self, data: u64) -> Result<()> {
        self.data = self.data.saturating_add(data);
        if self.data > MAX_TRANSFER_BYTES {
            return Err(format!("单次传输超过 {MAX_TRANSFER_BYTES} 字节上限").into());
        }
        Ok(())
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.registry.leave(self.key, self.data, self.timed_out);
    }
}

/// 令牌桶：`reserve` 允许欠账并返回要等的时长，调用方在锁外 sleep。
struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: u64, burst: u64) -> Self {
        Self {
            rate: rate as f64,
            burst: burst as f64,
            tokens: burst as f64,
            last: Instant::now(),
        }
    }

    fn reserve(&mut self, bytes: u64) -> Duration {
        if self.rate <= 0.0 {
            return Duration::ZERO;
        }
        let now = Instant::now();
        let gained = self.rate * now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + gained).min(self.burst);
        self.last = now;
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 {
            return Duration::ZERO;
        }
        Duration::try_from_secs_f64(-self.tokens / self.rate).unwrap_or(Duration::from_secs(60))
    }
}

/// 一条 NYB4 连接：发 challenge、收 HELLO、配对，然后双向转发。调用方（board.rs 的 NYB4
/// 分支）已经把 TLS 建好，这里只认流。`Ok` 覆盖被拒、超时、对端断开这些正常收场，`Err`
/// 只留给写不出去这类本地故障 —— 两种调用方都只需关连接。
pub(in crate::network::board) async fn serve<S>(
    mut stream: S,
    hub: &Hub,
    registry: &Registry,
    limits: Limits,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let challenge = rand::random::<[u8; 32]>();
    if write_frame(&mut stream, &challenge, limits.write)
        .await
        .is_err()
    {
        return Ok(());
    }
    let Ok(hello) = read_hello(&mut stream, limits).await else {
        refuse(&mut stream, 0, REJECT_PERMISSION, limits.write).await;
        return Ok(());
    };
    if let Some(code) = shape_code(&hello) {
        refuse(&mut stream, 0, code, limits.write).await;
        return Ok(());
    }
    let who = id_hex(&hello.who);
    let body = hello_body(
        &challenge,
        &hello.room,
        &hello.who,
        hello.role,
        &hello.cid,
        &hello.peer,
    );
    if verify_ed(&who, &body, &enc(hello.sig)).is_err()
        || !hub.roster_contains(&id_hex(&hello.room), &who)
    {
        refuse(&mut stream, 0, REJECT_PERMISSION, limits.write).await;
        return Ok(());
    }
    let key = PairKey::from_hello(&hello);
    // 挂起的一侧还要等对端；对端已在等的那一侧直接就位。两侧都是先 HELLO_OK 再 PAIRED。
    let (transfer, half, side, mut ticket) = match registry.place(key, hello.who, hello.role) {
        Place::Denied { code } => {
            refuse(&mut stream, 0, code, limits.write).await;
            return Ok(());
        }
        Place::Duplicate { transfer } => {
            // 幂等：同一个键照旧报同一个 transfer，但一条连接只服务一次传输。
            if let Ok(bytes) = hello_ok(transfer) {
                let _ = write_frame(&mut stream, &bytes, limits.write).await;
            }
            refuse(&mut stream, transfer, REJECT_BUSY, limits.write).await;
            return Ok(());
        }
        Place::Wait {
            transfer,
            half,
            ready,
        } => (
            transfer,
            half,
            Side::Waiting(ready),
            Ticket::new(registry, key, hello.who),
        ),
        Place::Paired {
            transfer,
            peer,
            half,
        } => (
            transfer,
            half,
            Side::Here(peer),
            Ticket::new(registry, key, hello.who),
        ),
    };
    let bytes = hello_ok(transfer)?;
    if write_frame(&mut stream, &bytes, limits.write)
        .await
        .is_err()
    {
        return Ok(());
    }
    let peer = match side {
        Side::Here(peer) => peer,
        Side::Waiting(ready) => match timeout(limits.pair, ready).await {
            Ok(Ok(peer)) => peer,
            _ => {
                refuse(&mut stream, transfer, REJECT_NO_SEED, limits.write).await;
                return Ok(());
            }
        },
    };
    let bytes = paired(transfer, peer)?;
    if write_frame(&mut stream, &bytes, limits.write)
        .await
        .is_err()
    {
        return Ok(());
    }
    link(
        stream,
        half,
        key,
        transfer,
        hub,
        registry,
        &mut ticket,
        limits,
    )
    .await
}

/// 形状检查：过就 None，不过给出要回的 REJECT 码。全零不是任何房间/成员/根哈希的合法形态。
fn shape_code(hello: &Hello) -> Option<u8> {
    if hello.cid == [0u8; 32] {
        return Some(REJECT_NO_CID);
    }
    if hello.room == [0u8; 32] || hello.who == [0u8; 32] || hello.peer == [0u8; 32] {
        return Some(REJECT_PERMISSION);
    }
    if hello.peer == hello.who {
        return Some(REJECT_PERMISSION);
    }
    None
}

/// 读 HELLO：5 字节头 + 定长载荷，整帧交给 pipe.rs 的 `parse_frame` 与 `Hello::decode`
/// 校验（≤ 8 KiB、角色合法、载荷长度正好）。
async fn read_hello<S>(stream: &mut S, limits: Limits) -> Result<Hello>
where
    S: AsyncRead + Unpin,
{
    let mut raw = vec![0u8; HEADER + HELLO_BODY];
    match timeout(limits.write, stream.read_exact(&mut raw)).await {
        Err(_) => return Err("读 HELLO 超时".into()),
        Ok(Err(error)) => return Err(format!("读 HELLO 失败：{error}").into()),
        Ok(Ok(_)) => {}
    }
    Hello::decode(&parse_frame(&raw, limits.chunk)?)
}

/// 握手阶段的拒绝：回一帧 REJECT 再关。写不出去不算错误（对端已经走了）。
async fn refuse<S>(stream: &mut S, transfer: u32, code: u8, wait: Duration)
where
    S: AsyncWrite + Unpin,
{
    if let Ok(bytes) = reject(transfer, code) {
        let _ = write_frame(stream, &bytes, wait).await;
    }
}

/// 写一整帧并 flush；超过 `wait` 就当作死连接（设计 §4.2 的单帧写超时）。
async fn write_frame<S>(stream: &mut S, bytes: &[u8], wait: Duration) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    match timeout(wait, stream.write_all(bytes)).await {
        Err(_) => return Err("写帧超时：对端不收".into()),
        Ok(Err(error)) => return Err(format!("写帧失败：{error}").into()),
        Ok(Ok(_)) => {}
    }
    match timeout(wait, stream.flush()).await {
        Err(_) => Err("刷新帧超时".into()),
        Ok(Err(error)) => Err(format!("刷新帧失败：{error}").into()),
        Ok(Ok(_)) => Ok(()),
    }
}

/// 双向转发：一次一帧，读完一帧交给对侧，写完再读下一帧。只解析前 5 字节做白名单，`buf`
/// 按实际帧长大（上限 max(chunk + 4 KiB, 300 KiB)），所以一条连接常驻内存就是一个帧。
#[allow(clippy::too_many_arguments)]
async fn link<S>(
    stream: S,
    half: Half,
    key: PairKey,
    transfer: u32,
    hub: &Hub,
    registry: &Registry,
    ticket: &mut Ticket<'_>,
    limits: Limits,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut buf: Vec<u8> = Vec::new();
    // 读帧进度：`fresh` 为 true 表示下一次从新的一帧开始。`select!` 取消读帧之后，已读的
    // 字节还在流里、`filled` 也还记着，下一次进来接着读剩下的部分。
    let mut filled = 0usize;
    let mut fresh = true;
    let out = half.out;
    let mut inp = half.inp;
    let mut bucket = Bucket::new(limits.rate, limits.burst);
    let mut last = Instant::now();
    let mut progress = Instant::now();
    let mut since_touch = Instant::now();
    let mut frames = 0u32;
    loop {
        let quiet = limits.idle.saturating_sub(last.elapsed());
        let stalled = limits.progress.saturating_sub(progress.elapsed());
        tokio::select! {
            _ = tokio::time::sleep(quiet) => {
                ticket.timed_out = true;
                return Ok(());
            }
            // 只有 PING / PONG 在走：PING 只探活、不续命，连续 limits.progress 没有进展
            // 就按空闲超时把两侧一起关掉。
            _ = tokio::time::sleep(stalled) => {
                ticket.timed_out = true;
                return abort_link(&mut wr, transfer, ABORT_IDLE, "只收到 PING/PONG，没有进展", limits)
                    .await;
            }
            read = read_frame(&mut rd, &mut buf, &mut filled, &mut fresh, limits) => {
                let bytes = match read {
                    Ok(None) => return Ok(()),
                    Ok(Some(bytes)) => bytes,
                    Err(error) => return abort_link(&mut wr, transfer, ABORT_FRAME, &error.to_string(), limits).await,
                };
                last = Instant::now();
                if advances(bytes.first().copied().unwrap_or(0)) {
                    progress = Instant::now();
                }
                frames = frames.wrapping_add(1);
                if let Err(error) = ticket.spent(cipher_len(&bytes) as u64) {
                    return abort_link(&mut wr, transfer, ABORT_FRAME, &error.to_string(), limits).await;
                }
                if frames.is_multiple_of(RECHECK_EVERY)
                    && !hub.roster_contains(&id_hex(&key.room), &id_hex(&ticket.who))
                {
                    return abort_link(&mut wr, transfer, ABORT_REMOVED, "已被移出房间", limits)
                        .await;
                }
                if out.send(bytes).await.is_err() {
                    return Ok(());
                }
            }
            frame = inp.recv() => {
                let Some(bytes) = frame else { return Ok(()) };
                let wait = bucket.reserve(bytes.len() as u64).max(registry.reserve_out(bytes.len()));
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                if write_frame(&mut wr, &bytes, limits.write).await.is_err() {
                    return Ok(());
                }
                last = Instant::now();
            }
        }
        if since_touch.elapsed() >= Duration::from_secs(1) {
            registry.touch(&key);
            since_touch = Instant::now();
        }
    }
}

/// 转发阶段收场：发一帧 ABORT 再关。`reason` 受 ABORT 帧长限制，先截断。
async fn abort_link<S>(
    wr: &mut S,
    transfer: u32,
    code: u8,
    reason: &str,
    limits: Limits,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let text: String = reason.chars().take(96).collect();
    if let Ok(bytes) = abort(transfer, code, &text) {
        let _ = write_frame(wr, &bytes, limits.write).await;
    }
    Ok(())
}

/// 帧的定长部分：定长帧直接给出载荷长度，变长帧要先读帧内的长度字段。
enum Shape {
    Fixed(usize),
    Chunk,
    Manifest,
    Abort,
}

/// 白名单：配对成功后只认这 11 个码（设计 §2.2）。HELLO 与 REJECT 只在握手阶段出现，
/// 配对后再来就是协议错。
fn shape(kind: u8) -> Option<Shape> {
    Some(match kind {
        PING | PONG => Shape::Fixed(0),
        PAIRED => Shape::Fixed(1),
        DONE => Shape::Fixed(2),
        ACK | HELLO_OK => Shape::Fixed(4),
        PROOF_REQ => Shape::Fixed(32),
        PROOF => Shape::Fixed(64),
        DATA => Shape::Chunk,
        MANIFEST => Shape::Manifest,
        ABORT => Shape::Abort,
        _ => return None,
    })
}

/// 读一帧。字节进度记在调用方持有的 `filled` 上，而 `fresh` 只在开始读**新帧**时清一次
/// （见 [`link`]）：`select!` 取消这个 future 之后，半帧字节还在流里、`filled` 也还记着，
/// 下一次进来接着读；入口无条件清零会让帧边界错位。
async fn read_frame<S>(
    rd: &mut S,
    buf: &mut Vec<u8>,
    filled: &mut usize,
    fresh: &mut bool,
    limits: Limits,
) -> Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    if std::mem::replace(fresh, false) {
        *filled = 0;
    }
    if !fill(rd, buf, filled, HEADER).await? {
        return Ok(None);
    }
    let kind = *buf.first().ok_or("帧头不足 5 字节")?;
    let Some(shape) = shape(kind) else {
        return Err(format!("帧类型不在白名单：0x{kind:02x}").into());
    };
    let total = match shape {
        Shape::Fixed(len) => {
            fill_or(rd, buf, filled, HEADER + len).await?;
            HEADER + len
        }
        Shape::Chunk => {
            fill_or(rd, buf, filled, HEADER + 16).await?;
            let total = HEADER + 16 + be::<4>(buf, HEADER + 12)?;
            cap(total, limits.chunk as usize + DATA_SLACK, "DATA")?;
            total
        }
        Shape::Manifest => {
            fill_or(rd, buf, filled, HEADER + 12).await?;
            let total = HEADER + 12 + be::<4>(buf, HEADER + 8)?;
            cap(total, MAX_MANIFEST, "MANIFEST")?;
            total
        }
        Shape::Abort => {
            fill_or(rd, buf, filled, HEADER + 3).await?;
            let total = HEADER + 3 + be::<2>(buf, HEADER + 1)?;
            cap(total, MAX_ABORT, "ABORT")?;
            total
        }
    };
    fill_or(rd, buf, filled, total).await?;
    *fresh = true;
    Ok(Some(buf.get(..total).ok_or("帧长不足")?.to_vec()))
}

/// 读满到 `need` 字节；`Ok(false)` 是对端在帧边界断开。缓冲只长不缩，按实际帧长大。
async fn fill<S>(rd: &mut S, buf: &mut Vec<u8>, filled: &mut usize, need: usize) -> Result<bool>
where
    S: AsyncRead + Unpin,
{
    if buf.len() < need {
        buf.resize(need, 0);
    }
    while *filled < need {
        let at = *filled;
        let got = rd
            .read(&mut buf[at..need])
            .await
            .map_err(|error| format!("读管道失败：{error}"))?;
        if got == 0 {
            return if at == 0 {
                Ok(false)
            } else {
                Err("对端在帧中间断开".into())
            };
        }
        *filled = at.checked_add(got).ok_or("读计数溢出")?;
    }
    Ok(true)
}

async fn fill_or<S>(rd: &mut S, buf: &mut Vec<u8>, filled: &mut usize, need: usize) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    if fill(rd, buf, filled, need).await? {
        Ok(())
    } else {
        Err("对端在帧中间断开".into())
    }
}

/// 整帧长度的上限检查：超了就报错（上层回 ABORT(frame) 并关）。
fn cap(total: usize, limit: usize, name: &str) -> Result<()> {
    if total > limit {
        return Err(format!("{name} 帧超过 {limit} 字节上限：{total}").into());
    }
    Ok(())
}

/// 帧头里的 BE32 / BE16（字段位置由前面的 [`fill_or`] 保证），按字节拼，两端都只读不超过 4 字节。
fn be<const N: usize>(bytes: &[u8], at: usize) -> Result<usize> {
    let end = at.checked_add(N).ok_or("字段位置溢出")?;
    let field = bytes.get(at..end).ok_or("帧头不足")?;
    Ok(field
        .iter()
        .fold(0usize, |value, byte| (value << 8) | usize::from(*byte)))
}

/// DATA 帧的密文长度（记账只数这一项），其余帧记 0。
/// 位置：`[kind:1][transfer:4][index:4][offset:8][len:4]`，即 len 在 17..21。
fn cipher_len(bytes: &[u8]) -> usize {
    if bytes.first() != Some(&DATA) {
        return 0;
    }
    let len = bytes
        .get(17..21)
        .and_then(|field| Some(u32::from_be_bytes(field.try_into().ok()?)));
    len.unwrap_or(0) as usize
}

#[cfg(test)]
mod tests;

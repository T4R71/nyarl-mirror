//! v7 房间状态：元数据与队列分开落盘。
//!
//! ```text
//! <root>/<room>/state.json        元数据（名册、票据、代次、seen 环），整份原子写
//! <root>/<room>/journal-<gen>.log 队列、等待位与去重环的增量：追加记录
//! <root>/<room>/<blob>            内容寻址的投递 blob（名字与内容都不变）
//! <root>/<room>/state.v6          迁移前的整房 state（只改名，永久保留）
//! ```
//!
//! 依据 `scratch/next/incremental-persist.md` §3.8 与 §5.2。要点：
//!
//! - **热路径只追加**：`Post` 写 blob 再追加一条 66 B 记录并 `sync`；`Ack` 追加一条 42 B 记录，
//!   攒批 `sync`。两者都不重写 `state.json`，所以单条成本与房间人数无关。
//! - **元数据变化换卷**：名册、票据、代次、`seen` 环只在 `state.json` 里，而位图的含义依赖
//!   「这一刻的名册」。因此任何元数据变化都写成新的一卷（`gen + 1`）：新日志卷（当前队列整份
//!   写成 `Post`）+ 新 `state.json`，旧卷随后删掉。这样一卷日志的生命周期内名册不可变，记录里的
//!   位下标是绝对的，重放不需要重演名册演化（设计文档 §3.8 的 `Rotate`/`Depart` 记录在这里不
//!   需要，见下）。
//! - **提交点**：`state.json` 是唯一的提交点，它指向 `journal-<gen>.log`。换卷的顺序是「新卷
//!   整份原子落盘 → `state.json` → 删旧卷」，所以任何崩溃点上要么旧的一对（state+journal）、
//!   要么新的一对是自洽的；`state.json` 指向的日志不存在就当这份状态不可信，房间拒绝装载而
//!   不是静默清空。
//! - **重放**：`state.json` 给出名册与 `seen` 环，日志按序给出 `Post` / `Ack` / `Drop`。重放完
//!   再 `prune` 一遍（到期按出生时刻现算），与在线路径的收尾一致。
//!
//! 与设计文档 §3.8 的两处差异，都是为了「记录可重放」而不是省字：
//!
//! 1. `Post` 存的是出生时刻 `created`（8 B），`until` 在加载时按当前保留期现算——与存 `until`
//!    字节数相同，但保留期改过之后仍然按真实出生时刻算，和 [`Item::born`] 的语义一致。
//! 2. 成员变更不落 `Rotate`/`Depart` 记录，而是换卷（见上）。投递与确认因此永远不会落在
//!    「名册已经变了」的记录上，位图不会解错。
//!
//! `Commit` 记录只出现在换卷 / 迁移写出的新卷头部（`0/0` = 这卷自带全量队列、不接续任何一卷）；
//! 加载时忽略它，但它让「这卷是完整快照而不是半截日志」在字节层可见。
//!
//! - **装载失败的降级**：v7 直读或 v6 迁移失败、而旧 `state` 还在且能读时，房间不拒绝服务，改为以
//!   v6 只读+可写模式继续（[`Sink::Legacy`]）：所有状态改动仍整房写回 `state`，日志不启用；旧文件
//!   不动，下一次启动迁移成功就切回 `state.json` + 日志。两条路都走不通才算「状态损坏」。

use super::journal::{self, Journal, Record};
use super::*;

mod legacy;

/// 原子写的临时文件前缀。
const WRITE_PREFIX: &str = ".room-write-";

/// 整份原子写：临时文件 → `sync_all` → 改名（Unix 再对目录 `sync_all`）。
///
/// 读者看到的永远是完整文件；崩在中间只会留下一个 `WRITE_PREFIX` 临时文件，下一轮 [`clean_files`]
/// 顺手清掉。blob、`state.json` 与新日志卷都走它。
pub(super) fn atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or("缺少目录")?;
    fs::create_dir_all(dir)?;
    let mut f = tempfile::Builder::new()
        .prefix(WRITE_PREFIX)
        .tempfile_in(dir)?;
    crate::file_permissions::restrict_to_owner(f.path())?;
    f.write_all(data)?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(test)]
    stats::relay_wrote(path, data.len());
    Ok(())
}

/// 清掉目录里的临时文件，与「名字是 64 位十六进制、但已经不被队列引用」的 blob。
///
/// `state.json` / `journal-*.log` / `state.v6` 的名字不是 64 位十六进制，永远不会被它删掉。
pub(super) fn clean_files(dir: &Path, keep: &BTreeSet<&str>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(WRITE_PREFIX)
            || name.starts_with(".tmp")
            || valid_id(&name) && !keep.contains(name.as_ref())
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// `state.json` 里的版本号。读到更高的版本只报错、绝不降级覆盖（§5.3）。
pub(super) const V7: u8 = 1;
/// 元数据文件名。
pub(super) const META: &str = "state.json";
/// v6 的整房状态文件名（迁移来源）。
pub(super) const LEGACY: &str = "state";
/// 迁移成功后 v6 文件的去向：只改名，永久保留（裁定 §4）。
pub(super) const LEGACY_KEPT: &str = "state.v6";
/// `seen` 定长环的条数：8192 条约 14 分钟 @10 条/秒（裁定 §3）。
pub(super) const SEEN_RING: usize = 8192;

/// `seen` 的定长环：新键覆盖最老的键。
///
/// 不再是「id → 到期时刻」的映射：环按写入顺序先进先出，去重窗口由条数决定，不随每条消息重写
/// 整份状态。满了以后单条写入的字节数不变（这就是现树 5.24 MB 那条门槛的回归点）。
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(super) struct SeenRing {
    keys: Vec<[u8; 32]>,
    /// 环满之后下一条要覆盖的位置。
    next: usize,
}

impl SeenRing {
    /// 环里有没有这个指纹。线性扫 8192 个 32 字节（约 256 KiB）比一次哈希便宜。
    pub(super) fn contains(&self, key: &[u8; 32]) -> bool {
        self.keys.iter().any(|other| other == key)
    }

    /// 记一个指纹：没满就追加，满了覆盖最老的那条。
    pub(super) fn push(&mut self, key: [u8; 32]) {
        if self.keys.len() < SEEN_RING {
            self.keys.push(key);
        } else {
            self.keys[self.next] = key;
            self.next = (self.next + 1) % SEEN_RING;
        }
    }

    /// 环里现有多少条（≤ [`SEEN_RING`]）。
    pub(super) fn len(&self) -> usize {
        self.keys.len()
    }

    /// 落盘形态：按**逻辑顺序**（最老的在前）的 64 位十六进制。
    ///
    /// 只在换卷时写；重放不会往环里加条目（详见 [`Meta`] 的注释）。落盘用逻辑顺序而不是物理
    /// 下标顺序：装回来之后第一条被覆盖的仍然是最老的那条，淘汰顺序与重启前一致。
    fn ids(&self) -> Vec<Id> {
        let (head, tail) = self.keys.split_at(self.next.min(self.keys.len()));
        tail.iter().chain(head.iter()).map(hex_id).collect()
    }

    /// 落盘成 v6 的「id → 到期时刻」映射：环只记指纹、不记每条的时刻，写回时统一给 `until`。
    fn until_map(&self, until: u64) -> BTreeMap<Id, u64> {
        self.ids().into_iter().map(|id| (id, until)).collect()
    }

    /// 从落盘形态还原。解不出 32 字节的条目跳过（不认识的指纹不该让房间打不开）；超过
    /// [`SEEN_RING`] 条时留最近的那么多条。
    fn from_ids(ids: &[Id]) -> Self {
        let mut ring = Self::default();
        for id in ids.iter().skip(ids.len().saturating_sub(SEEN_RING)) {
            if let Ok(key) = digest(id) {
                ring.push(key);
            }
        }
        ring
    }
}

/// `SeenRing` 的落盘形态与 `Vec<Id>` 一致（按写入顺序的十六进制指纹）。
impl Serialize for SeenRing {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.ids().serialize(s)
    }
}

impl<'de> Deserialize<'de> for SeenRing {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let ids = Vec::<Id>::deserialize(d)?;
        Ok(Self::from_ids(&ids))
    }
}

/// `state.json` 的形状：房间的全部元数据。队列与等待位不在这里（在日志里）。
///
/// `seen` 只在换卷时落盘：重放不会再往环里加东西（日志里的 `Post` 只是队列的重建材料，不是
/// 「新收到一条」）。所以环的持久化窗口是「到上一次换卷为止」，之后的准确靠队列本身（还在队列
/// 里的条目照旧命中）与客户端的 64 条 `seen`（裁定 §3 的去重窗口本来就是这三层合起来的）。
#[derive(Serialize, Deserialize)]
pub(super) struct Meta {
    /// 状态格式版本：缺省 0 当作 v7 读（这个文件一开始就叫 `state.json`，0 不会是别的格式）。
    #[serde(default)]
    pub(super) v: u8,
    /// 这卷元数据配的是哪一卷日志。
    pub(super) gen: u64,
    pub(super) owner: Id,
    pub(super) epoch: u64,
    pub(super) last: Id,
    pub(super) members: BTreeSet<Id>,
    pub(super) departed: BTreeSet<Id>,
    pub(super) tickets: BTreeMap<Id, Ticket>,
    /// 待批视图版本号（[`Room::seq`]）。
    pub(super) seq: u64,
    pub(super) touched: u64,
    pub(super) owner_seen: u64,
    /// [`SeenRing`] 的内容，按写入顺序。
    #[serde(default)]
    pub(super) seen: Vec<Id>,
}

impl Meta {
    pub(super) fn of(room: &Room, gen: u64) -> Self {
        debug_assert!(room.seen.len() <= SEEN_RING, "seen 环不会超过定长");
        Self {
            v: V7,
            gen,
            owner: room.owner.clone(),
            epoch: room.epoch,
            last: room.last.clone(),
            members: room.members.clone(),
            departed: room.departed.clone(),
            tickets: room.tickets.clone(),
            seq: room.seq,
            touched: room.touched,
            owner_seen: room.owner_seen,
            seen: room.seen.ids(),
        }
    }

    /// 还原成一间「只有元数据、队列待重放」的房间。
    fn room(&self) -> Room {
        Room {
            owner: self.owner.clone(),
            epoch: self.epoch,
            last: self.last.clone(),
            members: self.members.clone(),
            departed: self.departed.clone(),
            tickets: self.tickets.clone(),
            seq: self.seq,
            queue: Vec::new(),
            seen: SeenRing::from_ids(&self.seen),
            touched: self.touched,
            owner_seen: self.owner_seen,
            owner_flush: self.owner_seen,
        }
    }
}

/// 64 位十六进制 → 32 字节指纹。
fn digest(id: &Id) -> Result<[u8; 32]> {
    let bytes = hex::decode(id)?;
    let out: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::from("指纹长度不是 32 字节"))?;
    Ok(out)
}

fn hex_id(digest: &[u8; 32]) -> Id {
    hex::encode(digest)
}

/// 活跃名册：`members` 减 `departed`，按 `BTreeSet` 的字典序。位图与 `leaf` 都按它解释。
fn active_order(room: &Room) -> Vec<Id> {
    room.members
        .iter()
        .filter(|who| !room.departed.contains(*who))
        .cloned()
        .collect()
}

/// 等待位图是 `u32`：一位一位成员，名册最多 32 人。上限再调高就必须换记录格式
/// （这条断言把「改常量忘了改位宽」挡在编译期）。
const _: () = assert!(crate::network::board::MAX_MEMBERS <= u32::BITS as usize);

/// 等待位 → 位图。不在名册里的等待位不会出现在位图里（调用方的自检会因此发现差异）。
fn bits(order: &[Id], waiting: &BTreeSet<Id>) -> u32 {
    let mut out = 0u32;
    for (at, who) in order.iter().enumerate() {
        if waiting.contains(who) {
            out |= 1 << at;
        }
    }
    out
}

/// 成员 → 叶子下标。
fn leaf(order: &[Id], who: &Id) -> Option<u8> {
    let at = order.iter().position(|member| member == who)?;
    u8::try_from(at).ok()
}

/// `n` 位掩码（`n >= 32` 时全 1）。
fn mask(n: usize) -> u32 {
    if n >= 32 {
        u32::MAX
    } else {
        (1u32 << n) - 1
    }
}

/// 一条记录的保留期：control 包按 `retention + CONTROL_GRACE`，普通投递按 `retention`。
fn ttl_of(control: bool, retention: u64) -> u64 {
    if control {
        catchup::catchup_ttl(retention)
    } else {
        retention
    }
}

/// 把一条记录重放到房间里。
fn apply(room: &mut Room, record: &Record, retention: u64) -> Result<()> {
    match record {
        Record::Post {
            key,
            epoch,
            control,
            created,
            bytes,
            waiting,
        } => {
            // 条目的 `epoch` 是它所属的那一代（control 包会跟着旧代次留在队列里），不与房间当前
            // 代次比较；需要一致的是名册（位图的含义），它就是换卷时的那一份。
            let order = active_order(room);
            if *waiting & !mask(order.len()) != 0 {
                return Err("日志里的等待位超出名册".into());
            }
            let mut waiting_ids = BTreeSet::new();
            for (at, who) in order.iter().enumerate() {
                if *waiting & (1 << at) != 0 {
                    waiting_ids.insert(who.clone());
                }
            }
            room.queue.push(Item {
                key: hex_id(key),
                epoch: *epoch,
                control: *control,
                until: created.saturating_add(ttl_of(*control, retention)),
                bytes: *bytes as usize,
                waiting: waiting_ids,
                created: Some(*created),
            });
        }
        Record::Ack { key, leaf } => {
            let order = active_order(room);
            let who = order
                .get(*leaf as usize)
                .ok_or("日志里的叶子下标超出名册")?
                .clone();
            let key = hex_id(key);
            for item in room.queue.iter_mut().filter(|item| item.key == key) {
                item.waiting.remove(&who);
            }
        }
        Record::Drop { key } => {
            let key = hex_id(key);
            room.queue.retain(|item| item.key != key);
        }
        // 新卷的接续标记：这卷自带全量队列，没有要接的东西。
        Record::Commit { .. } => {}
    }
    Ok(())
}

/// 重放这串记录能不能得到 `after`（只比队列与名册：元数据在 `state.json` 里）。
fn replays_to(before: &Room, records: &[Record], after: &Room, retention: u64) -> bool {
    let mut probe = before.clone();
    for record in records {
        if apply(&mut probe, record, retention).is_err() {
            return false;
        }
    }
    probe.queue.retain(|item| !item.waiting.is_empty());
    probe.queue == after.queue && probe.epoch == after.epoch
}

/// `queue` 里所有同 key 条目的等待位并集。
fn waiting_of(queue: &[Item], key: &Id) -> BTreeSet<Id> {
    queue
        .iter()
        .filter(|item| &item.key == key)
        .flat_map(|item| item.waiting.iter().cloned())
        .collect()
}

/// `before → after` 的增量记录；`None` 说明这次变化不能只用追加表达，调用方改成换卷。
///
/// 自检：把算出来的记录重放到 `before` 的副本上必须等于 `after`（队列与代次）。任何没想到的
/// 变化都会在这里落回换卷，而不是写出一卷读不回来的日志。
fn delta(before: &Room, after: &Room, retention: u64) -> Option<Vec<Record>> {
    if before.members != after.members
        || before.departed != after.departed
        || before.epoch != after.epoch
    {
        return None;
    }
    let order = active_order(after);
    let mut out = Vec::new();
    // 消失的条目：`before` 里多出来的那些 (key, 出生时刻)。
    let mut counts: BTreeMap<(Id, u64), usize> = BTreeMap::new();
    for item in &before.queue {
        *counts.entry((item.key.clone(), item.born())).or_default() += 1;
    }
    let mut fresh: Vec<&Item> = Vec::new();
    for item in &after.queue {
        match counts.get_mut(&(item.key.clone(), item.born())) {
            Some(left) if *left > 0 => *left -= 1,
            _ => fresh.push(item),
        }
    }
    let mut gone: Vec<&Item> = Vec::new();
    for item in &before.queue {
        if let Some(left) = counts.get_mut(&(item.key.clone(), item.born())) {
            if *left > 0 {
                *left -= 1;
                gone.push(item);
            }
        }
    }
    // 1. 消失的条目：等待位能由 Ack 清空的就发 Ack（重放时条目自己会被摘掉），清不空才发 Drop。
    for item in &gone {
        // 同一个 key 还有活着的条目时，Ack 会连带清掉它——这种（内容寻址下的重投残留）交给换卷。
        if after.queue.iter().any(|other| other.key == item.key) {
            return None;
        }
        let union = waiting_of(&before.queue, &item.key);
        let mut leaves = Vec::with_capacity(union.len());
        for who in &union {
            match leaf(&order, who) {
                Some(at) => leaves.push(at),
                None => {
                    leaves.clear();
                    break;
                }
            }
        }
        let key = digest(&item.key).ok()?;
        if leaves.is_empty() && !union.is_empty() {
            out.push(Record::Drop { key });
        } else {
            for at in leaves {
                out.push(Record::Ack { key, leaf: at });
            }
        }
    }
    // 2. 幸存条目的等待位：`before` 有、`after` 没有的成员 → Ack。
    let keys: BTreeSet<&Id> = after.queue.iter().map(|item| &item.key).collect();
    for key in keys {
        let was = waiting_of(&before.queue, key);
        let now = waiting_of(&after.queue, key);
        for who in was.difference(&now) {
            out.push(Record::Ack {
                key: digest(key).ok()?,
                leaf: leaf(&order, who)?,
            });
        }
    }
    // 3. 新增条目 → Post。
    for item in &fresh {
        out.push(Record::Post {
            key: digest(&item.key).ok()?,
            epoch: item.epoch,
            control: item.control,
            created: item.born(),
            bytes: u32::try_from(item.bytes).ok()?,
            waiting: bits(&order, &item.waiting),
        });
    }
    replays_to(before, &out, after, retention).then_some(out)
}

/// 元数据有没有变：变了就必须换卷（`state.json` 只在换卷时写）。
fn meta_differs(before: &Room, after: &Room) -> bool {
    before.owner != after.owner
        || before.epoch != after.epoch
        || before.last != after.last
        || before.members != after.members
        || before.departed != after.departed
        || before.tickets != after.tickets
        || before.seq != after.seq
}

/// `owner_seen` 该落盘了吗：房主每次连上都会刷新内存值，落盘按 [`OWNER_SEEN_FLUSH`] 节流。
pub(super) fn flush_due(room: &Room) -> bool {
    room.owner_seen.saturating_sub(room.owner_flush) >= OWNER_SEEN_FLUSH
}

/// 写 `state.json`（整份原子写）。它是状态文件的提交点：写完这一份，新的一卷日志才算数。
fn write_meta(dir: &Path, meta: &Meta) -> Result<()> {
    let bytes = json(meta)?;
    atomic(&dir.join(META), &bytes)?;
    #[cfg(test)]
    journal::counters::snapshot(bytes.len());
    Ok(())
}

/// 这次落盘走哪条路。
///
/// `Rewrite` 把换卷要写的两样东西（元数据与新日志卷的记录）在算 `plan` 时就造好：调用方通常
/// 在持全局锁算这一步（M25 要求写盘在锁外，而造字节只是 CPU）。
pub(super) enum Plan {
    /// 只追加这些记录。
    Append(Vec<Record>),
    /// 换卷：新的一卷（当前队列整份写成 `Post`）+ 新 `state.json`。
    Rewrite {
        epoch: u64,
        meta: Box<Meta>,
        records: Vec<Record>,
    },
    /// 降级：整房写回 v6 的 `state`（没有日志，也没有 `state.json`）。
    Legacy(Box<Room>),
}

/// 一个房间的落盘去向。
///
/// 正常是 [`Sink::Journal`]（`state.json` 提交点 + 追加日志卷）；v7 装载/迁移失败、旧 `state` 还能
/// 读时降级成 [`Sink::Legacy`]：状态改动整房写回 v6 的 `state`，日志不启用。下一次启动迁移成功
/// 就切回 `Journal`。
#[derive(Clone)]
pub(super) enum Sink {
    /// v7：`state.json` + `journal-<gen>.log`。
    Journal(Arc<Mutex<Journal>>),
    /// v6 读写（降级）：整房 `state`。
    Legacy,
}

impl Sink {
    /// 降级态：状态改动写回 v6 的整房 `state`。
    pub(super) fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy)
    }

    /// 本卷日志还带得动吗；降级态没有日志，永远不需要压缩。
    fn needs_compaction(&self) -> bool {
        match self {
            Self::Journal(journal) => journal.lock().needs_compaction(),
            Self::Legacy => false,
        }
    }
}

/// 落盘结果。
pub(super) struct Wrote {
    /// `state.json` 被重写了：调用方据此推进 `owner_flush`。
    pub(super) meta: bool,
}

/// 算这次落盘该走哪条路：元数据变了（名册、票据、代次、`seen` 环）、这卷日志该压缩了、或增量
/// 表达不出来，就换卷。
///
/// `flush` 为真时把 `owner_seen` 的节流也算进「元数据变了」（`sweep` 用它做每小时落盘，
/// `change` 不用：热路径不该因为房主连上来就重写整房）。
///
/// 降级态（[`Sink::Legacy`]）没有日志也没有 `state.json`：每次落盘都是整房写回 v6 的 `state`。
pub(super) fn plan(before: &Room, after: &Room, retention: u64, flush: bool, sink: &Sink) -> Plan {
    if sink.is_legacy() {
        return Plan::Legacy(Box::new(after.clone()));
    }
    if sink.needs_compaction() || meta_differs(before, after) || flush && flush_due(after) {
        return rewrite_plan(after);
    }
    match delta(before, after, retention) {
        Some(records) => Plan::Append(records),
        None => rewrite_plan(after),
    }
}

/// 换卷的字节：当前队列每一条一个 `Post`，位图按当前名册解释。
fn rewrite_plan(room: &Room) -> Plan {
    let (epoch, meta, records) = generation(room);
    Plan::Rewrite {
        epoch,
        meta: Box::new(meta),
        records,
    }
}

/// 一整代状态的材料：日志卷要写的 `Post` 记录（队列整份）与 `state.json` 的形状。
///
/// 建房、迁移、换卷都走这一份：三处的字节因此永远一致（迁移写成什么样，装载就重放出什么样）。
fn generation(room: &Room) -> (u64, Meta, Vec<Record>) {
    let order = active_order(room);
    let mut records = Vec::with_capacity(room.queue.len());
    for item in &room.queue {
        records.push(Record::Post {
            // 队列里的 key 是 64 位十六进制（`id()` 造的）；解不开只可能是内存被写坏。
            key: digest(&item.key).unwrap_or([0u8; 32]),
            epoch: item.epoch,
            control: item.control,
            created: item.born(),
            bytes: item.bytes.min(u32::MAX as usize) as u32,
            waiting: bits(&order, &item.waiting),
        });
    }
    (room.epoch, Meta::of(room, 0), records)
}

/// 一次落盘：blob、日志记录、必要的元数据。
///
/// - `Rewrite` → 新日志卷整份原子落盘 → `state.json`（提交点）→ 删旧卷。
/// - `Append` → 追加。`Post` 立刻 `sync`（回了 `Ok` 就必须已经在盘上），`Ack` 攒批。
/// - 摘掉条目对应的 blob 之前一定先 `sync`：日志比 blob 活得久，不能出现「日志里还有这条、
///   blob 已经没了」的悬挂条目（那会让长轮询对着一个不存在的文件空转）。
/// - 降级态（[`Sink::Legacy`]）→ 整房 `state` 原子写；blob 照旧先写、后删，v6 的 `state` 是唯一的
///   提交点，写坏了读者看到的仍是上一份完整状态。
pub(super) fn apply_plan(
    dir: &Path,
    sink: &Sink,
    plan: Plan,
    blobs: &[(Id, Vec<u8>)],
    removed: &[Id],
) -> Result<Wrote> {
    for (key, blob) in blobs {
        atomic(&dir.join(key), blob)?;
        #[cfg(test)]
        journal::counters::file(blob.len());
    }
    let mut wrote = Wrote { meta: false };
    match (sink, plan) {
        (Sink::Legacy, Plan::Legacy(room)) => {
            let bytes = legacy::bytes(&room, now())?;
            atomic(&dir.join(LEGACY), &bytes)?;
            #[cfg(test)]
            journal::counters::file(bytes.len());
            wrote.meta = true;
        }
        (Sink::Journal(journal), Plan::Append(records)) => {
            let mut journal = journal.lock();
            let posts = records
                .iter()
                .any(|record| matches!(record, Record::Post { .. }));
            journal.append(&records)?;
            if posts {
                journal.sync()?;
            } else {
                journal.sync_batched()?;
            }
        }
        (
            Sink::Journal(journal),
            Plan::Rewrite {
                epoch,
                meta,
                records,
            },
        ) => {
            let mut journal = journal.lock();
            journal.sync()?;
            rewrite(dir, &mut journal, epoch, *meta, &records)?;
            wrote.meta = true;
        }
        _ => return Err("落盘去向与计划不匹配".into()),
    }
    if !removed.is_empty() {
        if let Sink::Journal(journal) = sink {
            journal.lock().sync()?;
        }
        for key in removed {
            let _ = fs::remove_file(dir.join(key));
        }
    }
    Ok(wrote)
}

/// 换卷：新的一卷日志（给定记录）+ 新 `state.json`，成功后删旧卷。
///
/// 顺序是刻意的——新卷先整份原子落盘，`state.json` 后写（提交点），旧卷最后删。崩在中间只会
/// 留下「`state.json` 还指着旧卷、新卷是孤儿」，装载时按 `gen` 把孤儿卷删掉，队列一条不少。
fn rewrite(
    dir: &Path,
    journal: &mut Journal,
    epoch: u64,
    meta: Meta,
    records: &[Record],
) -> Result<()> {
    let old = Journal::path(dir, journal.gen());
    let gen = journal.gen() + 1;
    *journal = write_generation(dir, gen, epoch, meta, records)?;
    if old != Journal::path(dir, gen) {
        let _ = fs::remove_file(&old);
    }
    Ok(())
}

/// 写一整代状态：`journal-<gen>.log`（`Commit` + 队列整份的 `Post`，先同步落盘）+ `state.json`
/// （提交点）。返回打开着的新卷句柄。
fn write_generation(
    dir: &Path,
    gen: u64,
    epoch: u64,
    mut meta: Meta,
    records: &[Record],
) -> Result<Journal> {
    let mut journal = Journal::create(dir, gen, epoch)?;
    journal.append(records)?;
    journal.sync()?;
    meta.gen = gen;
    write_meta(dir, &meta)?;
    Ok(journal)
}

/// 一间新房子的第一份状态：`journal-1.log` + `state.json`。
pub(super) fn create(dir: &Path, room: &Room) -> Result<Journal> {
    let (epoch, meta, records) = generation(room);
    write_generation(dir, 1, epoch, meta, &records)
}

/// `journal-<gen>.log` 里的 `gen`；不是日志文件名返回 `None`。
fn journal_gen(name: &str) -> Option<u64> {
    name.strip_prefix("journal-")?
        .strip_suffix(".log")?
        .parse()
        .ok()
}

/// 装载一间 v7 房间：`state.json` + 日志重放。
///
/// 任何一步不对都返回错误、一个字节都不改（调用方据此把房间标成「状态损坏」而不是清空它）。
/// 唯一会动盘的地方是把日志尾巴上那条没写完的记录截掉（它还属于「崩溃前正在写的那条」）。
pub(super) fn load(dir: &Path, retention: u64) -> Result<(Room, Journal)> {
    let meta: Meta = parse(&fs::read(dir.join(META))?)?;
    if meta.v > V7 {
        return Err(format!(
            "房间状态版本 {} 高于本程序支持的 {V7}：不降级覆盖，请升级后再用",
            meta.v
        )
        .into());
    }
    let path = Journal::path(dir, meta.gen);
    if !path.exists() {
        return Err(format!("{} 指向的日志不存在", path.display()).into());
    }
    let bytes = fs::read(&path)?;
    let (records, cut) = journal::scan(&bytes, meta.gen, meta.epoch)?;
    let mut room = meta.room();
    for record in &records {
        apply(&mut room, record, retention)?;
    }
    room.queue.retain(|item| !item.waiting.is_empty());
    room.prune(now(), retention);
    // 别代的日志是换卷的残留（`state.json` 是提交点，它没指到的那一卷不算数）。
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if journal_gen(&name).is_some_and(|gen| gen != meta.gen) {
            let _ = fs::remove_file(entry.path());
        }
    }
    let end = cut.unwrap_or(bytes.len());
    let journal = Journal::adopt(dir, meta.gen, end, records.len() + 1)?;
    Ok((room, journal))
}

/// 降级装载：v7 直读或迁移失败后，直接读 v6 的整房 `state`（只读不改，见 [`legacy::load`]）。
pub(super) fn load_legacy(dir: &Path, retention: u64) -> Result<Room> {
    legacy::load(dir, retention)
}

/// 逐字段比对两间房，返回不同的字段名（迁移自检用；空集 = 一致）。
fn diff(a: &Room, b: &Room) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut check = |name: &'static str, same: bool| {
        if !same {
            out.push(name);
        }
    };
    check("owner", a.owner == b.owner);
    check("epoch", a.epoch == b.epoch);
    check("last", a.last == b.last);
    check("members", a.members == b.members);
    check("departed", a.departed == b.departed);
    check("tickets", a.tickets == b.tickets);
    check("seq", a.seq == b.seq);
    check("touched", a.touched == b.touched);
    check("owner_seen", a.owner_seen == b.owner_seen);
    check("queue", a.queue == b.queue);
    check("seen", a.seen == b.seen);
    out
}

/// v6 → v7 迁移：原地写出 `journal-1.log` + `state.json`，自检通过后把旧文件改名保留。
///
/// 失败时删掉本次写出的两个文件、旧 `state` 原样不动，错误里带出旧文件的路径；调用方据此
/// 降级到 [`load_legacy`]，而不是拒绝装载。
pub(super) fn migrate(dir: &Path, legacy: &[u8], retention: u64) -> Result<(Room, Journal)> {
    let path = dir.join(LEGACY);
    match migrate_inner(dir, legacy, retention) {
        Ok(loaded) => Ok(loaded),
        Err(e) => {
            let _ = fs::remove_file(dir.join(META));
            let _ = fs::remove_file(Journal::path(dir, 1));
            Err(format!("迁移失败（旧状态原样保留在 {}）：{e}", path.display()).into())
        }
    }
}

fn migrate_inner(dir: &Path, legacy: &[u8], retention: u64) -> Result<(Room, Journal)> {
    let mut room: Room = legacy::LegacyRoom::decode(legacy)?.room();
    // 先按当前保留期剪一遍：加载路径也会剪，两边剪完才逐字段可比。
    room.prune(now(), retention);
    create(dir, &room)?;
    // 自检：按新布局真读一遍，与内存里这份逐字段比对。对不上就不算迁移成功。
    let (loaded, journal) = load(dir, retention)?;
    let differs = diff(&room, &loaded);
    if !differs.is_empty() {
        return Err(format!("迁移自检不一致，这些字段与原状态不同：{differs:?}").into());
    }
    let kept = dir.join(LEGACY_KEPT);
    if !kept.exists() {
        fs::rename(dir.join(LEGACY), &kept)?;
    }
    Ok((loaded, journal))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RETENTION: u64 = 86400;

    fn id_of(n: u8) -> Id {
        format!("{n:064x}")
    }

    /// 三个活跃成员、代次 1、空队列的一间房：位图与叶子下标的用法都在这个名册上验。
    fn room() -> Room {
        Room {
            owner: id_of(1),
            epoch: 1,
            last: String::new(),
            members: [id_of(1), id_of(2), id_of(3)].into(),
            departed: Default::default(),
            tickets: Default::default(),
            seq: 0,
            queue: vec![],
            seen: Default::default(),
            touched: 1_000,
            owner_seen: 1_000,
            owner_flush: 1_000,
        }
    }

    fn post_at(at: u8, epoch: u64, created: u64, waiting: u32) -> Record {
        Record::Post {
            key: [at; 32],
            epoch,
            control: false,
            created,
            bytes: 7,
            waiting,
        }
    }

    /// 位图的第 i 位就是活跃名册（`members` 减 `departed`，字典序）里的第 i 个；`until` 按出生
    /// 时刻 + 当前保留期现算，`created` 原样还原。
    #[test]
    fn a_post_record_replays_its_waiting_bits_against_the_active_roster() {
        let mut room = room();
        // 位 0 与位 2 = 第 1 位与第 3 位成员（第 2 位不等待）。
        apply(&mut room, &post_at(9, 1, 2_000, 0b101), RETENTION).unwrap();
        assert_eq!(room.queue.len(), 1);
        let item = &room.queue[0];
        assert_eq!(item.key, hex_id(&[9u8; 32]));
        assert_eq!(item.epoch, 1);
        assert_eq!(item.bytes, 7);
        assert_eq!(item.created, Some(2_000));
        assert_eq!(item.until, 2_000 + RETENTION);
        assert_eq!(item.waiting, [id_of(1), id_of(3)].into());
    }

    /// 位图里有名册之外的位（日志写坏了）：装载报错，而不是把一条投递投给一个猜出来的人。
    #[test]
    fn a_bit_outside_the_roster_is_refused() {
        let mut room = room();
        let err = apply(&mut room, &post_at(9, 1, 2_000, 1 << 3), RETENTION)
            .expect_err("超出名册的等待位必须报错");
        assert!(err.to_string().contains("超出名册"), "{err}");
        assert!(room.queue.is_empty(), "坏记录不入队");
    }

    /// 一条 `Ack` 只清一个叶子的位；清空之后重放收尾会把它摘掉（队列里不再有它）。
    #[test]
    fn an_ack_record_clears_one_leaf_and_drops_the_emptied_item() {
        let mut room = room();
        apply(&mut room, &post_at(9, 1, 2_000, 0b101), RETENTION).unwrap();
        apply(
            &mut room,
            &Record::Ack {
                key: [9u8; 32],
                leaf: 0,
            },
            RETENTION,
        )
        .unwrap();
        assert_eq!(room.queue[0].waiting, [id_of(3)].into());
        apply(
            &mut room,
            &Record::Ack {
                key: [9u8; 32],
                leaf: 2,
            },
            RETENTION,
        )
        .unwrap();
        assert!(room.queue[0].waiting.is_empty(), "两个叶子都确认过");
        room.queue.retain(|item| !item.waiting.is_empty());
        assert!(room.queue.is_empty(), "等待位空了条目就消失");
    }

    /// `Drop` 把同 key 的条目全部摘掉（内容寻址下同一条密文可能被两条 cell 引用）。
    #[test]
    fn a_drop_record_removes_every_item_with_that_key() {
        let mut room = room();
        apply(&mut room, &post_at(9, 1, 2_000, 0b011), RETENTION).unwrap();
        apply(&mut room, &post_at(9, 1, 2_000, 0b110), RETENTION).unwrap();
        apply(&mut room, &post_at(8, 1, 2_000, 0b001), RETENTION).unwrap();
        assert_eq!(room.queue.len(), 3);
        apply(&mut room, &Record::Drop { key: [9u8; 32] }, RETENTION).unwrap();
        assert_eq!(room.queue.len(), 1, "别的 key 不受牵连");
        assert_eq!(room.queue[0].key, hex_id(&[8u8; 32]));
    }

    /// 队列没变就不产出任何记录（sweep 每轮都跑，幂等靠这一条），也不换卷。
    #[test]
    fn an_unchanged_queue_produces_no_records() {
        let mut room = room();
        apply(&mut room, &post_at(9, 1, 2_000, 0b010), RETENTION).unwrap();
        let before = room.clone();
        let sink = Sink::Journal(Journal::memory());
        match plan(&before, &room, RETENTION, true, &sink) {
            Plan::Append(records) => assert!(records.is_empty(), "没有变化就没有记录"),
            Plan::Rewrite { .. } => panic!("没有变化不该换卷"),
            Plan::Legacy(_) => panic!("v7 房间不该写整房 v6 状态"),
        }
    }

    /// 一次 `Ack` 的增量就是一条 42 B 的记录；重放到副本上等于落定后的队列。
    #[test]
    fn the_delta_of_one_ack_is_a_single_ack_record() {
        let mut before = room();
        apply(&mut before, &post_at(9, 1, 2_000, 0b110), RETENTION).unwrap();
        let mut after = before.clone();
        after.queue[0].waiting.remove(&id_of(3));
        let records = delta(&before, &after, RETENTION).expect("这次变化可以只用追加表达");
        assert_eq!(
            records,
            vec![Record::Ack {
                key: [9u8; 32],
                leaf: 2,
            }],
            "第 3 位成员的确认 = 叶子下标 2"
        );
        let mut replayed = before.clone();
        for record in &records {
            apply(&mut replayed, record, RETENTION).unwrap();
        }
        assert_eq!(replayed.queue, after.queue);
    }

    /// `seen` 环：先进先出，满了覆盖最老的一条；落盘形态能原样还原。
    #[test]
    fn the_seen_ring_evicts_the_oldest_and_round_trips() {
        let mut ring = SeenRing::default();
        for i in 0..SEEN_RING as u64 {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&i.to_le_bytes());
            ring.push(key);
        }
        assert_eq!(ring.len(), SEEN_RING);
        let mut extra = [0u8; 32];
        extra[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        ring.push(extra);
        assert_eq!(ring.len(), SEEN_RING, "条数不变");
        assert!(ring.contains(&extra));
        let mut oldest = [0u8; 32];
        oldest[..8].copy_from_slice(&0u64.to_le_bytes());
        assert!(!ring.contains(&oldest), "最老的一条被覆盖");
        let restored = SeenRing::from_ids(&ring.ids());
        assert_eq!(restored.len(), ring.len());
        assert_eq!(restored.ids(), ring.ids(), "落盘形态往返");
        assert!(restored.contains(&extra), "最新的一条还在");
    }
}

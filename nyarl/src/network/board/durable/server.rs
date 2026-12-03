#[cfg(test)]
use super::stats;
use super::*;
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tokio::sync::{watch, Notify};

mod catchup;
mod dissolve;
mod journal;
mod pending;
mod state;

use catchup::{claim_bytes, room_bytes};
use journal::Journal;
use state::{atomic, clean_files, SeenRing};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Ticket {
    until: u64,
    claim: Option<(Id, String)>,
    /// 提交申请的时刻（秒）。老状态文件没有这一项：缺了按 0 读，排在待批队列最前面。
    #[serde(default)]
    claimed_at: u64,
    /// 旧格式票据：旧客户端发 `Ticket{tag}` 不申报时效，中继按 600 秒记并标成旧票。
    #[serde(default)]
    old: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Item {
    key: Id,
    epoch: u64,
    control: bool,
    until: u64,
    bytes: usize,
    waiting: BTreeSet<Id>,
    /// 投递时刻（秒）。老状态文件里没有这一项：`None` 按老规则从 `until` 反推，见 [`Item::born`]。
    #[serde(default)]
    created: Option<u64>,
}
impl Item {
    /// 投递时刻（秒）。老版本的状态文件只记到期时间，而当年的普通投递一律按 [`DAY`] 保留，
    /// 所以 `until - DAY` 就是它的出生时刻：升级后的第一轮 sweep 按真实年龄算，不会把既有
    /// 消息整批判成过期。
    fn born(&self) -> u64 {
        self.created
            .unwrap_or_else(|| self.until.saturating_sub(DAY))
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct Room {
    owner: Id,
    epoch: u64,
    last: Id,
    members: BTreeSet<Id>,
    departed: BTreeSet<Id>,
    tickets: BTreeMap<Id, Ticket>,
    /// 待批视图的版本号：票据或 claim 一变就加一；`Command::Pending{have}` 靠它判断
    /// 「自上次看到的以来有没有变」。老状态文件没有这一项，缺省 0。
    #[serde(default)]
    seq: u64,
    queue: Vec<Item>,
    /// 内容去重：8192 条定长环（裁定 §3）。满了覆盖最老的一条，不再随每条消息重写整房状态。
    seen: SeenRing,
    /// H6b：最后一次有意义活动（建房、入群、轮换、投递、确认、成员变更）的秒级时间戳。
    /// 老状态文件没有这个字段，读入时按「现在」算：升级后的首次 sweep 不会顺手删掉既有房间，
    /// 而是从那一刻起重新计 1 小时静置。
    #[serde(default = "now")]
    touched: u64,
    /// 房主最后一次在中继上被验证的时刻（秒）。只在 `who == owner` 的 `change`/`peek` 与建房时
    /// 刷新：成员活跃不续命（产品口径是房主）。老状态文件没有这一项，按「现在」读入。
    #[serde(default = "now")]
    owner_seen: u64,
    /// `owner_seen` 上一次落盘的时刻（秒）。不序列化：内存值每次请求都刷新，落盘按
    /// [`OWNER_SEEN_FLUSH`] 节流；`Hub::open` 读入时取盘上的 `owner_seen`。
    #[serde(skip)]
    owner_flush: u64,
}
impl Room {
    /// 按时间与预算剪除：票据、投递、control 包、内容去重表（设计 §8 的六步）。
    ///
    /// 1 票据按 `until`；2 普通投递按 `created + 当前保留期` 现算到期，所以改配置对既有消息
    /// 同样生效；3–5 control 包只按 [`Room::evict_control`] 选出的「(成员, 代次) 组」整组走，
    /// 不再按条数单独丢包；6 去重表按 `until`。
    fn prune(&mut self, t: u64, retention: u64) {
        let tickets = self.tickets.len();
        self.tickets.retain(|_, v| v.until > t);
        if self.tickets.len() != tickets {
            self.seq = self.seq.wrapping_add(1);
        }
        for item in self.queue.iter_mut().filter(|i| !i.control) {
            // 出生时刻算一次就写回（老状态文件只有 `until`，反推过一次之后就该固定下来，
            // 否则每轮扫都会再往后挪一整天，既删不掉也每轮都改写 state）。
            let born = item.born();
            item.created = Some(born);
            item.until = born.saturating_add(retention);
        }
        // 2. 到期的普通条目当场删（先删消息、后删密钥），留到最后的收尾 retain 会晚一步。
        self.queue.retain(|i| i.control || i.until > t);
        // 3–5. control 包只按 (成员, 代次) 整组走：先摘该成员在该代的等待位，再删包。
        self.evict_control(t, retention, catchup::B_CONTROL);
        self.queue.retain(|i| !i.waiting.is_empty() && i.until > t);
    }
    fn active(&self, who: &str) -> bool {
        self.members.contains(who) && !self.departed.contains(who)
    }
}
/// 老版本普通投递的保留时长（秒）：只在反推老状态文件的出生时刻时用（见 [`Item::born`]）。
const DAY: u64 = 86400;
struct Stored {
    room: Room,
    signal: watch::Sender<u64>,
    /// 同一房间的写入串行锁：内存变更与落盘都在它之内，全局锁不参与 IO（M25）。
    io: Arc<Mutex<()>>,
    /// 本房的追加日志句柄：热路径（`Post`/`Ack`）只往它后面追加记录。
    journal: Arc<Mutex<Journal>>,
}
/// 全局磁盘配额缺省值；实际值从 <root>/quota.json 的 {"total_bytes": N} 读（设计 §5.2）。
const DEFAULT_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// 消息保留期的产品口径：24 小时。实际值从 <root>/quota.json 的 `retention_hours` 读。
///
/// 缺省值与老版本的 [`DAY`] 相等：没有 quota.json 的部署升级后行为一字不变，既有消息既
/// 不会提前消失，也不会白多留。
const DEFAULT_RETENTION_HOURS: u64 = 24;
/// 保留期缺省值的秒数。
const DEFAULT_RETENTION: u64 = DEFAULT_RETENTION_HOURS * 3600;
/// 保留期上界（一年）：再大的值没有实际意义，按非法值回落缺省。
const MAX_RETENTION_HOURS: u64 = 365 * 24;
const MAX_ROOMS: usize = 128;
/// H6a：同一创建者最多同时持有 8 个未回收房间。现行协议里房间 id 由创建者身份密钥唯一
/// 确定（`cipher::Public::room`），一个 who 线上只可能有一个房间，这一层是纵深防御；真正
/// 缓解 H6 的是 [`RECYCLE_IDLE`] 的空置回收。取 8：一个正常用户的群远不到 10 个。
const MAX_ROOMS_PER_CREATOR: usize = 8;
const MAX_QUEUE: usize = 1024;
/// 单房配额 512 MiB：两人各发一个 128 MiB 文件，在途约 342 MiB blob（333 MiB 数据 + 哨兵帧开销），
/// 留 170 MiB 给文字消息与收尾写入（设计 §2.5）。
const MAX_ROOM_BYTES: usize = 512 * 1024 * 1024;
/// quota.json 的形状：`total_bytes` 与 `retention_hours`，两项各自独立 —— 某一项写坏只让
/// 那一项回落缺省，另一项照旧生效。
#[derive(Default, Deserialize)]
struct Quota {
    #[serde(default)]
    total_bytes: Option<u64>,
    /// 用 `Value` 接：要区分「没写」与「写了但不是正整数」，后者留一行 stderr。
    #[serde(default)]
    retention_hours: Option<serde_json::Value>,
    /// 同上：`0` = 关闭解散，`1..=3650` = 生效，其余回落 14 天。
    #[serde(default)]
    dissolve_days: Option<serde_json::Value>,
}
/// 读全局配额、消息保留期与解散宽限期：没有文件、文件读不了、整份解析不了都按缺省，只留一行
/// stderr（设计 §5.2）。返回 `(全局字节配额, 保留期秒数, 解散宽限期秒数)`。
fn quota(root: &Path) -> (u64, u64, u64) {
    let path = root.join("quota.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (DEFAULT_TOTAL_BYTES, DEFAULT_RETENTION, DEFAULT_DISSOLVE);
        }
        Err(e) => {
            eprintln!(
                "读取 {} 失败（{e}），全局配额与保留期按缺省值处理",
                path.display()
            );
            return (DEFAULT_TOTAL_BYTES, DEFAULT_RETENTION, DEFAULT_DISSOLVE);
        }
    };
    let (total, retention, dissolve) = match parse::<Quota>(&bytes) {
        Ok(q) => (q.total_bytes, q.retention_hours, q.dissolve_days),
        Err(e) => {
            eprintln!(
                "{} 解析失败（{e}），全局配额与保留期按缺省值处理",
                path.display()
            );
            return (DEFAULT_TOTAL_BYTES, DEFAULT_RETENTION, DEFAULT_DISSOLVE);
        }
    };
    let total = match total {
        Some(n) if n > 0 => n,
        _ => {
            eprintln!(
                "{} 的 total_bytes 为 0 或缺失，全局配额按缺省值处理",
                path.display()
            );
            DEFAULT_TOTAL_BYTES
        }
    };
    (
        total,
        retention_secs(retention.as_ref(), &path),
        dissolve::secs(dissolve.as_ref(), &path),
    )
}
/// 保留期秒数。`retention_hours` 缺失、不是整数、为 0、超过一年都回落缺省并留一行 stderr
/// —— 与 `total_bytes` 同一条规矩：写坏了按缺省，不让中继起不来。
fn retention_secs(value: Option<&serde_json::Value>, path: &Path) -> u64 {
    let hours = match value {
        None => DEFAULT_RETENTION_HOURS,
        Some(value) => match value.as_u64() {
            Some(hours) if (1..=MAX_RETENTION_HOURS).contains(&hours) => hours,
            _ => {
                eprintln!(
                    "{} 的 retention_hours 无效（{value}），保留期按缺省值 {DEFAULT_RETENTION_HOURS} 小时处理",
                    path.display()
                );
                DEFAULT_RETENTION_HOURS
            }
        },
    };
    hours * 3600
}
/// H13：长轮询等待者达到该数才启动驱逐，给新连接留 4 个许可余量（全局许可 64，见 board.rs）。
const WAITERS_SOFT_MAX: usize = 60;
/// H13：一次驱逐降到该数，约留 8 个空闲许可。正常用户远达不到。
const WAITERS_EVICT_TO: usize = 56;
/// H6b：空置多久才算可回收。邀请票据、投递票据的期限都在分钟级（600 s 与 DAY），1 小时
/// 远大于前者，所以「连续 1 小时无活动」的房间只可能是用完就丢的空壳或彻底放弃的群。
const RECYCLE_IDLE: u64 = 3600;
/// `owner_seen` 的落盘节流（秒）：房主每次 `peek` 都刷新内存值，但最多每小时写一次 `state`。
const OWNER_SEEN_FLUSH: u64 = 3600;
/// `dissolve_days` 缺省值（秒），用于 quota.json 缺省与解析失败。
const DEFAULT_DISSOLVE: u64 = dissolve::DEFAULT_DAYS * DAY;
/// 长轮询心跳（秒）：到点回到循环顶部再 `peek` 一次，不产出回复，只为刷新房主的 `owner_seen`。
const HEARTBEAT: u64 = 60;
/// H6a/H6b：只有「确定无用」的房间可回收——队列空、没有未过期票据、名册里没有已确认成员、
/// 且最后活动已超过 [`RECYCLE_IDLE`]。已确认成员 = 除 owner 以外还在名册里的人：一个成员
/// 只能经 Join 认领票据、再由 owner 的 Rotate 推进 epoch 后才能进名册；它们还在，就说明群在用。
fn recyclable(r: &Room, t: u64, retention: u64) -> bool {
    let mut probe = r.clone();
    probe.prune(t, retention);
    probe.queue.is_empty()
        && probe.tickets.is_empty()
        && probe.members.iter().all(|m| *m == probe.owner)
        && t.saturating_sub(probe.touched) > RECYCLE_IDLE
}
pub(in crate::network::board) struct Hub {
    root: PathBuf,
    /// 全局磁盘配额，启动时读 quota.json
    total: u64,
    /// 普通消息的保留期（秒），启动时读 quota.json 的 `retention_hours`
    retention: u64,
    rooms: Mutex<BTreeMap<Id, Stored>>,
    /// 房主多久没连上中继就解散房间（秒），启动时读 quota.json 的 `dissolve_days`；0 = 关闭。
    grace: u64,
    /// 墓碑：房间号 → 解散记录。插入只在持有 `rooms` 锁时做（`sweep` 与 `Hub::open`）。
    tombs: Mutex<BTreeMap<Id, dissolve::Tombstone>>,
    /// 上一轮 sweep 的中继墙钟（秒）：本轮比它早就说明时钟回退了，跳过本轮解散判定。
    swept: AtomicU64,
    /// 所有房间队列字节数之和（含 control），只在持有 rooms 锁时更新（M26）。
    used: AtomicU64,
    /// 装载时状态坏掉（迁移失败、日志缺失、版本更高）的房间号：不装载、不重建，只报错。
    broken: BTreeSet<Id>,
    /// 其中 control 条目的字节之和：控制面单独一本账（设计 §4.3）。
    used_control: AtomicU64,
    _lock: fs::File,
    /// H13：长轮询等待者登记表（登记序号 → 唤醒器）；只在过载时按序号从小到大驱逐。
    waiters: Mutex<BTreeMap<u64, Arc<Notify>>>,
    next_waiter: AtomicU64,
}
/// H13：等待者登记的注销守卫；投递、出错、对端关闭、被驱逐四条退出路径都会摘掉自己。
struct WaiterGuard(Arc<Hub>, u64);
impl Drop for WaiterGuard {
    fn drop(&mut self) {
        self.0.waiters.lock().remove(&self.1);
    }
}
impl Hub {
    pub fn open(root: PathBuf) -> Result<Arc<Self>> {
        fs::create_dir_all(&root)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("service.lock"))?;
        lock.try_lock().map_err(|_| "已有中继在使用这个数据目录")?;
        // 先装载墓碑（顺带清过期/超限），再扫房间目录：有墓碑的房间目录是「墓碑写了、目录没删」
        // 的崩溃残留，直接清掉，别让它带着旧的 `owner_seen` 复活。
        let tombs = dissolve::adopt(&root);
        // 配额先读：日志重放要用保留期把 `until` 现算出来。
        let (total, retention, grace) = quota(&root);
        let mut rooms = BTreeMap::new();
        let mut broken = BTreeSet::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if !valid_id(&name) {
                continue;
            }
            let dir = entry.path();
            if tombs.contains_key(&name) {
                dissolve::erase(&dir)?;
                continue;
            }
            let has_meta = dir.join(state::META).exists();
            let has_legacy = dir.join(state::LEGACY).exists();
            if !has_meta && !has_legacy {
                clean_files(&dir, &BTreeSet::new())?;
                continue;
            }
            // v7 直读；只有 v6 的整房 `state` 才走迁移。两种失败都只报错、不动原有文件。
            let loaded = if has_meta {
                state::load(&dir, retention)
            } else {
                match fs::read(dir.join(state::LEGACY)) {
                    Ok(bytes) => state::migrate(&dir, &bytes, retention),
                    Err(e) => Err(Error::from(format!(
                        "读取 {} 失败：{e}",
                        dir.join(state::LEGACY).display()
                    ))),
                }
            };
            match loaded {
                Ok((room, journal)) => {
                    rooms.insert(
                        name,
                        Stored {
                            room,
                            signal: watch::channel(0).0,
                            io: Arc::new(Mutex::new(())),
                            journal: Arc::new(Mutex::new(journal)),
                        },
                    );
                }
                Err(e) => {
                    // 不装载、不删除、不重建：客人看到的是「状态损坏」，不是「房间不存在」——
                    // 后者会让建房路径拿新状态盖掉还能救的数据（§5.2.2）。
                    eprintln!("房间 {name} 的状态无法装载（{e}），原文件保持不动");
                    broken.insert(name);
                }
            }
        }
        let used = rooms.values().map(|s: &Stored| room_bytes(&s.room)).sum();
        let control = rooms
            .values()
            .map(|s: &Stored| catchup::figures(&s.room).1)
            .sum();
        let hub = Arc::new(Self {
            root,
            total,
            retention,
            grace,
            tombs: Mutex::new(tombs),
            swept: AtomicU64::new(0),
            rooms: Mutex::new(rooms),
            used: AtomicU64::new(used),
            used_control: AtomicU64::new(control),
            _lock: lock,
            waiters: Mutex::new(BTreeMap::new()),
            next_waiter: AtomicU64::new(0),
            broken,
        });
        hub.sweep()?;
        Ok(hub)
    }
    /// 房间的状态文件坏了（迁移失败、日志缺失、版本更高）：拒绝服务而不是当它不存在。
    ///
    /// 返回的错误文案让运维看得见「文件还在哪」，也让建房路径不能拿一份新状态盖掉它。
    fn damaged(&self, room: &Id) -> Option<Error> {
        self.broken.contains(room).then(|| {
            Error::from(format!(
                "房间状态损坏，需要人工处理（{}）",
                self.root.join(room).display()
            ))
        })
    }
    /// 全房间字节记账：总量与 control 子账一起更新，只在持有 rooms 锁时调用。
    fn account(&self, before: (u64, u64), after: (u64, u64)) {
        for (counter, (old, new)) in [
            (&self.used, (before.0, after.0)),
            (&self.used_control, (before.1, after.1)),
        ] {
            if new >= old {
                counter.fetch_add(new - old, Ordering::Relaxed);
            } else {
                counter.fetch_sub(old - new, Ordering::Relaxed);
            }
        }
    }
    /// H13：登记一个长轮询等待者，返回其登记序号与唤醒器。
    fn register_waiter(&self) -> (u64, Arc<Notify>) {
        let id = self.next_waiter.fetch_add(1, Ordering::Relaxed);
        let wake = Arc::new(Notify::new());
        self.waiters.lock().insert(id, wake.clone());
        (id, wake)
    }
    /// H13：压力触发的驱逐——只在等待者压满连接许可（>= WAITERS_SOFT_MAX）时启动，
    /// 按登记序号从小到大通知最老的若干个，一次降到 WAITERS_EVICT_TO；正常空闲不触发。
    pub(in crate::network::board) fn evict_waiters(&self) -> usize {
        let mut all = self.waiters.lock();
        if all.len() < WAITERS_SOFT_MAX {
            return 0;
        }
        let mut kicked = 0;
        while all.len() > WAITERS_EVICT_TO {
            let Some((_, wake)) = all.pop_first() else {
                break;
            };
            wake.notify_one();
            kicked += 1;
        }
        kicked
    }
    /// 名册查询：房间存在且 `who` 仍在 active 名册里（语义同 [`Room::active`]）；房间不存在、
    /// 已离场都返回 false。NYB4 数据面管道的准入用它（设计 §2.1），不碰任何 NYB3 处理路径。
    pub(crate) fn roster_contains(&self, room: &Id, who: &str) -> bool {
        self.rooms
            .lock()
            .get(room)
            .is_some_and(|stored| stored.room.active(who))
    }
    pub fn sweep(&self) -> Result<()> {
        // 锁内只做过期剪除、回收判定与记账，写盘与文件清理在锁外按房间串行进行（M25）。
        let mut jobs: Vec<(
            Id,
            watch::Sender<u64>,
            Arc<Mutex<()>>,
            Arc<Mutex<Journal>>,
            Option<BTreeSet<(Id, u64)>>,
        )> = Vec::new();
        let mut doomed: Vec<(Id, Arc<Mutex<()>>, &'static str)> = Vec::new();
        let t = now();
        {
            let mut all = self.rooms.lock();
            // H6b：启动时（`Hub::open` 末尾的第一次 sweep）与周期性 sweep 走同一条判定。
            let swept = dissolve::sweep(self, &mut all, t);
            // 全局控制面超 `total / 4`：跳房间按最老优先整组摘（设计 §4.3），控制面先让步。
            let over = catchup::over_cap(all.iter().map(|(id, s)| (id, &s.room)), self.total / 4);
            for (id, stored) in all.iter() {
                jobs.push((
                    id.clone(),
                    stored.signal.clone(),
                    stored.io.clone(),
                    stored.journal.clone(),
                    over.get(id).cloned(),
                ));
            }
            doomed.extend(swept);
        }
        // 回收/解散的房间在它自己的串行锁内销毁，与 change 的加锁顺序一致（本房锁 → 全局锁）。
        for (id, io, reason) in doomed {
            let _io = io.lock();
            self.retire(&id)?;
            eprintln!("已销毁房间（reason={reason}）：{id}");
        }
        // 每间房：本房串行锁内「剪枝 → 算增量 → 落盘 → 换内存 → 清无关 blob」。剪枝与落盘在
        // 同一把本房锁内，所以日志里记录的顺序就是内存变化的顺序。
        for (id, signal, io, journal, evict) in jobs {
            let dir = self.root.join(&id);
            let _io = io.lock();
            let (plan, removed, keep, dirty) = {
                let mut all = self.rooms.lock();
                let Some(stored) = all.get_mut(&id) else {
                    continue;
                };
                let before = stored.room.clone();
                // 保留期改过（`until` 被现算成新值）也算脏：否则内存里留着旧到期时间，落盘的
                // `state.json` 与重启后读回来的不是同一份。
                stored.room.prune(t, self.retention);
                if let Some(gone) = &evict {
                    stored.room.evict_groups(gone);
                }
                let dirty = stored.room.queue.len() != before.queue.len()
                    || stored.room.tickets.len() != before.tickets.len()
                    || stored
                        .room
                        .queue
                        .iter()
                        .zip(&before.queue)
                        .any(|(a, b)| a.key != b.key || a.until != b.until)
                    // 房主的 `owner_seen` 刷新过且离上次落盘满 1 小时，也算脏。
                    || state::flush_due(&stored.room);
                if dirty {
                    self.account(catchup::figures(&before), catchup::figures(&stored.room));
                }
                let removed: Vec<Id> = before
                    .queue
                    .iter()
                    .filter(|i| !stored.room.queue.iter().any(|n| n.key == i.key))
                    .map(|i| i.key.clone())
                    .collect();
                let keep: BTreeSet<Id> = stored.room.queue.iter().map(|i| i.key.clone()).collect();
                let plan = dirty.then(|| {
                    state::plan(
                        &before,
                        &stored.room,
                        self.retention,
                        true,
                        journal.lock().needs_compaction(),
                    )
                });
                (plan, removed, keep, dirty)
            };
            if let Some(plan) = plan {
                if state::apply_plan(&dir, &journal, plan, &[], &removed)?.meta {
                    let mut all = self.rooms.lock();
                    if let Some(stored) = all.get_mut(&id) {
                        stored.room.owner_flush = stored.room.owner_seen;
                    }
                }
            }
            if dir.is_dir() {
                let keep: BTreeSet<&str> = keep.iter().map(|k| k.as_str()).collect();
                clean_files(&dir, &keep)?;
            }
            if dirty {
                signal.send_modify(|x| *x = x.wrapping_add(1));
            }
        }
        self.prune_tombs();
        Ok(())
    }
    fn peek(&self, q: &Request) -> Result<(Option<Reply>, Option<watch::Receiver<u64>>)> {
        enum Picked {
            Reply(Reply),
            Entry { key: Id, epoch: u64, control: bool },
            Empty,
        }
        // 锁内只做判定与订阅，投递内容在锁外读：慢盘不再拖住其它房间（M25）。
        let (picked, rx) = {
            let mut all = self.rooms.lock();
            let Some(stored) = all.get_mut(&q.room) else {
                // 房间不在：有墓碑回 `Dissolved`，状态坏掉就报「损坏」，都没有才是真不存在。
                if let Some(e) = self.damaged(&q.room) {
                    return Err(e);
                }
                return match self.buried(&q.room) {
                    Some(reply) => Ok((Some(reply), None)),
                    None => Err("房间不存在".into()),
                };
            };
            // 房主的每次 peek（含长轮询里 60 秒心跳回来的那次）都证明「它连上了」。
            dissolve::touch(&mut stored.room, &q.who);
            let r = &stored.room;
            let who = &q.who;
            let start = match &q.cmd {
                Command::NextAfter { key } => r
                    .queue
                    .iter()
                    .position(|i| !i.control && i.key == *key && i.waiting.contains(who))
                    .map_or(0, |i| i + 1),
                _ => 0,
            };
            let picked = if let Command::Pending { have } = &q.cmd {
                // 房主的待批队列：`have` 与自己看到的一致就挂起，不一致（或首次）立刻给全量。
                if who != &r.owner {
                    Picked::Reply(Reply::Error("操作未获授权".into()))
                } else if matches!(have, Some(h) if *h == r.seq) {
                    Picked::Empty
                } else {
                    let (items, invites) = pending::view(r, now());
                    Picked::Reply(Reply::Pending {
                        seq: r.seq,
                        items,
                        invites,
                    })
                }
            } else if !r.active(who) {
                if r.tickets
                    .values()
                    .any(|t| t.until > now() && t.claim.as_ref().is_some_and(|x| &x.0 == who))
                {
                    Picked::Empty
                } else {
                    Picked::Reply(Reply::Removed)
                }
            } else if let Some(i) = r.queue[start..]
                .iter()
                .find(|i| i.waiting.contains(who) && i.until > now())
            {
                Picked::Entry {
                    key: i.key.clone(),
                    epoch: i.epoch,
                    control: i.control,
                }
            } else if who == &r.owner {
                if let Some(x) = r.departed.iter().find(|x| *x != who) {
                    Picked::Reply(Reply::Departure { who: x.clone() })
                } else if let Some((tag, member, request)) = pending::legacy(r, now()) {
                    // 只给旧格式（600 秒）票据走这条通道：旧客户端只认 `Reply::Join`，硬拒等于
                    // 把「旧房主 + 新中继」锁死（不硬拒、不再互踢）。新票据一律走 `Pending`。
                    Picked::Reply(Reply::Join {
                        tag,
                        who: member,
                        request,
                        old: true,
                    })
                } else {
                    Picked::Empty
                }
            } else {
                Picked::Empty
            };
            (picked, Some(stored.signal.subscribe()))
        };
        let reply = match picked {
            Picked::Reply(reply) => Some(reply),
            Picked::Empty => None,
            Picked::Entry {
                key,
                epoch,
                control,
            } => match fs::read_to_string(self.root.join(&q.room).join(&key)) {
                Ok(blob) => Some(Reply::Entry {
                    key,
                    epoch,
                    control,
                    blob,
                }),
                // 文件已被并发清理（这条投递刚被确认或已过期）：等下一次通知重试。
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            },
        };
        Ok((reply, rx))
    }
    fn change(&self, q: &Request) -> Result<Reply> {
        let dir = self.root.join(&q.room);
        if let Command::Create { owner } = &q.cmd {
            if owner.ed != q.who || owner.room()? != q.room {
                return Err("房间身份无效".into());
            }
            // 房间号不复用：墓碑还在就拒绝建房，客户端拿到 `Dissolved` 后换新密钥重建。
            if let Some(reply) = self.buried(&q.room) {
                return Ok(reply);
            }
            // 状态文件损坏的房间不重建：重建会拿空状态盖掉还能救的数据。
            if let Some(e) = self.damaged(&q.room) {
                return Err(e);
            }
            // 创建也走「先取本房串行锁、再登记」的顺序，避免空快照覆盖并发写入（M25）。
            let io = Arc::new(Mutex::new(()));
            let mut recycled = None;
            {
                let _io = io.lock();
                {
                    let mut all = self.rooms.lock();
                    if all.contains_key(&q.room) {
                        return Ok(Reply::Ok);
                    }
                    // H6a：按创建者计房，同一人最多同时持有 MAX_ROOMS_PER_CREATOR 个未回收房间。
                    if all.values().filter(|s| s.room.owner == q.who).count()
                        >= MAX_ROOMS_PER_CREATOR
                    {
                        return Err("建房配额已满：同一创建者最多同时持有 8 个未回收房间".into());
                    }
                    if all.len() >= MAX_ROOMS {
                        // H6a：撞上限时只回收「确定无用」的房间，活跃房间一律不动。
                        let t = now();
                        let victim = all
                            .iter()
                            .find(|(_, s)| recyclable(&s.room, t, self.retention))
                            .map(|(id, _)| id.clone());
                        let Some(victim) = victim else {
                            return Err("中继房间已满，且没有可回收的空置房间".into());
                        };
                        let old = all.remove(&victim).ok_or("房间不存在")?;
                        self.account(catchup::figures(&old.room), (0, 0));
                        dissolve::bury(&self.tombs, &victim, RECYCLED, t, old.room.owner_seen);
                        recycled = Some((victim, old.io));
                    }
                    let t = now();
                    let r = Room {
                        owner: q.who.clone(),
                        epoch: 0,
                        last: String::new(),
                        members: [q.who.clone()].into(),
                        departed: Default::default(),
                        tickets: Default::default(),
                        seq: 0,
                        queue: vec![],
                        seen: Default::default(),
                        touched: t,
                        owner_seen: t,
                        owner_flush: t,
                    };
                    // 日志卷与 `state.json` 在这里就地建好（建房是冷路径，且登记房间之前必须拿到
                    // 日志句柄）。失败时内存一行不改。
                    let journal = state::create(&dir, &r)?;
                    all.insert(
                        q.room.clone(),
                        Stored {
                            room: r,
                            signal: watch::channel(0).0,
                            io: io.clone(),
                            journal: Arc::new(Mutex::new(journal)),
                        },
                    );
                }
            }
            if let Some((victim, victim_io)) = recycled {
                // 回收的空置房间在它自己的串行锁内销毁，不阻塞其它房间。
                let _g = victim_io.lock();
                self.retire(&victim)?;
                eprintln!("已销毁房间（reason={RECYCLED}）：{victim}");
            }
            return Ok(Reply::Ok);
        }
        // 本房句柄：顺序恒为「本房串行锁 → 全局锁」，后续 IO 不再持有全局锁（M25）。
        let io = {
            let all = self.rooms.lock();
            let Some(stored) = all.get(&q.room) else {
                // 有墓碑就是「已解散/已回收」；状态坏掉报「损坏」；都没有才是真不存在。
                if let Some(e) = self.damaged(&q.room) {
                    return Err(e);
                }
                return match self.buried(&q.room) {
                    Some(reply) => Ok(reply),
                    None => Err("房间不存在".into()),
                };
            };
            stored.io.clone()
        };
        let _io = io.lock();
        let mut all = self.rooms.lock();
        let stored = all.get_mut(&q.room).ok_or("房间不存在")?;
        let old_bytes = room_bytes(&stored.room);
        // 房主身份在这里被验证过就算「连上了」：被拒的请求也续命，成员活动不刷新。
        dissolve::touch(&mut stored.room, &q.who);
        let mut r = stored.room.clone();
        let t = now();
        r.prune(t, self.retention);
        let who = &q.who;
        let is_owner = who == &r.owner && r.active(who);
        let mut added = Vec::new();
        match &q.cmd {
            Command::Ticket { tag, ttl_secs } if is_owner && valid_id(tag) => {
                pending::issue(&mut r, tag, *ttl_secs, t)?;
            }
            Command::Dismiss { tag } if is_owner => {
                if r.tickets.remove(tag).is_some() {
                    r.seq = r.seq.wrapping_add(1);
                }
            }
            Command::Join { tag, request } => {
                // 过期票据已经被上一行 `prune` 删掉了；用剪枝前那份记账区分「过期」与「无效」。
                let before = stored.room.tickets.get(tag);
                pending::join(&mut r, before, who, tag, request, t)?;
            }
            Command::Rotate {
                previous,
                token,
                add,
                remove,
                packets,
            } if is_owner && valid_id(token) => {
                if &r.last != token {
                    added = pending::rotate(
                        &mut r,
                        who,
                        *previous,
                        token,
                        add.clone(),
                        remove.clone(),
                        packets,
                    )?;
                }
            }
            Command::Approve {
                who: new,
                previous,
                token,
                packets,
            } if is_owner && valid_id(token) => {
                // 按 `who` 定位票据：房主看到的就是指纹，不必自己记 tag。重放的 token 直接回 Ok。
                if &r.last != token {
                    let tag = pending::claim_of(&r, new, t).ok_or("入群申请不匹配")?;
                    added = pending::rotate(
                        &mut r,
                        who,
                        *previous,
                        token,
                        Some((tag, new.clone())),
                        None,
                        packets,
                    )?;
                }
            }
            Command::Reject { who: new } if is_owner => {
                pending::reject(&mut r, new)?;
            }
            Command::Post { epoch, blob } if r.active(who) => {
                if *epoch != r.epoch || *epoch == 0 {
                    return Err("群成员已变更，请重新发送".into());
                }
                let key = id(blob.as_bytes());
                let digest = fingerprint(blob.as_bytes());
                // 三层去重（裁定 §3）：`seen` 环（8192 条定长环）、队列里还排着的、以及这两层
                // 都不覆盖但还在盘上的 blob——最后一种由内容寻址的文件名自已管，这里只看前两层。
                if r.seen.contains(&digest) || r.queue.iter().any(|i| i.key == key) {
                    return Ok(Reply::Ok);
                }
                r.seen.push(digest);
                let waiting: BTreeSet<Id> = r
                    .members
                    .iter()
                    .filter(|x| *x != who && r.active(x))
                    .cloned()
                    .collect();
                added.push((blob.clone(), waiting, false));
            }
            Command::Ack { key } if r.active(who) => {
                // 同一份内容可能被两条 cell 引用（保留期比内容去重窗口长时的重投）。确认要清掉
                // 所有同 key 的等待位：只清第一条的话，第二条会被反复投给同一个人，客户端只能
                // 一轮轮空确认到它过期。
                for i in r.queue.iter_mut().filter(|i| &i.key == key) {
                    i.waiting.remove(who);
                }
            }
            Command::Depart if r.members.contains(who) => {
                r.departed.insert(who.clone());
            }
            Command::Depart => return Ok(Reply::Removed),
            _ => return Err("操作未获授权".into()),
        }
        r.prune(t, self.retention);
        // H6b：任何被接受的变更都刷新最后活动时间，静置满 1 小时的房间才会被回收。
        r.touched = t;
        let pending: Vec<_> = added
            .into_iter()
            .filter(|(_, waiting, _)| !waiting.is_empty())
            .collect();
        // 控制面两本账（设计 §4.3）：本房额度 = min(单房预算, 全局 25% 里剩下的部分)；撞上就先
        // 按代淘汰 control，不让普通投递去撞 TOTAL_FULL。
        let incoming: u64 = pending
            .iter()
            .filter(|(_, _, control)| *control)
            .map(|(blob, _, _)| blob.len() as u64)
            .sum();
        let others = self
            .used_control
            .load(Ordering::Relaxed)
            .saturating_sub(catchup::figures(&stored.room).1);
        let budget = catchup::B_CONTROL.min((self.total / 4).saturating_sub(others));
        r.evict_control(t, self.retention, budget.saturating_sub(incoming));
        let normal = r.queue.iter().filter(|i| !i.control).count();
        let new_bytes = r.queue.iter().map(|i| i.bytes).sum::<usize>()
            + pending.iter().map(|(blob, _, _)| blob.len()).sum::<usize>();
        let new_room = new_bytes as u64 + claim_bytes(&r);
        // control 不占 MAX_QUEUE 的普通名额，只受控制面预算约束（设计 §4.3）。
        if normal + pending.iter().filter(|(_, _, control)| !*control).count() > MAX_QUEUE
            || new_room > MAX_ROOM_BYTES as u64
        {
            // 这两句话是客户端把分块上传降级成种子直传的判据（board::limits::quota_rejection）
            return Err(crate::network::board::limits::ROOM_FULL.into());
        }
        // M26：全房间总字节超配额就拒绝写入，避免 128 个满房把磁盘吃光。
        if self
            .used
            .load(Ordering::Relaxed)
            .saturating_sub(old_bytes)
            .saturating_add(new_room)
            > self.total
        {
            return Err(crate::network::board::limits::TOTAL_FULL.into());
        }
        let mut blobs = Vec::new();
        for (blob, waiting, control) in pending {
            let key = id(blob.as_bytes());
            let bytes = blob.len();
            blobs.push((key.clone(), blob.as_bytes().to_vec()));
            // control 包按 `created + retention + CONTROL_GRACE`，普通投递按保留期。
            let ttl = if control {
                catchup::catchup_ttl(self.retention)
            } else {
                self.retention
            };
            r.queue.push(Item {
                key,
                epoch: r.epoch,
                control,
                until: t.saturating_add(ttl),
                bytes,
                waiting,
                created: Some(t),
            });
        }
        r.prune(t, self.retention);
        let removed: Vec<Id> = stored
            .room
            .queue
            .iter()
            .filter(|i| !r.queue.iter().any(|n| n.key == i.key))
            .map(|i| i.key.clone())
            .collect();
        // 落盘计划在锁内算（纯 CPU），写盘在锁外：热路径（`Post`/`Ack`）只追加记录，元数据变化
        // （名册、票据、代次、`seen` 环）才换卷。
        let plan = state::plan(
            &stored.room,
            &r,
            self.retention,
            false,
            stored.journal.lock().needs_compaction(),
        );
        let journal = stored.journal.clone();
        // 内存先不动：落盘成功才换入（写盘失败时内存保持旧状态：人没进群、票也没核销）。
        drop(all);
        // 落盘在全局锁外：先写内容寻址的 blob，再追加日志（必要时换卷）。
        if state::apply_plan(&dir, &journal, plan, &blobs, &removed)?.meta {
            r.owner_flush = r.owner_seen;
        }
        let mut all = self.rooms.lock();
        // `io` 是房间在本进程里的身份：写盘期间房间被回收或重建的，这份状态不属于它。
        let same = all.get_mut(&q.room).filter(|s| Arc::ptr_eq(&s.io, &io));
        let Some(stored) = same else {
            drop(all);
            let _ = fs::remove_file(dir.join("state"));
            return Err("房间不存在".into());
        };
        self.account(catchup::figures(&stored.room), catchup::figures(&r));
        let signal = stored.signal.clone();
        stored.room = r;
        drop(all);
        // 状态已落盘后再唤醒长轮询，被唤醒者读到的文件一定就绪。
        signal.send_modify(|v| *v = v.wrapping_add(1));
        Ok(Reply::Ok)
    }
}

pub(in crate::network::board) async fn serve(
    stream: &mut Box<dyn crate::network::endpoint::AsyncStream>,
    hub: Arc<Hub>,
) -> Result<()> {
    let challenge = nonce();
    let q: Request = tokio::time::timeout(super::super::LIMIT, async {
        stream.write_all(MAGIC).await?;
        stream.write_all(&challenge).await?;
        stream.flush().await?;
        read_json(stream).await
    })
    .await??;
    if !valid_id(&q.room) || !valid_id(&q.who) {
        return Err("身份无效".into());
    }
    cipher::verify_ed(&q.who, &proof(&challenge, &q.room, &q.cmd)?, &q.sig)?;
    let long_poll = matches!(
        q.cmd,
        Command::Next | Command::NextAfter { .. } | Command::Pending { .. }
    );
    let q = Arc::new(q);
    let work = async {
        if !long_poll {
            let h = hub.clone();
            let request = q.clone();
            let reply = tokio::task::spawn_blocking(move || h.change(&request)).await??;
            return Ok::<_, Error>(Some(reply));
        }
        // H13：登记为长轮询等待者；只有等待者压满连接许可时才被驱逐，正常空闲永不触发。
        let (wid, evict) = hub.register_waiter();
        let _guard = WaiterGuard(hub.clone(), wid);
        let mut evicted = false;
        let mut heartbeat = tokio::time::interval(Duration::from_secs(HEARTBEAT));
        loop {
            let h = hub.clone();
            let request = q.clone();
            let (reply, changed) = tokio::task::spawn_blocking(move || h.peek(&request)).await??;
            if let Some(reply) = reply {
                return Ok(Some(reply));
            }
            if evicted {
                // 被驱逐后确认确实无消息：关闭连接，把连接许可让给新连接。
                return Ok(None);
            }
            // 没有订阅说明房间已经不在了：干净关闭，客户端重连即拿到墓碑。
            let Some(mut changed) = changed else {
                return Ok(None);
            };
            tokio::select! {
                // 房间被摘掉时 sender 已 drop：不报内部错，回到循环顶部再 peek 一次（命中墓碑
                // 就是 `Dissolved`），仍无房间则下一轮干净关闭。
                r = changed.changed() => { if r.is_err() { continue; } }
                _ = heartbeat.tick() => {}
                _ = evict.notified() => { evicted = true; }
                _ = stream.read_u8() => return Err("连接已关闭".into()),
            }
        }
    };
    // H13：None 表示「被驱逐、正常关闭」，客户端按既有语义重连；其余路径与回复字节不变。
    let reply = match work.await {
        Ok(Some(reply)) => reply,
        Ok(None) => return Ok(()),
        Err(e) => Reply::Error(e.to_string()),
    };
    tokio::time::timeout(super::super::LIMIT, write_json(stream, &reply)).await??;
    Ok(())
}

#[cfg(test)]
mod tests;

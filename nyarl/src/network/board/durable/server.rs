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

#[derive(Clone, Serialize, Deserialize)]
struct Ticket {
    until: u64,
    claim: Option<(Id, String)>,
}
#[derive(Clone, Serialize, Deserialize)]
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
    queue: Vec<Item>,
    seen: BTreeMap<Id, u64>,
    /// H6b：最后一次有意义活动（建房、入群、轮换、投递、确认、成员变更）的秒级时间戳。
    /// 老状态文件没有这个字段，读入时按「现在」算：升级后的首次 sweep 不会顺手删掉既有房间，
    /// 而是从那一刻起重新计 1 小时静置。
    #[serde(default = "now")]
    touched: u64,
}
impl Room {
    /// 按时间剪除：票据、投递、内容去重表。
    ///
    /// 普通投递的到期时间每轮都按「出生时刻 + 当前保留期」现算，所以改配置对既有消息同样
    /// 生效；control 包不吃保留期，仍按写入时的 [`CONTROL_TTL`] 到期（[Self::cap_control]
    /// 另管条数）。
    fn prune(&mut self, t: u64, retention: u64) {
        self.tickets.retain(|_, v| v.until > t);
        for item in &mut self.queue {
            if !item.control {
                // 出生时刻算一次就写回（老状态文件只有 `until`，反推过一次之后就该固定下来，
                // 否则每轮扫都会再往后挪一整天，既删不掉也每轮都改写 state）。
                let born = item.born();
                item.created = Some(born);
                item.until = born.saturating_add(retention);
            }
        }
        // L28：control 包同样按期限过期，不再永久占位
        self.queue.retain(|i| !i.waiting.is_empty() && i.until > t);
        self.cap_control();
        self.seen.retain(|_, v| *v > t);
    }
    /// L28：单房最多留最新的 [`MAX_CONTROL`] 条 control 包，超出时先丢最老的。
    ///
    /// 队列按投递先后排，所以「丢最老的」等于保留最近几次轮换留下的那些：还在等自己那代
    /// 更新包的成员拿到的仍是最新的一批，正常消息一条都不动。异常堆积（同一个人长期离线、
    /// 反复轮换）因此既吃不掉 [`MAX_QUEUE`] 的名额，也吃不掉单房的字节预算。
    fn cap_control(&mut self) {
        let mut excess = self
            .queue
            .iter()
            .filter(|i| i.control)
            .count()
            .saturating_sub(MAX_CONTROL);
        if excess == 0 {
            return;
        }
        self.queue.retain(|i| {
            let gone = i.control && excess > 0;
            if gone {
                excess -= 1;
            }
            !gone
        });
    }
    fn active(&self, who: &str) -> bool {
        self.members.contains(who) && !self.departed.contains(who)
    }
}
/// 老版本普通投递的保留时长（秒）：只在反推老状态文件的出生时刻时用（见 [`Item::born`]）。
const DAY: u64 = 86400;
const WRITE_PREFIX: &str = ".room-write-";
fn atomic(path: &Path, data: &[u8]) -> Result<()> {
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
    stats::relay_wrote(data.len());
    Ok(())
}
fn clean_files(dir: &Path, keep: &BTreeSet<&str>) -> Result<()> {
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
struct Stored {
    room: Room,
    signal: watch::Sender<u64>,
    /// 同一房间的写入串行锁：内存变更与落盘都在它之内，全局锁不参与 IO（M25）。
    io: Arc<Mutex<()>>,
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
/// L28：control 包（每次轮换给每位成员各一条的成员更新包）的存活上限。
///
/// 它原先没有期限，永久占位：一次轮换留下的包能在队列里躺到房间被回收，长期离线的成员
/// 回来还会被它们挡在正常消息前面。1 小时足够覆盖一次短暂离线；更久的离线本来也接不上
/// ——链密钥每代推进一次，中间少一代就再也解不开，客户端按「这一段不可读」降级并要求
/// 重新入群（见 client/gap.rs 的 Lost）。
const CONTROL_TTL: u64 = 3600;
/// L28：单房最多保留多少条未确认的 control 包，超出时先丢最老的。
///
/// 8 人的房间一次轮换最多 8 条，32 条 = 4 次轮换；只占 [`MAX_QUEUE`] 的 3%，
/// 正常消息的保留窗口不会被它们挤掉。
const MAX_CONTROL: usize = 32;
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
}
/// 读全局配额与消息保留期：没有文件、文件读不了、整份解析不了都按缺省，只留一行 stderr
/// （设计 §5.2）。返回 `(全局字节配额, 保留期秒数)`。
fn quota(root: &Path) -> (u64, u64) {
    let path = root.join("quota.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (DEFAULT_TOTAL_BYTES, DEFAULT_RETENTION);
        }
        Err(e) => {
            eprintln!(
                "读取 {} 失败（{e}），全局配额与保留期按缺省值处理",
                path.display()
            );
            return (DEFAULT_TOTAL_BYTES, DEFAULT_RETENTION);
        }
    };
    let (total, retention) = match parse::<Quota>(&bytes) {
        Ok(q) => (q.total_bytes, q.retention_hours),
        Err(e) => {
            eprintln!(
                "{} 解析失败（{e}），全局配额与保留期按缺省值处理",
                path.display()
            );
            return (DEFAULT_TOTAL_BYTES, DEFAULT_RETENTION);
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
    (total, retention_secs(retention.as_ref(), &path))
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
fn queue_bytes(r: &Room) -> u64 {
    r.queue.iter().map(|i| i.bytes as u64).sum()
}
/// H6b：空置多久才算可回收。邀请票据、投递票据的期限都在分钟级（600 s 与 DAY），1 小时
/// 远大于前者，所以「连续 1 小时无活动」的房间只可能是用完就丢的空壳或彻底放弃的群。
const RECYCLE_IDLE: u64 = 3600;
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
    /// 所有房间队列字节数之和，只在持有 rooms 锁时更新（M26）。
    used: AtomicU64,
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
        let mut rooms = BTreeMap::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if !valid_id(&name) {
                continue;
            }
            let meta = entry.path().join("state");
            if !meta.exists() {
                clean_files(&entry.path(), &BTreeSet::new())?;
                continue;
            }
            let mut room: Room = parse(&fs::read(meta)?)?;
            // L28：老版本把 control 包的期限写成「1 天后」。装载时夹到现行 TTL：升级后
            // 它们最多再占一小时，而不是再占一整天。
            let t = now();
            for item in &mut room.queue {
                if item.control {
                    item.until = item.until.min(t.saturating_add(CONTROL_TTL));
                }
            }
            rooms.insert(
                name,
                Stored {
                    room,
                    signal: watch::channel(0).0,
                    io: Arc::new(Mutex::new(())),
                },
            );
        }
        let used = rooms.values().map(|s: &Stored| queue_bytes(&s.room)).sum();
        let (total, retention) = quota(&root);
        let hub = Arc::new(Self {
            root,
            total,
            retention,
            rooms: Mutex::new(rooms),
            used: AtomicU64::new(used),
            _lock: lock,
            waiters: Mutex::new(BTreeMap::new()),
            next_waiter: AtomicU64::new(0),
        });
        hub.sweep()?;
        Ok(hub)
    }
    /// 全房间字节记账：只在持有 rooms 锁时调用。
    fn account(&self, before: u64, after: u64) {
        if after >= before {
            self.used.fetch_add(after - before, Ordering::Relaxed);
        } else {
            self.used.fetch_sub(before - after, Ordering::Relaxed);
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
        let mut jobs: Vec<(Id, watch::Sender<u64>, Arc<Mutex<()>>, bool)> = Vec::new();
        let mut dead: Vec<(Id, Arc<Mutex<()>>)> = Vec::new();
        {
            let mut all = self.rooms.lock();
            let t = now();
            // H6b：启动时（Hub::open 末尾的第一次 sweep）与周期性 sweep 走同一条判定。
            for (id, stored) in all.iter() {
                if recyclable(&stored.room, t, self.retention) {
                    dead.push((id.clone(), stored.io.clone()));
                }
            }
            for (id, _) in &dead {
                if let Some(old) = all.remove(id) {
                    self.account(queue_bytes(&old.room), 0);
                }
            }
            for (id, stored) in all.iter_mut() {
                let mut next = stored.room.clone();
                next.prune(t, self.retention);
                // 保留期改过（`until` 被现算成新值）也算脏：否则内存里留着旧到期时间，落盘的
                // state 与重启后读回来的不是同一份。
                let dirty = next.queue.len() != stored.room.queue.len()
                    || next.tickets.len() != stored.room.tickets.len()
                    || next.seen.len() != stored.room.seen.len()
                    || next
                        .queue
                        .iter()
                        .zip(&stored.room.queue)
                        .any(|(a, b)| a.key != b.key || a.until != b.until);
                if dirty {
                    self.account(queue_bytes(&stored.room), queue_bytes(&next));
                    stored.room = next;
                }
                jobs.push((id.clone(), stored.signal.clone(), stored.io.clone(), dirty));
            }
        }
        // 回收的空置房间在它自己的串行锁内删除，与 change 的加锁顺序一致（本房锁 → 全局锁）。
        for (id, io) in dead {
            let _io = io.lock();
            let dir = self.root.join(&id);
            let _ = fs::remove_file(dir.join("state"));
            if dir.is_dir() {
                clean_files(&dir, &BTreeSet::new())?;
            }
            let _ = fs::remove_dir(&dir);
            eprintln!("已回收一个空置房间：{id}");
        }
        for (id, signal, io, dirty) in jobs {
            let dir = self.root.join(&id);
            let _io = io.lock();
            let (state, keep) = {
                let all = self.rooms.lock();
                let Some(stored) = all.get(&id) else { continue };
                let keep: BTreeSet<Id> = stored.room.queue.iter().map(|i| i.key.clone()).collect();
                (
                    if dirty {
                        Some(json(&stored.room)?)
                    } else {
                        None
                    },
                    keep,
                )
            };
            if let Some(state) = state {
                atomic(&dir.join("state"), &state)?;
            }
            if dir.is_dir() {
                let keep: BTreeSet<&str> = keep.iter().map(|k| k.as_str()).collect();
                clean_files(&dir, &keep)?;
            }
            if dirty {
                signal.send_modify(|x| *x = x.wrapping_add(1));
            }
        }
        Ok(())
    }
    fn peek(&self, q: &Request) -> Result<(Option<Reply>, watch::Receiver<u64>)> {
        enum Picked {
            Reply(Reply),
            Entry { key: Id, epoch: u64, control: bool },
            Empty,
        }
        // 锁内只做判定与订阅，投递内容在锁外读：慢盘不再拖住其它房间（M25）。
        let (picked, rx) = {
            let all = self.rooms.lock();
            let stored = all.get(&q.room).ok_or("房间不存在")?;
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
            let picked = if !r.active(who) {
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
                } else if let Some((tag, t)) = r.tickets.iter().find(|(_, t)| t.until > now()) {
                    match t.claim.as_ref() {
                        Some((member, request)) => Picked::Reply(Reply::Join {
                            tag: tag.clone(),
                            who: member.clone(),
                            request: request.clone(),
                        }),
                        None => Picked::Empty,
                    }
                } else {
                    Picked::Empty
                }
            } else {
                Picked::Empty
            };
            (picked, stored.signal.subscribe())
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
            // 创建也走「先取本房串行锁、再登记」的顺序，避免空快照覆盖并发写入（M25）。
            let io = Arc::new(Mutex::new(()));
            let mut recycled = None;
            {
                let _io = io.lock();
                let r = {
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
                        self.account(queue_bytes(&old.room), 0);
                        recycled = Some((victim, old.io));
                    }
                    let r = Room {
                        owner: q.who.clone(),
                        epoch: 0,
                        last: String::new(),
                        members: [q.who.clone()].into(),
                        departed: Default::default(),
                        tickets: Default::default(),
                        queue: vec![],
                        seen: Default::default(),
                        touched: now(),
                    };
                    all.insert(
                        q.room.clone(),
                        Stored {
                            room: r.clone(),
                            signal: watch::channel(0).0,
                            io: io.clone(),
                        },
                    );
                    r
                };
                // 锁外落盘：全局锁内只做内存登记。
                atomic(&dir.join("state"), &json(&r)?)?;
            }
            if let Some((victim, victim_io)) = recycled {
                // 回收的空置房间在它自己的串行锁内删除，不阻塞其它房间。
                let _g = victim_io.lock();
                let victim_dir = self.root.join(&victim);
                let _ = fs::remove_file(victim_dir.join("state"));
                clean_files(&victim_dir, &BTreeSet::new())?;
                let _ = fs::remove_dir(&victim_dir);
                eprintln!("已回收一个空置房间：{victim}");
            }
            return Ok(Reply::Ok);
        }
        // 本房句柄：顺序恒为「本房串行锁 → 全局锁」，后续 IO 不再持有全局锁（M25）。
        let io = {
            let all = self.rooms.lock();
            all.get(&q.room).ok_or("房间不存在")?.io.clone()
        };
        let _io = io.lock();
        let mut all = self.rooms.lock();
        let stored = all.get_mut(&q.room).ok_or("房间不存在")?;
        let old_bytes = queue_bytes(&stored.room);
        let mut r = stored.room.clone();
        let t = now();
        r.prune(t, self.retention);
        let who = &q.who;
        let is_owner = who == &r.owner && r.active(who);
        let mut added = Vec::new();
        match &q.cmd {
            Command::Ticket { tag } if is_owner && valid_id(tag) => {
                if r.tickets.len() >= 16 || r.members.len() >= 8 {
                    return Err("群或邀请名额已满".into());
                }
                r.tickets.entry(tag.clone()).or_insert(Ticket {
                    until: t + 600,
                    claim: None,
                });
            }
            Command::Dismiss { tag } if is_owner => {
                r.tickets.remove(tag);
            }
            Command::Join { tag, request } => {
                if r.active(who) {
                    return Ok(Reply::Ok);
                }
                let ticket = r.tickets.get_mut(tag).ok_or("邀请已经使用或过期")?;
                if request.len() > 20_000 {
                    return Err("申请过大".into());
                }
                if let Some((orig, _)) = &ticket.claim {
                    if orig != who {
                        return Err("邀请已被使用".into());
                    }
                } else {
                    ticket.claim = Some((who.clone(), request.clone()));
                }
            }
            Command::Rotate {
                previous,
                token,
                add,
                remove,
                packets,
            } if is_owner && valid_id(token) => {
                if &r.last == token {
                    return Ok(Reply::Ok);
                }
                if *previous != r.epoch || packets.len() > 8 || add.is_some() && remove.is_some() {
                    return Err("成员状态已变化".into());
                }
                if let Some((tag, new)) = add {
                    let ticket = r.tickets.remove(tag).ok_or("邀请码过期")?;
                    if ticket.claim.as_ref().map(|x| &x.0) != Some(new) {
                        return Err("入群申请不匹配".into());
                    }
                    // 退过群的设备重新入群：它还在 members 里但已不活跃，插入必然失败——只有
                    // 这种重名放行；已在群里的成员重名照旧报错，不放宽。
                    let fresh = r.members.insert(new.clone());
                    // 重新入群成功就清掉退群标记，否则它永远被判成不活跃：投递一条都轮不到
                    // 它，每次长轮询只收到 Removed。
                    let back = r.departed.remove(new);
                    if !fresh && !back {
                        return Err("入群申请不匹配".into());
                    }
                } else if let Some(old) = remove {
                    if old == who || !r.members.remove(old) {
                        return Err("移出目标无效".into());
                    }
                    r.departed.remove(old);
                    r.tickets.clear();
                    for item in &mut r.queue {
                        if item.control {
                            item.waiting.remove(old);
                        }
                    }
                } else if r.epoch != 0 {
                    return Err("缺少成员变更".into());
                }
                if packets.iter().map(|x| x.0.clone()).collect::<BTreeSet<_>>() != r.members
                    || packets.len() != r.members.len()
                {
                    return Err("成员更新不完整".into());
                }
                r.epoch = r.epoch.checked_add(1).ok_or("房间代数已满")?;
                r.last = token.clone();
                for (member, blob) in packets {
                    if blob.len() > 2 * 1024 * 1024 {
                        return Err("成员密钥包过大".into());
                    }
                    added.push((blob, [member.clone()].into(), true));
                }
            }
            Command::Post { epoch, blob } if r.active(who) => {
                if *epoch != r.epoch || *epoch == 0 {
                    return Err("群成员已变更，请重新发送".into());
                }
                let key = id(blob.as_bytes());
                if r.seen.contains_key(&key) {
                    return Ok(Reply::Ok);
                }
                if r.seen.len() >= 65536 {
                    return Err("房间投递过多，请稍后重试".into());
                }
                r.seen.insert(key, t + DAY);
                let waiting: BTreeSet<Id> = r
                    .members
                    .iter()
                    .filter(|x| *x != who && r.active(x))
                    .cloned()
                    .collect();
                added.push((blob, waiting, false));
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
        let new_bytes = r.queue.iter().map(|i| i.bytes).sum::<usize>()
            + pending.iter().map(|(blob, _, _)| blob.len()).sum::<usize>();
        if r.queue.len() + pending.len() > MAX_QUEUE || new_bytes > MAX_ROOM_BYTES {
            // 这两句话是客户端把分块上传降级成种子直传的判据（board::limits::quota_rejection）
            return Err(crate::network::board::limits::ROOM_FULL.into());
        }
        // M26：全房间总字节超配额就拒绝写入，避免 128 个满房把磁盘吃光。
        if self
            .used
            .load(Ordering::Relaxed)
            .saturating_sub(old_bytes)
            .saturating_add(new_bytes as u64)
            > self.total
        {
            return Err(crate::network::board::limits::TOTAL_FULL.into());
        }
        let mut blobs = Vec::new();
        for (blob, waiting, control) in pending {
            let key = id(blob.as_bytes());
            let bytes = blob.len();
            blobs.push((key.clone(), blob.as_bytes().to_vec()));
            r.queue.push(Item {
                key,
                epoch: r.epoch,
                control,
                // L28：control 包有期限，普通投递按保留期
                until: t + if control { CONTROL_TTL } else { self.retention },
                bytes,
                waiting,
                created: Some(t),
            });
        }
        r.prune(t, self.retention);
        let state = json(&r)?;
        let removed: Vec<Id> = stored
            .room
            .queue
            .iter()
            .filter(|i| !r.queue.iter().any(|n| n.key == i.key))
            .map(|i| i.key.clone())
            .collect();
        self.account(old_bytes, queue_bytes(&r));
        let signal = stored.signal.clone();
        stored.room = r;
        drop(all);
        // 落盘在全局锁外：先写内容寻址的 blob，再写引用它们的 state。
        for (key, blob) in &blobs {
            atomic(&dir.join(key), blob)?;
        }
        atomic(&dir.join("state"), &state)?;
        for key in &removed {
            let _ = fs::remove_file(dir.join(key));
        }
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
    let long_poll = matches!(q.cmd, Command::Next | Command::NextAfter { .. });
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
        loop {
            let h = hub.clone();
            let request = q.clone();
            let (reply, mut changed) =
                tokio::task::spawn_blocking(move || h.peek(&request)).await??;
            if let Some(reply) = reply {
                return Ok(Some(reply));
            }
            if evicted {
                // 被驱逐后确认确实无消息：关闭连接，把连接许可让给新连接。
                return Ok(None);
            }
            tokio::select! {
                r = changed.changed() => { r? }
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

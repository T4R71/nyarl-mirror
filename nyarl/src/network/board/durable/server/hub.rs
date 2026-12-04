//! 房间注册表 `Hub`：装载、配额、字节记账与周期性扫除。

use super::*;

pub(super) struct Stored {
    pub(super) room: Room,
    pub(super) signal: watch::Sender<u64>,
    /// 同一房间的写入串行锁：内存变更与落盘都在它之内，全局锁不参与 IO（M25）。
    pub(super) io: Arc<Mutex<()>>,
    /// 本房的落盘去向：v7 是追加日志（热路径 `Post`/`Ack` 只往它后面追加记录），
    /// 降级期是整房写回的 v6 `state`（日志不启用）。
    pub(super) sink: Sink,
}

/// 一轮 sweep 里单个房间要做的活：房间号、唤醒信号、本房串行锁、落盘去向、要清掉的组。
type SweepJob = (
    Id,
    watch::Sender<u64>,
    Arc<Mutex<()>>,
    Sink,
    Option<BTreeSet<(Id, u64)>>,
);

/// 全局磁盘配额缺省值；实际值从 <root>/quota.json 的 {"total_bytes": N} 读（设计 §5.2）。
pub(super) const DEFAULT_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// 消息保留期的产品口径：24 小时。实际值从 <root>/quota.json 的 `retention_hours` 读。
///
/// 缺省值与老版本的 [`DAY`] 相等：没有 quota.json 的部署升级后行为一字不变，既有消息既
/// 不会提前消失，也不会白多留。
pub(super) const DEFAULT_RETENTION_HOURS: u64 = 24;
/// 保留期缺省值的秒数。
pub(super) const DEFAULT_RETENTION: u64 = DEFAULT_RETENTION_HOURS * 3600;
/// 保留期上界（一年）：再大的值没有实际意义，按非法值回落缺省。
pub(super) const MAX_RETENTION_HOURS: u64 = 365 * 24;
pub(super) const MAX_ROOMS: usize = 128;
/// H6a：同一创建者最多同时持有 8 个未回收房间。现行协议里房间 id 由创建者身份密钥唯一
/// 确定（`cipher::Public::room`），一个 who 线上只可能有一个房间，这一层是纵深防御；真正
/// 缓解 H6 的是 [`RECYCLE_IDLE`] 的空置回收。取 8：一个正常用户的群远不到 10 个。
pub(super) const MAX_ROOMS_PER_CREATOR: usize = 8;
pub(super) const MAX_QUEUE: usize = 1024;
/// 单房配额 512 MiB：两人各发一个 128 MiB 文件，在途约 342 MiB blob（333 MiB 数据 + 哨兵帧开销），
/// 留 170 MiB 给文字消息与收尾写入（设计 §2.5）。
pub(super) const MAX_ROOM_BYTES: usize = 512 * 1024 * 1024;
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
pub(super) const WAITERS_SOFT_MAX: usize = 60;
/// H13：一次驱逐降到该数，约留 8 个空闲许可。正常用户远达不到。
pub(super) const WAITERS_EVICT_TO: usize = 56;

/// `owner_seen` 的落盘节流（秒）：房主每次 `peek` 都刷新内存值，但最多每小时写一次 `state`。
pub(super) const OWNER_SEEN_FLUSH: u64 = 3600;
/// `dissolve_days` 缺省值（秒），用于 quota.json 缺省与解析失败。
pub(super) const DEFAULT_DISSOLVE: u64 = dissolve::DEFAULT_DAYS * DAY;

pub(in crate::network::board) struct Hub {
    pub(super) root: PathBuf,
    /// 全局磁盘配额，启动时读 quota.json
    pub(super) total: u64,
    /// 普通消息的保留期（秒），启动时读 quota.json 的 `retention_hours`
    pub(super) retention: u64,
    pub(super) rooms: Mutex<BTreeMap<Id, Stored>>,
    /// 房主多久没连上中继就解散房间（秒），启动时读 quota.json 的 `dissolve_days`；0 = 关闭。
    pub(super) grace: u64,
    /// 墓碑：房间号 → 解散记录。插入只在持有 `rooms` 锁时做（`sweep` 与 `Hub::open`）。
    pub(super) tombs: Mutex<BTreeMap<Id, dissolve::Tombstone>>,
    /// 上一轮 sweep 的中继墙钟（秒）：本轮比它早就说明时钟回退了，跳过本轮解散判定。
    pub(super) swept: AtomicU64,
    /// 所有房间队列字节数之和（含 control），只在持有 rooms 锁时更新（M26）。
    pub(super) used: AtomicU64,
    /// 装载时状态坏掉（v7 与 v6 都装不了：状态损坏、日志缺失、版本更高）的房间号：不装载、
    /// 不重建，只报错。
    pub(super) broken: BTreeSet<Id>,
    /// 降级中的房间号：v7 装载/迁移失败、旧 `state` 还能读，于是以 v6 只读+可写模式继续服务
    /// （日志不启用）。只在启动装载时进出；日志与状态面（/status）据此显示「降级中」。
    pub(super) degraded: BTreeSet<Id>,
    /// 其中 control 条目的字节之和：控制面单独一本账（设计 §4.3）。
    pub(super) used_control: AtomicU64,
    pub(super) _lock: fs::File,
    /// H13：长轮询等待者登记表（登记序号 → 唤醒器）；只在过载时按序号从小到大驱逐。
    pub(super) waiters: Mutex<BTreeMap<u64, Arc<Notify>>>,
    pub(super) next_waiter: AtomicU64,
}

/// v7 直读/迁移失败后的降级：旧 `state` 还在且能读，就以 v6 只读+可写模式装载（日志不启用）。
///
/// 降级不动盘上任何文件：旧 `state` 原样留着，下一次启动迁移成功就切回 `state.json` + 日志。旧
/// `state` 不在（或也读不了）才把原始错误交回去，由调用方把房间标成「损坏」。
fn downgrade(dir: &Path, name: &str, retention: u64, why: Error) -> Result<(Room, Sink)> {
    let legacy = dir.join(state::LEGACY);
    if !legacy.exists() {
        return Err(why);
    }
    match state::load_legacy(dir, retention) {
        Ok(room) => {
            eprintln!(
                "房间 {name} 降级中：v7 状态装载失败（{why}），以 v6 只读+可写模式继续服务（状态写回 {}，日志不启用）",
                legacy.display()
            );
            Ok((room, Sink::Legacy))
        }
        Err(e) => Err(Error::from(format!(
            "{why}；旧状态 {} 也无法装载（{e}）",
            legacy.display()
        ))),
    }
}

impl Hub {
    pub fn open(root: PathBuf) -> Result<Arc<Self>> {
        fs::create_dir_all(&root)?;
        // 中继的整房写跑在 tokio worker 上：把根目录登记到打开它的线程的账上，测试量的中继
        // 落盘才不会被记到 worker 头上（发布版没有这本账）。
        #[cfg(test)]
        stats::opened(&root);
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
        let mut degraded = BTreeSet::new();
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
            // v7 直读；只有 v6 的整房 `state` 才走迁移。两条路都失败、旧 `state` 还能读时降级到
            // v6 只读+可写（不拒绝装载）；连它都读不了才把房间标成「损坏」。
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
            }
            .map(|(room, journal)| (room, Sink::Journal(Arc::new(Mutex::new(journal)))))
            .or_else(|why| downgrade(&dir, &name, retention, why));
            match loaded {
                Ok((room, sink)) => {
                    if sink.is_legacy() {
                        degraded.insert(name.clone());
                    }
                    rooms.insert(
                        name,
                        Stored {
                            room,
                            signal: watch::channel(0).0,
                            io: Arc::new(Mutex::new(())),
                            sink,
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
            degraded,
        });
        hub.report_degraded();
        hub.sweep()?;
        Ok(hub)
    }

    /// 房间的状态文件坏了（迁移失败、日志缺失、版本更高）：拒绝服务而不是当它不存在。
    ///
    /// 返回的错误文案让运维看得见「文件还在哪」，也让建房路径不能拿一份新状态盖掉它。
    pub(super) fn damaged(&self, room: &Id) -> Option<Error> {
        self.broken.contains(room).then(|| {
            Error::from(format!(
                "房间状态损坏，需要人工处理（{}）",
                self.root.join(room).display()
            ))
        })
    }

    /// 一行「降级中」状态：房间号够运维定位，降级原因在装载时那条警告里。
    fn report_degraded(&self) {
        if self.degraded.is_empty() {
            return;
        }
        let rooms: Vec<&str> = self.degraded.iter().map(String::as_str).collect();
        eprintln!(
            "降级中：{} 个房间以 v6 只读+可写模式服务（日志未启用）：{}",
            rooms.len(),
            rooms.join("、")
        );
    }

    /// 全房间字节记账：总量与 control 子账一起更新，只在持有 rooms 锁时调用。
    pub(super) fn account(&self, before: (u64, u64), after: (u64, u64)) {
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
    pub(super) fn register_waiter(&self) -> (u64, Arc<Notify>) {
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
        let mut jobs: Vec<SweepJob> = Vec::new();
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
                    stored.sink.clone(),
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
        for (id, signal, io, sink, evict) in jobs {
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
                let plan =
                    dirty.then(|| state::plan(&before, &stored.room, self.retention, true, &sink));
                (plan, removed, keep, dirty)
            };
            if let Some(plan) = plan {
                if state::apply_plan(&dir, &sink, plan, &[], &removed)?.meta {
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
}

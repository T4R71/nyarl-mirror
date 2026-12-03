//! 房间解散的中继侧：房主超期判定、墓碑与整房销毁。
//!
//! 一个房间有两种「消失」：空置满 1 小时被回收（`recycled`），或房主连续 `dissolve_days` 天
//! 没连上中继被解散（`owner_absent`）。两者都删整份房间目录，并先在
//! `<root>/.tombstones/<room>` 留一份墓碑：没有它，后来的 `peek`/`change` 只能回「房间不存在」，
//! 成员既不知道房间是被解散的，也没法决定要不要删本机副本。
//!
//! 顺序是刻意的（见 [`Hub::retire`]）：墓碑先落盘、目录后删。崩在中间只会留下「有墓碑 + 目录
//! 还在」，[`Hub::open`] 把它当残留清掉，房间不会复活。

use super::*;

/// 墓碑保留时长：30 天。离线超过这个窗口的成员回来只拿得到「房间不存在」，本机副本留着。
pub(super) const TOMBSTONE_TTL: u64 = 30 * DAY;
/// 墓碑条数上限，超出先丢最老的。单个约 100 字节，4096 条约 400 KB，不计入 `total_bytes`。
pub(super) const MAX_TOMBSTONES: usize = 4096;
/// `quota.json` 的 `dissolve_days` 缺省值：房主连续 14 天没连上中继就解散房间。
pub(super) const DEFAULT_DAYS: u64 = 14;
/// `dissolve_days` 的上界（十年）：再大的值没有实际意义，按非法值回落缺省。
pub(super) const MAX_DAYS: u64 = 3650;
/// 墓碑目录名。不是 64 位 hex，`Hub::open` 的房间扫描天然跳过它。
const TOMB_DIR: &str = ".tombstones";

/// 一份墓碑：只留中继本来就知道的三样（房间号、原因、时刻），不留成员名册——墓碑是「给谁看
/// 都行」的公开事实，少存一份名册就少一份长期留存的敏感数据。
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Tombstone {
    pub room: Id,
    pub reason: String,
    /// 解散时刻（秒）。
    pub at: u64,
    /// 解散时房主最后一次被验证的时刻（秒），留作事后核对「是不是真超期」。
    pub owner_seen: u64,
}

/// 墓碑目录。
fn dir(root: &Path) -> PathBuf {
    root.join(TOMB_DIR)
}

/// 一个房间的墓碑文件。
pub(super) fn path(root: &Path, room: &Id) -> PathBuf {
    dir(root).join(room)
}

/// `<root>/quota.json` 的 `dissolve_days`：缺省 14 天、`0` = 关闭解散、`1..=3650` 生效，其余
/// （负数、非整数、超上界）回落 14 天并留一行 stderr —— 与 `retention_hours` 同一条规矩。
pub(super) fn secs(value: Option<&serde_json::Value>, quota: &Path) -> u64 {
    let days = match value {
        None => DEFAULT_DAYS,
        Some(value) => match value.as_u64() {
            Some(days) if days <= MAX_DAYS => days,
            _ => {
                eprintln!(
                    "{} 的 dissolve_days 无效（{value}），解散宽限期按缺省值 {DEFAULT_DAYS} 天处理",
                    quota.display()
                );
                DEFAULT_DAYS
            }
        },
    };
    days * DAY
}

/// 房主是否已经超期：严格大于宽限期才解散（与 [`recyclable`] 的 `>` 一致），阈值那一刻连上来
/// 的房主赢。`grace == 0` 表示关闭解散，永不超期。
pub(super) fn overdue(owner_seen: u64, t: u64, grace: u64) -> bool {
    grace > 0 && t.saturating_sub(owner_seen) > grace
}

/// 时钟回退判定：本轮 `t` 早于上一轮记录 `last` 就是回退，本轮跳过解散判定（只记一行日志）。
pub(super) fn regressed(t: u64, last: u64) -> bool {
    t < last
}

/// 时钟回退的轮数。只在测试构建里存在：日志本身进程内捕获不到，测试用它与日志同一处递增
/// 来确认「这一轮确实走了回退分支」。
#[cfg(test)]
pub(super) static ROLLBACKS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// 时钟回退的一轮：只留一行日志，不动任何房间。
fn rolled_back(t: u64, last: u64) {
    eprintln!("中继时钟回退（本轮 {t} 早于上一轮 {last} 秒），本轮跳过房间解散判定");
    #[cfg(test)]
    ROLLBACKS.fetch_add(1, Ordering::Relaxed);
}

/// 房主的身份刚被验证过：刷新它的 `owner_seen`（取 max，时钟回拨也不会倒退）。成员活跃不续命
/// ——不然 14 天这条线永远不会触发。
pub(super) fn touch(room: &mut Room, who: &Id) {
    if who == &room.owner {
        room.owner_seen = room.owner_seen.max(now());
    }
}

/// 状态落盘之后推进 `owner_seen` 的节流水位。

/// 写入一份墓碑：`atomic` 保证读者看到的永远是完整文件。
pub(super) fn write(root: &Path, tomb: &Tombstone) -> Result<()> {
    atomic(&path(root, &tomb.room), &json(tomb)?)
}

/// 装载全部墓碑。文件名不是 64 位 hex、内容解析不了的一律跳过：一个坏文件不该让中继起不来。
pub(super) fn load(root: &Path) -> BTreeMap<Id, Tombstone> {
    let mut tombs = BTreeMap::new();
    let Ok(entries) = fs::read_dir(dir(root)) else {
        return tombs;
    };
    for entry in entries.flatten() {
        let room = entry.file_name().to_string_lossy().to_string();
        if !valid_id(&room) {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path()) else {
            continue;
        };
        if let Ok(tomb) = parse::<Tombstone>(&bytes) {
            tombs.insert(room, tomb);
        }
    }
    tombs
}

/// `Hub::open` 的装载：读墓碑并清掉过期/超限的那些（内存与磁盘一起）。
pub(super) fn adopt(root: &Path) -> BTreeMap<Id, Tombstone> {
    let mut tombs = load(root);
    for room in stale(&mut tombs, now()) {
        let _ = fs::remove_file(path(root, &room));
    }
    tombs
}

/// 清掉过期（超过 [`TOMBSTONE_TTL`]）与超限（超过 [`MAX_TOMBSTONES`] 先丢最老的）的墓碑，
/// 返回被丢掉的那些房间号：内存与磁盘由调用方一起清。
pub(super) fn stale(tombs: &mut BTreeMap<Id, Tombstone>, t: u64) -> Vec<Id> {
    let mut gone: Vec<Id> = tombs
        .iter()
        .filter(|(_, tomb)| t.saturating_sub(tomb.at) > TOMBSTONE_TTL)
        .map(|(id, _)| id.clone())
        .collect();
    for room in &gone {
        tombs.remove(room);
    }
    if tombs.len() > MAX_TOMBSTONES {
        // 按 (at, room) 排序：同一秒解散的也有确定顺序，测试与运维看到的是同一个结果。
        let mut oldest: Vec<(u64, Id)> = tombs
            .iter()
            .map(|(id, tomb)| (tomb.at, id.clone()))
            .collect();
        oldest.sort();
        let extra = tombs.len() - MAX_TOMBSTONES;
        for (_, room) in oldest.into_iter().take(extra) {
            tombs.remove(&room);
            gone.push(room);
        }
    }
    gone
}

/// 删掉一个房间的整份目录：`state.json`、日志卷、迁移保留下来的 `state.v6`、以及所有内容寻址
/// 的 blob。目录已经不在也算成功（幂等）。
///
/// 解散/回收是「数据必须销毁」的路径，所以连迁移留下的 `state.v6` 一起删——裁定 §4 的「只改名
/// 不删」是迁移期与日常运行的降级保障，不是销毁时也留一份。
pub(super) fn erase(dir: &Path) -> Result<()> {
    if dir.is_dir() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::remove_file(entry.path())?;
            }
        }
    }
    let _ = fs::remove_dir(dir);
    Ok(())
}

/// 在内存里登记一份墓碑。调用方持有 `rooms` 锁：摘房间与写墓碑在同一把锁内，查询方看不到
/// 「房间不在、墓碑也没有」的缝。
pub(super) fn bury(
    tombs: &Mutex<BTreeMap<Id, Tombstone>>,
    room: &Id,
    reason: &str,
    at: u64,
    seen: u64,
) {
    tombs.lock().insert(
        room.clone(),
        Tombstone {
            room: room.clone(),
            reason: reason.to_owned(),
            at,
            owner_seen: seen,
        },
    );
}

/// 一轮 sweep 的回收/解散判定：先回收空置满 1 小时的空壳，再判房主超期（`dissolve_days`）；
/// 两者同时命中时回收优先（空壳没有第二个成员，没必要等满 14 天白占一个房号）。
///
/// 时钟回退（本轮早于上一轮）时只回收、不判解散，并留一行日志。摘房间、记账、写内存墓碑都在
/// 调用方持有的 `rooms` 锁内完成；返回待销毁的房间，调用方在锁外逐个销毁。
pub(super) fn sweep(
    hub: &Hub,
    all: &mut BTreeMap<Id, Stored>,
    t: u64,
) -> Vec<(Id, Arc<Mutex<()>>, &'static str)> {
    let last = hub.swept.fetch_max(t, Ordering::Relaxed);
    let back = regressed(t, last);
    if back {
        rolled_back(t, last);
    }
    let mut dead = Vec::new();
    for (id, stored) in all.iter() {
        if recyclable(&stored.room, t, hub.retention) {
            dead.push((id.clone(), RECYCLED));
        } else if !back && overdue(stored.room.owner_seen, t, hub.grace) {
            dead.push((id.clone(), OWNER_ABSENT));
        }
    }
    let mut out = Vec::new();
    for (id, reason) in dead {
        let Some(old) = all.remove(&id) else { continue };
        hub.account(catchup::figures(&old.room), (0, 0));
        bury(&hub.tombs, &id, reason, t, old.room.owner_seen);
        out.push((id, old.io, reason));
    }
    out
}

impl Hub {
    /// 销毁一个房间：墓碑先落盘，再删整份房间目录。
    ///
    /// 前提：房间已从 `rooms` 摘掉、`tombs` 里已有它的墓碑，调用方持有本房串行锁（M25）。
    /// 墓碑写不下去也照样删目录——数据必须销毁，代价只是后来者看到「房间不存在」。
    pub(super) fn retire(&self, room: &Id) -> Result<()> {
        let tomb = self.tombs.lock().get(room).cloned();
        if let Some(tomb) = tomb {
            if let Err(e) = write(&self.root, &tomb) {
                eprintln!(
                    "写房间墓碑失败（{}）：{e}；房间目录照删，后来者会看到「房间不存在」",
                    path(&self.root, room).display()
                );
            }
        }
        erase(&self.root.join(room))
    }

    /// 清一轮墓碑：内存与磁盘一起。`Hub::open` 与每轮 `sweep` 各一次。
    pub(super) fn prune_tombs(&self) {
        let gone = {
            let mut tombs = self.tombs.lock();
            stale(&mut tombs, now())
        };
        for room in gone {
            let _ = fs::remove_file(path(&self.root, &room));
        }
    }

    /// 房间不在地图里时查墓碑：有墓碑说明它被解散或回收过，回 `Dissolved`；没有才是真不存在。
    /// 调用方可能持有 `rooms` 锁，锁序恒为 `rooms` → `tombs`。
    pub(super) fn buried(&self, room: &Id) -> Option<Reply> {
        self.tombs.lock().get(room).map(|tomb| Reply::Dissolved {
            reason: tomb.reason.clone(),
        })
    }
}

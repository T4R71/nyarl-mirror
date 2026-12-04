//! v6 整房 `state`：迁移的读入形态，以及迁移失败后降级期的读与写。
//!
//! v7 的布局是「`state.json` 提交点 + 追加日志卷」（见 [`super`]）；v6 只有一个整房 `state`。这份
//! 文件把两边的形状对起来：迁移时把 v6 读成 [`Room`]，降级时把 [`Room`] 写回 v6，降级装载则
//! 直接读 v6、不碰 v7 的任何文件。

use super::*;

/// v6 的整房 `state`：迁移的来源，也是迁移失败后降级期的写盘形态（`queue` 与 `seen` 都在里面）。
#[derive(Serialize, Deserialize)]
pub(super) struct LegacyRoom {
    /// 状态格式版本。v6 的文件没有这一项（缺省 0）；降级写回时带上它，下一次迁移才认得出这是 v6。
    #[serde(default)]
    v: u8,
    owner: Id,
    epoch: u64,
    last: Id,
    members: BTreeSet<Id>,
    departed: BTreeSet<Id>,
    tickets: BTreeMap<Id, Ticket>,
    #[serde(default)]
    seq: u64,
    queue: Vec<Item>,
    #[serde(default)]
    seen: BTreeMap<Id, u64>,
    #[serde(default = "now")]
    touched: u64,
    #[serde(default = "now")]
    owner_seen: u64,
}

impl LegacyRoom {
    /// v6 的版本号：`state` 写成 0（v7 起状态在 `state.json` 里，版本号是 [`V7`]）。
    const VERSION: u8 = 0;

    /// 解析 v6 的整房 `state`。版本不是 0 的不按 v6 解释（§5.3：不降级覆盖更新的格式）。
    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let legacy: Self = parse(bytes)?;
        if legacy.v > Self::VERSION {
            return Err(format!(
                "旧状态文件的版本 {} 高于 v6（{}）：不按 v6 读写",
                legacy.v,
                Self::VERSION
            )
            .into());
        }
        Ok(legacy)
    }

    /// 当前房间的 v6 形状（降级期的整房写盘）。
    ///
    /// `seen` 写回「id → 到期时刻」：环里不逐条记时刻，统一按 v6 的老规矩取 `t + DAY`——窗口长度
    /// 与 v6 一致，条数仍受 [`SEEN_RING`] 约束，去重不会因为降级变短。
    fn of(room: &Room, t: u64) -> Self {
        Self {
            v: Self::VERSION,
            owner: room.owner.clone(),
            epoch: room.epoch,
            last: room.last.clone(),
            members: room.members.clone(),
            departed: room.departed.clone(),
            tickets: room.tickets.clone(),
            seq: room.seq,
            queue: room.queue.clone(),
            seen: room.seen.until_map(t.saturating_add(DAY)),
            touched: room.touched,
            owner_seen: room.owner_seen,
        }
    }

    /// 只取最近 [`SEEN_RING`] 条进环：v6 的 `seen` 按 id 排序、带到期时刻，按到期时刻取最新。
    fn ring(&self) -> SeenRing {
        let mut pairs: Vec<(u64, &Id)> = self.seen.iter().map(|(id, at)| (*at, id)).collect();
        pairs.sort();
        let mut ring = SeenRing::default();
        for (_, id) in pairs.iter().skip(pairs.len().saturating_sub(SEEN_RING)) {
            if let Ok(key) = digest(id) {
                ring.push(key);
            }
        }
        ring
    }

    /// 还原成一间「只有元数据、队列待重放」的房间。
    pub(super) fn room(self) -> Room {
        let seen = self.ring();
        Room {
            owner: self.owner,
            epoch: self.epoch,
            last: self.last,
            members: self.members,
            departed: self.departed,
            tickets: self.tickets,
            seq: self.seq,
            queue: self.queue,
            seen,
            touched: self.touched,
            owner_seen: self.owner_seen,
            owner_flush: self.owner_seen,
        }
    }
}

/// 降级装载：v7 直读或迁移失败后，直接读 v6 的整房 `state`。
///
/// 只读不改：装载本身不动盘上任何文件。房间随后以 v6 只读+可写模式服务（状态改动整房写回
/// `state`）；下一次启动要是迁移成功了，就切回 `state.json` + 日志。
pub(super) fn load(dir: &Path, retention: u64) -> Result<Room> {
    let mut room = LegacyRoom::decode(&fs::read(dir.join(LEGACY))?)?.room();
    room.prune(now(), retention);
    Ok(room)
}

/// 降级期写盘的字节：v6 的整房 `state`。
pub(super) fn bytes(room: &Room, t: u64) -> Result<Vec<u8>> {
    json(&LegacyRoom::of(room, t))
}

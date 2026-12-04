//! 房间的内存形态与剪枝：`Room`、`Item`、`Ticket`、保留期与空置回收判定。

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Ticket {
    pub(super) until: u64,
    pub(super) claim: Option<(Id, String)>,
    /// 提交申请的时刻（秒）。老状态文件没有这一项：缺了按 0 读，排在待批队列最前面。
    #[serde(default)]
    pub(super) claimed_at: u64,
    /// 旧格式票据：旧客户端发 `Ticket{tag}` 不申报时效，中继按 600 秒记并标成旧票。
    #[serde(default)]
    pub(super) old: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Item {
    pub(super) key: Id,
    pub(super) epoch: u64,
    pub(super) control: bool,
    pub(super) until: u64,
    pub(super) bytes: usize,
    pub(super) waiting: BTreeSet<Id>,
    /// 投递时刻（秒）。老状态文件里没有这一项：`None` 按老规则从 `until` 反推，见 [`Item::born`]。
    #[serde(default)]
    pub(super) created: Option<u64>,
}
impl Item {
    /// 投递时刻（秒）。老版本的状态文件只记到期时间，而当年的普通投递一律按 [`DAY`] 保留，
    /// 所以 `until - DAY` 就是它的出生时刻：升级后的第一轮 sweep 按真实年龄算，不会把既有
    /// 消息整批判成过期。
    pub(super) fn born(&self) -> u64 {
        self.created
            .unwrap_or_else(|| self.until.saturating_sub(DAY))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Room {
    pub(super) owner: Id,
    pub(super) epoch: u64,
    pub(super) last: Id,
    pub(super) members: BTreeSet<Id>,
    pub(super) departed: BTreeSet<Id>,
    pub(super) tickets: BTreeMap<Id, Ticket>,
    /// 待批视图的版本号：票据或 claim 一变就加一；`Command::Pending{have}` 靠它判断
    /// 「自上次看到的以来有没有变」。老状态文件没有这一项，缺省 0。
    #[serde(default)]
    pub(super) seq: u64,
    pub(super) queue: Vec<Item>,
    /// 内容去重：8192 条定长环（裁定 §3）。满了覆盖最老的一条，不再随每条消息重写整房状态。
    pub(super) seen: SeenRing,
    /// H6b：最后一次有意义活动（建房、入群、轮换、投递、确认、成员变更）的秒级时间戳。
    /// 老状态文件没有这个字段，读入时按「现在」算：升级后的首次 sweep 不会顺手删掉既有房间，
    /// 而是从那一刻起重新计 1 小时静置。
    #[serde(default = "now")]
    pub(super) touched: u64,
    /// 房主最后一次在中继上被验证的时刻（秒）。只在 `who == owner` 的 `change`/`peek` 与建房时
    /// 刷新：成员活跃不续命（产品口径是房主）。老状态文件没有这一项，按「现在」读入。
    #[serde(default = "now")]
    pub(super) owner_seen: u64,
    /// `owner_seen` 上一次落盘的时刻（秒）。不序列化：内存值每次请求都刷新，落盘按
    /// [`OWNER_SEEN_FLUSH`] 节流；`Hub::open` 读入时取盘上的 `owner_seen`。
    #[serde(skip)]
    pub(super) owner_flush: u64,
}
impl Room {
    /// 按时间与预算剪除：票据、投递、control 包、内容去重表（设计 §8 的六步）。
    ///
    /// 1 票据按 `until`；2 普通投递按 `created + 当前保留期` 现算到期，所以改配置对既有消息
    /// 同样生效；3–5 control 包只按 [`Room::evict_control`] 选出的「(成员, 代次) 组」整组走，
    /// 不再按条数单独丢包；6 去重表按 `until`。
    pub(super) fn prune(&mut self, t: u64, retention: u64) {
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
    pub(super) fn active(&self, who: &str) -> bool {
        self.members.contains(who) && !self.departed.contains(who)
    }
}

/// 老版本普通投递的保留时长（秒）：只在反推老状态文件的出生时刻时用（见 [`Item::born`]）。
pub(super) const DAY: u64 = 86400;

/// H6b：空置多久才算可回收。邀请票据、投递票据的期限都在分钟级（600 s 与 DAY），1 小时
/// 远大于前者，所以「连续 1 小时无活动」的房间只可能是用完就丢的空壳或彻底放弃的群。
pub(super) const RECYCLE_IDLE: u64 = 3600;

/// H6a/H6b：只有「确定无用」的房间可回收——队列空、没有未过期票据、名册里没有已确认成员、
/// 且最后活动已超过 [`RECYCLE_IDLE`]。已确认成员 = 除 owner 以外还在名册里的人：一个成员
/// 只能经 Join 认领票据、再由 owner 的 Rotate 推进 epoch 后才能进名册；它们还在，就说明群在用。
pub(super) fn recyclable(r: &Room, t: u64, retention: u64) -> bool {
    let mut probe = r.clone();
    probe.prune(t, retention);
    probe.queue.is_empty()
        && probe.tickets.is_empty()
        && probe.members.iter().all(|m| *m == probe.owner)
        && t.saturating_sub(probe.touched) > RECYCLE_IDLE
}

//! 24 小时补读的中继侧口径：control 包的寿命、按「(成员, 代次) 组」淘汰、控制面预算。
//!
//! `Room::prune` 与 `Hub::change` 只按顺序调用这里的判定：
//!
//! 1. 寿命：一条 control 包活到 `created + retention + CONTROL_GRACE`（按出生时刻现算），
//!    普通消息仍按 `created + retention`。
//! 2. 淘汰单位：`(成员, 代次)` 整组，见 [`Room::evict_control`] 上的 I1。
//! 3. 预算：单房 [`B_CONTROL`]，全局 control 不超过 `total / 4`（[`over_cap`]）。

use super::*;
use crate::network::board::MAX_MEMBERS;

/// 队列字节：普通投递与 control 包都算。
fn queue_bytes(r: &Room) -> u64 {
    r.queue.iter().map(|i| i.bytes as u64).sum()
}

/// 待批 claim 占的字节：申请正文也吃磁盘，不能不计入用量。
pub(super) fn claim_bytes(r: &Room) -> u64 {
    r.tickets
        .values()
        .filter_map(|k| k.claim.as_ref())
        .map(|(_, request)| request.len() as u64)
        .sum()
}

/// 整房用量：队列 + 待批 claim。全局配额与单房上限都按这个数记。
pub(super) fn room_bytes(r: &Room) -> u64 {
    queue_bytes(r) + claim_bytes(r)
}

/// control 包（每次轮换给每位成员各一条的成员更新包）的寿命宽限：密钥侧的窗口是
/// `retention + CONTROL_GRACE`。只作用在密钥侧，不延长任何消息的可读窗口；代价是前向保密
/// 窗口从 24 h 变 25 h。1 小时兜的是「换钥那一刻掉线、一天后回来」这一格。
///
/// 补读能力等于留存时长：链密钥每代推进一次，中间少一代就再也解不开（客户端按
/// client/gap.rs 的 Lost 降级）。包留满 24 小时，「缺代」才有意义。
pub(super) const CONTROL_GRACE: u64 = 3600;

/// 一条 control 包的寿命 = 保留期 + [`CONTROL_GRACE`]。
pub(super) fn catchup_ttl(retention: u64) -> u64 {
    retention.saturating_add(CONTROL_GRACE)
}

/// 一个成员最多保留多少代待发的 control 包：超出时从最老的那端按代淘汰。这个数是「每人
/// 最多几代」的硬界；真正先撞上的通常是下面的字节预算（`B_CONTROL`），32 人房里只装得下
/// 约 8 代（见 [`PACKET_BYTES`] 的算术）。
pub(super) const MAX_CATCHUP_GENERATIONS: usize = 32;

/// 预算淘汰的保守下限：年龄不到 10 分钟的组不因预算被丢，免得把「正上线、还没来得及拉」的
/// 成员当代连同该代消息一起摘掉（设计 §4.1）。
const EVICT_MIN_AGE: u64 = 600;

/// 预算公式里的单包字节 `P`：第 0 步实测 2 人房 186–189 KiB、8 人组最大 216,368 B；
/// 32 人房一轮实测 470,619–506,360 B（`durable/capacity.rs` 打印，树按上限建满，包体随
/// 人数按树规模涨）。取 512 KiB 覆盖 32 人并留一点余量；传输硬顶（2 MiB）是异常，不算进容量。
const PACKET_BYTES: u64 = 512 * 1024;

/// 单房 control 字节预算 `B_control`：`min(MAX_ROOM_BYTES / 8, 32 × MAX_MEMBERS × P)`，
/// 且不低于「至少放得下 8 代」的 `8 × MAX_MEMBERS × P`——低于它就等于正常换钥也要触发淘汰。
///
/// 代入 32 人、512 KiB：窗口 32 代 = 512 MiB、份额 `MAX_ROOM_BYTES / 8` = 64 MiB、下限
/// 8 代 = 128 MiB，取 `min(512, 64) = 64` 又被打到下限，最终 **128 MiB**。也就是说满员房
/// 的补读窗口由字节预算决定，约 `128 MiB / (32 × 480 KiB) ≈ 8` 代，而不是 32 代。
/// 这是「一个成员变更给每位成员各留一份包」的必然结果：包体随树规模涨，人数翻了 4 倍，
/// 控制面就翻了 16 倍。要更大的窗口只能改包体（协议改动），不能只调这个常数。
pub(super) const B_CONTROL: u64 = {
    let window = MAX_CATCHUP_GENERATIONS as u64 * MAX_MEMBERS as u64 * PACKET_BYTES;
    let share = MAX_ROOM_BYTES as u64 / 8;
    let floor = 8 * MAX_MEMBERS as u64 * PACKET_BYTES;
    let budget = if window < share { window } else { share };
    if budget < floor {
        floor
    } else {
        budget
    }
};

/// 记账用的两个数：(整房字节, 其中 control 的字节)。控制面单独一本账，与普通投递分开算。
pub(super) fn figures(r: &Room) -> (u64, u64) {
    (
        room_bytes(r),
        r.queue
            .iter()
            .filter(|i| i.control)
            .map(|i| i.bytes as u64)
            .sum(),
    )
}

impl Room {
    /// I1（按代淘汰、按成员成立）：对任一在册成员 M 与任一代 e，中继状态里不存在「M 的 e 代
    /// control 包已不在、而 M 的 e 代普通条目还在」这种组合。
    ///
    /// 淘汰单位是「(M, e) 这一组」：先摘掉 M 在 e 代所有条目上的 `waiting`，再让摘空的条目
    /// 一起走（[`Room::evict_groups`]）。**不物理删别人的条目**：同一代的消息对「已装上该代、
    /// 正要读」的其他成员仍要按各自保留期存活。所以「整代都不在」是相对于 M 的。
    ///
    /// 反向永不发生：M 已装过 e（`Command::Ack` 摘掉 `waiting` 后条目自然消失）时「包不在」
    /// 不是反例。判据只有一条：control 条目被删的瞬间 `waiting` 是否还非空——非空 = M 没装
    /// 过 = 触发整组；已空 = M 装过 = 什么都不用做。
    ///
    /// 三类触发（设计 §4.1）：寿命到 `retention + CONTROL_GRACE`；该成员待发代次超过
    /// [`MAX_CATCHUP_GENERATIONS`]；本房 control 字节超过 `budget`（单房预算或全局 25% 分给
    /// 本房的额度）。预算类先只丢年龄超过 [`EVICT_MIN_AGE`] 的最老组，够不着才不看年龄；
    /// 同一时刻先丢待发代次最多的成员（裁定 §3）。
    pub(super) fn evict_control(&mut self, t: u64, retention: u64, budget: u64) {
        let ttl = catchup_ttl(retention);
        // (成员, 代次) → (出生时刻, 字节)。一条 control 包的收件人正常只有一个。
        let mut groups: BTreeMap<(Id, u64), (u64, u64)> = BTreeMap::new();
        for item in self.queue.iter_mut().filter(|i| i.control) {
            let born = item.born();
            item.created = Some(born);
            // 只放宽不收窄：老状态文件按天写下的期限更晚时保留它，升级不提前删包。
            item.until = item.until.max(born.saturating_add(ttl));
            for who in &item.waiting {
                let group = groups.entry((who.clone(), item.epoch)).or_insert((born, 0));
                // 「该组最老条目」的年龄：同一组里有多条时取最老的那条。
                group.0 = group.0.min(born);
                group.1 += item.bytes as u64;
            }
        }
        // 到寿命的组先走。
        let mut gone: BTreeSet<(Id, u64)> = groups
            .iter()
            .filter(|(_, (born, _))| born.saturating_add(ttl) <= t)
            .map(|(group, _)| group.clone())
            .collect();
        // 代次界：每个成员只留最新的 MAX_CATCHUP_GENERATIONS 代，多的从最老那端丢。
        let mut pending: BTreeMap<Id, Vec<u64>> = BTreeMap::new();
        for (who, epoch) in groups.keys() {
            pending.entry(who.clone()).or_default().push(*epoch);
        }
        for (who, epochs) in &mut pending {
            epochs.sort_unstable();
            let extra = epochs.len().saturating_sub(MAX_CATCHUP_GENERATIONS);
            gone.extend(epochs[..extra].iter().map(|epoch| (who.clone(), *epoch)));
        }
        // 字节界：最老的先丢，同一时刻先丢待发代次最多的成员。
        let mut left: u64 = groups
            .iter()
            .filter(|(group, _)| !gone.contains(*group))
            .map(|(_, (_, bytes))| *bytes)
            .sum();
        if left > budget {
            let mut order: Vec<((Id, u64), u64)> = groups
                .iter()
                .map(|(group, (born, _))| (group.clone(), *born))
                .collect();
            order.sort_by(|a, b| {
                let load = |group: &(Id, u64)| pending.get(&group.0).map_or(0, Vec::len);
                (a.1, std::cmp::Reverse(load(&a.0))).cmp(&(b.1, std::cmp::Reverse(load(&b.0))))
            });
            // 第一遍只动过了 EVICT_MIN_AGE 的老组；够不着才不看年龄（预算必须守住）。
            for guard in [EVICT_MIN_AGE, 0] {
                for (group, born) in &order {
                    if left > budget && !gone.contains(group) && born.saturating_add(guard) <= t {
                        left -= groups[group].1;
                        gone.insert(group.clone());
                    }
                }
            }
        }
        self.evict_groups(&gone);
    }

    /// 摘掉指定的 (成员, 代次) 组：摘该成员在那一代所有条目上的 `waiting`，摘空的条目跟着走。
    /// 其余成员的等待位与条目一条不动。
    pub(super) fn evict_groups(&mut self, gone: &BTreeSet<(Id, u64)>) {
        if gone.is_empty() {
            return;
        }
        for item in &mut self.queue {
            item.waiting
                .retain(|who| !gone.contains(&(who.clone(), item.epoch)));
        }
        self.queue.retain(|item| !item.waiting.is_empty());
    }
}

/// 全局控制面超过 `cap` 时的让步顺序（设计 §4.3）：所有房间的 (成员, 代次) 组按年龄从老到新
/// 排，从最老的开始整组摘，直到字节落回上限。返回每个房间要摘的组。
pub(super) fn over_cap<'a>(
    rooms: impl Iterator<Item = (&'a Id, &'a Room)>,
    cap: u64,
) -> BTreeMap<Id, BTreeSet<(Id, u64)>> {
    let mut plan: BTreeMap<Id, BTreeSet<(Id, u64)>> = BTreeMap::new();
    let mut total = 0;
    let mut groups: Vec<(u64, Id, (Id, u64), u64)> = Vec::new();
    for (id, room) in rooms {
        for item in room.queue.iter().filter(|i| i.control) {
            total += item.bytes as u64;
            for who in &item.waiting {
                let group = (who.clone(), item.epoch);
                groups.push((item.born(), id.clone(), group, item.bytes as u64));
            }
        }
    }
    if total <= cap {
        return plan;
    }
    groups.sort_by(|a, b| (a.0, &a.1, &a.2).cmp(&(b.0, &b.1, &b.2)));
    for (_, id, group, bytes) in groups {
        if total <= cap {
            break;
        }
        total = total.saturating_sub(bytes);
        plan.entry(id).or_default().insert(group);
    }
    plan
}

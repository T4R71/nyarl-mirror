//! 邀请码的时效与待批队列：签票、占位、批准、拒绝都落在这里。
//!
//! 队列的权威只有中继。一条票最多装一份 claim（`(who, request)`，形状与老状态文件一致），
//! 申请时刻另记在 [`Ticket::claimed_at`]；批准与拒绝都按 `who` 定位，因为房主看到的就是指纹。
//! 落盘与内存换入由 `change` 统一负责，这里只算新状态。

use super::super::{full_message, ticket_ttl, OpenInvite, Waiting, MAX_TICKETS};
use super::*;
use crate::network::board::MAX_MEMBERS;

/// 每房待批申请上限：一张票只装一份 claim，所以它同时也是 claim 总数的上限。
/// 与成员上限同值：31 个人一起申请时，多出来的那份不该被队列上限（旧值 16）挡回去。
pub(super) const MAX_PENDING: usize = MAX_MEMBERS;
/// 单份申请正文的上限（字节）：与 `Join` 的校验同一个数。
const MAX_REQUEST: usize = 20_000;

/// 待批列表（只含有 claim 且未过期的票，按申请时间排序）与未使用的邀请码。
///
/// 空票不占位：它既不出现在 `items` 里，也挡不住排在它后面的申请。
pub(super) fn view(r: &Room, t: u64) -> (Vec<Waiting>, Vec<OpenInvite>) {
    let mut items: Vec<Waiting> = r
        .tickets
        .iter()
        .filter(|(_, k)| k.until > t)
        .filter_map(|(tag, k)| {
            let (who, request) = k.claim.as_ref()?;
            Some(Waiting {
                short: who.chars().take(8).collect(),
                who: who.clone(),
                tag: tag.clone(),
                claimed_at: k.claimed_at,
                expires_at: k.until,
                old: k.old,
                request: request.clone(),
            })
        })
        .collect();
    items.sort_by(|a, b| (a.claimed_at, &a.tag).cmp(&(b.claimed_at, &b.tag)));
    let invites = r
        .tickets
        .iter()
        .filter(|(_, k)| k.until > t && k.claim.is_none())
        .map(|(tag, k)| OpenInvite {
            tag: tag.clone(),
            expires_at: k.until,
            old: k.old,
        })
        .collect();
    (items, invites)
}

/// `who` 名下的待批申请所在的那张票（同一设备多张码时取申请最早的一份）。
pub(super) fn claim_of(r: &Room, who: &str, t: u64) -> Option<Id> {
    r.tickets
        .iter()
        .filter(|(_, k)| k.until > t && k.claim.as_ref().is_some_and(|c| c.0.as_str() == who))
        .min_by(|a, b| (a.1.claimed_at, a.0).cmp(&(b.1.claimed_at, b.0)))
        .map(|(tag, _)| tag.clone())
}

/// 旧格式（600 秒）票据上最早的那份申请。
///
/// 新客户端走 [`Command::Pending`]，这条只为旧客户端保留：它只认 `Reply::Join`，把旧票从这条
/// 通道上拿掉等于把「旧房主 + 新中继」的组合锁死（新旧版本互踢）。
pub(super) fn legacy(r: &Room, t: u64) -> Option<(Id, Id, String)> {
    r.tickets
        .iter()
        .filter(|(_, k)| k.old && k.until > t && k.claim.is_some())
        .min_by(|a, b| (a.1.claimed_at, a.0).cmp(&(b.1.claimed_at, b.0)))
        .and_then(|(tag, k)| {
            let (who, request) = k.claim.as_ref()?;
            Some((tag.clone(), who.clone(), request.clone()))
        })
}

/// 签一张票：时效由房主申报，中继按 [`ticket_ttl`] 钳制并落定 `until`（房主时钟不参与）。
pub(super) fn issue(r: &mut Room, tag: &Id, ttl_secs: u32, t: u64) -> Result<()> {
    if r.members.len() >= MAX_MEMBERS {
        return Err(full_message().into());
    }
    if r.tickets.values().filter(|k| k.claim.is_none()).count() >= MAX_TICKETS {
        return Err("待使用的邀请码过多".into());
    }
    // 同一个 tag 重发（回复丢了再发一次）保留原来那一条：claim 与时效都不动。
    if !r.tickets.contains_key(tag) {
        let (ttl, old) = ticket_ttl(ttl_secs);
        r.tickets.insert(
            tag.clone(),
            Ticket {
                until: t.saturating_add(u64::from(ttl)),
                claim: None,
                claimed_at: 0,
                old,
            },
        );
        r.seq = r.seq.wrapping_add(1);
    }
    Ok(())
}

/// 一台设备提交入群申请：先查成员上限，再查码、查占位，最后才记账。
///
/// `before` 是剪枝之前那张票（同一 tag）：有过期票就说「已过期」，从没签过或已作废才说
/// 「无效」，用户据此知道该找房主要新码还是重新粘贴。
pub(super) fn join(
    r: &mut Room,
    before: Option<&Ticket>,
    who: &Id,
    tag: &Id,
    request: &str,
    t: u64,
) -> Result<()> {
    if r.active(who) {
        return Ok(());
    }
    if request.len() > MAX_REQUEST {
        return Err("申请过大".into());
    }
    // 满员直接拒，不让第 N+1 台设备先占住一份 claim、再在房主批准时失败。
    if r.members.len() >= MAX_MEMBERS {
        return Err(full_message().into());
    }
    if r.tickets.get(tag).is_none() {
        return Err(match before {
            Some(_) => "邀请码已过期，请向房主索取新邀请码",
            None => "邀请码无效或已被作废",
        }
        .into());
    }
    let waiting = r
        .tickets
        .values()
        .filter(|k| k.until > t && k.claim.is_some())
        .count();
    let ticket = r.tickets.get_mut(tag).ok_or("邀请码无效或已被作废")?;
    if ticket.until <= t {
        return Err("邀请码已过期，请向房主索取新邀请码".into());
    }
    if let Some((orig, sent)) = &ticket.claim {
        if orig != who {
            return Err("这张邀请码已被其他设备提交申请，请让房主拒绝后重新索取".into());
        }
        if sent.as_str() != request {
            // 同一台设备换了密钥重发：旧 request 对应它已不持有的密钥，刷新与核销都会害它。
            return Err("已有申请，请稍后".into());
        }
        // 幂等重发：不动 claim、不动 claimed_at、不核销。
        return Ok(());
    }
    if waiting >= MAX_PENDING {
        return Err("待批申请过多，请等房主处理后重试".into());
    }
    ticket.claim = Some((who.clone(), request.to_owned()));
    ticket.claimed_at = t;
    r.seq = r.seq.wrapping_add(1);
    Ok(())
}

/// 拒绝一份申请：作废它名下待批的码（一张码本来就是发给一个人的）。
pub(super) fn reject(r: &mut Room, who: &Id) -> Result<()> {
    let before = r.tickets.len();
    r.tickets
        .retain(|_, k| !k.claim.as_ref().is_some_and(|c| &c.0 == who));
    if r.tickets.len() == before {
        return Err("没有待批的申请".into());
    }
    r.seq = r.seq.wrapping_add(1);
    Ok(())
}

/// 一次成员轮换：核销票据（`add`）、插入成员、推进代数、给每位成员排一条 control 包。
///
/// 批准（[`Command::Approve`]）与 [`Command::Rotate`] 共用这条落地路径；写盘与换内存留在
/// `change` 里，这里只改传入的房间副本。
pub(super) fn rotate(
    r: &mut Room,
    who: &Id,
    previous: u64,
    token: &Id,
    add: Option<(Id, Id)>,
    remove: Option<Id>,
    packets: &[(Id, String)],
) -> Result<Vec<(String, BTreeSet<Id>, bool)>> {
    if previous != r.epoch || packets.len() > MAX_MEMBERS || add.is_some() && remove.is_some() {
        return Err("成员状态已变化".into());
    }
    if let Some((tag, new)) = add {
        // 批准即核销：删票与入群在同一次落盘里，不会出现「批准了但票还在」。
        let ticket = r.tickets.remove(&tag).ok_or("邀请码过期")?;
        if ticket.claim.as_ref().map(|x| &x.0) != Some(&new) {
            return Err("入群申请不匹配".into());
        }
        // 退过群的设备重新入群：它还在 members 里但已不活跃，插入必然失败——只有这种重名
        // 放行；已在群里的成员重名照旧报错，不放宽。重新入群成功就清掉退群标记，否则它永远
        // 被判成不活跃：投递一条都轮不到它，每次长轮询只收到 Removed。
        let fresh = r.members.insert(new.clone());
        let back = r.departed.remove(&new);
        if !fresh && !back {
            return Err("入群申请不匹配".into());
        }
        // 这台设备已经进来：它名下剩下的待批申请（一人两票）一并作废，别留一张批不上的码。
        r.tickets
            .retain(|_, k| !k.claim.as_ref().is_some_and(|c| c.0 == new));
        r.seq = r.seq.wrapping_add(1);
    } else if let Some(old) = remove {
        if &old == who || !r.members.remove(&old) {
            return Err("移出目标无效".into());
        }
        r.departed.remove(&old);
        // 移出即换钥：未使用的票据一并作废（既有语义）。
        r.tickets.clear();
        r.seq = r.seq.wrapping_add(1);
        for item in &mut r.queue {
            if item.control {
                item.waiting.remove(&old);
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
    let mut added = Vec::new();
    for (member, blob) in packets {
        if blob.len() > 2 * 1024 * 1024 {
            return Err("成员密钥包过大".into());
        }
        added.push((blob.clone(), [member.clone()].into(), true));
    }
    Ok(added)
}

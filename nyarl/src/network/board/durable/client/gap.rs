//! L28：跨代空洞——成员更新包丢了以后，客户端怎么继续往下走。
//!
//! 成员更新包（control 包）在链密钥上每代推进一次：中间少一代，后面的包就都解不开，
//! 那些代次的消息也就永远读不出来。中继现在给 control 包设了期限（server.rs 的
//! CONTROL_TTL），离线太久的成员回来正是这种状态。以前客户端在 `incoming` 里直接
//! `Err`：这条包既不敢确认、也装不进去，重连一次卡一次，永远出不去。
//!
//! 现在的做法：已越过的代次直接确认掉；相邻的代次照旧安装（装不上不马上确认，退避重试
//! 三次，见 [`Retry`]）；中间缺代的那一段记成一条可见状态、只报一次，然后把这一条确认掉
//! 继续往后取。

use super::*;
use std::time::Duration;
use tokio::time::Instant;

/// 一条成员更新包与本机当前代次的关系。
#[derive(Debug, PartialEq, Eq)]
enum Span {
    /// 已经越过这一代（重投、重复的包）：确认掉，不必再装
    Behind,
    /// 相邻的那一代；本机还没入群时，入群那一代也走这里
    Adjacent,
    /// 中间缺了几代：链密钥接不上，这一段读不出来
    Hole,
}

fn span(cur: u64, epoch: u64) -> Span {
    if cur == 0 {
        // 还没入群：入群那代由包自己决定，装得上就用（第 0 代不存在，装不上会变成空洞）
        Span::Adjacent
    } else if epoch <= cur {
        Span::Behind
    } else if epoch == cur + 1 {
        Span::Adjacent
    } else {
        Span::Hole
    }
}

/// 读不出来的那一段的可见状态：只报一次，之后同段的消息静默确认掉。
pub(super) struct Lost {
    /// 已经报过：后续消息只确认、不再上报
    told: bool,
    /// 正等着退避重试的那一条（见 [`Retry`]）
    retry: Option<Retry>,
    /// 退避间隔：产品值是 [`RETRY_DELAYS`]，测试里换成 0 免得真等 21 秒
    pub(super) delays: [Duration; 3],
}

impl Default for Lost {
    fn default() -> Self {
        Self {
            told: false,
            retry: None,
            delays: RETRY_DELAYS,
        }
    }
}

/// 装代失败的退避间隔：装不上之后依次等 1 s / 4 s / 16 s 再试。
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(4),
    Duration::from_secs(16),
];

/// 相邻代却装不上、还欠着一次重试的那一条成员更新包。
///
/// 这一代的成员更新包在中继上只有一份：装不上就立刻确认掉，从那代起的消息永远解不开。
/// 所以先不确认，按 [`RETRY_DELAYS`] 退避重试（包留在内存里，不必再问中继要）；三次都
/// 装不上才当空洞处理（确认掉、只报一次「读不到」），免得一直堵着后面的消息。
///
/// 只是内存态：进程重启后中继会把这一条重投，自然从头再试一次。
pub(super) struct Retry {
    pub(super) key: Id,
    pub(super) epoch: u64,
    pub(super) blob: String,
    /// 已经失败过几次（第一次装也算一次）
    failures: usize,
    /// 下一次重试到点的时刻
    due: Instant,
    /// 退避间隔：产品值是 [`RETRY_DELAYS`]，测试里换成 0
    delays: [Duration; 3],
}

fn lost_text(cur: u64) -> String {
    if cur == 0 {
        return "入群所需的成员更新包已不在中继上（离线太久被清理），房间消息读不出来；要恢复请让群主重新邀请入群。".to_owned();
    }
    format!(
        "第 {} 代的成员更新包已不在中继上（离线太久被清理），第 {} 代起的消息读不出来；要恢复请让群主重新邀请入群。",
        cur + 1,
        cur + 1
    )
}

impl Lost {
    /// 记一条读不出来的投递：先把这一条确认掉（`ack` 置成它的 key，主循环下一轮就发出去，
    /// 中继因此不会再把同一位置排在队头），并且只在第一次返回要上报的文案。
    fn skip(&mut self, ack: &mut Option<Id>, key: Id, cur: u64) -> Option<String> {
        *ack = Some(key);
        let first = !self.told;
        self.told = true;
        first.then(|| lost_text(cur))
    }

    /// 相邻代装不上：先不确认，排一次退避重试。
    pub(super) fn defer(&mut self, key: Id, epoch: u64, blob: String) {
        self.retry = Some(Retry {
            key,
            epoch,
            blob,
            failures: 1,
            due: Instant::now() + self.delays[0],
            delays: self.delays,
        });
    }

    /// 下一次重试到点的时刻；没有待重试的就是 `None`。主循环据此决定到点之前不再向中继要
    /// 下一条：没确认的那条还在队头，再要只会被立刻重投，退避就白等了。
    pub(super) fn due(&self) -> Option<Instant> {
        self.retry.as_ref().map(|r| r.due)
    }

    /// 取走到点的那一条；还没到点就留在原地等。
    pub(super) fn take(&mut self) -> Option<Retry> {
        if self.retry.as_ref()?.due > Instant::now() {
            return None;
        }
        self.retry.take()
    }

    /// 重试又装不上：还欠着退避就排下一次（返回 `None`，仍然不确认）；三次退避都试过了就
    /// 返回这一条，由调用方按空洞处理（确认 + 只报一次「读不到」）。
    pub(super) fn failed(&mut self, mut retry: Retry) -> Option<Id> {
        if retry.failures < retry.delays.len() {
            retry.due = Instant::now() + retry.delays[retry.failures];
            retry.failures += 1;
            self.retry = Some(retry);
            return None;
        }
        Some(retry.key)
    }
}

impl<F: FnMut(Ev)> Chat<'_, F> {
    /// L28：这一条成员更新包要不要装。已越过的代次确认掉、缺代的这一段降级成「该段消息
    /// 不可读」——两种都算处理完了，返回 true，调用方继续往后取。
    pub(super) fn control_skip(&mut self, key: &Id, epoch: u64) -> Result<bool> {
        let cur = self.d.n();
        match span(cur, epoch) {
            Span::Adjacent => Ok(false),
            Span::Behind => {
                self.d.ack = Some(key.clone());
                Ok(true)
            }
            Span::Hole => self.hole(key.clone(), None).map(|()| true),
        }
    }

    /// L28：这一段读不出来。确认掉这一条（否则每次重连都停在同一位置）、把这段记成一条
    /// 可见状态（只报一次），然后由主循环继续往后取。
    pub(super) fn hole(&mut self, key: Id, why: Option<String>) -> Result<()> {
        let cur = self.d.n();
        if let Some(text) = self.lost.skip(&mut self.d.ack, key, cur) {
            let text = match why {
                Some(why) => format!("{text}（{why}）"),
                None => text,
            };
            (self.emit)(Ev::Problem(text));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L28：成员更新包按「离本机多远」分三种处理；中间缺代不再断连。
    #[test]
    fn control_frames_are_routed_by_how_far_ahead_they_are() {
        assert_eq!(span(1, 1), Span::Behind, "同代的包是重投：确认掉");
        assert_eq!(span(5, 2), Span::Behind, "更早的包同理");
        assert_eq!(span(1, 2), Span::Adjacent);
        assert_eq!(span(1, 3), Span::Hole, "中间少一代：链密钥接不上");
        assert_eq!(
            span(0, 4),
            Span::Adjacent,
            "还没入群时，入群那代由包自己决定"
        );
    }

    /// L28：空洞之后不再停在同一个位置——读不出来的那条确认掉、接着往后走，
    /// 但「这一段不可读」只报一次。
    #[test]
    fn a_hole_is_acked_and_reported_only_once() {
        let mut lost = Lost::default();
        let mut ack = None;
        let text = lost
            .skip(&mut ack, "k1".to_owned(), 1)
            .expect("第一处空洞必须报");
        assert_eq!(
            ack.as_deref(),
            Some("k1"),
            "读不出来的那条必须确认掉，否则重连还停在它上面"
        );
        assert!(
            text.contains("第 2 代") && text.contains("读不出来"),
            "{text}"
        );
        let mut ack = None;
        assert_eq!(
            lost.skip(&mut ack, "k2".to_owned(), 1),
            None,
            "同一段只报一次"
        );
        assert_eq!(
            ack.as_deref(),
            Some("k2"),
            "后续消息照样确认，位置继续往后走"
        );
    }

    /// L28：入群那一代的包就丢了：文案指向重新邀请，而不是笼统的「第几代」。
    #[test]
    fn a_joiner_that_missed_its_join_epoch_is_told_to_rejoin() {
        let mut lost = Lost::default();
        let mut ack = None;
        let text = lost
            .skip(&mut ack, "k1".to_owned(), 0)
            .expect("第一次必须报");
        assert_eq!(ack.as_deref(), Some("k1"));
        assert!(text.contains("入群") && text.contains("重新邀请"), "{text}");
    }
}

//! L28 / 补读：跨代空洞、装不上的包、越过的旧代——客户端怎么收敛着继续走。
//!
//! 成员更新包（control 包）在链密钥上每代推进一次：中间少一代，后面的包就都解不开，
//! 那些代次的消息也就永远读不出来。中继给 control 包留满 24 小时（`server/catchup.rs`
//! 的 `catchup_ttl`），所以「离线太久」这件事现在有一个明确的窗口。以前客户端在
//! `incoming` 里直接 `Err`：这条包既不敢确认、也装不进去，重连一次卡一次，永远出不去。
//!
//! 现在的做法（设计 `scratch/next/catchup-24h.md` §5.2 的 C1–C3）：
//!
//! - 已越过的代次直接确认掉；相邻的代次照旧安装；中间缺代的那一段记成一条可见状态、
//!   只报一次，然后把这一条确认掉继续往后取（[`lost_text`]）；
//! - 相邻代却装不上（包坏了、链密钥不连续）：**不确认**，按 [`RETRY_DELAYS`] 退避重试
//!   三次；三次都用尽就停在这里（C1）——中继上那一份是唯一副本，确认掉就永远拿不回来；
//! - 投递摘要不符：跳过这一条、报一次，不结束会话（C2）；
//! - 旧代消息：本机已推进到下一代，这些条目过期了，单独计数并换成过期文案（C3）。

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

/// 补读收敛的可见状态：报过没有、欠着的那次重试、停下来的位置、跳过的东西各记一份。
pub(super) struct Lost {
    /// 已经报过：后续消息只确认、不再上报
    told: bool,
    /// 正等着退避重试的那一条（见 [`Retry`]）
    retry: Option<Retry>,
    /// 装代三次都用尽，已经停止向中继要下一条（C1）
    blocked: bool,
    /// 摘要不符的投递已经报过（C2）
    mismatch: bool,
    /// 旧代消息按代计数（C3）：代次 → 条数
    expired: BTreeMap<u64, usize>,
    /// 退避间隔：产品值是 [`RETRY_DELAYS`]，测试里换成 0 免得真等 21 秒
    pub(super) delays: [Duration; 3],
}

impl Default for Lost {
    fn default() -> Self {
        Self {
            told: false,
            retry: None,
            blocked: false,
            mismatch: false,
            expired: BTreeMap::new(),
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
/// 所以先不确认，按 [`RETRY_DELAYS`] 退避重试（包留在内存里，不必再问中继要）。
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
        return "入群所需的成员更新包已不在中继上（离线太久被清理，中继只留 24 小时），房间消息读不出来；要恢复请让群主重新邀请入群。".to_owned();
    }
    format!(
        "第 {} 代的成员更新包已不在中继上（离线太久被清理，中继只留 24 小时），第 {} 代起的消息读不出来；要恢复请让群主重新邀请入群。",
        cur + 1,
        cur + 1
    )
}

/// 装代三次都用尽（C1）：这一代只有中继上那一份副本，停下来等重启再试。
///
/// 文案要说清两件事：从哪一代起读不到（这一段消息就没了），以及出路是重新邀请——
/// 重启解决不了就只能是群主重新发码。
fn blocked_text(epoch: u64) -> String {
    format!(
        "第 {epoch} 代的成员更新包装不上，从第 {epoch} 代起读不到，已停止接收；需要重新邀请入群（重启后会再试一次）。"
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

    /// 摘要不符（C2）：跳过这一条、报一次，会话继续。
    fn mismatch(&mut self) -> Option<&'static str> {
        let first = !self.mismatch;
        self.mismatch = true;
        first.then_some("有一条投递摘要不符，已跳过（未发送确认）。")
    }

    /// 旧代消息（C3）：本机已推进到 `cur`，`epoch` 那一代的条目过期了。
    ///
    /// 按代计数，同一代只返回一次文案：补读一次会成串投来同一代的旧消息，逐条报会刷屏。
    fn expired(&mut self, epoch: u64, cur: u64) -> Option<String> {
        let count = self.expired.entry(epoch).or_insert(0);
        *count += 1;
        (*count == 1).then(|| format!("第 {cur} 代之前的消息已过期，不再保留。"))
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

    /// 重试又装不上：还欠着退避就排下一次（返回 `false`，仍然不确认）；三次退避都试过了
    /// 就返回 `true`，由调用方按 C1 处理（不确认、停止消费）。
    pub(super) fn failed(&mut self, mut retry: Retry) -> bool {
        if retry.failures < retry.delays.len() {
            retry.due = Instant::now() + retry.delays[retry.failures];
            retry.failures += 1;
            self.retry = Some(retry);
            return false;
        }
        true
    }

    /// 装代彻底装不上（C1）：记下「已停止消费」，返回要报的文案（同一次会话只报一次）。
    fn block(&mut self, epoch: u64) -> Option<String> {
        if self.blocked {
            return None;
        }
        self.blocked = true;
        Some(blocked_text(epoch))
    }

    fn blocked(&self) -> bool {
        self.blocked
    }

    /// 测试用：某一代的过期消息计到几条（C3 的独立计数）。
    #[cfg(test)]
    pub(super) fn expired_count(&self, epoch: u64) -> usize {
        self.expired.get(&epoch).copied().unwrap_or(0)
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

    /// 投递摘要不符（C2）：跳过这一条（下一轮 `NextAfter` 越过去）、报一次，不结束会话。
    ///
    /// 摘要不符是这一条投递自己的毛病，重启后同一条还会被投到；按老做法直接 `Err` 会让每次
    /// 启动都死在它上面，补读把暴露面从个位数放大到上百条之后这一条尤其要命。
    pub(super) fn mismatch(&mut self, key: Id) {
        self.skip = Some(key);
        if let Some(text) = self.lost.mismatch() {
            (self.emit)(Ev::Problem(text.to_owned()));
        }
    }

    /// 读不开的投递：旧代（C3）与更新代（空洞）各走各的，其余按缺房间密钥的老路。
    pub(super) async fn rejected(&mut self, epoch: u64, key: Id) -> Result<()> {
        let cur = self.d.n();
        // C3：本机已经推进到 cur，epoch 那一代的条目过期了——不是校验失败，也不再保留
        if epoch < cur {
            self.skip = Some(key);
            if let Some(text) = self.lost.expired(epoch, cur) {
                (self.emit)(Ev::Problem(text));
            }
            return Ok(());
        }
        // L28：代次比本机新——这一段的成员更新包已经不在中继上了，这些消息永远解不开
        if epoch > cur {
            return self.hole(key, None);
        }
        self.skip = Some(key);
        if self.d.epoch.as_ref().is_some_and(|e| !e.has_room_key()) {
            (self.emit)(Ev::Problem("房间密钥未安装，已向房主请求重发。".into()));
            let _ = self.request_room_key().await;
        } else {
            (self.emit)(Ev::Problem(
                "有一条消息未通过校验，已跳过，未发送确认。".into(),
            ));
        }
        Ok(())
    }

    /// 下一次装代重试到点的时刻：到点之前主循环不再向中继要下一条。
    pub(super) fn retry_due(&self) -> Option<Instant> {
        self.lost.due()
    }

    /// 装代已经停下（C1）：主循环不再向中继要下一条。
    pub(super) fn blocked(&self) -> bool {
        self.lost.blocked()
    }

    /// 到点再装一次那一代：装上了照常往下走；仍装不上就再排一次退避。
    ///
    /// 三次退避都用尽之后**不确认**、也不再往下取（C1）：这一代只有中继上那一份副本，
    /// 确认掉就永远拿不回来了；停下来等重启，中继上那一份还在，重启还能再试一次。
    pub(super) async fn retry_install(&mut self) -> Result<()> {
        let Some(retry) = self.lost.take() else {
            return Ok(());
        };
        let installed = cipher::install(
            &self.d.room,
            &self.d.who,
            retry.epoch,
            &retry.blob,
            self.d.chain,
            self.d.joining.as_ref().map(|j| &j.keys),
        );
        match installed {
            Ok(installed) => self.adopt(retry.key, installed).await,
            Err(_) => {
                let epoch = retry.epoch;
                if self.lost.failed(retry) {
                    if let Some(text) = self.lost.block(epoch) {
                        (self.emit)(Ev::Problem(text));
                    }
                }
                Ok(())
            }
        }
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

    /// C1：三次退避都用尽之后不再确认、停止消费，且只报一次。
    #[test]
    fn a_frame_that_never_installs_stops_the_session_without_acking() {
        let mut lost = Lost {
            delays: [Duration::ZERO; 3],
            ..Default::default()
        };
        lost.defer("k1".to_owned(), 2, "blob".to_owned());
        // 三次重试：前两次仍欠着退避，第三次用尽
        let mut retry = lost.take().expect("第一次到点就该取到");
        assert!(!lost.failed(retry), "还欠着退避：继续等下一次");
        retry = lost.take().expect("第二次到点");
        assert!(!lost.failed(retry), "还欠着退避");
        retry = lost.take().expect("第三次到点");
        assert!(lost.failed(retry), "第三次用尽：交回调用方按 C1 处理");
        assert!(!lost.blocked(), "failed 只报告「用尽」，不自己改状态");
        let text = lost.block(2).expect("第一次停下来必须报");
        assert!(
            text.contains("从第 2 代起读不到") && text.contains("需要重新邀请"),
            "{text}"
        );
        assert_eq!(lost.block(2), None, "停下来之后不再重复报");
        assert!(lost.blocked(), "主循环据此不再向中继要下一条");
    }

    /// C3：旧代消息按代单独计数，同一代只报一次，文案说清是过期而不是校验失败。
    #[test]
    fn messages_of_older_generations_are_counted_once_per_generation() {
        let mut lost = Lost::default();
        let first = lost.expired(2, 5).expect("第一条第 2 代的旧消息要报");
        assert_eq!(
            first, "第 5 代之前的消息已过期，不再保留。",
            "文案要说清是「第几代之前」过期了"
        );
        assert_eq!(lost.expired(2, 5), None, "同一代只报一次");
        assert_eq!(lost.expired(2, 5), None);
        assert_eq!(lost.expired_count(2), 3, "三条旧代消息都要单独计数");
        assert!(
            lost.expired(3, 5).is_some(),
            "另一代的旧消息另算一条，不被前一代的「已报过」吞掉"
        );
        assert_eq!(lost.expired_count(3), 1);
    }

    /// C2：摘要不符只报一次，跳过的是这一条，不牵连会话。
    #[test]
    fn a_mismatched_digest_is_reported_once() {
        let mut lost = Lost::default();
        let text = lost.mismatch().expect("第一次必须报");
        assert!(
            text.contains("摘要不符") && text.contains("已跳过"),
            "{text}"
        );
        assert_eq!(lost.mismatch(), None, "同一次会话只报一次");
    }
}

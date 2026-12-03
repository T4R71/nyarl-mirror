//! 邀请码在剪贴板里的租约：复制后 60 秒，到点仍在才清空。
//!
//! egui 只有写剪贴板的接口，读要借 eframe 的 `ViewportCommand::RequestPaste`：本帧发出请求，
//! 集成层在帧末读一次系统剪贴板，下一帧以 `Event::Paste` 把内容送回来。读不到（空剪贴板、
//! 内容不是文本、窗口最小化没跑那一帧）就按「不知道」处理，宁可留着也不误清。

use std::time::{Duration, Instant};

/// 复制后在剪贴板里留多久。
pub(super) const LEASE: Duration = Duration::from_secs(60);

/// 倒计时与等待重绘的间隔。
pub(super) const TICK: Duration = Duration::from_secs(1);

/// 发出读取请求后等 `Event::Paste` 回来的上限，超过就当读不到。
const PROBE: Duration = Duration::from_secs(2);

/// 剪贴板现在的内容仍是复制出去的那个邀请码时才该清。
///
/// `None` 表示读不到，空串表示剪贴板是空的：两者都不动（本来也没有可清的东西）。
pub(super) fn should_clear(clipboard_now: Option<&str>, copied: &str) -> bool {
    clipboard_now == Some(copied)
}

/// [`Lease::sweep`] 的结论，调用方据此决定要不要发读取请求、清空剪贴板。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Step {
    /// 还没到点，或者还在等 `Event::Paste` 回来：下一帧再看。
    Wait,
    /// 发一次 `ViewportCommand::RequestPaste`。
    Probe,
    /// 剪贴板仍是这个邀请码：清空。
    Clear,
    /// 剪贴板已经换成别的、或者读不到：不动，租约结束。
    Keep,
}

/// 一次复制留下的租约。
#[derive(Debug)]
pub(super) struct Lease {
    /// 复制出去的邀请码。
    code: String,
    /// 到点时刻。
    deadline: Instant,
    /// 读取请求发出的时刻；到期后只发一次。
    probe: Option<Instant>,
}

impl Lease {
    /// 记下这次复制。
    pub(super) fn start(code: String, now: Instant) -> Self {
        Self {
            code,
            deadline: now + LEASE,
            probe: None,
        }
    }

    /// 还剩几秒（向上取整，给倒计时文案用）。
    pub(super) fn remaining(&self, now: Instant) -> u64 {
        let left = self.deadline.saturating_duration_since(now);
        u64::try_from(left.as_millis().div_ceil(1000)).unwrap_or(u64::MAX)
    }

    /// 测试用：一个已经到期的租约（不能靠等 60 秒）。
    #[cfg(test)]
    pub(super) fn expired(code: String, now: Instant) -> Self {
        Self {
            code,
            deadline: now,
            probe: None,
        }
    }

    /// 已经发出读取请求、还在等 `Event::Paste` 回来。
    pub(super) fn awaiting(&self) -> bool {
        self.probe.is_some()
    }

    /// 推进一步：`pasted` 是本帧的 `Event::Paste` 内容。
    pub(super) fn sweep(&mut self, now: Instant, pasted: Option<&str>) -> Step {
        if now < self.deadline {
            return Step::Wait;
        }
        match self.probe {
            // 到期后只问一次。
            None => {
                self.probe = Some(now + PROBE);
                Step::Probe
            }
            Some(until) => match pasted {
                Some(text) if should_clear(Some(text), &self.code) => Step::Clear,
                Some(_) => Step::Keep,
                None if now >= until => Step::Keep,
                None => Step::Wait,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code() -> String {
        "nyarl://invite/AAAA".to_owned()
    }

    #[test]
    fn clears_only_while_the_clipboard_still_holds_the_code() {
        let code = code();
        assert!(should_clear(Some(&code), &code));
        assert!(!should_clear(Some("后来复制的别的东西"), &code));
        assert!(!should_clear(None, &code));
        assert!(!should_clear(Some(""), &code));
    }

    #[test]
    fn nothing_happens_before_the_lease_expires() {
        let start = Instant::now();
        let mut lease = Lease::start(code(), start);
        assert_eq!(lease.remaining(start), 60);
        assert_eq!(lease.sweep(start, None), Step::Wait);
        assert_eq!(lease.sweep(start + LEASE - TICK, Some("别的")), Step::Wait);
        // 到期前收到的粘贴事件不当剪贴板读数用。
        assert_eq!(lease.sweep(start + LEASE, None), Step::Probe);
    }

    #[test]
    fn the_probe_is_sent_once_and_gives_up_when_nothing_comes_back() {
        let start = Instant::now();
        let mut lease = Lease::start(code(), start);
        assert!(!lease.awaiting());
        assert_eq!(lease.sweep(start + LEASE, None), Step::Probe);
        assert!(lease.awaiting());
        assert_eq!(lease.sweep(start + LEASE + TICK, None), Step::Wait);
        assert_eq!(lease.sweep(start + LEASE + PROBE, None), Step::Keep);
    }

    #[test]
    fn the_code_left_in_the_clipboard_gets_cleared() {
        let start = Instant::now();
        let mut lease = Lease::start(code(), start);
        assert_eq!(lease.sweep(start + LEASE, None), Step::Probe);
        assert_eq!(
            lease.sweep(start + LEASE + TICK, Some(&code())),
            Step::Clear
        );
    }

    #[test]
    fn a_later_copy_survives_the_lease() {
        let start = Instant::now();
        let mut lease = Lease::start(code(), start);
        assert_eq!(lease.sweep(start + LEASE, None), Step::Probe);
        assert_eq!(
            lease.sweep(start + LEASE + TICK, Some("用户后来复制的")),
            Step::Keep
        );
    }
}

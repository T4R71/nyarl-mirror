//! Offline wall-clock validation for authentication lockouts.
//!
//! This module does not provide trusted UTC and does not persist observations
//! across process restarts. It only rejects unreadable wall-clock values,
//! in-process rollback, and an obvious disagreement with the monotonic clock.
//!
//! 基线按调用方各持一份，不放在进程级共享槽位里：共享槽位里「先读时钟、后写回」的并发顺序
//! 会把更早的读数排到更晚的读数之后，同一进程内的正常读数就被判成回退（并发测试、中继、
//! 节点、房间服务都是多线程轮询）。每线程自己的读数天然按时间先后排列，比较同一来源的两次
//! 读数不会互相踩。

use crate::error::PqcError;
use std::cell::RefCell;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_CLOCK_DIVERGENCE_SECS: u64 = 10 * 60;

#[derive(Clone, Copy)]
struct ClockObservation {
    wall_secs: u64,
    monotonic: Instant,
}

/// 一个调用方的时钟观测器：只和**本观测器**上一次读数比较，因此不受别的线程读数的
/// 先后顺序影响。
#[derive(Default)]
struct ClockMonitor {
    previous: Option<ClockObservation>,
}

impl ClockMonitor {
    #[must_use]
    const fn new() -> Self {
        Self { previous: None }
    }

    /// Read the local wall clock and validate it against this monitor's previous
    /// wall-clock and monotonic-clock observation.
    ///
    /// # Errors
    ///
    /// Returns an error when the wall clock is before the Unix epoch, moves
    /// backwards, or the two clocks diverge by more than ten minutes between
    /// observations.
    fn observe(&mut self) -> Result<u64, PqcError> {
        let wall_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| PqcError::Crypto("system wall clock is before the Unix epoch".into()))?
            .as_secs();
        self.observe_at(wall_secs, Instant::now())
    }

    /// 与 [`ClockMonitor::observe`] 同一判定，读数由调用方给出：测试用它构造并发与抖动的读数序列。
    fn observe_at(&mut self, wall_secs: u64, monotonic: Instant) -> Result<u64, PqcError> {
        if let Some(previous) = self.previous {
            validate_clock_progress(
                previous.wall_secs,
                wall_secs,
                elapsed_tolerating_jitter(previous.monotonic, monotonic),
            )?;
        }
        self.previous = Some(ClockObservation {
            wall_secs,
            monotonic,
        });
        Ok(wall_secs)
    }
}

thread_local! {
    /// 进程里每个线程各一份：本线程的读数只和本线程上一次读数比。
    static MONITOR: RefCell<ClockMonitor> = const { RefCell::new(ClockMonitor::new()) };
}

/// Read the local wall clock and validate it against this thread's previous
/// wall-clock and monotonic-clock observation.
///
/// # Errors
///
/// Returns an error when the wall clock is before the Unix epoch, moves
/// backwards, or the two clocks diverge by more than ten minutes between
/// observations.
pub fn wall_clock_now_secs() -> Result<u64, PqcError> {
    // 线程正在销毁时 TLS 已经拆掉：退化成一次不带基线的读数，不让取时钟这条路 panic。
    MONITOR
        .try_with(|monitor| monitor.borrow_mut().observe())
        .unwrap_or_else(|_| ClockMonitor::new().observe())
}

/// 两次单调读数之间的间隔。采样抖动（虚拟机的跨核计数器、时钟源切换）会让后一次读数略小于
/// 前一次，实测是微秒级；这种情况按 0 处理，不把抖动当成时钟回退。真正的墙钟回退由
/// [`validate_clock_progress`] 的墙钟检查拦住，墙钟跳变由它与单调时钟的偏差上限拦住。
fn elapsed_tolerating_jitter(previous: Instant, current: Instant) -> Duration {
    current
        .checked_duration_since(previous)
        .unwrap_or(Duration::ZERO)
}

fn validate_clock_progress(
    previous_wall_secs: u64,
    current_wall_secs: u64,
    monotonic_elapsed: Duration,
) -> Result<(), PqcError> {
    let wall_elapsed = current_wall_secs
        .checked_sub(previous_wall_secs)
        .ok_or_else(|| {
            PqcError::Crypto("system wall clock moved backwards during authentication".into())
        })?;
    let divergence = wall_elapsed.abs_diff(monotonic_elapsed.as_secs());
    if divergence > MAX_CLOCK_DIVERGENCE_SECS {
        return Err(PqcError::Crypto(
            "system wall clock disagrees with the monotonic clock".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_callers_see_no_false_clock_rollback() {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..200 {
                        wall_clock_now_secs()
                            .expect("同一进程内的并发读数不应被判成时钟回退");
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    fn a_later_arriving_earlier_reading_is_not_a_clock_rollback() {
        // 并发窗口的确定性复现：另一个调用方的读数更晚写回，本线程拿到的是更早的读数。
        let base = Instant::now();
        let mut monitor = ClockMonitor::new();
        monitor
            .observe_at(1_000, base + Duration::from_millis(5))
            .unwrap();
        monitor
            .observe_at(1_000, base)
            .expect("同一进程内更早的读数不应被判成时钟回退");
        // 抖动之后基线换成新读数，后续正常推进照旧通过。
        assert_eq!(
            monitor
                .observe_at(1_001, base + Duration::from_secs(1))
                .unwrap(),
            1_001
        );
    }

    #[test]
    fn independent_callers_do_not_share_a_baseline() {
        // 进程级共享槽位下，后到的调用方会拿自己的第一次读数和别人的读数比。
        let base = Instant::now();
        let mut first = ClockMonitor::new();
        let mut second = ClockMonitor::new();
        first.observe_at(2_000, base).unwrap();
        second
            .observe_at(1_000, base + Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            first
                .observe_at(2_000, base + Duration::from_secs(2))
                .unwrap(),
            2_000
        );
        assert_eq!(
            second
                .observe_at(1_001, base + Duration::from_secs(3))
                .unwrap(),
            1_001
        );
    }

    #[test]
    fn wall_clock_rollback_is_rejected() {
        let result = validate_clock_progress(1_000, 999, Duration::from_secs(1));

        assert!(result.is_err());
    }

    #[test]
    fn wall_clock_rollback_through_the_monitor_is_rejected() {
        let base = Instant::now();
        let mut monitor = ClockMonitor::new();
        monitor.observe_at(1_000, base).unwrap();

        assert!(monitor
            .observe_at(999, base + Duration::from_secs(1))
            .is_err());
    }

    #[test]
    fn excessive_wall_and_monotonic_divergence_is_rejected() {
        let result = validate_clock_progress(1_000, 1_601, Duration::ZERO);

        assert!(result.is_err());
    }

    #[test]
    fn divergence_at_the_limit_is_accepted() {
        validate_clock_progress(1_000, 1_600, Duration::ZERO).unwrap();
    }

    #[test]
    fn public_https_time_sources_are_not_present() {
        let source = include_str!("time.rs").to_ascii_lowercase();
        let manifest = include_str!("../../Cargo.toml").to_ascii_lowercase();
        let removed_client_name = ["ur", "eq"].concat();
        let secure_url_scheme = ["https", "://"].concat();
        let plain_url_scheme = ["http", "://"].concat();

        assert!(!manifest.contains(&removed_client_name));
        assert!(!source.contains(&secure_url_scheme));
        assert!(!source.contains(&plain_url_scheme));
    }
}

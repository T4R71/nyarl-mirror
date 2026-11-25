//! Offline wall-clock validation for authentication lockouts.
//!
//! This module does not provide trusted UTC and does not persist observations
//! across process restarts. It only rejects unreadable wall-clock values,
//! in-process rollback, and an obvious disagreement with the monotonic clock.

use crate::error::PqcError;
use parking_lot::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_CLOCK_DIVERGENCE_SECS: u64 = 10 * 60;

#[derive(Clone, Copy)]
struct ClockObservation {
    wall_secs: u64,
    monotonic: Instant,
}

static LAST_OBSERVATION: Mutex<Option<ClockObservation>> = Mutex::new(None);

/// Read the local wall clock and validate it against this process's previous
/// wall-clock and monotonic-clock observation.
///
/// # Errors
///
/// Returns an error when the wall clock is before the Unix epoch, moves
/// backwards, the monotonic clock moves backwards, or the two clocks diverge
/// by more than ten minutes between observations.
pub fn wall_clock_now_secs() -> Result<u64, PqcError> {
    // 读数与写回必须在同一把锁内：先读时钟、后取锁的线程可能排在更晚的观测之后，
    // 于是「自己的读数更早」会被误判成时钟回退。并行测试线程和生产的并发调用
    // （中继、节点、房间服务）都会命中这个窗口。
    let mut previous = LAST_OBSERVATION.lock();
    let wall_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PqcError::Crypto("system wall clock is before the Unix epoch".into()))?
        .as_secs();
    let monotonic = Instant::now();
    if let Some(observation) = *previous {
        let monotonic_elapsed = monotonic
            .checked_duration_since(observation.monotonic)
            .ok_or_else(|| PqcError::Crypto("monotonic clock moved backwards".into()))?;
        validate_clock_progress(observation.wall_secs, wall_secs, monotonic_elapsed)?;
    }
    *previous = Some(ClockObservation {
        wall_secs,
        monotonic,
    });
    Ok(wall_secs)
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
    fn wall_clock_rollback_is_rejected() {
        let result = validate_clock_progress(1_000, 999, Duration::from_secs(1));

        assert!(result.is_err());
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

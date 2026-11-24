//! 直连优先的连接编排：按邀请码里的 endpoints 串行尝试，单条与总预算双上限。
//!
//! 失败不得静默：每次尝试的结果都进 `DirectOutcome`，由调用方逐条上报并决定
//! 路径状态（直连 / 中继 / 未知）。

use crate::network::node::types::PathKind;
use std::future::Future;
use std::time::{Duration, Instant};

/// 单个直连候选的超时
pub const DIRECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// 全部直连候选共享的总预算
pub const DIRECT_TOTAL_BUDGET: Duration = Duration::from_secs(15);

/// 一条直连候选：可达地址 + 该地址应归属的 peer_id。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectCandidate {
    pub addr: String,
    /// 邀请码里声明的归属 peer_id；握手完成后若对端不是它，该候选失败。
    pub expected_peer_id: Option<[u8; 32]>,
    /// 邀请码里声明的身份公钥；握手时逐字节比对。
    pub expected_peer_pk: Option<[u8; 32]>,
}

impl DirectCandidate {
    #[must_use]
    pub fn new(addr: String) -> Self {
        Self {
            addr,
            expected_peer_id: None,
            expected_peer_pk: None,
        }
    }
}

/// 单次尝试的失败记录；`error` 会原样展示给用户，不允许空串。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptRecord {
    pub addr: String,
    pub error: String,
}

/// 直连串行尝试的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectOutcome {
    Connected {
        addr: String,
        failures: Vec<AttemptRecord>,
    },
    AllFailed {
        failures: Vec<AttemptRecord>,
    },
}

impl DirectOutcome {
    #[must_use]
    pub fn failures(&self) -> &[AttemptRecord] {
        match self {
            Self::Connected { failures, .. } | Self::AllFailed { failures } => failures,
        }
    }

    #[must_use]
    pub fn connected_addr(&self) -> Option<&str> {
        match self {
            Self::Connected { addr, .. } => Some(addr),
            Self::AllFailed { .. } => None,
        }
    }
}

/// 直连全部失败后应落到哪条路径。
///
/// 只有确实存在可用的中继地址时才允许落到 `Relay`；否则如实报 `Unknown`。
#[must_use]
pub fn fallback_path_kind(relay_available: bool) -> PathKind {
    if relay_available {
        PathKind::Relay
    } else {
        PathKind::Unknown
    }
}

/// 按顺序串行尝试每个候选，单条超时 `attempt_timeout`，总计不超过 `total_budget`。
pub async fn try_candidates<F, Fut>(
    candidates: &[DirectCandidate],
    attempt_timeout: Duration,
    total_budget: Duration,
    mut attempt: F,
) -> DirectOutcome
where
    F: FnMut(&DirectCandidate) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let deadline = Instant::now() + total_budget;
    let mut failures = Vec::new();
    for candidate in candidates {
        let now = Instant::now();
        if now >= deadline {
            failures.push(AttemptRecord {
                addr: candidate.addr.clone(),
                error: format!(
                    "未尝试：直连总预算 {} 秒已用尽",
                    total_budget.as_secs()
                ),
            });
            break;
        }
        let budget = attempt_timeout.min(deadline - now);
        match tokio::time::timeout(budget, attempt(candidate)).await {
            Ok(Ok(())) => {
                return DirectOutcome::Connected {
                    addr: candidate.addr.clone(),
                    failures,
                }
            }
            Ok(Err(error)) => failures.push(AttemptRecord {
                addr: candidate.addr.clone(),
                error,
            }),
            Err(_) => failures.push(AttemptRecord {
                addr: candidate.addr.clone(),
                error: format!("连接超时（{} 毫秒）", budget.as_millis()),
            }),
        }
    }
    DirectOutcome::AllFailed { failures }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(addr: &str) -> DirectCandidate {
        DirectCandidate::new(addr.to_owned())
    }

    #[tokio::test]
    async fn first_working_candidate_wins_and_failures_are_recorded() {
        let candidates = [candidate("a:1"), candidate("b:2"), candidate("c:3")];
        let mut tried = Vec::new();
        let outcome = try_candidates(
            &candidates,
            DIRECT_ATTEMPT_TIMEOUT,
            DIRECT_TOTAL_BUDGET,
            |candidate| {
                tried.push(candidate.addr.clone());
                let addr = candidate.addr.clone();
                async move {
                    if addr == "b:2" {
                        Ok(())
                    } else {
                        Err(format!("{addr} 被拒绝"))
                    }
                }
            },
        )
        .await;
        assert_eq!(outcome.connected_addr(), Some("b:2"));
        assert_eq!(tried, vec!["a:1", "b:2"]);
        let failures = outcome.failures();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].addr, "a:1");
        assert!(failures[0].error.contains("被拒绝"));
    }

    #[tokio::test]
    async fn slow_candidate_is_cut_off_by_the_per_attempt_timeout() {
        let candidates = [candidate("slow:1"), candidate("fast:2")];
        let outcome = try_candidates(
            &candidates,
            Duration::from_millis(30),
            DIRECT_TOTAL_BUDGET,
            |candidate| {
                let addr = candidate.addr.clone();
                async move {
                    if addr == "slow:1" {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Ok(())
                }
            },
        )
        .await;
        assert_eq!(outcome.connected_addr(), Some("fast:2"));
        let failures = outcome.failures();
        assert_eq!(failures.len(), 1);
        assert!(failures[0].error.contains("超时"), "{:?}", failures[0]);
    }

    #[tokio::test]
    async fn every_candidate_failing_lands_on_the_relay_path() {
        let candidates = [candidate("a:1"), candidate("b:2")];
        let outcome = try_candidates(
            &candidates,
            DIRECT_ATTEMPT_TIMEOUT,
            DIRECT_TOTAL_BUDGET,
            |_| async { Err("握手失败".to_owned()) },
        )
        .await;
        assert!(matches!(outcome, DirectOutcome::AllFailed { .. }));
        assert_eq!(outcome.failures().len(), 2);
        // 有中继可退 → Relay；没有中继地址时如实报 Unknown，不谎报中继
        assert_eq!(fallback_path_kind(true), PathKind::Relay);
        assert_eq!(fallback_path_kind(false), PathKind::Unknown);
    }

    #[tokio::test]
    async fn exhausted_total_budget_stops_further_attempts() {
        let candidates = [candidate("a:1"), candidate("b:2")];
        let mut tried = 0usize;
        let outcome = try_candidates(
            &candidates,
            DIRECT_ATTEMPT_TIMEOUT,
            Duration::from_millis(30),
            |_| {
                tried += 1;
                async {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    Err("慢".to_owned())
                }
            },
        )
        .await;
        assert_eq!(tried, 1, "总预算用尽后不得再试下一条");
        let failures = outcome.failures();
        assert_eq!(failures.len(), 2);
        assert!(failures[1].error.contains("总预算"), "{failures:?}");
    }
}

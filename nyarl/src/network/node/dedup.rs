//! 幂等底座：`MsgTag` 与每会话内存去重表。
//!
//! 本期不做自动重发，只保证同一份消息被重复投递时不会二次展示或二次落盘。

use std::collections::{HashSet, VecDeque};

/// 每会话最多记住的去重标签数
pub const MAX_SEEN_TAGS_PER_SESSION: usize = 1024;

/// 一条消息的幂等标签：发送者 peer_id + 该会话内的单调序号。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MsgTag {
    pub sender_peer_id: String,
    pub session_seq: u64,
}

impl MsgTag {
    #[must_use]
    pub fn new(sender_peer_id: &str, session_seq: u64) -> Self {
        Self {
            sender_peer_id: sender_peer_id.to_owned(),
            session_seq,
        }
    }
}

/// 单会话去重表。超过上限时淘汰最旧的标签。
#[derive(Debug, Default)]
pub struct SessionDedup {
    seen: HashSet<MsgTag>,
    order: VecDeque<MsgTag>,
}

impl SessionDedup {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 第一次见到该标签返回 `true`；重复投递返回 `false`。
    pub fn observe(&mut self, tag: MsgTag) -> bool {
        if self.seen.contains(&tag) {
            return false;
        }
        self.seen.insert(tag.clone());
        self.order.push_back(tag);
        while self.order.len() > MAX_SEEN_TAGS_PER_SESSION {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        true
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.order.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_tag_is_seen_only_once() {
        let mut dedup = SessionDedup::new();
        assert!(dedup.observe(MsgTag::new("peer-a", 7)));
        assert!(!dedup.observe(MsgTag::new("peer-a", 7)));
        // 不同会话序号 / 不同发送者都是新消息
        assert!(dedup.observe(MsgTag::new("peer-a", 8)));
        assert!(dedup.observe(MsgTag::new("peer-b", 7)));
        assert_eq!(dedup.len(), 3);
    }

    #[test]
    fn oldest_tag_is_evicted_past_the_capacity() {
        let mut dedup = SessionDedup::new();
        for seq in 0..u64::try_from(MAX_SEEN_TAGS_PER_SESSION).unwrap() {
            assert!(dedup.observe(MsgTag::new("peer-a", seq)));
        }
        assert_eq!(dedup.len(), MAX_SEEN_TAGS_PER_SESSION);
        // 第 1025 条挤掉最旧的 0
        assert!(dedup.observe(MsgTag::new("peer-a", 1024)));
        assert_eq!(dedup.len(), MAX_SEEN_TAGS_PER_SESSION);
        assert!(
            dedup.observe(MsgTag::new("peer-a", 0)),
            "最旧的标签已被淘汰，重新投递按新消息处理"
        );
        // 0 重新入表又挤掉了 1；紧接着的重复投递仍然是重复
        assert!(!dedup.observe(MsgTag::new("peer-a", 0)));
        assert_eq!(dedup.len(), MAX_SEEN_TAGS_PER_SESSION);
    }
}

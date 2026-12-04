//! 发送分档的唯一出处：单帧直传、分块、种子直传三档阈值，以及中继「空间不足」拒绝的判据。
//!
//! 产品口径是不设单文件上限，只靠「房间配额 + 种子直传」，所以分块档维持 128 MiB 不动
//! （33 帧的预算同时管着并发与内存），超过它的一律走种子直传；种子档取协议天花板 64 GiB
//! （`durable::pipe::MAX_CHUNKS` x 1 MiB，也就是中继单次传输的上限）。
//!
//! GUI、CLI 与拉取通道都从这里取数字，改动只在本文一处。

/// 单帧直传：随消息投递的附件上限（`attachment::FILE_LIMIT`）。
pub(crate) const DIRECT: u64 = 8 * 1024 * 1024;
/// 分块传输：单文件 33 帧（32 片 + 1 header），与 `durable::file::MAX_TOTAL` 同源。
pub(crate) const CHUNKED: u64 = 128 * 1024 * 1024;
/// 种子直传：卡片能表达的最大体积，与 `durable::pull_client::MAX_OFFER` 同源。
pub(crate) const SEED: u64 = 64 * 1024 * 1024 * 1024;

/// 选中文件按大小走哪条通道。安卓没有分块入口（Java 侧按 ≤8 MiB 直传、其余种子），只有桌面端用它。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Route {
    /// ≤[`DIRECT`]：单帧附件。
    Single,
    /// [`DIRECT`]–[`CHUNKED`]：分块发送。
    Chunked,
    /// [`CHUNKED`]–[`SEED`]：作为种子提供，对方下载时直连本机。
    Seed,
    /// >[`SEED`]：超过卡片能表达的上限。
    TooBig,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) fn route(size: u64) -> Route {
    if size <= DIRECT {
        Route::Single
    } else if size <= CHUNKED {
        Route::Chunked
    } else if size <= SEED {
        Route::Seed
    } else {
        Route::TooBig
    }
}

/// 超过种子上限时的拒绝文案：数字从 [`SEED`] 现算，不另写一份。
pub(crate) fn too_big() -> String {
    format!(
        "单个文件最大 {} GiB：已到中继单次传输与卡片能表达的上限",
        SEED >> 30
    )
}

/// 中继拒绝写入时的两句话：`durable::server` 产出，客户端据它把分块上传降级成直传。
pub(crate) const ROOM_FULL: &str = "离线队列已满";
pub(crate) const TOTAL_FULL: &str = "中继总容量已满，请稍后重试";
/// 降级时给用户的一句话：半个文件已经在中继上，必须说清发生了什么、接下来怎么走。
pub(crate) const FALLBACK: &str = "房间空间不足，改为直传（对方下载时需本机在线）";

/// 这条中继错误是不是「房间空间不足」。是就该改走种子直传，而不是把剩下的片继续投进去。
pub(crate) fn quota_rejection(message: &str) -> bool {
    message == ROOM_FULL || message == TOTAL_FULL
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn three_tiers_meet_exactly_at_their_boundaries() {
        assert_eq!(route(0), Route::Single);
        assert_eq!(route(DIRECT), Route::Single);
        assert_eq!(route(DIRECT + 1), Route::Chunked);
        assert_eq!(route(128 * MIB), Route::Chunked);
        assert_eq!(route(128 * MIB + 1), Route::Seed);
        assert_eq!(route(SEED), Route::Seed);
        assert_eq!(route(SEED + 1), Route::TooBig);
    }

    /// 分块档就是 128 MiB：一条产品决定，不随种子档一起涨。
    #[test]
    fn chunked_tier_stays_at_128_mib() {
        assert_eq!(CHUNKED, 128 * MIB);
        assert_eq!(DIRECT, 8 * MIB);
    }

    /// 种子档就是协议天花板 64 GiB：卡片最多 65536 片 x 1 MiB。
    #[test]
    fn seed_tier_is_the_protocol_ceiling() {
        assert_eq!(SEED, 64 * GIB);
        assert_eq!(SEED / MIB, 64 * 1024);
        assert!(
            too_big().starts_with("单个文件最大 64 GiB"),
            "{}",
            too_big()
        );
        assert!(too_big().contains("上限"), "拒绝要说清原因：{}", too_big());
    }

    #[test]
    fn only_the_two_quota_replies_count_as_room_full() {
        assert!(quota_rejection(ROOM_FULL));
        assert!(quota_rejection(TOTAL_FULL));
        assert!(!quota_rejection("房间投递过多，请稍后重试"));
        assert!(!quota_rejection(
            "建房配额已满：同一创建者最多同时持有 8 个未回收房间"
        ));
        assert!(!quota_rejection("群成员已变更，请重新发送"));
        assert!(!quota_rejection(""));
    }
}

//! 落盘观测：只在测试构建里存在的计数器。
//!
//! 父模块的 `mod stats;` 带 `cfg(test)`，调用点也都写在 `#[cfg(test)]` 里，所以发布版
//! 的落盘路径与加观测之前逐字节一致：这里没有一个函数、一个静态量进生产构建。
//!
//! 只回答两件事：一次动作落了几次盘、每次落了多少字节。`take` 读走并清零，测试按
//! 「清零 → 做一次动作 → 取数」量单个动作的成本。

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// 客户端整份房间状态落盘：次数、总字节、单次最小 / 最大字节。
static SAVES: AtomicUsize = AtomicUsize::new(0);
static SAVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static SAVE_MIN: AtomicUsize = AtomicUsize::new(usize::MAX);
static SAVE_MAX: AtomicUsize = AtomicUsize::new(0);
/// `local::atomic` 的底层写：次数、总字节。
static WRITES: AtomicUsize = AtomicUsize::new(0);
static WRITE_BYTES: AtomicUsize = AtomicUsize::new(0);
/// 中继整房落盘（`server::atomic`）：次数、总字节。
static RELAY_WRITES: AtomicUsize = AtomicUsize::new(0);
static RELAY_BYTES: AtomicUsize = AtomicUsize::new(0);
/// 客户端一次动作里的整份保存落在哪一步。
static DELIVER: AtomicUsize = AtomicUsize::new(0);
static DISPLAY: AtomicUsize = AtomicUsize::new(0);
static ACK: AtomicUsize = AtomicUsize::new(0);
static SEND: AtomicUsize = AtomicUsize::new(0);

/// 收一条消息会依次落盘的三步，以及发一条消息的那一步。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    /// 交付：解出一条投递，并把读取位置整份落盘（`client/disk.rs` 的 `deliver`）
    Deliver,
    /// 展示确认：界面看过了，把待确认位落盘（`client.rs` 的 `Input::Displayed`）
    Display,
    /// 确认：中继收下确认后清掉待确认位（`client.rs` 的 `ack`）
    Ack,
    /// 发送：密文入网之前先落盘（`client.rs` 的 `publish`）
    Send,
}

/// `take` 一次取走的全部数字；没有发生的项是 0。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Counts {
    pub(super) saves: usize,
    pub(super) save_bytes: usize,
    pub(super) save_min: usize,
    pub(super) save_max: usize,
    pub(super) writes: usize,
    pub(super) write_bytes: usize,
    pub(super) relay_writes: usize,
    pub(super) relay_bytes: usize,
    pub(super) deliver: usize,
    pub(super) display: usize,
    pub(super) ack: usize,
    pub(super) send: usize,
}

impl Counts {
    /// 单次整份保存的平均字节数；一次都没有时是 0。
    pub(super) fn save_avg(&self) -> usize {
        if self.saves == 0 {
            0
        } else {
            self.save_bytes / self.saves
        }
    }
}

/// 客户端整份房间状态落了一次盘，`bytes` 是落盘内容的长度。
pub(super) fn saved(bytes: usize) {
    SAVES.fetch_add(1, Relaxed);
    SAVE_BYTES.fetch_add(bytes, Relaxed);
    SAVE_MIN.fetch_min(bytes, Relaxed);
    SAVE_MAX.fetch_max(bytes, Relaxed);
}

/// `local::atomic` 写完一份文件。
pub(super) fn wrote(bytes: usize) {
    WRITES.fetch_add(1, Relaxed);
    WRITE_BYTES.fetch_add(bytes, Relaxed);
}

/// 中继 `server::atomic` 写完一份文件。
pub(super) fn relay_wrote(bytes: usize) {
    RELAY_WRITES.fetch_add(1, Relaxed);
    RELAY_BYTES.fetch_add(bytes, Relaxed);
}

/// 客户端某一步的整份保存落了盘。
pub(super) fn bump(phase: Phase) {
    let counter = match phase {
        Phase::Deliver => &DELIVER,
        Phase::Display => &DISPLAY,
        Phase::Ack => &ACK,
        Phase::Send => &SEND,
    };
    counter.fetch_add(1, Relaxed);
}

/// 读走并清零：测试拿它当「从这一刻开始计量」用。
pub(super) fn take() -> Counts {
    let saves = SAVES.swap(0, Relaxed);
    let save_min = SAVE_MIN.swap(usize::MAX, Relaxed);
    Counts {
        saves,
        save_bytes: SAVE_BYTES.swap(0, Relaxed),
        save_min: if saves == 0 { 0 } else { save_min },
        save_max: SAVE_MAX.swap(0, Relaxed),
        writes: WRITES.swap(0, Relaxed),
        write_bytes: WRITE_BYTES.swap(0, Relaxed),
        relay_writes: RELAY_WRITES.swap(0, Relaxed),
        relay_bytes: RELAY_BYTES.swap(0, Relaxed),
        deliver: DELIVER.swap(0, Relaxed),
        display: DISPLAY.swap(0, Relaxed),
        ack: ACK.swap(0, Relaxed),
        send: SEND.swap(0, Relaxed),
    }
}

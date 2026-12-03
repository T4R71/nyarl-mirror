//! 落盘观测：只在测试构建里存在的计数器。
//!
//! 父模块的 `mod stats;` 带 `cfg(test)`，调用点也都写在 `#[cfg(test)]` 里，所以发布版
//! 的落盘路径与加观测之前逐字节一致：这里没有一个函数、一个静态量进生产构建。
//!
//! 只回答三件事：一次动作落了几次盘、每次落了多少字节、追加了几条日志记录。`take` 读走并
//! 清零，测试按「清零 → 做一次动作 → 取数」量单个动作的成本。

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// 客户端一次快照：次数、总字节（`state.json` + `epoch-<n>.bin`）、单次最小 / 最大。
static SNAPSHOTS: AtomicUsize = AtomicUsize::new(0);
static SNAPSHOT_BYTES: AtomicUsize = AtomicUsize::new(0);
static SNAPSHOT_MIN: AtomicUsize = AtomicUsize::new(usize::MAX);
static SNAPSHOT_MAX: AtomicUsize = AtomicUsize::new(0);
/// 快照里两个文件的字节数，以及那个大文件（`epoch-<n>.bin`）被重写了几次。
static STATE_BYTES: AtomicUsize = AtomicUsize::new(0);
static EPOCH_BYTES: AtomicUsize = AtomicUsize::new(0);
static EPOCH_WRITES: AtomicUsize = AtomicUsize::new(0);
/// 日志追加：条数、payload 总字节、`sync_data` 次数。
static APPENDS: AtomicUsize = AtomicUsize::new(0);
static APPEND_BYTES: AtomicUsize = AtomicUsize::new(0);
static SYNCS: AtomicUsize = AtomicUsize::new(0);
/// `local::atomic` 的底层整文件写：次数、总字节。
static WRITES: AtomicUsize = AtomicUsize::new(0);
static WRITE_BYTES: AtomicUsize = AtomicUsize::new(0);
/// 中继整房落盘（`server::atomic`）：次数、总字节。
static RELAY_WRITES: AtomicUsize = AtomicUsize::new(0);
static RELAY_BYTES: AtomicUsize = AtomicUsize::new(0);

/// `take` 一次取走的全部数字；没有发生的项是 0。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Counts {
    pub(super) snapshots: usize,
    pub(super) snapshot_bytes: usize,
    pub(super) snapshot_min: usize,
    pub(super) snapshot_max: usize,
    pub(super) state_bytes: usize,
    pub(super) epoch_bytes: usize,
    pub(super) epoch_writes: usize,
    pub(super) appends: usize,
    pub(super) append_bytes: usize,
    pub(super) syncs: usize,
    pub(super) writes: usize,
    pub(super) write_bytes: usize,
    pub(super) relay_writes: usize,
    pub(super) relay_bytes: usize,
}

/// 落了一次快照：`bytes` 是这一次写下的数据字节（`state.json` + `epoch-<n>.bin`），
/// `state`/`epoch` 是两个文件各自的字节数。
pub(super) fn snapshot(bytes: usize, state: usize, epoch: usize) {
    SNAPSHOTS.fetch_add(1, Relaxed);
    SNAPSHOT_BYTES.fetch_add(bytes, Relaxed);
    SNAPSHOT_MIN.fetch_min(bytes, Relaxed);
    SNAPSHOT_MAX.fetch_max(bytes, Relaxed);
    STATE_BYTES.fetch_add(state, Relaxed);
    EPOCH_BYTES.fetch_add(epoch, Relaxed);
    if epoch > 0 {
        EPOCH_WRITES.fetch_add(1, Relaxed);
    }
}

/// 追加了一条日志记录。
pub(super) fn appended(bytes: usize) {
    APPENDS.fetch_add(1, Relaxed);
    APPEND_BYTES.fetch_add(bytes, Relaxed);
}

/// 一次 `sync_data`。
pub(super) fn synced() {
    SYNCS.fetch_add(1, Relaxed);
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

/// 量字节的用例先拿这把锁：计数是进程全局的，并行跑的别的用例会把数字搅乱。
///
/// 锁的范围只是「客户端落盘」这一类用例（`client/tests.rs`）：它们量的是同一批全局计数，
/// 彼此串行才对得上账；别的模块的用例不碰这些计数。
pub(super) fn exclusive() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 读走并清零：测试拿它当「从这一刻开始计量」用。
pub(super) fn take() -> Counts {
    let snapshots = SNAPSHOTS.swap(0, Relaxed);
    let snapshot_min = SNAPSHOT_MIN.swap(usize::MAX, Relaxed);
    Counts {
        snapshots,
        snapshot_bytes: SNAPSHOT_BYTES.swap(0, Relaxed),
        snapshot_min: if snapshots == 0 { 0 } else { snapshot_min },
        snapshot_max: SNAPSHOT_MAX.swap(0, Relaxed),
        state_bytes: STATE_BYTES.swap(0, Relaxed),
        epoch_bytes: EPOCH_BYTES.swap(0, Relaxed),
        epoch_writes: EPOCH_WRITES.swap(0, Relaxed),
        appends: APPENDS.swap(0, Relaxed),
        append_bytes: APPEND_BYTES.swap(0, Relaxed),
        syncs: SYNCS.swap(0, Relaxed),
        writes: WRITES.swap(0, Relaxed),
        write_bytes: WRITE_BYTES.swap(0, Relaxed),
        relay_writes: RELAY_WRITES.swap(0, Relaxed),
        relay_bytes: RELAY_BYTES.swap(0, Relaxed),
    }
}

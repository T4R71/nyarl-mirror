//! 落盘观测：只在测试构建里存在的计数器。
//!
//! 父模块的 `mod stats;` 带 `cfg(test)`，调用点也都写在 `#[cfg(test)]` 里，所以发布版
//! 的落盘路径与加观测之前逐字节一致：这里没有一个函数、一个静态量进生产构建。
//!
//! 只回答三件事：一次动作落了几次盘、每次落了多少字节、追加了几条日志记录。`take` 读走并
//! 清零，测试按「清零 → 做一次动作 → 取数」量单个动作的成本。
//!
//! # 按线程记账
//!
//! 一本账只挂在一个线程上（`thread_local`），`take` 只读本线程那一本：`cargo test` 一个
//! 用例一个线程，并发跑的别的用例记的数字不会混进来。写盘发生在两处别的线程上，账要能回到
//! 发起动作的那个线程：
//!
//! - **写盘线程**（`client::writer`）：起线程时把发起线程的账本交过去，追加、`sync_data`
//!   与整文件写就记在发起它的那本账上（[inherit] / [adopt]）；
//! - **中继整房写**（`server::state::atomic`）：跑在 tokio worker 上，任务还会在 worker 之间
//!   搬，按线程认不出来源；`Hub::open` 把中继根目录登记到打开它的线程的账上，写盘点按文件
//!   路径回查（[opened]、[relay_wrote]）。
//!
//! 其余记账点都在发起动作的线程上：客户端快照（`client::layout` 的 `note`）由调用
//! `save`/`compact` 的那个线程记，用例都在用例线程上直接调它们。

use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
};

/// 一本账：一次快照的次数、总字节（`state.json` + `epoch-<n>.bin`）、单次最小 / 最大。
///
/// 一本账会被两个线程同时记（会话线程 + 它的写盘线程，或会话线程 + 中继 worker），所以字段
/// 是原子量；`Relaxed` 够用：这里只数数，不拿它同步任何别的内存。
pub(super) struct Ledger {
    snapshots: AtomicUsize,
    snapshot_bytes: AtomicUsize,
    snapshot_min: AtomicUsize,
    snapshot_max: AtomicUsize,
    /// 快照里两个文件的字节数，以及那个大文件（`epoch-<n>.bin`）被重写了几次。
    state_bytes: AtomicUsize,
    epoch_bytes: AtomicUsize,
    epoch_writes: AtomicUsize,
    /// 日志追加：条数、payload 总字节、`sync_data` 次数。
    appends: AtomicUsize,
    append_bytes: AtomicUsize,
    syncs: AtomicUsize,
    /// `local::atomic` 的底层整文件写：次数、总字节。
    writes: AtomicUsize,
    write_bytes: AtomicUsize,
    /// 中继整房落盘（`server::atomic`）：次数、总字节。
    relay_writes: AtomicUsize,
    relay_bytes: AtomicUsize,
}

impl Ledger {
    /// 一本空账：`snapshot_min` 的初值是 `usize::MAX`（`fetch_min` 的空值）。
    fn empty() -> Self {
        Self {
            snapshots: AtomicUsize::new(0),
            snapshot_bytes: AtomicUsize::new(0),
            snapshot_min: AtomicUsize::new(usize::MAX),
            snapshot_max: AtomicUsize::new(0),
            state_bytes: AtomicUsize::new(0),
            epoch_bytes: AtomicUsize::new(0),
            epoch_writes: AtomicUsize::new(0),
            appends: AtomicUsize::new(0),
            append_bytes: AtomicUsize::new(0),
            syncs: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            write_bytes: AtomicUsize::new(0),
            relay_writes: AtomicUsize::new(0),
            relay_bytes: AtomicUsize::new(0),
        }
    }
}

thread_local! {
    /// 本线程的账本：第一次记账时建，之后一直用这一本。
    static LEDGER: RefCell<Option<Arc<Ledger>>> = const { RefCell::new(None) };
}

/// 本线程的账本（没有就建一本）。
fn ledger() -> Arc<Ledger> {
    LEDGER.with(|slot| {
        let mut slot = slot.borrow_mut();
        Arc::clone(slot.get_or_insert_with(|| Arc::new(Ledger::empty())))
    })
}

/// 记一笔：写进本线程的账本。
fn bump(at: impl FnOnce(&Ledger)) {
    at(&ledger());
}

/// 起子线程前取一次：子线程要用发起线程的这一本账（[adopt]）。
pub(super) fn inherit() -> Arc<Ledger> {
    ledger()
}

/// 子线程开头认领父线程的账本：它记的账归发起它的那个线程。
pub(super) fn adopt(at: Arc<Ledger>) {
    LEDGER.with(|slot| *slot.borrow_mut() = Some(at));
}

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
    bump(|ledger| {
        ledger.snapshots.fetch_add(1, Relaxed);
        ledger.snapshot_bytes.fetch_add(bytes, Relaxed);
        ledger.snapshot_min.fetch_min(bytes, Relaxed);
        ledger.snapshot_max.fetch_max(bytes, Relaxed);
        ledger.state_bytes.fetch_add(state, Relaxed);
        ledger.epoch_bytes.fetch_add(epoch, Relaxed);
        if epoch > 0 {
            ledger.epoch_writes.fetch_add(1, Relaxed);
        }
    });
}

/// 追加了一条日志记录。
pub(super) fn appended(bytes: usize) {
    bump(|ledger| {
        ledger.appends.fetch_add(1, Relaxed);
        ledger.append_bytes.fetch_add(bytes, Relaxed);
    });
}

/// 一次 `sync_data`。
pub(super) fn synced() {
    bump(|ledger| {
        ledger.syncs.fetch_add(1, Relaxed);
    });
}

/// `local::atomic` 写完一份文件。
pub(super) fn wrote(bytes: usize) {
    bump(|ledger| {
        ledger.writes.fetch_add(1, Relaxed);
        ledger.write_bytes.fetch_add(bytes, Relaxed);
    });
}

/// 中继根目录 → 打开它的线程的那本账：中继的整房写跑在 tokio worker 上，按路径回查来源。
static ROOTS: Mutex<Vec<(PathBuf, Arc<Ledger>)>> = Mutex::new(Vec::new());

/// 登记一个中继根目录（`Hub::open`）：这个根目录下的整房写记到本线程的账上。
pub(super) fn opened(root: &Path) {
    let ledger = ledger();
    let mut roots = ROOTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    roots.retain(|(at, _)| at != root);
    roots.push((root.to_path_buf(), ledger));
}

/// 这个文件算哪本账：登记过的最长根目录前缀，没登记过就是本线程那本。
fn root_of(at: &Path) -> Arc<Ledger> {
    let matched = {
        let roots = ROOTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut best: Option<(usize, &Arc<Ledger>)> = None;
        for (root, ledger) in roots.iter() {
            if !at.starts_with(root) {
                continue;
            }
            let depth = root.components().count();
            if best.is_none_or(|(at, _)| depth > at) {
                best = Some((depth, ledger));
            }
        }
        best.map(|(_, ledger)| Arc::clone(ledger))
    };
    match matched {
        Some(ledger) => ledger,
        None => ledger(),
    }
}

/// 中继 `server::atomic` 写完一份文件：`at` 是那个文件的路径（按它回查账本）。
pub(super) fn relay_wrote(at: &Path, bytes: usize) {
    let ledger = root_of(at);
    ledger.relay_writes.fetch_add(1, Relaxed);
    ledger.relay_bytes.fetch_add(bytes, Relaxed);
}

/// 读走并清零：测试拿它当「从这一刻开始计量」用。
pub(super) fn take() -> Counts {
    let ledger = ledger();
    let snapshots = ledger.snapshots.swap(0, Relaxed);
    let snapshot_min = ledger.snapshot_min.swap(usize::MAX, Relaxed);
    Counts {
        snapshots,
        snapshot_bytes: ledger.snapshot_bytes.swap(0, Relaxed),
        snapshot_min: if snapshots == 0 { 0 } else { snapshot_min },
        snapshot_max: ledger.snapshot_max.swap(0, Relaxed),
        state_bytes: ledger.state_bytes.swap(0, Relaxed),
        epoch_bytes: ledger.epoch_bytes.swap(0, Relaxed),
        epoch_writes: ledger.epoch_writes.swap(0, Relaxed),
        appends: ledger.appends.swap(0, Relaxed),
        append_bytes: ledger.append_bytes.swap(0, Relaxed),
        syncs: ledger.syncs.swap(0, Relaxed),
        writes: ledger.writes.swap(0, Relaxed),
        write_bytes: ledger.write_bytes.swap(0, Relaxed),
        relay_writes: ledger.relay_writes.swap(0, Relaxed),
        relay_bytes: ledger.relay_bytes.swap(0, Relaxed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一次取数里全是零：别的线程记的账没混进来。
    fn nothing() -> Counts {
        Counts {
            snapshots: 0,
            snapshot_bytes: 0,
            snapshot_min: 0,
            snapshot_max: 0,
            state_bytes: 0,
            epoch_bytes: 0,
            epoch_writes: 0,
            appends: 0,
            append_bytes: 0,
            syncs: 0,
            writes: 0,
            write_bytes: 0,
            relay_writes: 0,
            relay_bytes: 0,
        }
    }

    /// 别的线程记的账不算进本线程：以前的进程级静态量正是 CI 上「第二次快照说重写了凭据」的
    /// 串扰源——并发跑的别的用例把自己的写盘算进了这条断言。
    #[test]
    fn another_threads_counts_stay_out_of_this_one() {
        take();
        std::thread::spawn(|| {
            snapshot(1000, 900, 100);
            appended(21);
            synced();
            wrote(64);
        })
        .join()
        .unwrap();
        assert_eq!(take(), nothing());
        // 本线程自己记的账看得见：清零之后只有这一份
        snapshot(1000, 900, 100);
        let own = take();
        assert_eq!(own.snapshots, 1);
        assert_eq!(own.epoch_writes, 1);
        assert_eq!(own.state_bytes, 900);
        assert_eq!(own.snapshot_min, 1000);
        assert_eq!(own.snapshot_max, 1000);
    }

    /// 中继的整房写在 tokio worker 那样的别的线程上：根目录登记过就记回登记它的那本账。
    #[test]
    fn a_registered_root_reports_back_to_the_thread_that_opened_it() {
        let dir = tempfile::tempdir().unwrap();
        opened(dir.path());
        take();
        let at = dir.path().join("room").join("state.json");
        std::thread::scope(|scope| {
            scope.spawn(|| relay_wrote(&at, 42));
        });
        let counts = take();
        assert_eq!(
            counts.relay_writes, 1,
            "登记的根目录下的写盘要回到登记的账上"
        );
        assert_eq!(counts.relay_bytes, 42);
    }

    /// 没登记过的路径算本线程的账：同一线程上直连落盘的用例照旧能量。
    #[test]
    fn an_unregistered_path_counts_on_this_thread() {
        take();
        relay_wrote(Path::new("no-such-root/room/state.json"), 7);
        let counts = take();
        assert_eq!(counts.relay_writes, 1);
        assert_eq!(counts.relay_bytes, 7);
    }
}

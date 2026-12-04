//! 写盘线程：追加、fsync 与快照交接都在这一条专用线程上做（设计 §3.5、§3.9）。
//!
//! 会话任务只做内存操作与编码，把「写哪些字节」交给这里；命令走有界通道（[`QUEUE`] 条），
//! 通道满就顶住调用方——压缩期间持续投递只会排队，不会丢。
//!
//! # 交接顺序（两文件交接）
//!
//! ```text
//! 1. epoch-<e>.bin        原子写（只有需要重基时才写）
//! 2. state-<k+1>.json     原子写：提交点
//! 3. journal-<k+1>.log    文件头 + 尾巴 + Commit，一次原子写（写完已 sync）
//! 4. 切换                 之后的追加都进新卷
//! 5. 回收                 只留 k+1 与 k 两代
//! ```
//!
//! 尾巴是交接期间仍然排进通道的追加：它们先写进旧卷（崩溃回退到旧快照时一条不丢），
//! 再拷进新卷；`Commit{upto_seq=k, upto_len=旧卷字节数}` 标明尾巴拷完了。恢复时新卷没有
//! Commit 就整份不认，回落上一代（`layout::pick`）。
//!
//! # 提交点与「不丢」
//!
//! 只有 `sync` 返回之后，追加才算落定：写盘线程按通道顺序处理，所以凡是在某个 `sync`
//! 之前排进去的追加，都在那次 `sync` 返回时落在当时那一卷里。交接（第 1–3 步）期间排进来
//! 的追加，`sync` 会等到交接做完再 `sync_data` 新卷——调用方拿到的顺序与盘上的顺序一致。
//!
//! # 两层阈值
//!
//! [`META`]（512 条 / 64 KiB）触发一次元数据压缩：新快照 + 新日志卷，大文件
//! `epoch-<e>.bin` 沿用旧的（代次没变就能沿用，mls 的推进由日志重放补齐）。
//! [`EPOCH`]（4096 条 / 1 MiB）触发 epoch 重基：连 `epoch-<e>.bin` 一起重写，缩短重启时的重放。

use super::super::journal::{self, Header, Record};
use super::super::local::atomic;
use super::super::Result;
use super::journal::Log;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering::Relaxed};
use std::{
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
};

/// 元数据压缩的阈值：512 条或 64 KiB。
pub(super) const META: Budget = Budget {
    records: 512,
    bytes: 64 * 1024,
};
/// epoch 重基的阈值：4096 条或 1 MiB。
pub(super) const EPOCH: Budget = Budget {
    records: 4096,
    bytes: 1024 * 1024,
};
/// 有界通道容量：写盘落后这么多条就顶住投递（背压），不丢。
const QUEUE: usize = 128;

/// 一层阈值：条数 + 字节，任意一项到点就压缩。
pub(super) struct Budget {
    pub(super) records: u64,
    pub(super) bytes: u64,
}

impl Budget {
    pub(super) fn due(&self, counts: Counts) -> bool {
        counts.records >= self.records || counts.bytes >= self.bytes
    }
}

/// 一层阈值量到的东西：自上次压缩以来追加了几条、多少字节。
#[derive(Clone, Copy, Default)]
pub(super) struct Counts {
    pub(super) records: u64,
    pub(super) bytes: u64,
}

impl Counts {
    pub(super) fn add(&mut self, len: usize) {
        self.records += 1;
        self.bytes += len as u64;
    }
}

/// 一次快照交接要写的全部内容。
pub(super) struct Job {
    /// 新快照的代数（也是新日志卷的名字）
    pub(super) seq: u64,
    /// 这份快照的 MLS 代次：写进新卷的文件头
    pub(super) epoch_n: u64,
    /// 密封后的 `state-<seq>.json`
    pub(super) state: Vec<u8>,
    /// 要重写 `epoch-<e>.bin` 时给；沿用旧文件时是 None（`state` 里已经指向旧的那份）
    pub(super) epoch: Option<EpochBlob>,
}

/// 一份要落到 `epoch-<seq>.bin` 的本代凭据字节。
pub(super) struct EpochBlob {
    pub(super) seq: u64,
    pub(super) bytes: Vec<u8>,
}

enum Task {
    Append(Record),
    Sync(mpsc::Sender<Out>),
    Handoff(Box<Job>, mpsc::Sender<Out>),
    Stop(mpsc::Sender<Out>),
}

/// 线程内部的错误一律先收成文字：它要跨线程回给调用方，也得能存进 `Shared`。
type Out = std::result::Result<(), String>;

/// 写盘线程的句柄。最后一个引用丢掉时停机 flush（排空通道、落盘、等线程退出）。
pub(super) struct Writer {
    tx: mpsc::SyncSender<Task>,
    thread: Option<std::thread::JoinHandle<()>>,
    failure: Arc<Mutex<Option<String>>>,
}

impl Writer {
    /// 在已经落好的 `journal-<seq>.log` 上开工：载入那一遍已经验过文件头并截过尾。
    pub(super) fn start(
        dir: &Path,
        seq: u64,
        epoch_seq: u64,
        prev: Option<(u64, u64)>,
    ) -> Result<Self> {
        let log = Log::append_to(&dir.join(format!("journal-{seq}.log")))?;
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let failure = Arc::new(Mutex::new(None));
        let mut disk = Disk {
            dir: dir.to_path_buf(),
            log,
            seq,
            epoch_seq,
            prev,
            failure: Arc::clone(&failure),
            stop: None,
            next: None,
        };
        // 写盘线程替发起线程记账：接手指令线程的那本账，`take` 才读得到它追加 / sync 的次数。
        #[cfg(test)]
        let ledger = super::super::stats::inherit();
        let thread = std::thread::Builder::new()
            .name("nyarl-room-writer".into())
            .spawn(move || {
                #[cfg(test)]
                super::super::stats::adopt(ledger);
                disk.run(&rx)
            })?;
        Ok(Self {
            tx,
            thread: Some(thread),
            failure,
        })
    }

    /// 追加一条记录：只排队，不等落盘（`Recv` 走这里）。
    pub(super) fn append(&self, record: Record) -> Result<()> {
        self.check()?;
        self.tx.send(Task::Append(record)).map_err(|_| gone())
    }

    /// 把攒下的追加落到盘上：`sync_data` 走完才返回。
    pub(super) fn sync(&self) -> Result<()> {
        self.check()?;
        let (tx, rx) = mpsc::channel();
        self.tx.send(Task::Sync(tx)).map_err(|_| gone())?;
        rx.recv().map_err(|_| gone())?.map_err(storage)
    }

    /// 交接一份快照；`wait` 为真时等到新卷落完（`save()` 的语义）。
    pub(super) fn handoff(&self, job: Job, wait: bool) -> Result<()> {
        self.check()?;
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(Task::Handoff(Box::new(job), tx))
            .map_err(|_| gone())?;
        if wait {
            rx.recv().map_err(|_| gone())?.map_err(storage)?;
        }
        Ok(())
    }

    /// 线程里已经出过错：之后的调用一律按落盘失败报（会话据此结束）。
    fn check(&self) -> Result<()> {
        let failed = self
            .failure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match failed {
            Some(text) => Err(storage(text)),
            None => Ok(()),
        }
    }
}

impl Drop for Writer {
    /// 停机 flush：排在通道末尾的 Stop 之前，线程会把攒下的追加 `sync` 掉再退出。
    fn drop(&mut self) {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Task::Stop(tx)).is_ok() {
            let _ = rx.recv();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// 线程自己那一份状态。
struct Disk {
    dir: PathBuf,
    log: Log,
    /// 当前日志卷的代数
    seq: u64,
    /// 盘上那份 `epoch-<e>.bin` 的代数
    epoch_seq: u64,
    /// 上一代 `(快照代数, epoch 代数)`：回收时要留着它当回退点
    prev: Option<(u64, u64)>,
    failure: Arc<Mutex<Option<String>>>,
    /// 交接途中撞上的停机请求：等这一次交接收尾再停机
    stop: Option<mpsc::Sender<Out>>,
    /// 交接途中撞上的下一次交接：排在通道里，本次收尾后接着做
    next: Option<(Box<Job>, mpsc::Sender<Out>)>,
}

impl Disk {
    fn run(&mut self, rx: &mpsc::Receiver<Task>) {
        loop {
            // 交接途中又排进来一次交接：它比通道里剩下的都早，先做它
            let task = match self.next.take() {
                Some((job, reply)) => Task::Handoff(job, reply),
                None => match rx.recv() {
                    Ok(task) => task,
                    Err(_) => break,
                },
            };
            match task {
                Task::Append(record) => self.record(&record),
                Task::Sync(reply) => {
                    let out = self.sync();
                    let _ = reply.send(out);
                }
                Task::Handoff(job, reply) => {
                    let out = self.handoff(&job, rx);
                    let failed = out.is_err();
                    let _ = reply.send(out);
                    // 交接失败：盘上已经半新半旧，会话该结束了，别再往旧卷里追加
                    if failed {
                        break;
                    }
                }
                Task::Stop(reply) => {
                    let out = self.sync();
                    let _ = reply.send(out);
                    break;
                }
            }
            // 交接途中收到的停机请求在这里收尾
            if let Some(reply) = self.stop.take() {
                let out = self.sync();
                let _ = reply.send(out);
                break;
            }
        }
    }

    fn record(&mut self, record: &Record) {
        if let Err(error) = self.log.append(record) {
            self.fail(&error);
        }
    }

    fn sync(&mut self) -> Out {
        match self.log.sync() {
            Ok(_) => Ok(()),
            Err(error) => {
                let text = self.fail(&error);
                Err(text)
            }
        }
    }

    /// 一次两文件交接：epoch → state → 新卷（头 + 尾巴 + Commit）→ 切换 → 回收。
    fn handoff(&mut self, job: &Job, rx: &mpsc::Receiver<Task>) -> Out {
        let mut tail: Vec<u8> = Vec::new();
        // 窗口 1：还没写任何东西
        interrupted(1)?;
        // 1. 本代凭据（只在重基时写）
        if let Some(blob) = &job.epoch {
            slow();
            atomic(
                &self.dir.join(format!("epoch-{}.bin", blob.seq)),
                &blob.bytes,
            )
            .map_err(|e| e.to_string())?;
        }
        self.drain(rx, &mut tail)?;
        // 窗口 2：epoch 写完、state 还没写
        interrupted(2)?;
        // 2. state：提交点
        slow();
        atomic(
            &self.dir.join(format!("state-{}.json", job.seq)),
            &job.state,
        )
        .map_err(|e| e.to_string())?;
        self.drain(rx, &mut tail)?;
        // 窗口 3：state 写完、新卷还没建
        interrupted(3)?;
        let cut = self.log.len();
        let path = self.dir.join(format!("journal-{}.log", job.seq));
        let header = Header {
            base_seq: job.seq,
            epoch: job.epoch_n,
        }
        .encode();
        let mut body = header.to_vec();
        body.extend_from_slice(&tail);
        body.extend_from_slice(&journal::append(&Record::Commit {
            upto_seq: u32::try_from(self.seq).unwrap_or(u32::MAX),
            upto_len: u32::try_from(cut).unwrap_or(u32::MAX),
        }));
        // 窗口 4：新卷只写了文件头，尾巴与 Commit 都没落
        if crashing(4) {
            slow();
            atomic(&path, &header).map_err(|e| e.to_string())?;
            return Err(CRASHED.into());
        }
        // 3. 新卷：一次整份写（写完已经 sync）
        slow();
        atomic(&path, &body).map_err(|e| e.to_string())?;
        // 窗口 5：新卷带 Commit 写完了，还没切换
        interrupted(5)?;
        // 4. 切换：之后的追加都进新卷
        self.log = Log::append_to(&path).map_err(|e| e.to_string())?;
        self.prev = Some((self.seq, self.epoch_seq));
        self.seq = job.seq;
        if let Some(blob) = &job.epoch {
            self.epoch_seq = blob.seq;
        }
        // 窗口 6：回收做了一半（先删一份再消失）
        if crashing(6) {
            let _ = self.prune(true);
            return Err(CRASHED.into());
        }
        // 5. 回收：留 k+1 与 k 两代
        self.prune(false)?;
        Ok(())
    }

    /// 交接期间把通道排空：追加照旧写进旧卷（崩溃回退时一条不丢），同时收进尾巴。
    fn drain(&mut self, rx: &mpsc::Receiver<Task>, tail: &mut Vec<u8>) -> Out {
        while let Ok(task) = rx.try_recv() {
            match task {
                Task::Append(record) => {
                    let bytes = journal::append(&record);
                    self.log.append_frame(&bytes).map_err(|e| e.to_string())?;
                    tail.extend_from_slice(&bytes);
                }
                Task::Sync(reply) => {
                    let out = self.sync();
                    let _ = reply.send(out);
                }
                // 停机请求先记下：交接收尾之后再停机，别把它留在通道里
                Task::Stop(reply) => self.stop = Some(reply),
                // 下一次交接：快照在它自己那一刻已经拍好，按顺序排到本次之后
                Task::Handoff(job, reply) => self.next = Some((job, reply)),
            }
        }
        Ok(())
    }

    /// 回收：只留当前与上一代。删不掉的（被别的进程占着）不算失败。
    fn prune(&self, half: bool) -> Out {
        let keep: Vec<u64> = std::iter::once(self.seq)
            .chain(self.prev.map(|(seq, _)| seq))
            .collect();
        let keep_epochs = self
            .prev
            .map_or(self.epoch_seq, |(_, e)| e.min(self.epoch_seq));
        let entries = std::fs::read_dir(&self.dir).map_err(|e| e.to_string())?;
        let mut victims = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            match numbered(&name, "state-", ".json").or_else(|| numbered(&name, "journal-", ".log"))
            {
                Some(seq) => {
                    if !keep.contains(&seq) {
                        victims.push(entry.path());
                    }
                }
                None => {
                    if let Some(epoch) = numbered(&name, "epoch-", ".bin") {
                        if epoch < keep_epochs {
                            victims.push(entry.path());
                        }
                    }
                }
            }
        }
        for (index, path) in victims.iter().enumerate() {
            let _ = std::fs::remove_file(path);
            if half && index == 0 {
                return Err(CRASHED.into());
            }
        }
        Ok(())
    }

    fn fail(&mut self, error: &dyn std::fmt::Display) -> String {
        let text = error.to_string();
        let mut slot = self
            .failure
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_none() {
            *slot = Some(text.clone());
        }
        text
    }
}

/// `state-12.json` / `journal-3.log` / `epoch-4.bin` 这类名字里那个数。
fn numbered(name: &str, prefix: &str, suffix: &str) -> Option<u64> {
    name.strip_prefix(prefix)?
        .strip_suffix(suffix)?
        .parse()
        .ok()
}

const CRASHED: &str = "注入的崩溃：进程在这一步消失";

fn storage(text: String) -> super::super::Error {
    Box::new(super::super::local::StorageFailure(text))
}

fn gone() -> super::super::Error {
    storage("写盘线程已停止".into())
}

/// 测试钩子：交接停在第 `point` 个窗口（1..=6），模拟进程当场消失。
#[cfg(test)]
static CRASH: AtomicU8 = AtomicU8::new(0);
/// 测试钩子：交接里每次整文件写之前先睡 `SLOW_MS` 毫秒（压大交接窗口）。
#[cfg(test)]
static SLOW_MS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub(super) fn crash_at(point: u8) {
    CRASH.store(point, Relaxed);
}

#[cfg(test)]
pub(super) fn slow_writes(ms: u64) {
    SLOW_MS.store(ms, Relaxed);
}

/// 到点就返回「注入的崩溃」。
fn interrupted(point: u8) -> Out {
    if crashing(point) {
        return Err(CRASHED.into());
    }
    Ok(())
}

#[cfg(test)]
fn crashing(point: u8) -> bool {
    CRASH.load(Relaxed) == point
}

#[cfg(not(test))]
fn crashing(_point: u8) -> bool {
    false
}

#[cfg(test)]
fn slow() {
    let ms = SLOW_MS.load(Relaxed);
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

#[cfg(not(test))]
fn slow() {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::board::durable::client::{tests::boarded_pair, Store};
    use crate::network::board::durable::journal::{scan, Expect};

    /// 这三个用例改的是进程级故障注入钩子（慢盘、窗口崩溃），彼此之间一个个跑：
    /// 一个用例注进去的崩溃会把另一个用例的交接打掉。
    fn knobs() -> std::sync::MutexGuard<'static, ()> {
        static KNOBS: std::sync::Mutex<()> = std::sync::Mutex::new(());
        KNOBS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 第 `i` 条消息的 32 字节指纹（每条都不同）。
    fn digest(i: u32) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..4].copy_from_slice(&i.to_le_bytes());
        out[31] = 0x5a;
        out
    }

    /// 两个测试钩子改的是全局静态量：跑完复位，别影响别的用例。
    struct Knobs;

    impl Knobs {
        fn new(slow_ms: u64, crash: u8) -> Self {
            slow_writes(slow_ms);
            crash_at(crash);
            Self
        }
    }

    impl Drop for Knobs {
        fn drop(&mut self) {
            slow_writes(0);
            crash_at(0);
        }
    }

    /// 房间目录里最新那一卷日志的代数与字节。
    fn newest_journal(dir: &Path) -> (u64, Vec<u8>) {
        let mut best: Option<(u64, Vec<u8>)> = None;
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(seq) = numbered(&name, "journal-", ".log") else {
                continue;
            };
            if best.as_ref().is_none_or(|(at, _)| seq > *at) {
                best = Some((seq, std::fs::read(entry.path()).unwrap()));
            }
        }
        best.expect("房间目录里应当有一卷日志")
    }

    /// 第 6 步的验收：200 ms 写盘延迟 + 持续投递 5000 条。
    ///
    /// 交接里每次整文件写都慢 200 ms，交接窗口被拉大、投递在通道里排起队。断言三件事：
    /// 最新一卷日志里的 `Recv` 正好是投递序列的一段连续后缀（没有缺口、没有重复），
    /// 重启后 `seen` 环正好是最后 64 条（重投会被吃掉），代数自洽（日志头/快照/凭据对得上）。
    #[test]
    fn a_slow_disk_keeps_every_delivery_across_handoffs() {
        let _knobs = knobs();
        let (_, member) = boarded_pair();
        let room = member.room.clone();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path(), &room).unwrap();
        store.save(&member).unwrap();
        let mut disk = member;
        let _slow = Knobs::new(200, 0);
        let mut ids = Vec::new();
        for i in 0..5000u32 {
            let raw = digest(i);
            let key = hex::encode(raw);
            disk.epoch.as_mut().unwrap().remember(&key);
            store.record_delivery(&disk, 1, raw).unwrap();
            ids.push(key);
            // 每 64 条一次「回执之前一定 sync 过」的批量落盘
            if i % 64 == 63 {
                store.persist_ack(&disk).unwrap();
            }
        }
        store.persist_ack(&disk).unwrap();
        drop(store);

        let (seq, bytes) = newest_journal(&dir.path().join(&room));
        assert!(seq >= 9, "5000 条按 512 条一层压缩，代数不该只有 {seq}");
        let (records, cut) = scan(
            &bytes,
            Expect {
                base_seq: seq,
                epoch: 1,
            },
        )
        .expect("最新一卷日志必须扫得干净");
        assert!(cut.is_none(), "日志尾巴不该有半条记录");
        let recs: Vec<String> = records
            .iter()
            .filter_map(|record| match record {
                Record::Recv { id, .. } => Some(hex::encode(id)),
                _ => None,
            })
            .collect();
        assert_eq!(
            recs,
            ids[ids.len() - recs.len()..].to_vec(),
            "日志里的投递必须是投递序列的一段连续后缀：没有缺口、没有重复"
        );

        let reopened = Store::at(dir.path(), &room).unwrap();
        let back = reopened.load().unwrap();
        let epoch = back.epoch.as_ref().expect("房间应当还带着本代凭据");
        for key in &ids[ids.len() - 64..] {
            assert!(
                epoch.seen(key),
                "重启后最后 64 条要留在 seen 环里：{key} 没了"
            );
        }
        assert!(
            !epoch.seen(&ids[ids.len() - 65]),
            "更早的摘要应当已经被环挤掉"
        );
    }

    /// 慢盘 + 持续投递时两次交接会撞在一起：第二次排在第一次之后按序做完，
    /// 不许把会话打断（早先把通道里撞上的交接当错误，写盘线程会直接死掉）。
    #[test]
    fn a_second_handoff_waits_for_the_first_one() {
        let _knobs = knobs();
        let (_, member) = boarded_pair();
        let room = member.room.clone();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path(), &room).unwrap();
        store.save(&member).unwrap();
        let mut disk = member;
        let _slow = Knobs::new(200, 0);
        // 交接里每次整文件写都慢 200 ms：第一次还没落完，第二次就排进来了
        store.compact_now(&disk).unwrap();
        for i in 0..8u32 {
            let raw = digest(i);
            let key = hex::encode(raw);
            disk.epoch.as_mut().unwrap().remember(&key);
            store.record_delivery(&disk, 1, raw).unwrap();
        }
        store.save(&disk).expect("第二次交接要排在第一次后面做完");
        drop(store);
        let reopened = Store::at(dir.path(), &room).unwrap();
        let back = reopened.load().unwrap();
        let epoch = back.epoch.as_ref().unwrap();
        for i in 0..8u32 {
            assert!(epoch.seen(&hex::encode(digest(i))), "第 {i} 条不该丢");
        }
        assert!(reopened.picked() >= 3, "两次交接都该落定");
    }

    /// 第 6 步的验收：崩溃注入到交接的 6 个窗口。
    ///
    /// 对照 §3.5 的表：窗口 1–4 崩在「新快照还没配套」的一侧，重启回上一代；
    /// 窗口 5–6 新卷已经带 Commit，重启选中新的一代。两种情况下「已经 sync 过」的记录都一条不少。
    #[test]
    fn a_crash_inside_each_handoff_window_recovers_a_complete_generation() {
        let _knobs = knobs();
        for window in 1..=6u8 {
            let (_, member) = boarded_pair();
            let room = member.room.clone();
            let dir = tempfile::tempdir().unwrap();
            let store = Store::at(dir.path(), &room).unwrap();
            store.save(&member).unwrap();
            let mut disk = member;
            let mut synced = Vec::new();
            for i in 0..10u32 {
                let raw = digest(i);
                let key = hex::encode(raw);
                disk.epoch.as_mut().unwrap().remember(&key);
                store.record_delivery(&disk, 1, raw).unwrap();
                synced.push(key);
            }
            store.persist_ack(&disk).unwrap();
            // 第二次交接把第 1 代变成回退点（窗口 6 才有东西可回收）
            store.save(&disk).unwrap();
            for i in 10..15u32 {
                let raw = digest(i);
                let key = hex::encode(raw);
                disk.epoch.as_mut().unwrap().remember(&key);
                store.record_delivery(&disk, 1, raw).unwrap();
                synced.push(key);
            }
            store.persist_ack(&disk).unwrap();
            // 让本代凭据真的换一份，好走到 epoch 文件那一格
            disk.epoch
                .as_mut()
                .unwrap()
                .post(&disk.keys, &disk.room, "", b"x")
                .unwrap();

            let knobs = Knobs::new(0, window);
            let error = store.save(&disk).expect_err("注入的崩溃要让这次交接失败");
            assert!(error.to_string().contains("崩溃"), "{error}");
            drop(knobs);
            drop(store);

            let reopened = Store::at(dir.path(), &room).unwrap();
            let back = reopened.load().unwrap();
            let expected = if window >= 5 { 3 } else { 2 };
            assert_eq!(
                reopened.picked(),
                expected,
                "窗口 {window} 恢复选中的代数不对（应当回 {expected}）"
            );
            let epoch = back.epoch.as_ref().expect("房间应当还带着本代凭据");
            for key in &synced {
                assert!(epoch.seen(key), "窗口 {window} 丢了已经 sync 过的 {key}");
            }
        }
    }
}

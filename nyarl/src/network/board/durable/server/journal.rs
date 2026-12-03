//! 中继侧房间日志：队列、等待位与成员变更都写成追加记录。
//!
//! 依据 `scratch/next/incremental-persist.md` §3.8 与 §5.2。文件头、帧格式、CRC 与截断规则
//! 复用 `durable/journal.rs` 的字节层（`Table` / `walk` / `frame`），这里只定中继的记录表与
//! 「开一卷、追加、按批 sync」这三件事。
//!
//! # 记录
//!
//! | kind | 名字 | payload（小端） | payload | 整条 |
//! |---|---|---|---|---|
//! | 1 | `Post` | `key:[u8;32]` + `epoch:u64` + `control:1` + `created:u64` + `bytes:u32` + `waiting:u32` | 57 | 66 |
//! | 2 | `Ack` | `key:[u8;32]` + `leaf:u8` | 33 | 42 |
//! | 5 | `Commit` | `upto_gen:u32` + `upto_len:u32` | 8 | 17 |
//! | 6 | `Drop` | `key:[u8;32]` | 32 | 41 |
//!
//! 设计文档 §3.8 那张表里的 `Rotate` / `Depart` 在实现里不落成记录，而是直接换卷（`gen + 1`）：
//! 一卷日志的生命周期内名册不可变，位下标因此是绝对的。详见 `server/state.rs` 的模块注释。
//!
//! 设计文档 §3.8 的 `Post` 写的是 `until:8`；这里 `Post` 存的是 `created`（出生时刻），`until`
//! 由加载时按当前保留期现算——字节数一样，且比存 `until` 更忠实于 [`Item::born`] 的语义（保留期
//! 改过之后仍然按真实出生时刻算）。
//!
//! # 位图与 leaf
//!
//! `Post.waiting` 的第 i 位、`Ack.leaf` 的第 i 个叶子，都指「活跃成员名册」（`members` 减
//! `departed`，按 `BTreeSet` 的字典序）里的第 i 个。名册只在换卷时变，所以同一卷日志里的位图
//! 永远按同一份名册解释，重放不需要重演名册演化。
//!
//! # 一卷日志的生命周期
//!
//! [`Journal::create`] 写文件头 + 一条 `Commit{0, 0}`（表示「这卷不接续任何一卷，自带全量队列」），
//! 之后只追加。压缩时换到 `gen + 1` 的新卷：先把新卷整份原子落盘（含当前队列的 `Post` 记录），
//! 再改 `state.json` 的 `gen`，最后删旧卷——`state.json` 是提交点，`journal-<gen>.log` 不存在或
//! 头的 `base_seq`/`epoch` 对不上，这份快照就不承认。

use super::super::journal::{frame, walk, Expect, Header, Table};
use super::*;
use std::{
    fs,
    io::Write,
    time::{Duration, Instant},
};

/// 本卷记录条数达到它就压缩（§3.5 的 4096）。
pub(super) const COMPACT_RECORDS: usize = 4096;
/// 本卷字节数（含文件头）达到它就压缩（§3.5 的 64 KiB）。
pub(super) const COMPACT_BYTES: u64 = 64 * 1024;
/// 回执攒到这么多条就 sync 一次（§3.8：`Ack` 记录批量）。
const ACK_BATCH: usize = 256;
/// 回执最多攒这么久就 sync 一次（§3.8 的 100 ms）。
const ACK_DELAY: Duration = Duration::from_millis(100);

const KIND_POST: u8 = 1;
const KIND_ACK: u8 = 2;
const KIND_COMMIT: u8 = 5;
const KIND_DROP: u8 = 6;

const POST_LEN: usize = 57;
const ACK_LEN: usize = 33;
const COMMIT_LEN: usize = 8;
const DROP_LEN: usize = 32;

/// 本日志允许的最大 payload 长度：`Post` 是最大的一条。
pub(super) const MAX_PAYLOAD: usize = POST_LEN;

/// 一条中继日志记录。`[u8; 32]` 是消息/设备的指纹原字节，要 64 位十六进制时现场 `hex::encode`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Record {
    /// kind 1：队列里多了一条投递（普通消息或 control 包）。
    Post {
        key: [u8; 32],
        epoch: u64,
        control: bool,
        /// 出生时刻（秒）。加载时按当前保留期算 `until`。
        created: u64,
        bytes: u32,
        /// 还等着谁：活跃名册里的位图。
        waiting: u32,
    },
    /// kind 2：某个成员确认了一条投递（或它在该 (成员, 代次) 组上被整组摘掉）。
    Ack { key: [u8; 32], leaf: u8 },
    /// kind 5：一卷新日志的接续标记。`0/0` = 这卷自带全量队列、不接续任何一卷。
    Commit { upto_gen: u32, upto_len: u32 },
    /// kind 6：队列里这条投递消失（到期或被淘汰），而它的等待位还没被确认干净。
    Drop { key: [u8; 32] },
}

impl Table for Record {
    fn len(kind: u8) -> Option<usize> {
        match kind {
            KIND_POST => Some(POST_LEN),
            KIND_ACK => Some(ACK_LEN),
            KIND_COMMIT => Some(COMMIT_LEN),
            KIND_DROP => Some(DROP_LEN),
            _ => None,
        }
    }

    fn decode(kind: u8, payload: &[u8]) -> Option<Self> {
        if payload.len() != Record::len(kind)? {
            return None;
        }
        match kind {
            KIND_POST => Some(Record::Post {
                key: digest_at(payload, 0),
                epoch: u64_at(payload, 32),
                control: payload[40] != 0,
                created: u64_at(payload, 41),
                bytes: u32_at(payload, 49),
                waiting: u32_at(payload, 53),
            }),
            KIND_ACK => Some(Record::Ack {
                key: digest_at(payload, 0),
                leaf: payload[32],
            }),
            KIND_COMMIT => Some(Record::Commit {
                upto_gen: u32_at(payload, 0),
                upto_len: u32_at(payload, 4),
            }),
            KIND_DROP => Some(Record::Drop {
                key: digest_at(payload, 0),
            }),
            _ => None,
        }
    }
}

impl Record {
    fn kind(&self) -> u8 {
        match self {
            Record::Post { .. } => KIND_POST,
            Record::Ack { .. } => KIND_ACK,
            Record::Commit { .. } => KIND_COMMIT,
            Record::Drop { .. } => KIND_DROP,
        }
    }

    fn payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_PAYLOAD);
        match self {
            Record::Post {
                key,
                epoch,
                control,
                created,
                bytes,
                waiting,
            } => {
                out.extend_from_slice(key);
                out.extend_from_slice(&epoch.to_le_bytes());
                out.push(u8::from(*control));
                out.extend_from_slice(&created.to_le_bytes());
                out.extend_from_slice(&bytes.to_le_bytes());
                out.extend_from_slice(&waiting.to_le_bytes());
            }
            Record::Ack { key, leaf } => {
                out.extend_from_slice(key);
                out.push(*leaf);
            }
            Record::Commit { upto_gen, upto_len } => {
                out.extend_from_slice(&upto_gen.to_le_bytes());
                out.extend_from_slice(&upto_len.to_le_bytes());
            }
            Record::Drop { key } => out.extend_from_slice(key),
        }
        out
    }

    /// 编码后要追加的字节（`Post` 66 B、`Ack` 42 B）。
    pub(super) fn encode(&self) -> Vec<u8> {
        frame(self.kind(), &self.payload())
    }
}

fn digest_at(bytes: &[u8], at: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[at..at + 32]);
    out
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let mut out = [0u8; 4];
    out.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(out)
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(out)
}

/// 一卷打开着的追加日志。
///
/// `file` 为 `None` 的是测试里的内存态房间（`Stored` 的假房间）：追加与 sync 都空转，用来让
/// 「只摆在内存里、没有磁盘目录」的用例仍然能构造出 `Stored`。
pub(super) struct Journal {
    gen: u64,
    file: Option<fs::File>,
    /// 本卷记录条数（含 `Commit`），压缩阈值按它算。
    records: usize,
    /// 本卷字节数（含文件头）。
    bytes: u64,
    /// 有未 sync 的追加。
    dirty: bool,
    /// 上次 sync 之后又追加了多少条：`Ack` 批量按它与 [`ACK_DELAY`] 决定何时 sync。
    unsynced: usize,
    /// 上次 sync 的时刻。
    since: Instant,
}

impl Journal {
    /// 日志文件路径。`gen` 是 `state.json` 里的快照代数，不是 [`Room::seq`]（待批视图版本）。
    pub(super) fn path(dir: &Path, gen: u64) -> PathBuf {
        dir.join(format!("journal-{gen}.log"))
    }

    /// 测试用的内存态日志：没有磁盘目录的假房间用它，追加与 sync 都空转。
    #[cfg(test)]
    pub(super) fn memory() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            gen: 0,
            file: None,
            records: 0,
            bytes: 0,
            dirty: false,
            unsynced: 0,
            since: Instant::now(),
        }))
    }

    /// 新建一卷：文件头 + `Commit{0, 0}`（自带全量队列），整份原子落盘。
    pub(super) fn create(dir: &Path, gen: u64, epoch: u64) -> Result<Self> {
        let header = Header {
            base_seq: gen,
            epoch,
        };
        let mut bytes = header.encode().to_vec();
        bytes.extend_from_slice(
            &Record::Commit {
                upto_gen: 0,
                upto_len: 0,
            }
            .encode(),
        );
        atomic(&Self::path(dir, gen), &bytes)?;
        #[cfg(test)]
        counters::file(bytes.len());
        Ok(Self {
            gen,
            file: Some(
                fs::OpenOptions::new()
                    .append(true)
                    .open(Self::path(dir, gen))?,
            ),
            records: 1,
            bytes: bytes.len() as u64,
            dirty: false,
            unsynced: 0,
            since: Instant::now(),
        })
    }

    /// 装载一卷已有日志：追加打开，截断到 `cut`（最后一条完整记录之后），记录数与字节数沿用
    /// 扫描结果。
    pub(super) fn adopt(dir: &Path, gen: u64, cut: usize, records: usize) -> Result<Self> {
        let path = Self::path(dir, gen);
        // 截断单独用一把写句柄：Windows 下 `FILE_APPEND_DATA` 的句柄不允许 `set_len`。
        {
            let file = fs::OpenOptions::new().write(true).open(&path)?;
            if cut < file.metadata()?.len() as usize {
                file.set_len(cut as u64)?;
                file.sync_all()?;
            }
        }
        let file = fs::OpenOptions::new().append(true).open(&path)?;
        Ok(Self {
            gen,
            file: Some(file),
            records,
            bytes: cut as u64,
            dirty: false,
            unsynced: 0,
            since: Instant::now(),
        })
    }

    /// 追加若干条记录。只写到操作系统，是否落盘由 [`Journal::sync`] / [`Journal::sync_batched`]
    /// 决定。
    pub(super) fn append(&mut self, records: &[Record]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut bytes = Vec::new();
        for record in records {
            bytes.extend_from_slice(&record.encode());
        }
        if let Some(file) = &mut self.file {
            file.write_all(&bytes)?;
        }
        self.records += records.len();
        self.bytes += bytes.len() as u64;
        self.unsynced += records.len();
        self.dirty = true;
        #[cfg(test)]
        counters::appended(bytes.len());
        Ok(())
    }

    /// 立刻落盘（`Post`、元数据落盘、删 blob 之前都必须走这条）。
    pub(super) fn sync(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        if let Some(file) = &mut self.file {
            file.sync_data()?;
        }
        self.dirty = false;
        self.unsynced = 0;
        self.since = Instant::now();
        #[cfg(test)]
        counters::synced();
        Ok(())
    }

    /// 回执的批量落盘：攒够 [`ACK_BATCH`] 条或满 [`ACK_DELAY`] 才 sync，否则留给下一次写入。
    /// 丢一批的后果是重投一次，不是丢消息。
    pub(super) fn sync_batched(&mut self) -> Result<()> {
        if self.dirty && (self.unsynced >= ACK_BATCH || self.since.elapsed() >= ACK_DELAY) {
            return self.sync();
        }
        Ok(())
    }

    /// 测试用：把这卷标成「该压缩了」，让下一次落盘走换卷。
    #[cfg(test)]
    pub(super) fn force_compaction(&mut self) {
        self.records = COMPACT_RECORDS;
    }

    /// 本卷还带得动吗：条数或字节数到阈值就该压缩换卷。
    pub(super) fn needs_compaction(&self) -> bool {
        self.records >= COMPACT_RECORDS || self.bytes >= COMPACT_BYTES
    }

    /// 本卷的代数（`state.json` 的 `gen` 与文件头的 `base_seq`）。
    pub(super) fn gen(&self) -> u64 {
        self.gen
    }
}

/// 扫一整卷日志，记录表用中继的。语义同 `durable::journal::walk`：撞上第一条坏记录就返回
/// 它之前的记录与截断位置（`None` = 整卷都好）。
pub(super) fn scan(bytes: &[u8], gen: u64, epoch: u64) -> Result<(Vec<Record>, Option<usize>)> {
    match walk::<Record>(
        bytes,
        Expect {
            base_seq: gen,
            epoch,
        },
        MAX_PAYLOAD,
    ) {
        Ok((records, cut)) => Ok((records, cut)),
        Err(e) => Err(e.to_string().into()),
    }
}

/// 测试用的落盘计数：只在测试构建里存在（发布版没有这些函数与静态量）。
///
/// 只回答一件事：一次动作追加了几条记录、落了几次盘、写了几份文件、各多少字节。`take` 读走
/// 并清零，测试按「清零 → 做一次动作 → 取数」量单个动作的成本。
#[cfg(test)]
pub(super) mod counters {
    use std::cell::Cell;

    // 每个测试线程一本账：`cargo test` 默认并行跑，全局静态量会让两个用例互相串数。
    thread_local! {
        static APPENDS: Cell<usize> = const { Cell::new(0) };
        static APPEND_BYTES: Cell<usize> = const { Cell::new(0) };
        static SYNCS: Cell<usize> = const { Cell::new(0) };
        static SNAPSHOTS: Cell<usize> = const { Cell::new(0) };
        static SNAPSHOT_BYTES: Cell<usize> = const { Cell::new(0) };
        static FILES: Cell<usize> = const { Cell::new(0) };
        static FILE_BYTES: Cell<usize> = const { Cell::new(0) };
    }

    /// 一次动作的成本（设计文档 §6.3 的 `IoStats`）。
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct IoStats {
        /// 日志追加了几批（一次 `append` 算一批）。
        pub(crate) appends: usize,
        /// 日志追加的总字节。
        pub(crate) append_bytes: usize,
        /// 日志 `sync_data` 次数（= 真正的 fsync 次数）。
        pub(crate) syncs: usize,
        /// `state.json` 重写了几次。
        pub(crate) snapshots: usize,
        /// `state.json` 的总字节。
        pub(crate) snapshot_bytes: usize,
        /// 原子写的整文件数（blob、新日志卷、`state.json`）。
        pub(crate) files: usize,
        /// 这些整文件的总字节。
        pub(crate) file_bytes: usize,
    }

    fn bump(counter: &'static std::thread::LocalKey<Cell<usize>>, by: usize) {
        counter.with(|value| value.set(value.get() + by));
    }

    fn drain(counter: &'static std::thread::LocalKey<Cell<usize>>) -> usize {
        counter.with(|value| value.replace(0))
    }

    pub(crate) fn appended(bytes: usize) {
        bump(&APPENDS, 1);
        bump(&APPEND_BYTES, bytes);
    }

    pub(crate) fn synced() {
        bump(&SYNCS, 1);
    }

    pub(crate) fn snapshot(bytes: usize) {
        bump(&SNAPSHOTS, 1);
        bump(&SNAPSHOT_BYTES, bytes);
    }

    pub(crate) fn file(bytes: usize) {
        bump(&FILES, 1);
        bump(&FILE_BYTES, bytes);
    }

    /// 读走并清零：测试按「清零 → 做一次动作 → 取数」量单个动作的成本。
    pub(crate) fn take() -> IoStats {
        IoStats {
            appends: drain(&APPENDS),
            append_bytes: drain(&APPEND_BYTES),
            syncs: drain(&SYNCS),
            snapshots: drain(&SNAPSHOTS),
            snapshot_bytes: drain(&SNAPSHOT_BYTES),
            files: drain(&FILES),
            file_bytes: drain(&FILE_BYTES),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post() -> Record {
        Record::Post {
            key: [0x11; 32],
            epoch: 3,
            control: true,
            created: 1_700_000_000,
            bytes: 4096,
            waiting: 0b1011,
        }
    }

    fn ack() -> Record {
        Record::Ack {
            key: [0x22; 32],
            leaf: 7,
        }
    }

    /// 每条记录的整条字节数就是模块注释那张表的最后一列。
    #[test]
    fn a_record_costs_what_the_layout_table_says() {
        assert_eq!(post().encode().len(), 66, "Post：57 B payload + 9 B 开销");
        assert_eq!(ack().encode().len(), 42, "Ack：33 B payload + 9 B 开销");
        assert_eq!(
            Record::Commit {
                upto_gen: 1,
                upto_len: 0,
            }
            .encode()
            .len(),
            17,
            "Commit：8 B payload + 9 B 开销"
        );
        assert_eq!(
            Record::Drop { key: [0x55; 32] }.encode().len(),
            41,
            "Drop：32 B payload + 9 B 开销"
        );
    }

    /// 四种记录都能往返（`Commit` 的两种用途：新卷标记与接续标记）。
    #[test]
    fn every_kind_round_trips() {
        let records = [
            post(),
            ack(),
            Record::Commit {
                upto_gen: 0,
                upto_len: 0,
            },
            Record::Commit {
                upto_gen: 3,
                upto_len: 4096,
            },
            Record::Drop { key: [0x55; 32] },
        ];
        let mut file = Header {
            base_seq: 4,
            epoch: 11,
        }
        .encode()
        .to_vec();
        for record in records {
            file.extend_from_slice(&record.encode());
        }
        let (got, cut) = scan(&file, 4, 11).expect("头和期望对得上");
        assert_eq!(got, records.to_vec());
        assert_eq!(cut, None);
    }

    /// 半条尾记录（崩溃前正在写的那条）：截断到它的起点，前一条照常返回。
    #[test]
    fn a_half_written_tail_is_cut_at_its_start() {
        let mut file = Header {
            base_seq: 1,
            epoch: 0,
        }
        .encode()
        .to_vec();
        file.extend_from_slice(&post().encode());
        let tail = ack().encode();
        file.extend_from_slice(&tail[..tail.len() - 3]);
        let (got, cut) = scan(&file, 1, 0).expect("头没问题");
        assert_eq!(got, vec![post()]);
        assert_eq!(cut, Some(21 + 66));
    }

    /// 头的 `base_seq`/`epoch` 与快照不符：整卷不可信，调用方回落（这里只要报错）。
    #[test]
    fn a_header_that_does_not_match_the_snapshot_is_an_error() {
        let file = Header {
            base_seq: 2,
            epoch: 1,
        }
        .encode()
        .to_vec();
        assert!(scan(&file, 1, 1).is_err(), "base_seq 不符必须报错");
        assert!(scan(&file, 2, 2).is_err(), "epoch 不符必须报错");
        assert!(scan(&file, 2, 1).is_ok());
    }

    /// 新建的一卷就是「头 + Commit{0,0}」，`adopt` 之后接着追加还能读回来。
    #[test]
    fn a_fresh_journal_is_a_header_plus_a_commit_and_can_be_appended() {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(dir.path(), 1, 0).unwrap();
        let (records, cut) = scan(&fs::read(Journal::path(dir.path(), 1)).unwrap(), 1, 0).unwrap();
        assert_eq!(cut, None);
        assert_eq!(
            records,
            vec![Record::Commit {
                upto_gen: 0,
                upto_len: 0
            }],
            "新卷的第一条记录就是自带全量队列的 Commit"
        );
        journal.append(&[post(), ack()]).unwrap();
        journal.sync().unwrap();
        let bytes = fs::read(Journal::path(dir.path(), 1)).unwrap();
        let (records, cut) = scan(&bytes, 1, 0).unwrap();
        assert_eq!(
            records,
            vec![
                Record::Commit {
                    upto_gen: 0,
                    upto_len: 0
                },
                post(),
                ack()
            ]
        );
        assert_eq!(cut, None);
        assert!(!journal.needs_compaction(), "两条记录还没到压缩阈值");
    }

    /// 装载时截断：尾巴上的半条记录被切掉，`adopt` 之后的追加落在正确偏移上。
    #[test]
    fn adopt_cuts_the_tail_and_appends_after_the_last_whole_record() {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::create(dir.path(), 1, 0).unwrap();
        journal.append(&[post()]).unwrap();
        journal.sync().unwrap();
        drop(journal);
        let path = Journal::path(dir.path(), 1);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&ack().encode()[..20]);
        fs::write(&path, &bytes).unwrap();
        let (records, cut) = scan(&bytes, 1, 0).unwrap();
        assert_eq!(records.len(), 2, "Commit + Post");
        assert_eq!(cut, Some(21 + 66 + 17));
        let mut journal = Journal::adopt(dir.path(), 1, cut.unwrap(), records.len()).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len() as usize, cut.unwrap());
        journal.append(&[ack()]).unwrap();
        journal.sync().unwrap();
        let (records, cut) = scan(&fs::read(&path).unwrap(), 1, 0).unwrap();
        assert_eq!(cut, None, "截断之后追加的位置又对齐了");
        assert_eq!(records.len(), 3, "Commit + Post + Ack");
    }
}

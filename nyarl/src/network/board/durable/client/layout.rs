//! 新布局（v7）的落盘：快照候选、两级阈值、交接与恢复挑选（设计 §3.1、§3.5、§8）。
//!
//! 一个房间一个目录：
//!
//! ```text
//! state-<seq>.json     元数据快照（密封），提交点；留最新两份
//! epoch-<e>.bin        本代凭据的原始字节；代次没变就沿用旧的
//! journal-<seq>.log    与该快照配套的日志：文件头 + 记录 + Commit
//! ```
//!
//! # 恢复怎么挑
//!
//! 按 seq 从大到小枚举 `state-<seq>.json`，第一份同时满足下面三条的胜出：
//!
//! 1. 解得出、版本不比本程序新、文件名与里面的 `seq` 一致；
//! 2. 它引用的 `epoch-<e>.bin` 长度与 sha256 都对得上，装回来能过 `verify`；
//! 3. `journal-<seq>.log` 存在、文件头与快照对得上、**且带 `Commit`**。
//!
//! 第 3 条是交接的判据：新卷是「文件头 + 尾巴 + Commit」一次写完的，没有 Commit 就说明
//! 那次交接崩在半路，这份快照不认，回落到上一代（上一代一定还在，回收排在最后一步）。
//!
//! # 两级阈值
//!
//! [`writer::META`] 到点做一次元数据压缩（新快照 + 新卷，凭据文件沿用）；[`writer::EPOCH`]
//! 到点连 `epoch-<e>.bin` 一起重写。代次变了（装了新代）必须重基，否则新快照的元数据与旧的
//! 凭据文件对不上。

use super::super::journal::{self, Expect, Header, Record};
use super::super::local::{atomic, protect, MAX_STATE};
use super::super::{json, parse, Result};
use super::writer::{self, Counts};
use super::{Disk, Saved};
use sha2::Digest as _;
use std::{
    cell::{Cell, RefCell},
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// 盘上那份 `epoch-<e>.bin` 的引用：元数据快照靠它找回本代凭据。
#[derive(Clone, Copy)]
struct EpochRef {
    /// 文件名里的代数
    seq: u64,
    /// 写下它时的 MLS 代次
    gen: u64,
    len: u64,
    sha: [u8; 32],
}

/// 新布局的一个房间。
pub(in crate::network::board::durable) struct Split {
    dir: PathBuf,
    /// 当前日志卷的代数
    seq: Cell<u64>,
    /// 盘上那份凭据文件（没入群时是 None）
    epoch: Cell<Option<EpochRef>>,
    /// 自上次元数据压缩以来的追加
    meta: Cell<Counts>,
    /// 自上次 epoch 重基以来的追加
    whole: Cell<Counts>,
    writer: RefCell<Option<writer::Writer>>,
    /// 载入时挑中的代数（测试与诊断用）
    picked: Cell<u64>,
}

impl Split {
    pub(in crate::network::board::durable) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            seq: Cell::new(0),
            epoch: Cell::new(None),
            meta: Cell::new(Counts::default()),
            whole: Cell::new(Counts::default()),
            writer: RefCell::new(None),
            picked: Cell::new(0),
        }
    }

    pub(in crate::network::board::durable) fn state_path(&self, seq: u64) -> PathBuf {
        self.dir.join(format!("state-{seq}.json"))
    }

    pub(in crate::network::board::durable) fn epoch_path(&self, seq: u64) -> PathBuf {
        self.dir.join(format!("epoch-{seq}.bin"))
    }

    pub(in crate::network::board::durable) fn journal_path(&self, seq: u64) -> PathBuf {
        self.dir.join(format!("journal-{seq}.log"))
    }

    /// 目录里有快照吗（任意一份 `state-<seq>.json`）。
    pub(in crate::network::board::durable) fn exists(&self) -> bool {
        !self.seqs().is_empty()
    }

    /// 测试与诊断：载入时挑中的代数。
    #[cfg(test)]
    pub(in crate::network::board::durable) fn picked(&self) -> u64 {
        self.picked.get()
    }

    /// 快照代数，降序。
    fn seqs(&self) -> Vec<u64> {
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(seq) = numbered(&name, "state-", ".json") {
                out.push(seq);
            }
        }
        out.sort_unstable();
        out.reverse();
        out
    }

    /// 整份落盘（一次交接）：`save()` 的语义是「返回时已经落定」。
    pub(in crate::network::board::durable) fn save(&self, state: &Disk) -> Result<()> {
        let (mut saved, blob) = Saved::of(state)?;
        let len = blob.as_ref().map_or(0, |bytes| bytes.len() as u64);
        let digest = blob.as_deref().map(sha256);
        let cached = self.epoch.get();
        // 本代凭据的字节没变就沿用盘上那一份：`save()` 大多只改元数据
        let (epoch_seq, epoch_file) = match (digest, cached) {
            (None, _) => (0, None),
            (Some(fresh), Some(at)) if fresh == at.sha => (at.seq, None),
            (Some(_), Some(at)) => (
                at.seq + 1,
                blob.map(|bytes| writer::EpochBlob {
                    seq: at.seq + 1,
                    bytes,
                }),
            ),
            (Some(_), None) => (1, blob.map(|bytes| writer::EpochBlob { seq: 1, bytes })),
        };
        let wrote = epoch_file
            .as_ref()
            .map_or(0, |blob| blob.bytes.len() as u64);
        let seq = self.seq.get() + 1;
        saved.stamp(
            seq,
            epoch_seq,
            len,
            digest.map(hex::encode).unwrap_or_default(),
        );
        let sealed = protect(&Zeroizing::new(json(&saved)?), true)?.to_vec();
        let job = writer::Job {
            seq,
            epoch_n: state.n(),
            state: sealed.clone(),
            epoch: epoch_file,
        };
        let fresh = self.writer.borrow().is_none();
        match self.writer.borrow().as_ref() {
            Some(handle) => handle.handoff(job, true)?,
            // 新房间：还没有旧卷要交接，三件套直接写下来
            None => first(&self.dir, &job)?,
        }
        self.seq.set(seq);
        let epoch = digest.map(|sha| EpochRef {
            seq: epoch_seq,
            gen: state.n(),
            len,
            sha,
        });
        self.epoch.set(epoch);
        self.meta.set(Counts::default());
        self.whole.set(Counts::default());
        if fresh {
            self.start(seq, prev_of(&self.dir, seq, epoch))?;
        }
        note(sealed.len(), wrote);
        Ok(())
    }

    /// 载入：挑一份完整快照 → 扫日志并截到第一条坏记录之前 → 重放 → 压一次。
    pub(in crate::network::board::durable) fn load(&self) -> Result<Disk> {
        let (seq, mut state, epoch) = self.pick()?;
        self.picked.set(seq);
        self.seq.set(seq);
        self.epoch.set(Some(epoch));
        // 打开这一卷：文件头对不上就整卷不认（`pick` 已经验过），撞上坏记录就截到它之前
        let (log, records) = super::journal::Log::open(
            &self.journal_path(seq),
            Expect {
                base_seq: seq,
                epoch: state.n(),
            },
        )?;
        drop(log); // 追加交给写盘线程
        self.start(seq, prev_of(&self.dir, seq, Some(epoch)))?;
        // 只有 Commit 的那种空卷不必再压一次
        if records
            .iter()
            .any(|record| !matches!(record, Record::Commit { .. }))
        {
            state.replay(&records)?;
            self.save(&state)?;
        }
        Ok(state)
    }

    /// 挑第一份「快照 + 凭据 + 带 Commit 的日志」都完整的。
    fn pick(&self) -> Result<(u64, Disk, EpochRef)> {
        let seqs = self.seqs();
        if seqs.is_empty() {
            return Err("房间状态不存在".into());
        }
        let mut why = String::new();
        for seq in seqs {
            match self.open_state(seq) {
                Ok((state, epoch)) => return Ok((seq, state, epoch)),
                Err(error) => why = format!("state-{seq}.json 不可用：{error}"),
            }
        }
        Err(format!("房间里没有一份完整快照（{why}）").into())
    }

    /// 单份候选：快照、凭据、日志三样都验一遍。
    fn open_state(&self, seq: u64) -> Result<(Disk, EpochRef)> {
        let path = self.state_path(seq);
        if fs::metadata(&path)?.len() > MAX_STATE {
            return Err("房间资料过大".into());
        }
        let saved: Saved = parse(&protect(&fs::read(&path)?, false)?)?;
        saved.check()?;
        if saved.seq() != seq {
            return Err("文件名与快照代数不符".into());
        }
        let (epoch_seq, len, sha) = saved.epoch_ref();
        let sha = sha.to_owned();
        let blob = if saved.has_epoch() {
            Some(read_epoch(&self.epoch_path(epoch_seq), len, &sha)?)
        } else {
            None
        };
        let digest = blob.as_deref().map(sha256);
        let state = saved.into_disk(blob.as_deref())?;
        state.verify()?;
        let gen = state.n();
        // 日志必须存在、文件头对得上，而且带 Commit：那是「尾巴拷完了」的判据
        let bytes = fs::read(self.journal_path(seq)).map_err(|e| format!("日志读不到：{e}"))?;
        let (records, _) = journal::scan(
            &bytes,
            Expect {
                base_seq: seq,
                epoch: state.n(),
            },
        )
        .map_err(|e| format!("日志头对不上：{e}"))?;
        if !records
            .iter()
            .any(|record| matches!(record, Record::Commit { .. }))
        {
            return Err("日志没有 Commit：交接没写完".into());
        }
        Ok((
            state,
            EpochRef {
                seq: epoch_seq,
                gen,
                len,
                sha: digest.unwrap_or([0; 32]),
            },
        ))
    }

    /// 追加一条记录（只排队）。
    pub(in crate::network::board::durable) fn append(&self, record: Record) -> Result<()> {
        let len = journal::append(&record).len();
        let slot = self.writer.borrow();
        let Some(handle) = slot.as_ref() else {
            return Err("日志尚未就绪".into());
        };
        handle.append(record)?;
        drop(slot);
        let mut meta = self.meta.get();
        meta.add(len);
        self.meta.set(meta);
        let mut whole = self.whole.get();
        whole.add(len);
        self.whole.set(whole);
        Ok(())
    }

    /// 把攒下的追加落到盘上（等到 `sync_data` 走完）。
    pub(in crate::network::board::durable) fn sync(&self) -> Result<()> {
        let slot = self.writer.borrow();
        match slot.as_ref() {
            Some(handle) => handle.sync(),
            None => Ok(()),
        }
    }

    /// 回执之前：先持久，再看两层阈值要不要压一次。
    pub(in crate::network::board::durable) fn persist_ack(&self, state: &Disk) -> Result<()> {
        self.sync()?;
        self.due(state)
    }

    /// 发一条之前：先持久这条追加；压缩要到点就先压（快照会多覆盖这一条，见 §3.5 的说明）。
    pub(in crate::network::board::durable) fn reserve_send(
        &self,
        state: &Disk,
        epoch: u64,
        counter: u32,
    ) -> Result<()> {
        self.due(state)?;
        self.append(Record::Send { epoch, counter })?;
        self.sync()
    }

    /// 投递已解出：记一条 `Recv`，不即时 sync（回执之前会补）。
    pub(in crate::network::board::durable) fn record_delivery(
        &self,
        epoch: u64,
        id: [u8; 32],
    ) -> Result<()> {
        // leaf / mls_gen / counter / pq_gen 只有 openmls 解码器内部知道，重放与恢复都不读
        self.append(Record::Recv {
            epoch,
            id,
            leaf: 0,
            mls_gen: 0,
            counter: 0,
            pq_gen: 0,
        })
    }

    /// 测试用：立刻排一次元数据压缩（不等落完），用来把两次交接排在一起。
    #[cfg(test)]
    pub(in crate::network::board::durable) fn compact_now(&self, state: &Disk) -> Result<()> {
        self.compact(state)
    }

    /// 元数据那一层到点就压；没到点什么都不做。
    fn due(&self, state: &Disk) -> Result<()> {
        if writer::META.due(self.meta.get()) {
            return self.compact(state);
        }
        Ok(())
    }

    /// 一次元数据压缩：新快照 + 新卷。凭据文件按 epoch 那一层决定要不要一起重写。
    fn compact(&self, state: &Disk) -> Result<()> {
        let Some(at) = self.epoch.get() else {
            return self.save(state);
        };
        // 代次变了：盘上那份凭据是上一代的，必须重写
        if state.n() != at.gen {
            return self.save(state);
        }
        let (mut saved, blob) = Saved::of(state)?;
        let seq = self.seq.get() + 1;
        let rebase = writer::EPOCH.due(self.whole.get());
        let (epoch_seq, len, sha, epoch_file) = if rebase {
            let bytes = blob.ok_or("本代凭据缺失")?;
            let sha = sha256(&bytes);
            let seq = at.seq + 1;
            let len = bytes.len() as u64;
            (seq, len, sha, Some(writer::EpochBlob { seq, bytes }))
        } else {
            (at.seq, at.len, at.sha, None)
        };
        let wrote = epoch_file
            .as_ref()
            .map_or(0, |blob| blob.bytes.len() as u64);
        saved.stamp(seq, epoch_seq, len, hex::encode(sha));
        let sealed = protect(&Zeroizing::new(json(&saved)?), true)?.to_vec();
        let job = writer::Job {
            seq,
            epoch_n: state.n(),
            state: sealed.clone(),
            epoch: epoch_file,
        };
        let slot = self.writer.borrow();
        let Some(handle) = slot.as_ref() else {
            return Err("日志尚未就绪".into());
        };
        // 不阻塞接收：交接在写盘线程上排队，会话照常投递
        handle.handoff(job, false)?;
        drop(slot);
        self.seq.set(seq);
        self.epoch.set(Some(EpochRef {
            seq: epoch_seq,
            gen: state.n(),
            len,
            sha,
        }));
        self.meta.set(Counts::default());
        if rebase {
            self.whole.set(Counts::default());
        }
        note(sealed.len(), wrote);
        Ok(())
    }

    /// 起写盘线程（只起一次）。
    fn start(&self, seq: u64, prev: Option<(u64, u64)>) -> Result<()> {
        let mut slot = self.writer.borrow_mut();
        if slot.is_some() {
            return Ok(());
        }
        let epoch_seq = self.epoch.get().map_or(0, |at| at.seq);
        *slot = Some(writer::Writer::start(&self.dir, seq, epoch_seq, prev)?);
        Ok(())
    }

    /// 停机 flush，然后把房间目录删掉（退出房间 / 解散重试都是幂等的）。
    pub(in crate::network::board::durable) fn forget(&self) -> Result<()> {
        self.writer.borrow_mut().take();
        match fs::remove_dir_all(&self.dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

/// 还没有旧卷可交接时（新房间）的三件套：凭据 → 快照 → 空卷（头 + Commit）。
fn first(dir: &Path, job: &writer::Job) -> Result<()> {
    if let Some(blob) = &job.epoch {
        atomic(&dir.join(format!("epoch-{}.bin", blob.seq)), &blob.bytes)?;
    }
    atomic(&dir.join(format!("state-{}.json", job.seq)), &job.state)?;
    let mut log = super::journal::Log::create(
        &dir.join(format!("journal-{}.log", job.seq)),
        Header {
            base_seq: job.seq,
            epoch: job.epoch_n,
        },
    )?;
    log.append(&Record::Commit {
        upto_seq: 0,
        upto_len: 0,
    })?;
    log.sync()?;
    Ok(())
}

/// 上一代 `(快照代数, epoch 代数)`：回收时留着它当回退点。
///
/// 上一代的凭据代数从它自己的 `state-<seq>.json` 里读；读不出来就当作与当前同一份
/// （正常路径上元数据压缩沿用同一个凭据文件，本来就一样）。
fn prev_of(dir: &Path, seq: u64, current: Option<EpochRef>) -> Option<(u64, u64)> {
    let mut best: Option<u64> = None;
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(other) = numbered(&name, "state-", ".json") else {
            continue;
        };
        if other < seq && best.is_none_or(|at| other > at) {
            best = Some(other);
        }
    }
    let other = best?;
    let epoch_seq = epoch_seq_of(dir, other).unwrap_or_else(|| current.map_or(0, |at| at.seq));
    Some((other, epoch_seq))
}

/// 从一份 `state-<seq>.json` 里读出它指向的凭据代数。
fn epoch_seq_of(dir: &Path, seq: u64) -> Option<u64> {
    let bytes = fs::read(dir.join(format!("state-{seq}.json"))).ok()?;
    let plain = protect(&bytes, false).ok()?;
    let saved: Saved = parse(&plain).ok()?;
    Some(saved.epoch_ref().0)
}

/// 读 `epoch-<seq>.bin` 并校验：字节数与 sha256 都必须与 `state-<seq>.json` 里记的一致。
pub(super) fn read_epoch(path: &Path, len: u64, sha: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path)?;
    if bytes.len() as u64 != len {
        return Err(format!(
            "本代凭据 {} 长度不符（{} ≠ {len}），已拒绝载入",
            path.display(),
            bytes.len()
        )
        .into());
    }
    if hex::encode(sha256(&bytes)) != sha {
        return Err(format!("本代凭据 {} 摘要不符，已拒绝载入", path.display()).into());
    }
    Ok(bytes)
}

/// sha256：快照用它给 `epoch-<seq>.bin` 做完整性校验。
fn sha256(bytes: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(bytes).into()
}

/// `state-12.json` 这类名字里那个数。
fn numbered(name: &str, prefix: &str, suffix: &str) -> Option<u64> {
    name.strip_prefix(prefix)?
        .strip_suffix(suffix)?
        .parse()
        .ok()
}

/// 一次快照的观测：`state-<seq>.json` 与 `epoch-<e>.bin` 各多少字节（发布版什么都不做）。
#[cfg(test)]
fn note(state: usize, epoch: u64) {
    super::super::stats::snapshot(state + epoch as usize, state, epoch as usize);
}

#[cfg(not(test))]
fn note(_state: usize, _epoch: u64) {}

//! 接收端：按 xfer_id 分桶的四态状态机 ORPHAN／COLLECTING／COMPLETE／INCOMPLETE（设计 §3）。
//!
//! 没有 sidecar 状态文件：<dir>/header 与 <dir>/NNNNN.chunk 本身就是事实来源，
//! 片文件存在即表示该片已经过校验并 fsync，崩溃后不会出现「状态说收到了、文件没了」。
use super::file::{self, Header, XFER_LEN};
use super::*;
use crate::network::board::terminal::{Notice, TransferState};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// header 文件名
const HEADER: &str = file::HEADER_NAME;
/// 完成标记文件名：存在即表示这次接收已完成，GC 不碰（避免删掉用户已被告知的文件）
const DONE: &str = file::DONE_NAME;
/// 启动清理阈值：header 落盘超过一天多才删（设计 §3.2）
const STALE: u64 = 86_400 + 300;
/// 运行中多久没有新片就报「未收全」：LIMIT(30 s) 的二十倍
const IDLE: u64 = 600;
/// 根哈希复核/拼装的缓冲：与文件大小无关
const VERIFY_BUF: usize = 64 * 1024;
/// ORPHAN 只留内存标记，最多这么多个，防对端刷爆
const ORPHANS: usize = 64;
/// 运行期 GC 的最小间隔：连续运行也每十分钟清一次过期残留
const GC_INTERVAL: u64 = 600;
/// 同时在接收的大文件条数硬顶：每条最多 256 MiB，防单一成员把磁盘与内存推高
const MAX_XFERS: usize = 16;
/// 单次收片的结果：是否应当确认，以及要播报什么
#[derive(Default)]
pub(super) struct Step {
    pub ack: bool,
    pub notices: Vec<Notice>,
}

/// 状态机的四个态；Incomplete 仍收片（补片到了就回到 Collecting）
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Collecting,
    Complete,
    Incomplete,
}

struct Transfer {
    header: Header,
    dir: PathBuf,
    /// 发送者：重启后从磁盘恢复时还不知道是谁，等第一片到了再认领
    author: Option<String>,
    /// 已落盘的片
    have: Vec<bool>,
    received: u32,
    last: u64,
    phase: Phase,
}

impl Transfer {
    fn new(author: Option<&str>, header: Header, dir: PathBuf, at: u64) -> Self {
        let mut t = Self {
            have: vec![false; header.count as usize],
            received: 0,
            last: at,
            phase: Phase::Collecting,
            header,
            dir,
            author: author.map(str::to_owned),
        };
        t.scan();
        t
    }
    /// 按磁盘实际存在的片重建位图：重启后接着收（设计 §3.1）
    fn scan(&mut self) {
        for index in 0..self.header.count {
            let want = self.header.len_of(index) as u64;
            if fs::metadata(self.dir.join(chunk_name(index))).is_ok_and(|m| m.len() == want) {
                self.have[index as usize] = true;
                self.received += 1;
            }
        }
    }
    /// 已收字节数，只用于进度
    fn done(&self) -> u64 {
        (0..self.header.count)
            .filter(|i| self.have[*i as usize])
            .map(|i| self.header.len_of(i) as u64)
            .sum()
    }
}

pub(super) struct Incoming {
    dir: PathBuf,
    xfers: BTreeMap<[u8; XFER_LEN], Transfer>,
    /// 见过的孤儿：只记 (author, xfer)，不缓存片数据
    orphans: Vec<([u8; XFER_LEN], String)>,
    /// 启动补做拼装产生的通知，等下一次 sweep 取走
    pending: Vec<Notice>,
    /// 上次运行期 GC 的时刻
    last_gc: u64,
}

impl Incoming {
    /// 打开接收目录并清理过期残留
    pub(super) fn open() -> Result<Self> {
        Self::open_at(local::root()?.join("incoming"))
    }
    pub(super) fn open_at(dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        crate::file_permissions::restrict_to_owner(&dir)?;
        let at = now();
        let mut me = Self {
            dir,
            xfers: BTreeMap::new(),
            orphans: Vec::new(),
            pending: Vec::new(),
            last_gc: at,
        };
        me.gc(at);
        me.resume_all(at);
        Ok(me)
    }
    /// 启动/运行期 GC（设计 §3.2）：过期未完成的传输目录整份删掉，已完成目录里的残留顺手清掉。
    fn gc(&mut self, at: u64) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let cutoff = at.saturating_sub(STALE);
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            // done 标记 = 已完成：拼装件就是用户的文件，永不清理，留给用户自己删
            if path.join(DONE).exists() {
                self.clean_done(&path, at);
                continue;
            }
            // header 的时间就是这次传输的时间；没有 header 的空目录按目录时间算
            let stamp = fs::metadata(path.join(HEADER))
                .or_else(|_| fs::metadata(&path))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(u64::MAX, |d| d.as_secs());
            // 片已收全、只差拼装（崩在 finish 之前）：resume_all 会把它收尾，不能按过期连数据删掉
            if stamp < cutoff && !complete_on_disk(&path) {
                let _ = fs::remove_dir_all(&path);
            }
        }
        // 内存态跟着磁盘收敛：已完成的让出名额，目录没了的（上面刚删掉或被人工删掉）不再留着
        self.xfers
            .retain(|_, t| t.phase != Phase::Complete && t.dir.exists());
    }
    /// 已完成目录里的残留：只认 header、done 与 header 记的那个拼装件，其余文件过期就删。
    ///
    /// 崩在「拼装件改名成功 → 写 done → 删片」中间时，分片（以及拼装用的临时文件）谁也引用不到，
    /// 而 done 目录不进过期清理，不在这里扫就是永久垃圾。拼装件不在就整份不动：那时分片是唯一
    /// 副本。租约内（一个 GC 周期）改过的文件也不动——同一 xfer 被重发时新到的片是新的。
    fn clean_done(&self, dir: &Path, at: u64) {
        let Ok(bytes) = fs::read(dir.join(HEADER)) else {
            return;
        };
        let Ok(header) = file::parse_header(&bytes, None) else {
            return;
        };
        // 有活跃 job 的传输跳过：这条还在收，别把它重发过来的片当残留
        if self
            .xfers
            .get(&header.xfer)
            .is_some_and(|t| t.phase != Phase::Complete)
        {
            return;
        }
        if !dir.join(&header.name).is_file() {
            return;
        }
        let cutoff = at.saturating_sub(GC_INTERVAL);
        let keep = [HEADER, DONE, header.name.as_str()];
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if keep.contains(&name.as_ref()) || !entry.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .is_some_and(|d| d.as_secs() < cutoff);
            if old {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    /// 重启补做：磁盘上有 header、片也齐了却没写下 done 的传输，直接拼装（设计 §3.2）
    fn resume_all(&mut self, at: u64) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            if dir.join(DONE).exists() {
                continue;
            }
            let Ok(bytes) = fs::read(dir.join(HEADER)) else {
                continue;
            };
            let Ok(header) = file::parse_header(&bytes, None) else {
                continue;
            };
            let xfer = header.xfer;
            if self.xfers.contains_key(&xfer) {
                continue;
            }
            let t = Transfer::new(None, header, dir, at);
            let full = t.received == t.header.count;
            self.xfers.insert(xfer, t);
            if full {
                let mut step = Step::default();
                self.finish(&xfer, &mut step);
                self.pending.extend(step.notices);
            }
        }
    }
    /// 超过 IDLE 没有新片的传输报「未收全」，数据保留等补片
    pub(super) fn sweep(&mut self, at: u64) -> Vec<Notice> {
        // 周期 GC：主循环每轮都会 sweep，不必等新 header 到来才清残留
        if at.saturating_sub(self.last_gc) > GC_INTERVAL {
            self.last_gc = at;
            self.gc(at);
        }
        let mut out = std::mem::take(&mut self.pending);
        for t in self.xfers.values_mut() {
            if t.phase == Phase::Collecting && at > t.last + IDLE {
                t.phase = Phase::Incomplete;
                out.push(Notice::Transfer {
                    xfer_id: t.header.xfer,
                    name: t.header.name.clone(),
                    done: t.done(),
                    total: t.header.total,
                    state: TransferState::Incomplete,
                });
            }
        }
        out
    }
    /// 收一条哨兵帧：按 kind 分流，返回是否应当确认
    pub(super) fn receive(&mut self, author: &str, data: &[u8], at: u64) -> Step {
        let mut step = Step::default();
        if data.len() < 5 || &data[..4] != file::FRAME_MAGIC {
            step.notices
                .push(Notice::Problem("大文件帧无效，已丢弃。".into()));
            return step;
        }
        match data[4] {
            file::KIND_HEADER => self.header(author, data, at, &mut step),
            file::KIND_CHUNK => self.chunk(author, data, at, &mut step),
            _ => step
                .notices
                .push(Notice::Problem("大文件帧类型未知，已丢弃。".into())),
        }
        step
    }
    /// header：七项校验通过才落盘，落盘之后才收片（设计 §3.2）
    fn header(&mut self, author: &str, data: &[u8], at: u64, step: &mut Step) {
        let header = match file::parse_header(data, None) {
            Ok(header) => header,
            Err(e) => {
                step.notices
                    .push(Notice::Problem(format!("文件头无效：{e}")));
                return;
            }
        };
        // 运行期 GC：连续运行时目录只增不减，距上次超过 GC_INTERVAL 就顺手清一次
        if at.saturating_sub(self.last_gc) > GC_INTERVAL {
            self.last_gc = at;
            self.gc(at);
        }
        let dir = self.dir.join(hex::encode(header.xfer));
        if dir.exists() {
            if fs::read(dir.join(HEADER)).is_ok_and(|old| old == data) {
                // 重发的同一份头：幂等确认，已有片照旧算
                step.ack = true;
                let xfer = header.xfer;
                self.adopt(Some(author), header, dir, at);
                // 片上次就齐了却没拼装（进程在 finish 前退出）：adopt 之后立刻补做
                self.finish_if_full(&xfer, step);
            } else {
                step.notices
                    .push(Notice::Problem("同一传输的文件头不一致，已丢弃。".into()));
            }
            return;
        }
        // 条数硬顶：已存在的传输不受影响，满额时新传输直接拒绝（不建目录、不确认）
        if self.xfers.len() >= MAX_XFERS {
            step.notices
                .push(Notice::Problem("同时在接收的大文件过多，请稍后再试".into()));
            return;
        }
        if let Err(e) = fs::create_dir_all(&dir) {
            step.notices
                .push(Notice::Problem(format!("无法建立接收目录：{e}")));
            return;
        }
        if let Err(e) = crate::file_permissions::restrict_to_owner(&dir) {
            step.notices
                .push(Notice::Problem(format!("无法收紧目录权限：{e}")));
            return;
        }
        if let Err(e) = write_atomic(&dir, HEADER, data) {
            step.notices
                .push(Notice::Problem(format!("文件头落盘失败：{e}")));
            return;
        }
        // header 真的到了：孤儿标记不再需要，重发复用同一 xfer_id 时从头收
        self.orphans.retain(|(x, _)| x != &header.xfer);
        step.ack = true;
        step.notices.push(Notice::Transfer {
            xfer_id: header.xfer,
            name: header.name.clone(),
            done: 0,
            total: header.total,
            state: TransferState::Receiving,
        });
        let xfer = header.xfer;
        self.xfers
            .insert(xfer, Transfer::new(Some(author), header, dir, at));
    }
    /// 已有 header 的传输：只补内存态，不重写盘上任何东西
    fn adopt(&mut self, author: Option<&str>, header: Header, dir: PathBuf, at: u64) {
        if self.xfers.contains_key(&header.xfer) {
            return;
        }
        let xfer = header.xfer;
        self.xfers
            .insert(xfer, Transfer::new(author, header, dir, at));
    }
    /// adopt 之后调用：磁盘上的片已经齐了（进程在 finish 前退出、或拼装失败后重来）就直接拼装
    fn finish_if_full(&mut self, xfer: &[u8; XFER_LEN], step: &mut Step) {
        let full = self
            .xfers
            .get(xfer)
            .is_some_and(|t| t.phase != Phase::Complete && t.received == t.header.count);
        if full {
            self.finish(xfer, step);
        }
    }
    /// 片：八条校验逐条做，任一条不过都不确认（设计 §3.2）
    fn chunk(&mut self, author: &str, data: &[u8], at: u64, step: &mut Step) {
        let view = match file::parse_chunk(data) {
            Ok(view) => view,
            Err(e) => {
                step.notices.push(Notice::Problem(format!("分片无效：{e}")));
                return;
            }
        };
        let xfer = view.xfer;
        if !self.xfers.contains_key(&xfer) {
            self.recover(&xfer, author, step);
        }
        if !self.xfers.contains_key(&xfer) {
            self.orphan(xfer, author, step);
            return;
        }
        let complete = {
            let Some(t) = self.xfers.get_mut(&xfer) else {
                return;
            };
            if t.author.as_deref().is_some_and(|who| who != author) {
                step.notices
                    .push(Notice::Problem("传输标识冲突，已丢弃。".into()));
                return;
            }
            // 重启恢复的传输还不知道发送者：第一片到了就认领
            if t.author.is_none() {
                t.author = Some(author.to_owned());
            }
            if let Err(e) = file::check_chunk(&t.header, &view) {
                step.notices.push(Notice::Problem(format!("分片无效：{e}")));
                return;
            }
            let index = view.index as usize;
            if t.have[index] {
                // 重复片：幂等跳过，仍算已收
                step.ack = true;
                return;
            }
            if let Err(e) = write_atomic(&t.dir, &chunk_name(view.index), view.data) {
                step.notices
                    .push(Notice::Problem(format!("分片落盘失败：{e}")));
                return;
            }
            t.have[index] = true;
            t.received += 1;
            t.last = at;
            if t.phase == Phase::Incomplete {
                t.phase = Phase::Collecting;
            }
            step.ack = true;
            step.notices.push(Notice::Transfer {
                xfer_id: xfer,
                name: t.header.name.clone(),
                done: t.done(),
                total: t.header.total,
                state: TransferState::Receiving,
            });
            t.received == t.header.count
        };
        if complete {
            self.finish(&xfer, step);
        }
    }
    /// 未见 header 的片：丢数据、不确认、每个 xfer 只报一次
    fn orphan(&mut self, xfer: [u8; XFER_LEN], author: &str, step: &mut Step) {
        if self.orphans.iter().any(|(x, _)| *x == xfer) || self.orphans.len() >= ORPHANS {
            return;
        }
        self.orphans.push((xfer, author.to_owned()));
        step.notices
            .push(Notice::Problem("缺少文件头，请让对方重发完整文件".into()));
    }
    /// 重启或换人重发同一 xfer_id：磁盘上的 header 就是状态
    fn recover(&mut self, xfer: &[u8; XFER_LEN], author: &str, step: &mut Step) {
        let dir = self.dir.join(hex::encode(xfer));
        let Ok(bytes) = fs::read(dir.join(HEADER)) else {
            return;
        };
        let Ok(header) = file::parse_header(&bytes, Some(*xfer)) else {
            return;
        };
        self.adopt(Some(author), header, dir, now());
        // 片在重启前就到齐了：立刻补做拼装，别让它停在 Collecting 直到被 GC 连片删掉
        self.finish_if_full(xfer, step);
    }
    /// 收全：按 index 升序拼装并流式复核 root_hash，相符才报 FileReady（设计 §3.2）
    fn finish(&mut self, xfer: &[u8; XFER_LEN], step: &mut Step) {
        let Some(t) = self.xfers.get_mut(xfer) else {
            return;
        };
        t.phase = Phase::Complete;
        let mut hasher = Sha256::new();
        let assembled = (|| -> Result<PathBuf> {
            let mut tmp = tempfile::NamedTempFile::new_in(&t.dir)?;
            crate::file_permissions::restrict_to_owner(tmp.path())?;
            let mut buf = vec![0u8; VERIFY_BUF];
            for index in 0..t.header.count {
                let mut piece = fs::File::open(t.dir.join(chunk_name(index)))?;
                loop {
                    let n = piece.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    tmp.write_all(&buf[..n])?;
                }
            }
            tmp.as_file().sync_all()?;
            let path = t.dir.join(&t.header.name);
            tmp.persist(&path).map_err(|e| e.error)?;
            Ok(path)
        })();
        let digest: [u8; 32] = hasher.finalize().into();
        // 帧本身都已逐片校验过，这里出问题只可能是落盘/拼装损坏，不再占着中继队列
        step.ack = true;
        match assembled {
            Ok(path) if digest == t.header.root => {
                // done 标记 = 已完成，GC 不碰，避免删用户文件：拼装件已落在用户可见的路径上，
                // 只靠 header mtime 判过期会把这份文件连目录一起删掉
                // 先写标记再删片：中途崩溃最坏是留着分片，不会出现「文件在、标记没写」
                if let Err(e) = write_atomic(&t.dir, DONE, t.header.total.to_string().as_bytes()) {
                    step.notices.push(Notice::Problem(format!(
                        "完成标记落盘失败：{e}；该文件可能在一日后被清理"
                    )));
                } else {
                    // 拼装件已通过根哈希、标记已落盘：各片没有留存价值，删掉省一倍磁盘。
                    // 崩在这里只会留下分片，下一次启动/运行期 GC 把 done 目录里的残留清掉
                    for index in 0..t.header.count {
                        let _ = fs::remove_file(t.dir.join(chunk_name(index)));
                    }
                }
                step.notices.push(Notice::Transfer {
                    xfer_id: *xfer,
                    name: t.header.name.clone(),
                    done: t.header.total,
                    total: t.header.total,
                    state: TransferState::Complete,
                });
                step.notices.push(Notice::Ready {
                    author: t.author.clone(),
                    name: t.header.name.clone(),
                    path,
                    size: t.header.total,
                });
            }
            Ok(path) => {
                // 拼装件已经 persist 到目录里：根校验不符就删掉，别把它当文件留给用户
                let _ = fs::remove_file(&path);
                step.notices
                    .push(Notice::Problem("文件拼装后校验失败，已作废。".into()));
                step.notices.push(Notice::Transfer {
                    xfer_id: *xfer,
                    name: t.header.name.clone(),
                    done: t.header.total,
                    total: t.header.total,
                    state: TransferState::Denied("根校验失败".into()),
                });
            }
            Err(e) => {
                step.notices
                    .push(Notice::Problem(format!("文件拼装失败：{e}")));
                step.notices.push(Notice::Transfer {
                    xfer_id: *xfer,
                    name: t.header.name.clone(),
                    done: t.header.total,
                    total: t.header.total,
                    state: TransferState::Denied("拼装失败".into()),
                });
            }
        }
    }
}

/// 片文件名：5 位十进制，目录里按名字排序即按 index 升序
fn chunk_name(index: u32) -> String {
    format!("{index:05}.chunk")
}

/// 目录里 header 与全部片都在：收全了、只差拼装，GC 不能按过期把这份数据删掉
fn complete_on_disk(dir: &Path) -> bool {
    let header = fs::read(dir.join(HEADER))
        .ok()
        .and_then(|bytes| file::parse_header(&bytes, None).ok());
    header.is_some_and(|header| {
        let t = Transfer::new(None, header, dir.to_path_buf(), 0);
        t.received == t.header.count
    })
}

/// 临时文件 → fsync → rename：要么没有这个文件，要么内容完整（设计 §3.2 第 7 条）
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    crate::file_permissions::restrict_to_owner(file.path())?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(dir.join(name)).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::board::durable::file::MIN_CHUNK;

    /// 三片的明文与 header：复用既有帧编解码，不另写一套
    fn plan() -> (Vec<u8>, Header) {
        let data: Vec<u8> = (0..MIN_CHUNK as usize * 2 + 123)
            .map(|i| (i % 251) as u8)
            .collect();
        let manifest = data.chunks(MIN_CHUNK as usize).map(fingerprint).collect();
        let header = Header {
            xfer: [3u8; XFER_LEN],
            total: data.len() as u64,
            chunk_size: MIN_CHUNK,
            count: 3,
            root: fingerprint(&data),
            name: "大文件.bin".into(),
            manifest,
        };
        (data, header)
    }
    fn piece(data: &[u8], index: usize) -> &[u8] {
        let at = index * MIN_CHUNK as usize;
        &data[at..(at + MIN_CHUNK as usize).min(data.len())]
    }
    fn setup() -> (tempfile::TempDir, Incoming) {
        let dir = tempfile::tempdir().unwrap();
        let inc = Incoming::open_at(dir.path().join("incoming")).unwrap();
        (dir, inc)
    }
    fn feed(inc: &mut Incoming, author: &str, frame: &[u8], at: u64) -> Step {
        inc.receive(author, frame, at)
    }
    /// 把文件 mtime 改到很早，模拟「一天多以前落盘」的残留
    fn backdate(path: PathBuf) {
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000);
        let file = fs::File::options().write(true).open(&path).unwrap();
        file.set_times(fs::FileTimes::new().set_modified(old))
            .unwrap();
    }
    /// 收全一份文件，返回拼装件的路径
    fn complete(inc: &mut Incoming, data: &[u8], header: &Header) -> PathBuf {
        feed(inc, "a", &file::build_header(header).unwrap(), 1);
        let mut ready = None;
        for index in 0..header.count {
            let frame = file::build_chunk(&header.xfer, index, piece(data, index as usize));
            for notice in feed(inc, "a", &frame, 2 + index as u64).notices {
                if let Notice::Ready { path, .. } = notice {
                    ready = Some(path);
                }
            }
        }
        ready.expect("收全必须报 FileReady")
    }

    #[test]
    fn complete_transfer_assembles_the_file() {
        let (_dir, mut inc) = setup();
        let (data, header) = plan();
        let step = feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        assert!(step.ack, "合格的 header 必须确认");
        assert!(step.notices.iter().any(|n| matches!(
            n,
            Notice::Transfer {
                state: TransferState::Receiving,
                ..
            }
        )));
        for index in 0..header.count {
            let frame = file::build_chunk(&header.xfer, index, piece(&data, index as usize));
            let step = feed(&mut inc, "a", &frame, 2 + index as u64);
            assert!(step.ack);
            let ready = step.notices.iter().find_map(|n| match n {
                Notice::Ready {
                    path, size, name, ..
                } => Some((path.clone(), *size, name.clone())),
                _ => None,
            });
            if index + 1 < header.count {
                assert!(ready.is_none(), "没凑齐不该报已就绪");
            } else {
                let (path, size, name) = ready.expect("最后一片之后必须报 FileReady");
                assert_eq!(size, header.total);
                assert_eq!(name, header.name);
                assert_eq!(fs::read(path).unwrap(), data, "拼装件必须与原文逐字节一致");
            }
        }
        assert!(inc.xfers[&header.xfer].phase == Phase::Complete);
    }

    #[test]
    fn duplicate_chunk_is_idempotent() {
        let (_dir, mut inc) = setup();
        let (data, header) = plan();
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        let frame = file::build_chunk(&header.xfer, 0, piece(&data, 0));
        assert!(feed(&mut inc, "a", &frame, 2).ack);
        let again = feed(&mut inc, "a", &frame, 3);
        assert!(again.ack, "重复片仍要确认，否则中继永远留着它");
        assert_eq!(inc.xfers[&header.xfer].received, 1);
    }

    #[test]
    fn missing_chunk_sweeps_to_incomplete() {
        let (_dir, mut inc) = setup();
        let (data, header) = plan();
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        feed(
            &mut inc,
            "a",
            &file::build_chunk(&header.xfer, 0, piece(&data, 0)),
            2,
        );
        assert!(inc.sweep(2 + IDLE).is_empty(), "还没到阈值不该报");
        let notices = inc.sweep(2 + IDLE + 1);
        assert!(matches!(
            notices[0],
            Notice::Transfer { state: TransferState::Incomplete, done, total, .. }
                if done == MIN_CHUNK as u64 && total == header.total
        ));
        // 补片到了就回到 COLLECTING
        feed(
            &mut inc,
            "a",
            &file::build_chunk(&header.xfer, 1, piece(&data, 1)),
            2 + IDLE + 2,
        );
        assert!(inc.xfers[&header.xfer].phase == Phase::Collecting);
    }

    #[test]
    fn corrupt_chunk_is_not_acknowledged() {
        let (_dir, mut inc) = setup();
        let (data, header) = plan();
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        let mut frame = file::build_chunk(&header.xfer, 0, piece(&data, 0));
        let last = frame.len() - 1;
        frame[last] ^= 0xff;
        let step = feed(&mut inc, "a", &frame, 2);
        assert!(!step.ack, "校验不过的片不能确认");
        assert_eq!(inc.xfers[&header.xfer].received, 0);
        assert!(step.notices.iter().any(|n| matches!(
            n,
            Notice::Problem(text) if text.contains("分片校验失败")
        )));
    }

    #[test]
    fn out_of_range_index_is_rejected() {
        let (_dir, mut inc) = setup();
        let (data, header) = plan();
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        let frame = file::build_chunk(&header.xfer, header.count, piece(&data, 0));
        let step = feed(&mut inc, "a", &frame, 2);
        assert!(!step.ack);
        assert!(step.notices.iter().any(|n| matches!(
            n,
            Notice::Problem(text) if text.contains("分片序号越界")
        )));
    }

    #[test]
    fn orphan_chunk_reports_once_and_writes_nothing() {
        let (dir, mut inc) = setup();
        let (data, header) = plan();
        let frame = file::build_chunk(&header.xfer, 0, piece(&data, 0));
        let first = feed(&mut inc, "a", &frame, 1);
        assert!(!first.ack, "没有 header 的片不确认，让中继留着重投可能");
        assert!(first.notices.iter().any(|n| matches!(
            n,
            Notice::Problem(text) if text.contains("缺少文件头")
        )));
        let second = feed(&mut inc, "a", &frame, 2);
        assert!(second.notices.is_empty(), "同一 xfer 只报一次");
        let xfer_dir = dir.path().join("incoming").join(hex::encode(header.xfer));
        assert!(!xfer_dir.exists(), "孤儿片不落盘");
    }

    #[test]
    fn root_mismatch_is_corrupt() {
        let (_dir, mut inc) = setup();
        let (data, mut header) = plan();
        header.root = [0u8; 32];
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        let mut last = None;
        for index in 0..header.count {
            let frame = file::build_chunk(&header.xfer, index, piece(&data, index as usize));
            last = Some(feed(&mut inc, "a", &frame, 2 + index as u64));
        }
        let step = last.unwrap();
        assert!(
            !step
                .notices
                .iter()
                .any(|n| matches!(n, Notice::Ready { .. })),
            "根校验不符绝不能报已收到"
        );
        assert!(step.notices.iter().any(|n| matches!(
            n,
            Notice::Transfer {
                state: TransferState::Denied(_),
                ..
            }
        )));
        assert!(
            !inc.dir.join(hex::encode(header.xfer)).join(DONE).exists(),
            "根校验不符不能写 done 标记，否则过期目录不再清理"
        );
    }

    #[test]
    fn root_mismatch_leaves_no_assembled_file() {
        let (_dir, mut inc) = setup();
        let (data, mut header) = plan();
        header.root = [0u8; 32];
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        for index in 0..header.count {
            let frame = file::build_chunk(&header.xfer, index, piece(&data, index as usize));
            feed(&mut inc, "a", &frame, 2 + index as u64);
        }
        let xfer_dir = inc.dir.join(hex::encode(header.xfer));
        assert!(
            !xfer_dir.join(&header.name).exists(),
            "根校验不符的拼装件已经 persist 到目录里，必须删掉"
        );
    }

    #[test]
    fn transfer_survives_a_restart() {
        let (dir, mut inc) = setup();
        let (data, header) = plan();
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        feed(
            &mut inc,
            "a",
            &file::build_chunk(&header.xfer, 0, piece(&data, 0)),
            2,
        );
        drop(inc);
        let mut inc = Incoming::open_at(dir.path().join("incoming")).unwrap();
        // 重启后内存里没有 header：来片时按磁盘 header 恢复
        let step = feed(
            &mut inc,
            "a",
            &file::build_chunk(&header.xfer, 1, piece(&data, 1)),
            3,
        );
        assert!(step.ack);
        assert_eq!(inc.xfers[&header.xfer].received, 2);
    }

    #[test]
    fn gc_removes_stale_transfer_dirs() {
        let (dir, mut inc) = setup();
        let (data, header) = plan();
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        feed(
            &mut inc,
            "a",
            &file::build_chunk(&header.xfer, 0, piece(&data, 0)),
            2,
        );
        drop(inc);
        let xfer_dir = dir.path().join("incoming").join(hex::encode(header.xfer));
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000);
        let f = fs::File::options()
            .write(true)
            .open(xfer_dir.join(HEADER))
            .unwrap();
        f.set_times(fs::FileTimes::new().set_modified(old)).unwrap();
        drop(f);
        Incoming::open_at(dir.path().join("incoming")).unwrap();
        assert!(!xfer_dir.exists(), "超过一天的残留目录要清掉");
    }

    #[test]
    fn completed_transfer_survives_stale_gc() {
        let (dir, mut inc) = setup();
        let (data, header) = plan();
        let path = complete(&mut inc, &data, &header);
        drop(inc);
        let xfer_dir = dir.path().join("incoming").join(hex::encode(header.xfer));
        assert!(
            xfer_dir.join(DONE).exists(),
            "成功收全必须在传输目录留下 done 标记"
        );
        // 一天多以前就完成了：header 与 done 的 mtime 都改早
        backdate(xfer_dir.join(HEADER));
        backdate(xfer_dir.join(DONE));
        Incoming::open_at(dir.path().join("incoming")).unwrap();
        assert!(xfer_dir.join(DONE).exists(), "已完成目录不能进 GC");
        assert_eq!(
            fs::read(&path).unwrap(),
            data,
            "已告知用户的拼装件必须与源字节一致"
        );
    }

    #[test]
    fn stale_unfinished_dir_is_garbage_collected() {
        let (dir, mut inc) = setup();
        let (_data, header) = plan();
        // 只有 header，没写 done：这次接收没完成
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        drop(inc);
        let xfer_dir = dir.path().join("incoming").join(hex::encode(header.xfer));
        assert!(!xfer_dir.join(DONE).exists(), "没完成不该有 done 标记");
        backdate(xfer_dir.join(HEADER));
        Incoming::open_at(dir.path().join("incoming")).unwrap();
        assert!(!xfer_dir.exists(), "未完成的过期目录照旧清掉");
    }

    #[test]
    fn foreign_author_does_not_take_over_a_transfer() {
        let (_dir, mut inc) = setup();
        let (data, header) = plan();
        feed(&mut inc, "a", &file::build_header(&header).unwrap(), 1);
        let step = feed(
            &mut inc,
            "b",
            &file::build_chunk(&header.xfer, 0, piece(&data, 0)),
            2,
        );
        assert!(!step.ack);
        assert!(step.notices.iter().any(|n| matches!(
            n,
            Notice::Problem(text) if text.contains("传输标识冲突")
        )));
    }

    #[test]
    fn restart_finishes_a_full_but_unassembled_transfer() {
        let (data, header) = plan();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("incoming");
        let xfer_dir = root.join(hex::encode(header.xfer));
        fs::create_dir_all(&xfer_dir).unwrap();
        write_atomic(&xfer_dir, HEADER, &file::build_header(&header).unwrap()).unwrap();
        for index in 0..header.count {
            write_atomic(&xfer_dir, &chunk_name(index), piece(&data, index as usize)).unwrap();
        }
        // 进程在 finish 之前退出：只有 header 与片，没有 done，也没有拼装件；
        // 重启时 header 已经过了 STALE，GC 不能把这份收全的数据当过期删掉
        backdate(xfer_dir.join(HEADER));
        let mut inc = Incoming::open_at(root).unwrap();
        let notices = inc.sweep(now());
        let (path, size) = notices
            .iter()
            .find_map(|n| match n {
                Notice::Ready { path, size, .. } => Some((path.clone(), *size)),
                _ => None,
            })
            .expect("重启后收全的传输必须报 FileReady");
        assert_eq!(size, header.total);
        assert_eq!(fs::read(&path).unwrap(), data, "补做的拼装件必须与原文一致");
        assert!(inc.xfers[&header.xfer].phase == Phase::Complete);
        assert!(xfer_dir.join(DONE).exists(), "补做拼装之后要写 done 标记");
        assert!(
            !xfer_dir.join(chunk_name(0)).exists(),
            "收全后留下的分片要清掉"
        );
    }

    #[test]
    fn runtime_gc_removes_stale_dirs() {
        let (dir, mut inc) = setup();
        let (_data, mut stale) = plan();
        stale.xfer = [5u8; 16];
        feed(&mut inc, "a", &file::build_header(&stale).unwrap(), 1);
        let stale_dir = dir.path().join("incoming").join(hex::encode(stale.xfer));
        backdate(stale_dir.join(HEADER));
        // 把上次 GC 的时刻调到很远以前：下一条 header 到来时就该触发运行期 GC
        inc.last_gc = 0;
        let mut fresh = plan().1;
        fresh.xfer = [6u8; 16];
        assert!(feed(&mut inc, "a", &file::build_header(&fresh).unwrap(), now()).ack);
        assert!(!stale_dir.exists(), "运行期也要清掉过期未完成的目录");
        assert!(
            !inc.xfers.contains_key(&stale.xfer),
            "目录被清掉的传输，内存态也要跟着去掉"
        );
    }

    #[test]
    fn too_many_transfers_rejected() {
        let (_dir, mut inc) = setup();
        for i in 0..MAX_XFERS {
            let mut h = plan().1;
            h.xfer = [i as u8 + 1; 16];
            assert!(feed(&mut inc, "a", &file::build_header(&h).unwrap(), 1).ack);
        }
        let mut overflow = plan().1;
        overflow.xfer = [99u8; 16];
        let step = feed(&mut inc, "a", &file::build_header(&overflow).unwrap(), 1);
        assert!(!step.ack, "超上限的 header 不能确认");
        assert!(step.notices.iter().any(|n| matches!(
            n,
            Notice::Problem(text) if text.contains("同时在接收的大文件过多")
        )));
        assert!(
            !inc.dir.join(hex::encode(overflow.xfer)).exists(),
            "被拒的传输不建目录"
        );
        assert_eq!(inc.xfers.len(), MAX_XFERS);
    }

    #[test]
    fn done_dir_leftovers_are_swept_unless_the_transfer_is_live() {
        let (dir, mut inc) = setup();
        let (data, header) = plan();
        let path = complete(&mut inc, &data, &header);
        let xfer_dir = inc.dir.join(hex::encode(header.xfer));
        // 崩在「写完 done、还没删完片」：分片与拼装临时文件都成了没人引用的残留
        for index in 0..header.count {
            write_atomic(&xfer_dir, &chunk_name(index), piece(&data, index as usize)).unwrap();
            backdate(xfer_dir.join(chunk_name(index)));
        }
        let tmp = xfer_dir.join(".tmp-leftover");
        write_atomic(&xfer_dir, ".tmp-leftover", b"half").unwrap();
        backdate(tmp.clone());
        // 同一条 xfer 正在接收（活跃 job）：片再旧也不能当残留删
        let live = Transfer::new(None, header.clone(), xfer_dir.clone(), now());
        inc.xfers.insert(header.xfer, live);
        inc.gc(now());
        assert!(xfer_dir.join(chunk_name(0)).exists(), "活跃传输的片不能删");
        // 活跃态没了：启动 GC 把超出一个 GC 周期的残留清掉，拼装件与 header/done 不动
        inc.xfers.remove(&header.xfer);
        drop(inc);
        Incoming::open_at(dir.path().join("incoming")).unwrap();
        assert!(!xfer_dir.join(chunk_name(0)).exists(), "崩溃留下的片要清掉");
        assert!(!tmp.exists(), "拼装临时文件要清掉");
        assert_eq!(fs::read(&path).unwrap(), data, "拼装件不能动");
        assert!(xfer_dir.join(HEADER).exists() && xfer_dir.join(DONE).exists());
    }
}

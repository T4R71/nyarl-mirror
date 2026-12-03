//! 客户端日志文件：`journal-<seq>.log` 的建卷、追加、`sync_data` 与截断重放。
//!
//! 字节层（文件头、记录帧、CRC、扫到第一条坏记录为止）在 `durable::journal`；这里只做文件
//! 那一层。依据 `scratch/next/incremental-persist.md` §3.3、§3.4：
//!
//! - 建卷走 `local::atomic`（临时文件 → `sync_all` → 改名 → Unix 目录 sync）：新卷的文件头
//!   是快照交接的提交点之一，必须整份可见。
//! - 打开已有的卷时读一遍 `scan`：文件头对不上（`base_seq`/`epoch` 不是这份快照的）就整卷
//!   不用；撞上第一条坏记录就截断到它，之后从那个偏移继续追加（半条尾记录等于没发生）。
//! - 追加只 `write_all`，`sync` 才 `sync_data`：`Recv` 攒批（ack 之前一定 sync 过），
//!   `Send` 发完立刻 sync（发送代次必须先落盘）。

use super::super::journal::{self, Expect, Header, Record};
use super::super::local::atomic;
use super::super::Result;
use std::{
    fs,
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    path::Path,
};

/// 一卷打开的日志：写入位置停在末尾。
pub(in crate::network::board::durable) struct Log {
    file: fs::File,
    /// 还没 sync 的追加字节数（批内合并用）：0 表示盘上已经是最新。
    pending: usize,
    /// 这一卷当前的字节数（文件头 + 已写下的记录）：交接时写进 `Commit.upto_len`。
    len: u64,
}

impl Log {
    /// 建一卷新日志（只写文件头）：快照交接时用，`sync_all` 之后才算数。
    pub(in crate::network::board::durable) fn create(path: &Path, header: Header) -> Result<Self> {
        let bytes = header.encode();
        atomic(path, &bytes)?;
        let file = fs::OpenOptions::new().append(true).open(path)?;
        Ok(Self {
            file,
            pending: 0,
            len: bytes.len() as u64,
        })
    }

    /// 打开一卷已经落好的日志只用于追加：文件头与记录流由载入那一遍（[`Log::open`]）验过。
    pub(in crate::network::board::durable) fn append_to(path: &Path) -> Result<Self> {
        let file = fs::OpenOptions::new().append(true).open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            file,
            pending: 0,
            len,
        })
    }

    /// 打开一卷已有的日志：校验文件头、截断到最后一条完整记录之后，并返回其中的记录。
    ///
    /// 文件头对不上（别的代次、别的快照代数、不是本格式）直接把错误交出去：调用方按
    /// 「这卷日志不可信」处理（放弃它、回落快照）。
    pub(in crate::network::board::durable) fn open(
        path: &Path,
        expect: Expect,
    ) -> Result<(Self, Vec<Record>)> {
        let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let (records, cut) = journal::scan(&bytes, expect)?;
        if let Some(at) = cut {
            file.set_len(at as u64)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::End(0))?;
        let len = file.metadata()?.len();
        Ok((
            Self {
                file,
                pending: 0,
                len,
            },
            records,
        ))
    }

    /// 这一卷当前的字节数。
    pub(in crate::network::board::durable) fn len(&self) -> u64 {
        self.len
    }

    /// 追加一条记录（不 sync）：一条消息一次 `write_all`，字节数就是那条记录的定长。
    pub(in crate::network::board::durable) fn append(&mut self, record: &Record) -> Result<()> {
        self.append_frame(&journal::append(record))
    }

    /// 追加一段已经编好的记录字节（交接拷尾巴时用，不再编一遍）。
    pub(in crate::network::board::durable) fn append_frame(&mut self, bytes: &[u8]) -> Result<()> {
        self.file.write_all(bytes)?;
        self.pending += bytes.len();
        self.len += bytes.len() as u64;
        #[cfg(test)]
        super::super::stats::appended(bytes.len());
        Ok(())
    }

    /// 把攒下的追加落到盘上；没有待落的部分就什么都不做（返回是否落过）。
    pub(in crate::network::board::durable) fn sync(&mut self) -> Result<bool> {
        if self.pending == 0 {
            return Ok(false);
        }
        self.file.sync_data()?;
        self.pending = 0;
        #[cfg(test)]
        super::super::stats::synced();
        Ok(true)
    }
}

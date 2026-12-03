//! 发送端：基于路径的两遍扫描（设计 §4.1），每片之前处理取消与成员变更（§4.3、§4.4）。
//!
//! 清单遍先算 manifest 与 root，发送遍按 index 重读该片；两遍各用一块 4 MiB 缓冲，
//! 峰值内存与文件大小无关。整份读进内存的旧路径（Attachment、FILE_LIMIT）一字不动。
use super::file::{self, Header, CHUNK_SIZE, DIGEST_LEN, MAX_TOTAL, XFER_LEN};
use super::*;
use crate::network::board::terminal::{Notice, TransferState};
use crate::network::board::BoardInput as Input;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use tokio::sync::mpsc;

pub(super) struct Outgoing {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub chunk_size: u32,
    pub xfer: [u8; XFER_LEN],
    pub root: [u8; DIGEST_LEN],
    pub manifest: Vec<[u8; DIGEST_LEN]>,
}

/// 片数：空文件也要一片（设计 §2.2）
fn count_for(size: u64, chunk: u32) -> u32 {
    if size == 0 {
        1
    } else {
        ((size + chunk as u64 - 1) / chunk as u64) as u32
    }
}
/// 第 index 片的明文长度：末片可能不满
fn piece_len(size: u64, chunk: u32, index: u32) -> usize {
    let at = index as u64 * chunk as u64;
    (size - at.min(size)).min(chunk as u64) as usize
}

impl Outgoing {
    /// 清单遍：顺序读一遍算出每片摘要与整文件根哈希，峰值内存 = 一块 4 MiB
    pub(super) fn open(
        path: &Path,
        xfer: [u8; XFER_LEN],
        progress: &mut dyn FnMut(u64),
    ) -> Result<Self> {
        let meta =
            std::fs::metadata(path).map_err(|e| format!("读取 {} 失败：{e}", path.display()))?;
        if !meta.is_file() {
            return Err("只能发送普通文件".into());
        }
        let size = meta.len();
        if size > MAX_TOTAL {
            return Err("文件超过 128 MiB".into());
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("文件名无效")?
            .to_owned();
        if crate::basename::sanitize_download_basename(&name)? != name {
            return Err("文件名不安全".into());
        }
        let chunk_size = CHUNK_SIZE;
        let count = count_for(size, chunk_size);
        let mut file = File::open(path)?;
        let mut buf = vec![0u8; chunk_size as usize];
        let mut manifest = Vec::with_capacity(count as usize);
        let mut root = Sha256::new();
        let mut done = 0u64;
        for index in 0..count {
            let want = piece_len(size, chunk_size, index);
            file.read_exact(&mut buf[..want])?;
            manifest.push(fingerprint(&buf[..want]));
            root.update(&buf[..want]);
            done += want as u64;
            progress(done);
        }
        Ok(Self {
            path: path.to_owned(),
            name,
            size,
            chunk_size,
            xfer,
            root: root.finalize().into(),
            manifest,
        })
    }
    pub(super) fn header(&self) -> Header {
        Header {
            xfer: self.xfer,
            total: self.size,
            chunk_size: self.chunk_size,
            count: self.manifest.len() as u32,
            root: self.root,
            name: self.name.clone(),
            manifest: self.manifest.clone(),
        }
    }
    /// 发送遍：只取这一片，复用调用方的缓冲
    fn read_chunk(&self, index: u32, buf: &mut Vec<u8>) -> Result<()> {
        let want = piece_len(self.size, self.chunk_size, index);
        buf.clear();
        buf.resize(want, 0);
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(index as u64 * self.chunk_size as u64))?;
        file.read_exact(buf)?;
        Ok(())
    }
}

/// 发送侧要用到的房间能力：只给 outgoing 用它需要的三件，避免把 Chat 内部结构摊开
pub(super) trait Transport {
    /// 当前群代数：与传输开始时不等说明中途换过钥，旧片全部解不开（设计 §4.4）
    fn epoch(&self) -> u64;
    /// 投一片：哨兵名 + 帧字节
    async fn post_frame(&mut self, frame: &[u8]) -> Result<()>;
    fn notice(&mut self, notice: Notice);
}

fn report<T: Transport>(
    t: &mut T,
    xfer: [u8; XFER_LEN],
    name: &str,
    done: u64,
    total: u64,
    state: TransferState,
) {
    t.notice(Notice::Transfer {
        xfer_id: xfer,
        name: name.to_owned(),
        done,
        total,
        state,
    });
}
fn denied<T: Transport>(
    t: &mut T,
    xfer: [u8; XFER_LEN],
    name: &str,
    done: u64,
    total: u64,
    reason: String,
) {
    report(t, xfer, name, done, total, TransferState::Denied(reason));
}
/// 发送期间不能等的用户动作进本地待办，沿用 8 条上限（设计 §4.3）
fn stash<T: Transport>(t: &mut T, deferred: &mut VecDeque<Input>, action: Input) {
    if deferred.len() >= 8 {
        t.notice(Notice::Problem("待处理操作已满，请稍后再试。".into()));
    } else {
        deferred.push_back(action);
    }
}

/// 一次完整传输。所有失败都变成 Transfer/Problem 播报，不把错误抛给主循环：
/// 半截文件已经在中继上，会话本身不该因此结束。
pub(super) async fn send<T: Transport>(
    t: &mut T,
    path: &Path,
    xfer: [u8; XFER_LEN],
    rx: &mut mpsc::Receiver<Input>,
    deferred: &mut VecDeque<Input>,
) {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    let total = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let epoch = t.epoch();
    report(t, xfer, &name, 0, total, TransferState::Queued);
    let plan = match Outgoing::open(path, xfer, &mut |done| {
        report(t, xfer, &name, done, total, TransferState::Hashing)
    }) {
        Ok(plan) => plan,
        Err(e) => {
            denied(t, xfer, &name, 0, total, e.to_string());
            return;
        }
    };
    if t.epoch() != epoch {
        denied(
            t,
            xfer,
            &name,
            0,
            total,
            "群成员已变更，传输已中止，请重新发送".into(),
        );
        return;
    }
    let header = plan.header();
    let built = match file::build_header(&header) {
        Ok(built) => built,
        Err(e) => {
            denied(t, xfer, &name, 0, total, e.to_string());
            return;
        }
    };
    if let Err(e) = t.post_frame(&built).await {
        denied(t, xfer, &name, 0, total, e.to_string());
        return;
    }
    let mut buf = Vec::new();
    let mut done = 0u64;
    for index in 0..header.count {
        // 每片之前先看有没有取消：发送是一条 await 链，主循环此刻收不到输入（设计 §4.3）
        while let Ok(action) = rx.try_recv() {
            match action {
                Input::Cancel { xfer_id } if xfer_id == xfer => {
                    report(t, xfer, &name, done, total, TransferState::Cancelled);
                    return;
                }
                // 终端在发送期间只能敲 /cancel：主循环此刻等在 input() 里
                Input::Terminal(line) if line.trim() == "/cancel" => {
                    report(t, xfer, &name, done, total, TransferState::Cancelled);
                    return;
                }
                other => stash(t, deferred, other),
            }
        }
        if t.epoch() != epoch {
            denied(
                t,
                xfer,
                &name,
                done,
                total,
                "群成员已变更，传输已中止，请重新发送".into(),
            );
            return;
        }
        if let Err(e) = plan.read_chunk(index, &mut buf) {
            denied(t, xfer, &name, done, total, e.to_string());
            return;
        }
        let frame = file::build_chunk(&xfer, index, &buf);
        if let Err(e) = t.post_frame(&frame).await {
            denied(t, xfer, &name, done, total, e.to_string());
            return;
        }
        done += buf.len() as u64;
        report(t, xfer, &name, done, total, TransferState::Sending);
    }
    report(t, xfer, &name, total, total, TransferState::Awaiting);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::board::durable::file::{parse_chunk, parse_header};

    struct Fake {
        epoch: u64,
        bump: bool,
        frames: Vec<Vec<u8>>,
        notices: Vec<Notice>,
    }
    impl Fake {
        fn new() -> Self {
            Self {
                epoch: 0,
                bump: false,
                frames: Vec::new(),
                notices: Vec::new(),
            }
        }
        fn states(&self) -> Vec<&TransferState> {
            self.notices
                .iter()
                .filter_map(|n| match n {
                    Notice::Transfer { state, .. } => Some(state),
                    _ => None,
                })
                .collect()
        }
    }
    impl Transport for Fake {
        fn epoch(&self) -> u64 {
            self.epoch
        }
        async fn post_frame(&mut self, frame: &[u8]) -> Result<()> {
            self.frames.push(frame.to_vec());
            if self.bump {
                self.epoch += 1;
            }
            Ok(())
        }
        fn notice(&mut self, notice: Notice) {
            self.notices.push(notice);
        }
    }

    /// 4 MiB + 1000 字节：两片，第二片不满
    fn sample(dir: &Path) -> PathBuf {
        let path = dir.join("样本.bin");
        let data: Vec<u8> = (0..CHUNK_SIZE as usize + 1000)
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&path, &data).unwrap();
        path
    }
    fn empty_rx() -> (mpsc::Sender<Input>, mpsc::Receiver<Input>) {
        mpsc::channel(8)
    }

    #[test]
    fn manifest_matches_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path());
        let plan = Outgoing::open(&path, [1u8; XFER_LEN], &mut |_| {}).unwrap();
        assert_eq!(plan.name, "样本.bin");
        assert_eq!(plan.manifest.len(), 2);
        let mut buf = Vec::new();
        let mut all = Vec::new();
        for index in 0..2u32 {
            plan.read_chunk(index, &mut buf).unwrap();
            assert_eq!(fingerprint(&buf), plan.manifest[index as usize]);
            all.extend_from_slice(&buf);
        }
        assert_eq!(fingerprint(&all), plan.root);
        assert_eq!(all.len() as u64, plan.size);
    }

    #[test]
    fn empty_file_is_one_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("空.bin");
        std::fs::write(&path, b"").unwrap();
        let plan = Outgoing::open(&path, [2u8; XFER_LEN], &mut |_| {}).unwrap();
        assert_eq!(plan.manifest.len(), 1);
        assert_eq!(plan.manifest[0], fingerprint(b""));
    }

    #[test]
    fn oversize_file_is_refused_before_reading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("巨型.bin");
        let f = File::create(&path).unwrap();
        f.set_len(MAX_TOTAL + 1).unwrap();
        drop(f);
        let err = Outgoing::open(&path, [3u8; XFER_LEN], &mut |_| {})
            .err()
            .unwrap();
        assert!(err.to_string().contains("128 MiB"), "{err}");
    }

    #[test]
    fn unsafe_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("..nyb-file");
        std::fs::write(&path, b"x").unwrap();
        assert!(Outgoing::open(&path, [4u8; XFER_LEN], &mut |_| {}).is_err());
    }

    #[tokio::test]
    async fn send_posts_header_then_every_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path());
        let mut fake = Fake::new();
        let (_tx, mut rx) = empty_rx();
        let mut deferred = VecDeque::new();
        let xfer = [7u8; XFER_LEN];
        send(&mut fake, &path, xfer, &mut rx, &mut deferred).await;
        assert_eq!(fake.frames.len(), 3, "1 header + 2 片");
        assert!(deferred.is_empty());
        let header = parse_header(&fake.frames[0], Some(xfer)).unwrap();
        let mut all = Vec::new();
        for (index, frame) in fake.frames[1..].iter().enumerate() {
            let view = parse_chunk(frame).unwrap();
            assert_eq!(view.index, index as u32);
            assert_eq!(fingerprint(view.data), header.manifest[index]);
            all.extend_from_slice(view.data);
        }
        assert_eq!(fingerprint(&all), header.root);
        assert!(matches!(fake.states()[0], TransferState::Queued));
        assert!(matches!(
            fake.states().last(),
            Some(TransferState::Awaiting)
        ));
        assert_eq!(
            fake.states()
                .iter()
                .filter(|s| matches!(s, TransferState::Sending))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn cancel_stops_before_the_first_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path());
        let mut fake = Fake::new();
        let (tx, mut rx) = empty_rx();
        let xfer = [9u8; XFER_LEN];
        tx.send(Input::Cancel { xfer_id: xfer }).await.unwrap();
        let mut deferred = VecDeque::new();
        send(&mut fake, &path, xfer, &mut rx, &mut deferred).await;
        assert_eq!(fake.frames.len(), 1, "取消之后不该再投片");
        assert!(matches!(
            fake.states().last(),
            Some(TransferState::Cancelled)
        ));
    }

    #[tokio::test]
    async fn rotate_midway_kills_the_transfer() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path());
        let mut fake = Fake::new();
        fake.bump = true;
        let (_tx, mut rx) = empty_rx();
        let mut deferred = VecDeque::new();
        send(&mut fake, &path, [11u8; XFER_LEN], &mut rx, &mut deferred).await;
        assert_eq!(fake.frames.len(), 1, "header 之后发现换了代，必须立刻停");
        match fake.states().last() {
            Some(TransferState::Denied(text)) => assert!(text.contains("群成员已变更"), "{text}"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn other_actions_wait_in_deferred() {
        let dir = tempfile::tempdir().unwrap();
        let path = sample(dir.path());
        let mut fake = Fake::new();
        let (tx, mut rx) = empty_rx();
        tx.send(Input::Say("稍后".into())).await.unwrap();
        let mut deferred = VecDeque::new();
        send(&mut fake, &path, [13u8; XFER_LEN], &mut rx, &mut deferred).await;
        assert!(matches!(deferred.pop_front(), Some(Input::Say(text)) if text == "稍后"));
    }
}

//! 增量落盘日志的字节层：文件头、帧格式、CRC 与截断规则。
//!
//! 依据 `scratch/next/incremental-persist.md` §3.2–§3.5。这里只定文件头、记录布局、CRC 与
//! 截断规则；读写文件、fsync 与压缩交接留给接线的那一步。
//!
//! 客户端与中继共用这一层：记录表由 [`Table`] 给（客户端是 [`Record`]，中继是
//! `server::journal::Record`），文件头、[`frame`] 与 [`walk`] 只有一份。
//!
//! 记录里 `len` 在前、文件头 21 B 是本轮工单定的；设计文档 §3.2 写的是 `kind/len/crc/payload`
//! 与 16 B 头（多一个 flags），字段语义相同、字节序不同——以本文件为准。
//!
//! # 文件布局
//!
//! ```text
//! 文件头  21 B：[magic:4 "NYJ1"][ver:1 = 1][base_seq:u64][epoch:u64]
//! 记录（重复）：[len:u32][kind:1][payload:len B][crc32:u32]
//! ```
//!
//! 整数一律小端。`len` 只数 payload，不含自己、`kind` 与 `crc32`；一条记录的实际长度因此是
//! `len + 9`。`crc32` 覆盖同一条记录里它之前的全部字节（`len` + `kind` + `payload`），算法是
//! IEEE 802.3 的 CRC-32（反射，多项式 `0xEDB8_8320`，初值与终值异或都是 `0xFFFF_FFFF`），
//! 本文件自己实现，不引依赖。
//!
//! `base_seq` 是这卷日志所配快照的代数，`epoch` 是写文件头时的 MLS 代次。加载时两者都必须
//! 与快照一致（见 `scan` 的 `Expect`）：不一致说明这卷日志属于别的代次，整卷不可信，调用方
//! 回落快照（设计文档 §3.3 第 2 条）。
//!
//! # 记录
//!
//! | kind | 名字 | payload 布局（小端） | payload | 整条 |
//! |---|---|---|---|---|
//! | 1 | `Send` | `epoch:u64` + `counter:u32` | 12 | 21 |
//! | 2 | `Recv` | `epoch:u64` + `id:[u8;32]` + `leaf:u16` + `mls_gen:u32` + `counter:u32` + `pq_gen:u16` | 52 | 61 |
//! | 3 | `Commit` | `upto_seq:u32` + `upto_len:u32` | 8 | 17 |
//!
//! - `Send`：发出一条用户内容/控制帧之前写。`epoch` 是这条记录所属的 MLS 代次，`counter` 是
//!   这次发送占用的代内计数——恢复时按「真实发送路径」把它推进到同一位置，避免复用
//!   generation + nonce（§2.3）。
//! - `Recv`：投递成功、真正解出之后写。`id` 是消息的 32 字节指纹（要 64 位十六进制时现场
//!   `hex::encode`）；`leaf`/`mls_gen`/`counter`/`pq_gen` 是接收侧标量，只用于恢复后统计
//!   「单发送者跳过量」，不参与解密。
//! - `Commit`：压缩交接写进新日志的标记（§3.5 第 3 步）。`upto_seq`/`upto_len` 是写下它时
//!   旧卷的位置，只用于事后诊断；恢复只认「这卷日志里有没有 Commit」——没有就说明那次交接
//!   崩在半路，这份快照整份不认（见 `client/layout.rs` 的挑选规则）。
//!
//! # 坏记录一律截断
//!
//! 半条尾记录（崩溃前正在写的那条）、CRC 不符、kind 未知、`len` 越界、`len` 与 kind 的定长
//! 不符：都只截断到**该记录的起点**并把这个偏移返回，之前的记录照常返回。第一条坏记录之后
//! 的字节全部丢弃——那里已经没有可信的记录边界，跳过它继续读只会把后面的字节错认成记录头。
//! 只有文件头坏了才返回错误：那时候整卷日志都不可用，调用方回落快照。
//!
//! 记录里的 `epoch` 不与文件头的 `epoch` 交叉校验：两者语义不同（一个属于那条消息，一个是
//! 写头时的代次），重放阶段的一致性检查在接线的那一步做（§3.3 第 6 条）。

/// 文件头的魔数。与线协议帧（`NYB3`/`NYB4`）不在一个域里，误读一眼能看出来。
pub const MAGIC: [u8; 4] = *b"NYJ1";
/// 当前格式版本。字节布局一变就加一；读到别的版本按「整卷不可用」处理。
pub const VERSION: u8 = 1;
/// 文件头长度（字节）。
pub const HEADER_LEN: usize = 21;
/// 一条记录除 payload 外的开销：`len` 4 + `kind` 1 + `crc32` 4。
pub const RECORD_OVERHEAD: usize = 9;
/// `len` 的硬上限。三种记录都是定长，超过它的 `len` 只可能是坏字节；先卡住它，免得拿着一个
/// 写坏的 `len` 去等一段永远到不了的 payload。
pub const MAX_PAYLOAD: usize = 64;

const KIND_SEND: u8 = 1;
const KIND_RECV: u8 = 2;
const KIND_COMMIT: u8 = 3;

const SEND_LEN: usize = 12;
const RECV_LEN: usize = 52;
const COMMIT_LEN: usize = 8;

/// 调用方从快照里拿到的期望值：`base_seq` 是快照代数，`epoch` 是快照的 MLS 代次。
///
/// 用结构体而不是两个 `u64` 参数，是因为两个值类型相同，写反了编译器看不出来。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expect {
    pub base_seq: u64,
    pub epoch: u64,
}

/// 日志文件头。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub base_seq: u64,
    pub epoch: u64,
}

impl Header {
    /// 编码成 21 字节。
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..4].copy_from_slice(&MAGIC);
        out[4] = VERSION;
        out[5..13].copy_from_slice(&self.base_seq.to_le_bytes());
        out[13..21].copy_from_slice(&self.epoch.to_le_bytes());
        out
    }

    /// 解出文件头。只校验长度、魔数、版本；`base_seq`/`epoch` 是否合用由 `scan` 比。
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::Short(bytes.len()));
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[..4]);
        if magic != MAGIC {
            return Err(Error::Magic(magic));
        }
        if bytes[4] != VERSION {
            return Err(Error::Version(bytes[4]));
        }
        Ok(Self {
            base_seq: u64_at(bytes, 5),
            epoch: u64_at(bytes, 13),
        })
    }
}

/// 一条日志记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// kind 1：发出前写下这次发送占用的代内计数。
    Send { epoch: u64, counter: u32 },
    /// kind 2：投递成功、解出之后写下的接收标记。
    Recv {
        epoch: u64,
        id: [u8; 32],
        leaf: u16,
        mls_gen: u32,
        counter: u32,
        pq_gen: u16,
    },
    /// kind 3：压缩交接的接续标记。
    Commit { upto_seq: u32, upto_len: u32 },
}

impl Record {
    fn kind(&self) -> u8 {
        match self {
            Record::Send { .. } => KIND_SEND,
            Record::Recv { .. } => KIND_RECV,
            Record::Commit { .. } => KIND_COMMIT,
        }
    }

    fn payload(&self) -> Vec<u8> {
        match self {
            Record::Send { epoch, counter } => {
                let mut out = Vec::with_capacity(SEND_LEN);
                out.extend_from_slice(&epoch.to_le_bytes());
                out.extend_from_slice(&counter.to_le_bytes());
                out
            }
            Record::Recv {
                epoch,
                id,
                leaf,
                mls_gen,
                counter,
                pq_gen,
            } => {
                let mut out = Vec::with_capacity(RECV_LEN);
                out.extend_from_slice(&epoch.to_le_bytes());
                out.extend_from_slice(id);
                out.extend_from_slice(&leaf.to_le_bytes());
                out.extend_from_slice(&mls_gen.to_le_bytes());
                out.extend_from_slice(&counter.to_le_bytes());
                out.extend_from_slice(&pq_gen.to_le_bytes());
                out
            }
            Record::Commit { upto_seq, upto_len } => {
                let mut out = Vec::with_capacity(COMMIT_LEN);
                out.extend_from_slice(&upto_seq.to_le_bytes());
                out.extend_from_slice(&upto_len.to_le_bytes());
                out
            }
        }
    }

    /// `kind` 与 payload 长度都定死，对不上就是坏记录。调用方先按 `payload_len` 挡一道，
    /// 这里再挡一道，好让这个函数单独拿出来也不会越界。
    fn from_bytes(kind: u8, payload: &[u8]) -> Option<Self> {
        match (kind, payload.len()) {
            (KIND_SEND, SEND_LEN) => Some(Record::Send {
                epoch: u64_at(payload, 0),
                counter: u32_at(payload, 8),
            }),
            (KIND_RECV, RECV_LEN) => {
                let mut id = [0u8; 32];
                id.copy_from_slice(&payload[8..40]);
                Some(Record::Recv {
                    epoch: u64_at(payload, 0),
                    id,
                    leaf: u16_at(payload, 40),
                    mls_gen: u32_at(payload, 42),
                    counter: u32_at(payload, 46),
                    pq_gen: u16_at(payload, 50),
                })
            }
            (KIND_COMMIT, COMMIT_LEN) => Some(Record::Commit {
                upto_seq: u32_at(payload, 0),
                upto_len: u32_at(payload, 4),
            }),
            _ => None,
        }
    }
}

/// 文件头坏了（整卷日志不可用）才会走到这里；记录级的坏字节只会截断，不算错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// 连 21 字节的头都不够。
    Short(usize),
    /// 魔数不是 `NYJ1`：这根本不是本格式的文件。
    Magic([u8; 4]),
    /// 版本不是本程序认的那个（含更高版本：只读不冒充能读）。
    Version(u8),
    /// 头的 `base_seq` 与调用方期望（快照代数）不符。
    BaseSeq { found: u64, want: u64 },
    /// 头的 `epoch` 与调用方期望（快照的 MLS 代次）不符。
    Epoch { found: u64, want: u64 },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Short(n) => write!(f, "日志头不满 {HEADER_LEN} 字节（只有 {n} 字节）"),
            Error::Magic(m) => write!(f, "日志头魔数不是 NYJ1：{m:02x?}"),
            Error::Version(v) => write!(f, "日志版本 {v} 不是本程序认的 {VERSION}"),
            Error::BaseSeq { found, want } => {
                write!(f, "日志的 base_seq {found} 不是快照的 {want}")
            }
            Error::Epoch { found, want } => {
                write!(f, "日志的 epoch {found} 不是快照的 {want}")
            }
        }
    }
}

impl std::error::Error for Error {}

/// 把一条记录编码成字节：`[len:u32][kind:1][payload][crc32:u32]`。
///
/// 返回的就是该追加到日志末尾的那一段（`Send` 21 B、`Recv` 61 B、`Commit` 17 B）。
pub fn append(record: &Record) -> Vec<u8> {
    frame(record.kind(), &record.payload())
}

/// 按通用帧格式编一条记录：`[len:u32][kind:1][payload][crc32:u32]`。
///
/// 客户端与中继的记录表不同，帧格式只有这一份：`len` 只数 payload，`crc32` 覆盖它之前的
/// `len` + `kind` + payload。
pub(super) fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + RECORD_OVERHEAD);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.push(kind);
    out.extend_from_slice(payload);
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// 一张记录表：`kind` 的定长 payload 长度与解码。
///
/// 两种记录表（客户端 [`Record`]、中继 `server::journal::Record`）都用定长 payload：长度对不上
/// 就是坏记录，一律按 [`walk`] 的规则截断。
pub(super) trait Table: Sized {
    /// `kind` 的定长 payload 长度；未知 kind 返回 `None`（调用方据此截断）。
    fn len(kind: u8) -> Option<usize>;
    /// 解一条结构上合法的记录：`walk` 已经按 [`Table::len`] 校验过长度。
    fn decode(kind: u8, payload: &[u8]) -> Option<Self>;
}

/// 扫一整卷日志（文件头 + 记录流），返回记录与截断位置。
///
/// - 整卷读完：`truncate_at` 是 `None`。
/// - 撞上第一条坏记录（半条尾记录、CRC 不符、kind 未知、`len` 越界、`len` 与 kind 的定长
///   不符）：返回它之前的全部记录，`truncate_at = Some(该记录的起始偏移)`；调用方把文件截到
///   这个偏移再继续追加（§3.3 第 3 条）。
/// - 文件头不对（长度不够、魔数/版本不符、`base_seq`/`epoch` 与 `expect` 不符）：返回错误，
///   调用方回落到快照，这卷日志一条都不用信。
pub fn scan(bytes: &[u8], expect: Expect) -> Result<(Vec<Record>, Option<usize>), Error> {
    walk::<Record>(bytes, expect, MAX_PAYLOAD)
}

impl Table for Record {
    fn len(kind: u8) -> Option<usize> {
        payload_len(kind)
    }

    fn decode(kind: u8, payload: &[u8]) -> Option<Self> {
        Record::from_bytes(kind, payload)
    }
}

/// 扫一整卷日志（文件头 + 记录流），记录表由调用方给；语义同 [`scan`]。
///
/// `max` 是这条日志允许的最大 payload 长度（客户端 64、中继 74）：`len` 超过它的记录按坏记录
/// 截断，不拿着一个写坏的 `len` 去等一段永远到不了的 payload。
pub(super) fn walk<T: Table>(
    bytes: &[u8],
    expect: Expect,
    max: usize,
) -> Result<(Vec<T>, Option<usize>), Error> {
    let header = Header::decode(bytes)?;
    if header.base_seq != expect.base_seq {
        return Err(Error::BaseSeq {
            found: header.base_seq,
            want: expect.base_seq,
        });
    }
    if header.epoch != expect.epoch {
        return Err(Error::Epoch {
            found: header.epoch,
            want: expect.epoch,
        });
    }
    let mut records = Vec::new();
    let mut at = HEADER_LEN;
    while at < bytes.len() {
        match read_record::<T>(bytes, at, max) {
            Some((record, len)) => {
                records.push(record);
                at += len;
            }
            None => return Ok((records, Some(at))),
        }
    }
    Ok((records, None))
}

/// 读 `at` 处的一条记录。`None` 表示这里的字节不成一条可信的记录（调用方截断到 `at`）。
fn read_record<T: Table>(bytes: &[u8], at: usize, max: usize) -> Option<(T, usize)> {
    if bytes.len() - at < RECORD_OVERHEAD {
        return None;
    }
    let len = u32_at(bytes, at) as usize;
    if len > max {
        return None;
    }
    let kind = bytes[at + 4];
    if T::len(kind) != Some(len) {
        return None;
    }
    let body = at + 5 + len;
    if body + 4 > bytes.len() {
        return None;
    }
    if crc32(&bytes[at..body]) != u32_at(bytes, body) {
        return None;
    }
    T::decode(kind, &bytes[at + 5..body]).map(|record| (record, len + RECORD_OVERHEAD))
}

/// 各 kind 的定长 payload；未知 kind 返回 `None`。
fn payload_len(kind: u8) -> Option<usize> {
    match kind {
        KIND_SEND => Some(SEND_LEN),
        KIND_RECV => Some(RECV_LEN),
        KIND_COMMIT => Some(COMMIT_LEN),
        _ => None,
    }
}

/// IEEE 802.3 的 CRC-32（反射，多项式 `0xEDB8_8320`），按位算，不查表：单条记录最多 69 字节。
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    let mut out = [0u8; 2];
    out.copy_from_slice(&bytes[at..at + 2]);
    u16::from_le_bytes(out)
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

#[cfg(test)]
mod tests {
    use super::*;

    const SEQ: u64 = 7;
    const EPOCH: u64 = 3;

    /// 快照那边的期望值：代数 7、第 3 代。
    fn snapshot() -> Expect {
        Expect {
            base_seq: SEQ,
            epoch: EPOCH,
        }
    }

    /// 一卷只有文件头的空日志。
    fn head() -> Vec<u8> {
        Header {
            base_seq: SEQ,
            epoch: EPOCH,
        }
        .encode()
        .to_vec()
    }

    fn send(counter: u32) -> Record {
        Record::Send {
            epoch: EPOCH,
            counter,
        }
    }

    fn recv() -> Record {
        Record::Recv {
            epoch: EPOCH,
            id: [0x5a; 32],
            leaf: 2,
            mls_gen: 9,
            counter: 41,
            pq_gen: 3,
        }
    }

    fn commit() -> Record {
        Record::Commit {
            upto_seq: 8,
            upto_len: 1024,
        }
    }

    /// 按「假 kind + 假 payload」造一条结构上合法（长度、CRC 都对）的记录。
    fn raw(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.push(kind);
        out.extend_from_slice(payload);
        let crc = crc32(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// 一条 `Send` 之后接一条坏记录，坏记录总是从 21 + 21 处开始。
    fn after_one_send() -> usize {
        HEADER_LEN + 21
    }

    /// CRC-32 的标准自检向量：`123456789` 得 `0xCBF4_3926`，空串得 0。
    #[test]
    fn crc32_matches_the_ieee_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926, "IEEE 标准向量");
        assert_eq!(crc32(b""), 0, "空输入");
    }

    /// 编码出来的整条字节数就是模块注释那张表的「整条」列。
    #[test]
    fn a_record_costs_exactly_what_the_layout_table_says() {
        assert_eq!(append(&send(1)).len(), 21, "Send：12 B payload + 9 B 开销");
        assert_eq!(append(&recv()).len(), 61, "Recv：52 B payload + 9 B 开销");
        assert_eq!(
            append(&commit()).len(),
            17,
            "Commit：8 B payload + 9 B 开销"
        );
    }

    /// 正常往返：三种记录按序写进一卷日志，扫出来还是原来那几条。
    #[test]
    fn a_journal_round_trips_all_three_kinds() {
        let records = vec![send(1), recv(), commit(), send(u32::MAX)];
        let mut file = head();
        for record in &records {
            file.extend_from_slice(&append(record));
        }
        let (got, cut) = scan(&file, snapshot()).expect("头和期望对得上");
        assert_eq!(got, records, "按序原样回来");
        assert_eq!(cut, None, "没有坏记录就没有截断点");
        assert_eq!(file.len(), HEADER_LEN + 21 + 61 + 17 + 21, "整卷字节数");
    }

    /// 半条尾记录（崩溃前正在写的那条）：截断到它的起点，前一条照常返回。
    #[test]
    fn a_half_written_tail_record_is_cut_at_its_start() {
        let mut file = head();
        file.extend_from_slice(&append(&send(1)));
        let tail = append(&recv());
        file.extend_from_slice(&tail[..tail.len() - 6]);
        let (got, cut) = scan(&file, snapshot()).expect("头没问题");
        assert_eq!(got, vec![send(1)], "只留下完整的那条");
        assert_eq!(cut, Some(after_one_send()), "截断到半条记录的起点");
    }

    /// 尾巴只剩几个字节（连 len+kind+crc 都放不下）：同样截断到它的起点。
    #[test]
    fn a_tail_too_short_for_a_record_header_is_cut_at_its_start() {
        let mut file = head();
        file.extend_from_slice(&append(&send(1)));
        file.extend_from_slice(&[0xAB; 5]);
        let (got, cut) = scan(&file, snapshot()).expect("头没问题");
        assert_eq!(got, vec![send(1)]);
        assert_eq!(cut, Some(after_one_send()));
    }

    /// CRC 不符：payload 翻一个字节，截断到这条的起点；它后面那条完整的也不再收。
    #[test]
    fn a_record_with_a_bad_crc_is_cut_at_its_start() {
        let mut file = head();
        file.extend_from_slice(&append(&send(1)));
        let mut bad = append(&recv());
        bad[5] ^= 0x01;
        file.extend_from_slice(&bad);
        file.extend_from_slice(&append(&commit()));
        let (got, cut) = scan(&file, snapshot()).expect("头没问题");
        assert_eq!(got, vec![send(1)], "坏记录之后不再往下读");
        assert_eq!(cut, Some(after_one_send()), "截断到 CRC 坏的那条起点");
    }

    /// kind 未知：结构完整、CRC 也对，但 kind 不是 1/2/3——截断到它的起点。
    #[test]
    fn an_unknown_kind_is_cut_at_its_start() {
        let mut file = head();
        file.extend_from_slice(&append(&send(1)));
        file.extend_from_slice(&raw(9, &[0u8; SEND_LEN]));
        let (got, cut) = scan(&file, snapshot()).expect("头没问题");
        assert_eq!(got, vec![send(1)]);
        assert_eq!(cut, Some(after_one_send()));
    }

    /// len 越界：len 字段被写坏成 `0xFFFF_FFFF`，不拿它去等一段永远到不了的 payload。
    #[test]
    fn a_length_out_of_range_is_cut_at_its_start() {
        let mut file = head();
        file.extend_from_slice(&append(&send(1)));
        file.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        file.extend_from_slice(&[KIND_SEND; 11]);
        let (got, cut) = scan(&file, snapshot()).expect("头没问题");
        assert_eq!(got, vec![send(1)]);
        assert_eq!(cut, Some(after_one_send()), "len 坏的那整条丢掉");
    }

    /// len 与 kind 的定长不符（`Send` 只该有 12 B）：同样是坏记录，截断到起点。
    #[test]
    fn a_length_that_does_not_match_its_kind_is_cut_at_its_start() {
        let mut file = head();
        file.extend_from_slice(&append(&send(1)));
        file.extend_from_slice(&raw(KIND_SEND, &[0u8; COMMIT_LEN]));
        let (got, cut) = scan(&file, snapshot()).expect("头没问题");
        assert_eq!(got, vec![send(1)]);
        assert_eq!(cut, Some(after_one_send()));
    }

    /// 头里的 base_seq 与调用方期望（快照代数）不符：整卷日志作废，返回错误。
    #[test]
    fn a_base_seq_that_is_not_the_snapshots_is_an_error() {
        let file = Header {
            base_seq: SEQ + 1,
            epoch: EPOCH,
        }
        .encode();
        let err = scan(&file, snapshot()).expect_err("base_seq 不符必须报错");
        assert_eq!(
            err,
            Error::BaseSeq {
                found: SEQ + 1,
                want: SEQ
            }
        );
    }

    /// 头里的 epoch 与调用方期望（快照的 MLS 代次）不符：同样整卷作废。
    #[test]
    fn an_epoch_that_is_not_the_snapshots_is_an_error() {
        let file = Header {
            base_seq: SEQ,
            epoch: EPOCH + 1,
        }
        .encode();
        let err = scan(&file, snapshot()).expect_err("epoch 不符必须报错");
        assert_eq!(
            err,
            Error::Epoch {
                found: EPOCH + 1,
                want: EPOCH
            }
        );
    }

    /// 文件头坏了：长度不够、魔数不对、版本不对，三种都返回错误（调用方回落快照）。
    #[test]
    fn a_header_that_is_not_ours_is_an_error() {
        assert_eq!(Header::decode(&[]), Err(Error::Short(0)));
        assert_eq!(
            scan(&head()[..HEADER_LEN - 1], snapshot()).expect_err("头不满 21 字节"),
            Error::Short(HEADER_LEN - 1)
        );
        let mut magic = head();
        magic[..4].copy_from_slice(b"NYJ9");
        assert_eq!(
            scan(&magic, snapshot()).expect_err("魔数不对"),
            Error::Magic(*b"NYJ9")
        );
        let mut version = head();
        version[4] = VERSION + 1;
        assert_eq!(
            scan(&version, snapshot()).expect_err("版本不对"),
            Error::Version(VERSION + 1)
        );
    }

    /// 只有头的日志（刚起的卷）：扫出 0 条，没有截断点。
    #[test]
    fn a_header_only_journal_scans_to_nothing() {
        let (got, cut) = scan(&head(), snapshot()).expect("头没问题");
        assert!(got.is_empty());
        assert_eq!(cut, None);
    }
}

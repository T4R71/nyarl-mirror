//! 大文件分块帧（内层 `NYF1`）：纯字节编解码与校验，不碰网络与磁盘（设计 §2.2、§3.2）。
//!
//! 每片一条普通 file 槽消息，哨兵名 [`SENTINEL`] 放在既有 `[name_len:1][name][data]` 的
//! `name` 位置，线上 `NYB3` 字节一个不改。
use super::*;

/// 内层帧标识：外层仍是 `NYB3`，这一层只用于区分 header 与片
pub(super) const FRAME_MAGIC: &[u8; 4] = b"NYF1";
pub(super) const KIND_HEADER: u8 = 1;
pub(super) const KIND_CHUNK: u8 = 2;
pub(super) const VERSION: u8 = 1;
/// 片大小固定 4 MiB：128 MiB = 32 片 + 1 header = 33 帧
pub(super) const CHUNK_SIZE: u32 = 4 * 1024 * 1024;
pub(super) const MAX_TOTAL: u64 = super::super::limits::CHUNKED;
pub(super) const MAX_CHUNKS: u32 = 1024;
pub(super) const MIN_CHUNK: u32 = 128 * 1024;
pub(super) const XFER_LEN: usize = 16;
pub(super) const DIGEST_LEN: usize = 32;
const MAX_NAME: usize = 255;
/// 哨兵名：老客户端在 `sanitize_download_basename` 处拒收，既不崩也不存盘（设计 §6.1）
pub(super) const SENTINEL: &str = "..nyb-file";
/// 接收目录里的内部文件名：真实文件名与它重名，拼装件会把 header 覆盖掉
pub(super) const HEADER_NAME: &str = "header";
/// 接收目录里的内部文件名：真实文件名与它重名，拼装件会把完成标记覆盖掉
pub(super) const DONE_NAME: &str = "done";
/// header 定长部分：magic(4) kind(1) version(1) xfer(16) total(8) chunk(4) count(4) root(32)
const HEADER_FIXED: usize = 70;
/// chunk 定长部分：magic(4) kind(1) xfer(16) index(4) len(4)
const CHUNK_FIXED: usize = 29;
/// 单文件帧数必须小于 MLS 每发送者乱序容忍 64（设计 §0 修正 2 的硬约束）
const FRAMES_PER_FILE: u32 = 33;

const _: () = assert!(HEADER_FIXED == 70);
const _: () = assert!(CHUNK_FIXED == 29);
const _: () = assert!(SENTINEL.len() == 10);
const _: () = assert!(FRAMES_PER_FILE == 32 + 1);
const _: () = assert!(FRAMES_PER_FILE < 64);
const _: () = assert!((MAX_TOTAL + CHUNK_SIZE as u64 - 1) / CHUNK_SIZE as u64 == 32);

/// header 帧解出的内容
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Header {
    pub xfer: [u8; XFER_LEN],
    pub total: u64,
    pub chunk_size: u32,
    pub count: u32,
    pub root: [u8; DIGEST_LEN],
    pub name: String,
    pub manifest: Vec<[u8; DIGEST_LEN]>,
}

impl Header {
    /// 本 header 编码后的字节数
    pub fn frame_len(&self) -> usize {
        HEADER_FIXED + 1 + self.name.len() + 2 + self.manifest.len() * DIGEST_LEN
    }
    /// 第 `index` 片在文件里的偏移
    pub fn offset(&self, index: u32) -> u64 {
        index as u64 * self.chunk_size as u64
    }
    /// 第 `index` 片的明文长度（末片可能不足一片）
    pub fn len_of(&self, index: u32) -> usize {
        let at = self.offset(index);
        (self.total - at.min(self.total)).min(self.chunk_size as u64) as usize
    }
}

/// 一片解出的内容；`data` 借用原帧，不复制
pub(super) struct ChunkView<'a> {
    pub xfer: [u8; XFER_LEN],
    pub index: u32,
    pub data: &'a [u8],
}

/// 新传输标识（16 字节随机）
pub(super) fn new_xfer() -> [u8; XFER_LEN] {
    rand::random()
}

/// 按文件大小算应有的片数；`total == 0` 也要一片
fn count_for(total: u64, chunk: u32) -> u32 {
    ((total + chunk as u64 - 1) / chunk as u64) as u32
}

/// 语义校验：§3.2 的第 2–4、6 项（结构性的第 1、5、7 项在 [`parse_header`] 里）
fn validate(h: &Header) -> Result<()> {
    if h.total > MAX_TOTAL {
        return Err("文件超过 128 MiB".into());
    }
    if h.count == 0 || h.count > MAX_CHUNKS {
        return Err("分片数超出范围".into());
    }
    if h.chunk_size < MIN_CHUNK || h.chunk_size > CHUNK_SIZE {
        return Err("分片大小超出范围".into());
    }
    let want = if h.total == 0 {
        1
    } else {
        count_for(h.total, h.chunk_size)
    };
    if h.count != want {
        return Err("分片数与文件大小不符".into());
    }
    if h.manifest.len() != h.count as usize {
        return Err("清单长度与分片数不符".into());
    }
    if h.name.is_empty() || h.name.len() > MAX_NAME {
        return Err("文件名长度无效".into());
    }
    if crate::basename::sanitize_download_basename(&h.name)? != h.name {
        return Err("文件名不安全".into());
    }
    // 接收目录里 header、done、NNNNN.chunk 都是内部文件：同名拼装件会被 `done` 覆盖成字节数，
    // 或在随后删片的循环里被当成第 N 片删掉，Ready 指向的文件因此损坏或消失（设计 §6.1）
    if is_internal_name(&h.name) {
        return Err("文件名与内部文件重名".into());
    }
    Ok(())
}

/// 是否与接收目录里的内部文件重名：`header`、`done`、`NNNNN.chunk`，大小写不敏感
fn is_internal_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == HEADER_NAME || lower == DONE_NAME {
        return true;
    }
    let bytes = lower.as_bytes();
    // 5 位十进制 + ".chunk"，与 `incoming::chunk_name` 同形
    bytes.len() == 11 && bytes[..5].iter().all(|b| b.is_ascii_digit()) && &bytes[5..] == b".chunk"
}

/// 编 header 帧：`NYF1 kind=1 version xfer total chunk count root name_len name manifest_len manifest`
pub(super) fn build_header(h: &Header) -> Result<Vec<u8>> {
    validate(h)?;
    let mlen = (h.manifest.len() * DIGEST_LEN) as u16;
    let mut b = Vec::with_capacity(h.frame_len());
    b.extend_from_slice(FRAME_MAGIC);
    b.push(KIND_HEADER);
    b.push(VERSION);
    b.extend_from_slice(&h.xfer);
    b.extend_from_slice(&h.total.to_le_bytes());
    b.extend_from_slice(&h.chunk_size.to_le_bytes());
    b.extend_from_slice(&h.count.to_le_bytes());
    b.extend_from_slice(&h.root);
    b.push(h.name.len() as u8);
    b.extend_from_slice(h.name.as_bytes());
    b.extend_from_slice(&mlen.to_le_bytes());
    for digest in &h.manifest {
        b.extend_from_slice(digest);
    }
    Ok(b)
}

/// 解 header 帧。`expect` 给定时要求帧里的 `xfer_id` 与之相等（§3.2 第 7 项：防错配）
pub(super) fn parse_header(data: &[u8], expect: Option<[u8; XFER_LEN]>) -> Result<Header> {
    // 恰好 HEADER_FIXED 字节时下面还要读 name_len 这一个字节，用 <= 才不会越界 panic
    if data.len() <= HEADER_FIXED {
        return Err("文件头过短".into());
    }
    if &data[..4] != FRAME_MAGIC {
        return Err("不是大文件帧".into());
    }
    if data[4] != KIND_HEADER {
        return Err("帧类型不符".into());
    }
    if data[5] != VERSION {
        return Err("帧版本不支持".into());
    }
    let mut xfer = [0u8; XFER_LEN];
    xfer.copy_from_slice(&data[6..6 + XFER_LEN]);
    if let Some(want) = expect {
        if xfer != want {
            return Err("传输标识不符".into());
        }
    }
    let total = u64::from_le_bytes(data[22..30].try_into()?);
    let chunk_size = u32::from_le_bytes(data[30..34].try_into()?);
    let count = u32::from_le_bytes(data[34..38].try_into()?);
    let mut root = [0u8; DIGEST_LEN];
    root.copy_from_slice(&data[38..70]);
    if count > MAX_CHUNKS {
        return Err("分片数超出范围".into());
    }
    let name_len = data[HEADER_FIXED] as usize;
    if name_len == 0 {
        return Err("文件名长度无效".into());
    }
    let at = HEADER_FIXED + 1;
    if data.len() < at + name_len + 2 {
        return Err("文件头过短".into());
    }
    let name = std::str::from_utf8(&data[at..at + name_len])?.to_owned();
    let at = at + name_len;
    let manifest_len = u16::from_le_bytes(data[at..at + 2].try_into()?) as usize;
    if manifest_len % DIGEST_LEN != 0 || data.len() != at + 2 + manifest_len {
        return Err("清单长度不符".into());
    }
    if manifest_len != count as usize * DIGEST_LEN {
        return Err("清单长度与分片数不符".into());
    }
    let manifest = data[at + 2..]
        .chunks_exact(DIGEST_LEN)
        .map(|c| {
            let mut digest = [0u8; DIGEST_LEN];
            digest.copy_from_slice(c);
            digest
        })
        .collect();
    let header = Header {
        xfer,
        total,
        chunk_size,
        count,
        root,
        name,
        manifest,
    };
    validate(&header)?;
    Ok(header)
}

/// 编 chunk 帧到复用缓冲：`NYF1 kind=2 xfer index data_len data`
pub(super) fn build_chunk_into(buf: &mut Vec<u8>, xfer: &[u8; XFER_LEN], index: u32, data: &[u8]) {
    buf.clear();
    buf.reserve(CHUNK_FIXED + data.len());
    buf.extend_from_slice(FRAME_MAGIC);
    buf.push(KIND_CHUNK);
    buf.extend_from_slice(xfer);
    buf.extend_from_slice(&index.to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

/// 编 chunk 帧（一次性分配，测试与单发用）
pub(super) fn build_chunk(xfer: &[u8; XFER_LEN], index: u32, data: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    build_chunk_into(&mut buf, xfer, index, data);
    buf
}

/// 解 chunk 帧：只看结构，不查 index 与哈希
pub(super) fn parse_chunk(data: &[u8]) -> Result<ChunkView<'_>> {
    if data.len() < CHUNK_FIXED {
        return Err("分片过短".into());
    }
    if &data[..4] != FRAME_MAGIC {
        return Err("不是大文件帧".into());
    }
    if data[4] != KIND_CHUNK {
        return Err("帧类型不符".into());
    }
    let mut xfer = [0u8; XFER_LEN];
    xfer.copy_from_slice(&data[5..5 + XFER_LEN]);
    let index = u32::from_le_bytes(data[21..25].try_into()?);
    let len = u32::from_le_bytes(data[25..29].try_into()?) as usize;
    let body = &data[CHUNK_FIXED..];
    if len != body.len() {
        return Err("分片长度不符".into());
    }
    Ok(ChunkView {
        xfer,
        index,
        data: body,
    })
}

/// 收片校验（§3.2 第 2–5 项）：标识、范围、长度、哈希
pub(super) fn check_chunk(header: &Header, chunk: &ChunkView<'_>) -> Result<()> {
    if chunk.xfer != header.xfer {
        return Err("传输标识不符".into());
    }
    if chunk.index >= header.count {
        return Err("分片序号越界".into());
    }
    if chunk.data.len() != header.len_of(chunk.index) {
        return Err("分片长度不符".into());
    }
    if fingerprint(chunk.data) != header.manifest[chunk.index as usize] {
        return Err("分片校验失败".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 最小片尺寸 + 5000 字节：两片，末片不满
    fn payload() -> Vec<u8> {
        (0..MIN_CHUNK as usize + 5000)
            .map(|i| (i % 251) as u8)
            .collect()
    }

    fn header() -> Header {
        let data = payload();
        let manifest = data
            .chunks(MIN_CHUNK as usize)
            .map(|c| fingerprint(c))
            .collect();
        Header {
            xfer: [7u8; XFER_LEN],
            total: data.len() as u64,
            chunk_size: MIN_CHUNK,
            count: 2,
            root: fingerprint(&data),
            name: "普通文件.bin".into(),
            manifest,
        }
    }

    #[test]
    fn header_roundtrip() {
        let h = header();
        let bytes = build_header(&h).unwrap();
        assert_eq!(bytes.len(), h.frame_len());
        assert_eq!(parse_header(&bytes, None).unwrap(), h);
        assert_eq!(parse_header(&bytes, Some([7u8; 16])).unwrap(), h);
        assert_eq!(h.offset(1), MIN_CHUNK as u64);
        assert_eq!(h.len_of(0), MIN_CHUNK as usize);
        assert_eq!(h.len_of(1), 5000);
    }

    #[test]
    fn chunk_roundtrip() {
        let bytes = build_chunk(&[9u8; 16], 3, b"abcdef");
        let view = parse_chunk(&bytes).unwrap();
        assert_eq!(view.xfer, [9u8; 16]);
        assert_eq!(view.index, 3);
        assert_eq!(view.data, b"abcdef");
    }

    #[test]
    fn bad_magic_kind_version_rejected() {
        let mut bytes = build_header(&header()).unwrap();
        bytes[0] = b'X';
        assert!(parse_header(&bytes, None).is_err());
        let mut bytes = build_header(&header()).unwrap();
        bytes[4] = KIND_CHUNK;
        assert_eq!(
            parse_header(&bytes, None).unwrap_err().to_string(),
            "帧类型不符"
        );
        let mut bytes = build_header(&header()).unwrap();
        bytes[5] = 2;
        assert_eq!(
            parse_header(&bytes, None).unwrap_err().to_string(),
            "帧版本不支持"
        );
    }

    #[test]
    fn header_rejects_count_size_mismatch() {
        let mut h = header();
        h.total += MIN_CHUNK as u64;
        assert_eq!(
            build_header(&h).unwrap_err().to_string(),
            "分片数与文件大小不符"
        );
        let mut h = header();
        h.manifest.truncate(1);
        assert_eq!(
            build_header(&h).unwrap_err().to_string(),
            "清单长度与分片数不符"
        );
        // 帧里的 count 与清单长度不符：§3.2 第 5 项
        let mut bytes = build_header(&header()).unwrap();
        assert_eq!(&bytes[34..38], &2u32.to_le_bytes());
        bytes[34..38].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            parse_header(&bytes, None).unwrap_err().to_string(),
            "清单长度与分片数不符"
        );
    }

    #[test]
    fn header_rejects_foreign_xfer_and_empty_name() {
        let bytes = build_header(&header()).unwrap();
        assert_eq!(
            parse_header(&bytes, Some([8u8; 16]))
                .unwrap_err()
                .to_string(),
            "传输标识不符"
        );
        let mut h = header();
        h.name.clear();
        assert!(build_header(&h).is_err());
    }

    #[test]
    fn header_rejects_unsafe_name() {
        let mut h = header();
        h.name = SENTINEL.into();
        assert!(build_header(&h).is_err(), "哨兵名不能作为真实文件名");
        h.name = "../逃逸.bin".into();
        assert!(build_header(&h).is_err());
    }

    #[test]
    fn chunk_index_out_of_range_and_length_rejected() {
        let h = header();
        let data = payload();
        let piece = &data[..MIN_CHUNK as usize];
        let frame = build_chunk(&h.xfer, h.count, piece);
        assert_eq!(
            check_chunk(&h, &parse_chunk(&frame).unwrap())
                .unwrap_err()
                .to_string(),
            "分片序号越界"
        );
        let frame = build_chunk(&h.xfer, 0, &data[..8]);
        assert_eq!(
            check_chunk(&h, &parse_chunk(&frame).unwrap())
                .unwrap_err()
                .to_string(),
            "分片长度不符"
        );
        let frame = build_chunk(&[1u8; 16], 0, piece);
        assert_eq!(
            check_chunk(&h, &parse_chunk(&frame).unwrap())
                .unwrap_err()
                .to_string(),
            "传输标识不符"
        );
    }

    #[test]
    fn chunk_hash_mismatch_rejected() {
        let h = header();
        let data = payload();
        let good = build_chunk(&h.xfer, 1, &data[MIN_CHUNK as usize..]);
        assert!(
            check_chunk(&h, &parse_chunk(&good).unwrap()).is_ok(),
            "正确片必须通过"
        );
        let bad = build_chunk(&h.xfer, 1, &vec![0u8; 5000]);
        assert_eq!(
            check_chunk(&h, &parse_chunk(&bad).unwrap())
                .unwrap_err()
                .to_string(),
            "分片校验失败"
        );
        let mut frame = good;
        frame[CHUNK_FIXED] ^= 0xff;
        assert_eq!(
            check_chunk(&h, &parse_chunk(&frame).unwrap())
                .unwrap_err()
                .to_string(),
            "分片校验失败"
        );
    }

    #[test]
    fn header_rejects_internal_names() {
        for name in ["done", "DONE", "header", "00000.chunk", "12345.CHUNK"] {
            let mut h = header();
            h.name = name.into();
            assert_eq!(
                build_header(&h).unwrap_err().to_string(),
                "文件名与内部文件重名",
                "{name} 是内部文件名，必须拒绝"
            );
        }
        // 形近但不是内部文件：片名要 5 位十进制，扩展名一点一后缀都要对
        for name in ["a.chunk", "1234.chunk", "00123.chunk.bak"] {
            let mut h = header();
            h.name = name.into();
            assert!(build_header(&h).is_ok(), "{name} 不是内部文件，应当放行");
        }
    }

    #[test]
    fn header_of_exactly_fixed_len_is_rejected_without_panic() {
        let bytes = vec![0u8; HEADER_FIXED];
        assert_eq!(
            parse_header(&bytes, None).unwrap_err().to_string(),
            "文件头过短"
        );
        // magic、kind、version 全对，只差 name_len 这一个字节
        let mut bytes = vec![0u8; HEADER_FIXED];
        bytes[..4].copy_from_slice(FRAME_MAGIC);
        bytes[4] = KIND_HEADER;
        bytes[5] = VERSION;
        assert_eq!(
            parse_header(&bytes, None).unwrap_err().to_string(),
            "文件头过短"
        );
    }

    #[test]
    fn truncated_frames_rejected() {
        assert!(parse_header(&[0u8; 10], None).is_err());
        assert!(parse_chunk(&[0u8; 10]).is_err());
        let bytes = build_header(&header()).unwrap();
        assert!(parse_header(&bytes[..bytes.len() - 1], None).is_err());
        assert!(parse_chunk(&build_chunk(&[1u8; 16], 0, b"ab")).is_ok());
    }
}

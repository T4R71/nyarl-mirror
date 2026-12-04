//! NYB4 大文件拉取通道的纯协议层：帧编解码、签名域、片密钥、清单与根哈希、卡片。
//!
//! 对应设计稿 `scratch/next/design-pull-channel.md` 的 §1/§2/§6，是 §7.4 的第 1 步：只有纯逻辑，
//! 没有 IO、没有网络、不碰 NYB3 的任何字节；中继配对、种子侧、拉取侧、会话接线在后续步骤做。
//! 符号此刻还没有调用方，整文件放行 dead_code；接完线的那一步应当删掉下面这行。
//! MAGIC 与 relay 子树的可见性放宽到 board 可见，供 board.rs 按 magic 分流；其余不动。
use super::{fingerprint, tagged, valid_id, Result};
use crate::basename::sanitize_download_basename;
use crate::crypto::{kdf, sealed_box};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::time::Duration;

/// 数据面 magic：TLS 之后与 NYB3 同一个分流点识别。
pub(in crate::network::board) const MAGIC: &[u8; 4] = b"NYB4";
/// 所有帧固定的 5 字节头：`[kind:u8][transfer:u32 BE]`。
pub(super) const HEADER: usize = 5;
const NO_CHUNK: u32 = 0;
/// HELLO 整帧上限（HELLO 先于 transfer 分配）。
const MAX_HELLO: usize = 8 * 1024;
/// MANIFEST 整帧上限。
const MAX_MANIFEST: usize = 300 * 1024;
/// ABORT 整帧上限。
const MAX_ABORT: usize = 512;
/// 片明文里除片数据之外的固定长度：`[index:4][offset:8][len:4][sha256:32]`。
const CHUNK_HEAD: usize = 4 + 8 + 4 + 32;
/// DATA 整帧除片数据之外的固定开销：头 5 + 内头 16 + 密封封装 40 + [`CHUNK_HEAD`]。
const DATA_FIXED: usize = HEADER + 16 + 24 + 16 + CHUNK_HEAD;

pub(super) const HELLO: u8 = 0x01;
pub(super) const HELLO_OK: u8 = 0x02;
pub(super) const REJECT: u8 = 0x03;
pub(super) const PAIRED: u8 = 0x04;
pub(super) const PROOF_REQ: u8 = 0x05;
pub(super) const PROOF: u8 = 0x06;
pub(super) const MANIFEST: u8 = 0x07;
pub(super) const DATA: u8 = 0x08;
pub(super) const ACK: u8 = 0x09;
pub(super) const DONE: u8 = 0x0A;
pub(super) const ABORT: u8 = 0x0B;
pub(super) const PING: u8 = 0x0C;
pub(super) const PONG: u8 = 0x0D;

/// 无进展看门狗的死线：连续这么久只有 PING/PONG 就判死。**PING 只探活，不续命**：三处数据面
/// （relay 的 link、seed 的请求循环、puller 的收帧）都用它，而且都只由下文 [`advances`] 的帧
/// 刷新。比单次读超时（30 s）长，比挂起配对的 120 s 短。
pub(super) const PROGRESS_TIMEOUT: Duration = Duration::from_secs(45);

/// 「有进展」的帧：收到它就说明传输真在往前走。PING/PONG 只探活，PAIRED/DONE/ABORT 是控制
/// 信号，都不算。
pub(super) fn advances(kind: u8) -> bool {
    matches!(kind, DATA | MANIFEST | ACK | PROOF)
}

/// 帧白名单：(名字, 整帧上限)。未知码返回 None —— 这是中继拒绝陌生字节的唯一入口。
fn kind_meta(code: u8, chunk: u32) -> Option<(&'static str, usize)> {
    Some(match code {
        HELLO => ("HELLO", MAX_HELLO),
        HELLO_OK => ("HELLO_OK", HEADER + 4),
        REJECT => ("REJECT", HEADER + 1),
        PAIRED => ("PAIRED", HEADER + 1),
        PROOF_REQ => ("PROOF_REQ", HEADER + 32),
        PROOF => ("PROOF", HEADER + 64),
        MANIFEST => ("MANIFEST", MAX_MANIFEST),
        DATA => ("DATA", DATA_FIXED + chunk as usize),
        ACK => ("ACK", HEADER + 4),
        DONE => ("DONE", HEADER + 2),
        ABORT => ("ABORT", MAX_ABORT),
        PING => ("PING", HEADER),
        PONG => ("PONG", HEADER),
        _ => return None,
    })
}
fn kind_name(code: u8) -> Option<&'static str> {
    kind_meta(code, 0).map(|(name, _)| name)
}

/// 解析出的一帧：`payload` 是头之后的原始字节，不含 5 字节头。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Frame {
    pub kind: u8,
    pub transfer: u32,
    pub payload: Vec<u8>,
}

impl Frame {
    pub(super) fn new(kind: u8, transfer: u32, payload: Vec<u8>) -> Self {
        Self {
            kind,
            transfer,
            payload,
        }
    }

    /// 编成线上字节；超上限返回 Err（与 [`parse_frame`] 同一把尺）。
    pub(super) fn encode(&self, chunk: u32) -> Result<Vec<u8>> {
        let code = self.kind;
        let (name, limit) =
            kind_meta(code, chunk).ok_or_else(|| format!("帧类型未知：0x{code:02x}"))?;
        let total = HEADER.saturating_add(self.payload.len());
        if total > limit {
            return Err(format!("{name} 帧超上限：最多 {limit} 字节，实际 {total}").into());
        }
        let mut out = Vec::with_capacity(total);
        out.push(code);
        out.extend_from_slice(&self.transfer.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }
}

/// 解析一整帧：头不足、kind 未知、超上限都返回 Err，不按声明长度预分配。
pub(super) fn parse_frame(raw: &[u8], chunk: u32) -> Result<Frame> {
    let head = raw.get(..HEADER).ok_or("帧头不足 5 字节")?;
    let kind = *head.first().ok_or("帧头不足 5 字节")?;
    let (name, limit) =
        kind_meta(kind, chunk).ok_or_else(|| format!("帧类型未知：0x{kind:02x}"))?;
    if raw.len() > limit {
        return Err(format!("{name} 帧超上限：最多 {limit} 字节，实际 {}", raw.len()).into());
    }
    let transfer = u32::from_be_bytes(head.get(1..HEADER).ok_or("帧头不足 5 字节")?.try_into()?);
    let payload = raw.get(HEADER..).ok_or("帧头不足 5 字节")?;
    Ok(Frame {
        kind,
        transfer,
        payload: payload.to_vec(),
    })
}

/// 帧类型与期望不符即拒。
fn kind_is(frame: &Frame, kind: u8) -> Result<()> {
    if frame.kind == kind {
        return Ok(());
    }
    let (want, got) = (
        kind_name(kind).unwrap_or("未知"),
        kind_name(frame.kind).unwrap_or("未知"),
    );
    Err(format!("帧类型不符：期望 {want}，实际 {got}").into())
}

fn bytes_at<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N]> {
    let end = at.checked_add(N).ok_or("字段位置溢出")?;
    bytes
        .get(at..end)
        .ok_or_else(|| format!("载荷不足：需要 {end} 字节，实际 {}", bytes.len()))?
        .try_into()
        .map_err(|_| "字段长度不符".into())
}
fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(bytes_at(bytes, at)?))
}
fn u64_at(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(bytes_at(bytes, at)?))
}
/// 定长帧的构帧眼：码 + transfer + 载荷。
fn plain(kind: u8, transfer: u32, payload: &[u8]) -> Result<Vec<u8>> {
    Frame::new(kind, transfer, payload.to_vec()).encode(NO_CHUNK)
}

/// HELLO 的角色：1 = 种子，2 = 拉取方。
pub(super) const ROLE_SEED: u8 = 1;
pub(super) const ROLE_PULLER: u8 = 2;
/// HELLO 载荷长度：`[room:32][who:32][role:u8][cid:32][peer:32][sig:64]`。
const HELLO_LEN: usize = 32 + 32 + 1 + 32 + 32 + 64;

/// 准入帧。HELLO 先于 transfer 分配，头里的 transfer 恒填 0 占位，接收方不据此判定任何东西
/// （真值以 HELLO_OK 里的 transfer 为准）。`sig` 是 64 字节原始 ed25519 签名，与
/// `Keys::ed_sign` 的 base64 输出之间要经 `durable::dec` / `durable::enc` 转换。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Hello {
    pub room: [u8; 32],
    pub who: [u8; 32],
    pub role: u8,
    pub cid: [u8; 32],
    pub peer: [u8; 32],
    pub sig: [u8; 64],
}

impl Hello {
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        if self.role != ROLE_SEED && self.role != ROLE_PULLER {
            return Err(format!("HELLO 角色无效：{}", self.role).into());
        }
        let mut payload = Vec::with_capacity(HELLO_LEN);
        let parts: [&[u8]; 6] = [
            &self.room,
            &self.who,
            &[self.role],
            &self.cid,
            &self.peer,
            &self.sig,
        ];
        for part in parts {
            payload.extend_from_slice(part);
        }
        Frame::new(HELLO, 0, payload).encode(NO_CHUNK)
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub(super) fn decode(frame: &Frame) -> Result<Self> {
        kind_is(frame, HELLO)?;
        let payload = frame.payload.as_slice();
        if payload.len() != HELLO_LEN {
            return Err(format!("HELLO 载荷应为 {HELLO_LEN} 字节，实际 {}", payload.len()).into());
        }
        let role = *payload.get(64).ok_or("HELLO 载荷不足")?;
        if role != ROLE_SEED && role != ROLE_PULLER {
            return Err(format!("HELLO 角色无效：{role}").into());
        }
        Ok(Self {
            room: bytes_at(payload, 0)?,
            who: bytes_at(payload, 32)?,
            role,
            cid: bytes_at(payload, 65)?,
            peer: bytes_at(payload, 97)?,
            sig: bytes_at(payload, 129)?,
        })
    }
}

/// HELLO 待签字节：`tagged("nyb4/hello", [relay_challenge, room, who, role, cid, peer])`。
/// 签名侧 `Keys::ed_sign`，校验侧 `cipher::verify_ed(who_hex, 本函数结果, sig_b64)`。
pub(super) fn hello_body(
    relay_challenge: &[u8; 32],
    room: &[u8; 32],
    who: &[u8; 32],
    role: u8,
    cid: &[u8; 32],
    peer: &[u8; 32],
) -> Vec<u8> {
    tagged(
        b"nyb4/hello",
        &[relay_challenge, room, who, &[role], cid, peer],
    )
}

/// PROOF 待签字节：`tagged("nyb4/proof", [challenge, room, cid, seed, puller])`。
/// 种子自己用 `cipher::verify_ed(puller_hex, 本函数结果, sig_b64)` 验拉取方持有私钥。
pub(super) fn proof_body(
    challenge: &[u8; 32],
    room: &[u8; 32],
    cid: &[u8; 32],
    seed: &[u8; 32],
    puller: &[u8; 32],
) -> Vec<u8> {
    tagged(b"nyb4/proof", &[challenge, room, cid, seed, puller])
}

/// HELLO_OK：`[transfer:u32]`，后续所有帧头都用这个 transfer。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) fn hello_ok(transfer: u32) -> Result<Vec<u8>> {
    plain(HELLO_OK, transfer, &transfer.to_be_bytes())
}
pub(super) fn hello_ok_parse(frame: &Frame) -> Result<u32> {
    kind_is(frame, HELLO_OK)?;
    u32_at(&frame.payload, 0)
}
/// REJECT：`[code:u8]`（1=忙 2=无此 cid 3=源已变 4=权限 5=无种子）。
pub(super) fn reject(transfer: u32, code: u8) -> Result<Vec<u8>> {
    plain(REJECT, transfer, &[code])
}
pub(super) fn reject_parse(frame: &Frame) -> Result<u8> {
    kind_is(frame, REJECT)?;
    Ok(*frame.payload.first().ok_or("REJECT 载荷不足")?)
}
/// PAIRED：`[peer_role:u8]`，告诉两侧对面是什么角色。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) fn paired(transfer: u32, role: u8) -> Result<Vec<u8>> {
    plain(PAIRED, transfer, &[role])
}
pub(super) fn paired_parse(frame: &Frame) -> Result<u8> {
    kind_is(frame, PAIRED)?;
    Ok(*frame.payload.first().ok_or("PAIRED 载荷不足")?)
}
/// PROOF_REQ：`[challenge:32]`。
pub(super) fn proof_req(transfer: u32, challenge: &[u8; 32]) -> Result<Vec<u8>> {
    plain(PROOF_REQ, transfer, challenge)
}
pub(super) fn proof_req_parse(frame: &Frame) -> Result<[u8; 32]> {
    kind_is(frame, PROOF_REQ)?;
    bytes_at(&frame.payload, 0)
}
/// PROOF：`[sig:64]`。
pub(super) fn proof(transfer: u32, sig: &[u8; 64]) -> Result<Vec<u8>> {
    plain(PROOF, transfer, sig)
}
pub(super) fn proof_parse(frame: &Frame) -> Result<[u8; 64]> {
    kind_is(frame, PROOF)?;
    bytes_at(&frame.payload, 0)
}
/// ACK：`[next_index:u32]`，拉取方每 32 片回一个。
pub(super) fn ack(transfer: u32, next_index: u32) -> Result<Vec<u8>> {
    plain(ACK, transfer, &next_index.to_be_bytes())
}
pub(super) fn ack_parse(frame: &Frame) -> Result<u32> {
    kind_is(frame, ACK)?;
    u32_at(&frame.payload, 0)
}
/// DONE：`[ok:u8][code:u8]`。
pub(super) fn done(transfer: u32, ok: bool, code: u8) -> Result<Vec<u8>> {
    plain(DONE, transfer, &[u8::from(ok), code])
}
pub(super) fn done_parse(frame: &Frame) -> Result<(bool, u8)> {
    kind_is(frame, DONE)?;
    let payload = frame.payload.as_slice();
    let ok = *payload.first().ok_or("DONE 载荷不足")?;
    if ok > 1 {
        return Err(format!("DONE 的 ok 字段非法：{ok}").into());
    }
    Ok((ok == 1, *payload.get(1).ok_or("DONE 载荷不足")?))
}
/// ABORT：`[code:u8][msg_len:u16][msg]`，`msg` 是给人看的中文短句。
pub(super) fn abort(transfer: u32, code: u8, msg: &str) -> Result<Vec<u8>> {
    let max = MAX_ABORT - HEADER - 3;
    if msg.len() > max {
        return Err(format!("ABORT 文案超过 {max} 字节上限：{}", msg.len()).into());
    }
    let mut payload = Vec::with_capacity(3 + msg.len());
    payload.push(code);
    payload.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    payload.extend_from_slice(msg.as_bytes());
    plain(ABORT, transfer, &payload)
}
pub(super) fn abort_parse(frame: &Frame) -> Result<(u8, String)> {
    kind_is(frame, ABORT)?;
    let payload = frame.payload.as_slice();
    let code = *payload.first().ok_or("ABORT 载荷不足")?;
    let len = u16::from_be_bytes(bytes_at(payload, 1)?) as usize;
    let msg = payload.get(3..).ok_or("ABORT 载荷不足")?;
    if msg.len() != len {
        return Err(format!("ABORT 文案长度不符：声明 {len}，实际 {}", msg.len()).into());
    }
    Ok((code, String::from_utf8(msg.to_vec())?))
}
/// PING / PONG：空载荷。PING 只探活、不续命（三处 PROGRESS 看门狗见 relay/seed/puller 的注释）。
/// 当前没有生产调用方（探活由对端发起），只留给 pipe/tests.rs 造帧，所以按测试用编译。
#[cfg(test)]
pub(super) fn ping(transfer: u32) -> Result<Vec<u8>> {
    plain(PING, transfer, &[])
}
pub(super) fn pong(transfer: u32) -> Result<Vec<u8>> {
    plain(PONG, transfer, &[])
}

pub(super) const CHUNK_64K: u32 = 64 * 1024;
pub(super) const CHUNK_256K: u32 = 256 * 1024;
pub(super) const CHUNK_1M: u32 = 1024 * 1024;
/// 片数上限（清单最长 65536 x 32B = 2 MiB）。按 1 MiB 一档算，卡片能表达的最大体积是
/// 65536 x 1 MiB = 64 GiB —— 中继的单次传输上限（relay.rs 的 `MAX_TRANSFER_BYTES`）就是
/// 这个数，两处必须一起改。
pub(super) const MAX_CHUNKS: u32 = 65536;
const SIZE_SMALL: u64 = 64 * 1024 * 1024;
const SIZE_MEDIUM: u64 = 1024 * 1024 * 1024;

/// 按文件大小分档：<=64 MiB 用 64 KiB，<=1 GiB 用 256 KiB，更大用 1 MiB。
pub(super) fn chunk_for(size: u64) -> u32 {
    if size <= SIZE_SMALL {
        CHUNK_64K
    } else if size <= SIZE_MEDIUM {
        CHUNK_256K
    } else {
        CHUNK_1M
    }
}

/// `chunks = ceil(size / chunk)`。**size = 0 时取 0**：空文件不切片，卡片上写 chunks=0；
/// 清单仍会发一段（段内无哈希），拉取方按同一个定义验收。
pub(super) fn chunk_count(size: u64, chunk: u32) -> Result<u32> {
    if chunk == 0 {
        return Err("分片大小不能为 0".into());
    }
    let count = size.div_ceil(u64::from(chunk));
    if count > u64::from(MAX_CHUNKS) {
        return Err(format!("分片数超过上限 {MAX_CHUNKS}：{count}").into());
    }
    Ok(count as u32)
}
/// 卡片的 size/chunk/chunks 三者必须与分档规则自洽。
pub(super) fn check_grading(size: u64, chunk: u32, chunks: u32) -> Result<()> {
    let want = chunk_for(size);
    if chunk != want {
        return Err(format!("分片大小与分档不符：size={size} 应为 {want}，实际 {chunk}").into());
    }
    let count = chunk_count(size, chunk)?;
    if chunks != count {
        return Err(format!("分片数与 size/chunk 不符：应为 {count}，实际 {chunks}").into());
    }
    Ok(())
}

/// 片号 -> 起始 offset。offset 由 size/chunk 唯一决定，接收方用它断言「片贴错了位置」。
pub(super) fn chunk_offset(index: u32, chunk: u32) -> u64 {
    u64::from(index) * u64::from(chunk)
}

pub(super) const CHUNK_LABEL: &[u8] = b"nyb4/chunk";
/// 清单段片号的基址：`0xFFFF_0000 + part`。真片号最多 65535，永远撞不上。
pub(super) const MANIFEST_BASE: u32 = 0xFFFF_0000;

/// `chunk_key = HKDF-Expand(file_key, "nyb4/chunk" || i_be4 || chunk_be4)`，32 字节。
/// 片号进 info，所以跨片重放的密文直接解不开；chunk 也进 info，两档之间不会互相解。
pub(super) fn chunk_key(file_key: &[u8; 32], index: u32, chunk: u32) -> Result<[u8; 32]> {
    let mut info = Vec::with_capacity(CHUNK_LABEL.len() + 8);
    info.extend_from_slice(CHUNK_LABEL);
    info.extend_from_slice(&index.to_be_bytes());
    info.extend_from_slice(&chunk.to_be_bytes());
    let mut key = [0u8; 32];
    kdf::hkdf_expand_into(file_key, &info, &mut key)?;
    Ok(key)
}

/// 片明文：`[index:u32][offset:u64][len:u32][sha256(片明文):32][片明文]`。
pub(super) fn chunk_plain(index: u32, offset: u64, body: &[u8]) -> Result<Vec<u8>> {
    let len: u32 = body.len().try_into().map_err(|_| "片数据超过 4 GiB")?;
    let mut plain = Vec::with_capacity(CHUNK_HEAD + body.len());
    plain.extend_from_slice(&index.to_be_bytes());
    plain.extend_from_slice(&offset.to_be_bytes());
    plain.extend_from_slice(&len.to_be_bytes());
    plain.extend_from_slice(&fingerprint(body));
    plain.extend_from_slice(body);
    Ok(plain)
}

/// 发一片，返回 DATA 载荷 `[index:u32][offset:u64][len:u32][cipher]`。
/// `len` 是密文字节数（供中继 O(1) 校验帧长、不必解密）；片明文长度在密文内部的 `[len]` 里。
/// 整段明文进 `sealed_box`（XSalsa20-Poly1305），密钥按片号派生。
pub(super) fn seal_chunk(
    file_key: &[u8; 32],
    chunk: u32,
    index: u32,
    offset: u64,
    body: &[u8],
) -> Result<Vec<u8>> {
    let cipher = sealed_box::seal(
        &chunk_key(file_key, index, chunk)?,
        &chunk_plain(index, offset, body)?,
    );
    let mut payload = Vec::with_capacity(16 + cipher.len());
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&offset.to_be_bytes());
    payload.extend_from_slice(&(cipher.len() as u32).to_be_bytes());
    payload.extend_from_slice(&cipher);
    Ok(payload)
}

/// 收到的一片的明文部分。`sha` 供与清单第 index 项比对。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Chunk {
    pub index: u32,
    pub offset: u64,
    pub body: Vec<u8>,
    pub sha: [u8; 32],
}

/// 解一片。`index` 是接收方期望的片号（顺序模型下等于 verified），密钥按它派生：中继改
/// index 就等于换掉密钥、解密失败；改 offset、改片字节、跨片重放都在这里挡住。
pub(super) fn open_chunk(
    file_key: &[u8; 32],
    chunk: u32,
    index: u32,
    frame: &Frame,
) -> Result<Chunk> {
    kind_is(frame, DATA)?;
    let payload = frame.payload.as_slice();
    let head_index = u32_at(payload, 0)?;
    let offset = u64_at(payload, 4)?;
    let len = u32_at(payload, 12)? as usize;
    let cipher = payload.get(16..).ok_or("DATA 载荷不足")?;
    if len != cipher.len() {
        return Err(format!(
            "DATA 长度字段与实际密文不符：声明 {len}，实际 {}",
            cipher.len()
        )
        .into());
    }
    let plain = sealed_box::open(&chunk_key(file_key, index, chunk)?, cipher)?;
    let plain_index = u32_at(&plain, 0)?;
    let plain_offset = u64_at(&plain, 4)?;
    let plain_len = u32_at(&plain, 12)? as usize;
    let sha = bytes_at::<32>(&plain, 16)?;
    let body = plain.get(CHUNK_HEAD..).ok_or("片明文不足")?;
    if plain_len != body.len() {
        return Err(format!(
            "片明文长度字段与实际不符：声明 {plain_len}，实际 {}",
            body.len()
        )
        .into());
    }
    if head_index != index || plain_index != index {
        return Err(
            format!("片号不符：期望 {index}，头部 {head_index}，明文 {plain_index}").into(),
        );
    }
    let want = chunk_offset(index, chunk);
    if offset != want || plain_offset != want {
        return Err(format!("片偏移不符：期望 {want}，头部 {offset}，明文 {plain_offset}").into());
    }
    if sha != fingerprint(body) {
        return Err("片哈希自校验失败".into());
    }
    Ok(Chunk {
        index,
        offset: want,
        body: body.to_vec(),
        sha,
    })
}

pub(super) const MANIFEST_LABEL: &[u8] = b"nyb4/manifest";
/// 每段最多多少个片哈希：8192 x 32B = 256 KiB，加封装后仍在 [`MAX_MANIFEST`] 之内。
pub(super) const HASHES_PER_PART: usize = 8192;

/// `root = SHA-256(tagged("nyb4/manifest", [name, size_be8, chunk_be4, chunks_be4, hash_0..]))`。
/// 名字进根哈希：同一份内容换个文件名就是另一个 cid，卡片改不掉名字。
pub(super) fn manifest_root(
    name: &str,
    size: u64,
    chunk: u32,
    chunks: u32,
    hashes: &[[u8; 32]],
) -> [u8; 32] {
    let list: Vec<u8> = hashes.iter().flatten().copied().collect();
    let fields: [&[u8]; 5] = [
        name.as_bytes(),
        &size.to_be_bytes(),
        &chunk.to_be_bytes(),
        &chunks.to_be_bytes(),
        &list,
    ];
    fingerprint(&tagged(MANIFEST_LABEL, &fields))
}

pub(super) fn cid_hex(
    name: &str,
    size: u64,
    chunk: u32,
    chunks: u32,
    hashes: &[[u8; 32]],
) -> String {
    hex::encode(manifest_root(name, size, chunk, chunks, hashes))
}

/// 分几段发。chunks = 0 也要发一段（段内无哈希），空文件走同一条验收路径。
pub(super) fn expected_parts(chunks: u32) -> u32 {
    (chunks as usize).div_ceil(HASHES_PER_PART).max(1) as u32
}

/// 一份清单：cid 把整张哈希表钉死。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Manifest {
    pub cid: [u8; 32],
    pub size: u64,
    pub chunk: u32,
    pub chunks: u32,
    pub hashes: Vec<[u8; 32]>,
}

impl Manifest {
    pub(super) fn parts(&self) -> u32 {
        expected_parts(self.chunks)
    }

    /// 自检：哈希数与片数一致、分档自洽。
    pub(super) fn check(&self) -> Result<()> {
        check_grading(self.size, self.chunk, self.chunks)?;
        if self.hashes.len() != self.chunks as usize {
            return Err(format!(
                "清单哈希数与片数不符：{} != {}",
                self.hashes.len(),
                self.chunks
            )
            .into());
        }
        Ok(())
    }

    fn part_hashes(&self, part: u32) -> Result<&[[u8; 32]]> {
        let start = (part as usize)
            .checked_mul(HASHES_PER_PART)
            .ok_or("清单段号溢出")?;
        let end = start.saturating_add(HASHES_PER_PART).min(self.hashes.len());
        self.hashes
            .get(start..end)
            .ok_or_else(|| format!("清单段号越界：{part}").into())
    }

    /// 第 part 段的载荷：`[part:u32][parts:u32][len:u32][cipher]`。段明文
    /// `[cid:32][size:u64][chunk:u32][chunks:u32][hash_0..]` 用
    /// `chunk_key(file_key, 0xFFFF_0000 + part)` 封，`len` 是密文字节数。
    pub(super) fn part_payload(&self, file_key: &[u8; 32], part: u32) -> Result<Vec<u8>> {
        self.check()?;
        let parts = self.parts();
        if part >= parts {
            return Err(format!("清单段号越界：{part} >= {parts}").into());
        }
        let mut plain = Vec::with_capacity(48 + self.part_hashes(part)?.len() * 32);
        plain.extend_from_slice(&self.cid);
        plain.extend_from_slice(&self.size.to_be_bytes());
        plain.extend_from_slice(&self.chunk.to_be_bytes());
        plain.extend_from_slice(&self.chunks.to_be_bytes());
        for hash in self.part_hashes(part)? {
            plain.extend_from_slice(hash);
        }
        let index = MANIFEST_BASE.checked_add(part).ok_or("清单段号溢出")?;
        let cipher = sealed_box::seal(&chunk_key(file_key, index, self.chunk)?, &plain);
        let mut payload = Vec::with_capacity(12 + cipher.len());
        payload.extend_from_slice(&part.to_be_bytes());
        payload.extend_from_slice(&parts.to_be_bytes());
        payload.extend_from_slice(&(cipher.len() as u32).to_be_bytes());
        payload.extend_from_slice(&cipher);
        Ok(payload)
    }
}

/// 收到的一段清单。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct ManifestPart {
    pub part: u32,
    pub parts: u32,
    pub cid: [u8; 32],
    pub size: u64,
    pub chunk: u32,
    pub chunks: u32,
    pub hashes: Vec<[u8; 32]>,
}

/// 解一段清单。密钥按 `MANIFEST_BASE + part` 派生，段号被改就是解密失败。
pub(super) fn open_manifest_part(
    file_key: &[u8; 32],
    chunk: u32,
    frame: &Frame,
) -> Result<ManifestPart> {
    kind_is(frame, MANIFEST)?;
    let payload = frame.payload.as_slice();
    let part = u32_at(payload, 0)?;
    let parts = u32_at(payload, 4)?;
    let len = u32_at(payload, 8)? as usize;
    let cipher = payload.get(12..).ok_or("MANIFEST 载荷不足")?;
    if len != cipher.len() {
        return Err(format!(
            "MANIFEST 长度字段与实际密文不符：声明 {len}，实际 {}",
            cipher.len()
        )
        .into());
    }
    if parts == 0 || part >= parts {
        return Err(format!("清单段号越界：{part}/{parts}").into());
    }
    let index = MANIFEST_BASE.checked_add(part).ok_or("清单段号溢出")?;
    let plain = sealed_box::open(&chunk_key(file_key, index, chunk)?, cipher)?;
    let cid = bytes_at(&plain, 0)?;
    let size = u64_at(&plain, 32)?;
    let plain_chunk = u32_at(&plain, 40)?;
    let chunks = u32_at(&plain, 44)?;
    let rest = plain.get(48..).ok_or("清单段明文不足")?;
    if rest.len() % 32 != 0 {
        return Err(format!("清单段哈希长度不是 32 的倍数：{}", rest.len()).into());
    }
    if plain_chunk != chunk {
        return Err(format!("清单段片大小与卡片不符：{plain_chunk} != {chunk}").into());
    }
    let mut hashes = Vec::with_capacity(rest.len() / 32);
    for at in (0..rest.len()).step_by(32) {
        hashes.push(bytes_at::<32>(rest, at)?);
    }
    Ok(ManifestPart {
        part,
        parts,
        cid,
        size,
        chunk: plain_chunk,
        chunks,
        hashes,
    })
}
/// 把分段到达的清单拼起来，并按 `root == cid` 验收（设计 §2.4 验收顺序第 ① 步）。
#[derive(Clone, Debug)]
pub(super) struct ManifestBuilder {
    cid: [u8; 32],
    size: u64,
    chunk: u32,
    chunks: u32,
    parts: u32,
    got: Vec<Option<Vec<[u8; 32]>>>,
}

impl ManifestBuilder {
    /// `cid/size/chunk/chunks` 来自卡片；段数由片数推出，卡片与会话不各搞一套。
    pub(super) fn new(cid: [u8; 32], size: u64, chunk: u32, chunks: u32) -> Result<Self> {
        check_grading(size, chunk, chunks)?;
        let parts = expected_parts(chunks);
        Ok(Self {
            cid,
            size,
            chunk,
            chunks,
            parts,
            got: vec![None; parts as usize],
        })
    }

    /// 收一段。段数、cid、size/chunk/chunks 任一项与卡片不符即拒；乱序到达可以。
    pub(super) fn accept(&mut self, part: ManifestPart) -> Result<()> {
        if part.parts != self.parts {
            return Err(format!("清单段数不符：{} != {}", part.parts, self.parts).into());
        }
        if part.cid != self.cid {
            return Err("清单段 cid 与卡片不符".into());
        }
        if part.size != self.size || part.chunk != self.chunk || part.chunks != self.chunks {
            return Err("清单段头部与卡片不符".into());
        }
        *self.got.get_mut(part.part as usize).ok_or("清单段号越界")? = Some(part.hashes);
        Ok(())
    }

    /// 拼齐后重算根哈希与 cid 比对。`name` 来自卡片，参与根哈希。
    pub(super) fn finish(self, name: &str) -> Result<Manifest> {
        let mut hashes = Vec::with_capacity(self.chunks as usize);
        for (at, slot) in self.got.iter().enumerate() {
            hashes.extend_from_slice(
                slot.as_ref()
                    .ok_or_else(|| format!("清单段未到齐：缺第 {at} 段"))?,
            );
        }
        if hashes.len() != self.chunks as usize {
            return Err(
                format!("清单哈希数与片数不符：{} != {}", hashes.len(), self.chunks).into(),
            );
        }
        if manifest_root(name, self.size, self.chunk, self.chunks, &hashes) != self.cid {
            return Err("清单根哈希与 cid 不符：源已变或清单被篡改".into());
        }
        Ok(Manifest {
            cid: self.cid,
            size: self.size,
            chunk: self.chunk,
            chunks: self.chunks,
            hashes,
        })
    }
}

/// 卡片与控制消息的明文字节上限：Post 的文字上限是 4096，留 1 KiB 余量（设计 §1.1）。
pub(super) const MAX_CONTROL: usize = 3072;
pub(super) const K_CARD: &str = "card";
pub(super) const K_REQ: &str = "req";
pub(super) const K_ACC: &str = "acc";
pub(super) const K_REJ: &str = "rej";
pub(super) const K_WD: &str = "wd";
/// 卡片文件名上限（字节）。
pub(super) const MAX_NAME: usize = 255;
/// 同一 cid 的其他种子上限。
pub(super) const MAX_SEEDS: usize = 8;
/// mode：0 = 管道拉取，1 = 中继分块存储。
pub(super) const MODE_PIPE: u8 = 0;
pub(super) const MODE_STORED: u8 = 1;

/// hex64 -> 32 字节。
pub(super) fn id32(s: &str) -> Result<[u8; 32]> {
    if !valid_id(s) {
        return Err("id 必须是 64 位小写十六进制".into());
    }
    Ok(hex::decode(s)?.as_slice().try_into()?)
}
pub(super) fn id_hex(id: &[u8; 32]) -> String {
    hex::encode(id)
}

/// 控制消息共用的一套尺：类型字、3072 字节上限、逐消息的字段校验。
///
/// 生产代码里还没有收发方（控制面接线在 `durable/pull_client.rs` 那一步），目前只有
/// pipe/tests.rs 覆盖这四个消息；接线落地时删掉下面这行。
#[allow(dead_code)]
trait Control: Sized + Serialize + DeserializeOwned {
    const KIND: &'static str;
    fn kind(&self) -> &str;
    fn body(&self) -> Result<()>;

    fn check(&self) -> Result<()> {
        if self.kind() != Self::KIND {
            return Err(format!("消息类型不符：{} != {}", self.kind(), Self::KIND).into());
        }
        self.body()
    }
    fn json(&self) -> Result<String> {
        self.check()?;
        Ok(serde_json::to_string(self)?)
    }
    /// 先量长度，超 3072 字节的输入不进 serde。
    fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_CONTROL {
            return Err(format!(
                "控制消息超过 {MAX_CONTROL} 字节上限（实际 {} 字节）",
                raw.len()
            )
            .into());
        }
        let msg: Self = serde_json::from_slice(raw)?;
        msg.check()?;
        Ok(msg)
    }
}

/// 报价卡片。cid 就是唯一主键：`cid == root`，天然内容寻址、天然可校验。
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(super) struct Card {
    pub v: u8,
    pub k: String,
    pub cid: String,
    pub root: String,
    pub name: String,
    pub size: u64,
    pub chunk: u32,
    pub chunks: u32,
    pub key: String,
    pub seed: String,
    pub seeds: Vec<String>,
    pub mode: u8,
    pub created: u64,
    pub expires: u64,
}

impl Card {
    /// 字段自检：cid/root 一致、名字过清洗、密钥与 id 形状、seeds 上限、模式、分档自洽。
    fn check(&self) -> Result<()> {
        if self.v != 1 {
            return Err(format!("卡片版本不支持：{}", self.v).into());
        }
        if self.k != K_CARD {
            return Err(format!("卡片类型不符：{}", self.k).into());
        }
        if self.cid != self.root {
            return Err("卡片 cid 与 root 不一致".into());
        }
        // 名字必须已经是清洗后的形态（清洗即校验、输出等于输入，与 durable/cipher.rs 同一把尺）。
        id32(&self.cid)?;
        id32(&self.key)?;
        id32(&self.seed)?;
        if self.seeds.len() > MAX_SEEDS {
            return Err(format!("卡片种子数超过上限 {MAX_SEEDS}：{}", self.seeds.len()).into());
        }
        for seed in &self.seeds {
            id32(seed)?;
        }
        if self.name.len() > MAX_NAME {
            return Err(format!("卡片文件名超过 {MAX_NAME} 字节上限：{}", self.name.len()).into());
        }
        if sanitize_download_basename(&self.name)? != self.name {
            return Err("卡片文件名未规范化".into());
        }
        if self.mode != MODE_PIPE && self.mode != MODE_STORED {
            return Err(format!("卡片模式不支持：{}", self.mode).into());
        }
        if self.expires < self.created {
            return Err("卡片过期时间早于创建时间".into());
        }
        check_grading(self.size, self.chunk, self.chunks)
    }

    /// 序列化成卡片 JSON。先量尺寸再查字段：超 3072 字节一律拒，文案说清上限。
    pub(super) fn json(&self) -> Result<String> {
        let text = serde_json::to_string(self)?;
        if text.len() > MAX_CONTROL {
            return Err(format!(
                "卡片超过 {MAX_CONTROL} 字节上限（实际 {} 字节）：Post 明文上限 4096，需留 1 KiB 余量",
                text.len()
            )
            .into());
        }
        self.check()?;
        Ok(text)
    }

    /// 反序列化并校验。解码侧同样先量长度，超限的输入不进 serde。
    pub(super) fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_CONTROL {
            return Err(
                format!("卡片超过 {MAX_CONTROL} 字节上限（实际 {} 字节）", raw.len()).into(),
            );
        }
        let card: Self = serde_json::from_slice(raw)?;
        card.check()?;
        Ok(card)
    }
}

/// 拉取请求：种子此刻可能不在线，靠 Post 队列唤醒，所以要持久化。`from` 是起始片号，
/// `nonce` 是 hex64 去重键。
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(super) struct PullRequest {
    pub k: String,
    pub cid: String,
    pub seed: String,
    pub from: u32,
    pub nonce: String,
}

/// 种子接受请求，带上它建议的 transfer。
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(super) struct PullAccept {
    pub k: String,
    pub cid: String,
    pub puller: String,
    pub transfer: u32,
}

/// 种子拒绝请求：`code` 1=忙 2=无此 cid 3=源已变 4=权限。
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(super) struct PullReject {
    pub k: String,
    pub cid: String,
    pub puller: String,
    pub code: u8,
}

/// 种子撤卡片，只有作者本人能发。
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(super) struct CardWithdraw {
    pub k: String,
    pub cid: String,
}

impl Control for PullRequest {
    const KIND: &'static str = K_REQ;
    fn kind(&self) -> &str {
        &self.k
    }
    fn body(&self) -> Result<()> {
        id32(&self.cid)?;
        id32(&self.seed)?;
        id32(&self.nonce)?;
        Ok(())
    }
}

impl Control for PullAccept {
    const KIND: &'static str = K_ACC;
    fn kind(&self) -> &str {
        &self.k
    }
    fn body(&self) -> Result<()> {
        id32(&self.cid)?;
        id32(&self.puller)?;
        Ok(())
    }
}

impl Control for PullReject {
    const KIND: &'static str = K_REJ;
    fn kind(&self) -> &str {
        &self.k
    }
    fn body(&self) -> Result<()> {
        id32(&self.cid)?;
        id32(&self.puller)?;
        if !(1..=4).contains(&self.code) {
            return Err(format!("拒绝码未知：{}", self.code).into());
        }
        Ok(())
    }
}

impl Control for CardWithdraw {
    const KIND: &'static str = K_WD;
    fn kind(&self) -> &str {
        &self.k
    }
    fn body(&self) -> Result<()> {
        id32(&self.cid).map(|_| ())
    }
}

pub(super) mod puller;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(in crate::network::board) mod relay;
pub(super) mod seed;
pub(super) mod state;
#[cfg(test)]
mod tests;

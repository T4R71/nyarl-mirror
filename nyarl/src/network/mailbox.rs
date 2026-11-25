//! mailbox — 中继标签化暂存密文（客户端侧）
//!
//! 对端离线时，把**已经端到端加密**的密文按标签投递到中继暂存 23–24 小时；
//! 中继只按 `b"m1" ‖ bucket_le(8) ‖ tag(16) ‖ nonce(16)` 存原始字节，
//! 不封装、不解析、不记录来源。
//!
//! - `PMK = HKDF-SHA256(1v1 握手 root_key, "nyarl-mbox-pmk-v1" ‖ peer_a ‖ peer_b)`，
//!   双方 `peer_id` 按字节序排序后写入，因此发起/接受两侧派生出同一把 PMK。
//! - `tag = HKDF-SHA256(PMK, "nyarl-mbox-v1" ‖ day_le(8) ‖ kind(1) ‖ sender(32) ‖ recipient(32) [‖ room(32)])[0..16]`
//!
//! 标签只由密钥决定，所以中继无法把标签还原成收发双方；但它能看出
//! “同一标签在一天内被反复访问”的次数（见交付说明里的隐私残余）。

use crate::crypto::identity::Identity;
use crate::crypto::sealed_box;
use crate::error::PqcError;
use crate::network::relay::crypto::RelayChannel;
use crate::network::relay::mailbox::CHANNEL_SELECTOR_MAILBOX;
use crate::network::relay::{connect_relay_tls, client_handshake};
use zeroize::Zeroizing;

/// 标签长度
pub const TAG_LEN: usize = 16;
/// 条目标识（只用来说明“删哪一个”，不含密钥材料）
pub const NONCE_LEN: usize = 16;
/// 中继存储键前缀
pub const KEY_PREFIX: &[u8; 2] = b"m1";
/// 中继按自身时钟切 1 小时桶
pub const BUCKET_MS: u64 = 3_600_000;
/// 标签里的 day 是本地时钟的整天数
pub const DAY_MS: u64 = 86_400_000;
/// 条目存活 23–24 小时：清理掉 `bucket + 24 <= current` 的整桶
pub const TTL_BUCKETS: u64 = 24;
/// 存储键总长 `2 + 8 + 16 + 16`
pub const STORAGE_KEY_LEN: usize = KEY_PREFIX.len() + 8 + TAG_LEN + NONCE_LEN;
/// 单次投递可携带的标签上限 = 群消息扇出上限
pub const MAX_TAGS_PER_PUT: usize = 32;
/// 单次拉取的标签上限（同一条命令里最多问这么多个标签）
pub const MAX_TAGS_PER_FETCH: usize = 8;
/// 单次 ACK 的条目上限
pub const MAX_ACK_ITEMS: usize = 32;
/// 每连接每秒的标签查询上限
pub const MAX_TAG_QUERIES_PER_SECOND: u32 = 32;
/// 只读同一标签下最近的若干条，防止单标签把响应撑爆
pub const MAX_ENTRIES_PER_TAG: usize = 8;
/// 单次拉取返回的条目总上限
pub const MAX_ENTRIES_PER_FETCH: usize = 32;

/// 中继侧单标签未 ACK 条目数上限。超限拒绝投递，不静默丢弃旧条目。
///
/// 依据：标签是“某一天、某一对收发（或某房间某成员）”的粒度，
/// 24 小时存活窗口内一个人对一个对端留 64 条未取消息已远超正常小圈子。
pub const MAX_STORED_ENTRIES_PER_TAG: u64 = 64;
/// 中继侧单标签未 ACK 密文字节上限。
///
/// 依据：单帧上限 1 MiB（[`crate::network::transport::MAX_FRAME_SIZE`]），
/// 小圈子的 MLS 密文在百字节到几 KiB 级，1 MiB 相当于单标签上百条消息。
pub const MAX_STORED_BYTES_PER_TAG: u64 = 1_048_576;
/// 中继整体未 ACK 条目上限。
///
/// 依据：只卡字节时，1 字节的合法条目也能堆出上千万个键把键空间拖垮；
/// 26 万条对一个小圈子中继来说仍有数量级余量。
pub const MAX_STORED_ENTRIES: u64 = 262_144;
/// 中继整体未 ACK 密文字节上限。
///
/// 依据：与房间文件的硬上限同一量级（房间总容量 2 GiB），
/// 中等规模（几十个房间、百人量级）的中继正常占用量远低于它。
pub const MAX_STORED_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// PMK 域标签
pub const PMK_INFO_LABEL: &[u8] = b"nyarl-mbox-pmk-v1";
/// 标签域标签
pub const TAG_INFO_LABEL: &[u8] = b"nyarl-mbox-v1";
/// 信封加密密钥域标签
pub const ENVELOPE_INFO_LABEL: &[u8] = b"nyarl-mbox-envelope-v1";

/// 信箱条目的种类：决定标签公式里是否带 `room_id`，以及取回后怎么解密。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MailboxKind {
    /// 1v1：密文由 PMK 派生的信封密钥加密（中继不可读）
    Direct,
    /// 房间：密文是 MLS 群密文（端到端由房间密钥保证），PMK 只用来生成标签
    Room,
}

impl MailboxKind {
    /// 标签公式里的 kind 字节
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Direct => 0x01,
            Self::Room => 0x02,
        }
    }
}

/// PMK 与信封密钥：调试输出恒定脱敏，避免密钥随日志/事件打印出去。
#[derive(Clone)]
pub struct MailboxKey(Zeroizing<[u8; 32]>);

impl MailboxKey {
    /// 包装一把已派生好的密钥
    #[must_use]
    pub fn new(key: [u8; 32]) -> Self {
        Self(Zeroizing::new(key))
    }

    /// 取用密钥本体
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for MailboxKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MailboxKey(<redacted>)")
    }
}

/// 信箱路径上可预期的失败：都能直接翻成给人看的一句话提示。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailboxError {
    /// 群消息成员数超过扇出上限：明确降级，不截断
    FanoutTooLarge {
        /// 实际成员数
        count: usize,
    },
    /// 群成员超过单次扇出上限：已按上限投给前 `covered` 人，其余成员本次不覆盖（不静默截断）
    RoomFanoutDegraded {
        /// 实际投出去的标签数
        covered: usize,
        /// 参与扇出的成员数（不含自身）
        total: usize,
    },
    /// 该对端没有 PMK：信箱不可用，只能在线投递
    MissingPmk {
        /// 对端 peer id（hex）
        peer_id_hex: String,
    },
    /// 找不到可承载该对端信箱的中继（没有共享房间）
    NoMailboxRelay {
        /// 对端 peer id（hex）
        peer_id_hex: String,
    },
    /// 协议/参数错误
    Protocol(String),
    /// 密码学操作失败
    Crypto(String),
}

impl std::fmt::Display for MailboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FanoutTooLarge { count } => write!(
                f,
                "房间成员 {count} 人，超过信箱扇出上限 {MAX_TAGS_PER_PUT}，本条消息未写入成员信箱（中继房间仍收到）"
            ),
            Self::RoomFanoutDegraded { covered, total } => write!(
                f,
                "群成员过多（{total} 人，单次上限 {MAX_TAGS_PER_PUT}），离线投递只覆盖前 {covered} 人"
            ),
            Self::MissingPmk { peer_id_hex } => write!(
                f,
                "对端 {} 没有可用的信箱密钥（未曾完成 1v1 握手），只能在线投递",
                short(peer_id_hex)
            ),
            Self::NoMailboxRelay { peer_id_hex } => write!(
                f,
                "与对端 {} 没有共享房间，找不到承载信箱的中继，只能在线投递",
                short(peer_id_hex)
            ),
            Self::Protocol(message) => write!(f, "信箱协议错误: {message}"),
            Self::Crypto(message) => write!(f, "信箱加密失败: {message}"),
        }
    }
}

impl std::error::Error for MailboxError {}

impl From<PqcError> for MailboxError {
    fn from(error: PqcError) -> Self {
        Self::Crypto(error.to_string())
    }
}

fn short(peer_id_hex: &str) -> &str {
    peer_id_hex.get(..16).unwrap_or(peer_id_hex)
}

/// 32 字节 peer id → hex
#[must_use]
pub fn peer_id_hex(peer_id: &[u8; 32]) -> String {
    hex::encode(peer_id)
}

/// hex peer id → 32 字节
///
/// # Errors
///
/// 长度或字符不是 16 进制时返回 `MailboxError::Protocol`。
pub fn peer_id_from_hex(peer_id_hex: &str) -> Result<[u8; 32], MailboxError> {
    let bytes = hex::decode(peer_id_hex)
        .map_err(|_e| MailboxError::Protocol("peer id 不是合法 hex".into()))?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_e| MailboxError::Protocol("peer id 长度不是 32 字节".into()))?;
    Ok(array)
}

fn order_pair<'a>(a: &'a [u8; 32], b: &'a [u8; 32]) -> (&'a [u8; 32], &'a [u8; 32]) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

/// 从 1v1 握手的 `root_key` 派生该对持久化 PMK。
///
/// 双方 `peer_id` 按字节序排序后写入 info，所以两端算出同一把；
/// 顺序固定也意味着不能靠交换参数制造第二个标签空间。
///
/// # Errors
///
/// HKDF 扩展失败时返回 `MailboxError::Crypto`。
pub fn derive_pmk(
    root_key: &[u8; 32],
    local_peer_id: &[u8; 32],
    remote_peer_id: &[u8; 32],
) -> Result<[u8; 32], MailboxError> {
    let (low, high) = order_pair(local_peer_id, remote_peer_id);
    let mut info = Vec::with_capacity(PMK_INFO_LABEL.len() + 64);
    info.extend_from_slice(PMK_INFO_LABEL);
    info.extend_from_slice(low);
    info.extend_from_slice(high);
    let mut pmk = [0u8; 32];
    crate::crypto::kdf::hkdf_expand_into(root_key, &info, &mut pmk)
        .map_err(|e| MailboxError::Crypto(e.to_string()))?;
    Ok(pmk)
}

/// 按设计公式算一个标签。
///
/// info = `"nyarl-mbox-v1" ‖ day_le(8) ‖ kind(1) ‖ sender(32) ‖ recipient(32) [‖ room(32)]`，
/// 取 HKDF-SHA256 输出的前 16 字节。
///
/// # Errors
///
/// `kind` 与 `room` 不匹配（Room 缺 room_id、Direct 多带 room_id）或 HKDF 失败时返回错误。
pub fn derive_tag(
    pmk: &[u8; 32],
    day: u64,
    kind: MailboxKind,
    sender: &[u8; 32],
    recipient: &[u8; 32],
    room: Option<&[u8; 32]>,
) -> Result<[u8; TAG_LEN], MailboxError> {
    match (kind, room) {
        (MailboxKind::Room, None) => {
            return Err(MailboxError::Protocol(
                "房间信箱标签缺少 room_id".to_owned(),
            ))
        }
        (MailboxKind::Direct, Some(_)) => {
            return Err(MailboxError::Protocol(
                "1v1 信箱标签不接受 room_id".to_owned(),
            ))
        }
        _ => {}
    }
    let mut info = Vec::with_capacity(TAG_INFO_LABEL.len() + 8 + 1 + 64 + 32);
    info.extend_from_slice(TAG_INFO_LABEL);
    info.extend_from_slice(&day.to_le_bytes());
    info.push(kind.byte());
    info.extend_from_slice(sender);
    info.extend_from_slice(recipient);
    if let Some(room_id) = room {
        info.extend_from_slice(room_id);
    }
    let mut tag = [0u8; TAG_LEN];
    crate::crypto::kdf::hkdf_expand_into(pmk, &info, &mut tag)
        .map_err(|e| MailboxError::Crypto(e.to_string()))?;
    Ok(tag)
}

/// 一天里的若干候选 day 号：`{d-1, d, d+1}`，覆盖跨日与时钟偏差。
#[must_use]
pub fn tag_days(now_ms: u64) -> [u64; 3] {
    let day = now_ms / DAY_MS;
    [day.saturating_sub(1), day, day.saturating_add(1)]
}

/// 投递时用的 day 号（就一天，不带回看）
#[must_use]
pub const fn deposit_day(now_ms: u64) -> u64 {
    now_ms / DAY_MS
}

/// 中继自身时钟的 1 小时桶
#[must_use]
pub const fn hour_bucket(unix_ms: u64) -> u64 {
    unix_ms / BUCKET_MS
}

/// 仍在存活窗口里的桶（含当前桶，共 24 个）
#[must_use]
pub fn live_buckets(current: u64) -> std::ops::RangeInclusive<u64> {
    current.saturating_sub(TTL_BUCKETS - 1)..=current
}

/// 存储键 `b"m1" ‖ bucket_le(8) ‖ tag(16) ‖ nonce(16)`
#[must_use]
pub fn storage_key(bucket: u64, tag: &[u8; TAG_LEN], nonce: &[u8; NONCE_LEN]) -> [u8; STORAGE_KEY_LEN] {
    let mut key = [0u8; STORAGE_KEY_LEN];
    key.get_mut(..2)
        .unwrap_or_default()
        .copy_from_slice(KEY_PREFIX);
    key.get_mut(2..10)
        .unwrap_or_default()
        .copy_from_slice(&bucket.to_le_bytes());
    key.get_mut(10..26)
        .unwrap_or_default()
        .copy_from_slice(tag);
    key.get_mut(26..42)
        .unwrap_or_default()
        .copy_from_slice(nonce);
    key
}

/// 一个桶里全部条目的前缀（`b"m1" ‖ bucket_le(8)`）
#[must_use]
pub fn bucket_prefix(bucket: u64) -> [u8; 10] {
    let mut prefix = [0u8; 10];
    prefix.get_mut(..2).unwrap_or_default().copy_from_slice(KEY_PREFIX);
    prefix
        .get_mut(2..10)
        .unwrap_or_default()
        .copy_from_slice(&bucket.to_le_bytes());
    prefix
}

/// 一个桶里某个标签的前缀（`b"m1" ‖ bucket_le(8) ‖ tag(16)`）
#[must_use]
pub fn tag_prefix(bucket: u64, tag: &[u8; TAG_LEN]) -> [u8; 26] {
    let mut prefix = [0u8; 26];
    prefix
        .get_mut(..10)
        .unwrap_or_default()
        .copy_from_slice(&bucket_prefix(bucket));
    prefix
        .get_mut(10..26)
        .unwrap_or_default()
        .copy_from_slice(tag);
    prefix
}

/// 从存储键里取出桶号与 nonce；不是信箱键时返回 `None`。
#[must_use]
pub fn parse_storage_key(key: &[u8]) -> Option<(u64, [u8; TAG_LEN], [u8; NONCE_LEN])> {
    if key.len() != STORAGE_KEY_LEN || key.get(..2)? != KEY_PREFIX {
        return None;
    }
    let bucket = u64::from_le_bytes(key.get(2..10)?.try_into().ok()?);
    let tag: [u8; TAG_LEN] = key.get(10..26)?.try_into().ok()?;
    let nonce: [u8; NONCE_LEN] = key.get(26..42)?.try_into().ok()?;
    Some((bucket, tag, nonce))
}

/// 由 PMK 派生信封密钥
///
/// # Errors
///
/// HKDF 扩展失败时返回 `MailboxError::Crypto`。
pub fn envelope_key(pmk: &[u8; 32]) -> Result<[u8; 32], MailboxError> {
    crate::crypto::kdf::hkdf_expand_32(pmk, ENVELOPE_INFO_LABEL)
        .map_err(|e| MailboxError::Crypto(e.to_string()))
}

/// 用 PMK 派生密钥封住明文（中继只见密文）
///
/// # Errors
///
/// HKDF 扩展失败时返回 `MailboxError::Crypto`。
pub fn envelope_seal(pmk: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, MailboxError> {
    let key = envelope_key(pmk)?;
    Ok(sealed_box::seal(&key, plaintext))
}

/// 打开信封；密钥不对或密文被改都返回错误，不做任何降级。
///
/// # Errors
///
/// HKDF 扩展或解密失败时返回 `MailboxError::Crypto`。
pub fn envelope_open(pmk: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, MailboxError> {
    let key = envelope_key(pmk)?;
    sealed_box::open(&key, data).map_err(|e| MailboxError::Crypto(e.to_string()))
}

/// 群消息扇出上限检查：超过 32 人明确报错，绝不截断。
///
/// # Errors
///
/// 收件人数超过 [`MAX_TAGS_PER_PUT`] 时返回 `MailboxError::FanoutTooLarge`。
pub fn ensure_fanout(recipients: usize) -> Result<(), MailboxError> {
    if recipients > MAX_TAGS_PER_PUT {
        return Err(MailboxError::FanoutTooLarge {
            count: recipients,
        });
    }
    Ok(())
}

/// 群消息的投递标签：每个成员一条，`(peer_id, pmk)` 由调用方给出。
///
/// # Errors
///
/// 成员数超过上限、或标签派生失败时返回错误。
pub fn room_deposit_tags(
    sender: &[u8; 32],
    room_id: &[u8; 32],
    now_ms: u64,
    recipients: &[([u8; 32], [u8; 32])],
) -> Result<Vec<[u8; TAG_LEN]>, MailboxError> {
    ensure_fanout(recipients.len())?;
    let day = deposit_day(now_ms);
    let mut tags = Vec::with_capacity(recipients.len());
    let mut seen: Vec<[u8; TAG_LEN]> = Vec::with_capacity(recipients.len());
    for (peer_id, pmk) in recipients {
        let tag = derive_tag(pmk, day, MailboxKind::Room, sender, peer_id, Some(room_id))?;
        if !seen.contains(&tag) {
            seen.push(tag);
            tags.push(tag);
        }
    }
    Ok(tags)
}

/// 生成一个条目标识
#[must_use]
pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut nonce);
    nonce
}

// ── 线格式（客户端与服务端共用同一份编解码） ──

/// 信箱条目：中继侧只认 `(tag, nonce)` 与一段不透明密文
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// 命中的标签（中继从存储键回填，不含任何身份信息）
    pub tag: [u8; TAG_LEN],
    /// 条目标识
    pub nonce: [u8; NONCE_LEN],
    /// 原样保存的密文
    pub ciphertext: Vec<u8>,
}

/// `CMD_MAILBOX_PUT` 的负载
#[derive(Debug)]
pub struct PutRequest<'a> {
    /// 标签（同一段密文写入每个标签）
    pub tags: Vec<[u8; TAG_LEN]>,
    /// 条目标识
    pub nonce: [u8; NONCE_LEN],
    /// 原样保存的密文
    pub ciphertext: &'a [u8],
}

/// `CMD_MAILBOX_FETCH` 的负载
#[derive(Debug)]
pub struct FetchRequest {
    /// 要拉的标签
    pub tags: Vec<[u8; TAG_LEN]>,
}

/// `CMD_MAILBOX_ACK` 的负载
#[derive(Debug)]
pub struct AckRequest {
    /// 要删的 `(tag, nonce)`
    pub items: Vec<([u8; TAG_LEN], [u8; NONCE_LEN])>,
}

fn push_tags(out: &mut Vec<u8>, tags: &[[u8; TAG_LEN]]) -> Result<(), String> {
    let count = u16::try_from(tags.len()).map_err(|_e| "标签数溢出".to_owned())?;
    out.extend_from_slice(&count.to_le_bytes());
    for tag in tags {
        out.extend_from_slice(tag);
    }
    Ok(())
}

/// 组 `CMD_MAILBOX_PUT` 帧：`peer_id(32) ‖ n(u16) ‖ tag(16)*n ‖ nonce(16) ‖ len(u32) ‖ ct`
///
/// # Errors
///
/// 标签数或密文长度超出协议范围时返回错误。
pub fn encode_put(
    peer_id: &[u8; 32],
    tags: &[[u8; TAG_LEN]],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if tags.is_empty() {
        return Err("信箱投递没有标签".into());
    }
    if tags.len() > MAX_TAGS_PER_PUT {
        return Err(format!(
            "信箱投递标签数 {} 超过上限 {MAX_TAGS_PER_PUT}",
            tags.len()
        ));
    }
    if ciphertext.is_empty() {
        return Err("信箱投递归文为空".into());
    }
    let mut frame = Vec::with_capacity(32 + 2 + tags.len() * TAG_LEN + NONCE_LEN + 4 + ciphertext.len());
    frame.push(crate::network::relay::protocol::CMD_MAILBOX_PUT);
    frame.extend_from_slice(peer_id);
    push_tags(&mut frame, tags)?;
    frame.extend_from_slice(nonce);
    let len = u32::try_from(ciphertext.len()).map_err(|_e| "密文长度溢出".to_owned())?;
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(ciphertext);
    Ok(frame)
}

/// 解析 `CMD_MAILBOX_PUT` 的负载（不含命令字节）
///
/// # Errors
///
/// 结构不完整、标签数越界时返回错误。
pub fn parse_put(payload: &[u8]) -> Result<PutRequest<'_>, String> {
    let mut cursor = Cursor::new(payload);
    cursor.take(32)?; // peer_id 由 bind_authenticated_peer 校验
    let count = cursor.u16()?;
    if count == 0 || usize::from(count) > MAX_TAGS_PER_PUT {
        return Err(format!("信箱投递标签数 {count} 越界"));
    }
    let mut tags = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        tags.push(cursor.tag()?);
    }
    let nonce = cursor.nonce()?;
    let len = usize::try_from(cursor.u32()?).map_err(|_e| "密文长度溢出".to_owned())?;
    let ciphertext = cursor.take(len)?;
    if ciphertext.is_empty() {
        return Err("信箱投递归文为空".into());
    }
    Ok(PutRequest {
        tags,
        nonce,
        ciphertext,
    })
}

/// 组 `CMD_MAILBOX_FETCH` 帧：`peer_id(32) ‖ n(u16) ‖ tag(16)*n`
///
/// # Errors
///
/// 标签数越界时返回错误。
pub fn encode_fetch(peer_id: &[u8; 32], tags: &[[u8; TAG_LEN]]) -> Result<Vec<u8>, String> {
    if tags.is_empty() {
        return Err("信箱拉取没有标签".into());
    }
    if tags.len() > MAX_TAGS_PER_FETCH {
        return Err(format!(
            "信箱拉取标签数 {} 超过上限 {MAX_TAGS_PER_FETCH}",
            tags.len()
        ));
    }
    let mut frame = Vec::with_capacity(32 + 2 + tags.len() * TAG_LEN);
    frame.push(crate::network::relay::protocol::CMD_MAILBOX_FETCH);
    frame.extend_from_slice(peer_id);
    push_tags(&mut frame, tags)?;
    Ok(frame)
}

/// 解析 `CMD_MAILBOX_FETCH` 的负载
///
/// # Errors
///
/// 结构不完整、标签数越界时返回错误。
pub fn parse_fetch(payload: &[u8]) -> Result<FetchRequest, String> {
    let mut cursor = Cursor::new(payload);
    cursor.take(32)?;
    let count = cursor.u16()?;
    if count == 0 || usize::from(count) > MAX_TAGS_PER_FETCH {
        return Err(format!("信箱拉取标签数 {count} 越界"));
    }
    let mut tags = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        tags.push(cursor.tag()?);
    }
    Ok(FetchRequest { tags })
}

/// 组 `CMD_MAILBOX_ACK` 帧：`peer_id(32) ‖ n(u16) ‖ (tag(16) ‖ nonce(16))*n`
///
/// # Errors
///
/// 条目数越界时返回错误。
pub fn encode_ack(
    peer_id: &[u8; 32],
    items: &[([u8; TAG_LEN], [u8; NONCE_LEN])],
) -> Result<Vec<u8>, String> {
    if items.is_empty() {
        return Err("信箱 ACK 没有条目".into());
    }
    if items.len() > MAX_ACK_ITEMS {
        return Err(format!(
            "信箱 ACK 条目数 {} 超过上限 {MAX_ACK_ITEMS}",
            items.len()
        ));
    }
    let count = u16::try_from(items.len()).map_err(|_e| "条目数溢出".to_owned())?;
    let mut frame = Vec::with_capacity(32 + 2 + items.len() * 32);
    frame.push(crate::network::relay::protocol::CMD_MAILBOX_ACK);
    frame.extend_from_slice(peer_id);
    frame.extend_from_slice(&count.to_le_bytes());
    for (tag, nonce) in items {
        frame.extend_from_slice(tag);
        frame.extend_from_slice(nonce);
    }
    Ok(frame)
}

/// 解析 `CMD_MAILBOX_ACK` 的负载
///
/// # Errors
///
/// 结构不完整、条目数越界时返回错误。
pub fn parse_ack(payload: &[u8]) -> Result<AckRequest, String> {
    let mut cursor = Cursor::new(payload);
    cursor.take(32)?;
    let count = cursor.u16()?;
    if count == 0 || usize::from(count) > MAX_ACK_ITEMS {
        return Err(format!("信箱 ACK 条目数 {count} 越界"));
    }
    let mut items = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let tag = cursor.tag()?;
        let nonce = cursor.nonce()?;
        items.push((tag, nonce));
    }
    Ok(AckRequest { items })
}

/// 组拉取成功响应：`STATUS_OK ‖ n(u16) ‖ (tag(16) ‖ nonce(16) ‖ len(u32) ‖ ct)*n`
#[must_use]
pub fn encode_fetch_response(entries: &[Entry]) -> Vec<u8> {
    let count = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(3 + entries.len() * 36);
    out.push(crate::network::relay::protocol::STATUS_OK);
    out.extend_from_slice(&count.to_le_bytes());
    for entry in entries.iter().take(usize::from(count)) {
        out.extend_from_slice(&entry.tag);
        out.extend_from_slice(&entry.nonce);
        let len = u32::try_from(entry.ciphertext.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&entry.ciphertext);
    }
    out
}

/// 解析拉取响应
///
/// 条目数上限在**读取任何条目之前**校验：声明数超过 [`MAX_ENTRIES_PER_FETCH`]
/// 直接整帧拒绝；声明数合法但帧在声明条目之后还有剩余字节（即实际条目多于声明数）
/// 也整帧拒绝。两条路径都不截断、不做部分接受，也不按声明数预先扩容。
///
/// # Errors
///
/// 状态字节不是 `STATUS_OK`、条目数超过 [`MAX_ENTRIES_PER_FETCH`]、
/// 结构不完整或声明条目之后还有多余字节时返回错误。
pub fn parse_fetch_response(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    let status = *bytes.first().ok_or("信箱拉取响应为空")?;
    if status != crate::network::relay::protocol::STATUS_OK {
        return Err(format!("信箱拉取被拒绝 (status=0x{status:02x})"));
    }
    let mut cursor = Cursor::new(bytes.get(1..).unwrap_or(&[]));
    let count = cursor.u16()?;
    // 先校验数量再扩容：超限时连一条条目都不读、不按声明数分配。
    if usize::from(count) > MAX_ENTRIES_PER_FETCH {
        return Err(format!(
            "信箱拉取响应条目数 {count} 超过上限 {MAX_ENTRIES_PER_FETCH}"
        ));
    }
    let mut entries = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let tag = cursor.tag()?;
        let nonce = cursor.nonce()?;
        let len = usize::try_from(cursor.u32()?).map_err(|_e| "密文长度溢出".to_owned())?;
        let ciphertext = cursor.take(len)?.to_vec();
        entries.push(Entry {
            tag,
            nonce,
            ciphertext,
        });
    }
    let leftover = cursor.remaining();
    if leftover != 0 {
        return Err(format!(
            "信箱拉取响应在声明的 {count} 条之后还有 {leftover} 字节未解析"
        ));
    }
    Ok(entries)
}

/// 组一个“记数”响应：`STATUS_OK ‖ value(u16)`
#[must_use]
pub fn encode_count_response(value: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(3);
    out.push(crate::network::relay::protocol::STATUS_OK);
    out.extend_from_slice(&value.to_le_bytes());
    out
}

/// 解析“记数”响应
///
/// # Errors
///
/// 状态字节不是 `STATUS_OK`、结构不完整时返回错误。
pub fn parse_count_response(bytes: &[u8]) -> Result<u16, String> {
    let status = *bytes.first().ok_or("信箱响应为空")?;
    if status == crate::network::relay::protocol::STATUS_QUOTA_EXCEEDED {
        return Err(quota_rejection(bytes));
    }
    if status != crate::network::relay::protocol::STATUS_OK {
        return Err(format!("信箱请求被拒绝 (status=0x{status:02x})"));
    }
    let mut cursor = Cursor::new(bytes.get(1..).unwrap_or(&[]));
    cursor.u16()
}

/// 把中继的配额拒绝翻成一句能直接给人看的话。
///
/// 中继只送来“哪一项满了”，不送标签与身份；这里也不再补任何标识。
fn quota_rejection(bytes: &[u8]) -> String {
    // 原因文字只用来给人看：截断到 64 字符，中继回什么都不让它撑大本地内存
    let reason: String = String::from_utf8_lossy(bytes.get(1..).unwrap_or(&[]))
        .chars()
        .take(64)
        .collect();
    if reason.is_empty() {
        "中继信箱存储配额已满".to_owned()
    } else {
        format!("中继信箱存储配额已满: {reason}")
    }
}

/// 组一个错误响应：`STATUS_ERR ‖ 原因`
#[must_use]
pub fn encode_error_response(reason: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + reason.len());
    out.push(crate::network::relay::protocol::STATUS_ERR);
    out.extend_from_slice(reason.as_bytes());
    out
}

/// 组一个配额拒绝响应：`STATUS_QUOTA_EXCEEDED ‖ 原因`
///
/// 原因文字只说哪一项配额满了，不带标签、不带来历、不带房间。
#[must_use]
pub fn encode_quota_response(reason: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + reason.len());
    out.push(crate::network::relay::protocol::STATUS_QUOTA_EXCEEDED);
    out.extend_from_slice(reason.as_bytes());
    out
}

struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| "信箱帧长度溢出".to_owned())?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or_else(|| "信箱帧被截断".to_owned())?;
        self.offset = end;
        Ok(slice)
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_e| "信箱帧长度字段非法".to_owned())?,
        ))
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_e| "信箱帧长度字段非法".to_owned())?,
        ))
    }

    fn tag(&mut self) -> Result<[u8; TAG_LEN], String> {
        self.take(TAG_LEN)?
            .try_into()
            .map_err(|_e| "信箱标签长度非法".to_owned())
    }

    fn nonce(&mut self) -> Result<[u8; NONCE_LEN], String> {
        self.take(NONCE_LEN)?
            .try_into()
            .map_err(|_e| "信箱条目标识长度非法".to_owned())
    }
}

// ── 客户端操作 ──

/// 承载信箱的中继端点
pub struct Endpoint<'a> {
    /// 中继地址 `host:port`
    pub relay_addr: &'a str,
    /// 中继 TLS 指纹
    pub tls_fingerprint: crate::network::tls::FingerprintSet,
    /// 中继长期签名公钥（信任锚）
    pub relay_signing_public_key: &'a [u8; 32],
    /// 是否经 Tor
    pub use_tor: bool,
}

async fn open(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
) -> Result<
    (
        Box<dyn crate::network::node::AsyncStream>,
        crate::network::transport::Channel,
    ),
    String,
> {
    let (host, port) = crate::network::tor::parse_host_port(endpoint.relay_addr)
        .map_err(|e| format!("relay parse: {e}"))?;
    let mut stream =
        connect_relay_tls(host, port, endpoint.use_tor, endpoint.tls_fingerprint).await?;
    // 先声明这条连接是信箱链，否则服务端按管理与房间链握手，transcript 对不上。
    tokio::io::AsyncWriteExt::write_all(&mut stream, &[CHANNEL_SELECTOR_MAILBOX])
        .await
        .map_err(|e| format!("mailbox selector: {e}"))?;
    tokio::io::AsyncWriteExt::flush(&mut stream)
        .await
        .map_err(|e| format!("mailbox selector flush: {e}"))?;
    let tk = client_handshake(
        &mut stream,
        identity,
        endpoint.relay_signing_public_key,
        RelayChannel::Mailbox,
    )
    .await?;
    Ok((stream, tk))
}

async fn exchange(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
    frame: &[u8],
) -> Result<Vec<u8>, String> {
    let (mut stream, tk) = open(endpoint, identity).await?;
    crate::network::relay::crypto::relay_encrypt_send(&mut stream, &tk, frame).await?;
    crate::network::relay::crypto::relay_decrypt_recv(&mut stream, &tk).await
}

/// 投递：同一段密文写入 `tags` 里的每个标签，返回中继确认写入的标签数。
///
/// # Errors
///
/// 标签数为空/越界、连接或协议失败时返回错误。
pub async fn put(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
    tags: &[[u8; TAG_LEN]],
    ciphertext: &[u8],
) -> Result<u16, String> {
    let nonce = random_nonce();
    put_with_nonce(endpoint, identity, tags, &nonce, ciphertext).await
}

/// 投递并显式给出条目标识（测试与重放诊断用；正常路径用 [`put`]）。
///
/// # Errors
///
/// 标签数为空/越界、连接或协议失败时返回错误。
pub async fn put_with_nonce(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
    tags: &[[u8; TAG_LEN]],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<u16, String> {
    let peer_id = crate::network::relay::peer_id(identity);
    let frame = encode_put(&peer_id, tags, nonce, ciphertext)?;
    let response = exchange(endpoint, identity, &frame).await?;
    parse_count_response(&response)
}

/// 拉取：按标签取回，**不删除**任何条目。
///
/// # Errors
///
/// 标签数为空/越界、连接或协议失败时返回错误。
pub async fn fetch(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
    tags: &[[u8; TAG_LEN]],
) -> Result<Vec<Entry>, String> {
    let peer_id = crate::network::relay::peer_id(identity);
    let frame = encode_fetch(&peer_id, tags)?;
    let response = exchange(endpoint, identity, &frame).await?;
    parse_fetch_response(&response)
}

/// ACK：按 `(tag, nonce)` 删除，返回实际删掉的条目数。
///
/// # Errors
///
/// 条目数为空/越界、连接或协议失败时返回错误。
pub async fn ack(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
    items: &[([u8; TAG_LEN], [u8; NONCE_LEN])],
) -> Result<u16, String> {
    let peer_id = crate::network::relay::peer_id(identity);
    let frame = encode_ack(&peer_id, items)?;
    let response = exchange(endpoint, identity, &frame).await?;
    parse_count_response(&response)
}

/// 投递一份 1v1 密文：用 PMK 派生密钥封住 `plaintext`，按“本地→对端”标签写入。
///
/// 标签用 [`MailboxKind::Direct`]：1v1 信箱与房间无关，中继只见到标签。
/// 返回中继确认写入的标签数（当前总是 1）。
///
/// # Errors
///
/// 派生、封装、连接或协议失败时返回错误。
pub async fn deliver_direct(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
    self_peer_id: &[u8; 32],
    peer_id: &[u8; 32],
    pmk: &[u8; 32],
    now_ms: u64,
    plaintext: &[u8],
) -> Result<u16, MailboxError> {
    let tag = derive_tag(
        pmk,
        deposit_day(now_ms),
        MailboxKind::Direct,
        self_peer_id,
        peer_id,
        None,
    )?;
    let envelope = envelope_seal(pmk, plaintext)?;
    put(endpoint, identity, &[tag], &envelope)
        .await
        .map_err(MailboxError::Protocol)
}

/// 收信箱的一轮：拉取 `peer_id` 发给本机的全部行，逐条开封，然后 ACK 删掉。
///
/// 标签取今天与前后各一天（覆盖跨日与时钟偏差）；开封失败的行不 ACK，
/// 保留在中继上等下次重试，不静默丢。返回成功开封的明文列表与失败条数。
///
/// # Errors
///
/// 标签派生、连接或协议失败时返回错误。
pub async fn drain_direct(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
    self_peer_id: &[u8; 32],
    peer_id: &[u8; 32],
    pmk: &[u8; 32],
    now_ms: u64,
) -> Result<(Vec<Vec<u8>>, usize), MailboxError> {
    let mut tags = Vec::with_capacity(3);
    for day in tag_days(now_ms) {
        let tag = derive_tag(pmk, day, MailboxKind::Direct, peer_id, self_peer_id, None)?;
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    let entries = fetch(endpoint, identity, &tags)
        .await
        .map_err(MailboxError::Protocol)?;
    if entries.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let mut plaintexts = Vec::with_capacity(entries.len());
    let mut acked = Vec::with_capacity(entries.len());
    let mut failed = 0usize;
    for entry in &entries {
        match envelope_open(pmk, &entry.ciphertext) {
            Ok(plain) => {
                plaintexts.push(plain);
                acked.push((entry.tag, entry.nonce));
            }
            Err(_e) => failed = failed.saturating_add(1),
        }
    }
    if !acked.is_empty() {
        // ACK 失败不回滚已展示的消息：下次重拉会再拿一次，由上层去重
        let _ = ack(endpoint, identity, &acked).await;
    }
    Ok((plaintexts, failed))
}

/// 投递一份房间密文：同一份密文按每个成员的 PMK 派生标签，**一次** 0x20 多标签写入。
///
/// 密文是 MLS 群密文，端到端由房间密钥保证；PMK 只参与标签派生，中继见不到成员身份。
/// 所有标签共用一个 nonce，因此中继只把它算作一份密文的 n 份拷贝（按 `(tag, nonce)` 计）。
/// 返回中继确认写入的标签数。
///
/// # Errors
///
/// 成员数超过扇出上限（[`MailboxError::FanoutTooLarge`]）、标签派生失败、
/// 连接或协议失败时返回错误。
pub async fn deliver_room(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
    self_peer_id: &[u8; 32],
    room_id: &[u8; 32],
    recipients: &[([u8; 32], [u8; 32])],
    now_ms: u64,
    ciphertext: &[u8],
) -> Result<u16, MailboxError> {
    let tags = room_deposit_tags(self_peer_id, room_id, now_ms, recipients)?;
    if tags.is_empty() {
        return Err(MailboxError::Protocol(
            "房间信箱投递没有任何成员标签".to_owned(),
        ));
    }
    put(endpoint, identity, &tags, ciphertext)
        .await
        .map_err(MailboxError::Protocol)
}

/// 本机在某房间里要拉的标签：每个已知成员一条「成员 → 本机」的房间标签。
///
/// 带今天与前后各一天（覆盖跨日与时钟偏差），按 `(peer, tag)` 保序去重。
///
/// # Errors
///
/// 标签派生失败时返回错误。
pub fn room_fetch_tags(
    self_peer_id: &[u8; 32],
    room_id: &[u8; 32],
    now_ms: u64,
    peers: &[([u8; 32], [u8; 32])],
) -> Result<Vec<([u8; 32], [u8; TAG_LEN])>, MailboxError> {
    let mut tags: Vec<([u8; 32], [u8; TAG_LEN])> = Vec::with_capacity(peers.len() * 3);
    for (peer_id, pmk) in peers {
        for day in tag_days(now_ms) {
            let tag = derive_tag(pmk, day, MailboxKind::Room, peer_id, self_peer_id, Some(room_id))?;
            if !tags.iter().any(|(_, seen)| *seen == tag) {
                tags.push((*peer_id, tag));
            }
        }
    }
    Ok(tags)
}

/// 收房间信箱的一轮：按已知成员的标签分批拉取，取回后立即按 `(tag, nonce)` ACK。
///
/// 标签命中就说明写方持有与本机一致的 PMK，因此不必再做信封校验；
/// 返回 `(成员 peer id, 房间密文)` 列表，密文交给既有的 MLS 解密路径。
///
/// # Errors
///
/// 标签派生、连接或协议失败时返回错误。
pub async fn drain_room(
    endpoint: &Endpoint<'_>,
    identity: &Identity,
    self_peer_id: &[u8; 32],
    room_id: &[u8; 32],
    peers: &[([u8; 32], [u8; 32])],
    now_ms: u64,
) -> Result<(Vec<([u8; 32], Vec<u8>)>, usize), MailboxError> {
    let tags = room_fetch_tags(self_peer_id, room_id, now_ms, peers)?;
    if tags.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let mut messages: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    let mut acked = 0usize;
    for chunk in tags.chunks(MAX_TAGS_PER_FETCH) {
        let wanted: Vec<[u8; TAG_LEN]> = chunk.iter().map(|(_, tag)| *tag).collect();
        let entries = fetch(endpoint, identity, &wanted)
            .await
            .map_err(MailboxError::Protocol)?;
        if entries.is_empty() {
            continue;
        }
        let mut items: Vec<([u8; TAG_LEN], [u8; NONCE_LEN])> = Vec::with_capacity(entries.len());
        for entry in entries {
            let sender = chunk
                .iter()
                .find(|(_, tag)| *tag == entry.tag)
                .map(|(peer, _)| *peer);
            if let Some(sender) = sender {
                messages.push((sender, entry.ciphertext));
            }
            items.push((entry.tag, entry.nonce));
        }
        if !items.is_empty() {
            // ACK 失败不回滚已取回的密文：下次重拉会再拿一次，由上层按密文去重
            acked = acked.saturating_add(usize::from(ack(endpoint, identity, &items).await.unwrap_or(0)));
        }
    }
    Ok((messages, acked))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pmk(fill: u8) -> [u8; 32] {
        [fill; 32]
    }

    fn id(fill: u8) -> [u8; 32] {
        [fill; 32]
    }

    #[test]
    fn pmk_derivation_is_symmetric_and_domain_separated() {
        let root = pmk(7);
        let alice = id(1);
        let bob = id(2);
        let a = derive_pmk(&root, &alice, &bob).unwrap();
        let b = derive_pmk(&root, &bob, &alice).unwrap();
        assert_eq!(a, b, "双方 peer_id 顺序不同也必须派生出同一把 PMK");
        let other_root = derive_pmk(&pmk(8), &alice, &bob).unwrap();
        assert_ne!(a, other_root);
        // 与信封密钥不同域
        assert_ne!(a, envelope_key(&a).unwrap());
        // 和直接拿 root_key 当 PMK 不同
        assert_ne!(a, root);
    }

    #[test]
    fn tag_matches_designed_formula() {
        // 手工按公式重算：HKDF-SHA256(PMK, "nyarl-mbox-v1" ‖ day_le ‖ kind ‖ sender ‖ recipient ‖ room)[0..16]
        let key = pmk(0x11);
        let sender = id(0xA1);
        let recipient = id(0xB2);
        let room = id(0xC3);
        let day = 20_000u64;

        let mut info = Vec::new();
        info.extend_from_slice(b"nyarl-mbox-v1");
        info.extend_from_slice(&day.to_le_bytes());
        info.push(0x02);
        info.extend_from_slice(&sender);
        info.extend_from_slice(&recipient);
        info.extend_from_slice(&room);
        let expected = crate::crypto::kdf::hkdf_expand(&key, &info, 16).unwrap();

        let actual = derive_tag(&key, day, MailboxKind::Room, &sender, &recipient, Some(&room)).unwrap();
        assert_eq!(actual.as_slice(), expected.as_slice());

        // Direct 不带 room：公式里就必须没有 room 维度
        let mut direct_info = Vec::new();
        direct_info.extend_from_slice(b"nyarl-mbox-v1");
        direct_info.extend_from_slice(&day.to_le_bytes());
        direct_info.push(0x01);
        direct_info.extend_from_slice(&sender);
        direct_info.extend_from_slice(&recipient);
        let expected_direct = crate::crypto::kdf::hkdf_expand(&key, &direct_info, 16).unwrap();
        let actual_direct =
            derive_tag(&key, day, MailboxKind::Direct, &sender, &recipient, None).unwrap();
        assert_eq!(actual_direct.as_slice(), expected_direct.as_slice());
        assert_ne!(actual, actual_direct);
    }

    #[test]
    fn fixed_vector_matches_the_independent_hkdf_computation() {
        // 用独立实现的 HKDF-SHA256（Python hmac/hashlib，salt = 32 个零字节）算出，
        // 锁住公式与字节序：改公式、改域标签、改字段顺序都会让这个向量对不上。
        let root = [7u8; 32];
        let low = [1u8; 32];
        let high = [2u8; 32];
        let pmk = derive_pmk(&root, &low, &high).unwrap();
        assert_eq!(
            hex::encode(pmk),
            "ef04136210f19a7357b540eb23397a52332128223d1ab28ba8313f0b58455a91"
        );
        let tag = derive_tag(
            &pmk,
            20_000,
            MailboxKind::Room,
            &[0xA1u8; 32],
            &[0xB2u8; 32],
            Some(&[0xC3u8; 32]),
        )
        .unwrap();
        assert_eq!(hex::encode(tag), "beef274bf42e2be8ab855058400a508b");
    }

    #[test]
    fn tag_separates_every_bound_dimension() {
        let key = pmk(0x22);
        let sender = id(1);
        let recipient = id(2);
        let room = id(3);
        let base = derive_tag(&key, 10, MailboxKind::Room, &sender, &recipient, Some(&room)).unwrap();
        let other_day =
            derive_tag(&key, 11, MailboxKind::Room, &sender, &recipient, Some(&room)).unwrap();
        let swapped =
            derive_tag(&key, 10, MailboxKind::Room, &recipient, &sender, Some(&room)).unwrap();
        let other_room =
            derive_tag(&key, 10, MailboxKind::Room, &sender, &recipient, Some(&id(4))).unwrap();
        let other_pmk = derive_tag(&pmk(0x23), 10, MailboxKind::Room, &sender, &recipient, Some(&room)).unwrap();
        for other in [other_day, swapped, other_room, other_pmk] {
            assert_ne!(base, other);
        }
    }

    #[test]
    fn tag_requires_matching_room_dimension() {
        let key = pmk(1);
        let sender = id(1);
        let recipient = id(2);
        assert!(derive_tag(&key, 1, MailboxKind::Room, &sender, &recipient, None).is_err());
        assert!(derive_tag(&key, 1, MailboxKind::Direct, &sender, &recipient, Some(&id(3))).is_err());
    }

    #[test]
    fn storage_key_carries_no_peer_id_and_is_42_bytes() {
        let tag = [0x5Au8; TAG_LEN];
        let nonce = [0x3Cu8; NONCE_LEN];
        let key = storage_key(12_345, &tag, &nonce);
        assert_eq!(key.len(), 42);
        assert_eq!(key.get(..2), Some(&b"m1"[..]));
        assert_eq!(key.get(2..10), Some(&12_345u64.to_le_bytes()[..]));
        assert_eq!(key.get(10..26), Some(&tag[..]));
        assert_eq!(key.get(26..42), Some(&nonce[..]));

        // 收发双方的 peer_id 都是 32 字节不可压缩值：键里只有定长字段，不可能夹带明文身份。
        let peer = id(0xAB);
        assert!(!key.windows(peer.len()).any(|window| window == peer));
        // 键长固定 = 2+8+16+16，没有给 peer_id 留位置
        assert_eq!(STORAGE_KEY_LEN, 42);
        let parsed = parse_storage_key(&key).unwrap();
        assert_eq!(parsed, (12_345, tag, nonce));
        assert!(parse_storage_key(&key[..41]).is_none());
        assert!(parse_storage_key(b"m7\x00\x00\x00\x00\x00\x00\x00\x00").is_none());
    }

    #[test]
    fn envelope_roundtrip_and_tamper_detection() {
        let key = pmk(9);
        let sealed = envelope_seal(&key, b"hello mailbox").unwrap();
        assert_ne!(sealed.as_slice(), b"hello mailbox");
        assert_eq!(envelope_open(&key, &sealed).unwrap(), b"hello mailbox");
        assert!(envelope_open(&pmk(10), &sealed).is_err());
        let mut tampered = sealed.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        assert!(envelope_open(&key, &tampered).is_err());
        assert!(envelope_open(&key, &[0u8; 4]).is_err());
    }

    #[test]
    fn room_fanout_rejects_more_than_32_members_without_truncating() {
        let sender = id(1);
        let room = id(2);
        let recipients: Vec<([u8; 32], [u8; 32])> = (0..32u8)
            .map(|index| {
                let mut peer = [0u8; 32];
                peer[0] = index;
                (peer, pmk(index))
            })
            .collect();
        let tags = room_deposit_tags(&sender, &room, 0, &recipients).unwrap();
        assert_eq!(tags.len(), 32);

        let mut crowded = recipients.clone();
        let mut extra = [0u8; 32];
        extra[0] = 0xFF;
        crowded.push((extra, pmk(0xFF)));
        let error = room_deposit_tags(&sender, &room, 0, &crowded).unwrap_err();
        assert_eq!(error, MailboxError::FanoutTooLarge { count: 33 });
        assert!(error.to_string().contains("33"));
        // 降级不是静默：上限外的成员不会被偷偷丢掉
        assert!(ensure_fanout(33).is_err());
        assert!(ensure_fanout(32).is_ok());
    }

    #[test]
    fn duplicate_member_tags_are_deduplicated() {
        let sender = id(1);
        let room = id(2);
        let recipient = (id(3), pmk(3));
        let tags = room_deposit_tags(&sender, &room, 0, &[recipient, recipient]).unwrap();
        assert_eq!(tags.len(), 1);
    }

    #[test]
    fn wire_roundtrips_put_fetch_ack() {
        let peer = id(7);
        let tags = vec![[1u8; TAG_LEN], [2u8; TAG_LEN]];
        let nonce = [9u8; NONCE_LEN];
        let frame = encode_put(&peer, &tags, &nonce, b"cipher").unwrap();
        assert_eq!(frame.first(), Some(&0x20));
        let parsed = parse_put(&frame[1..]).unwrap();
        assert_eq!(parsed.tags, tags);
        assert_eq!(parsed.nonce, nonce);
        assert_eq!(parsed.ciphertext, b"cipher");

        let frame = encode_fetch(&peer, &tags).unwrap();
        assert_eq!(frame.first(), Some(&0x21));
        assert_eq!(parse_fetch(&frame[1..]).unwrap().tags, tags);

        let items = vec![(tags[0], nonce), (tags[1], nonce)];
        let frame = encode_ack(&peer, &items).unwrap();
        assert_eq!(frame.first(), Some(&0x22));
        assert_eq!(parse_ack(&frame[1..]).unwrap().items, items);

        // 越界与截断都在解析处拒绝
        let too_many = vec![[0u8; TAG_LEN]; MAX_TAGS_PER_FETCH + 1];
        assert!(encode_fetch(&peer, &too_many).is_err());
        assert!(parse_fetch(&[0u8; 34]).is_err());
        assert!(parse_ack(&frame[1..frame.len() - 1]).is_err());
        assert!(encode_put(&peer, &[], &nonce, b"x").is_err());
        assert!(encode_put(&peer, &tags, &nonce, b"").is_err());
    }

    #[test]
    fn fetch_response_roundtrip_and_error_status() {
        let entries = vec![
            Entry {
                tag: [0xA1u8; TAG_LEN],
                nonce: [1u8; NONCE_LEN],
                ciphertext: b"a".to_vec(),
            },
            Entry {
                tag: [0xA2u8; TAG_LEN],
                nonce: [2u8; NONCE_LEN],
                ciphertext: b"bb".to_vec(),
            },
        ];
        let encoded = encode_fetch_response(&entries);
        assert_eq!(parse_fetch_response(&encoded).unwrap(), entries);

        let error = encode_error_response("标签查询超出速率上限");
        assert!(parse_fetch_response(&error).is_err());
        assert!(parse_count_response(&error).is_err());
        assert!(parse_fetch_response(&[]).is_err());
        assert_eq!(parse_count_response(&encode_count_response(3)).unwrap(), 3);
    }

    fn response_entry(index: usize) -> Entry {
        Entry {
            tag: [u8::try_from(index).unwrap_or(0); TAG_LEN],
            nonce: [0xEE; NONCE_LEN],
            ciphertext: vec![0xAA; 1],
        }
    }

    #[test]
    fn fetch_response_enforces_entry_cap() {
        // 恰好到上限：原样通过。
        let at_cap: Vec<Entry> = (0..MAX_ENTRIES_PER_FETCH).map(response_entry).collect();
        let parsed = parse_fetch_response(&encode_fetch_response(&at_cap)).expect("恰好到上限应通过");
        assert_eq!(parsed, at_cap, "上限内的条目必须原样通过");
        assert_eq!(parsed.len(), MAX_ENTRIES_PER_FETCH);

        // 多一条：整帧拒绝，不截断、不部分接受。
        let over_cap: Vec<Entry> = (0..MAX_ENTRIES_PER_FETCH + 1).map(response_entry).collect();
        let error =
            parse_fetch_response(&encode_fetch_response(&over_cap)).expect_err("超上限一条必须整帧拒绝");
        assert!(
            error.contains("超过上限") && error.contains(&MAX_ENTRIES_PER_FETCH.to_string()),
            "错误应点名条目上限，实际: {error}"
        );
    }

    #[test]
    fn fetch_response_rejects_declared_count_mismatch() {
        // 声明 1 条、帧里实际 33 条：不能因为声明数合法就接受多出来的条目。
        let many: Vec<Entry> = (0..MAX_ENTRIES_PER_FETCH + 1).map(response_entry).collect();
        let mut frame = encode_fetch_response(&many);
        frame[1..3].copy_from_slice(&1u16.to_le_bytes());
        let error = parse_fetch_response(&frame).expect_err("声明数少于实际条目必须整帧拒绝");
        assert!(
            error.contains("未解析"),
            "错误应说明声明条目之后还有未解析字节，实际: {error}"
        );

        // 声明 33 条、帧里只有 1 条：声明数先被拒，不去看后面的条目。
        let mut frame = encode_fetch_response(&many[..1]);
        frame[1..3].copy_from_slice(&u16::try_from(MAX_ENTRIES_PER_FETCH + 1).unwrap().to_le_bytes());
        let error = parse_fetch_response(&frame).expect_err("声明数超上限必须整帧拒绝");
        assert!(error.contains("超过上限"), "实际: {error}");
    }

    #[test]
    fn fetch_response_rejects_oversized_count_before_reading_entries() {
        // 只有状态字节与计数：声明 0xFFFF 条、一个条目字节都没有。
        // 得到「超过上限」说明校验发生在读条目与按声明数扩容之前；
        // 若实现先扩容或先读条目，这里会是「截断」错误。
        let frame = vec![crate::network::relay::protocol::STATUS_OK, 0xFF, 0xFF];
        let error = parse_fetch_response(&frame).expect_err("声明 0xFFFF 条必须被拒");
        assert!(error.contains("超过上限"), "实际: {error}");
        assert!(
            !error.contains("截断"),
            "超限拒绝不应走到读条目路径，实际: {error}"
        );
    }

    #[test]
    fn bucket_and_day_windows_cover_the_ttl() {
        assert_eq!(hour_bucket(0), 0);
        assert_eq!(hour_bucket(BUCKET_MS - 1), 0);
        assert_eq!(hour_bucket(BUCKET_MS), 1);
        let current = 100u64;
        let buckets: Vec<u64> = live_buckets(current).collect();
        assert_eq!(buckets.len(), usize::try_from(TTL_BUCKETS).unwrap());
        assert_eq!(buckets.first(), Some(&(current + 1 - TTL_BUCKETS)));
        assert_eq!(buckets.last(), Some(&current));
        // 存活窗口之外的桶一定已经过期
        assert!(buckets.iter().all(|bucket| bucket + TTL_BUCKETS > current));

        assert_eq!(deposit_day(DAY_MS * 5 + 7), 5);
        assert_eq!(tag_days(DAY_MS * 5 + 7), [4, 5, 6]);
        assert_eq!(tag_days(0), [0, 0, 1]);
    }

    #[test]
    fn peer_id_hex_roundtrip() {
        let peer = id(0x5A);
        let hexed = peer_id_hex(&peer);
        assert_eq!(hexed.len(), 64);
        assert_eq!(peer_id_from_hex(&hexed).unwrap(), peer);
        assert!(peer_id_from_hex("zz").is_err());
        assert!(peer_id_from_hex(&"a".repeat(62)).is_err());
    }

    #[test]
    fn missing_pmk_and_relay_errors_are_readable() {
        let missing = MailboxError::MissingPmk {
            peer_id_hex: "ab".repeat(32),
        };
        assert!(missing.to_string().contains("只能在线投递"));
        let no_relay = MailboxError::NoMailboxRelay {
            peer_id_hex: "cd".repeat(32),
        };
        assert!(no_relay.to_string().contains("没有共享房间"));
        assert_eq!(
            format!("{missing:?}"),
            "MissingPmk { peer_id_hex: \"abababababababababababababababababababababababababababababababab\" }"
        );
        // 密钥的 Debug 恒为脱敏
        assert_eq!(format!("{:?}", MailboxKey::new([7u8; 32])), "MailboxKey(<redacted>)");
    }
}

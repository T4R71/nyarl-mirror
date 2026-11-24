//! 聊天历史加密存储（增量格式）
//!
//! 每条消息独立存储，避免全量重写。密钥链是房间自己的 `PqRoomKey`：
//!
//! ```text
//! history_key = HKDF(PqRoomKey[房间第 gen 代], "nyarl-history-v4" || room_id || gen_le)
//! mac_key     = HKDF(history_key, "nyarl-history-v4-mac")
//! ```
//!
//! 全局 `data_key` 不再参与历史密钥派生：拿到 `data_key` 推不出任一房间的历史密钥，
//! 拿一个房间的 `PqRoomKey` 也解不开另一个房间的历史。
//!
//! 条目布局（v4），键名 `history:msg:<room_hex>::<gen>:<seq>:<dir>`：
//!
//! ```text
//! [version:1 = 0x04][aad:45][len:4][nonce:24][ct:N][mac:32]
//! aad = room_id(32) || generation(4, le) || seq(8, le) || dir(1)
//! mac = keyed BLAKE2b-256(mac_key, 之前全部字节)
//! ```
//!
//! `dryoc` 的 XChaCha20-Poly1305 封装没有 AAD 参数，因此按仓库既有做法
//! （见 `network::transport`）改为 encrypt-then-MAC：AAD 全部进 MAC 输入，
//! 解密前先逐项比对 room/gen/seq/dir，再验 MAC，任一项不符即拒。
//! 键名里没有明文 room_id 以外的原文（room_id 本来就出现在键名里，有容器 HMAC 标签）。

use crate::app::Message;
use crate::auth::passphrase;
use crate::crypto::{kdf, sealed_box};
use crate::error::PqcError;
use crate::store::storage::AppStorage;
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::HashMap;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

/// v4 条目版本字节
const ENTRY_VERSION_V4: u8 = 0x04;
/// AAD 长度：room_id(32) + generation(4) + seq(8) + dir(1)
const ENTRY_AAD_LEN: usize = 45;
/// 条目头：version(1) + aad
const ENTRY_HEADER_LEN: usize = 1 + ENTRY_AAD_LEN;
/// 条目尾：MAC
const ENTRY_MAC_LEN: usize = 32;
/// 方向编码（进 AAD，也进键名）
const DIR_SENT: u8 = 0;
const DIR_RECEIVED: u8 = 1;
const DIR_SYSTEM: u8 = 2;
/// 旧格式（v3：`data_key` 派生、无 AAD）派生上下文前缀，只用于读旧条目与迁移
const LEGACY_HISTORY_INFO_PREFIX: &str = "nyarl-msgs-v3:";

static HISTORY_NOTICE: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

/// 取走一次性系统提示（迁移失败等同一进程只提示一次）
pub fn take_history_notice() -> Option<String> {
    HISTORY_NOTICE.lock().take()
}

fn push_notice(text: String) {
    let mut slot = HISTORY_NOTICE.lock();
    if slot.is_none() {
        *slot = Some(text);
    }
}

/// 一个房间可用于写/读历史消息的房间密钥代次集合
///
/// 派生源只有房间自己的 `PqRoomKey`：当前代写新条目，保留代用于读旧代条目。
/// 当代次的密钥被丢弃（离开/被移除/超出保留代数）时，对应条目只报错不误读。
#[derive(Clone)]
pub struct RoomHistoryKeys {
    current_generation: u32,
    current_key: Option<Zeroizing<[u8; 32]>>,
    retired: Vec<(u32, Zeroizing<[u8; 32]>)>,
}

impl RoomHistoryKeys {
    /// `retired` 为 `(代次, 密钥)`，由旧到新；与当前代次重复的项被忽略
    #[must_use]
    pub fn new(
        current_key: Option<[u8; 32]>,
        current_generation: u32,
        retired: Vec<(u32, [u8; 32])>,
    ) -> Self {
        let mut keys: Vec<(u32, Zeroizing<[u8; 32]>)> = Vec::with_capacity(retired.len());
        for (generation, key) in retired {
            if generation == current_generation
                || keys.iter().any(|(known, _)| *known == generation)
            {
                continue;
            }
            keys.push((generation, Zeroizing::new(key)));
        }
        Self {
            current_generation,
            current_key: current_key.map(Zeroizing::new),
            retired: keys,
        }
    }

    /// 当前代次（新条目用这一代）
    #[must_use]
    pub const fn current_generation(&self) -> u32 {
        self.current_generation
    }

    /// 是否至少有一个可用密钥
    #[must_use]
    pub fn has_keys(&self) -> bool {
        self.current_key.is_some() || !self.retired.is_empty()
    }

    /// 可用于解密的代次（当前代 + 保留代）
    #[must_use]
    pub fn known_generations(&self) -> Vec<u32> {
        let mut gens: Vec<u32> = self
            .retired
            .iter()
            .map(|(generation, _)| *generation)
            .collect();
        if self.current_key.is_some() {
            gens.push(self.current_generation);
        }
        gens.sort_unstable();
        gens
    }

    fn key_at(&self, generation: u32) -> Option<&[u8; 32]> {
        if generation == self.current_generation {
            return self.current_key.as_ref().map(|key| &**key);
        }
        self.retired
            .iter()
            .find(|(known, _)| *known == generation)
            .map(|(_, key)| &**key)
    }

    fn current_key_or_err(&self) -> Result<&[u8; 32], PqcError> {
        self.current_key.as_ref().map(|key| &**key).ok_or_else(|| {
            PqcError::Crypto("房间未安装 PqRoomKey，拒绝写入历史（不退回 data_key 派生）".into())
        })
    }
}

/// 方向字符串 → AAD 编码
fn dir_code(dir: &str) -> Option<u8> {
    match dir {
        "Sent" => Some(DIR_SENT),
        "Received" => Some(DIR_RECEIVED),
        "System" => Some(DIR_SYSTEM),
        _ => None,
    }
}

/// AAD 编码 → 方向字符串
fn dir_from_code(code: u8) -> Option<&'static str> {
    match code {
        DIR_SENT => Some("Sent"),
        DIR_RECEIVED => Some("Received"),
        DIR_SYSTEM => Some("System"),
        _ => None,
    }
}

/// AAD = room_id(32) || generation(4) || seq(8) || dir(1)
fn entry_aad(room_id: &[u8; 32], generation: u32, seq: u64, dir: u8) -> [u8; ENTRY_AAD_LEN] {
    let mut aad = [0u8; ENTRY_AAD_LEN];
    aad[..32].copy_from_slice(room_id);
    aad[32..36].copy_from_slice(&generation.to_le_bytes());
    aad[36..44].copy_from_slice(&seq.to_le_bytes());
    aad[44] = dir;
    aad
}

/// 条目 MAC：keyed BLAKE2b-256
fn keyed_mac(key: &[u8; 32], data: &[u8]) -> Result<[u8; 32], PqcError> {
    use blake2::digest::consts::U32;
    use blake2::digest::Mac as _;
    let mut mac = <blake2::Blake2bMac<U32> as blake2::digest::KeyInit>::new_from_slice(key)
        .map_err(|e| PqcError::Crypto(format!("history MAC key invalid: {e}")))?;
    blake2::digest::Mac::update(&mut mac, data);
    Ok(mac.finalize().into_bytes().into())
}

fn entry_keys(
    room_key: &[u8; 32],
    room_id: &[u8; 32],
    generation: u32,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), PqcError> {
    let enc_key = kdf::derive_history_key(room_key, room_id, generation)?;
    let mac_key = kdf::derive_history_mac_key(&enc_key)?;
    Ok((enc_key, mac_key))
}

/// 密封一条 v4 条目
fn seal_entry(
    room_key: &[u8; 32],
    room_id: &[u8; 32],
    generation: u32,
    seq: u64,
    dir: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, PqcError> {
    let (enc_key, mac_key) = entry_keys(room_key, room_id, generation)?;
    let sealed = sealed_box::seal(&enc_key, plaintext);
    let len = u32::try_from(plaintext.len())
        .map_err(|_e| PqcError::Format("history entry too long".into()))?;

    let mut out = Vec::with_capacity(
        ENTRY_HEADER_LEN
            .saturating_add(4)
            .saturating_add(sealed.len())
            .saturating_add(ENTRY_MAC_LEN),
    );
    out.push(ENTRY_VERSION_V4);
    out.extend_from_slice(&entry_aad(room_id, generation, seq, dir));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&sealed);
    let mac = keyed_mac(&mac_key, &out)?;
    out.extend_from_slice(&mac);
    Ok(out)
}

/// 单条条目解不开的原因
#[derive(Clone, PartialEq, Eq)]
enum EntryFailure {
    /// 条目所属代次的房间密钥已被丢弃（超出保留代数）
    GenerationNotRetained(u32),
    /// AAD 不符 / MAC 不符 / 格式不符 / 内容不符
    Rejected(String),
}

/// 打开一条 v4 条目：先逐项校验 AAD，再验 MAC，最后解密
fn open_entry(
    keys: &RoomHistoryKeys,
    room_id: &[u8; 32],
    generation: u32,
    seq: u64,
    dir: u8,
    blob: &[u8],
    key_cache: &mut HashMap<u32, (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)>,
) -> Result<Message, EntryFailure> {
    let rejected = |_why: &str| EntryFailure::Rejected(_why.to_owned());
    if blob.len() < ENTRY_HEADER_LEN + 4 + 40 + ENTRY_MAC_LEN {
        return Err(rejected("条目过短"));
    }
    let version = blob.first().copied().unwrap_or_default();
    if version != ENTRY_VERSION_V4 {
        return Err(rejected("条目版本不符"));
    }
    let expected_aad = entry_aad(room_id, generation, seq, dir);
    let actual_aad = blob
        .get(1..ENTRY_HEADER_LEN)
        .ok_or_else(|| rejected("AAD 截断"))?;
    if actual_aad.ct_eq(&expected_aad).unwrap_u8() != 1 {
        return Err(rejected("AAD 与键名/房间不符"));
    }

    let body = blob
        .get(ENTRY_HEADER_LEN..)
        .ok_or_else(|| rejected("条目截断"))?;
    let declared_len = u32::from_le_bytes(
        <[u8; 4]>::try_from(body.get(..4).ok_or_else(|| rejected("长度截断"))?)
            .map_err(|_e| rejected("长度解析失败"))?,
    );
    let mac_offset = body
        .len()
        .checked_sub(ENTRY_MAC_LEN)
        .ok_or_else(|| rejected("条目过短"))?;
    let sealed = body
        .get(4..mac_offset)
        .ok_or_else(|| rejected("密文截断"))?;
    let mac = body.get(mac_offset..).ok_or_else(|| rejected("MAC 截断"))?;
    // sealed = nonce(24) + ct(plaintext + 16 tag)
    let expected_sealed_len = usize::try_from(declared_len)
        .ok()
        .and_then(|len| len.checked_add(40));
    if expected_sealed_len != Some(sealed.len()) {
        return Err(rejected("长度与实际密文不符"));
    }

    if !key_cache.contains_key(&generation) {
        let room_key = keys
            .key_at(generation)
            .ok_or(EntryFailure::GenerationNotRetained(generation))?;
        let pair = entry_keys(room_key, room_id, generation)
            .map_err(|e| EntryFailure::Rejected(format!("密钥派生失败: {e}")))?;
        key_cache.insert(generation, pair);
    }
    let (enc_key, mac_key) = key_cache
        .get(&generation)
        .ok_or_else(|| rejected("密钥缓存缺失"))?;

    let mac_input = blob
        .get(..ENTRY_HEADER_LEN + 4 + sealed.len())
        .ok_or_else(|| rejected("条目截断"))?;
    let expected_mac = keyed_mac(&mac_key, mac_input)
        .map_err(|e| EntryFailure::Rejected(format!("MAC 计算失败: {e}")))?;
    if mac.ct_eq(&expected_mac).unwrap_u8() != 1 {
        return Err(rejected("MAC 校验失败"));
    }

    let plain =
        sealed_box::open(&enc_key, sealed).map_err(|e| rejected(&format!("解密失败: {e}")))?;
    let msg: Message =
        serde_json::from_slice(&plain).map_err(|e| rejected(&format!("JSON 解析失败: {e}")))?;
    if dir_from_code(dir) != Some(msg.dir.as_str()) {
        return Err(rejected("方向与 AAD 不符"));
    }
    Ok(msg)
}

const MAX_TX_RETRIES: usize = 3;

/// 从当前解锁的 `data_key` 派生 HKDF 实例。
///
/// 不做全局缓存，保证锁屏擦除 `CACHED_KEY` 后不会留下可继续解密历史的派生状态。
fn get_hkdf() -> Result<Hkdf<Sha256>, PqcError> {
    let master = passphrase::get_data_key()?;
    Ok(Hkdf::<Sha256>::new(None, &master))
}

/// 最大消息数，超过时删除最旧的
const MAX_MESSAGES: usize = 10000;
/// 已经全部是 v4 的房间，每隔多少条写入才重扫一次做裁剪
const PRUNE_SCAN_INTERVAL: u64 = 100;

/// 读该房间的历史计数器与「已全量 v4」标记
fn read_history_flags(
    storage: &AppStorage,
    counter_key: &str,
    ready_key: &str,
) -> Result<(u64, bool), PqcError> {
    AppStorage::ks_read(&storage.db, &storage.history_ks, |snap, ks| {
        let seq = snap
            .get(ks, counter_key.as_bytes())
            .map_err(|e| PqcError::Storage(format!("seq read: {e}")))?;
        let ready = snap
            .get(ks, ready_key.as_bytes())
            .map_err(|e| PqcError::Storage(format!("history flag read: {e}")))?
            .is_some();
        Ok((decode_seq(seq, "history seq")?, ready))
    })
}

fn decode_seq(value: Option<impl AsRef<[u8]>>, field: &str) -> Result<u64, PqcError> {
    match value {
        Some(raw) => {
            let raw = raw.as_ref();
            let bytes = raw
                .get(..8)
                .ok_or_else(|| PqcError::Storage(format!("{field} length invalid")))?;
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|e: std::array::TryFromSliceError| {
                    PqcError::Storage(format!("{field} conversion: {e}"))
                })?;
            Ok(u64::from_le_bytes(arr))
        }
        None => Ok(0),
    }
}

fn next_seq(current: Option<impl AsRef<[u8]>>, field: &str) -> Result<u64, PqcError> {
    decode_seq(current, field)?
        .checked_add(1)
        .ok_or_else(|| PqcError::Storage(format!("{field} overflow")))
}

fn is_tx_conflict(err: &PqcError) -> bool {
    match err {
        PqcError::Storage(msg) => msg.contains("conflict"),
        _ => false,
    }
}

/// 旧格式历史密钥（v3：`data_key` 派生、无 AAD），只用于读旧条目与迁移到 v4
fn derive_legacy_history_key(room_id: &[u8; 32]) -> Result<[u8; 32], PqcError> {
    let hkdf = get_hkdf()?;
    let mut key = [0u8; 32];
    let info = format!("{LEGACY_HISTORY_INFO_PREFIX}{}", hex::encode(room_id));
    hkdf.expand(info.as_bytes(), &mut key)
        .map_err(|_e| PqcError::Crypto("HKDF 派生失败".into()))?;
    Ok(key)
}

/// 条目键名的形状，从键名解出（不信任条目内容）
#[derive(Clone, Copy, Debug)]
enum EntryShape {
    /// v4：代次、序号、方向
    V4 { generation: u32, seq: u64, dir: u8 },
    /// 旧格式：只有序号
    Legacy { seq: u64 },
}

impl EntryShape {
    const fn seq(self) -> u64 {
        match self {
            Self::V4 { seq, .. } | Self::Legacy { seq } => seq,
        }
    }
}

/// v4 条目键名：`<prefix>:<gen>:<seq>:<dir>`（prefix 自带一个 ':'）
fn entry_key_name(prefix: &str, generation: u32, seq: u64, dir: u8) -> String {
    format!("{prefix}:{generation}:{seq}:{dir}")
}

fn parse_entry_shape(suffix: &[u8]) -> Option<EntryShape> {
    let text = std::str::from_utf8(suffix).ok()?;
    let body = text.strip_prefix(':').unwrap_or(text);
    let parts: Vec<&str> = body.split(':').collect();
    match parts.as_slice() {
        [seq] => Some(EntryShape::Legacy {
            seq: seq.parse().ok()?,
        }),
        [generation, seq, dir] => Some(EntryShape::V4 {
            generation: generation.parse().ok()?,
            seq: seq.parse().ok()?,
            dir: dir.parse().ok()?,
        }),
        _ => None,
    }
}

type KvResult = Result<Vec<(Vec<u8>, Vec<u8>)>, PqcError>;

/// 读取 history keyspace 所有匹配前缀的条目
fn scan_history_prefix(storage: &AppStorage, prefix: &[u8]) -> KvResult {
    AppStorage::ks_read(&storage.db, &storage.history_ks, |s, ks| {
        let items: Vec<(Vec<u8>, Vec<u8>)> = s
            .prefix(ks, prefix)
            .map(|item| -> Result<_, PqcError> {
                let (k, v) = item
                    .into_inner()
                    .map_err(|e| PqcError::Storage(format!("iter: {e}")))?;
                Ok((k.as_ref().to_vec(), v.as_ref().to_vec()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(items)
    })
}

/// 读取 notes keyspace 所有匹配前缀的条目
fn scan_notes_prefix(storage: &AppStorage, prefix: &[u8]) -> KvResult {
    AppStorage::ks_read(&storage.db, &storage.notes_ks, |s, ks| {
        let items: Vec<(Vec<u8>, Vec<u8>)> = s
            .prefix(ks, prefix)
            .map(|item| -> Result<_, PqcError> {
                let (k, v) = item
                    .into_inner()
                    .map_err(|e| PqcError::Storage(format!("iter: {e}")))?;
                Ok((k.as_ref().to_vec(), v.as_ref().to_vec()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(items)
    })
}

/// 追加单条消息到指定房间（v4），并把该房间遗留的旧格式条目就地迁移为 v4
///
/// 密钥来自房间自己的 `PqRoomKey`（`keys`）；没有可用房间密钥时直接报错，
/// 不退回 `data_key` 派生。旧格式条目迁移失败时保留原条目不动，只给一次系统提示。
///
/// 返回本次写入使用的代次。
///
/// # Errors
///
/// 房间没有可用 `PqRoomKey`、条目格式不受支持、存储操作失败时返回 `PqcError`。
pub fn append_message(
    storage: &AppStorage,
    msg: &Message,
    room_id: &[u8; 32],
    keys: &RoomHistoryKeys,
) -> Result<u32, PqcError> {
    let generation = keys.current_generation();
    let room_key = *keys.current_key_or_err()?;
    let dir = dir_code(&msg.dir)
        .ok_or_else(|| PqcError::Format(format!("未知的消息方向: {}", msg.dir)))?;
    let json = serde_json::to_string(msg)
        .map_err(|e| PqcError::Format(format!("JSON 序列化失败: {e}")))?;

    let room_hex = hex::encode(room_id);
    let prefix = format!("history:msg:{room_hex}:");
    let counter_key = format!("history:next_seq:{room_hex}");
    let ready_key = format!("history:v4_ready:{room_hex}");

    // 只有该房间还没全量转成 v4、或到了裁剪窗口时才扫条目：正常写入不是 O(n)。
    let (stored_seq, ready) = read_history_flags(storage, &counter_key, &ready_key)?;
    let next_guess = stored_seq.saturating_add(1);
    let max_messages = u64::try_from(MAX_MESSAGES)
        .map_err(|e| PqcError::Storage(format!("max messages conversion: {e}")))?;
    let needs_prune = next_guess >= max_messages && next_guess % PRUNE_SCAN_INTERVAL == 0;
    let scan_now = !ready || needs_prune;

    let existing = if scan_now {
        scan_history_prefix(storage, prefix.as_bytes())?
    } else {
        Vec::new()
    };
    let legacy_key = if scan_now {
        derive_legacy_history_key(room_id).ok()
    } else {
        None
    };
    let mut migration_writes: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut prunable: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut occupied_v4_seq: Vec<u64> = Vec::new();
    let mut max_existing_seq = 0u64;
    let mut migrated = 0usize;
    let mut migration_failed = 0usize;

    for (entry_key, entry_value) in &existing {
        let Some(suffix) = entry_key.get(prefix.len()..) else {
            continue;
        };
        let Some(shape) = parse_entry_shape(suffix) else {
            crate::dlog!("[history] 无法解析条目键名 {suffix:?}");
            continue;
        };
        prunable.push((shape.seq(), entry_key.clone()));
        max_existing_seq = max_existing_seq.max(shape.seq());
        let EntryShape::V4 { seq, .. } = shape else {
            let Some(legacy_key) = legacy_key.as_ref() else {
                migration_failed = migration_failed.saturating_add(1);
                continue;
            };
            let Ok(plain) = sealed_box::open(legacy_key, entry_value) else {
                migration_failed = migration_failed.saturating_add(1);
                continue;
            };
            let Ok(old_msg) = serde_json::from_slice::<Message>(&plain) else {
                migration_failed = migration_failed.saturating_add(1);
                continue;
            };
            let Some(old_dir) = dir_code(&old_msg.dir) else {
                migration_failed = migration_failed.saturating_add(1);
                continue;
            };
            let Ok(blob) = seal_entry(&room_key, room_id, generation, shape.seq(), old_dir, &plain)
            else {
                migration_failed = migration_failed.saturating_add(1);
                continue;
            };
            migration_writes.push((
                entry_key.clone(),
                entry_key_name(&prefix, generation, shape.seq(), old_dir).into_bytes(),
                blob,
            ));
            migrated = migrated.saturating_add(1);
            continue;
        };
        occupied_v4_seq.push(seq);
    }

    // 迁移目标序号已被 v4 条目占用的旧条目不动（避免同序号双份）。
    migration_writes.retain(|(old_key, _, _)| {
        let Some(suffix) = old_key.get(prefix.len()..) else {
            return false;
        };
        match parse_entry_shape(suffix) {
            Some(EntryShape::Legacy { seq }) => !occupied_v4_seq.contains(&seq),
            _ => true,
        }
    });

    let mut last_err: Option<PqcError> = None;
    let mut failure: Option<PqcError> = None;
    for _attempt in 0..MAX_TX_RETRIES {
        let write_result = AppStorage::ks_write(&storage.db, &storage.history_ks, |tx, ks| {
            let current = tx
                .get(ks, counter_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("seq read: {e}")))?;
            let seq = next_seq(current, "history seq")?.max(max_existing_seq.saturating_add(1));
            let msg_key = entry_key_name(&prefix, generation, seq, dir);
            let blob = seal_entry(&room_key, room_id, generation, seq, dir, json.as_bytes())?;

            tx.insert(ks, counter_key.as_bytes(), seq.to_le_bytes());
            tx.insert(ks, msg_key.as_bytes(), &blob);

            // 旧格式 -> v4：只在新条目落地后同一事务里替换，失败则旧条目原样保留。
            for (old_key, new_key, blob) in &migration_writes {
                tx.insert(ks, new_key, blob);
                tx.remove(ks, old_key);
            }

            if usize::try_from(seq).ok().is_some_and(|n| n >= MAX_MESSAGES) {
                let oldest = seq.saturating_sub(max_messages);
                for (entry_seq, entry_key) in &prunable {
                    if *entry_seq == oldest {
                        tx.remove(ks, entry_key);
                    }
                }
            }
            // 本次扫过且没有遗留旧格式条目：之后写入不再付扫描代价。
            if !ready {
                tx.insert(ks, ready_key.as_bytes(), &[1u8]);
            }

            Ok(())
        });

        match write_result {
            Ok(()) => {
                if migration_failed > 0 {
                    push_notice(format!(
                        "有 {migration_failed} 条旧格式历史消息无法迁移到新格式，已保留原样（未删数据）"
                    ));
                }
                if migrated > 0 {
                    crate::dlog!("[history] 已迁移 {migrated} 条旧格式条目到 v4");
                }
                return Ok(generation);
            }
            Err(err) if is_tx_conflict(&err) => {
                last_err = Some(err);
            }
            Err(err) => {
                failure = Some(err);
                break;
            }
        }
    }

    if let Some(err) = failure {
        return Err(err);
    }
    Err(last_err.unwrap_or_else(|| PqcError::Storage("history append conflict".into())))
}

// ---- 自我便签（Note to Self）永久存储 ----

const NOTE_PREFIX: &[u8] = b"note:msg:";
const NOTE_COUNTER: &[u8] = b"note:next_seq";

fn derive_note_key() -> Result<[u8; 32], PqcError> {
    let hkdf = get_hkdf()?;
    let mut key = [0u8; 32];
    let info = b"nyarl-notes-v2";
    hkdf.expand(info, &mut key)
        .map_err(|_e| PqcError::Crypto("note HKDF derive failed".into()))?;
    Ok(key)
}

/// # Errors
///
/// 存储操作失败时返回 `PqcError`。
///
/// # Panics
///
/// 当数据库返回的序列号长度不足 8 字节或序列号溢出时 panic。
pub fn append_note(storage: &AppStorage, msg: &Message) -> Result<(), PqcError> {
    let key = derive_note_key()?;
    let json =
        serde_json::to_string(msg).map_err(|e| PqcError::Format(format!("JSON serialize: {e}")))?;
    let encrypted = sealed_box::seal(&key, json.as_bytes());

    let mut last_err: Option<PqcError> = None;
    for _attempt in 0..MAX_TX_RETRIES {
        let write_result = AppStorage::ks_write(&storage.db, &storage.notes_ks, |tx, ks| {
            let current = tx
                .get(ks, NOTE_COUNTER)
                .map_err(|e| PqcError::Storage(format!("note seq: {e}")))?;
            let seq = next_seq(current, "note seq")?;
            let msg_key = format!("note:msg:{seq}");

            tx.insert(ks, NOTE_COUNTER, seq.to_le_bytes());
            tx.insert(ks, msg_key.as_bytes(), &encrypted);
            Ok(())
        });

        match write_result {
            Ok(()) => return Ok(()),
            Err(err) if is_tx_conflict(&err) => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }

    Err(last_err.unwrap_or_else(|| PqcError::Storage("note append conflict".into())))
}

/// # Errors
///
/// 存储操作失败时返回 `PqcError`。
///
/// # Panics
///
/// 当前缀切割失败时 panic。
pub fn load_notes(storage: &AppStorage) -> Result<Vec<Message>, PqcError> {
    let items = scan_notes_prefix(storage, NOTE_PREFIX)?;
    let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
    for (k, v) in &items {
        if let Ok(seq_str) = String::from_utf8(
            k.get(NOTE_PREFIX.len()..)
                .ok_or(PqcError::Storage("note prefix cut".into()))?
                .to_vec(),
        ) {
            if let Ok(seq) = seq_str.parse::<u64>() {
                entries.push((seq, v.clone()));
            }
        }
    }

    entries.sort_by_key(|(seq, _)| *seq);

    let key = derive_note_key()?;
    let mut msgs = Vec::with_capacity(entries.len());
    for (_seq, encrypted) in entries {
        if let Ok(plain) = sealed_box::open(&key, &encrypted) {
            if let Ok(msg) = serde_json::from_slice::<Message>(&plain) {
                msgs.push(msg);
            }
        }
    }
    Ok(msgs)
}

/// 一个房间的历史读取结果
pub struct RoomHistory {
    /// 解出的消息（旧格式条目也算）
    pub messages: Vec<Message>,
    /// 这些代次的房间密钥已不在（超出保留代数），对应条目明确报错而未解
    pub missing_generations: Vec<u32>,
    /// AAD / MAC / 格式校验失败或旧格式解不开的条目数
    pub rejected_entries: usize,
    /// 走旧格式（`data_key` 派生、无 AAD）只读路径解出的条目数
    pub legacy_entries: usize,
}

impl RoomHistory {
    /// 是否有读不出来的条目（供调用方给一次系统提示）
    #[must_use]
    pub fn has_gaps(&self) -> bool {
        !self.missing_generations.is_empty() || self.rejected_entries > 0
    }
}

/// 读一个房间的历史：v4 条目按条目记录的代次选密钥并校验 AAD/MAC，
/// 旧格式条目走保留的只读路径（下次写入时再迁移）。
///
/// # Errors
///
/// 存储操作失败时返回 `PqcError`。单条条目解不开不算错误，
/// 而是计入 [`RoomHistory::missing_generations`] / [`RoomHistory::rejected_entries`]。
pub fn load_room_messages(
    storage: &AppStorage,
    room_id: &[u8; 32],
    keys: &RoomHistoryKeys,
) -> Result<RoomHistory, PqcError> {
    let room_hex = hex::encode(room_id);
    let prefix = format!("history:msg:{room_hex}:");
    let prefix_bytes = prefix.as_bytes().to_vec();

    let items = scan_history_prefix(storage, &prefix_bytes)?;
    let mut entries: Vec<(u64, EntryShape, Vec<u8>)> = Vec::new();
    for (key, value) in items {
        let Some(suffix) = key.get(prefix_bytes.len()..) else {
            crate::dlog!("[history] 条目键名截断");
            continue;
        };
        let Some(shape) = parse_entry_shape(suffix) else {
            crate::dlog!("[history] 条目键名无法解析 {suffix:?}");
            continue;
        };
        entries.push((shape.seq(), shape, value));
    }
    entries.sort_by_key(|(seq, _, _)| *seq);

    let legacy_key = derive_legacy_history_key(room_id).ok();
    let mut key_cache: HashMap<u32, (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)> = HashMap::new();
    let mut history = RoomHistory {
        messages: Vec::with_capacity(entries.len()),
        missing_generations: Vec::new(),
        rejected_entries: 0,
        legacy_entries: 0,
    };

    for (_seq, shape, blob) in entries {
        match shape {
            EntryShape::V4 {
                generation,
                seq,
                dir,
            } => match open_entry(keys, room_id, generation, seq, dir, &blob, &mut key_cache) {
                Ok(msg) => history.messages.push(msg),
                Err(EntryFailure::GenerationNotRetained(generation)) => {
                    crate::dlog!(
                        "[history] 条目序号 {seq} 属于第 {generation} 代，该代房间密钥未保留（超出保留代数），拒绝猜测"
                    );
                    if !history.missing_generations.contains(&generation) {
                        history.missing_generations.push(generation);
                    }
                }
                Err(EntryFailure::Rejected(why)) => {
                    crate::dlog!("[history] 条目序号 {seq} 校验失败: {why}");
                    history.rejected_entries = history.rejected_entries.saturating_add(1);
                }
            },
            EntryShape::Legacy { seq } => {
                let plain = legacy_key
                    .as_ref()
                    .ok_or_else(|| PqcError::Crypto("旧格式历史密钥不可用".into()))
                    .and_then(|key| sealed_box::open(key, &blob));
                match plain.and_then(|plain| {
                    serde_json::from_slice::<Message>(&plain)
                        .map_err(|e| PqcError::Format(format!("旧格式条目 JSON: {e}")))
                }) {
                    Ok(msg) => {
                        history.legacy_entries = history.legacy_entries.saturating_add(1);
                        history.messages.push(msg);
                    }
                    Err(e) => {
                        crate::dlog!("[history] 旧格式条目序号 {seq} 读不出: {e}");
                        history.rejected_entries = history.rejected_entries.saturating_add(1);
                    }
                }
            }
        }
    }

    Ok(history)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::types::MsgDir;
    use crate::auth::passphrase;
    use std::ops::Deref;
    use tempfile::TempDir;

    struct TestStorage {
        storage: AppStorage,
        _temp_dir: TempDir,
    }

    impl Deref for TestStorage {
        type Target = AppStorage;

        fn deref(&self) -> &Self::Target {
            &self.storage
        }
    }

    fn setup_test_storage() -> TestStorage {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(&temp_dir.path().to_string_lossy()).unwrap();
        TestStorage {
            storage,
            _temp_dir: temp_dir,
        }
    }

    const ROOM_KEY_A: [u8; 32] = [0x51u8; 32];
    const ROOM_KEY_B: [u8; 32] = [0x52u8; 32];

    fn keys_for(key: [u8; 32], generation: u32) -> RoomHistoryKeys {
        RoomHistoryKeys::new(Some(key), generation, Vec::new())
    }

    fn text_msg(dir: MsgDir, text: &str) -> Message {
        Message::from_parts(dir, "Me", text, "time".to_string())
    }

    fn prefix_of(room_id: &[u8; 32]) -> String {
        format!("history:msg:{}:", hex::encode(room_id))
    }

    fn put_raw_entry(storage: &AppStorage, key: &str, blob: &[u8]) {
        AppStorage::ks_write(&storage.db, &storage.history_ks, |tx, ks| {
            tx.insert(ks, key.as_bytes(), blob);
            Ok(())
        })
        .unwrap();
    }

    #[allow(clippy::indexing_slicing)]
    #[test]
    fn test_append_and_load() {
        let _guard = passphrase::cached_key_test_lock();
        // 设置 CACHED_KEY（绕过 Argon2id）
        let test_key = [0x42u8; 32];
        passphrase::set_cached_key_for_test(test_key);

        // 验证 get_data_key 可工作
        let dk = passphrase::get_data_key().expect("data_key should be available");
        assert_eq!(dk, test_key, "data_key should match test key");

        // 验证房间密钥驱动的派生可工作
        let room_id = [0xAAu8; 32];
        let keys = keys_for(ROOM_KEY_A, 0);
        let hk = crate::crypto::kdf::derive_history_key(&ROOM_KEY_A, &room_id, 0)
            .expect("history key should derive");
        eprintln!("derive_history_key OK, len={}", hk.len());

        // 创建测试存储
        let storage = setup_test_storage();
        eprintln!("storage created");

        // 写入消息
        let msg = Message::from_parts(
            MsgDir::Sent,
            "Me",
            "hello world",
            "2024-01-01 00:00:00".to_string(),
        );
        append_message(&storage, &msg, &room_id, &keys).expect("append should succeed");
        eprintln!("append OK");

        // 读取回来
        let loaded = load_room_messages(&storage, &room_id, &keys)
            .expect("load should succeed")
            .messages;
        assert_eq!(loaded.len(), 1, "should have 1 message after first append");
        assert_eq!(loaded[0].text, "hello world");

        // 再写一条
        let msg2 = Message::from_parts(
            MsgDir::Sent,
            "Me",
            "second message",
            "2024-01-01 00:00:01".to_string(),
        );
        append_message(&storage, &msg2, &room_id, &keys).expect("append 2 should succeed");
        eprintln!("append 2 OK");

        let loaded2 = load_room_messages(&storage, &room_id, &keys)
            .expect("load 2 should succeed")
            .messages;
        eprintln!("loaded2 {} messages", loaded2.len());
        assert_eq!(
            loaded2.len(),
            2,
            "should have 2 messages after second append"
        );
        assert_eq!(loaded2[0].text, "hello world");
        assert_eq!(loaded2[1].text, "second message");
    }

    #[test]
    fn test_prefix_scan_after_append() {
        let _guard = passphrase::cached_key_test_lock();
        use std::io::Write;
        let mut log = Vec::new();

        let test_key = [0x42u8; 32];
        passphrase::set_cached_key_for_test(test_key);

        let storage = setup_test_storage();
        let room_id = [0xBBu8; 32];
        let room_hex = hex::encode(room_id);
        let keys = keys_for(ROOM_KEY_A, 0);

        writeln!(log, "room_hex={}", room_hex).unwrap();

        // 写 3 条消息
        for i in 0..3 {
            let msg =
                Message::from_parts(MsgDir::Sent, "Me", &format!("msg{}", i), "time".to_string());
            append_message(&storage, &msg, &room_id, &keys).unwrap();
            writeln!(log, "appended msg{}", i).unwrap();
        }

        // 直接用 scan_history_prefix 检查
        let prefix = format!("history:msg:{room_hex}:");
        writeln!(log, "scan prefix='{}'", prefix).unwrap();

        match scan_history_prefix(&storage, prefix.as_bytes()) {
            Ok(items) => {
                writeln!(log, "scan found {} items", items.len()).unwrap();
                for (k, _) in &items {
                    writeln!(log, "  key_bytes={:?}", k).unwrap();
                    writeln!(log, "  key_str={:?}", std::str::from_utf8(k)).unwrap();
                }
                assert_eq!(items.len(), 3, "should find 3 messages");
            }
            Err(e) => {
                writeln!(log, "scan ERROR: {:?}", e).unwrap();
                panic!("scan failed: {:?}", e);
            }
        }

        // 用 load_room_messages 验证
        match load_room_messages(&storage, &room_id, &keys) {
            Ok(loaded) => {
                writeln!(
                    log,
                    "load_room_messages returned {} messages",
                    loaded.messages.len()
                )
                .unwrap();
                for m in &loaded.messages {
                    writeln!(log, "  msg: {:?}", m.text).unwrap();
                }
                assert_eq!(loaded.messages.len(), 3, "load should return 3");
            }
            Err(e) => {
                writeln!(log, "load ERROR: {:?}", e).unwrap();
                panic!("load failed: {:?}", e);
            }
        }
    }

    // ---- 跨进程持久化测试 ----

    #[test]
    fn test_cross_open_persistence() {
        let _guard = passphrase::cached_key_test_lock();
        let test_key = [0x42u8; 32];
        passphrase::set_cached_key_for_test(test_key);

        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().to_string_lossy().into_owned();
        let room_id = [0xCCu8; 32];
        let keys = keys_for(ROOM_KEY_A, 0);

        // 第1阶段：打开、写入、关闭
        {
            let storage = AppStorage::open(&path).unwrap();
            let msg =
                Message::from_parts(MsgDir::Sent, "Me", "persistent hello", "time".to_string());
            append_message(&storage, &msg, &room_id, &keys).unwrap();
            // storage 在此 drop，数据库关闭
        }

        // 第2阶段：重新打开、读取
        {
            passphrase::set_cached_key_for_test(test_key);
            let storage = AppStorage::open(&path).unwrap();
            let loaded = load_room_messages(&storage, &room_id, &keys)
                .unwrap()
                .messages;
            assert_eq!(loaded.len(), 1, "should persist across open/close");
            assert_eq!(loaded.first().unwrap().text, "persistent hello");
        }
    }

    #[test]
    fn two_rooms_cannot_read_each_other() {
        let _guard = passphrase::cached_key_test_lock();
        passphrase::set_cached_key_for_test([0x42u8; 32]);
        let storage = setup_test_storage();
        let room_a = [0xDDu8; 32];
        let room_b = [0xDEu8; 32];
        let keys_a = keys_for(ROOM_KEY_A, 0);
        let keys_b = keys_for(ROOM_KEY_B, 0);

        append_message(
            &storage,
            &text_msg(MsgDir::Sent, "a-secret"),
            &room_a,
            &keys_a,
        )
        .unwrap();
        append_message(
            &storage,
            &text_msg(MsgDir::Sent, "b-secret"),
            &room_b,
            &keys_b,
        )
        .unwrap();

        let a = load_room_messages(&storage, &room_a, &keys_a).unwrap();
        assert_eq!(a.messages.len(), 1);
        assert_eq!(a.messages[0].text, "a-secret");
        assert_eq!(a.rejected_entries, 0);

        // 用房间 B 的密钥解房间 A 的条目：一条也解不出
        let crossed = load_room_messages(&storage, &room_a, &keys_b).unwrap();
        assert!(crossed.messages.is_empty(), "房间 B 的密钥不得解开房间 A");
        assert_eq!(crossed.rejected_entries, 1);

        // 房间 B 用自己的密钥仍可读
        let b = load_room_messages(&storage, &room_b, &keys_b).unwrap();
        assert_eq!(b.messages.len(), 1);
        assert_eq!(b.messages[0].text, "b-secret");
    }

    #[test]
    fn tampered_seq_or_generation_is_rejected() {
        let _guard = passphrase::cached_key_test_lock();
        passphrase::set_cached_key_for_test([0x42u8; 32]);
        let storage = setup_test_storage();
        let room = [0xDFu8; 32];
        let prefix = prefix_of(&room);
        let keys = keys_for(ROOM_KEY_A, 0);

        append_message(&storage, &text_msg(MsgDir::Sent, "tamper-me"), &room, &keys).unwrap();
        let items = scan_history_prefix(&storage, prefix.as_bytes()).unwrap();
        assert_eq!(items.len(), 1);
        let (key, blob) = items.first().cloned().unwrap();

        // 1. 拷成另一条序号后篡改 AAD 里的 seq 字节
        let mut tampered = blob.clone();
        tampered[1 + 36] ^= 0x01;
        put_raw_entry(
            &storage,
            &String::from_utf8(key.clone()).unwrap(),
            &tampered,
        );
        let after_seq = load_room_messages(&storage, &room, &keys).unwrap();
        assert!(after_seq.messages.is_empty(), "篡改 seq 后不得解出");
        assert_eq!(after_seq.rejected_entries, 1);

        // 2. 篡改 AAD 里的 generation 字节
        let mut tampered = blob.clone();
        tampered[1 + 32] ^= 0x01;
        put_raw_entry(
            &storage,
            &String::from_utf8(key.clone()).unwrap(),
            &tampered,
        );
        let after_gen = load_room_messages(&storage, &room, &keys).unwrap();
        assert!(after_gen.messages.is_empty(), "篡改 generation 后不得解出");
        assert_eq!(after_gen.rejected_entries, 1);

        // 3. 键名改成下一代的同序号条目（内容还是第 0 代）：键名与 AAD 不符，必须拒
        put_raw_entry(&storage, &String::from_utf8(key.clone()).unwrap(), &blob);
        let renamed = entry_key_name(&prefix, 1, 1, DIR_SENT);
        put_raw_entry(&storage, &renamed, &blob);
        let after_rename = load_room_messages(&storage, &room, &keys).unwrap();
        assert_eq!(after_rename.messages.len(), 1, "只应解出原本那条");
        assert_eq!(after_rename.rejected_entries, 1);
        assert!(after_rename.missing_generations.is_empty());

        // 4. 真正的第 1 代条目，但本地没有第 1 代密钥：明确报缺，不得猜
        let gen1_json = serde_json::to_string(&text_msg(MsgDir::Sent, "gen1-real")).unwrap();
        let gen1_blob =
            seal_entry(&ROOM_KEY_B, &room, 1, 2, DIR_SENT, gen1_json.as_bytes()).unwrap();
        put_raw_entry(
            &storage,
            &entry_key_name(&prefix, 1, 2, DIR_SENT),
            &gen1_blob,
        );
        let after_gen1 = load_room_messages(&storage, &room, &keys).unwrap();
        assert_eq!(after_gen1.messages.len(), 1);
        assert_eq!(after_gen1.missing_generations, vec![1]);
        assert!(after_gen1.has_gaps());

        // 5. 换成带第 1 代密钥的集合就能读
        let with_gen1 = RoomHistoryKeys::new(Some(ROOM_KEY_A), 0, vec![(1, ROOM_KEY_B)]);
        let readable = load_room_messages(&storage, &room, &with_gen1).unwrap();
        assert_eq!(readable.messages.len(), 2);
        assert!(readable.missing_generations.is_empty());

        // 6. 恢复原条目后能正常解出（证否前面的失败是篡改引起的）
        put_raw_entry(&storage, &String::from_utf8(key).unwrap(), &blob);
        let restored = load_room_messages(&storage, &room, &with_gen1).unwrap();
        assert_eq!(restored.messages.len(), 2);
        assert_eq!(restored.messages[0].text, "tamper-me");
        assert_eq!(restored.messages[1].text, "gen1-real");
    }

    #[test]
    fn test_append_message_sets_counter_and_message_together() {
        let _guard = passphrase::cached_key_test_lock();
        passphrase::set_cached_key_for_test([0x24u8; 32]);

        let storage = setup_test_storage();
        let room_id = [0xEEu8; 32];
        let room_hex = hex::encode(room_id);
        let counter_key = format!("history:next_seq:{room_hex}");
        let msg_prefix = format!("history:msg:{room_hex}:");
        let msg = Message::from_parts(MsgDir::Sent, "Me", "atomic", "time".to_string());

        append_message(&storage, &msg, &room_id, &keys_for(ROOM_KEY_A, 0)).unwrap();

        let counter = AppStorage::ks_read(&storage.db, &storage.history_ks, |snap, ks| {
            snap.get(ks, counter_key.as_bytes())
                .map_err(|e| PqcError::Storage(format!("counter read: {e}")))
        })
        .unwrap();
        assert_eq!(decode_seq(counter, "history seq").unwrap(), 1);

        let items = scan_history_prefix(&storage, msg_prefix.as_bytes()).unwrap();
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn test_invalid_counter_returns_error() {
        let _guard = passphrase::cached_key_test_lock();
        passphrase::set_cached_key_for_test([0x35u8; 32]);

        let storage = setup_test_storage();
        let room_id = [0xEFu8; 32];
        let room_hex = hex::encode(room_id);
        let counter_key = format!("history:next_seq:{room_hex}");

        AppStorage::ks_write(&storage.db, &storage.history_ks, |tx, ks| {
            tx.insert(ks, counter_key.as_bytes(), [1u8, 2u8, 3u8]);
            Ok(())
        })
        .unwrap();

        let msg = Message::from_parts(MsgDir::Sent, "Me", "bad counter", "time".to_string());
        let err = append_message(&storage, &msg, &room_id, &keys_for(ROOM_KEY_A, 0)).unwrap_err();
        match err {
            PqcError::Storage(text) => assert!(text.contains("history seq")),
            other => panic!("unexpected error: {other:?}"),
        }

        let items =
            scan_history_prefix(&storage, format!("history:msg:{room_hex}:").as_bytes()).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn legacy_entry_is_readable_and_migrated_on_write() {
        let _guard = passphrase::cached_key_test_lock();
        passphrase::set_cached_key_for_test([0x42u8; 32]);
        let storage = setup_test_storage();
        let room = [0xE0u8; 32];
        let prefix = prefix_of(&room);
        let keys = keys_for(ROOM_KEY_A, 0);

        // 造一条旧格式条目：data_key 派生、无 AAD、键名只带序号
        let legacy_key = derive_legacy_history_key(&room).unwrap();
        let old = text_msg(MsgDir::Sent, "old-format");
        let json = serde_json::to_string(&old).unwrap();
        put_raw_entry(
            &storage,
            &format!("{prefix}:1"),
            &sealed_box::seal(&legacy_key, json.as_bytes()),
        );

        // 只读路径能读出来
        let history = load_room_messages(&storage, &room, &keys).unwrap();
        assert_eq!(history.messages.len(), 1);
        assert_eq!(history.legacy_entries, 1);
        assert_eq!(history.messages[0].text, "old-format");

        // 新写入时迁移为 v4：同一条消息继续可读，旧键名不再存在
        append_message(
            &storage,
            &text_msg(MsgDir::Received, "new-msg"),
            &room,
            &keys,
        )
        .unwrap();
        let items = scan_history_prefix(&storage, prefix.as_bytes()).unwrap();
        let shapes: Vec<EntryShape> = items
            .iter()
            .map(|(key, _)| parse_entry_shape(&key[prefix.len()..]).expect("目录项形状"))
            .collect();
        assert!(
            shapes
                .iter()
                .all(|shape| matches!(shape, EntryShape::V4 { .. })),
            "旧格式键名应当已被替换: {shapes:?}"
        );

        let migrated = load_room_messages(&storage, &room, &keys).unwrap();
        assert_eq!(migrated.legacy_entries, 0);
        assert_eq!(migrated.messages.len(), 2);
        assert_eq!(migrated.messages[0].text, "old-format");
        assert_eq!(migrated.messages[1].text, "new-msg");
    }

    #[test]
    fn dropping_room_key_blocks_new_and_existing_entries() {
        let _guard = passphrase::cached_key_test_lock();
        passphrase::set_cached_key_for_test([0x42u8; 32]);
        let storage = setup_test_storage();
        let room = [0xE1u8; 32];
        let prefix = prefix_of(&room);
        let keys = keys_for(ROOM_KEY_A, 0);

        append_message(
            &storage,
            &text_msg(MsgDir::Sent, "before-drop"),
            &room,
            &keys,
        )
        .unwrap();

        // 丢掉房间密钥（离开/被移除）：空集
        let dropped = RoomHistoryKeys::new(None, 0, Vec::new());
        let err = append_message(
            &storage,
            &text_msg(MsgDir::Sent, "after-drop"),
            &room,
            &dropped,
        )
        .unwrap_err();
        assert!(
            format!("{err:?}").contains("PqRoomKey"),
            "无房间密钥时必须报错而不是退回 data_key: {err:?}"
        );

        let history = load_room_messages(&storage, &room, &dropped).unwrap();
        assert!(history.messages.is_empty(), "无房间密钥时解不出任何条目");
        assert_eq!(history.missing_generations, vec![0]);

        // 条目本身没被删（不丢数据）
        assert_eq!(
            scan_history_prefix(&storage, prefix.as_bytes())
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn entries_are_read_by_recorded_generation() {
        let _guard = passphrase::cached_key_test_lock();
        passphrase::set_cached_key_for_test([0x42u8; 32]);
        let storage = setup_test_storage();
        let room = [0xE2u8; 32];

        append_message(
            &storage,
            &text_msg(MsgDir::Sent, "gen0"),
            &room,
            &keys_for(ROOM_KEY_A, 0),
        )
        .unwrap();

        // 轮换到第 1 代，保留第 0 代
        let rotated = RoomHistoryKeys::new(Some(ROOM_KEY_B), 1, vec![(0, ROOM_KEY_A)]);
        let kept = load_room_messages(&storage, &room, &rotated).unwrap();
        assert_eq!(kept.messages.len(), 1);
        assert!(kept.missing_generations.is_empty());

        let used_generation = append_message(
            &storage,
            &text_msg(MsgDir::Received, "gen1"),
            &room,
            &rotated,
        )
        .unwrap();
        assert_eq!(used_generation, 1, "新条目写当前代");
        let both = load_room_messages(&storage, &room, &rotated).unwrap();
        assert_eq!(both.messages.len(), 2);

        // 超出保留代数：第 0 代已丢，明确报缺而不是误读
        let only_current = RoomHistoryKeys::new(Some(ROOM_KEY_B), 1, Vec::new());
        let gap = load_room_messages(&storage, &room, &only_current).unwrap();
        assert_eq!(gap.messages.len(), 1);
        assert_eq!(gap.messages[0].text, "gen1");
        assert_eq!(gap.missing_generations, vec![0]);
        assert!(gap.has_gaps());
    }
}

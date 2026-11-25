//! 单文件加密容器 —— 本地存储后端
//!
//! ## 文件布局
//!
//! ```text
//! [0, 512)       定长头部
//!   [0]           flags         bit0=真库密钥槽已建立  bit1=设备因子已建立
//!   [1, 49)       槽 A（真库）  16 字节 salt + 32 字节 verifier
//!   [49, 97)      槽 B（假库）  同上
//!   [97, 99)      device_len    设备因子密封块长度
//!   [99, 512)     device_area   密封块（TPM 输出，不透明）+ 随机填充
//! [1024, ...)    定长页日志，每页 4096 字节
//! ```
//!
//! 两个密钥槽等长、建库时都预分配：未使用的槽是 48 字节 CSPRNG 随机，已使用
//! 的槽是随机 salt 加 HKDF 输出的 verifier，二者在字节层面同分布，也没有任何
//! 一位表示「这个槽被用了」。所以文件本身看不出存在几个库、更看不出哪个是真
//! 库；`/duress set` 只把槽 B 的 48 字节从随机换成一枚新的随机 salt 加新
//! verifier，文件长度与其余字节完全不变。头部没有魔数、没有零区、没有版本串。
//!
//! ### 头部尾部：链锚与头部 MAC
//!
//! ```text
//! [0, 99)         flags + 两个密钥槽 + device_len（同 v2）
//! [99, 872)       设备因子区（密封块 + 随机填充）
//! [872, 992)      三个区的链锚，每区 40 字节：掩码后的页号(8) || 链尾(32)
//! [992, 1024)     头部 MAC（认证区密钥的 keyed HMAC-SHA256）
//! ```
//!
//! 链锚的 40 字节写入时把「该区最后一页的物理页号」与链尾前 8 字节异或，所以
//! 无论这个区用没用过，读出来都是均匀随机值：看不出某一区是否存在。锚旁边另有
//! 每区 32 字节的「锚已建立」标签，取值是 `HKDF(区密钥, "…anchor-tag…")`；
//! 未建立时是一段 CSPRNG 随机，二者同分布，同样不泄露任何一区的状态。头部 MAC
//! 用认证区（设备因子）派生密钥，覆盖除自身之外的全部头部字节——改 salt、改
//! 页数、改锚都会在打开时报错。
//!
//! 旧版头部（v1，320 字节单槽；v2，512 字节双槽但无链锚与 MAC）在打开时按文件
//! 长度识别并升级到本版：页内容原样平移到新偏移（页号不变，所以不需要任何区
//! 密钥），临时文件 + 原子替换。升级后的锚是随机的（「未建立」），首次扫描把
//! 实际链尾写进锚，从此该区受回滚检测保护。
//!
//! ## 页
//!
//! 每页恰好 4096 字节：
//!
//! ```text
//! [0, 24)     nonce
//! [24, 56)    prev_page_hash = 同区前一页的链值（明文，供「这一页属不属于本链」判定）
//! [56, 4080)  XChaCha20-Poly1305 密文（明文 4024 字节）
//! [4080, 4096) 认证标签
//! ```
//!
//! 区标识 0 = 设备区、1 = 真库区、2 = 假库区；同一条页日志上两个库的页交错
//! 存放，页的区标识在 AEAD 明文里，不看密钥无法把页归到某个库。页密钥由
//! **区密钥 + 区标识 + 页号**经 HKDF-SHA256 派生：
//!
//! ```text
//! page_key  = HKDF(region_key, "nyarl-container-page-v1" || region || page_no)
//! chain_key = HKDF(region_key, "nyarl-container-page-chain-v1")
//! chain     = HMAC-SHA256(chain_key, region || page_no || prev || 整页 4096 字节)
//! ```
//!
//! 页号与区标识被绑进密钥（等价于把二者当 AEAD AAD：改动任何一项该页都认证
//! 失败），页内明文头里另抄一份供重建索引时交叉校验。
//!
//! 页明文（4024 字节）：
//!
//! ```text
//! [0]      region
//! [1]      reserved
//! [2, 4)   frag_index
//! [4, 6)   frag_total
//! [6, 8)   reserved
//! [8, 16)  page_no
//! [16, 20) record_id
//! [20, 52) prev_page_hash（与明文前缀里的副本交叉校验，防改写前缀）
//! [52, ..) 记录片段（3972 字节），尾部补零
//! ```
//!
//! ### 链式认证
//!
//! 同一页日志上两个库交错写页，所以**每个区各自一条链**（设备区、真库区、
//! 假库区各一条），互不牵连：某区的链只由该区的页按文件顺序串起来，另一库的
//! 页不进本区链。打开时按页号顺序重建，每遇到一个属于本区的页就要求
//! `prev == 本区当前链尾`，然后 `链尾 = chain(该页)`；最后要求本区链尾等于
//! 头部锚里记的值（崩溃前把锚写成祖先值也算通过）。
//!
//! 一页能不能算「属于本区链」用明文前缀里的 prev 判定：prev 等于本区当前链尾
//! 的页必然是本区链的下一页（32 字节碰撞概率可忽略）；它若同时认证失败，就是
//! 本区的页被改过或被贴回旧页——报错并拒绝打开。prev 不等于本区链尾的页，先
//! 用本区密钥试解，解得开说明链断了（丢页、换序、贴回）——也报错；解不开才按
//! **未分配空间**处理（那是另一库的页、或真正的空洞）。绝不无条件跳过。
//!
//! ### 回滚与截断
//!
//! 头部每个区记一枚链锚（该区最后一页的页号 + 链值），每次落盘页之后写头部。
//! 于是「把页日志整体或局部贴回早期状态」「截掉尾部若干页」「删一页再补一段
//! 垃圾」都会让本区链尾对不上头部锚而被拒。**已知残留**：把整份文件（含头部）
//! 一起回滚到早期快照，在纯离线状态下不可检测——那需要文件之外的单调计数器；
//! 这里只在报告里记为残留风险，不做假的承诺。
//!
//! 一条记录（一次事务在一个区内要落的全部条目）超过一页时切成同 `record_id`
//! 的多个片段顺序写入；重建索引时片段收齐才生效，所以崩溃最多丢掉最后一条
//! 不完整的记录。
//!
//! ## 记录内容
//!
//! ```text
//! [0, 2)   op_count
//! 每条 op：
//!   [0]       op        1=put 2=delete
//!   [1]       space     键空间号
//!   [2, 34)   key_tag   HMAC 后的键名
//!   [34, 36)  key_len
//!   [..)      key       明文键名（在 AEAD 密文内，不是文件结构）
//!   [..)      val_len
//!   [..)      val
//! ```
//!
//! ## 密钥层级
//!
//! ```text
//! device_secret ──HKDF("nyarl-container-auth-region-v1")────→ 设备区密钥（键空间 0）
//! 真库 base_key ──HKDF("nyarl-container-data-region-v1")────→ 真库区密钥（区 1，键空间 1..5）
//! 假库 base_key ──HKDF("nyarl-container-data-region-duress-v1")→ 假库区密钥（区 2，键空间 1..5）
//! 区密钥 ────────HKDF("nyarl-container-key-index-v1"||space)→ 键索引密钥
//! 区密钥+区+页号 ─HKDF("nyarl-container-page-v1")──────────→ 页密钥
//! key_tag = HKDF(键索引密钥, "nyarl-container-key-tag-v1" || 明文键名)
//! ```
//!
//! 键空间 1..=5 属于「当前解锁的那一个库」：登录时判定命中的是哪个槽，内存
//! 里记下活动槽（仅内存，不落盘），此后该进程内的读写只走对应区。调用方（业务
//! 代码）看不到任何「真库 / 假库」分支。
//!
//! `base_key` 是现有登录路径的 Argon2id 输出（64 MiB / 6 迭代 / 1 lane，沿用
//! `auth::passphrase` 的参数）。设备区与口令区各自独立派生，互不可推——
//! 设备因子（TPM）拿不到口令区，口令拿到也还要过设备因子才能还原 data_key。
//!
//! ## 崩溃恢复
//!
//! 打开时顺序扫描页：页号连续、每页先过链判定再独立认证。解不开且不属于本区
//! 链的页（另一个库的页、缺区密钥、或真正的空洞）按**未分配空间**处理，计入
//! `opaque_pages`：不截断、不猜测——它完全可能正是另一个库的最后一条记录，
//! 截了就丢数据。解不开但 prev 声明属于本区链的页直接报错。解锁后重扫，本区的
//! 记录全部补齐。
//!
//! 页先落盘、头部后落盘：崩溃后头部里的锚最多只是链上的某个祖先，扫描到该祖先
//! 即算通过，所以崩溃不会把库锁死；而贴着祖先之后的页仍要靠链验证，不能凭空造。

use crate::crypto::kdf;
use crate::crypto::sealed_box;
use crate::error::PqcError;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

/// 键空间数量：0 = 设备区（auth），1..=5 = 口令区。
pub const SPACE_COUNT: usize = 6;
/// 设备区的键空间号。登录前可读写的只有它。
pub const SPACE_AUTH: u8 = 0;
/// 容器文件名（在数据目录下，名字见 `crate::brand`）。
pub const CONTAINER_FILE_NAME: &str = crate::brand::CONTAINER_FILE_NAME;

/// 页大小（含 nonce 与认证标签）。
pub const PAGE_SIZE: usize = 4096;
/// 头部长度。
pub const HEADER_LEN: usize = 1024;

/// 上一版头部长度（双密钥槽、无链锚与头部 MAC）：仅用于识别旧文件的布局。
const HEADER_LEN_V2: usize = 512;
/// 更早版本头部长度（单密钥槽）：同上。
const HEADER_LEN_V1: usize = 320;

/// 密钥槽数量：0 = 真库、1 = 假库。两槽等长、建库时全部预分配。
const SLOT_COUNT: usize = 2;
/// 真库槽下标。
pub const SLOT_REAL: usize = 0;
/// 假库槽下标。
pub const SLOT_DURESS: usize = 1;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// 链值长度：同区前一页的 MAC。
const CHAIN_LEN: usize = 32;
/// 页的非密文前缀：nonce + 前一页链值。
const PAGE_PREFIX: usize = NONCE_LEN + CHAIN_LEN;
const PAGE_PLAIN: usize = PAGE_SIZE - PAGE_PREFIX - TAG_LEN;
const PAGE_HDR: usize = 20 + CHAIN_LEN;
const PAGE_DATA: usize = PAGE_PLAIN - PAGE_HDR;
/// 本版之前写入的页：非密文部分只有 nonce，没有链字段（只读兼容）。
const LEGACY_PAGE_PLAIN: usize = PAGE_SIZE - NONCE_LEN - TAG_LEN;

/// 密钥槽里 salt 的长度。
pub const SALT_LEN: usize = 16;
/// 密钥槽里口令校验值的长度。
pub const VERIFIER_LEN: usize = 32;
const SLOT_LEN: usize = SALT_LEN + VERIFIER_LEN;
/// 设备因子密封块的容量上限（头部里的 u16 长度字段实际写入多少由它钳位）。
///
/// TPM 的 RSA-2048 OAEP 输出恰好 256 字节，软件锚的 XChaCha20 封装是 72 字节，
/// 两者都必须放得进这 256 字节，详见 `crate::auth::anchor`。
pub const SEALED_DEVICE_LEN: usize = 256;
/// 头部里设备因子长度字段的位置（两个密钥槽之后）。
const DEVICE_LEN_OFFSET: usize = 1 + SLOT_COUNT * SLOT_LEN;
/// 区数量：设备区 + 真库区 + 假库区，每区一条独立页链。
const REGION_COUNT: usize = 3;
/// 一个区的链锚长度：掩码页号(8) + 链尾(32)。
const ANCHOR_LEN: usize = 8 + CHAIN_LEN;
/// 一个区「锚已建立」标签的长度。
const ANCHOR_TAG_LEN: usize = 32;
/// 头部 MAC 长度。
const HEADER_MAC_LEN: usize = 32;
/// 头部 MAC 在头部内的偏移（头部最末尾）。
const HEADER_MAC_OFFSET: usize = HEADER_LEN - HEADER_MAC_LEN;
/// 头部完整性校验值长度（无密钥，只挡损坏与不会重算的篡改）。
const INTEGRITY_LEN: usize = 16;
/// 头部完整性校验值在头部内的偏移。
const INTEGRITY_OFFSET: usize = HEADER_MAC_OFFSET - INTEGRITY_LEN;
/// 区锚（含标签）在头部内的偏移：三个区各自定长，两种库写入形态一致。
const ANCHOR_OFFSET: usize = INTEGRITY_OFFSET - (ANCHOR_LEN + ANCHOR_TAG_LEN) * REGION_COUNT;
/// 头部里设备因子占用区（长度字段之后到区锚之前）：密封块占前一段，其余随机。
const DEVICE_AREA_LEN: usize = ANCHOR_OFFSET - (DEVICE_LEN_OFFSET + 2);
const FLAG_PROFILE: u8 = 1 << 0;
const FLAG_DEVICE: u8 = 1 << 1;

/// 区标识：设备区（登录前可读的认证键空间）。
const REGION_AUTH: u8 = 0;
/// 区标识：真库。
const REGION_REAL: u8 = 1;
/// 区标识：假库（可否认库）。
const REGION_DURESS: u8 = 2;

const LOG_PAGE_INFO: &[u8] = b"nyarl-container-page-v1";
const PAGE_CHAIN_INFO: &[u8] = b"nyarl-container-page-chain-v1";
/// 区链起点的派生信息：链首的 prev 不能是全零，见 [initial_chain_tail]。
const CHAIN_SEED_INFO: &[u8] = b"nyarl-container-chain-seed-v1";
const ANCHOR_TAG_INFO: &[u8] = b"nyarl-container-anchor-tag-v1";
const HEADER_MAC_INFO: &[u8] = b"nyarl-container-header-mac-v1";
const KEY_INDEX_INFO: &[u8] = b"nyarl-container-key-index-v1";
const KEY_TAG_INFO: &[u8] = b"nyarl-container-key-tag-v1";
const AUTH_REGION_INFO: &[u8] = b"nyarl-container-auth-region-v1";
const DATA_REGION_INFO: &[u8] = b"nyarl-container-data-region-v1";
const DURESS_REGION_INFO: &[u8] = b"nyarl-container-data-region-duress-v1";
const AUTH_FALLBACK_INFO: &[u8] = b"nyarl-container-auth-region-fallback-v1";
const DATA_FALLBACK_INFO: &[u8] = b"nyarl-container-data-region-fallback-v1";

const OP_PUT: u8 = 1;
const OP_DELETE: u8 = 2;

/// 容器层的错误类型。转成 `PqcError::Storage` 后与原 fjall 错误同一位置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvError(String);

impl KvError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for KvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KvError {}

impl From<KvError> for PqcError {
    fn from(error: KvError) -> Self {
        Self::Storage(error.0)
    }
}

/// 落盘级别：`Buffer` 只把已写字节交给内核，`SyncData` 落数据，
/// `SyncAll` 连元数据一起落。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistMode {
    Buffer,
    SyncData,
    SyncAll,
}

/// 一个密钥槽：口令派生用的 salt 加口令校验值。
///
/// 未使用的槽跟已使用的槽同形：salt 与 verifier 都是随机字节，没有任何位提示
/// 「这个槽被用过」。
#[derive(Debug, Clone, Copy)]
struct KeySlot {
    salt: [u8; SALT_LEN],
    verifier: [u8; VERIFIER_LEN],
}

impl KeySlot {
    fn random() -> Self {
        let mut slot = Self {
            salt: [0u8; SALT_LEN],
            verifier: [0u8; VERIFIER_LEN],
        };
        slot.re_randomize();
        slot
    }

    /// 把整个槽换成新的 CSPRNG 随机字节（建库预分配与 `/duress clear` 用）。
    fn re_randomize(&mut self) {
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut self.salt);
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut self.verifier);
    }

    fn encode_into(&self, out: &mut [u8]) {
        let Some(target) = out.get_mut(..SLOT_LEN) else {
            return;
        };
        let (salt_part, verifier_part) = target.split_at_mut(SALT_LEN);
        salt_part.copy_from_slice(&self.salt);
        verifier_part.copy_from_slice(&self.verifier);
    }

    fn decode(raw: &[u8]) -> Result<Self, KvError> {
        if raw.len() != SLOT_LEN {
            return Err(KvError::new("container key slot is truncated"));
        }
        let mut salt = [0u8; SALT_LEN];
        let mut verifier = [0u8; VERIFIER_LEN];
        salt.copy_from_slice(
            raw.get(..SALT_LEN)
                .ok_or_else(|| KvError::new("container key slot salt is truncated"))?,
        );
        verifier.copy_from_slice(
            raw.get(SALT_LEN..)
                .ok_or_else(|| KvError::new("container key slot verifier is truncated"))?,
        );
        Ok(Self { salt, verifier })
    }
}

/// 一个区的链锚：该区最后一页的物理页号与该页的链值。
///
/// 写入时把页号与链尾前 8 字节异或，读出来是均匀随机值：从没用过的区与建过锚
/// 的区在字节上同分布，看不出某一区是否存在。
#[derive(Debug, Clone, Copy)]
struct RegionAnchor {
    last_slot: u64,
    tail: [u8; CHAIN_LEN],
}

impl RegionAnchor {
    fn random() -> Self {
        let mut raw = [0u8; ANCHOR_LEN];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut raw);
        Self::decode(&raw)
    }

    fn encode_into(&self, out: &mut [u8]) {
        let Some(target) = out.get_mut(..ANCHOR_LEN) else {
            return;
        };
        let (head, tail_part) = target.split_at_mut(8);
        tail_part.copy_from_slice(&self.tail);
        let mut mask = [0u8; 8];
        mask.copy_from_slice(&self.tail[..8]);
        let mut masked = self.last_slot.to_le_bytes();
        for (byte, key) in masked.iter_mut().zip(mask.iter()) {
            *byte ^= *key;
        }
        head.copy_from_slice(&masked);
    }

    fn decode(raw: &[u8]) -> Self {
        let mut tail = [0u8; CHAIN_LEN];
        for (byte, source) in tail.iter_mut().zip(raw.get(8..ANCHOR_LEN).unwrap_or(&[])) {
            *byte = *source;
        }
        let mut masked = [0u8; 8];
        for (byte, source) in masked.iter_mut().zip(raw.get(..8).unwrap_or(&[])) {
            *byte = *source;
        }
        let mut mask = [0u8; 8];
        mask.copy_from_slice(&tail[..8]);
        Self {
            last_slot: u64::from_le_bytes(masked) ^ u64::from_le_bytes(mask),
            tail,
        }
    }
}

#[derive(Debug)]
struct Header {
    /// 两个等长密钥槽：0 = 真库、1 = 假库。
    slots: [KeySlot; SLOT_COUNT],
    /// 设备因子的密封块（长度由头部里的 u16 标明）。
    device_sealed: Vec<u8>,
    /// 设备因子占用区里没被密封块盖住的随机填充：让头部不出现可辨认的零区。
    device_pad: [u8; DEVICE_AREA_LEN],
    /// 三个区各自的链锚：该区最后一页的页号与链值。
    anchors: [RegionAnchor; REGION_COUNT],
    /// 三个区各自的「锚已建立」标签：等于 `HKDF(区密钥, ANCHOR_TAG_INFO)` 表示
    /// 锚可信；否则是一段随机字节，表示该区还没建立过锚（升级来的旧文件）。
    anchor_tags: [[u8; ANCHOR_TAG_LEN]; REGION_COUNT],
    /// 头部 MAC：认证区密钥的 keyed HMAC-SHA256。设备因子尚未装填时是随机字节。
    mac: [u8; HEADER_MAC_LEN],
    /// 头部完整性校验值（从盘上读到的那个；写盘时由 [Header::encode] 重算）。
    integrity: [u8; INTEGRITY_LEN],
    has_profile: bool,
    has_device: bool,
}

impl Header {
    fn blank() -> Self {
        let mut device_pad = [0u8; DEVICE_AREA_LEN];
        let mut device_sealed = vec![0u8; SEALED_DEVICE_LEN];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut device_pad);
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut device_sealed);
        let mut header = Self {
            slots: [KeySlot::random(), KeySlot::random()],
            device_sealed,
            device_pad,
            anchors: [RegionAnchor::random(), RegionAnchor::random(), RegionAnchor::random()],
            anchor_tags: random_anchor_tags(),
            mac: random_mac(),
            integrity: [0u8; INTEGRITY_LEN],
            has_profile: false,
            has_device: false,
        };
        header.integrity = header.integrity_of();
        header
    }

    /// 头部字节：完整性字段先按结构体现状写入，再由 [Header::encode] 覆盖成重算值。
    fn encode_raw(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        let mut flags = 0u8;
        if self.has_profile {
            flags |= FLAG_PROFILE;
        }
        if self.has_device {
            flags |= FLAG_DEVICE;
        }
        if let Some(slot) = out.get_mut(0) {
            *slot = flags;
        }
        for (index, key_slot) in self.slots.iter().enumerate() {
            let start = 1 + index * SLOT_LEN;
            if let Some(target) = out.get_mut(start..start + SLOT_LEN) {
                key_slot.encode_into(target);
            }
        }
        let stored = self.device_sealed.len().min(SEALED_DEVICE_LEN);
        if let Some(slot) = out.get_mut(DEVICE_LEN_OFFSET..DEVICE_LEN_OFFSET + 2) {
            slot.copy_from_slice(&u16::try_from(stored).unwrap_or(0).to_le_bytes());
        }
        let bytes_start = DEVICE_LEN_OFFSET + 2;
        if let Some(slot) = out.get_mut(bytes_start..ANCHOR_OFFSET) {
            slot.copy_from_slice(&self.device_pad);
            if let (Some(target), Some(source)) =
                (slot.get_mut(..stored), self.device_sealed.get(..stored))
            {
                target.copy_from_slice(source);
            }
        }
        for (index, (anchor, tag)) in self
            .anchors
            .iter()
            .zip(self.anchor_tags.iter())
            .enumerate()
        {
            let start = ANCHOR_OFFSET + index * (ANCHOR_LEN + ANCHOR_TAG_LEN);
            if let Some(target) = out.get_mut(start..start + ANCHOR_LEN) {
                anchor.encode_into(target);
            }
            let tag_start = start + ANCHOR_LEN;
            if let Some(target) = out.get_mut(tag_start..tag_start + ANCHOR_TAG_LEN) {
                target.copy_from_slice(tag);
            }
        }
        if let Some(target) = out.get_mut(INTEGRITY_OFFSET..HEADER_MAC_OFFSET) {
            target.copy_from_slice(&self.integrity);
        }
        if let Some(target) = out.get_mut(INTEGRITY_OFFSET..HEADER_MAC_OFFSET) {
            target.copy_from_slice(&self.integrity);
        }
        if let Some(target) = out.get_mut(HEADER_MAC_OFFSET..HEADER_LEN) {
            target.copy_from_slice(&self.mac);
        }
        out
    }

    /// 头部完整性校验值：不含密钥的 SHA-256 前缀，覆盖该字段与 MAC 以外的头部字节。
    ///
    /// 有设备因子时真正的认证是 MAC；没有设备因子时头部没有任何可用密钥，这枚
    /// 校验值只能挡住损坏与不会重算的篡改（见 [Container::verify_header]）。
    fn integrity_of(&self) -> [u8; INTEGRITY_LEN] {
        use sha2::{Digest as _, Sha256};
        let mut bytes = self.encode_raw();
        if let Some(field) = bytes.get_mut(INTEGRITY_OFFSET..HEADER_LEN) {
            field.fill(0);
        }
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut out = [0u8; INTEGRITY_LEN];
        if let (Some(target), Some(source)) = (out.get_mut(..), digest.get(..INTEGRITY_LEN)) {
            target.copy_from_slice(source);
        }
        out
    }

    /// 写盘用的头部字节：完整性字段总是重算，结构体里的旧值不影响结果。
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut bytes = self.encode_raw();
        let integrity = self.integrity_of();
        if let Some(field) = bytes.get_mut(INTEGRITY_OFFSET..HEADER_MAC_OFFSET) {
            field.copy_from_slice(&integrity);
        }
        bytes
    }

    /// 完整性校验：盘上读到的值必须等于按当前内容重算的值。
    fn verify_integrity(&self) -> bool {
        self.integrity_of().ct_eq(&self.integrity).unwrap_u8() == 1
    }

    fn decode(raw: &[u8]) -> Result<Self, KvError> {
        if raw.len() != HEADER_LEN {
            return Err(KvError::new("container header has an invalid length"));
        }
        let flags = raw.first().copied().unwrap_or(0);
        let mut slots = [KeySlot::random(), KeySlot::random()];
        for (index, key_slot) in slots.iter_mut().enumerate() {
            let start = 1 + index * SLOT_LEN;
            *key_slot = KeySlot::decode(
                raw.get(start..start + SLOT_LEN)
                    .ok_or_else(|| KvError::new("container key slot is truncated"))?,
            )?;
        }
        let device_len = raw
            .get(DEVICE_LEN_OFFSET..DEVICE_LEN_OFFSET + 2)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u16::from_le_bytes)
            .ok_or_else(|| KvError::new("container header device length is truncated"))?;
        let stored = usize::from(device_len).min(SEALED_DEVICE_LEN);
        let bytes_start = DEVICE_LEN_OFFSET + 2;
        let area = raw
            .get(bytes_start..ANCHOR_OFFSET)
            .ok_or_else(|| KvError::new("container header device factor is truncated"))?;
        let mut device_pad = [0u8; DEVICE_AREA_LEN];
        device_pad.copy_from_slice(area);
        let device_sealed = area
            .get(..stored)
            .ok_or_else(|| KvError::new("container header device factor is truncated"))?
            .to_vec();
        let mut anchors = [RegionAnchor::random(); REGION_COUNT];
        let mut anchor_tags = random_anchor_tags();
        for index in 0..REGION_COUNT {
            let start = ANCHOR_OFFSET + index * (ANCHOR_LEN + ANCHOR_TAG_LEN);
            anchors[index] = RegionAnchor::decode(
                raw.get(start..start + ANCHOR_LEN)
                    .ok_or_else(|| KvError::new("container chain anchor is truncated"))?,
            );
            anchor_tags[index].copy_from_slice(
                raw.get(start + ANCHOR_LEN..start + ANCHOR_LEN + ANCHOR_TAG_LEN)
                    .ok_or_else(|| KvError::new("container chain anchor tag is truncated"))?,
            );
        }
        let mut integrity = [0u8; INTEGRITY_LEN];
        integrity.copy_from_slice(
            raw.get(INTEGRITY_OFFSET..HEADER_MAC_OFFSET)
                .ok_or_else(|| KvError::new("container header integrity is truncated"))?,
        );
        let mut mac = [0u8; HEADER_MAC_LEN];
        mac.copy_from_slice(
            raw.get(HEADER_MAC_OFFSET..HEADER_LEN)
                .ok_or_else(|| KvError::new("container header mac is truncated"))?,
        );
        Ok(Self {
            slots,
            device_sealed,
            device_pad,
            anchors,
            anchor_tags,
            mac,
            integrity,
            has_profile: flags & FLAG_PROFILE != 0,
            has_device: flags & FLAG_DEVICE != 0,
        })
    }

    /// 用认证区密钥重算并写入头部 MAC。
    fn seal_mac(&mut self, key: &[u8; 32]) {
        let bytes = self.encode();
        self.mac = header_mac(&bytes, key);
    }

    /// 恒定时间校验头部 MAC。
    fn verify_mac(&self, key: &[u8; 32]) -> bool {
        let bytes = self.encode();
        header_mac(&bytes, key).ct_eq(&self.mac).unwrap_u8() == 1
    }
}

/// 旧布局头部（v1 单槽 320 字节 / v2 双槽 512 字节）：只有 flags + 密钥槽 +
/// 设备因子，没有链锚与头部 MAC。只在打开旧文件时解析一次，随即升级到本版。
struct LegacyHeader {
    flags: u8,
    slots: [KeySlot; SLOT_COUNT],
    device_sealed: Vec<u8>,
}

impl LegacyHeader {
    /// `slot_count` 是旧布局里的密钥槽数量（v1 = 1、v2 = 2）。
    fn decode(raw: &[u8], slot_count: usize) -> Result<Self, KvError> {
        if raw.len() < 1 + slot_count * SLOT_LEN + 2 {
            return Err(KvError::new("legacy container header has an invalid length"));
        }
        let flags = raw.first().copied().unwrap_or(0);
        let mut slots = [KeySlot::random(), KeySlot::random()];
        for (index, slot) in slots.iter_mut().take(slot_count).enumerate() {
            let start = 1 + index * SLOT_LEN;
            *slot = KeySlot::decode(
                raw.get(start..start + SLOT_LEN)
                    .ok_or_else(|| KvError::new("legacy container key slot is truncated"))?,
            )?;
        }
        let len_offset = 1 + slot_count * SLOT_LEN;
        let device_len = raw
            .get(len_offset..len_offset + 2)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u16::from_le_bytes)
            .ok_or_else(|| KvError::new("legacy container device length is truncated"))?;
        let stored = usize::from(device_len).min(SEALED_DEVICE_LEN);
        let area = raw
            .get(len_offset + 2..)
            .ok_or_else(|| KvError::new("legacy container device factor is truncated"))?;
        let device_sealed = area
            .get(..stored)
            .ok_or_else(|| KvError::new("legacy container device factor is truncated"))?
            .to_vec();
        Ok(Self {
            flags,
            slots,
            device_sealed,
        })
    }

    /// 升级成新版头部：密钥槽沿用旧值，链锚与头部 MAC 留成随机（「未建立」）。
    fn upgrade(self) -> Header {
        let mut header = Header::blank();
        for (index, slot) in self.slots.iter().enumerate() {
            header.slots[index] = *slot;
        }
        header.device_sealed = self.device_sealed;
        header.has_profile = self.flags & FLAG_PROFILE != 0;
        header.has_device = self.flags & FLAG_DEVICE != 0;
        header.integrity = header.integrity_of();
        header
    }
}

/// 把旧布局容器升级到本版布局：页字节原样平移到新偏移。
///
/// 页号不变，所以这一步不需要任何区密钥，也不会改变任何页的密文。先写临时
/// 文件再原子替换：中途失败时原文件原封不动。
fn migrate_legacy_layout(
    path: &Path,
    len: u64,
    old_header_len: usize,
    header_bytes: &[u8],
) -> Result<(), KvError> {
    let shift = HEADER_LEN as u64 - old_header_len as u64;
    let temp_path = path.with_extension("dat.upgrade");
    let result = (|| -> Result<(), KvError> {
        let mut source = File::open(path)
            .map_err(|error| KvError::new(format!("open container for upgrade: {error}")))?;
        let mut target = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp_path)
            .map_err(|error| KvError::new(format!("create upgrade file: {error}")))?;
        target
            .write_all(header_bytes)
            .map_err(|error| KvError::new(format!("write upgrade header: {error}")))?;
        let mut buffer = vec![0u8; 1 << 20];
        let mut offset = old_header_len as u64;
        while offset < len {
            let want = usize::try_from((len - offset).min(buffer.len() as u64))
                .unwrap_or(buffer.len());
            source
                .seek(SeekFrom::Start(offset))
                .map_err(|error| KvError::new(format!("seek legacy page: {error}")))?;
            source
                .read_exact(&mut buffer[..want])
                .map_err(|error| KvError::new(format!("read legacy page: {error}")))?;
            target
                .seek(SeekFrom::Start(offset + shift))
                .map_err(|error| KvError::new(format!("seek upgraded page: {error}")))?;
            target
                .write_all(&buffer[..want])
                .map_err(|error| KvError::new(format!("write upgraded page: {error}")))?;
            offset += want as u64;
        }
        target
            .set_len(HEADER_LEN as u64 + (len - old_header_len as u64))
            .map_err(|error| KvError::new(format!("size upgrade file: {error}")))?;
        target
            .sync_all()
            .map_err(|error| KvError::new(format!("sync upgrade file: {error}")))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
        return result;
    }
    std::fs::rename(&temp_path, path).map_err(|error| {
        let _ = std::fs::remove_file(&temp_path);
        KvError::new(format!("replace container with the upgraded layout: {error}"))
    })
}

fn region_of_slot(slot: usize) -> u8 {
    if slot == SLOT_DURESS {
        REGION_DURESS
    } else {
        REGION_REAL
    }
}

fn hkdf32(master: &[u8], info: &[u8]) -> Result<[u8; 32], KvError> {
    kdf::hkdf_expand_32(master, info).map_err(|error| KvError::new(format!("HKDF: {error}")))
}

fn page_key(region_key: &[u8; 32], region: u8, page_no: u64) -> Result<[u8; 32], KvError> {
    let mut info = Vec::with_capacity(LOG_PAGE_INFO.len() + 9);
    info.extend_from_slice(LOG_PAGE_INFO);
    info.push(region);
    info.extend_from_slice(&page_no.to_le_bytes());
    hkdf32(region_key, &info)
}

/// 一区的页链密钥：与页密钥分开，链值（该页的 MAC）由它算出。
fn chain_key(region_key: &[u8; 32]) -> Result<[u8; 32], KvError> {
    hkdf32(region_key, PAGE_CHAIN_INFO)
}

/// 一区链的起点：由该区链密钥派生的伪随机值，取代「全零」当链首的 prev。
///
/// 用全零当链首会在每页固定偏移留下 32 字节零区，等于把「这一页是某条链的第一
/// 页」写在文件里——不看密钥也能数出有几个区在用，两个库的存在就漏了。改成与链
/// 值同分布的派生值后，链首页与中间页在字节上看不出差别。
fn initial_chain_tail(chain_key: &[u8; 32], region: u8) -> Result<[u8; CHAIN_LEN], KvError> {
    let mut info = Vec::with_capacity(CHAIN_SEED_INFO.len() + 1);
    info.extend_from_slice(CHAIN_SEED_INFO);
    info.push(region);
    hkdf32(chain_key, &info)
}

/// 一个区的「链锚已建立」标签：写在头部锚旁边，用来区分「锚可信」与「还没建过
/// 锚（升级来的旧文件）」。没有区密钥算不出它，因此不可伪造。
fn anchor_tag(region_key: &[u8; 32]) -> Result<[u8; ANCHOR_TAG_LEN], KvError> {
    hkdf32(region_key, ANCHOR_TAG_INFO)
}

/// 头部 MAC 的密钥：由认证区密钥派生。拿不到设备因子就没有这把钥匙，也就没有
/// 能验证头部的手段——那种情形一律拒绝打开（fail closed）。
fn header_mac_key(auth_region_key: &[u8; 32]) -> Result<[u8; 32], KvError> {
    hkdf32(auth_region_key, HEADER_MAC_INFO)
}

fn random_mac() -> [u8; HEADER_MAC_LEN] {
    let mut mac = [0u8; HEADER_MAC_LEN];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut mac);
    mac
}

fn random_anchor_tags() -> [[u8; ANCHOR_TAG_LEN]; REGION_COUNT] {
    let mut tags = [[0u8; ANCHOR_TAG_LEN]; REGION_COUNT];
    for tag in &mut tags {
        rand::RngCore::fill_bytes(&mut rand::rng(), tag);
    }
    tags
}

/// HMAC-SHA256。头部 MAC 与页链值都用它。
fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    const BLOCK_LEN: usize = 64;
    let mut inner_pad = [0x36u8; BLOCK_LEN];
    let mut outer_pad = [0x5Cu8; BLOCK_LEN];
    for (index, byte) in key.iter().enumerate() {
        if let (Some(inner), Some(outer)) = (inner_pad.get_mut(index), outer_pad.get_mut(index)) {
            *inner ^= *byte;
            *outer ^= *byte;
        }
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&digest);
    mac
}

/// 头部 MAC：覆盖除 MAC 字段自身以外的全部头部字节。
fn header_mac(bytes: &[u8; HEADER_LEN], key: &[u8; 32]) -> [u8; HEADER_MAC_LEN] {
    let mut covered = *bytes;
    if let Some(field) = covered.get_mut(HEADER_MAC_OFFSET..HEADER_LEN) {
        field.fill(0);
    }
    hmac_sha256(key, &covered)
}

/// 一页的链值：本区链密钥下的 MAC，覆盖区标识、物理页号、上一页链值与整页字节。
///
/// 覆盖 prev 是为了让「改明文前缀、贴回别处的页」都被发现；覆盖整页字节则把
/// nonce、密文与认证标签一起锁进链里。
fn page_chain_value(
    chain_key: &[u8; 32],
    region: u8,
    page_no: u64,
    prev: &[u8; CHAIN_LEN],
    raw: &[u8],
) -> [u8; CHAIN_LEN] {
    let mut input = Vec::with_capacity(1 + 8 + CHAIN_LEN + raw.len());
    input.push(region);
    input.extend_from_slice(&page_no.to_le_bytes());
    input.extend_from_slice(prev);
    input.extend_from_slice(raw);
    hmac_sha256(chain_key, &input)
}

/// 取一页明文前缀里的 prev（链判定用）。
fn page_prev_prefix(raw: &[u8]) -> [u8; CHAIN_LEN] {
    let mut prev = [0u8; CHAIN_LEN];
    if let Some(source) = raw.get(NONCE_LEN..PAGE_PREFIX) {
        prev.copy_from_slice(source);
    }
    prev
}

/// 页头交叉校验：页里自称的区、页号与片段编号必须自洽。
fn check_page_header(header: &PageHeader, region: u8, page_no: u64) -> Result<(), KvError> {
    if header.region != region {
        return Err(KvError::new(format!(
            "container page {page_no} region does not match its key"
        )));
    }
    if header.page_no != page_no {
        return Err(KvError::new(format!(
            "container page {page_no} header does not match its position"
        )));
    }
    if header.frag_total == 0 || header.frag_index >= header.frag_total {
        return Err(KvError::new(format!(
            "container page {page_no} has an invalid fragment index"
        )));
    }
    Ok(())
}

fn key_index_key(region_key: &[u8; 32], space: u8) -> Result<[u8; 32], KvError> {
    let mut info = Vec::with_capacity(KEY_INDEX_INFO.len() + 1);
    info.extend_from_slice(KEY_INDEX_INFO);
    info.push(space);
    hkdf32(region_key, &info)
}

fn key_tag(index_key: &[u8; 32], key: &[u8]) -> Result<[u8; 32], KvError> {
    let mut info = Vec::with_capacity(KEY_TAG_INFO.len() + key.len());
    info.extend_from_slice(KEY_TAG_INFO);
    info.extend_from_slice(key);
    hkdf32(index_key, &info)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PageHeader {
    region: u8,
    frag_index: u16,
    frag_total: u16,
    page_no: u64,
    record_id: u32,
    /// 同区前一页的链值：与密文外的明文前缀互为副本，改任一副本都会被发现。
    prev: [u8; CHAIN_LEN],
}

impl PageHeader {
    /// 把页头写进明文的开头（前 `PAGE_HDR` 字节）。
    fn encode_into(&self, out: &mut [u8]) {
        if let Some(slot) = out.get_mut(0) {
            *slot = self.region;
        }
        if let Some(slot) = out.get_mut(2..4) {
            slot.copy_from_slice(&self.frag_index.to_le_bytes());
        }
        if let Some(slot) = out.get_mut(4..6) {
            slot.copy_from_slice(&self.frag_total.to_le_bytes());
        }
        if let Some(slot) = out.get_mut(8..16) {
            slot.copy_from_slice(&self.page_no.to_le_bytes());
        }
        if let Some(slot) = out.get_mut(16..20) {
            slot.copy_from_slice(&self.record_id.to_le_bytes());
        }
        if let Some(slot) = out.get_mut(20..PAGE_HDR) {
            slot.copy_from_slice(&self.prev);
        }
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let mut prev = [0u8; CHAIN_LEN];
        prev.copy_from_slice(raw.get(20..PAGE_HDR)?);
        Some(Self {
            region: raw.first().copied()?,
            frag_index: u16::from_le_bytes(raw.get(2..4)?.try_into().ok()?),
            frag_total: u16::from_le_bytes(raw.get(4..6)?.try_into().ok()?),
            page_no: u64::from_le_bytes(raw.get(8..16)?.try_into().ok()?),
            record_id: u32::from_le_bytes(raw.get(16..20)?.try_into().ok()?),
            prev,
        })
    }
}

/// 一个待写入的条目。
#[derive(Debug, Clone)]
struct WriteOp {
    space: u8,
    key: Vec<u8>,
    value: Option<Vec<u8>>,
}

/// 半条记录（跨页片段收集中）。
struct PendingRecord {
    record_id: u32,
    frag_total: u16,
    buffer: Vec<u8>,
}

/// 扫描/写入时可用的一套区密钥材料：区密钥与它派生的链密钥。
struct RegionKeys {
    region: u8,
    key: Zeroizing<[u8; 32]>,
    chain: [u8; CHAIN_LEN],
}

/// 一页的打开结果。
enum PageOpen {
    /// 属于本区链的页（或本版之前写入的旧格式页）。
    Chained {
        region: u8,
        header: PageHeader,
        fragment: Vec<u8>,
        value: [u8; CHAIN_LEN],
    },
    /// 不属于任何本区链：按未分配空间处理。
    Unallocated,
}

/// 扫一遍页日志的结果。
struct ScanOutcome {
    page_count: u64,
    opaque_pages: u64,
    tails: [[u8; CHAIN_LEN]; REGION_COUNT],
    last_slot: [Option<u64>; REGION_COUNT],
    /// 需要写回头部的新链锚（连同该区的「锚已建立」标签）。
    anchors: [Option<(RegionAnchor, [u8; ANCHOR_TAG_LEN])>; REGION_COUNT],
    next_record_id: u32,
    /// 需要把文件截到这么多页（末尾只有不完整记录，或扫描期间被改短）。
    truncate_to: Option<u64>,
}

/// 容器状态。所有方法都在外层 `Mutex` 之内调用。
struct Container {
    path: PathBuf,
    file: Option<File>,
    header: Header,
    auth_region_key: Option<Zeroizing<[u8; 32]>>,
    /// 当前解锁的那个库的区密钥（只有真库与假库其中一个）。
    data_region_key: Option<Zeroizing<[u8; 32]>>,
    /// 当前解锁的密钥槽：仅内存持有，不落盘、不影响任何文件字节。
    active_slot: usize,
    spaces: Vec<BTreeMap<Vec<u8>, Vec<u8>>>,
    alive: Vec<bool>,
    page_count: u64,
    /// 扫描时按未分配空间处理掉的页数（另一个库的页、缺区密钥、或真空洞）。
    /// >0 表示索引可能不完整，且此时绝不压实。
    opaque_pages: u64,
    next_record_id: u32,
    /// 每个区当前的链尾（扫描重建，追加写入时推进）。仅内存。
    chain_tails: [[u8; CHAIN_LEN]; REGION_COUNT],
    /// 每个区最后写入的物理页号。仅内存。
    region_last_slot: [Option<u64>; REGION_COUNT],
    /// 头部有未落盘的改动（链锚推进）。只在页数据落稳之后才写。
    header_dirty: bool,
}

impl Container {
    fn open(path: &Path) -> Result<Self, KvError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| KvError::new(format!("create container dir: {error}")))?;
            }
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|error| KvError::new(format!("open container: {error}")))?;
        let len = file
            .metadata()
            .map_err(|error| KvError::new(format!("container metadata: {error}")))?
            .len();

        // 布局识别：页区长度必须是页大小的整数倍。三个版本的头部长度
        // （320 / 512 / 1024）两两之差不可能是页大小的整数倍，所以判据互斥。
        let current_layout =
            len >= HEADER_LEN as u64 && (len - HEADER_LEN as u64) % PAGE_SIZE as u64 == 0;
        let v2_layout = !current_layout
            && len >= HEADER_LEN_V2 as u64
            && (len - HEADER_LEN_V2 as u64) % PAGE_SIZE as u64 == 0;
        let v1_layout = !current_layout
            && !v2_layout
            && len >= HEADER_LEN_V1 as u64
            && (len - HEADER_LEN_V1 as u64) % PAGE_SIZE as u64 == 0;

        let (header, migrated) = if len < HEADER_LEN_V1 as u64 {
            // 新文件，或旧版头部没写完整：按全新容器建头。
            let blank = Header::blank();
            let bytes = blank.encode();
            file.seek(SeekFrom::Start(0))
                .map_err(|error| KvError::new(format!("seek container header: {error}")))?;
            file.write_all(&bytes)
                .map_err(|error| KvError::new(format!("write container header: {error}")))?;
            file.set_len(HEADER_LEN as u64)
                .map_err(|error| KvError::new(format!("size container header: {error}")))?;
            file.sync_all()
                .map_err(|error| KvError::new(format!("sync container header: {error}")))?;
            (blank, false)
        } else if current_layout {
            let mut raw = [0u8; HEADER_LEN];
            file.seek(SeekFrom::Start(0))
                .map_err(|error| KvError::new(format!("seek container header: {error}")))?;
            file.read_exact(&mut raw)
                .map_err(|error| KvError::new(format!("read container header: {error}")))?;
            (Header::decode(&raw)?, false)
        } else if v2_layout || v1_layout {
            let (old_header_len, slot_count) = if v2_layout {
                (HEADER_LEN_V2, SLOT_COUNT)
            } else {
                (HEADER_LEN_V1, 1)
            };
            let mut raw = vec![0u8; old_header_len];
            file.seek(SeekFrom::Start(0))
                .map_err(|error| KvError::new(format!("seek legacy header: {error}")))?;
            file.read_exact(&mut raw)
                .map_err(|error| KvError::new(format!("read legacy header: {error}")))?;
            let upgraded = LegacyHeader::decode(&raw, slot_count)?.upgrade();
            drop(file);
            migrate_legacy_layout(path, len, old_header_len, &upgraded.encode())?;
            file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(|error| KvError::new(format!("reopen upgraded container: {error}")))?;
            (upgraded, true)
        } else {
            return Err(KvError::new(format!(
                "container file has an invalid length: {len} bytes is neither a whole number of pages"
            )));
        };

        let mut container = Self {
            path: path.to_path_buf(),
            file: Some(file),
            header,
            auth_region_key: None,
            data_region_key: None,
            active_slot: SLOT_REAL,
            spaces: (0..SPACE_COUNT).map(|_| BTreeMap::new()).collect(),
            alive: vec![true; SPACE_COUNT],
            page_count: 0,
            opaque_pages: 0,
            next_record_id: 1,
            chain_tails: [[0u8; CHAIN_LEN]; REGION_COUNT],
            region_last_slot: [None; REGION_COUNT],
            header_dirty: false,
        };
        container.attach_stored_device_factor();
        if migrated {
            // 旧布局升级后头部里还没有 MAC：设备因子解得开就补一枚并立刻落盘。
            container.refresh_header_mac()?;
        }
        // 先验头部、再碰页：头部不可信时绝不拿它的锚去解释页。
        container.verify_header()?;
        container.rescan()?;
        Ok(container)
    }

    /// 头部若已存设备因子，尝试解封并装填设备区密钥。
    ///
    /// 解封失败（换机、TPM 丢失）时不装填：设备区此后所有读写都报错（fail
    /// closed），不会退化成"看起来是空库"。
    fn attach_stored_device_factor(&mut self) {
        if !self.header.has_device {
            return;
        }
        if let Ok(secret) = crate::auth::passphrase::unseal_device_factor(&self.header.device_sealed)
        {
            if let Ok(key) = hkdf32(secret.as_ref(), AUTH_REGION_INFO) {
                self.auth_region_key = Some(Zeroizing::new(key));
            }
        }
    }

    /// 头部 MAC 的密钥（认证区密钥派生）。拿不到设备因子就没有这把钥匙。
    fn header_mac_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        let auth_key = self.auth_region_key.as_ref()?;
        header_mac_key(auth_key).ok().map(Zeroizing::new)
    }

    /// 用当前认证区密钥重算头部 MAC 并落盘（旧布局升级后补认证用）。
    fn refresh_header_mac(&mut self) -> Result<(), KvError> {
        let Some(key) = self.header_mac_key() else {
            return Ok(());
        };
        self.header.seal_mac(&key);
        self.write_header()
    }

    /// 头部认证。打开时第一件事就是它：验不过就不碰页。
    ///
    /// - 头部声明了设备因子：必须用认证区密钥验过 MAC。设备因子解不开（换机、
    ///   TPM 丢失）时拒绝打开——没有钥匙就没有认证，绝不放宽成"看起来是空库"。
    /// - 头部没有设备因子（旧库导入、或本机从不建 TPM 绑定）：文件里没有任何
    ///   可用于认证的密钥，此时至少要求完整性校验值通过——它挡得住损坏与不会
    ///   重算的篡改，挡不住能重算的手工伪造（见交付说明里的残留风险）。
    fn verify_header(&self) -> Result<(), KvError> {
        if self.header.has_device {
            let key = self.header_mac_key().ok_or_else(|| {
                KvError::new(
                    "container header cannot be authenticated: the device factor is unavailable",
                )
            })?;
            if !self.header.verify_mac(&key) {
                return Err(KvError::new("container header failed authentication"));
            }
            return Ok(());
        }
        if !self.header.verify_integrity() {
            return Err(KvError::new(
                "container header failed its integrity check (no device factor is bound to this vault)",
            ));
        }
        Ok(())
    }

    fn device_factor_lost(&self) -> bool {
        self.header.has_device && self.auth_region_key.is_none()
    }

    /// 口令区的有效密钥。
    ///
    /// 头部声明了口令档案时只认真正解锁得到的密钥；档案尚未建立时退回由调用
    /// 方显式缓存的数据密钥派生（[caller_cached_region_key]）。生产里登录成功
    /// 之前没有缓存密钥，这条路径等于「区锁定」；单测与集成测试用它模拟已解锁
    /// 状态。
    fn effective_data_key(&self) -> Option<Zeroizing<[u8; 32]>> {
        if let Some(key) = self.data_region_key.as_ref() {
            return Some(Zeroizing::new(**key));
        }
        if self.header.has_profile {
            return None;
        }
        data_region_fallback()
    }

    fn active_region(&self) -> u8 {
        region_of_slot(self.active_slot)
    }

    /// 键空间属于哪个区：0 = 设备区，其余全部属于当前解锁的那个库。
    fn region_of_space(&self, space: u8) -> u8 {
        if space == SPACE_AUTH {
            REGION_AUTH
        } else {
            self.active_region()
        }
    }

    fn effective_region_key(&self, region: u8) -> Option<Zeroizing<[u8; 32]>> {
        if region == REGION_AUTH {
            if self.device_factor_lost() {
                return None;
            }
            if let Some(key) = self.auth_region_key.as_ref() {
                return Some(Zeroizing::new(**key));
            }
            // 头部没有设备因子（未建立档案，或旧档案不带 TPM 绑定）：只认调用
            // 方交出的密钥；生产构建没有固定密钥退路。
            return auth_region_fallback();
        }
        // 内存里只持有一个数据区密钥：未解锁的那个库页一律解不开。
        if region != self.active_region() {
            return None;
        }
        self.effective_data_key()
    }

    fn require_region_key(&self, region: u8) -> Result<Zeroizing<[u8; 32]>, KvError> {
        if region == REGION_AUTH && self.device_factor_lost() {
            return Err(KvError::new(
                "container device factor is unavailable; the auth region cannot be read",
            ));
        }
        self.effective_region_key(region).ok_or_else(|| {
            KvError::new(format!(
                "container region {region} is locked (unlock the passphrase first)"
            ))
        })
    }

    /// 当前能用的区密钥：认证区，加上当前解锁的那一个库。
    fn available_region_keys(&self) -> Result<Vec<RegionKeys>, KvError> {
        let mut keys: Vec<RegionKeys> = Vec::with_capacity(2);
        for region in [REGION_AUTH, self.active_region()] {
            let Some(region_key) = self.effective_region_key(region) else {
                continue;
            };
            if keys.iter().any(|present| present.region == region) {
                continue;
            }
            keys.push(RegionKeys {
                region,
                chain: chain_key(&region_key)?,
                key: region_key,
            });
        }
        Ok(keys)
    }

    fn read_page(&mut self, page_no: u64) -> Result<Option<Vec<u8>>, KvError> {
        let Some(file) = self.file.as_mut() else {
            return Ok(None);
        };
        let offset = HEADER_LEN as u64 + page_no * PAGE_SIZE as u64;
        let mut raw = vec![0u8; PAGE_SIZE];
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return Ok(None);
        }
        match file.read_exact(&mut raw) {
            Ok(()) => Ok(Some(raw)),
            Err(_) => Ok(None),
        }
    }

    /// 顺序扫描页日志重建内存索引，并按区校验页链与头部链锚。
    ///
    /// 需要截断时（末尾只剩不完整记录，或扫描期间文件被改短）先截断再重扫一遍，
    /// 以便链尾与文件一致；两遍仍不一致说明文件正在被并发改动。
    fn rescan(&mut self) -> Result<(), KvError> {
        for _ in 0..2 {
            let outcome = self.scan_pages()?;
            if let Some(target) = outcome.truncate_to {
                self.truncate_pages(target)?;
                continue;
            }
            self.adopt_scan(&outcome);
            return Ok(());
        }
        Err(KvError::new("container page log changed while scanning"))
    }

    fn truncate_pages(&mut self, page_count: u64) -> Result<(), KvError> {
        let wanted = HEADER_LEN as u64 + page_count * PAGE_SIZE as u64;
        let Some(file) = self.file.as_mut() else {
            return Ok(());
        };
        file.set_len(wanted)
            .map_err(|error| KvError::new(format!("truncate torn page: {error}")))?;
        file.sync_all()
            .map_err(|error| KvError::new(format!("sync after truncating torn page: {error}")))
    }

    /// 把扫描结果装进内存状态（含需要写回头部的链锚）。
    fn adopt_scan(&mut self, outcome: &ScanOutcome) {
        self.page_count = outcome.page_count;
        self.opaque_pages = outcome.opaque_pages;
        self.next_record_id = outcome.next_record_id;
        self.chain_tails = outcome.tails;
        self.region_last_slot = outcome.last_slot;
        for (index, entry) in outcome.anchors.iter().enumerate() {
            if let Some((anchor, tag)) = entry {
                self.header.anchors[index] = *anchor;
                self.header.anchor_tags[index] = *tag;
                self.header_dirty = true;
            }
        }
    }

    fn scan_pages(&mut self) -> Result<ScanOutcome, KvError> {
        for map in &mut self.spaces {
            map.clear();
        }
        let len = match self.file.as_ref() {
            Some(file) => file
                .metadata()
                .map_err(|error| KvError::new(format!("container metadata: {error}")))?
                .len(),
            None => {
                return Ok(ScanOutcome {
                    page_count: 0,
                    opaque_pages: 0,
                    tails: [[0u8; CHAIN_LEN]; REGION_COUNT],
                    last_slot: [None; REGION_COUNT],
                    anchors: [None; REGION_COUNT],
                    next_record_id: 1,
                    truncate_to: None,
                })
            }
        };
        let available = len.saturating_sub(HEADER_LEN as u64) / PAGE_SIZE as u64;
        let keys = self.available_region_keys()?;

        // 拿得到区密钥的区，链从该区派生的起点开始；拿不到钥匙的区留着零，反正
        // 它的页解不开、也不会被写。
        let mut tails = [[0u8; CHAIN_LEN]; REGION_COUNT];
        for key in &keys {
            tails[usize::from(key.region)] = initial_chain_tail(&key.chain, key.region)?;
        }
        let mut last_slot: [Option<u64>; REGION_COUNT] = [None; REGION_COUNT];
        let mut anchor_targets: [Option<(RegionAnchor, [u8; ANCHOR_TAG_LEN])>; REGION_COUNT] =
            [None; REGION_COUNT];
        let mut anchor_hits = [false; REGION_COUNT];
        let mut pending: [Option<PendingRecord>; REGION_COUNT] = [None, None, None];
        let mut opaque_pages = 0u64;
        let mut applied_pages = 0u64;
        let mut next_record_id = 1u32;
        let mut page_no = 0u64;
        let mut torn = false;

        while page_no < available {
            let Some(raw) = self.read_page(page_no)? else {
                torn = true;
                break;
            };
            let opened = self.open_page(&raw, page_no, &tails, &keys)?;
            let PageOpen::Chained {
                region,
                header,
                fragment,
                value,
            } = opened
            else {
                // 未分配空间（另一库的页、缺区密钥、或真空洞）：不报错、不截断、
                // 不猜测内容；跨页记录因此收不全，不会生效。
                opaque_pages += 1;
                for slot in &mut pending {
                    *slot = None;
                }
                page_no += 1;
                continue;
            };
            let index = usize::from(region);
            tails[index] = value;
            last_slot[index] = Some(page_no);
            next_record_id = next_record_id.max(header.record_id.saturating_add(1));
            let anchor = self.header.anchors[index];
            if anchor.last_slot == page_no && anchor.tail == value {
                anchor_hits[index] = true;
            }

            // 片段装配按区分开：两个库的页在同一条日志上交错，互不清空对方。
            let mut complete_record: Option<Vec<u8>> = None;
            match pending[index].as_mut() {
                Some(current) if current.record_id == header.record_id => {
                    current.buffer.extend_from_slice(&fragment);
                    if header.frag_index + 1 >= current.frag_total {
                        complete_record = Some(std::mem::take(&mut current.buffer));
                    }
                }
                _ => {
                    if header.frag_index != 0 {
                        return Err(KvError::new(format!(
                            "container page {page_no} starts mid-record"
                        )));
                    }
                    if header.frag_total <= 1 {
                        complete_record = Some(fragment);
                    } else {
                        pending[index] = Some(PendingRecord {
                            record_id: header.record_id,
                            frag_total: header.frag_total,
                            buffer: fragment,
                        });
                    }
                }
            }
            if let Some(record) = complete_record {
                pending[index] = None;
                self.apply_record(&record)?;
                applied_pages = page_no + 1;
            }
            page_no += 1;
        }

        // 链锚校验：只对拿得到区密钥的区做。另一库的链本进程无从验证，也不该看。
        for key in &keys {
            let index = usize::from(key.region);
            let tag = anchor_tag(&key.key)?;
            let trusted = self.header.anchor_tags[index].ct_eq(&tag).unwrap_u8() == 1;
            let Some(last) = last_slot[index] else {
                // 该区一个可认的页都没有，但头部锚说它有页：整段页日志被删掉了。
                if trusted {
                    return Err(KvError::new(format!(
                        "container region {} page log is missing but the header chain anchor expects pages",
                        key.region
                    )));
                }
                continue;
            };
            if !trusted {
                // 这个区还没建立过锚（旧布局升级来的文件）：采纳当前链尾。
                anchor_targets[index] = Some((
                    RegionAnchor {
                        last_slot: last,
                        tail: tails[index],
                    },
                    tag,
                ));
                continue;
            }
            if !anchor_hits[index] {
                return Err(KvError::new(format!(
                    "container region {} page chain does not match the header chain anchor: the page log was rolled back or truncated",
                    key.region
                )));
            }
            // 崩溃窗口：页已落盘而头部还没更新，锚是链上的祖先——按最新页推进。
            let anchor = self.header.anchors[index];
            if last > anchor.last_slot {
                anchor_targets[index] = Some((
                    RegionAnchor {
                        last_slot: last,
                        tail: tails[index],
                    },
                    tag,
                ));
            }
        }

        let page_count = if opaque_pages > 0 { page_no } else { applied_pages };
        let mut truncate_to = None;
        if torn {
            // 只读到半页：open 已保证当前布局的文件长度是整页的整数倍，所以这
            // 只能是扫描期间文件被截短——收回到最后一个完整页。
            if len > HEADER_LEN as u64 + page_count * PAGE_SIZE as u64 {
                truncate_to = Some(page_count);
            }
        } else if opaque_pages == 0 && page_count < available {
            // 末尾只剩不完整的记录：收回可续写位置。有未分配页时绝不这么做
            // ——那些字节可能正是另一个库的最后一条记录。
            truncate_to = Some(page_count);
        }

        Ok(ScanOutcome {
            page_count,
            opaque_pages,
            tails,
            last_slot,
            anchors: anchor_targets,
            next_record_id,
            truncate_to,
        })
    }

    /// 用当前可用的区密钥解一页，并判定它属不属于本区链。
    ///
    /// 判定（关键：不许无条件跳过）：
    /// 1. 拿各区密钥试解。解得开、但明文前缀里的 prev 不等于该区当前链尾 → 这一
    ///    页是本区的页却接着别人的链（丢页、换序、贴回旧页）→ 报错。
    /// 2. 全都解不开，而 prev 又恰好吃住某区链尾（链接有区分力时）→ 本区页被改
    ///    成解不开的字节 → 报错。
    /// 3. 其余情况按未分配空间处理（另一库的页、缺区密钥、或真空洞）。
    ///
    /// 链尾为零只可能是「这个区没有密钥可用」——不能当「声称属于本区」，否则另
    /// 一个库的第一页会被误判成本区页。有密钥的区其链尾是派生值，链首也有区分力。
    fn open_page(
        &self,
        raw: &[u8],
        page_no: u64,
        tails: &[[u8; CHAIN_LEN]; REGION_COUNT],
        keys: &[RegionKeys],
    ) -> Result<PageOpen, KvError> {
        let prev = page_prev_prefix(raw);
        let mut claimed = None;
        for key in keys {
            let tail = tails[usize::from(key.region)];
            if tail != [0u8; CHAIN_LEN] && prev.ct_eq(&tail).unwrap_u8() == 1 {
                claimed = Some(key.region);
            }
            if let Some((header, fragment, value)) =
                self.open_chained_page(raw, page_no, key, tails)?
            {
                return Ok(PageOpen::Chained {
                    region: key.region,
                    header,
                    fragment,
                    value,
                });
            }
        }
        if let Some(region) = claimed {
            return Err(KvError::new(format!(
                "container page {page_no} claims the region {region} page chain but fails authentication"
            )));
        }
        Ok(PageOpen::Unallocated)
    }

    /// 用一区的密钥解一页；解得开就返回页头、片段与该页链值。
    ///
    /// 两种页布局：本版（nonce 与密文之间夹着 prev 前缀）与本版之前的旧页
    /// （没有链字段，prev 取本区当前链尾，只读兼容）。
    fn open_chained_page(
        &self,
        raw: &[u8],
        page_no: u64,
        key: &RegionKeys,
        tails: &[[u8; CHAIN_LEN]; REGION_COUNT],
    ) -> Result<Option<(PageHeader, Vec<u8>, [u8; CHAIN_LEN])>, KvError> {
        let index = usize::from(key.region);
        let tail = tails[index];
        let prev = page_prev_prefix(raw);
        let page_key = page_key(&key.key, key.region, page_no)?;

        let mut sealed = Vec::with_capacity(PAGE_SIZE - CHAIN_LEN);
        if let (Some(nonce), Some(body)) = (raw.get(..NONCE_LEN), raw.get(PAGE_PREFIX..)) {
            sealed.extend_from_slice(nonce);
            sealed.extend_from_slice(body);
        }
        if let Ok(plain) = sealed_box::open(&page_key, &sealed) {
            if plain.len() != PAGE_PLAIN {
                return Err(KvError::new(format!(
                    "container page {page_no} decrypted to an invalid length"
                )));
            }
            let Some(header) = PageHeader::decode(&plain) else {
                return Err(KvError::new(format!(
                    "container page {page_no} has a malformed header"
                )));
            };
            check_page_header(&header, key.region, page_no)?;
            if header.prev.ct_eq(&prev).unwrap_u8() != 1 {
                // 密文里的 prev 副本与明文前缀不一致：前缀被改过。
                return Err(KvError::new(format!(
                    "container page {page_no} has a tampered chain prefix"
                )));
            }
            if prev.ct_eq(&tail).unwrap_u8() != 1 {
                return Err(KvError::new(format!(
                    "container page {page_no} authenticates for region {} but breaks its page chain",
                    key.region
                )));
            }
            let fragment = plain
                .get(PAGE_HDR..)
                .ok_or_else(|| KvError::new("container page payload is truncated"))?
                .to_vec();
            let value = page_chain_value(&key.chain, key.region, page_no, &tail, raw);
            return Ok(Some((header, fragment, value)));
        }

        // 旧格式页：没有链字段，只能靠 AEAD 认页，prev 取本区当前链尾。
        if let Ok(plain) = sealed_box::open(&page_key, raw) {
            if plain.len() != LEGACY_PAGE_PLAIN {
                return Err(KvError::new(format!(
                    "container page {page_no} decrypted to an invalid length"
                )));
            }
            let Some(header) = PageHeader::decode(&plain) else {
                return Err(KvError::new(format!(
                    "container page {page_no} has a malformed header"
                )));
            };
            check_page_header(&header, key.region, page_no)?;
            let fragment = plain
                .get(20..)
                .ok_or_else(|| KvError::new("container page payload is truncated"))?
                .to_vec();
            let value = page_chain_value(&key.chain, key.region, page_no, &tail, raw);
            return Ok(Some((header, fragment, value)));
        }
        Ok(None)
    }


    fn apply_record(&mut self, record: &[u8]) -> Result<(), KvError> {
        let count = record
            .get(..2)
            .ok_or_else(|| KvError::new("container record is truncated"))?;
        let count = u16::from_le_bytes(
            count
                .try_into()
                .map_err(|_| KvError::new("container record count is malformed"))?,
        );
        let mut cursor = 2usize;
        for _ in 0..count {
            let op = *record
                .get(cursor)
                .ok_or_else(|| KvError::new("container op is truncated"))?;
            cursor += 1;
            let space = *record
                .get(cursor)
                .ok_or_else(|| KvError::new("container op space is truncated"))?;
            cursor += 1;
            cursor += 32; // key_tag：键名在密文里另有副本，重建索引不用它
            let key_len = usize::from(read_u16(record, &mut cursor)?);
            let key = record
                .get(cursor..cursor + key_len)
                .ok_or_else(|| KvError::new("container op key is truncated"))?
                .to_vec();
            cursor += key_len;
            let value_len = usize::try_from(read_u32(record, &mut cursor)?)
                .map_err(|_| KvError::new("container op value is too long"))?;
            let value = record
                .get(cursor..cursor + value_len)
                .ok_or_else(|| KvError::new("container op value is truncated"))?
                .to_vec();
            cursor += value_len;

            let map = self
                .spaces
                .get_mut(usize::from(space))
                .ok_or_else(|| KvError::new("container record references an unknown keyspace"))?;
            match op {
                OP_PUT => {
                    map.insert(key, value);
                }
                OP_DELETE => {
                    map.remove(&key);
                }
                _ => return Err(KvError::new("container record has an unknown op")),
            }
        }
        Ok(())
    }

    /// 把一区内的记录写成页（必要时切页）。
    ///
    /// 每页把本区当前链尾当 prev 写进明文前缀与明文头两份；写盘后按本页字节算
    /// 出新链尾，并把链锚推进到本页——头部随后由 [Container::sync] 落盘。
    fn append_record(&mut self, region: u8, record: &[u8]) -> Result<(), KvError> {
        let region_key = self.require_region_key(region)?;
        let chain = chain_key(&region_key)?;
        let tag = anchor_tag(&region_key)?;
        let record_id = self.next_record_id;
        self.next_record_id = self.next_record_id.wrapping_add(1);
        let total = u16::try_from(record.len().div_ceil(PAGE_DATA).max(1))
            .map_err(|_| KvError::new("container record needs too many pages"))?;
        let index = usize::from(region);
        // 这个区在盘上还没有页：链从该区密钥派生的起点开始。不能拿内存里的链尾
        // 兜底——密钥刚换过（比如刚装填设备因子）而还没重扫时，那份链尾是旧密钥
        // 算的，写进去就成了断链。
        let mut tail = if self.region_last_slot[index].is_none() {
            initial_chain_tail(&chain, region)?
        } else {
            self.chain_tails[index]
        };

        for frag_index in 0..total {
            let start = usize::from(frag_index) * PAGE_DATA;
            let end = (start + PAGE_DATA).min(record.len());
            let prev = tail;
            let mut plain = vec![0u8; PAGE_PLAIN];
            PageHeader {
                region,
                frag_index,
                frag_total: total,
                page_no: self.page_count,
                record_id,
                prev,
            }
            .encode_into(&mut plain);
            if let (Some(slot), Some(chunk)) = (plain.get_mut(PAGE_HDR..), record.get(start..end)) {
                slot.get_mut(..chunk.len())
                    .ok_or_else(|| KvError::new("container page payload overflow"))?
                    .copy_from_slice(chunk);
            }
            let key = page_key(&region_key, region, self.page_count)?;
            let sealed = sealed_box::seal(&key, &plain);
            if sealed.len() != PAGE_SIZE - CHAIN_LEN {
                return Err(KvError::new("container page sealed to an invalid length"));
            }
            // 落盘形态：nonce || prev || 密文与标签
            let mut page = Vec::with_capacity(PAGE_SIZE);
            page.extend_from_slice(
                sealed
                    .get(..NONCE_LEN)
                    .ok_or_else(|| KvError::new("container page nonce is truncated"))?,
            );
            page.extend_from_slice(&prev);
            page.extend_from_slice(
                sealed
                    .get(NONCE_LEN..)
                    .ok_or_else(|| KvError::new("container page body is truncated"))?,
            );
            if page.len() != PAGE_SIZE {
                return Err(KvError::new("container page has an invalid length"));
            }
            let value = page_chain_value(&chain, region, self.page_count, &prev, &page);
            let offset = HEADER_LEN as u64 + self.page_count * PAGE_SIZE as u64;
            let file = self
                .file
                .as_mut()
                .ok_or_else(|| KvError::new("container is closed"))?;
            file.seek(SeekFrom::Start(offset))
                .map_err(|error| KvError::new(format!("seek container page: {error}")))?;
            file.write_all(&page)
                .map_err(|error| KvError::new(format!("write container page: {error}")))?;
            tail = value;
            self.chain_tails[index] = value;
            self.region_last_slot[index] = Some(self.page_count);
            self.header.anchors[index] = RegionAnchor {
                last_slot: self.page_count,
                tail: value,
            };
            self.header.anchor_tags[index] = tag;
            self.header_dirty = true;
            self.page_count += 1;
        }
        Ok(())
    }

    fn commit(&mut self, ops: &[WriteOp]) -> Result<(), KvError> {
        if ops.is_empty() {
            return Ok(());
        }
        for op in ops {
            match self.alive.get(usize::from(op.space)) {
                Some(true) => {}
                Some(false) => {
                    return Err(KvError::new(format!("keyspace {} is closed", op.space)));
                }
                None => return Err(KvError::new("commit targets an unknown keyspace")),
            }
        }

        // 一个事务可能同时落设备区与当前库所在区，按区分成两条记录。
        for region in [REGION_AUTH, self.active_region()] {
            let mut encoded = Vec::new();
            let mut count = 0u16;
            for op in ops.iter().filter(|op| self.region_of_space(op.space) == region) {
                let region_key = self.require_region_key(region)?;
                let index_key = key_index_key(&region_key, op.space)?;
                let tag = key_tag(&index_key, &op.key)?;
                let key_len = u16::try_from(op.key.len())
                    .map_err(|_| KvError::new("container key is too long"))?;
                let value: &[u8] = op.value.as_deref().unwrap_or(&[]);
                encoded.push(if op.value.is_some() { OP_PUT } else { OP_DELETE });
                encoded.push(op.space);
                encoded.extend_from_slice(&tag);
                encoded.extend_from_slice(&key_len.to_le_bytes());
                encoded.extend_from_slice(&op.key);
                let value_len = u32::try_from(value.len())
                    .map_err(|_| KvError::new("container value is too long"))?;
                encoded.extend_from_slice(&value_len.to_le_bytes());
                encoded.extend_from_slice(value);
                count = count
                    .checked_add(1)
                    .ok_or_else(|| KvError::new("container record has too many ops"))?;
            }
            if count == 0 {
                continue;
            }
            let mut full = Vec::with_capacity(encoded.len() + 2);
            full.extend_from_slice(&count.to_le_bytes());
            full.extend_from_slice(&encoded);
            self.append_record(region, &full)?;
        }

        for op in ops {
            if let Some(map) = self.spaces.get_mut(usize::from(op.space)) {
                match op.value.as_ref() {
                    Some(value) => {
                        map.insert(op.key.clone(), value.clone());
                    }
                    None => {
                        map.remove(&op.key);
                    }
                }
            }
        }
        Ok(())
    }

    /// 落盘。
    ///
    /// 顺序固定为「页先、头部后」：头部里的链锚不能指向还没落盘的页，否则崩溃
    /// 后重开会把正常的库误判成被回滚。`Buffer` 级别不写头部——那种级别本就不
    /// 保证落盘，写头部只会制造「锚先于页」的窗口。
    fn sync(&mut self, mode: PersistMode) -> Result<(), KvError> {
        if let Some(file) = self.file.as_mut() {
            file.flush()
                .map_err(|error| KvError::new(format!("flush container: {error}")))?;
            if mode != PersistMode::Buffer {
                file.sync_data()
                    .map_err(|error| KvError::new(format!("sync container data: {error}")))?;
            }
        }
        if mode == PersistMode::Buffer {
            return Ok(());
        }
        if self.header_dirty {
            self.write_header()?;
        }
        if mode == PersistMode::SyncAll {
            if let Some(file) = self.file.as_mut() {
                file.sync_all()
                    .map_err(|error| KvError::new(format!("sync container: {error}")))?;
            }
        }
        Ok(())
    }

    fn close(&mut self) {
        if self.file.is_none() {
            return;
        }
        _ = self.sync(PersistMode::SyncAll);
        let _ = self.compact();
        self.file = None;
    }

    /// 活条目重写成新文件再原子替换；任何一步失败都保留原文件。
    ///
    /// 只要存在解不开的页就完全跳过：那些页很可能就是另一个库的全部数据，
    /// 重写会把它们从文件里抹掉。宁可让本库的页日志长着，也不动别人的字节。
    fn compact(&mut self) -> Result<(), KvError> {
        if self.opaque_pages > 0 {
            return Ok(());
        }
        let Some(auth_key) = self.auth_region_key.as_ref().map(|key| Zeroizing::new(**key)) else {
            return Ok(());
        };
        let Some(data_key) = self.effective_data_key() else {
            return Ok(());
        };
        let live_bytes: usize = self
            .spaces
            .iter()
            .map(|map| {
                map.iter()
                    .map(|(key, value)| key.len() + value.len() + 40)
                    .sum::<usize>()
            })
            .sum();
        let used_bytes = usize::try_from(self.page_count)
            .unwrap_or(usize::MAX)
            .saturating_mul(PAGE_SIZE);
        if used_bytes <= live_bytes.saturating_mul(2).saturating_add(64 * 1024) {
            return Ok(());
        }

        let temp_path = self.path.with_extension("dat.compact");
        let data_region = self.active_region();
        let chains = match Self::write_compacted(
            &temp_path,
            &self.spaces,
            &auth_key,
            &data_key,
            data_region,
        ) {
            Ok(chains) => chains,
            Err(_) => {
                let _ = std::fs::remove_file(&temp_path);
                return Ok(());
            }
        };
        // 新文件的页链从各区第一条页重新起步：锚换成新链尾，并标记该区锚已
        // 建立。这个文件里只剩本区与设备区的页（有未分配页时根本不会走到这里），
        // 所以换锚不会碰到另一个库的链。
        for (index, entry) in chains.iter().enumerate() {
            if let Some((anchor, tag)) = entry {
                self.header.anchors[index] = *anchor;
                self.header.anchor_tags[index] = *tag;
            }
        }
        if let Some(key) = header_mac_key(&auth_key).ok() {
            self.header.seal_mac(&key);
        }
        let header_bytes = self.header.encode();
        {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&temp_path)
                .map_err(|error| KvError::new(format!("open compaction file: {error}")))?;
            file.seek(SeekFrom::Start(0))
                .map_err(|error| KvError::new(format!("seek compaction header: {error}")))?;
            file.write_all(&header_bytes)
                .map_err(|error| KvError::new(format!("write compaction header: {error}")))?;
            file.sync_all()
                .map_err(|error| KvError::new(format!("sync compaction header: {error}")))?;
        }
        self.file = None;
        let renamed = std::fs::rename(&temp_path, &self.path);
        if renamed.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        self.file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .ok();
        self.header_dirty = false;
        self.rescan()?;
        Ok(())
    }

    /// 把活条目重写成新文件，返回每个区的新链锚。
    ///
    /// 头部由调用方在页写完之后覆盖（占位区先留零），因为锚必须与这里写出的页
    /// 链一致。
    fn write_compacted(
        temp_path: &Path,
        spaces: &[BTreeMap<Vec<u8>, Vec<u8>>],
        auth_key: &[u8; 32],
        data_key: &[u8; 32],
        data_region: u8,
    ) -> Result<[Option<(RegionAnchor, [u8; ANCHOR_TAG_LEN])>; REGION_COUNT], KvError> {
        let mut chains: [Option<(RegionAnchor, [u8; ANCHOR_TAG_LEN])>; REGION_COUNT] =
            [None; REGION_COUNT];
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(temp_path)
            .map_err(|error| KvError::new(format!("create compaction file: {error}")))?;
        file.write_all(&[0u8; HEADER_LEN])
            .map_err(|error| KvError::new(format!("reserve compaction header: {error}")))?;
        let mut page_no = 0u64;
        let mut record_id = 1u32;
        for region in [REGION_AUTH, data_region] {
            let region_key: &[u8; 32] = if region == REGION_AUTH {
                auth_key
            } else {
                data_key
            };
            let chain = chain_key(region_key)?;
            let tag = anchor_tag(region_key)?;
            let mut tail = initial_chain_tail(&chain, region)?;
            let mut encoded = Vec::new();
            let mut count = 0u16;
            for (space, map) in spaces.iter().enumerate() {
                let space =
                    u8::try_from(space).map_err(|_| KvError::new("keyspace index overflow"))?;
                let space_region = if space == SPACE_AUTH {
                    REGION_AUTH
                } else {
                    data_region
                };
                if space_region != region {
                    continue;
                }
                let index_key = key_index_key(region_key, space)?;
                for (key, value) in map {
                    let tag = key_tag(&index_key, key)?;
                    let key_len = u16::try_from(key.len())
                        .map_err(|_| KvError::new("container key is too long"))?;
                    let value_len = u32::try_from(value.len())
                        .map_err(|_| KvError::new("container value is too long"))?;
                    encoded.push(OP_PUT);
                    encoded.push(space);
                    encoded.extend_from_slice(&tag);
                    encoded.extend_from_slice(&key_len.to_le_bytes());
                    encoded.extend_from_slice(key);
                    encoded.extend_from_slice(&value_len.to_le_bytes());
                    encoded.extend_from_slice(value);
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| KvError::new("compaction record has too many ops"))?;
                }
            }
            if count == 0 {
                continue;
            }
            let mut full = Vec::with_capacity(encoded.len() + 2);
            full.extend_from_slice(&count.to_le_bytes());
            full.extend_from_slice(&encoded);
            let total = u16::try_from(full.len().div_ceil(PAGE_DATA).max(1))
                .map_err(|_| KvError::new("compaction record needs too many pages"))?;
            for frag_index in 0..total {
                let start = usize::from(frag_index) * PAGE_DATA;
                let end = (start + PAGE_DATA).min(full.len());
                let prev = tail;
                let mut plain = vec![0u8; PAGE_PLAIN];
                PageHeader {
                    region,
                    frag_index,
                    frag_total: total,
                    page_no,
                    record_id,
                    prev,
                }
                .encode_into(&mut plain);
                if let (Some(slot), Some(chunk)) = (plain.get_mut(PAGE_HDR..), full.get(start..end))
                {
                    slot.get_mut(..chunk.len())
                        .ok_or_else(|| KvError::new("compaction page payload overflow"))?
                        .copy_from_slice(chunk);
                }
                let key = page_key(region_key, region, page_no)?;
                let sealed = sealed_box::seal(&key, &plain);
                if sealed.len() != PAGE_SIZE - CHAIN_LEN {
                    return Err(KvError::new("compaction page sealed to an invalid length"));
                }
                let mut page = Vec::with_capacity(PAGE_SIZE);
                page.extend_from_slice(
                    sealed
                        .get(..NONCE_LEN)
                        .ok_or_else(|| KvError::new("compaction page nonce is truncated"))?,
                );
                page.extend_from_slice(&prev);
                page.extend_from_slice(
                    sealed
                        .get(NONCE_LEN..)
                        .ok_or_else(|| KvError::new("compaction page body is truncated"))?,
                );
                if page.len() != PAGE_SIZE {
                    return Err(KvError::new("compaction page has an invalid length"));
                }
                tail = page_chain_value(&chain, region, page_no, &prev, &page);
                let offset = HEADER_LEN as u64 + page_no * PAGE_SIZE as u64;
                file.seek(SeekFrom::Start(offset))
                    .map_err(|error| KvError::new(format!("seek compaction page: {error}")))?;
                file.write_all(&page)
                    .map_err(|error| KvError::new(format!("write compaction page: {error}")))?;
                chains[usize::from(region)] = Some((
                    RegionAnchor {
                        last_slot: page_no,
                        tail,
                    },
                    tag,
                ));
                page_no += 1;
            }
            record_id = record_id.wrapping_add(1);
        }
        file.set_len(HEADER_LEN as u64 + page_no * PAGE_SIZE as u64)
            .map_err(|error| KvError::new(format!("size compaction file: {error}")))?;
        file.sync_all()
            .map_err(|error| KvError::new(format!("sync compaction file: {error}")))?;
        Ok(chains)
    }

    /// 写头部：先用认证区密钥给它打 MAC（没有设备因子时保持随机字节），再落盘。
    fn write_header(&mut self) -> Result<(), KvError> {
        if let Some(key) = self.header_mac_key() {
            self.header.seal_mac(&key);
        }
        // encode 会重算完整性字段：把它同步回结构体，内存里的头部才和盘上一致。
        self.header.integrity = self.header.integrity_of();
        let bytes = self.header.encode();
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| KvError::new("container is closed"))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|error| KvError::new(format!("seek container header: {error}")))?;
        file.write_all(&bytes)
            .map_err(|error| KvError::new(format!("write container header: {error}")))?;
        file.sync_all()
            .map_err(|error| KvError::new(format!("sync container header: {error}")))?;
        self.header_dirty = false;
        Ok(())
    }

    fn check_alive(&self, ks: &OptimisticTxKeyspace) -> Result<(), KvError> {
        match self.alive.get(usize::from(ks.space)) {
            Some(true) => Ok(()),
            Some(false) => Err(KvError::new(format!("keyspace {} is closed", ks.space))),
            None => Err(KvError::new("unknown keyspace")),
        }
    }

    fn attach_device(
        &mut self,
        device_secret: &[u8; 32],
        sealed: &[u8],
    ) -> Result<(), KvError> {
        let key = hkdf32(device_secret, AUTH_REGION_INFO)?;
        self.header.device_sealed = sealed.to_vec();
        self.header.has_device = true;
        self.auth_region_key = Some(Zeroizing::new(key));
        self.write_header()
    }

    fn attach_passphrase(
        &mut self,
        salt: &[u8; SALT_LEN],
        verifier: &[u8; VERIFIER_LEN],
        base_key: &[u8; 32],
    ) -> Result<(), KvError> {
        let key = hkdf32(base_key, DATA_REGION_INFO)?;
        self.header.slots[SLOT_REAL].salt = *salt;
        self.header.slots[SLOT_REAL].verifier = *verifier;
        self.header.has_profile = true;
        self.active_slot = SLOT_REAL;
        self.data_region_key = Some(Zeroizing::new(key));
        self.write_header()?;
        self.rescan()
    }

    /// 写入（或更换）假库的密钥槽：只改头部里那 48 字节，不碰页日志。
    ///
    /// 不装填假库区密钥：这个进程仍待在真库里，假库的页依旧解不开。
    fn attach_duress_passphrase(
        &mut self,
        salt: &[u8; SALT_LEN],
        verifier: &[u8; VERIFIER_LEN],
    ) -> Result<(), KvError> {
        self.header.slots[SLOT_DURESS].salt = *salt;
        self.header.slots[SLOT_DURESS].verifier = *verifier;
        self.write_header()
    }

    /// 清掉假库密钥槽：换成新的 CSPRNG 随机字节。
    ///
    /// 旧假库的页从此没有任何可推的密钥（口令校验值与 salt 一起没了），等价于
    /// 那些页被密码学抹除；文件长度与页字节一个不动。
    fn clear_duress_slot(&mut self) -> Result<(), KvError> {
        self.header.slots[SLOT_DURESS].re_randomize();
        self.write_header()
    }

    /// 采用一份已有的口令校验值（旧库迁移）：只写头部，口令区密钥留待解锁。
    fn adopt_passphrase_header(
        &mut self,
        salt: &[u8; SALT_LEN],
        verifier: &[u8; VERIFIER_LEN],
    ) -> Result<(), KvError> {
        self.header.slots[SLOT_REAL].salt = *salt;
        self.header.slots[SLOT_REAL].verifier = *verifier;
        self.header.has_profile = true;
        self.write_header()
    }

    /// 只做一次恒定时间口令校验，不动任何状态。
    fn verify_slot(&self, slot: usize, base_key: &[u8; 32]) -> Result<bool, KvError> {
        let key_slot = self
            .header
            .slots
            .get(slot)
            .ok_or_else(|| KvError::new("container key slot index is out of range"))?;
        let (verifier, _factor) = kdf::derive_login_subkeys(base_key)
            .map_err(|error| KvError::new(format!("derive login subkeys: {error}")))?;
        Ok(verifier.as_ref().ct_eq(&key_slot.verifier).unwrap_u8() == 1)
    }

    fn key_slot_salts(&self) -> [[u8; SALT_LEN]; SLOT_COUNT] {
        let mut salts = [[0u8; SALT_LEN]; SLOT_COUNT];
        for (index, key_slot) in self.header.slots.iter().enumerate() {
            salts[index] = key_slot.salt;
        }
        salts
    }

    /// 校验并解锁指定密钥槽；口令不符返回 `Ok(false)`。
    fn unlock_slot(&mut self, slot: usize, base_key: &[u8; 32]) -> Result<bool, KvError> {
        if slot == SLOT_REAL && !self.header.has_profile {
            return Err(KvError::new("container has no passphrase profile"));
        }
        if slot != SLOT_REAL && slot != SLOT_DURESS {
            return Err(KvError::new("container key slot index is out of range"));
        }
        if !self.verify_slot(slot, base_key)? {
            return Ok(false);
        }
        let info: &[u8] = if slot == SLOT_REAL {
            DATA_REGION_INFO
        } else {
            DURESS_REGION_INFO
        };
        let key = hkdf32(base_key, info)?;
        self.active_slot = slot;
        self.data_region_key = Some(Zeroizing::new(key));
        self.rescan()?;
        Ok(true)
    }

    fn any_pages_in(&self, space: u8) -> bool {
        self.spaces
            .get(usize::from(space))
            .is_some_and(|map| !map.is_empty())
    }
}

fn read_u16(record: &[u8], cursor: &mut usize) -> Result<u16, KvError> {
    let bytes = record
        .get(*cursor..*cursor + 2)
        .ok_or_else(|| KvError::new("container record integer is truncated"))?;
    *cursor += 2;
    bytes
        .try_into()
        .map(u16::from_le_bytes)
        .map_err(|_| KvError::new("container record integer is malformed"))
}

fn read_u32(record: &[u8], cursor: &mut usize) -> Result<u32, KvError> {
    let bytes = record
        .get(*cursor..*cursor + 4)
        .ok_or_else(|| KvError::new("container record integer is truncated"))?;
    *cursor += 4;
    bytes
        .try_into()
        .map(u32::from_le_bytes)
        .map_err(|_| KvError::new("container record integer is malformed"))
}

/// 区密钥的兜底来源：调用方显式交出并缓存的数据密钥（`cache_data_key` /
/// `set_cached_key_for_test`）。没有缓存密钥就返回 None，区保持锁定——
/// 生产构建里不存在固定密钥的退路。
fn caller_cached_region_key(info: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let data_key = crate::auth::passphrase::get_data_key().ok()?;
    hkdf32(&data_key, info).ok().map(Zeroizing::new)
}

/// 设备区兜底：生产构建只认调用方缓存的密钥（登录前没有缓存密钥，等于锁定）；
/// 单测构建用固定测试密钥，与 `seal_login_device_secret` 的 cfg(test) 分支同一意图。
#[cfg(test)]
fn auth_region_fallback() -> Option<Zeroizing<[u8; 32]>> {
    hkdf32(&[0x74u8; 32], AUTH_FALLBACK_INFO)
        .ok()
        .map(Zeroizing::new)
}

#[cfg(not(test))]
fn auth_region_fallback() -> Option<Zeroizing<[u8; 32]>> {
    caller_cached_region_key(AUTH_FALLBACK_INFO)
}

/// 口令区兜底：单测构建在连缓存密钥都没有时用固定测试密钥，其余情形只认缓存密钥。
#[cfg(test)]
fn data_region_fallback() -> Option<Zeroizing<[u8; 32]>> {
    caller_cached_region_key(DATA_FALLBACK_INFO).or_else(|| {
        hkdf32(&[0x91u8; 32], DATA_FALLBACK_INFO)
            .ok()
            .map(Zeroizing::new)
    })
}

#[cfg(not(test))]
fn data_region_fallback() -> Option<Zeroizing<[u8; 32]>> {
    caller_cached_region_key(DATA_FALLBACK_INFO)
}

// ---- 对外 KV 接口（形状与原 fjall 用法一致） ----

/// 取值为所有权字节；`AsRef<[u8]>` 只有唯一实现，调用点不会有多重推断。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bytes(Vec<u8>);

impl Bytes {
    /// 复制成 `Vec<u8>`。
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.clone()
    }

    /// 借用为字节切片。
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::Deref for Bytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// 迭代返回的条目。
#[derive(Debug, Clone)]
pub struct Item {
    key: Bytes,
    value: Bytes,
}

impl Item {
    /// 取出键与值。容器层这里不会失败（保留 `Result` 形状以便调用点不改）。
    ///
    /// # Errors
    ///
    /// 当前实现从不返回错误。
    pub fn into_inner(self) -> Result<(Bytes, Bytes), KvError> {
        Ok((self.key, self.value))
    }

    /// 键。
    #[must_use]
    pub fn key(&self) -> &Bytes {
        &self.key
    }

    /// 值。
    #[must_use]
    pub fn value(&self) -> &Bytes {
        &self.value
    }
}

/// 键空间句柄。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptimisticTxKeyspace {
    space: u8,
}

impl OptimisticTxKeyspace {
    /// 键空间号。
    #[must_use]
    pub fn space(&self) -> u8 {
        self.space
    }
}

impl AsRef<OptimisticTxKeyspace> for OptimisticTxKeyspace {
    fn as_ref(&self) -> &Self {
        self
    }
}

type Shared = Arc<Mutex<Container>>;

fn collect_items(state: &Container, space: u8, prefix: &[u8]) -> Vec<Item> {
    let Some(map) = state.spaces.get(usize::from(space)) else {
        return Vec::new();
    };
    map.iter()
        .filter(|(key, _)| key.starts_with(prefix))
        .map(|(key, value)| Item {
            key: Bytes(key.clone()),
            value: Bytes(value.clone()),
        })
        .collect()
}

/// 读事务视图。
pub struct Snapshot {
    shared: Shared,
}

impl Snapshot {
    /// 读一个键。
    ///
    /// # Errors
    ///
    /// 键空间已关闭、设备因子不可用或容器已关闭时返回错误。
    pub fn get<K: AsRef<[u8]>>(
        &self,
        ks: &OptimisticTxKeyspace,
        key: K,
    ) -> Result<Option<Bytes>, KvError> {
        let state = self.shared.lock();
        state.check_alive(ks)?;
        if state.device_factor_lost() && ks.space == SPACE_AUTH {
            return Err(KvError::new(
                "container device factor is unavailable; the auth region cannot be read",
            ));
        }
        let Some(map) = state.spaces.get(usize::from(ks.space)) else {
            return Err(KvError::new("unknown keyspace"));
        };
        Ok(map.get(key.as_ref()).cloned().map(Bytes))
    }

    /// 键是否存在。
    ///
    /// # Errors
    ///
    /// 同 [`Snapshot::get`]。
    pub fn contains_key<K: AsRef<[u8]>>(
        &self,
        ks: &OptimisticTxKeyspace,
        key: K,
    ) -> Result<bool, KvError> {
        Ok(self.get(ks, key)?.is_some())
    }

    /// 按明文键升序遍历整个键空间（键空间已关闭时为空）。
    #[must_use]
    pub fn iter(&self, ks: &OptimisticTxKeyspace) -> std::vec::IntoIter<Item> {
        let state = self.shared.lock();
        if state.check_alive(ks).is_err() {
            return Vec::new().into_iter();
        }
        collect_items(&state, ks.space, &[]).into_iter()
    }

    /// 前缀扫描（键空间已关闭时为空）。
    #[must_use]
    pub fn prefix<P: AsRef<[u8]>>(
        &self,
        ks: &OptimisticTxKeyspace,
        prefix: P,
    ) -> std::vec::IntoIter<Item> {
        let state = self.shared.lock();
        if state.check_alive(ks).is_err() {
            return Vec::new().into_iter();
        }
        collect_items(&state, ks.space, prefix.as_ref()).into_iter()
    }
}

/// 写事务：操作先缓存，`commit` 时一次性落成页记录。
pub struct OptimisticWriteTx {
    shared: Shared,
    ops: Vec<WriteOp>,
}

impl OptimisticWriteTx {
    /// 事务内读（先看自己未提交的写）。
    ///
    /// # Errors
    ///
    /// 键空间已关闭时返回错误。
    pub fn get<K: AsRef<[u8]>>(
        &self,
        ks: &OptimisticTxKeyspace,
        key: K,
    ) -> Result<Option<Bytes>, KvError> {
        let key = key.as_ref();
        for op in self.ops.iter().rev() {
            if op.space == ks.space && op.key == key {
                return Ok(op.value.clone().map(Bytes));
            }
        }
        let state = self.shared.lock();
        state.check_alive(ks)?;
        if state.device_factor_lost() && ks.space == SPACE_AUTH {
            return Err(KvError::new(
                "container device factor is unavailable; the auth region cannot be read",
            ));
        }
        let Some(map) = state.spaces.get(usize::from(ks.space)) else {
            return Err(KvError::new("unknown keyspace"));
        };
        Ok(map.get(key).cloned().map(Bytes))
    }

    /// 事务内判断存在性。
    ///
    /// # Errors
    ///
    /// 同 [`OptimisticWriteTx::get`]。
    pub fn contains_key<K: AsRef<[u8]>>(
        &self,
        ks: &OptimisticTxKeyspace,
        key: K,
    ) -> Result<bool, KvError> {
        Ok(self.get(ks, key)?.is_some())
    }

    /// 事务内遍历（含未提交的写）。
    #[must_use]
    pub fn iter(&self, ks: &OptimisticTxKeyspace) -> std::vec::IntoIter<Item> {
        let state = self.shared.lock();
        if state.check_alive(ks).is_err() {
            return Vec::new().into_iter();
        }
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = state
            .spaces
            .get(usize::from(ks.space))
            .cloned()
            .unwrap_or_default();
        for op in &self.ops {
            if op.space != ks.space {
                continue;
            }
            match op.value.as_ref() {
                Some(value) => {
                    merged.insert(op.key.clone(), value.clone());
                }
                None => {
                    merged.remove(&op.key);
                }
            }
        }
        merged
            .into_iter()
            .map(|(key, value)| Item {
                key: Bytes(key),
                value: Bytes(value),
            })
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// 写入一个键。
    pub fn insert<K: AsRef<[u8]>, V: AsRef<[u8]>>(
        &mut self,
        ks: &OptimisticTxKeyspace,
        key: K,
        value: V,
    ) {
        self.ops.push(WriteOp {
            space: ks.space,
            key: key.as_ref().to_vec(),
            value: Some(value.as_ref().to_vec()),
        });
    }

    /// 删除一个键。
    pub fn remove<K: AsRef<[u8]>>(&mut self, ks: &OptimisticTxKeyspace, key: K) {
        self.ops.push(WriteOp {
            space: ks.space,
            key: key.as_ref().to_vec(),
            value: None,
        });
    }

    /// 提交并落盘（`SyncData`）。
    ///
    /// # Errors
    ///
    /// 区未解锁、键空间已关闭或落盘失败时返回错误。
    pub fn commit(self) -> Result<(), KvError> {
        let mut state = self.shared.lock();
        state.commit(&self.ops)?;
        state.sync(PersistMode::SyncData)
    }
}

/// 容器库句柄。
#[derive(Clone)]
pub struct OptimisticTxDatabase {
    shared: Shared,
}

impl OptimisticTxDatabase {
    /// 打开（必要时创建）容器文件。
    ///
    /// # Errors
    ///
    /// 文件读写、头部解析或页日志认证失败时返回错误。
    pub fn open(path: &Path) -> Result<Self, KvError> {
        Ok(Self {
            shared: Arc::new(Mutex::new(Container::open(path)?)),
        })
    }

    /// 读事务视图。
    #[must_use]
    pub fn read_tx(&self) -> Snapshot {
        Snapshot {
            shared: self.shared.clone(),
        }
    }

    /// 写事务。
    ///
    /// # Errors
    ///
    /// 容器已关闭时返回错误。
    pub fn write_tx(&self) -> Result<OptimisticWriteTx, KvError> {
        if self.shared.lock().file.is_none() {
            return Err(KvError::new("container is closed"));
        }
        Ok(OptimisticWriteTx {
            shared: self.shared.clone(),
            ops: Vec::new(),
        })
    }

    /// 键空间句柄。
    #[must_use]
    pub fn keyspace(&self, space: u8) -> OptimisticTxKeyspace {
        OptimisticTxKeyspace { space }
    }

    /// 落盘。
    ///
    /// # Errors
    ///
    /// 落盘失败时返回错误。
    pub fn persist(&self, mode: PersistMode) -> Result<(), KvError> {
        self.shared.lock().sync(mode)
    }

    /// 自引用（保留原 `db.inner()` 的调用形状）。
    #[must_use]
    pub fn inner(&self) -> &Self {
        self
    }

    /// 关闭一个键空间：此后对该键空间的所有读写都报错。
    ///
    /// # Errors
    ///
    /// 键空间号非法时返回错误。
    pub fn delete_keyspace(&self, ks: OptimisticTxKeyspace) -> Result<(), KvError> {
        let mut state = self.shared.lock();
        let Some(alive) = state.alive.get_mut(usize::from(ks.space)) else {
            return Err(KvError::new("unknown keyspace"));
        };
        *alive = false;
        if let Some(map) = state.spaces.get_mut(usize::from(ks.space)) {
            map.clear();
        }
        Ok(())
    }

    /// 清空全部键空间并重建空容器文件（焚毁用）。
    ///
    /// # Errors
    ///
    /// 重建或落盘失败时返回错误。
    pub fn clear_all(&self) -> Result<(), KvError> {
        let mut state = self.shared.lock();
        for map in &mut state.spaces {
            map.clear();
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&state.path)
            .map_err(|error| KvError::new(format!("truncate container: {error}")))?;
        let header = Header::blank();
        file.write_all(&header.encode())
            .map_err(|error| KvError::new(format!("rewrite container header: {error}")))?;
        file.set_len(HEADER_LEN as u64)
            .map_err(|error| KvError::new(format!("size container: {error}")))?;
        file.sync_all()
            .map_err(|error| KvError::new(format!("sync container: {error}")))?;
        drop(file);
        state.header = header;
        state.auth_region_key = None;
        state.data_region_key = None;
        state.active_slot = SLOT_REAL;
        // 焚毁后不再持有文件句柄：调用方紧接着要删目录。
        state.file = None;
        state.page_count = 0;
        state.opaque_pages = 0;
        state.next_record_id = 1;
        state.chain_tails = [[0u8; CHAIN_LEN]; REGION_COUNT];
        state.region_last_slot = [None; REGION_COUNT];
        state.header_dirty = false;
        Ok(())
    }

    /// 采用一份已有的口令校验值（旧库迁移）：只写头部，口令区密钥留待解锁。
    ///
    /// # Errors
    ///
    /// 头部写盘失败时返回错误。
    pub fn adopt_passphrase_header(
        &self,
        salt: &[u8; SALT_LEN],
        verifier: &[u8; VERIFIER_LEN],
    ) -> Result<(), KvError> {
        self.shared
            .lock()
            .adopt_passphrase_header(salt, verifier)
    }

    /// 装填设备因子（首次建立口令档案时调用）。
    ///
    /// # Errors
    ///
    /// 头部写盘失败时返回错误。
    pub fn attach_device_factor(
        &self,
        device_secret: &[u8; 32],
        sealed: &[u8],
    ) -> Result<(), KvError> {
        self.shared.lock().attach_device(device_secret, sealed)
    }

    /// 装填口令派生密钥与头部校验值。
    ///
    /// # Errors
    ///
    /// 口令档案已存在、口令区已有数据或头部写盘失败时返回错误。
    pub fn attach_passphrase(
        &self,
        salt: &[u8; SALT_LEN],
        verifier: &[u8; VERIFIER_LEN],
        base_key: &[u8; 32],
    ) -> Result<(), KvError> {
        let mut state = self.shared.lock();
        if state.header.has_profile {
            return Err(KvError::new("container passphrase profile already exists"));
        }
        if (1..SPACE_COUNT as u8).any(|space| state.any_pages_in(space)) {
            return Err(KvError::new(
                "container data region already holds records under another key",
            ));
        }
        state.attach_passphrase(salt, verifier, base_key)
    }

    /// 用登录得到的 Argon2id 输出解锁某个密钥槽（0 = 真库、1 = 假库）。
    ///
    /// # Errors
    ///
    /// 头部缺档、槽下标越界或重扫失败时返回错误；口令不符返回 `Ok(false)`。
    pub fn unlock(&self, slot: usize, base_key: &[u8; 32]) -> Result<bool, KvError> {
        self.shared.lock().unlock_slot(slot, base_key)
    }

    /// 只校验某个密钥槽，不装填任何密钥、不改变活动槽。
    ///
    /// 调用方先对所有槽各调一次再决定用哪一个，两次校验的开销因此与命中哪个
    /// 槽无关。
    ///
    /// # Errors
    ///
    /// 槽下标越界或子密钥派生失败时返回错误。
    pub fn verify_slot(&self, slot: usize, base_key: &[u8; 32]) -> Result<bool, KvError> {
        self.shared.lock().verify_slot(slot, base_key)
    }

    /// 两个密钥槽的 salt（口令派生用）。
    #[must_use]
    pub fn key_slot_salts(&self) -> [[u8; SALT_LEN]; SLOT_COUNT] {
        self.shared.lock().key_slot_salts()
    }

    /// 当前活动密钥槽：0 = 真库、1 = 假库。仅内存状态，不落盘。
    #[must_use]
    pub fn active_slot(&self) -> usize {
        self.shared.lock().active_slot
    }

    /// 写入（或更换）假库口令槽。
    ///
    /// 不区分当前活动槽：无论从哪个库的会话调用，都只改槽 B 的 48 字节。若从
    /// 假库会话调用，抹掉的就是这个会话自己的口令（跟真库会话下的结果字节一致），
    /// 因此不存在「这个库是不是假库」的可测差异。
    ///
    /// # Errors
    ///
    /// 没有已解锁的库会话、头部还没有口令档案或写盘失败时返回错误。
    pub fn attach_duress_passphrase(
        &self,
        salt: &[u8; SALT_LEN],
        verifier: &[u8; VERIFIER_LEN],
    ) -> Result<(), KvError> {
        let mut state = self.shared.lock();
        if !state.header.has_profile {
            return Err(KvError::new("container has no passphrase profile"));
        }
        if state.data_region_key.is_none() {
            return Err(KvError::new("no unlocked vault session"));
        }
        state.attach_duress_passphrase(salt, verifier)
    }

    /// 清掉假库口令槽（换成新的 CSPRNG 随机字节）。
    ///
    /// 同样不区分活动槽：从假库会话清掉的就是自己的口令，与真库会话下对文件
    /// 的影响字节一致。
    ///
    /// # Errors
    ///
    /// 没有已解锁的库会话或头部写盘失败时返回错误。
    pub fn clear_duress_passphrase(&self) -> Result<(), KvError> {
        let mut state = self.shared.lock();
        if state.data_region_key.is_none() {
            return Err(KvError::new("no unlocked vault session"));
        }
        state.clear_duress_slot()
    }

    /// 批量导入（旧库迁移用）：同一键空间的条目写成一条或多条记录。
    ///
    /// # Errors
    ///
    /// 区未解锁或落盘失败时返回错误。
    pub fn import_entries(
        &self,
        space: u8,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), KvError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut state = self.shared.lock();
        let region = state.region_of_space(space);
        let region_key = state.require_region_key(region)?;
        let index_key = key_index_key(&region_key, space)?;
        for chunk in entries.chunks(256) {
            let mut encoded = Vec::new();
            let mut count = 0u16;
            for (key, value) in chunk {
                let tag = key_tag(&index_key, key)?;
                let key_len = u16::try_from(key.len())
                    .map_err(|_| KvError::new("import key is too long"))?;
                let value_len = u32::try_from(value.len())
                    .map_err(|_| KvError::new("import value is too long"))?;
                encoded.push(OP_PUT);
                encoded.push(space);
                encoded.extend_from_slice(&tag);
                encoded.extend_from_slice(&key_len.to_le_bytes());
                encoded.extend_from_slice(key);
                encoded.extend_from_slice(&value_len.to_le_bytes());
                encoded.extend_from_slice(value);
                count += 1;
            }
            let mut full = Vec::with_capacity(encoded.len() + 2);
            full.extend_from_slice(&count.to_le_bytes());
            full.extend_from_slice(&encoded);
            state.append_record(region, &full)?;
        }
        state.sync(PersistMode::SyncData)?;
        for (key, value) in entries {
            if let Some(map) = state.spaces.get_mut(usize::from(space)) {
                map.insert(key.clone(), value.clone());
            }
        }
        Ok(())
    }

    /// 取一个键（不经事务）。
    ///
    /// # Errors
    ///
    /// 键空间已关闭时返回错误。
    pub fn get(&self, ks: &OptimisticTxKeyspace, key: &[u8]) -> Result<Option<Bytes>, KvError> {
        self.read_tx().get(ks, key)
    }

    /// 关闭容器：flush + fsync + 压缩。
    pub fn close(&self) {
        self.shared.lock().close();
    }

    /// 容器文件路径。
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.shared.lock().path.clone()
    }
}

impl Drop for OptimisticTxDatabase {
    fn drop(&mut self) {
        if Arc::strong_count(&self.shared) == 1 {
            self.shared.lock().close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_container() -> (tempfile::TempDir, OptimisticTxDatabase) {
        let dir = tempfile::tempdir().unwrap();
        let db = OptimisticTxDatabase::open(&dir.path().join(CONTAINER_FILE_NAME)).unwrap();
        (dir, db)
    }

    fn sample_base_key() -> [u8; 32] {
        [0x5Au8; 32]
    }

    fn sample_verifier(base_key: &[u8; 32]) -> [u8; 32] {
        let (verifier, _) = kdf::derive_login_subkeys(base_key).unwrap();
        let mut out = [0u8; 32];
        out.copy_from_slice(verifier.as_ref());
        out
    }

    fn write_sample(db: &OptimisticTxDatabase, space: u8, key: &[u8], value: &[u8]) {
        let ks = db.keyspace(space);
        let mut tx = db.write_tx().unwrap();
        tx.insert(&ks, key, value);
        tx.commit().unwrap();
    }

    fn sealed_device(secret: &[u8; 32]) -> Vec<u8> {
        crate::auth::passphrase::seal_device_factor(secret).unwrap()
    }

    #[test]
    fn container_bytes_never_contain_plaintext_key_names() {
        let (_dir, db) = temp_container();
        let base_key = sample_base_key();
        let device_secret = [0x11u8; 32];
        db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
            .unwrap();
        let verifier = sample_verifier(&base_key);
        db.attach_passphrase(&[0x33u8; SALT_LEN], &verifier, &base_key)
            .unwrap();

        let room_hex = "aa".repeat(32);
        let markers: Vec<Vec<u8>> = vec![
            format!("history:msg:{room_hex}:1").into_bytes(),
            format!("history:next_seq:{room_hex}").into_bytes(),
            b"config:main".to_vec(),
            b"auth:default:login_verifier_v3".to_vec(),
            b"room:state:".to_vec(),
            b"plaintext-value-marker".to_vec(),
        ];
        write_sample(&db, 3, &markers[0], b"payload-one");
        write_sample(&db, 3, &markers[1], &[0u8; 8]);
        write_sample(&db, 1, &markers[2], &markers[5]);
        write_sample(&db, 0, &markers[3], b"verifier-record");
        write_sample(&db, 2, &markers[4], b"room-blob");
        db.persist(PersistMode::SyncAll).unwrap();

        let path = db.path();
        drop(db);
        let raw = std::fs::read(&path).unwrap();
        for marker in &markers {
            assert!(
                !raw.windows(marker.len()).any(|window| window == marker),
                "容器字节里出现了明文键名或明文值: {:?}",
                String::from_utf8_lossy(marker)
            );
        }
        assert!(!raw.windows(4).any(|window| window == b"NYAR"));
        // 头部不留可辨认的零区：设备因子占用区用随机填充。
        let head = raw.get(..HEADER_LEN).unwrap_or(&raw);
        assert!(
            !head.windows(32).any(|window| window.iter().all(|byte| *byte == 0)),
            "容器头部出现了 32 字节零区"
        );
    }

    #[test]
    fn wrong_passphrase_cannot_open_the_data_region() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        let base_key = sample_base_key();
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let device_secret = [0x44u8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            let verifier = sample_verifier(&base_key);
            db.attach_passphrase(&[0x66u8; SALT_LEN], &verifier, &base_key)
                .unwrap();
            write_sample(&db, 3, b"history:msg:room:1", b"top-secret");
            db.close();
        }

        let db = OptimisticTxDatabase::open(&path).unwrap();
        let wrong = [0x99u8; 32];
        assert!(!db.unlock(SLOT_REAL, &wrong).unwrap(), "错口令不得解锁");
        let ks = db.keyspace(3);
        assert!(
            db.read_tx().get(&ks, b"history:msg:room:1").unwrap().is_none(),
            "未解锁时口令区读不到任何内容"
        );
        let mut tx = db.write_tx().unwrap();
        tx.insert(&ks, b"history:msg:room:1", b"overwrite");
        assert!(tx.commit().is_err(), "未解锁的口令区不得接受写入");

        assert!(db.unlock(SLOT_REAL, &base_key).unwrap(), "正确口令应解锁");
        let value = db.read_tx().get(&ks, b"history:msg:room:1").unwrap();
        assert_eq!(
            value.as_ref().map(Bytes::as_slice),
            Some(&b"top-secret"[..]),
            "解锁后应读回原值"
        );
    }

    #[test]
    fn reopen_restores_identical_state_through_page_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        let base_key = sample_base_key();
        let verifier = sample_verifier(&base_key);
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let device_secret = [0x77u8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            db.attach_passphrase(&[0x99u8; SALT_LEN], &verifier, &base_key)
                .unwrap();
            for index in 0..8u8 {
                let key = format!("history:msg:room:{index}");
                write_sample(&db, 3, key.as_bytes(), format!("body-{index}").as_bytes());
            }
            let ks = db.keyspace(3);
            let mut tx = db.write_tx().unwrap();
            tx.remove(&ks, b"history:msg:room:3");
            tx.insert(&ks, b"history:msg:room:7", b"body-7-updated");
            tx.commit().unwrap();
            db.close();
        }

        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_REAL, &base_key).unwrap());
        let ks = db.keyspace(3);
        let items: Vec<(Vec<u8>, Vec<u8>)> = db
            .read_tx()
            .iter(&ks)
            .filter_map(|item| item.into_inner().ok())
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect();
        assert_eq!(items.len(), 7, "删除的键不应回来");
        assert!(!items.iter().any(|(k, _)| k == b"history:msg:room:3"));
        assert_eq!(
            items
                .iter()
                .find(|(k, _)| k == b"history:msg:room:7")
                .map(|(_, v)| v.as_slice()),
            Some(&b"body-7-updated"[..])
        );
    }

    /// 恢复语义（本轮改动后）：解不开的整页一律保留——它可能正是另一个库的
    /// 最后一条记录；不截断、不猜测，前面的完整记录全部恢复，容器仍可继续写。
    #[test]
    fn undecryptable_tail_page_is_kept_opaque_and_previous_records_survive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        let base_key = sample_base_key();
        let verifier = sample_verifier(&base_key);
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let device_secret = [0xA1u8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            db.attach_passphrase(&[0xA3u8; SALT_LEN], &verifier, &base_key)
                .unwrap();
            write_sample(&db, 3, b"history:msg:room:1", b"first");
            write_sample(&db, 3, b"history:msg:room:2", b"second");
            db.close();
        }

        let mut raw = std::fs::read(&path).unwrap();
        raw.extend_from_slice(&[0x5Au8; PAGE_SIZE]);
        std::fs::write(&path, &raw).unwrap();

        // 整页垃圾：不截、不猜、不计入记录，但容器仍可写。
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_REAL, &base_key).unwrap());
        let ks = db.keyspace(3);
        assert_eq!(db.read_tx().iter(&ks).count(), 2, "完整页应恢复，解不开的末页不算记录");
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            raw.len() as u64,
            "整页宁可留着也不截：它可能是另一个库的最后一条记录"
        );
        write_sample(&db, 3, b"history:msg:room:3", b"third");
        db.persist(PersistMode::SyncAll).unwrap();
        assert_eq!(db.read_tx().iter(&ks).count(), 3, "垃圾页之后仍可继续写");
        drop(db);

        // 重开：三条记录都在，垃圾页仍然不影响索引。
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_REAL, &base_key).unwrap());
        let ks = db.keyspace(3);
        assert_eq!(db.read_tx().iter(&ks).count(), 3, "垃圾页不会碍住后续记录");
    }

    #[test]
    fn close_compacts_the_page_log_and_keeps_every_live_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        let base_key = sample_base_key();
        let verifier = sample_verifier(&base_key);
        let mut keys = Vec::new();
        let before_len = {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let device_secret = [0xB1u8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            db.attach_passphrase(&[0xB3u8; SALT_LEN], &verifier, &base_key)
                .unwrap();
            for index in 0..120u32 {
                let key = format!("history:msg:room:{index}");
                write_sample(&db, 3, key.as_bytes(), &vec![u8::try_from(index).unwrap(); 400]);
                keys.push(key);
            }
            // 反复覆写同一个键，制造大量垃圾页
            for _ in 0..40 {
                write_sample(&db, 3, b"history:counter", &[0x11u8; 400]);
            }
            let len = std::fs::metadata(&path).unwrap().len();
            db.close();
            len
        };

        let after_len = std::fs::metadata(&path).unwrap().len();
        assert!(
            after_len < before_len,
            "关闭时应压实页日志: {after_len} 未小于 {before_len}"
        );

        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_REAL, &base_key).unwrap());
        let ks = db.keyspace(3);
        let items: Vec<(Vec<u8>, Vec<u8>)> = db
            .read_tx()
            .iter(&ks)
            .filter_map(|item| item.into_inner().ok())
            .map(|(key, value)| (key.to_vec(), value.to_vec()))
            .collect();
        assert_eq!(items.len(), 121, "压实后活条目一条不少");
        for (index, key) in keys.iter().enumerate() {
            let value = items
                .iter()
                .find(|(stored, _)| stored.as_slice() == key.as_bytes())
                .map(|(_, value)| value.clone());
            assert_eq!(
                value,
                Some(vec![u8::try_from(index).unwrap(); 400]),
                "压实后 {key} 的值应保持一致"
            );
        }
    }

    // 头部偏移：flags 占 1 字节，槽 A 从 1 开始，槽 B 紧跟其后。
    const SLOT_B_START: usize = 1 + SLOT_LEN;
    const SLOT_B_END: usize = 1 + 2 * SLOT_LEN;

    fn page_count_in(path: &Path) -> u64 {
        let len = std::fs::metadata(path).unwrap().len();
        len.saturating_sub(HEADER_LEN as u64) / PAGE_SIZE as u64
    }

    fn collect_space(db: &OptimisticTxDatabase, space: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
        let ks = db.keyspace(space);
        db.read_tx()
            .iter(&ks)
            .filter_map(|item| item.into_inner().ok())
            .map(|(key, value)| (key.to_vec(), value.to_vec()))
            .collect()
    }

    /// 两个库在同一页日志上互不可见：真库写了很多页，假库一条记录也看不到；
    /// 假库写入后，真库也看不到；两边各自打开都不改变文件长度。
    #[test]
    fn duress_region_is_independent_from_the_real_region() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        let real_key = sample_base_key();
        let duress_key = [0x6Du8; 32];
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let device_secret = [0x6Eu8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            db.attach_passphrase(&[0x6Fu8; SALT_LEN], &sample_verifier(&real_key), &real_key)
                .unwrap();
            db.attach_duress_passphrase(&[0x70u8; SALT_LEN], &sample_verifier(&duress_key))
                .unwrap();
            for index in 0..40u8 {
                write_sample(
                    &db,
                    3,
                    format!("history:msg:real:{index}").as_bytes(),
                    &[index; 2000],
                );
            }
            db.persist(PersistMode::SyncAll).unwrap();
        }
        let real_len = std::fs::metadata(&path).unwrap().len();
        let real_pages = page_count_in(&path);
        assert!(real_pages >= 40, "真库应真的写出多页: {real_pages}");

        // 只用假库密钥打开：真库记录一条也看不见，也不报错、不截断。
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            real_len,
            "打开容器不得改变文件长度"
        );
        assert!(db.unlock(SLOT_DURESS, &duress_key).unwrap(), "假口令解锁假库槽");
        assert_eq!(db.active_slot(), SLOT_DURESS);
        for space in 1..SPACE_COUNT as u8 {
            assert!(
                collect_space(&db, space).is_empty(),
                "假库里不得出现真库在键空间 {space} 的任何一条记录"
            );
        }
        write_sample(&db, 3, b"history:msg:decoy:1", b"decoy-only");
        db.persist(PersistMode::SyncAll).unwrap();
        let decoy_len = std::fs::metadata(&path).unwrap().len();
        assert_eq!(
            decoy_len,
            real_len + PAGE_SIZE as u64,
            "两个库同价：假库写一条记录也只占一页"
        );
        db.close();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            decoy_len,
            "另一个库有不可读页时关闭不得压实（会抹掉它的字节）"
        );

        // 重开读假库：只有自己那条。
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_DURESS, &duress_key).unwrap());
        assert_eq!(
            collect_space(&db, 3),
            vec![(
                b"history:msg:decoy:1".to_vec(),
                b"decoy-only".to_vec()
            )]
        );
        db.close();

        // 真库视角：40 条都在，假库那条看不见。
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_REAL, &real_key).unwrap());
        assert_eq!(db.active_slot(), SLOT_REAL);
        let real_records = collect_space(&db, 3);
        assert_eq!(real_records.len(), 40, "真库记录一条不少");
        assert!(
            !real_records
                .iter()
                .any(|(key, _)| key.as_slice() == b"history:msg:decoy:1"),
            "真库不得看见假库的记录"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            decoy_len,
            "真库会话同样是只读打开：文件长度不变"
        );
        db.close();
    }

    /// 验收里的「写入真库大量数据后，假库区的页仍不变」：两个库共用一条页日志，
    /// 真库追加的页只追加在物理末尾，假库已经存在的页字节一个也不变；文件长度
    /// 只按页增长，不随「哪个库在用」而变化（写一页就一页）。
    #[test]
    fn heavy_real_writes_leave_the_decoy_pages_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        let real_key = sample_base_key();
        let duress_key = [0x51u8; 32];
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let device_secret = [0x52u8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            db.attach_passphrase(&[0x53u8; SALT_LEN], &sample_verifier(&real_key), &real_key)
                .unwrap();
            db.attach_duress_passphrase(&[0x54u8; SALT_LEN], &sample_verifier(&duress_key))
                .unwrap();
            db.close();
        }
        // 假库先写一条，把它的页落在日志里。
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            assert!(db.unlock(SLOT_DURESS, &duress_key).unwrap());
            write_sample(&db, 3, b"history:msg:decoy:seed", b"decoy-seed");
            db.persist(PersistMode::SyncAll).unwrap();
            db.close();
        }
        let after_decoy = std::fs::read(&path).unwrap();
        assert_eq!((after_decoy.len() - HEADER_LEN) % PAGE_SIZE, 0);

        // 真库大批写入。
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            assert!(db.unlock(SLOT_REAL, &real_key).unwrap());
            for index in 0..80u8 {
                write_sample(
                    &db,
                    3,
                    format!("history:msg:real:{index}").as_bytes(),
                    &[index; 2000],
                );
            }
            db.persist(PersistMode::SyncAll).unwrap();
            db.close();
        }
        let after_real = std::fs::read(&path).unwrap();
        assert!(
            after_real.len() > after_decoy.len(),
            "真库写入应真的长出页"
        );
        assert_eq!(
            (after_real.len() - HEADER_LEN) % PAGE_SIZE,
            0,
            "页区长度始终是整页的整数倍"
        );
        // 头部里的本区链锚与头部 MAC 会随真库写入推进（这正是链锚的用途）；密钥槽
        // 与设备因子区不动，页区里假库那一页及其之前的字节一个不动。
        assert_eq!(
            &after_real[..ANCHOR_OFFSET],
            &after_decoy[..ANCHOR_OFFSET],
            "真库写入不得动密钥槽与设备因子区"
        );
        assert_eq!(
            &after_real[HEADER_LEN..after_decoy.len()],
            &after_decoy[HEADER_LEN..],
            "真库写入不得动假库那一页及其之前的任何页字节"
        );
        // 一页一条记录：80 条记录就恰好长 80 页——没有为另一个库预留、也没有为谁多占。
        assert_eq!(
            after_real.len() - after_decoy.len(),
            80 * PAGE_SIZE,
            "80 条记录 = 80 页：没有预分配、也没有额外开销"
        );

        // 用假口令再打开：仍然只有那一条，且看不见真库的任何记录。
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_DURESS, &duress_key).unwrap());
        assert_eq!(
            collect_space(&db, 3),
            vec![(
                b"history:msg:decoy:seed".to_vec(),
                b"decoy-seed".to_vec()
            )]
        );
        db.close();
        assert_eq!(
            std::fs::read(&path).unwrap().len(),
            after_real.len(),
            "假库会话只读打开：文件长度不变"
        );
    }

    /// `/duress set` 的落盘形态：只重写头部槽 B 的 48 字节，其余字节一个不动。
    #[test]
    fn setting_the_duress_slot_rewrites_only_that_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        let real_key = sample_base_key();
        let duress_key = [0x71u8; 32];
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let device_secret = [0x72u8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            db.attach_passphrase(&[0x73u8; SALT_LEN], &sample_verifier(&real_key), &real_key)
                .unwrap();
            for index in 0..20u8 {
                write_sample(
                    &db,
                    3,
                    format!("history:msg:{index}").as_bytes(),
                    &[index; 1500],
                );
            }
            db.persist(PersistMode::SyncAll).unwrap();
        }

        let before = std::fs::read(&path).unwrap();
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_REAL, &real_key).unwrap());
        db.attach_duress_passphrase(&[0x74u8; SALT_LEN], &sample_verifier(&duress_key))
            .unwrap();
        let after = std::fs::read(&path).unwrap();

        assert_eq!(before.len(), after.len(), "设置假口令不改变文件长度");
        assert_eq!(
            before[..SLOT_B_START],
            after[..SLOT_B_START],
            "槽 B 之前的头部字节不得变动"
        );
        // 头部 MAC 与完整性校验值覆盖整个头部：槽 B 一变，它们必然跟着变——这正是
        // 头部认证要达到的效果，不是泄露。除这两处之外，头部其余字节与全部页字节
        // 一个不动，两种库的写入形态仍然对称。
        assert_eq!(
            before[SLOT_B_END..INTEGRITY_OFFSET],
            after[SLOT_B_END..INTEGRITY_OFFSET],
            "槽 B 之后到完整性字段之前的头部字节不得变动"
        );
        assert_eq!(
            before[HEADER_LEN..],
            after[HEADER_LEN..],
            "全部页字节不得变动"
        );
        assert_ne!(
            before[SLOT_B_START..SLOT_B_END],
            after[SLOT_B_START..SLOT_B_END],
            "假库槽必须真的换成新 salt + 新 verifier"
        );
        assert!(
            after[HEADER_LEN..]
                .windows(32)
                .all(|window| window.iter().any(|byte| *byte != 0)),
            "页区里不得出现 32 字节零区"
        );
        drop(db);
    }

    /// `/duress clear`：槽 B 抹成新随机，旧假库从此没有任何可推的密钥。
    #[test]
    fn clearing_the_duress_slot_makes_the_old_decoy_vault_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        let real_key = sample_base_key();
        let duress_key = [0x78u8; 32];
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let device_secret = [0x79u8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            db.attach_passphrase(&[0x7Au8; SALT_LEN], &sample_verifier(&real_key), &real_key)
                .unwrap();
            db.attach_duress_passphrase(&[0x7Bu8; SALT_LEN], &sample_verifier(&duress_key))
                .unwrap();
            write_sample(&db, 3, b"history:msg:real:1", b"real-only");
            db.persist(PersistMode::SyncAll).unwrap();
        }
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            assert!(db.unlock(SLOT_DURESS, &duress_key).unwrap());
            write_sample(&db, 3, b"history:msg:decoy:1", b"decoy-only");
            db.persist(PersistMode::SyncAll).unwrap();
        }

        let before = std::fs::read(&path).unwrap();
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_REAL, &real_key).unwrap());
        db.clear_duress_passphrase().unwrap();
        let after = std::fs::read(&path).unwrap();
        assert_eq!(before.len(), after.len(), "清除假口令不改变文件长度");
        assert_eq!(before[..SLOT_B_START], after[..SLOT_B_START]);
        // 同设定假口令：头部 MAC 与完整性字段必然变，其余头部字节与页字节不动。
        assert_eq!(
            before[SLOT_B_END..INTEGRITY_OFFSET],
            after[SLOT_B_END..INTEGRITY_OFFSET],
            "槽 B 之后到完整性字段之前的头部字节不得变动"
        );
        assert_eq!(before[HEADER_LEN..], after[HEADER_LEN..], "旧假库的页字节保留不动");
        assert_ne!(
            before[SLOT_B_START..SLOT_B_END],
            after[SLOT_B_START..SLOT_B_END],
            "清除动作必须把槽 B 换成新随机"
        );
        assert!(!db.verify_slot(SLOT_DURESS, &duress_key).unwrap());
        drop(db);

        // 新句柄：旧假口令不再解锁，旧假库内容完全读不到。
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(!db.unlock(SLOT_DURESS, &duress_key).unwrap(), "清除后旧假口令必须失效");
        assert_eq!(collect_space(&db, 3).len(), 0, "旧假库内容读不到了");
        assert!(db.unlock(SLOT_REAL, &real_key).unwrap());
        assert_eq!(
            collect_space(&db, 3),
            vec![(
                b"history:msg:real:1".to_vec(),
                b"real-only".to_vec()
            )],
            "真库不受影响"
        );
    }

    /// 旧版（320 字节单槽头部）容器打开时升级：页字节只平移，记录一条不少。
    #[test]
    fn legacy_single_slot_header_is_upgraded_without_losing_pages() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("modern.dat");
        let real_key = sample_base_key();
        {
            let db = OptimisticTxDatabase::open(&current).unwrap();
            let device_secret = [0x7Cu8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            db.attach_passphrase(&[0x7Du8; SALT_LEN], &sample_verifier(&real_key), &real_key)
                .unwrap();
            for index in 0..12u8 {
                write_sample(
                    &db,
                    3,
                    format!("history:msg:{index}").as_bytes(),
                    &[index; 900],
                );
            }
            db.persist(PersistMode::SyncAll).unwrap();
        }

        // 按旧布局重拼头部：flags + 单槽 + 长度字段 + 前 269 字节设备区，页原样跟上。
        let modern = std::fs::read(&current).unwrap();
        let v1_area_len = HEADER_LEN_V1 - (1 + SLOT_LEN + 2);
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&modern[..1]);
        legacy.extend_from_slice(&modern[1..SLOT_B_START]);
        legacy.extend_from_slice(&modern[DEVICE_LEN_OFFSET..DEVICE_LEN_OFFSET + 2]);
        legacy.extend_from_slice(&modern[DEVICE_LEN_OFFSET + 2..DEVICE_LEN_OFFSET + 2 + v1_area_len]);
        legacy.extend_from_slice(&modern[HEADER_LEN..]);
        assert_eq!((legacy.len() - HEADER_LEN_V1) % PAGE_SIZE, 0);
        let legacy_path = dir.path().join("legacy.dat");
        std::fs::write(&legacy_path, &legacy).unwrap();

        let db = OptimisticTxDatabase::open(&legacy_path).unwrap();
        assert_eq!(
            std::fs::metadata(&legacy_path).unwrap().len(),
            (legacy.len() + HEADER_LEN - HEADER_LEN_V1) as u64,
            "升级只加头部相差的 192 字节"
        );
        let upgraded = std::fs::read(&legacy_path).unwrap();
        assert_eq!(
            &upgraded[HEADER_LEN..],
            &legacy[HEADER_LEN_V1..],
            "页字节原样平移，密文与页号都不变"
        );
        // 设备因子越过迁移仍然有效：设备区写得进读得出。
        write_sample(&db, 0, b"auth:after-upgrade", b"device-factor-intact");
        let auth = collect_space(&db, 0);
        assert_eq!(
            auth,
            vec![(
                b"auth:after-upgrade".to_vec(),
                b"device-factor-intact".to_vec()
            )],
            "旧头部里的设备因子密封块必须仍然解得开"
        );
        assert!(db.unlock(SLOT_REAL, &real_key).unwrap(), "旧口令仍然有效");
        let records = collect_space(&db, 3);
        assert_eq!(records.len(), 12, "升级后旧库记录一条不少");
        // 旧版没有假库槽：升级后它是一枚随机槽，不会凭空放行任何口令。
        assert!(!db.verify_slot(SLOT_DURESS, &[0x7Eu8; 32]).unwrap());
        assert!(!db
            .verify_slot(SLOT_DURESS, &sample_base_key())
            .unwrap());
        db.close();
    }

    /// 真·旧版容器（512 字节双槽头部 + 没有链前缀的旧页）打开即升级：旧页里的
    /// 记录一条不少，升级后接着写的页接在旧链尾之后，重新打开仍过链校验。
    #[test]
    fn legacy_page_format_is_upgraded_and_still_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy-v2.dat");
        let real_key = sample_base_key();
        let device_secret = [0x61u8; 32];
        let sealed = sealed_device(&device_secret);
        let data_key = hkdf32(&real_key, DATA_REGION_INFO).unwrap();
        let salt = [0x62u8; SALT_LEN];
        let verifier = sample_verifier(&real_key);

        // 头部：flags + 两个等长槽 + 设备密封块长度 + 设备区。
        let mut bytes = vec![0u8; HEADER_LEN_V2];
        bytes[0] = FLAG_PROFILE | FLAG_DEVICE;
        bytes[1..1 + SALT_LEN].copy_from_slice(&salt);
        bytes[1 + SALT_LEN..SLOT_B_START].copy_from_slice(&verifier);
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes[SLOT_B_START..DEVICE_LEN_OFFSET]);
        assert!(sealed.len() <= SEALED_DEVICE_LEN);
        bytes[DEVICE_LEN_OFFSET..DEVICE_LEN_OFFSET + 2]
            .copy_from_slice(&u16::try_from(sealed.len()).unwrap().to_le_bytes());
        bytes[DEVICE_LEN_OFFSET + 2..DEVICE_LEN_OFFSET + 2 + sealed.len()]
            .copy_from_slice(&sealed);

        // 三页旧格式页（nonce || 密文，没有链前缀），一页一条记录。
        for page_no in 0..3u64 {
            let key = format!("history:msg:{page_no}").into_bytes();
            let value = [0x63u8; 900];
            let mut record = Vec::new();
            record.extend_from_slice(&1u16.to_le_bytes());
            record.push(OP_PUT);
            record.push(3);
            record.extend_from_slice(&[0u8; 32]);
            record.extend_from_slice(&u16::try_from(key.len()).unwrap().to_le_bytes());
            record.extend_from_slice(&key);
            record.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
            record.extend_from_slice(&value);

            let mut plain = vec![0u8; LEGACY_PAGE_PLAIN];
            plain[0] = REGION_REAL;
            plain[2..4].copy_from_slice(&0u16.to_le_bytes());
            plain[4..6].copy_from_slice(&1u16.to_le_bytes());
            plain[8..16].copy_from_slice(&page_no.to_le_bytes());
            plain[16..20].copy_from_slice(&u32::try_from(page_no + 1).unwrap().to_le_bytes());
            plain[20..20 + record.len()].copy_from_slice(&record);

            let page_key = page_key(&data_key, REGION_REAL, page_no).unwrap();
            let page = sealed_box::seal(&page_key, &plain);
            assert_eq!(page.len(), PAGE_SIZE);
            bytes.extend_from_slice(&page);
        }
        assert_eq!((bytes.len() - HEADER_LEN_V2) % PAGE_SIZE, 0);
        std::fs::write(&path, &bytes).unwrap();

        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert_eq!(
            usize::try_from(std::fs::metadata(&path).unwrap().len()).unwrap(),
            HEADER_LEN + 3 * PAGE_SIZE,
            "升级只加头部相差的字节，页一页不多一页不少"
        );
        assert!(db.unlock(SLOT_REAL, &real_key).unwrap(), "旧口令仍然有效");
        assert_eq!(collect_space(&db, 3).len(), 3, "旧页里的记录一条不少");

        write_sample(&db, 3, b"history:msg:after-upgrade", b"tail-on-legacy-chain");
        db.persist(PersistMode::SyncAll).unwrap();
        db.close();

        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_REAL, &real_key).unwrap());
        assert_eq!(
            collect_space(&db, 3).len(),
            4,
            "升级后新写的页接在旧链尾之后，重新打开还能读回"
        );
        db.close();
    }

    /// 建一个带设备因子与口令槽的容器，并写入若干条记录。
    fn vault_with_records(path: &std::path::Path, count: u8, fill: u8) {
        let db = OptimisticTxDatabase::open(path).unwrap();
        let device_secret = [0x2Cu8; 32];
        db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
            .unwrap();
        let base_key = sample_base_key();
        db.attach_passphrase(&[0x2Du8; SALT_LEN], &sample_verifier(&base_key), &base_key)
            .unwrap();
        for index in 0..count {
            write_sample(
                &db,
                3,
                format!("history:msg:{index}").as_bytes(),
                &[fill; 900],
            );
        }
        db.persist(PersistMode::SyncAll).unwrap();
        db.close();
    }

    /// 打开（必要时解锁）一份被改过的容器：要么打开时就失败，要么解锁时的链校验
    /// 失败。区密钥要到解锁后才装填，所以两者都算「拒绝」。
    fn rejection(path: &std::path::Path) -> String {
        let base_key = sample_base_key();
        let db = match OptimisticTxDatabase::open(path) {
            Ok(db) => db,
            Err(error) => return format!("{error}"),
        };
        match db.unlock(SLOT_REAL, &base_key) {
            Ok(true) => panic!("这份被改过的容器本该被拒绝打开"),
            Ok(false) => panic!("口令校验应当通过，拒绝应来自链或头部校验"),
            Err(error) => format!("{error}"),
        }
    }

    /// 贴回旧页：同一把区密钥写的旧页本身认证有效，但它接不上当前链。
    #[test]
    fn pasting_back_an_older_page_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        vault_with_records(&path, 6, 0x44);

        let before = std::fs::read(&path).unwrap();
        let pages = (before.len() - HEADER_LEN) / PAGE_SIZE;
        assert!(pages >= 6, "应写满若干页，实际 {pages} 页");

        // 把第 0 页整页贴到第 3 页上。
        let mut tampered = before.clone();
        let first = HEADER_LEN;
        let third = HEADER_LEN + 3 * PAGE_SIZE;
        let page = before[first..first + PAGE_SIZE].to_vec();
        tampered[third..third + PAGE_SIZE].copy_from_slice(&page);
        std::fs::write(&path, tampered).unwrap();

        let error = rejection(&path);
        assert!(
            error.contains("chain") || error.contains("page number"),
            "贴回旧页应报断链或页号不符，实际：{error}"
        );
    }

    /// 页日志整体回滚到早期状态、头部仍是当前的：链锚对不上。
    #[test]
    fn rolled_back_page_log_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        vault_with_records(&path, 2, 0x55);
        let early = std::fs::read(&path).unwrap();
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let base_key = sample_base_key();
            assert!(db.unlock(SLOT_REAL, &base_key).unwrap());
            for index in 2..8u8 {
                write_sample(
                    &db,
                    3,
                    format!("history:msg:{index}").as_bytes(),
                    &[0x56; 900],
                );
            }
            db.persist(PersistMode::SyncAll).unwrap();
            db.close();
        }
        let later = std::fs::read(&path).unwrap();
        assert!(later.len() > early.len(), "后写的记录应真的长出页");

        // 头部（含链锚与头部 MAC）留新的，页日志换回早期那一段。
        let mut rolled = later.clone();
        rolled.truncate(early.len());
        rolled[HEADER_LEN..].copy_from_slice(&early[HEADER_LEN..]);
        std::fs::write(&path, rolled).unwrap();

        let error = rejection(&path);
        assert!(
            error.contains("anchor") || error.contains("chain"),
            "页日志回滚应报链锚不符，实际：{error}"
        );
    }

    /// 头部被改一位：头部 MAC 不过，拒绝打开。
    #[test]
    fn tampered_header_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        vault_with_records(&path, 2, 0x66);
        let before = std::fs::read(&path).unwrap();

        // 密钥槽 A 的 salt 改一位：拿不到设备因子就推不出头部 MAC 的密钥。
        let mut tampered = before.clone();
        tampered[4] ^= 0x01;
        std::fs::write(&path, tampered).unwrap();
        let error = rejection(&path);
        assert!(
            error.contains("authentic"),
            "改头部密钥槽应报头部认证失败，实际：{error}"
        );

        // 链锚所在的那一段同样过不了头部 MAC。
        let mut tampered = before.clone();
        tampered[ANCHOR_OFFSET] ^= 0x01;
        std::fs::write(&path, tampered).unwrap();
        assert!(
            rejection(&path).contains("authentic"),
            "改链锚必须拒绝打开"
        );
    }

    /// 另一库的页不会被误判成本库的页：既不解出内容，也不被当成坏页拒绝。
    #[test]
    fn another_vaults_pages_are_not_mistaken_for_ours() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        let base_key = sample_base_key();
        let duress_key = [0x77u8; 32];
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            let device_secret = [0x2Eu8; 32];
            db.attach_device_factor(&device_secret, &sealed_device(&device_secret))
                .unwrap();
            db.attach_passphrase(&[0x2Fu8; SALT_LEN], &sample_verifier(&base_key), &base_key)
                .unwrap();
            db.attach_duress_passphrase(&[0x30u8; SALT_LEN], &sample_verifier(&duress_key))
                .unwrap();
            db.close();
        }
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            assert!(db.unlock(SLOT_DURESS, &duress_key).unwrap());
            for index in 0..3u8 {
                write_sample(
                    &db,
                    3,
                    format!("history:msg:decoy:{index}").as_bytes(),
                    &[0x99; 900],
                );
            }
            db.persist(PersistMode::SyncAll).unwrap();
            db.close();
        }
        let with_decoy = std::fs::read(&path).unwrap();
        {
            let db = OptimisticTxDatabase::open(&path).unwrap();
            assert!(db.unlock(SLOT_REAL, &base_key).unwrap());
            write_sample(&db, 3, b"history:msg:real:1", b"real-only");
            db.persist(PersistMode::SyncAll).unwrap();
            db.close();
        }
        let with_real = std::fs::read(&path).unwrap();
        assert!(with_real.len() > with_decoy.len(), "真库写入应长出页");

        // 只拿真库口令打开：假库的页当未分配空间，不报错、不解出内容。
        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(SLOT_REAL, &base_key).unwrap());
        assert_eq!(
            collect_space(&db, 3),
            vec![(
                b"history:msg:real:1".to_vec(),
                b"real-only".to_vec()
            )],
            "真库只该看到自己的记录"
        );
        db.persist(PersistMode::SyncAll).unwrap();
        db.close();

        let after = std::fs::read(&path).unwrap();
        assert_eq!(after.len(), with_real.len(), "打开真库不得改变文件长度");
        assert_eq!(
            after[HEADER_LEN..with_decoy.len()],
            with_real[HEADER_LEN..with_decoy.len()],
            "假库的页字节必须原样保留"
        );
    }

    /// 本区某页被改成解不开的字节、链前缀却还吃着本区链尾：报错，不得静默跳过。
    #[test]
    fn tampered_page_that_still_claims_the_chain_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONTAINER_FILE_NAME);
        vault_with_records(&path, 3, 0x88);
        let before = std::fs::read(&path).unwrap();
        let pages = (before.len() - HEADER_LEN) / PAGE_SIZE;
        let last = pages - 1;

        let mut tampered = before.clone();
        let offset = HEADER_LEN + last * PAGE_SIZE + PAGE_SIZE - 8;
        tampered[offset] ^= 0x01;
        std::fs::write(&path, tampered).unwrap();

        let error = rejection(&path);
        assert!(
            error.contains("chain"),
            "改坏本区页应报链/认证问题，实际：{error}"
        );
    }
}

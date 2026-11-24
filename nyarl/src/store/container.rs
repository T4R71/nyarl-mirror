//! 单文件加密容器 —— 本地存储后端
//!
//! ## 文件布局
//!
//! ```text
//! [0, 320)      定长头部
//!   [0]           flags         bit0=口令档案已建立  bit1=设备因子已建立
//!   [1, 17)       salt          16 字节，口令派生用
//!   [17, 49)      verifier      32 字节，口令校验值（Argon2id → HKDF）
//!   [49, 51)      device_len    设备因子密封块长度
//!   [51, 320)     device_area   密封块（TPM 输出，不透明）+ 随机填充
//! [320, ...)     定长页日志，每页 4096 字节
//! ```
//!
//! 头部没有魔数、没有零区：salt / verifier / device_area 全部是随机字节，
//! 档案是否存在只由 flags 的一位表示，因此不带口令时看到的就是 320 字节随机
//! 数据。
//!
//! ## 页
//!
//! 每页恰好 4096 字节 = `XChaCha20-Poly1305(page_key, 4056 字节明文)`，密文
//! 前 24 字节是随机 nonce。页密钥由**区密钥 + 区标识 + 页号**经 HKDF-SHA256
//! 派生：
//!
//! ```text
//! page_key = HKDF(region_key, "nyarl-container-page-v1" || region || page_no)
//! ```
//!
//! 页号与区标识被绑进密钥（与把二者当 AEAD AAD 等价：改动任何一项该页都认
//! 证失败），页内明文头里另抄一份供重建索引时交叉校验。
//!
//! 页明文（4056 字节）：
//!
//! ```text
//! [0]      region
//! [1]      reserved
//! [2, 4)   frag_index
//! [4, 6)   frag_total
//! [6, 8)   reserved
//! [8, 16)  page_no
//! [16, 20) record_id
//! [20, ..) 记录片段（4036 字节），尾部补零
//! ```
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
//! base_key ──────HKDF("nyarl-container-data-region-v1")────→ 口令区密钥（键空间 1..5）
//! 区密钥 ────────HKDF("nyarl-container-key-index-v1"||space)→ 键索引密钥
//! 区密钥+区+页号 ─HKDF("nyarl-container-page-v1")──────────→ 页密钥
//! key_tag = HKDF(键索引密钥, "nyarl-container-key-tag-v1" || 明文键名)
//! ```
//!
//! `base_key` 是现有登录路径的 Argon2id 输出（64 MiB / 6 迭代 / 1 lane，沿用
//! `auth::passphrase` 的参数）。设备区与口令区各自独立派生，互不可推——
//! 设备因子（TPM）拿不到口令区，口令拿到也还要过设备因子才能还原 data_key。
//!
//! ## 崩溃恢复
//!
//! 打开时顺序扫描页：页号连续、每页独立认证。末页认证失败（写到一半掉电）
//! 就把它连同之后的内容截掉，恢复到最后一条完整记录；中间页认证失败按损坏
//! 处理并拒绝打开，不静默丢数据。缺区密钥时该区页被跳过并计入
//! `opaque_pages`（不截断、不猜测内容），解锁后重扫补齐。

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
/// 容器文件名（在数据目录下）。
pub const CONTAINER_FILE_NAME: &str = "vault.dat";

/// 页大小（含 nonce 与认证标签）。
pub const PAGE_SIZE: usize = 4096;
/// 头部长度。
pub const HEADER_LEN: usize = 320;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const PAGE_PLAIN: usize = PAGE_SIZE - NONCE_LEN - TAG_LEN;
const PAGE_HDR: usize = 20;
const PAGE_DATA: usize = PAGE_PLAIN - PAGE_HDR;

const SALT_LEN: usize = 16;
const VERIFIER_LEN: usize = 32;
const SEALED_DEVICE_LEN: usize = 256;
/// 头部里设备因子占用区（长度字段之后到文件头末尾）：密封块占前一段，其余随机。
const DEVICE_AREA_LEN: usize = HEADER_LEN - (1 + SALT_LEN + VERIFIER_LEN + 2);
const FLAG_PROFILE: u8 = 1 << 0;
const FLAG_DEVICE: u8 = 1 << 1;

const LOG_PAGE_INFO: &[u8] = b"nyarl-container-page-v1";
const KEY_INDEX_INFO: &[u8] = b"nyarl-container-key-index-v1";
const KEY_TAG_INFO: &[u8] = b"nyarl-container-key-tag-v1";
const AUTH_REGION_INFO: &[u8] = b"nyarl-container-auth-region-v1";
const DATA_REGION_INFO: &[u8] = b"nyarl-container-data-region-v1";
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

#[derive(Debug)]
struct Header {
    salt: [u8; SALT_LEN],
    verifier: [u8; VERIFIER_LEN],
    /// 设备因子的密封块（长度由头部里的 u16 标明）。
    device_sealed: Vec<u8>,
    /// 设备因子占用区里没被密封块盖住的随机填充：让头部不出现可辨认的零区。
    device_pad: [u8; DEVICE_AREA_LEN],
    has_profile: bool,
    has_device: bool,
}

impl Header {
    fn blank() -> Self {
        let mut salt = [0u8; SALT_LEN];
        let mut verifier = [0u8; VERIFIER_LEN];
        let mut device_pad = [0u8; DEVICE_AREA_LEN];
        let mut device_sealed = vec![0u8; SEALED_DEVICE_LEN];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut salt);
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut verifier);
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut device_pad);
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut device_sealed);
        Self {
            salt,
            verifier,
            device_sealed,
            device_pad,
            has_profile: false,
            has_device: false,
        }
    }

    fn encode(&self) -> [u8; HEADER_LEN] {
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
        if let Some(slot) = out.get_mut(1..1 + SALT_LEN) {
            slot.copy_from_slice(&self.salt);
        }
        if let Some(slot) = out.get_mut(1 + SALT_LEN..1 + SALT_LEN + VERIFIER_LEN) {
            slot.copy_from_slice(&self.verifier);
        }
        let device_start = 1 + SALT_LEN + VERIFIER_LEN;
        let stored = self.device_sealed.len().min(SEALED_DEVICE_LEN);
        if let Some(slot) = out.get_mut(device_start..device_start + 2) {
            slot.copy_from_slice(&u16::try_from(stored).unwrap_or(0).to_le_bytes());
        }
        let bytes_start = device_start + 2;
        if let Some(slot) = out.get_mut(bytes_start..HEADER_LEN) {
            slot.copy_from_slice(&self.device_pad);
            if let (Some(target), Some(source)) =
                (slot.get_mut(..stored), self.device_sealed.get(..stored))
            {
                target.copy_from_slice(source);
            }
        }
        out
    }

    fn decode(raw: &[u8]) -> Result<Self, KvError> {
        if raw.len() != HEADER_LEN {
            return Err(KvError::new("container header has an invalid length"));
        }
        let flags = raw.first().copied().unwrap_or(0);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(
            raw.get(1..1 + SALT_LEN)
                .ok_or_else(|| KvError::new("container header salt is truncated"))?,
        );
        let mut verifier = [0u8; VERIFIER_LEN];
        verifier.copy_from_slice(
            raw.get(1 + SALT_LEN..1 + SALT_LEN + VERIFIER_LEN)
                .ok_or_else(|| KvError::new("container header verifier is truncated"))?,
        );
        let device_start = 1 + SALT_LEN + VERIFIER_LEN;
        let device_len = raw
            .get(device_start..device_start + 2)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u16::from_le_bytes)
            .ok_or_else(|| KvError::new("container header device length is truncated"))?;
        let stored = usize::from(device_len).min(SEALED_DEVICE_LEN);
        let bytes_start = device_start + 2;
        let area = raw
            .get(bytes_start..HEADER_LEN)
            .ok_or_else(|| KvError::new("container header device factor is truncated"))?;
        let mut device_pad = [0u8; DEVICE_AREA_LEN];
        device_pad.copy_from_slice(area);
        let device_sealed = area
            .get(..stored)
            .ok_or_else(|| KvError::new("container header device factor is truncated"))?
            .to_vec();
        Ok(Self {
            salt,
            verifier,
            device_sealed,
            device_pad,
            has_profile: flags & FLAG_PROFILE != 0,
            has_device: flags & FLAG_DEVICE != 0,
        })
    }
}

fn region_of_space(space: u8) -> u8 {
    u8::from(space != SPACE_AUTH)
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
}

impl PageHeader {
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
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        Some(Self {
            region: raw.first().copied()?,
            frag_index: u16::from_le_bytes(raw.get(2..4)?.try_into().ok()?),
            frag_total: u16::from_le_bytes(raw.get(4..6)?.try_into().ok()?),
            page_no: u64::from_le_bytes(raw.get(8..16)?.try_into().ok()?),
            record_id: u32::from_le_bytes(raw.get(16..20)?.try_into().ok()?),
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

/// 容器状态。所有方法都在外层 `Mutex` 之内调用。
struct Container {
    path: PathBuf,
    file: Option<File>,
    header: Header,
    auth_region_key: Option<Zeroizing<[u8; 32]>>,
    data_region_key: Option<Zeroizing<[u8; 32]>>,
    spaces: Vec<BTreeMap<Vec<u8>, Vec<u8>>>,
    alive: Vec<bool>,
    page_count: u64,
    /// 扫描时因缺区密钥跳过的页数。>0 表示索引可能不完整。
    opaque_pages: u64,
    next_record_id: u32,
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
        let header = if len < HEADER_LEN as u64 {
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
            blank
        } else {
            let mut raw = [0u8; HEADER_LEN];
            file.seek(SeekFrom::Start(0))
                .map_err(|error| KvError::new(format!("seek container header: {error}")))?;
            file.read_exact(&mut raw)
                .map_err(|error| KvError::new(format!("read container header: {error}")))?;
            Header::decode(&raw)?
        };

        let mut container = Self {
            path: path.to_path_buf(),
            file: Some(file),
            header,
            auth_region_key: None,
            data_region_key: None,
            spaces: (0..SPACE_COUNT).map(|_| BTreeMap::new()).collect(),
            alive: vec![true; SPACE_COUNT],
            page_count: 0,
            opaque_pages: 0,
            next_record_id: 1,
        };
        container.attach_stored_device_factor();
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

    fn effective_region_key(&self, region: u8) -> Option<Zeroizing<[u8; 32]>> {
        if region == 0 {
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
        self.effective_data_key()
    }

    fn require_region_key(&self, region: u8, space: u8) -> Result<Zeroizing<[u8; 32]>, KvError> {
        if region == 0 && self.device_factor_lost() {
            return Err(KvError::new(
                "container device factor is unavailable; the auth region cannot be read",
            ));
        }
        self.effective_region_key(region).ok_or_else(|| {
            KvError::new(format!(
                "container region of keyspace {space} is locked (unlock the passphrase first)"
            ))
        })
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

    /// 顺序扫描页日志重建内存索引。
    fn rescan(&mut self) -> Result<(), KvError> {
        for map in &mut self.spaces {
            map.clear();
        }
        self.page_count = 0;
        self.opaque_pages = 0;

        let len = match self.file.as_ref() {
            Some(file) => file
                .metadata()
                .map_err(|error| KvError::new(format!("container metadata: {error}")))?
                .len(),
            None => return Ok(()),
        };
        let available = len.saturating_sub(HEADER_LEN as u64) / PAGE_SIZE as u64;
        // 只有“本来能解开”的页才算损坏：头部声明了哪个因子却拿不到，就不能
        // 把那个区的页当成损坏或可丢弃。
        let strict = (!self.header.has_profile || self.effective_data_key().is_some())
            && (!self.header.has_device || self.auth_region_key.is_some());

        let mut page_no = 0u64;
        let mut pending: Option<PendingRecord> = None;
        let mut applied_pages = 0u64;
        let mut torn = false;

        while page_no < available {
            let Some(raw) = self.read_page(page_no)? else {
                torn = true;
                break;
            };
            let opened = self.open_page(&raw, page_no)?;
            let Some((header, fragment)) = opened else {
                if strict {
                    if page_no + 1 < available {
                        return Err(KvError::new(format!(
                            "container page {page_no} failed authentication (corruption before the last page)"
                        )));
                    }
                    torn = true;
                    break;
                }
                // 缺密钥：跳过本页，它所属的记录保持不完整、不会生效。
                self.opaque_pages += 1;
                pending = None;
                page_no += 1;
                continue;
            };
            if header.page_no != page_no {
                return Err(KvError::new(format!(
                    "container page {page_no} header does not match its position"
                )));
            }
            self.next_record_id = self.next_record_id.max(header.record_id.saturating_add(1));

            let mut record_to_apply: Option<Vec<u8>> = None;
            let mut complete = false;
            match pending.as_mut() {
                Some(current) if current.record_id == header.record_id => {
                    current.buffer.extend_from_slice(&fragment);
                    if header.frag_index + 1 >= current.frag_total {
                        complete = true;
                        record_to_apply = Some(std::mem::take(&mut current.buffer));
                    }
                }
                _ => {
                    if header.frag_index != 0 {
                        return Err(KvError::new(format!(
                            "container page {page_no} starts mid-record"
                        )));
                    }
                    if header.frag_total <= 1 {
                        complete = true;
                        record_to_apply = Some(fragment);
                    } else {
                        pending = Some(PendingRecord {
                            record_id: header.record_id,
                            frag_total: header.frag_total,
                            buffer: fragment,
                        });
                    }
                }
            }
            if complete {
                pending = None;
                if let Some(record) = record_to_apply.as_ref() {
                    self.apply_record(record)?;
                }
                applied_pages = page_no + 1;
            }
            page_no += 1;
        }

        self.page_count = applied_pages;
        if !torn && self.opaque_pages > 0 {
            // 有跳过的页：物理末尾就是可续写位置，且不做截断。
            self.page_count = page_no;
        }

        if self.opaque_pages == 0 && torn {
            let wanted = HEADER_LEN as u64 + self.page_count * PAGE_SIZE as u64;
            if len > wanted {
                if let Some(file) = self.file.as_mut() {
                    file.set_len(wanted)
                        .map_err(|error| KvError::new(format!("truncate torn page: {error}")))?;
                    file.sync_all().map_err(|error| {
                        KvError::new(format!("sync after truncating torn page: {error}"))
                    })?;
                }
            }
        }
        Ok(())
    }

    /// 用任一条可用区密钥解一页；成功返回页头与片段数据。
    fn open_page(&self, raw: &[u8], page_no: u64) -> Result<Option<(PageHeader, Vec<u8>)>, KvError> {
        for region in [0u8, 1u8] {
            let Some(region_key) = self.effective_region_key(region) else {
                continue;
            };
            let key = page_key(&region_key, region, page_no)?;
            let Ok(plain) = sealed_box::open(&key, raw) else {
                continue;
            };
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
            if header.region != region {
                return Err(KvError::new(format!(
                    "container page {page_no} region does not match its key"
                )));
            }
            if header.frag_total == 0 || header.frag_index >= header.frag_total {
                return Err(KvError::new(format!(
                    "container page {page_no} has an invalid fragment index"
                )));
            }
            let fragment = plain
                .get(PAGE_HDR..)
                .ok_or_else(|| KvError::new("container page payload is truncated"))?
                .to_vec();
            return Ok(Some((header, fragment)));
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
    fn append_record(&mut self, region: u8, record: &[u8]) -> Result<(), KvError> {
        let space = if region == 0 { SPACE_AUTH } else { 1 };
        let region_key = self.require_region_key(region, space)?;
        let record_id = self.next_record_id;
        self.next_record_id = self.next_record_id.wrapping_add(1);
        let total = u16::try_from(record.len().div_ceil(PAGE_DATA).max(1))
            .map_err(|_| KvError::new("container record needs too many pages"))?;

        for frag_index in 0..total {
            let start = usize::from(frag_index) * PAGE_DATA;
            let end = (start + PAGE_DATA).min(record.len());
            let mut plain = vec![0u8; PAGE_PLAIN];
            PageHeader {
                region,
                frag_index,
                frag_total: total,
                page_no: self.page_count,
                record_id,
            }
            .encode_into(&mut plain);
            if let (Some(slot), Some(chunk)) = (plain.get_mut(PAGE_HDR..), record.get(start..end)) {
                slot.get_mut(..chunk.len())
                    .ok_or_else(|| KvError::new("container page payload overflow"))?
                    .copy_from_slice(chunk);
            }
            let key = page_key(&region_key, region, self.page_count)?;
            let sealed = sealed_box::seal(&key, &plain);
            if sealed.len() != PAGE_SIZE {
                return Err(KvError::new("container page sealed to an invalid length"));
            }
            let offset = HEADER_LEN as u64 + self.page_count * PAGE_SIZE as u64;
            let file = self
                .file
                .as_mut()
                .ok_or_else(|| KvError::new("container is closed"))?;
            file.seek(SeekFrom::Start(offset))
                .map_err(|error| KvError::new(format!("seek container page: {error}")))?;
            file.write_all(&sealed)
                .map_err(|error| KvError::new(format!("write container page: {error}")))?;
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

        // 一个事务可能同时落设备区与口令区，按区分成两条记录。
        for region in [0u8, 1u8] {
            let mut encoded = Vec::new();
            let mut count = 0u16;
            for op in ops.iter().filter(|op| region_of_space(op.space) == region) {
                let region_key = self.require_region_key(region, op.space)?;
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

    fn sync(&mut self, mode: PersistMode) -> Result<(), KvError> {
        let Some(file) = self.file.as_mut() else {
            return Ok(());
        };
        file.flush()
            .map_err(|error| KvError::new(format!("flush container: {error}")))?;
        match mode {
            PersistMode::Buffer => Ok(()),
            PersistMode::SyncData => file
                .sync_data()
                .map_err(|error| KvError::new(format!("sync container data: {error}"))),
            PersistMode::SyncAll => file
                .sync_all()
                .map_err(|error| KvError::new(format!("sync container: {error}"))),
        }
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
    /// 只在两个区密钥都就绪时执行——缺密钥的区无法重写（页号绑进页密钥，
    /// 也不能把旧页原样搬位置）。
    fn compact(&mut self) -> Result<(), KvError> {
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
        let header_bytes = self.header.encode();
        let rebuilt = Self::write_compacted(
            &temp_path,
            &header_bytes,
            &self.spaces,
            &auth_key,
            &data_key,
        );
        if rebuilt.is_err() {
            let _ = std::fs::remove_file(&temp_path);
            return Ok(());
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
        self.rescan()?;
        Ok(())
    }

    fn write_compacted(
        temp_path: &Path,
        header_bytes: &[u8],
        spaces: &[BTreeMap<Vec<u8>, Vec<u8>>],
        auth_key: &[u8; 32],
        data_key: &[u8; 32],
    ) -> Result<(), KvError> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(temp_path)
            .map_err(|error| KvError::new(format!("create compaction file: {error}")))?;
        file.write_all(header_bytes)
            .map_err(|error| KvError::new(format!("write compaction header: {error}")))?;
        let mut page_no = 0u64;
        let mut record_id = 1u32;
        for region in [0u8, 1u8] {
            let region_key: &[u8; 32] = if region == 0 { auth_key } else { data_key };
            let mut encoded = Vec::new();
            let mut count = 0u16;
            for (space, map) in spaces.iter().enumerate() {
                let space =
                    u8::try_from(space).map_err(|_| KvError::new("keyspace index overflow"))?;
                if region_of_space(space) != region {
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
                let mut plain = vec![0u8; PAGE_PLAIN];
                PageHeader {
                    region,
                    frag_index,
                    frag_total: total,
                    page_no,
                    record_id,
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
                let offset = HEADER_LEN as u64 + page_no * PAGE_SIZE as u64;
                file.seek(SeekFrom::Start(offset))
                    .map_err(|error| KvError::new(format!("seek compaction page: {error}")))?;
                file.write_all(&sealed)
                    .map_err(|error| KvError::new(format!("write compaction page: {error}")))?;
                page_no += 1;
            }
            record_id = record_id.wrapping_add(1);
        }
        file.set_len(HEADER_LEN as u64 + page_no * PAGE_SIZE as u64)
            .map_err(|error| KvError::new(format!("size compaction file: {error}")))?;
        file.sync_all()
            .map_err(|error| KvError::new(format!("sync compaction file: {error}")))?;
        Ok(())
    }

    fn write_header(&mut self) -> Result<(), KvError> {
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
            .map_err(|error| KvError::new(format!("sync container header: {error}")))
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
        self.header.salt = *salt;
        self.header.verifier = *verifier;
        self.header.has_profile = true;
        self.data_region_key = Some(Zeroizing::new(key));
        self.write_header()?;
        self.rescan()
    }

    /// 采用一份已有的口令校验值（旧库迁移）：只写头部，口令区密钥留待解锁。
    fn adopt_passphrase_header(
        &mut self,
        salt: &[u8; SALT_LEN],
        verifier: &[u8; VERIFIER_LEN],
    ) -> Result<(), KvError> {
        self.header.salt = *salt;
        self.header.verifier = *verifier;
        self.header.has_profile = true;
        self.write_header()
    }

    fn unlock(&mut self, base_key: &[u8; 32]) -> Result<bool, KvError> {
        if !self.header.has_profile {
            return Err(KvError::new("container has no passphrase profile"));
        }
        let (verifier, _factor) = kdf::derive_login_subkeys(base_key)
            .map_err(|error| KvError::new(format!("derive login subkeys: {error}")))?;
        if verifier.as_ref().ct_eq(&self.header.verifier).unwrap_u8() != 1 {
            return Ok(false);
        }
        let key = hkdf32(base_key, DATA_REGION_INFO)?;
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
        // 焚毁后不再持有文件句柄：调用方紧接着要删目录。
        state.file = None;
        state.page_count = 0;
        state.opaque_pages = 0;
        state.next_record_id = 1;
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

    /// 用登录得到的 Argon2id 输出解锁口令区。
    ///
    /// # Errors
    ///
    /// 头部缺档或重扫失败时返回错误；口令不符返回 `Ok(false)`。
    pub fn unlock(&self, base_key: &[u8; 32]) -> Result<bool, KvError> {
        self.shared.lock().unlock(base_key)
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
        let region = region_of_space(space);
        let region_key = state.require_region_key(region, space)?;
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
        assert!(!db.unlock(&wrong).unwrap(), "错口令不得解锁");
        let ks = db.keyspace(3);
        assert!(
            db.read_tx().get(&ks, b"history:msg:room:1").unwrap().is_none(),
            "未解锁时口令区读不到任何内容"
        );
        let mut tx = db.write_tx().unwrap();
        tx.insert(&ks, b"history:msg:room:1", b"overwrite");
        assert!(tx.commit().is_err(), "未解锁的口令区不得接受写入");

        assert!(db.unlock(&base_key).unwrap(), "正确口令应解锁");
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
        assert!(db.unlock(&base_key).unwrap());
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

    #[test]
    fn torn_tail_page_is_dropped_and_previous_records_survive() {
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

        let db = OptimisticTxDatabase::open(&path).unwrap();
        assert!(db.unlock(&base_key).unwrap());
        let ks = db.keyspace(3);
        assert_eq!(db.read_tx().iter(&ks).count(), 2, "完整页应恢复，残页应丢弃");
        drop(db);
        let trimmed = std::fs::metadata(&path).unwrap().len();
        assert_eq!(trimmed, raw.len() as u64 - PAGE_SIZE as u64);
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
        assert!(db.unlock(&base_key).unwrap());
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
}

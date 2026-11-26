//! 设备锚抽象：把设备因子绑到本机硬件（TPM）或数据根下的受保护密钥文件。
//!
//! ## 为什么需要这一层
//!
//! 登录档案用一个 32 字节的随机设备因子（`device_secret`）参与派生：
//! `HKDF(device_secret, ...)` 既是容器认证区密钥，也是口令 + 设备双因子种子
//! 密钥的一半。这个因子必须能被密封（seal）在本机某个不可导出的位置上，
//! 再次运行时原样解封（unseal）回来——否则解出来的密钥就变了，档案打不开。
//!
//! TPM 只提供两条路径（`crate::auth::tpm`）：Windows 上的 NCrypt/Platform Crypto
//! Provider，以及其他平台上的「恒失败」。移动端与无 TPM 的机器因此既不能建档
//! 也不能解锁。这一层把「从哪儿拿锚」变成可替换的：[`DeviceAnchor`]。
//!
//! ## 密封块长度约束
//!
//! 密封块必须原样放进容器头部（`crate::store::container` 的 `SEALED_DEVICE_LEN`
//! = 256 字节，带 u16 长度前缀）。TPM 的 RSA-2048 OAEP 输出恰好 256 字节，
//! 软件锚的 XChaCha20-Poly1305 封装是 72 字节，两者都在上限内。因此密封块本身
//! 不再带「是哪种锚封的」标签——那会让 TPM 路径超限。
//!
//! ## 判定规则（决定了 seal 与 unseal 两侧用同一把锚）
//!
//! 1. 数据根下已存在软件锚密钥文件 ⇒ 用软件锚。该数据根的档案就是用软件锚封的，
//!    换锚会让它解不开；即使此时硬件锚可用也不切换。
//! 2. 否则硬件锚可用 ⇒ 用硬件锚（Windows + TPM，与改动前一致）。
//! 3. 否则生成软件锚，并如实上报「无硬件锚，安全等级降低」。
//!
//! 硬件锚可用但调用失败时：**先降级，再继续**。首次建口令时 TPM 密封失败不能把
//! 用户卡死——降级到软件锚接着建，同时把「硬件锚不可用，已降级为软件锚，安全等级
//! 降低」写进 daemon 日志并让界面显示出来。解封路径不降级：那份密文是硬件锚封的，
//! 换锚解只会假装成功。
//!
//! 策略可用环境变量 `NYARL_DEVICE_ANCHOR` 覆盖：`auto`（默认）/ `hardware` /
//! `software`。`hardware` 在硬件锚不可用时直接报错，不降级。

use crate::crypto::sealed_box;
use crate::error::PqcError;
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// 锚的种类。写进状态与界面，不参与任何密钥派生，改名不影响已加密数据。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorKind {
    /// 本机硬件（TPM）持有密钥，密钥无法导出。
    Hardware,
    /// 数据根下的受保护密钥文件（0600 / 仅当前用户 ACL）。
    Software,
}

impl AnchorKind {
    /// 状态与界面用的稳定短码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Software => "software",
        }
    }

    /// 由短码还原（只用于读状态文件/快照，未知值返回 `None`）。
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "hardware" => Some(Self::Hardware),
            "software" => Some(Self::Software),
            _ => None,
        }
    }
}

/// 一种设备锚：把 32 字节秘密封在本机某个不可导出的位置上。
///
/// 实现必须保证「同一把锚 seal 出来的字节，只有同一把锚能 unseal 回同样的 32
/// 字节」。`available()` 是这一轮运行能否真的调用的探测，不代表历史密文能不能解开。
pub trait DeviceAnchor: Send + Sync {
    fn kind(&self) -> AnchorKind;
    fn available(&self) -> bool;
    /// # Errors
    ///
    /// 锚不可用或底层加密失败时返回 `PqcError`。
    fn seal(&self, plaintext: &[u8; 32]) -> Result<Vec<u8>, PqcError>;
    /// # Errors
    ///
    /// 锚不可用、密文不属于这把锚或长度不对时返回 `PqcError`。
    fn unseal(&self, sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError>;
}

/// 硬件锚：Windows 上用现有 TPM 实现（`crate::auth::tpm`）。
///
/// 非 Windows 上 `available()` 恒为 false、seal/unseal 直接报错——与 TPM 实现
/// 自身的平台分支一致，这样选择逻辑不必关心平台。
pub struct TpmAnchor;

impl DeviceAnchor for TpmAnchor {
    fn kind(&self) -> AnchorKind {
        AnchorKind::Hardware
    }

    fn available(&self) -> bool {
        crate::auth::tpm::is_tpm_available()
    }

    fn seal(&self, plaintext: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
        crate::auth::tpm::tpm_seal(plaintext)
    }

    fn unseal(&self, sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        crate::auth::tpm::tpm_unseal(sealed).map(Zeroizing::new)
    }
}

/// 软件锚：密钥放在数据根下的一个仅当前用户可读的文件里。
///
/// 安全等级低于硬件锚：能读到该文件的人（同用户权限、拿到数据根副本）就能解开
/// 设备因子。状态里因此始终标 `degraded`，启动时明确报告。
pub struct SoftwareAnchor {
    key: Zeroizing<[u8; 32]>,
}

impl SoftwareAnchor {
    /// 读数据根下已有的锚密钥；没有就返回 `None`（不生成）。
    ///
    /// # Errors
    ///
    /// 文件存在但读不了或长度不是 32 字节时返回 `PqcError`。
    pub fn open(data_root: &Path) -> Result<Option<Self>, PqcError> {
        match std::fs::read(key_path(data_root)) {
            Ok(bytes) => Self::from_bytes(&bytes).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(PqcError::Crypto(format!(
                "读取设备锚密钥失败: {error}"
            ))),
        }
    }

    /// 读数据根下的锚密钥，缺失就生成一份并落盘（0600 / 当前用户 ACL）。
    ///
    /// # Errors
    ///
    /// 数据根无法创建、密钥文件写不了或长度不对时返回 `PqcError`。
    pub fn provision(data_root: &Path) -> Result<Self, PqcError> {
        if let Some(anchor) = Self::open(data_root)? {
            return Ok(anchor);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rng(), key.as_mut());
        std::fs::create_dir_all(data_root).map_err(PqcError::Io)?;
        crate::ipc::token::write_owner_only_file(&key_path(data_root), key.as_ref()).map_err(
            |error| PqcError::Crypto(format!("写入设备锚密钥失败: {error}")),
        )?;
        Ok(Self { key })
    }

    /// 内存里的软件锚（单测用，不落盘）。
    #[cfg(test)]
    pub fn from_key(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let key = <[u8; 32]>::try_from(bytes).map_err(|_| {
            PqcError::Crypto("设备锚密钥长度不是 32 字节".into())
        })?;
        Ok(Self {
            key: Zeroizing::new(key),
        })
    }
}

impl DeviceAnchor for SoftwareAnchor {
    fn kind(&self) -> AnchorKind {
        AnchorKind::Software
    }

    fn available(&self) -> bool {
        true
    }

    fn seal(&self, plaintext: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
        Ok(sealed_box::seal(&self.key, plaintext))
    }

    fn unseal(&self, sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        let plaintext = Zeroizing::new(sealed_box::open(&self.key, sealed)?);
        let secret = <[u8; 32]>::try_from(plaintext.as_slice()).map_err(|_| {
            PqcError::Crypto(format!(
                "软件锚解封长度错误 (期望 32, 实际 {})",
                plaintext.len()
            ))
        })?;
        Ok(Zeroizing::new(secret))
    }
}

/// 数据根下软件锚密钥文件的位置（名字见 [`crate::brand`]）。
#[must_use]
pub fn key_path(data_root: &Path) -> PathBuf {
    data_root.join(crate::brand::SOFTWARE_ANCHOR_FILE_NAME)
}

/// 降级到软件锚时给用户看的那一句话：daemon 日志与界面提示用同一份原文。
///
/// 只用于「本来在用硬件锚、密封/解封时才掉下来」这种情形。数据根早就绑定软件锚
/// （或者本机没有 TPM）说的是另一句 [SOFTWARE_ANCHOR_NOTICE]。
pub const SOFTWARE_FALLBACK_NOTICE: &str = "硬件锚不可用，已降级为软件锚，安全等级降低";

/// 本来就用软件锚（数据根已绑定或本机无 TPM）时给用户看的那一句话。
pub const SOFTWARE_ANCHOR_NOTICE: &str = "正在使用软件锚，安全等级降低";

/// 数据根上是否已经写下软件锚密钥文件——等价于「这一轮实际在用软件锚」。
///
/// 界面需要一个状态里看不出来的信号：daemon 只在启动时选锚，若 TPM 是建口令那一刻
/// 才失败并当场降级的，配置里仍写着 `hardware`，但数据根下已经有软件锚密钥。
pub fn software_anchor_bound(data_root: &Path) -> bool {
    key_path(data_root).is_file()
}

/// 选锚策略，来自环境变量 `NYARL_DEVICE_ANCHOR`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorPolicy {
    /// 有硬件锚就用，没有就用软件锚（默认）。
    Auto,
    /// 只用硬件锚；不可用时直接报错，不降级。
    HardwareOnly,
    /// 只用软件锚（移动端/调试用）。
    SoftwareOnly,
}

impl AnchorPolicy {
    #[must_use]
    pub fn from_env() -> Self {
        Self::parse(std::env::var("NYARL_DEVICE_ANCHOR").ok().as_deref())
    }

    /// `auto` / `hardware`（别名 `tpm`）/ `software`，其余一律当 `auto`。
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|value| value.trim().to_ascii_lowercase()).as_deref() {
            Some("hardware" | "tpm") => Self::HardwareOnly,
            Some("software") => Self::SoftwareOnly,
            _ => Self::Auto,
        }
    }
}

/// 本轮运行的选择结果：写进状态、界面与日志。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorStatus {
    pub kind: AnchorKind,
    pub policy: AnchorPolicy,
    /// 本轮探测到的硬件锚可用性。
    pub hardware_available: bool,
    /// 正在用软件锚：安全等级低于硬件锚。
    pub degraded: bool,
    /// 这一次是「硬件锚可用、密封时才降到软件锚」，而不是「本来就用软件锚」。
    ///
    /// 只有 [degrade_target] 会置 true：界面与日志靠它区分「刚被降级」与
    /// 「数据根早就绑定了软件锚」，两种情形对用户说的话不一样。
    pub hardware_fallback: bool,
    /// 一句话说明为什么这么选（进日志与界面）。
    pub detail: String,
}

impl AnchorStatus {
    /// 降级时给用户看的一句话（未降级为 `None`）。
    ///
    /// 句首按情形二选一：本次从硬件锚降到软件锚用 [`SOFTWARE_FALLBACK_NOTICE`]，
    /// 数据根本来就绑定软件锚用 [`SOFTWARE_ANCHOR_NOTICE`]——后者说「硬件锚不可用」
    /// 是假话（TPM 可能好好的），会把人引到错的方向。括号里补上原因。
    #[must_use]
    pub fn degraded_notice(&self) -> Option<String> {
        let lead = if self.hardware_fallback {
            SOFTWARE_FALLBACK_NOTICE
        } else {
            SOFTWARE_ANCHOR_NOTICE
        };
        self.degraded.then(|| format!("{lead}（{}）", self.detail))
    }

    /// 状态与界面用的短码。
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.kind.code()
    }
}

/// 按策略在给定数据根上选出这一轮要用的锚，并把选择结果一起返回。
///
/// # Errors
///
/// `AnchorPolicy::HardwareOnly` 且硬件锚不可用、软件锚密钥文件读不出或写不了时
/// 返回 `PqcError`。
pub fn resolve(
    data_root: &Path,
    policy: AnchorPolicy,
) -> Result<(Arc<dyn DeviceAnchor>, AnchorStatus), PqcError> {
    resolve_with(data_root, policy, crate::auth::tpm::is_tpm_available())
}

/// 同 [`resolve`]，硬件锚可用性由调用方给定：生产代码传 TPM 探测结果，单测直接
/// 传真假，这样「无 TPM 的 Windows」「有 TPM 的 Windows」两条判定都能在无 TPM 的
/// 机器上验。
///
/// # Errors
///
/// 同 [`resolve`]。
pub fn resolve_with(
    data_root: &Path,
    policy: AnchorPolicy,
    hardware_available: bool,
) -> Result<(Arc<dyn DeviceAnchor>, AnchorStatus), PqcError> {
    let software_present = SoftwareAnchor::open(data_root)?.is_some();
    let (anchor, kind, detail): (Arc<dyn DeviceAnchor>, AnchorKind, String) = match policy {
        AnchorPolicy::HardwareOnly if !hardware_available => {
            return Err(PqcError::Crypto(
                "NYARL_DEVICE_ANCHOR=hardware 要求硬件锚，但本机不可用".into(),
            ));
        }
        AnchorPolicy::HardwareOnly => (
            Arc::new(TpmAnchor),
            AnchorKind::Hardware,
            "按策略强制使用硬件锚".to_owned(),
        ),
        AnchorPolicy::SoftwareOnly => (
            Arc::new(SoftwareAnchor::provision(data_root)?),
            AnchorKind::Software,
            "按策略强制使用软件锚".to_owned(),
        ),
        AnchorPolicy::Auto if software_present => (
            Arc::new(SoftwareAnchor::provision(data_root)?),
            AnchorKind::Software,
            if hardware_available {
                "数据根已绑定软件锚；硬件锚可用但不切换（换锚会让既有档案解不开）".to_owned()
            } else {
                "数据根已绑定软件锚".to_owned()
            },
        ),
        AnchorPolicy::Auto if hardware_available => (
            Arc::new(TpmAnchor),
            AnchorKind::Hardware,
            "硬件锚（TPM）可用".to_owned(),
        ),
        AnchorPolicy::Auto => (
            Arc::new(SoftwareAnchor::provision(data_root)?),
            AnchorKind::Software,
            "无硬件锚，改用数据根下的软件锚".to_owned(),
        ),
    };
    let status = AnchorStatus {
        kind,
        policy,
        hardware_available,
        degraded: kind == AnchorKind::Software,
        // 这一轮是「按策略/绑定选出来的」，不是密封失败后掉下来的。
        hardware_fallback: false,
        detail,
    };
    Ok((anchor, status))
}

/// 当前生效的锚 + 它的选择结果。
struct Active {
    anchor: Arc<dyn DeviceAnchor>,
    status: AnchorStatus,
    /// 降级时软件锚密钥落在这里。
    data_root: PathBuf,
}

static ACTIVE: Mutex<Option<Arc<Active>>> = Mutex::new(None);

/// 在数据根上初始化本轮设备锚（daemon 启动时调用一次，之后进程内共用）。
///
/// # Errors
///
/// 同 [`resolve`]。
pub fn init(data_root: &Path) -> Result<AnchorStatus, PqcError> {
    let (anchor, status) = resolve(data_root, AnchorPolicy::from_env())?;
    *ACTIVE.lock() = Some(Arc::new(Active {
        anchor,
        status: status.clone(),
        data_root: data_root.to_path_buf(),
    }));
    Ok(status)
}

/// 当前选择结果。未初始化时给出「现在启动会怎样」的只读判断：只探测硬件锚、
/// 不生成软件锚、不落盘。
#[must_use]
pub fn status() -> AnchorStatus {
    if let Some(active) = ACTIVE.lock().as_ref() {
        return active.status.clone();
    }
    let hardware_available = crate::auth::tpm::is_tpm_available();
    let kind = if hardware_available {
        AnchorKind::Hardware
    } else {
        AnchorKind::Software
    };
    AnchorStatus {
        kind,
        policy: AnchorPolicy::from_env(),
        hardware_available,
        degraded: kind == AnchorKind::Software,
        hardware_fallback: false,
        detail: "尚未初始化（daemon 启动时选择）".to_owned(),
    }
}

fn active() -> Result<Arc<Active>, PqcError> {
    if let Some(active) = ACTIVE.lock().as_ref() {
        return Ok(active.clone());
    }
    #[cfg(test)]
    {
        // 单测默认：内存软件锚 + 固定密钥，与改动前 passphrase 的 cfg(test)
        // 分支等价（seal 与 unseal 在同一进程里配对，不碰磁盘也不碰 TPM）。
        const TEST_KEY: [u8; 32] = [0xD3; 32];
        let anchor: Arc<dyn DeviceAnchor> = Arc::new(SoftwareAnchor::from_key(TEST_KEY));
        let active = Arc::new(Active {
            status: AnchorStatus {
                kind: AnchorKind::Software,
                policy: AnchorPolicy::SoftwareOnly,
                hardware_available: false,
                degraded: true,
                hardware_fallback: false,
                detail: "单测内存软件锚".to_owned(),
            },
            anchor,
            data_root: PathBuf::from("."),
        });
        *ACTIVE.lock() = Some(active.clone());
        Ok(active)
    }
    #[cfg(not(test))]
    {
        Err(PqcError::Crypto(
            "设备锚尚未初始化（daemon 启动时应调用 auth::anchor::init）".into(),
        ))
    }
}

/// 用给定锚密封 32 字节秘密。锚失败就是失败，不在此处换锚重试（降级由 [`seal`] 决定）。
///
/// # Errors
///
/// 锚不可用或底层加密失败时返回 `PqcError`。
fn seal_with(active: &Active, plaintext: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
    active
        .anchor
        .seal(plaintext)
        .map_err(|error| anchor_error("密封", active, &error))
}

/// 用给定锚解封。锚解不开就是解不开，不换锚重试。
///
/// # Errors
///
/// 锚不可用、密文不属于这把锚或长度不对时返回 `PqcError`。
fn unseal_with(active: &Active, sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    active
        .anchor
        .unseal(sealed)
        .map_err(|error| anchor_error("解封", active, &error))
}

fn anchor_error(action: &str, active: &Active, error: &PqcError) -> PqcError {
    PqcError::Crypto(format!(
        "设备锚{}失败（锚={}；{}）: {error}",
        action,
        active.status.code(),
        active.status.detail
    ))
}

/// 硬件锚密封失败时改用的软件锚（纯函数，不碰全局状态）。
///
/// 不降级的情形原封不动返回原错误：本轮本来就不是硬件锚，或者用户用
/// `NYARL_DEVICE_ANCHOR=hardware` 明确要求过「宁可报错也不降级」。
fn degrade_target(active: &Active, error: PqcError) -> Result<Active, PqcError> {
    if active.status.kind != AnchorKind::Hardware
        || active.status.policy == AnchorPolicy::HardwareOnly
    {
        return Err(error);
    }
    let anchor = SoftwareAnchor::provision(&active.data_root).map_err(|provision| {
        PqcError::Crypto(format!("{error}；降级到软件锚也失败: {provision}"))
    })?;
    Ok(Active {
        anchor: Arc::new(anchor),
        status: AnchorStatus {
            kind: AnchorKind::Software,
            policy: active.status.policy,
            hardware_available: active.status.hardware_available,
            degraded: true,
            hardware_fallback: true,
            detail: format!("硬件锚密封失败（{error}），已改用数据根下的软件锚"),
        },
        data_root: active.data_root.clone(),
    })
}

/// 把降级后的锚钉进本轮状态，并在 daemon 日志里留下一行（release 不写日志文件，
/// 所以 stderr 也给一行）。
fn install_degraded(degraded: Active) -> Arc<Active> {
    let degraded = Arc::new(degraded);
    if let Some(notice) = degraded.status.degraded_notice() {
        eprintln!("{notice}");
        crate::dlog!("[daemon] {notice}");
    }
    *ACTIVE.lock() = Some(degraded.clone());
    degraded
}

/// 用当前锚密封 32 字节秘密。
///
/// 硬件锚密封失败时降级到数据根下的软件锚接着封（首次建口令不能因 TPM 失败卡死），
/// 并把降级事实写进状态与日志。
///
/// # Errors
///
/// 设备锚未初始化、不可用、底层加密失败且不能降级时返回 `PqcError`。
pub fn seal(plaintext: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
    let active = active()?;
    match seal_with(&active, plaintext) {
        Ok(sealed) => Ok(sealed),
        Err(error) => {
            let degraded = install_degraded(degrade_target(&active, error)?);
            seal_with(&degraded, plaintext)
        }
    }
}

/// 用当前锚解封。
///
/// # Errors
///
/// 设备锚未初始化、不可用、密文不属于这把锚或长度不对时返回 `PqcError`。
pub fn unseal(sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let active = active()?;
    unseal_with(&active, sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_for(kind: AnchorKind, hardware_available: bool) -> AnchorStatus {
        AnchorStatus {
            kind,
            policy: AnchorPolicy::Auto,
            hardware_available,
            degraded: kind == AnchorKind::Software,
            hardware_fallback: false,
            detail: "测试".to_owned(),
        }
    }

    /// 硬件锚可用但调用失败：必须返回错误，且不得在旁边生成软件锚（不静默降级）。
    struct FailingAnchor;

    impl DeviceAnchor for FailingAnchor {
        fn kind(&self) -> AnchorKind {
            AnchorKind::Hardware
        }

        fn available(&self) -> bool {
            true
        }

        fn seal(&self, _plaintext: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
            Err(PqcError::Crypto("TPM: NCryptEncrypt 失败: 0x8009000D".into()))
        }

        fn unseal(&self, _sealed: &[u8]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
            Err(PqcError::Crypto("TPM: NCryptDecrypt 失败: 0x8009000D".into()))
        }
    }

    #[test]
    fn software_anchor_seal_unseal_round_trip() {
        let temp = tempfile::tempdir().unwrap();
        let anchor = SoftwareAnchor::provision(temp.path()).unwrap();
        let secret = [0x5Bu8; 32];

        let sealed = anchor.seal(&secret).unwrap();
        assert_ne!(sealed.as_slice(), secret.as_slice(), "密封块不能是明文");
        assert!(
            sealed.len() <= crate::store::container::SEALED_DEVICE_LEN,
            "密封块要放得进容器头部：{} 字节",
            sealed.len()
        );

        let opened = anchor.unseal(&sealed).unwrap();
        assert_eq!(*opened, secret, "同一把锚必须解回同样的 32 字节");
        assert_eq!(anchor.kind(), AnchorKind::Software);
        assert!(anchor.available());
    }

    #[test]
    fn software_anchor_key_persists_across_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let sealed = {
            let anchor = SoftwareAnchor::provision(temp.path()).unwrap();
            anchor.seal(&[0x42u8; 32]).unwrap()
        };
        // 重新从磁盘读密钥：同一数据根上的另一个进程要能解开。
        let reopened = SoftwareAnchor::open(temp.path()).unwrap().expect("key file");
        assert_eq!(*reopened.unseal(&sealed).unwrap(), [0x42u8; 32]);
    }

    #[test]
    fn software_anchor_rejects_foreign_ciphertext() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let sealed = SoftwareAnchor::provision(first.path())
            .unwrap()
            .seal(&[0x11u8; 32])
            .unwrap();

        let other = SoftwareAnchor::provision(second.path()).unwrap();
        assert!(
            other.unseal(&sealed).is_err(),
            "别的数据根的软件锚不能解开这份密文"
        );
    }

    #[cfg(unix)]
    #[test]
    fn software_anchor_key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir().unwrap();
        let _anchor = SoftwareAnchor::provision(temp.path()).unwrap();
        let mode = std::fs::metadata(key_path(temp.path()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "软件锚密钥只能是当前用户可读写");
    }

    #[test]
    fn hardware_unavailable_selects_software_anchor_and_marks_degraded() {
        let temp = tempfile::tempdir().unwrap();
        let (anchor, status) = resolve_with(temp.path(), AnchorPolicy::Auto, false).unwrap();

        assert_eq!(anchor.kind(), AnchorKind::Software);
        assert_eq!(status.kind, AnchorKind::Software);
        assert!(status.degraded, "软件锚必须如实标降级");
        assert_eq!(status.code(), "software");
        assert!(status.hardware_available == false);
        let notice = status.degraded_notice().expect("降级要有提示");
        assert!(notice.contains(SOFTWARE_ANCHOR_NOTICE), "{notice}");
        assert!(
            !notice.contains(SOFTWARE_FALLBACK_NOTICE),
            "本来就没硬件锚，不能说成「刚被降级」: {notice}"
        );
        assert!(notice.contains("数据根下的软件锚"), "要说明降级到哪: {notice}");
        assert!(
            key_path(temp.path()).is_file(),
            "选择软件锚后密钥文件应落在数据根下"
        );
    }

    #[test]
    fn hardware_available_selects_hardware_anchor_without_touching_data_root() {
        let temp = tempfile::tempdir().unwrap();
        let (anchor, status) = resolve_with(temp.path(), AnchorPolicy::Auto, true).unwrap();

        assert_eq!(anchor.kind(), AnchorKind::Hardware);
        assert_eq!(status.kind, AnchorKind::Hardware);
        assert!(!status.degraded, "用硬件锚不是降级");
        assert!(status.degraded_notice().is_none());
        assert!(
            !key_path(temp.path()).exists(),
            "用硬件锚时不该生成软件锚密钥"
        );
    }

    #[test]
    fn hardware_only_policy_fails_instead_of_downgrading() {
        let temp = tempfile::tempdir().unwrap();
        // 不写 unwrap_err：Ok 侧的 Arc<dyn DeviceAnchor> 没有 Debug。
        let error = match resolve_with(temp.path(), AnchorPolicy::HardwareOnly, false) {
            Ok(_) => panic!("hardware 策略在没有硬件锚时必须报错"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("硬件锚"),
            "错误要说清是硬件锚不可用: {error}"
        );
        assert!(
            !key_path(temp.path()).exists(),
            "硬性要求硬件锚时不许偷偷建软件锚"
        );
    }

    #[test]
    fn existing_software_binding_wins_over_available_hardware() {
        let temp = tempfile::tempdir().unwrap();
        // 先在一个「没有硬件锚」的环境里建档，密钥文件留在了数据根下。
        SoftwareAnchor::provision(temp.path()).unwrap();

        let (anchor, status) = resolve_with(temp.path(), AnchorPolicy::Auto, true).unwrap();
        assert_eq!(
            anchor.kind(),
            AnchorKind::Software,
            "已绑定软件锚的数据根不能改用硬件锚，否则既有档案解不开"
        );
        assert!(status.degraded);
        assert!(!status.hardware_fallback, "这一轮不是从硬件锚掉下来的");
        assert!(
            status.detail.contains("不切换"),
            "要说明为什么不切: {}",
            status.detail
        );
        let notice = status.degraded_notice().expect("用软件锚要有提示");
        assert!(notice.contains(SOFTWARE_ANCHOR_NOTICE), "{notice}");
    }

    #[test]
    fn hardware_seal_failure_degrades_to_software_anchor() {
        let temp = tempfile::tempdir().unwrap();
        let active = Active {
            anchor: Arc::new(FailingAnchor),
            status: status_for(AnchorKind::Hardware, true),
            data_root: temp.path().to_path_buf(),
        };

        // 硬件锚密封失败 → 必须降级成功，而不是把首次建口令卡死
        let error = PqcError::Crypto("TPM: NCryptEncrypt 失败: 0x80090027".into());
        let degraded = degrade_target(&active, error).expect("硬件锚失败时要降级到软件锚");

        assert_eq!(degraded.status.kind, AnchorKind::Software);
        assert_eq!(degraded.status.code(), "software");
        assert!(degraded.status.degraded, "降级必须如实标出来");
        assert!(
            degraded.status.hardware_fallback,
            "这一次是真的从硬件锚掉下来了"
        );
        let notice = degraded.status.degraded_notice().expect("降级要有提示");
        assert!(notice.contains(SOFTWARE_FALLBACK_NOTICE), "{notice}");
        assert!(
            degraded.status.detail.contains("0x80090027"),
            "要留下底层原因: {}",
            degraded.status.detail
        );
        assert!(
            key_path(temp.path()).is_file(),
            "降级后软件锚密钥要落在数据根下"
        );
        assert!(
            software_anchor_bound(temp.path()),
            "界面靠这个信号知道已经从硬件锚降级了"
        );

        // 降级后的锚真的能用：密封 → 解封回到原值
        let secret = [0x7Fu8; 32];
        let sealed = seal_with(&degraded, &secret).expect("降级后密封必须成功");
        assert_eq!(*unseal_with(&degraded, &sealed).expect("降级后解封"), secret);
    }

    #[test]
    fn hardware_only_policy_does_not_degrade_on_seal_failure() {
        let temp = tempfile::tempdir().unwrap();
        let mut status = status_for(AnchorKind::Hardware, true);
        status.policy = AnchorPolicy::HardwareOnly;
        let active = Active {
            anchor: Arc::new(FailingAnchor),
            status,
            data_root: temp.path().to_path_buf(),
        };

        let error = degrade_target(
            &active,
            PqcError::Crypto("TPM: NCryptEncrypt 失败: 0x80090027".into()),
        )
        .err()
        .expect("NYARL_DEVICE_ANCHOR=hardware 时必须报错而不是降级");
        assert!(error.to_string().contains("0x80090027"), "{error}");
        assert!(
            !key_path(temp.path()).exists(),
            "硬性要求硬件锚时不许偷偷建软件锚"
        );
        assert!(!software_anchor_bound(temp.path()));
    }

    #[test]
    fn software_anchor_never_degrades_again() {
        let temp = tempfile::tempdir().unwrap();
        let active = Active {
            anchor: Arc::new(FailingAnchor),
            status: status_for(AnchorKind::Software, false),
            data_root: temp.path().to_path_buf(),
        };

        let error = degrade_target(&active, PqcError::Crypto("软件锚坏了".into())).err().unwrap();
        assert!(error.to_string().contains("软件锚坏了"), "{error}");
    }

    #[test]
    fn policy_parse_accepts_known_values_only() {
        assert_eq!(AnchorPolicy::parse(Some("auto")), AnchorPolicy::Auto);
        assert_eq!(AnchorPolicy::parse(Some("TPM")), AnchorPolicy::HardwareOnly);
        assert_eq!(
            AnchorPolicy::parse(Some(" hardware ")),
            AnchorPolicy::HardwareOnly
        );
        assert_eq!(
            AnchorPolicy::parse(Some("software")),
            AnchorPolicy::SoftwareOnly
        );
        assert_eq!(AnchorPolicy::parse(Some("nonsense")), AnchorPolicy::Auto);
        assert_eq!(AnchorPolicy::parse(None), AnchorPolicy::Auto);
    }
}

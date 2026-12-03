//! 续传点 sidecar 的编解码与加密落盘：`<cid>.json` 怎么写、怎么读回来。
//!
//! 密钥从设备私钥派生一次（`sealer`），文件用 `sealed_box` 加密，临时文件 + fsync + rename 落盘
//! （与 local.rs 的 device.key 同一套密码学）。

use super::*;

/// sidecar 加密密钥的派生标签。
const SEAL_LABEL: &[u8] = b"nyb4/sidecar";

/// 一份续传点。字段与设计 §3.1 的表一一对应。
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub(super) struct Sidecar {
    pub cid: String,
    pub room: String,
    pub name: String,
    pub size: u64,
    pub chunk: u32,
    pub chunks: u32,
    /// 文件密钥：没有它，续传到的字节解不开。
    pub key: String,
    /// 已验收的清单，hex 数组，长度等于 `chunks`（还没取到时为空）。
    pub manifest: Vec<String>,
    /// 连续已验证到的片号上界（不含）。
    pub verified: u32,
    /// .part 当前应有的长度。
    pub wrote: u64,
    /// 上次用的种子，重试优先它。
    pub seed: String,
    pub state: Phase,
    /// 已经落盘时的落点：只有「落盘成功、但 sidecar 删不掉」那一次会写，其余时候是 None。
    /// 重下同一个 cid 时据此直接收场，不再并存出 `<name>.1.<ext>`（N14）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<PathBuf>,
}

impl Sidecar {
    /// 字段自洽：id 形状、分档、verified/wrote 不越界、清单长度。
    fn check(&self) -> Result<()> {
        id32(&self.cid)?;
        id32(&self.key)?;
        id32(&self.seed)?;
        if !valid_id(&self.room) {
            return Err("sidecar 的房间标识无效".into());
        }
        check_grading(self.size, self.chunk, self.chunks)?;
        if self.verified > self.chunks {
            return Err(format!(
                "sidecar 的 verified 超过片数：{} > {}",
                self.verified, self.chunks
            )
            .into());
        }
        if self.wrote > self.size {
            return Err(format!(
                "sidecar 的 wrote 超过文件大小：{} > {}",
                self.wrote, self.size
            )
            .into());
        }
        if !self.manifest.is_empty() && self.manifest.len() != self.chunks as usize {
            return Err(format!(
                "sidecar 清单哈希数与片数不符：{} != {}",
                self.manifest.len(),
                self.chunks
            )
            .into());
        }
        for hash in &self.manifest {
            id32(hash)?;
        }
        Ok(())
    }

    /// 同一个 cid 的卡片字段由 root 决定：对不上说明盘上是别的东西。
    pub(super) fn matches(&self, other: &Self) -> bool {
        self.cid == other.cid
            && self.room == other.room
            && self.name == other.name
            && self.size == other.size
            && self.chunk == other.chunk
            && self.chunks == other.chunks
            && self.key == other.key
    }

    /// 清单哈希解回字节；个数不对就是没有清单。
    pub(super) fn hashes(&self) -> Option<Vec<[u8; 32]>> {
        if self.manifest.len() != self.chunks as usize {
            return None;
        }
        let mut out = Vec::with_capacity(self.manifest.len());
        for hash in &self.manifest {
            out.push(id32(hash).ok()?);
        }
        Some(out)
    }
}

/// sidecar 的加密密钥：从设备 ed25519 私钥派生一次。
///
/// 复用 `sealed_box` + `kdf`（与 local.rs 的 device.key 同一套密码学），但不再多存一份密钥文件：
/// 设备身份换了就等于没有续传点，最多重下一遍。
pub(super) fn sealer(device: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = [0u8; 32];
    kdf::hkdf_expand_into(device, SEAL_LABEL, &mut key).map_err(|error| error.to_string())?;
    Ok(Zeroizing::new(key))
}

/// sidecar 解不开（设备密钥变了、文件被改）：当没有续传点。
fn unseal(seal: &[u8; 32], cipher: &[u8]) -> Result<Vec<u8>> {
    sealed_box::open(seal, cipher).map_err(|_| "sidecar 解不开：设备密钥已变".into())
}

/// 读 sidecar：文件不在、解不开、字段不自洽都返回 None。
pub(super) fn read_sidecar(path: &Path, seal: &[u8; 32]) -> Option<Sidecar> {
    let raw = fs::read(path).ok()?;
    let plain = unseal(seal, &raw).ok()?;
    let side: Sidecar = serde_json::from_slice(&plain).ok()?;
    side.check().ok()?;
    Some(side)
}

/// 原子写 sidecar：临时文件 -> fsync -> rename（与 local.rs 的 atomic 同风格）。
pub(super) fn write_sidecar(path: &Path, seal: &[u8; 32], side: &Sidecar) -> Result<()> {
    let dir = path.parent().ok_or("sidecar 没有父目录")?;
    let plain = Zeroizing::new(serde_json::to_vec(side)?);
    let mut file = tempfile::Builder::new()
        .prefix(".nyb4-sidecar-")
        .tempfile_in(dir)?;
    crate::file_permissions::restrict_to_owner(file.path())?;
    file.write_all(&sealed_box::seal(seal, &plain))?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

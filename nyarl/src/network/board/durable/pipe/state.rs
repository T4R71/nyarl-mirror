//! NYB4 拉取侧的持久化：明文 `<cid>.part` 与加密 `<cid>.json` sidecar 的生命周期
//! （设计 §3.1/§3.2/§3.3）。
//!
//! 布局：`<local::root()>/<room_hex>.parts/`，目录 0700，文件名按 cid 而不是用户文件名 ——
//! 同名不同内容互不覆盖。`saved_rooms()` 只认 `*.room`、`Store::open` 只清 `.{id}.pending-`，
//! 都不认 `*.parts` 目录，两边互不干扰（设计 §3.2）。
//!
//! `verified` 是「连续已验证到的片号上界（不含）」，`wrote` 是 .part 的长度：单源顺序传输
//! 下两者一一对应，顺序被打断就整段回退（设计 §3.1/§3.3）。**只信 cid**：抽验只是省掉全量
//! 重扫的廉价检查，最终仍由调用方整份复核 root。
//!
//! 符号此刻还没有调用方，整文件放行 dead_code；接完线的那一步应当删掉下面这行。
use super::super::{valid_id, Result};
use super::{check_grading, chunk_offset, fingerprint, id32, manifest_root, Card, Chunk, Manifest};
use crate::crypto::{kdf, sealed_box};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};
use zeroize::Zeroizing;

/// 续传子目录的后缀：`<room>.parts`。
pub(super) const SUFFIX: &str = ".parts";
/// 多久没动过就算残留（设计 §3.2 的「过期 7 天」）。
const STALE: u64 = 7 * 24 * 60 * 60;
/// sidecar 加密密钥的派生标签。
const SEAL_LABEL: &[u8] = b"nyb4/sidecar";
/// 重名时试到第几个后缀。
const MAX_SUFFIX: u32 = 1000;
/// 跨卷兜底复制用的缓冲：64 KiB 一块，整份不进内存。
const COPY_BUF: usize = 64 * 1024;

/// sidecar 的状态列（设计 §3.1）。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    /// 种子离线或连接断了，等退避重试。
    PausedOffline,
    /// 源暂时读不到。
    PausedSource,
    /// 终检不过：.part 已改名 .bad，卡片留着可以重下。
    FailedRoot,
    /// 被移出房间。
    Removed,
    /// 已完成、已落盘。
    Done,
}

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
            return Err(format!("sidecar 的 verified 超过片数：{} > {}", self.verified, self.chunks).into());
        }
        if self.wrote > self.size {
            return Err(format!("sidecar 的 wrote 超过文件大小：{} > {}", self.wrote, self.size).into());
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
    fn matches(&self, other: &Self) -> bool {
        self.cid == other.cid
            && self.room == other.room
            && self.name == other.name
            && self.size == other.size
            && self.chunk == other.chunk
            && self.chunks == other.chunks
            && self.key == other.key
    }

    /// 清单哈希解回字节；个数不对就是没有清单。
    fn hashes(&self) -> Option<Vec<[u8; 32]>> {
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

/// 一个 cid 的续传状态：sidecar 字段、它在盘上的目录、以及 sidecar 的加密密钥。
pub(super) struct Resumable {
    dir: PathBuf,
    seal: Zeroizing<[u8; 32]>,
    side: Sidecar,
}

/// `<root>/<room_hex>.parts/`：缺失就建，权限收成 0700（与 local.rs 的 ensure_room_dir 同一把尺）。
pub(super) fn parts_dir(root: &Path, room: &str) -> Result<PathBuf> {
    if !valid_id(room) {
        return Err("房间标识无效".into());
    }
    let dir = root.join(format!("{room}{SUFFIX}"));
    fs::create_dir_all(&dir)?;
    crate::file_permissions::restrict_to_owner(&dir)
        .map_err(|error| format!("收紧续传目录权限失败：{error}"))?;
    Ok(dir)
}

/// sidecar 的加密密钥：从设备 ed25519 私钥派生一次。
///
/// 复用 `sealed_box` + `kdf`（与 local.rs 的 device.key 同一套密码学），但不再多存一份密钥文件：
/// 设备身份换了就等于没有续传点，最多重下一遍。
fn sealer(device: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = [0u8; 32];
    kdf::hkdf_expand_into(device, SEAL_LABEL, &mut key).map_err(|error| error.to_string())?;
    Ok(Zeroizing::new(key))
}

/// sidecar 解不开（设备密钥变了、文件被改）：当没有续传点。
fn unseal(seal: &[u8; 32], cipher: &[u8]) -> Result<Vec<u8>> {
    sealed_box::open(seal, cipher).map_err(|_| "sidecar 解不开：设备密钥已变".into())
}

/// 读 sidecar：文件不在、解不开、字段不自洽都返回 None。
fn read_sidecar(path: &Path, seal: &[u8; 32]) -> Option<Sidecar> {
    let raw = fs::read(path).ok()?;
    let plain = unseal(seal, &raw).ok()?;
    let side: Sidecar = serde_json::from_slice(&plain).ok()?;
    side.check().ok()?;
    Some(side)
}

/// 原子写 sidecar：临时文件 -> fsync -> rename（与 local.rs 的 atomic 同风格）。
fn write_sidecar(path: &Path, seal: &[u8; 32], side: &Sidecar) -> Result<()> {
    let dir = path.parent().ok_or("sidecar 没有父目录")?;
    let plain = Zeroizing::new(serde_json::to_vec(side)?);
    let mut file = tempfile::Builder::new().prefix(".nyb4-sidecar-").tempfile_in(dir)?;
    crate::file_permissions::restrict_to_owner(file.path())?;
    file.write_all(&sealed_box::seal(seal, &plain))?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

impl Resumable {
    /// 打开（或按卡片新建）续传点。sidecar 与卡片对不上就整份重建。
    ///
    /// 返回时 sidecar 已落盘，.part 还没动：截断与抽验在 [`Self::recover`] 里做，因为抽验要清单。
    pub(super) fn open(root: &Path, card: &Card, room: &str, seed: &str, device: &[u8; 32]) -> Result<Self> {
        let seal = sealer(device)?;
        let dir = parts_dir(root, room)?;
        let fresh = Sidecar {
            cid: card.cid.clone(),
            room: room.to_owned(),
            name: card.name.clone(),
            size: card.size,
            chunk: card.chunk,
            chunks: card.chunks,
            key: card.key.clone(),
            manifest: Vec::new(),
            verified: 0,
            wrote: 0,
            seed: seed.to_owned(),
            state: Phase::PausedOffline,
            target: None,
        };
        let path = dir.join(format!("{}.json", card.cid));
        let side = match read_sidecar(&path, &seal) {
            Some(mut side) if side.matches(&fresh) => {
                // 换了一颗种子照样续：续传点自己记着上次那颗。
                side.seed = fresh.seed.clone();
                side
            }
            _ => fresh,
        };
        write_sidecar(&path, &seal, &side)?;
        Ok(Self { dir, seal, side })
    }

    /// 当前状态（界面要看）。接线还没用到，目前只有测试断言它。
    #[cfg(test)]
    pub(super) fn phase(&self) -> Phase {
        self.side.state
    }

    /// 已连续验证到的片号上界（不含）。只有测试断言它。
    #[cfg(test)]
    pub(super) fn verified(&self) -> u32 {
        self.side.verified
    }

    /// .part 应有的长度。
    pub(super) fn wrote(&self) -> u64 {
        self.side.wrote
    }

    /// .part 的路径。
    pub(super) fn part(&self) -> PathBuf {
        self.dir.join(format!("{}.part", self.side.cid))
    }

    /// sidecar 的路径。
    pub(super) fn sidecar(&self) -> PathBuf {
        self.dir.join(format!("{}.json", self.side.cid))
    }

    /// 已验收的清单：sidecar 里的哈希必须重算出同一个 cid 才认。
    pub(super) fn manifest(&self) -> Option<Manifest> {
        let hashes = self.side.hashes()?;
        let cid = id32(&self.side.cid).ok()?;
        let (name, size, chunk, chunks) = (&self.side.name, self.side.size, self.side.chunk, self.side.chunks);
        if manifest_root(name, size, chunk, chunks, &hashes) != cid {
            return None;
        }
        Some(Manifest { cid, size, chunk, chunks, hashes })
    }

    /// 记下刚验收过的清单（来源是种子的 MANIFEST 段，已用 cid 验过）。
    pub(super) fn set_manifest(&mut self, manifest: &Manifest) -> Result<()> {
        if manifest.cid != id32(&self.side.cid)? || manifest.hashes.len() != manifest.chunks as usize {
            return Err("清单与续传点不符：cid 或片数不一致".into());
        }
        self.side.manifest = manifest.hashes.iter().map(hex::encode).collect();
        write_sidecar(&self.sidecar(), &self.seal, &self.side)
    }

    /// 按设计 §3.3 恢复，返回从第几片开始拉。
    pub(super) fn recover(&mut self, manifest: Option<&Manifest>) -> Result<u32> {
        let part = self.part();
        let len = part_len(&part)?;
        let mut verified = self.side.verified.min(self.side.chunks);
        if self.side.wrote > self.side.size {
            verified = 0;
        }
        if verified == 0 || len < self.side.wrote {
            // 没验过，或盘被清/被截：从头来。
            truncate_to(&part, 0)?;
            verified = 0;
        } else if len > self.side.wrote {
            // 半写的那一片丢掉。
            truncate_to(&part, self.side.wrote)?;
        }
        if verified > 0 {
            match manifest {
                Some(manifest) => verified = self.recheck(manifest, verified)?,
                // 没有清单就一片都验不了：整段归零，重拉清单后重下。
                None => {
                    truncate_to(&part, 0)?;
                    verified = 0;
                }
            }
        }
        self.side.verified = verified;
        self.side.wrote = written(verified, self.side.size, self.side.chunk);
        truncate_to(&part, self.side.wrote)?;
        write_sidecar(&self.sidecar(), &self.seal, &self.side)?;
        Ok(verified)
    }

    /// 抽验第 verified-1 片；不匹配就按 1/2/4/8 片回退重验（最多 8 片），仍不匹配归零。
    fn recheck(&self, manifest: &Manifest, verified: u32) -> Result<u32> {
        if self.chunk_matches(manifest, verified - 1)? {
            return Ok(verified);
        }
        for back in [1u32, 2, 4, 8] {
            let candidate = verified.saturating_sub(back);
            if candidate == 0 || candidate == verified {
                continue;
            }
            if self.chunk_matches(manifest, candidate - 1)? {
                return Ok(candidate);
            }
        }
        Ok(0)
    }

    /// 重算第 index 片的哈希并与清单第 index 项比对。
    fn chunk_matches(&self, manifest: &Manifest, index: u32) -> Result<bool> {
        let Some(want) = manifest.hashes.get(index as usize) else {
            return Ok(false);
        };
        let mut buf = vec![0u8; chunk_len(self.side.size, self.side.chunk, index)];
        read_at(&self.part(), chunk_offset(index, self.side.chunk), &mut buf)?;
        Ok(fingerprint(&buf) == *want)
    }

    /// 落一片：只在 .part 的正确偏移写，写完才推进 verified/wrote。
    pub(super) fn write_chunk(&mut self, chunk: &Chunk) -> Result<()> {
        if chunk.index != self.side.verified {
            return Err(format!("片号不连续：期望 {}，实际 {}", self.side.verified, chunk.index).into());
        }
        let offset = chunk_offset(chunk.index, self.side.chunk);
        if chunk.offset != offset {
            return Err(format!("片偏移不符：期望 {offset}，实际 {}", chunk.offset).into());
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.part())?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(&chunk.body)?;
        self.side.wrote = offset + chunk.body.len() as u64;
        self.side.verified = chunk.index + 1;
        Ok(())
    }

    /// 把当前状态落 sidecar（每片一次）。`phase` 是这次暂停的原因。
    pub(super) fn persist(&mut self, phase: Phase) -> Result<()> {
        self.side.state = phase;
        write_sidecar(&self.sidecar(), &self.seal, &self.side)
    }

    /// 终检通过：.part 落到用户目录（不覆盖同名文件），删掉 sidecar。
    pub(super) fn finish(self, target: &Path) -> Result<PathBuf> {
        self.finish_with(target, |path| fs::remove_file(path))
    }

    /// [`Self::finish`] 的本体。`remove` 只把「删 sidecar」这一步留成可替换的口子：单测拿它
    /// 模拟删不掉（文件被别的进程占着），验证残留的 done 记录不会让重下并存出第二份。
    pub(super) fn finish_with(
        self,
        target: &Path,
        remove: impl Fn(&Path) -> std::io::Result<()>,
    ) -> Result<PathBuf> {
        if !target.is_dir() {
            return Err(format!("目标目录不可用：{}", target.display()).into());
        }
        let path = place(&self.part(), target, &self.side.name)?;
        if remove(&self.sidecar()).is_err() {
            // 删不掉就留一条 done 记录，并把落点一起记下：重下同一个 cid 时据此直接收场，
            // 不会再并存出 `<name>.1.<ext>`；sweep 之后这条记录照旧清掉（设计 §3.2）。
            let mut done = self.side.clone();
            done.state = Phase::Done;
            done.verified = 0;
            done.wrote = 0;
            done.target = Some(path.clone());
            // 文件已经落盘：这条记录写不进去只是少一次「不必重下」的提醒，不该把成功报成失败。
            let _ = write_sidecar(&self.sidecar(), &self.seal, &done);
        }
        Ok(path)
    }

    /// 上一趟已经落盘（`finish` 删不掉 sidecar 留下的 done 记录）：落点还在、大小对得上就
    /// 返回它。重下同一个 cid 不该再并存一份；大小对不上说明用户动过文件，宁可不认。
    pub(super) fn completed(&self) -> Option<PathBuf> {
        if self.side.state != Phase::Done {
            return None;
        }
        let path = self.side.target.clone()?;
        let meta = fs::metadata(&path).ok()?;
        (meta.is_file() && meta.len() == self.side.size).then_some(path)
    }

    /// 终检失败：.part 改名 `<name>.bad`（同目录），verified 归零，sidecar 留着可重下（设计 §5）。
    pub(super) fn mark_bad(mut self) -> Result<PathBuf> {
        let bad = self.dir.join(format!("{}.bad", self.side.name));
        fs::rename(self.part(), &bad).map_err(|error| format!("改名 .bad 失败：{error}"))?;
        self.side.verified = 0;
        self.side.wrote = 0;
        self.persist(Phase::FailedRoot)?;
        Ok(bad)
    }

    /// 被移出房间（设计 §5）：.part 删掉，留 state=removed 的 sidecar。
    pub(super) fn mark_removed(&mut self) -> Result<()> {
        match fs::remove_file(self.part()) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("删不掉续传文件：{error}").into()),
        }
        self.side.verified = 0;
        self.side.wrote = 0;
        self.persist(Phase::Removed)
    }
}

/// 清过期残留（设计 §3.2）：`root` 下每个 `*.parts` 目录里，7 天没动过的 sidecar 连同它的 .part
/// 一起删掉；没有 sidecar 的 .part 按自己的修改时间同样留 7 天；终检失败留下的 `.bad` 副本
/// 不是续传点，同样只留一周。
///
/// sweep 拿不到设备私钥（它不在参数里），所以用「最后一次改动」代替卡片 expires 判定过期：
/// paused / done / failed_root 三种残留都会在 7 天无进展后清掉。单条删不掉（被别的进程占着）
/// 不算失败，留给下一轮 —— 一次清扫不该因为一个文件卡住。
pub(in crate::network::board::durable) fn sweep(root: &Path, now: u64) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(room) = name.strip_suffix(SUFFIX) else { continue };
        if !valid_id(room) || !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        sweep_dir(&entry.path(), now);
    }
    Ok(())
}

/// 清一个 `*.parts` 目录。
fn sweep_dir(dir: &Path, now: u64) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut parts: Vec<PathBuf> = Vec::new();
    let mut sidecars: Vec<PathBuf> = Vec::new();
    let mut bads: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        match path.extension().and_then(|ext| ext.to_str()) {
            Some("part") => parts.push(path),
            Some("json") => sidecars.push(path),
            Some("bad") => bads.push(path),
            _ => {}
        }
    }
    for sidecar in &sidecars {
        if !stale(sidecar, now) {
            continue;
        }
        if let Some(stem) = sidecar.file_stem().map(|stem| stem.to_string_lossy().into_owned()) {
            let _ = fs::remove_file(dir.join(format!("{stem}.part")));
        }
        let _ = fs::remove_file(sidecar);
    }
    for part in &parts {
        if stale(part, now) {
            let _ = fs::remove_file(part);
        }
    }
    // 终检失败的副本（`<name>.bad`）只留一周：它是给人留的现场，不是续传点，过期照删。
    for bad in &bads {
        if stale(bad, now) {
            let _ = fs::remove_file(bad);
        }
    }
}

/// 文件是否已经 7 天没动过；读不到修改时间就当「刚动过」，不清它。
fn stale(path: &Path, now: u64) -> bool {
    let Ok(meta) = fs::metadata(path) else { return false };
    let Ok(modified) = meta.modified() else { return false };
    let Ok(at) = modified.duration_since(UNIX_EPOCH) else { return false };
    now.saturating_sub(at.as_secs()) >= STALE
}

/// 把 .part 挪到 `dir/name`，不覆盖已有文件：重名就 `<stem>.1.<ext>`、`.2`……
///
/// 先试硬链接（同一文件系统上原子，目标已存在即失败）；跨卷不支持硬链接时走复制退路。
/// 两条路都以「目标已存在就失败」为准，所以没有「先查一次存在、再写」的那个窗口。
fn place(part: &Path, dir: &Path, name: &str) -> Result<PathBuf> {
    place_with(part, dir, name, |part, candidate| fs::hard_link(part, candidate))
}

/// [`place`] 的本体。`link` 只是把「硬链接」这一步留成可替换的口子：单测拿它模拟跨卷
/// （让硬链接必然失败）来验证复制退路，正常调用永远传 [`fs::hard_link`]。
fn place_with(
    part: &Path,
    dir: &Path,
    name: &str,
    link: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> Result<PathBuf> {
    for round in 1..=MAX_SUFFIX {
        let candidate = if round == 1 { dir.join(name) } else { dir.join(suffixed(name, round - 1)) };
        match link(part, &candidate) {
            Ok(()) => {
                fs::remove_file(part)?;
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                // 跨卷、或文件系统不给硬链接：改用 create_new 建目标再复制，同样不覆盖。
                if copy_into_new(part, &candidate)? {
                    fs::remove_file(part)?;
                    return Ok(candidate);
                }
            }
        }
    }
    Err(format!("目标目录里同名文件太多：{name}").into())
}

/// 跨卷落盘的退路：`create_new` 打开目标（已存在就失败，所以绝不覆盖用户文件），把 .part
/// 流式拷进去（COPY_BUF 一块）、sync_all、关文件。失败留下的半截文件删掉再报错。
/// 返回 `Ok(false)` 表示目标已存在，由调用方换名重试。
fn copy_into_new(part: &Path, candidate: &Path) -> Result<bool> {
    let mut target = match fs::OpenOptions::new().write(true).create_new(true).open(candidate) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => return Err(format!("建不了目标文件：{error}").into()),
    };
    let copied = stream_copy(part, &mut target).and_then(|()| {
        target.sync_all().map_err(|error| format!("目标文件落盘失败：{error}"))?;
        Ok(())
    });
    drop(target);
    if let Err(error) = copied {
        // 半截文件不能当成品留着：删掉再报错，不然用户会以为下完的是一份残缺文件。
        let _ = fs::remove_file(candidate);
        return Err(error);
    }
    Ok(true)
}

/// 把 `part` 整份拷进 `target`。
fn stream_copy(part: &Path, target: &mut fs::File) -> Result<()> {
    let mut source = fs::File::open(part).map_err(|error| format!("读不了续传文件：{error}"))?;
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        let read = match source.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) => return Err(format!("读续传文件失败：{error}").into()),
        };
        target.write_all(&buf[..read]).map_err(|error| format!("写目标文件失败：{error}"))?;
    }
}

/// `报告.pdf` + 2 -> `报告.2.pdf`；没有扩展名就是 `报告.2`。
fn suffixed(name: &str, round: u32) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem}.{round}.{ext}"),
        _ => format!("{name}.{round}"),
    }
}

/// 第 index 片的明文长度：除最后一片外都等于 chunk。
pub(super) fn chunk_len(size: u64, chunk: u32, index: u32) -> usize {
    size.saturating_sub(chunk_offset(index, chunk)).min(u64::from(chunk)) as usize
}

/// verified 片应有的字节数。
fn written(verified: u32, size: u64, chunk: u32) -> u64 {
    chunk_offset(verified, chunk).min(size)
}

/// .part 的实际长度；不存在算 0。
fn part_len(path: &Path) -> Result<u64> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(meta.len()),
        Ok(_) => Err("续传文件不是普通文件".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(format!("看不了续传文件：{error}").into()),
    }
}

/// 把 .part 截到 `len` 字节（不存在就建出来）。
fn truncate_to(path: &Path, len: u64) -> Result<()> {
    let file = fs::OpenOptions::new().write(true).create(true).truncate(false).open(path)?;
    file.set_len(len).map_err(|error| format!("截断续传文件失败：{error}"))?;
    Ok(())
}

/// 在 .part 的 `offset` 处读满 `buf`。
fn read_at(path: &Path, offset: u64, buf: &mut [u8]) -> Result<()> {
    let mut file = fs::File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf).map_err(|error| format!("读续传文件失败：{error}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::now;
    use super::super::{chunk_count, cid_hex, id_hex, CHUNK_64K, K_CARD, MODE_PIPE};
    use super::*;

    /// 造一份内容固定的样本：字节 i = (i * 31 + 7) % 251。
    fn sample(size: usize) -> Vec<u8> {
        (0..size).map(|index| ((index * 31 + 7) % 251) as u8).collect()
    }

    /// 按设计 §2.4 手工算清单：整份读进内存的做法只出现在测试里。
    fn manifest_of(name: &str, data: &[u8], chunk: u32) -> Manifest {
        let size = data.len() as u64;
        let chunks = chunk_count(size, chunk).unwrap();
        let mut hashes = Vec::new();
        let mut at = 0;
        while at < data.len() {
            let end = (at + chunk as usize).min(data.len());
            hashes.push(fingerprint(&data[at..end]));
            at = end;
        }
        let cid = id32(&cid_hex(name, size, chunk, chunks, &hashes)).unwrap();
        Manifest { cid, size, chunk, chunks, hashes }
    }

    fn card_of(manifest: &Manifest, name: &str) -> Card {
        Card {
            v: 1,
            k: K_CARD.to_string(),
            cid: id_hex(&manifest.cid),
            root: id_hex(&manifest.cid),
            name: name.to_string(),
            size: manifest.size,
            chunk: manifest.chunk,
            chunks: manifest.chunks,
            key: id_hex(&[9u8; 32]),
            seed: id_hex(&[3u8; 32]),
            seeds: Vec::new(),
            mode: MODE_PIPE,
            created: 0,
            expires: now() + 600,
        }
    }

    /// 按清单切出第 index 片。
    fn chunk_at(data: &[u8], manifest: &Manifest, index: u32) -> Chunk {
        let offset = chunk_offset(index, manifest.chunk) as usize;
        let end = (offset + manifest.chunk as usize).min(data.len());
        Chunk {
            index,
            offset: offset as u64,
            body: data[offset..end].to_vec(),
            sha: manifest.hashes[index as usize],
        }
    }

    fn room() -> String {
        id_hex(&[1u8; 32])
    }

    fn seed() -> String {
        id_hex(&[3u8; 32])
    }

    const DEVICE: [u8; 32] = [7u8; 32];

    /// 起一份续传点并把前 `pieces` 片写好。
    fn setup(root: &Path, data: &[u8], pieces: u32) -> (Manifest, Card, Resumable) {
        let manifest = manifest_of("报告.bin", data, CHUNK_64K);
        let card = card_of(&manifest, "报告.bin");
        let mut store = Resumable::open(root, &card, &room(), &seed(), &DEVICE).unwrap();
        assert_eq!(store.recover(None).unwrap(), 0);
        store.set_manifest(&manifest).unwrap();
        for index in 0..pieces {
            store.write_chunk(&chunk_at(data, &manifest, index)).unwrap();
        }
        store.persist(Phase::PausedOffline).unwrap();
        (manifest, card, store)
    }

    /// 把文件改成 `ago` 秒之前动过。
    fn backdate(path: &Path, ago: u64) {
        let at = std::time::SystemTime::now() - std::time::Duration::from_secs(ago);
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(fs::FileTimes::new().set_modified(at)).unwrap();
    }

    #[test]
    fn sidecar_roundtrip_keeps_every_field() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 3 + 100);
        let (manifest, card, store) = setup(temp.path(), &data, 2);
        let again = Resumable::open(temp.path(), &card, &room(), &seed(), &DEVICE).unwrap();
        assert_eq!(again.side, store.side, "写了什么就该读回什么");
        assert_eq!((again.side.verified, again.side.wrote), (2, 2 * u64::from(CHUNK_64K)));
        assert_eq!(again.side.manifest.len(), manifest.chunks as usize);
        assert_eq!(again.side.state, Phase::PausedOffline);
        assert!(again.manifest().is_some());
        assert!(store.part().exists());
    }

    #[test]
    fn part_longer_than_wrote_is_truncated() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 4);
        let (manifest, card, store) = setup(temp.path(), &data, 3);
        let mut tail = fs::OpenOptions::new().append(true).open(store.part()).unwrap();
        tail.write_all(&[0xEE; 4096]).unwrap();
        drop(tail);
        let mut again = Resumable::open(temp.path(), &card, &room(), &seed(), &DEVICE).unwrap();
        let start = again.recover(Some(&manifest)).unwrap();
        assert_eq!(start, 3, "多出来的半片要说不上");
        assert_eq!(fs::metadata(again.part()).unwrap().len(), 3 * u64::from(CHUNK_64K));
        let _ = store;
    }

    #[test]
    fn part_shorter_than_wrote_starts_over() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 4);
        let (manifest, card, store) = setup(temp.path(), &data, 3);
        truncate_to(&store.part(), 100).unwrap();
        let mut again = Resumable::open(temp.path(), &card, &room(), &seed(), &DEVICE).unwrap();
        let start = again.recover(Some(&manifest)).unwrap();
        assert_eq!(start, 0, "比 wrote 短就是被截过，从头来");
        assert_eq!(again.side.verified, 0);
        assert_eq!(fs::metadata(again.part()).unwrap().len(), 0);
    }

    #[test]
    fn corrupt_last_chunk_rolls_back_one() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 6);
        let (manifest, card, store) = setup(temp.path(), &data, 6);
        let offset = 5 * u64::from(CHUNK_64K);
        let mut file = fs::OpenOptions::new().write(true).open(store.part()).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&[0x00; 64]).unwrap();
        drop(file);
        let mut again = Resumable::open(temp.path(), &card, &room(), &seed(), &DEVICE).unwrap();
        let start = again.recover(Some(&manifest)).unwrap();
        assert_eq!(start, 5, "第 5 片坏了就该退回第 5 片重下");
        assert_eq!(again.side.wrote, offset);
        let mut head = vec![0u8; offset as usize];
        read_at(&again.part(), 0, &mut head).unwrap();
        assert_eq!(head, data[..offset as usize], "回退后前 5 片必须还是对的");
    }

    #[test]
    fn sidecar_manifest_must_recompute_to_cid() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 4);
        let (_manifest, card, store) = setup(temp.path(), &data, 3);
        // 把 sidecar 里的清单换成别的内容：根哈希对不上 cid 就不认，一片都不留。
        let mut lying = store.side.clone();
        lying.manifest[0] = hex::encode([0u8; 32]);
        write_sidecar(&store.sidecar(), &store.seal, &lying).unwrap();
        let mut again = Resumable::open(temp.path(), &card, &room(), &seed(), &DEVICE).unwrap();
        assert!(again.manifest().is_none(), "根哈希对不上 cid 的清单不能认");
        assert_eq!(again.recover(None).unwrap(), 0);
        assert_eq!(fs::metadata(again.part()).unwrap().len(), 0);
    }

    #[test]
    fn finish_avoids_clobbering_and_drops_sidecar() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 2);
        let (manifest, _card, store) = setup(temp.path(), &data, 2);
        let target = temp.path().join("下载");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("报告.bin"), b"previous").unwrap();
        let path = store.finish(&target).unwrap();
        assert_eq!(path.file_name().unwrap().to_str().unwrap(), "报告.1.bin");
        assert_eq!(fs::read(&path).unwrap(), data);
        assert_eq!(fs::read(target.join("报告.bin")).unwrap(), b"previous");
        assert!(!path.with_file_name(format!("{}.part", id_hex(&manifest.cid))).exists());
        let parts = fs::read_dir(temp.path().join(format!("{}{SUFFIX}", room()))).unwrap().count();
        assert_eq!(parts, 0, "落盘后 sidecar 与 .part 都不该剩");
    }

    /// N14：sidecar 删不掉（被别的进程占着）时把落点写进 done 记录：重下同一个 cid 不再并存
    /// 一份，落点被挪走之后才重新当「没下过」。
    #[test]
    fn finish_keeps_done_record_when_sidecar_is_stuck() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 2);
        let (_manifest, card, store) = setup(temp.path(), &data, 2);
        let target = temp.path().join("下载");
        fs::create_dir(&target).unwrap();
        let stuck = |_: &Path| Err(std::io::Error::other("sidecar 被占用"));
        let path = store.finish_with(&target, stuck).unwrap();
        assert_eq!(fs::read(&path).unwrap(), data, "落盘本身照旧成功");
        let again = Resumable::open(temp.path(), &card, &room(), &seed(), &DEVICE).unwrap();
        assert_eq!(again.phase(), Phase::Done);
        assert_eq!(again.completed(), Some(path.clone()), "记着落点就不该再下一份");
        assert!(!again.part().exists(), "只看记录，不该凭空造出一个 .part");
        // 落点被用户挪走：记录不再算「已下过」，重下照常落一份新的。
        fs::remove_file(&path).unwrap();
        let gone = Resumable::open(temp.path(), &card, &room(), &seed(), &DEVICE).unwrap();
        assert_eq!(gone.completed(), None);
    }

    #[test]
    fn bad_check_moves_part_and_keeps_sidecar() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 2);
        let (_manifest, _card, store) = setup(temp.path(), &data, 2);
        let bad = store.mark_bad().unwrap();
        assert_eq!(bad.file_name().unwrap().to_str().unwrap(), "报告.bin.bad");
        assert_eq!(fs::read(&bad).unwrap(), data);
        let dir = temp.path().join(format!("{}{SUFFIX}", room()));
        let names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "只该剩下 sidecar 与 .bad：{names:?}");
        assert!(names.iter().any(|name| name.ends_with(".json")));
        assert!(!names.iter().any(|name| name.ends_with(".part")), "坏的 .part 不能留着");
        let again = Resumable::open(temp.path(), &_card, &room(), &seed(), &DEVICE).unwrap();
        assert_eq!(again.side.state, Phase::FailedRoot);
        assert_eq!(again.side.verified, 0, "留着 sidecar 是为了能重下");
    }

    #[test]
    fn sweep_drops_stale_and_keeps_fresh() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 2);
        let (_manifest, card, store) = setup(temp.path(), &data, 2);
        let (sidecar, part) = (store.sidecar(), store.part());
        assert!(sidecar.exists() && part.exists());
        // 先不旧：一轮 sweep 之后还在。
        sweep(temp.path(), now()).unwrap();
        assert!(sidecar.exists() && part.exists());
        // 8 天没动：连同 .part 一起清。
        backdate(&sidecar, 8 * 24 * 60 * 60);
        backdate(&part, 8 * 24 * 60 * 60);
        sweep(temp.path(), now()).unwrap();
        assert!(!sidecar.exists(), "过期残留要清掉");
        assert!(!part.exists());
        let _ = card;
    }

    #[test]
    fn removed_keeps_sidecar_only() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 2);
        let (_manifest, card, mut store) = setup(temp.path(), &data, 2);
        let (sidecar, part) = (store.sidecar(), store.part());
        store.mark_removed().unwrap();
        assert!(!part.exists());
        assert!(sidecar.exists());
        let again = Resumable::open(temp.path(), &card, &room(), &seed(), &DEVICE).unwrap();
        assert_eq!(again.side.state, Phase::Removed);
        let _ = data;
    }

    /// N20：跨卷退路（硬链接失败 -> create_new + 复制）同样不覆盖同名文件，.part 走后不留。
    #[test]
    fn place_copy_fallback_never_clobbers() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("下载");
        fs::create_dir(&target).unwrap();
        let data = sample(200_000);
        // 模拟跨卷：硬链接一定失败，落盘只能走 create_new + 复制。
        let cross = |_: &Path, _: &Path| Err(std::io::Error::other("跨卷：不支持硬链接"));
        // 目标已存在：退路换名，原文件一个字节都不能动。
        fs::write(target.join("报告.bin"), b"previous").unwrap();
        let part = temp.path().join("a.part");
        fs::write(&part, &data).unwrap();
        let placed = place_with(&part, &target, "报告.bin", cross).unwrap();
        assert_eq!(placed.file_name().unwrap().to_str().unwrap(), "报告.1.bin");
        assert_eq!(fs::read(&placed).unwrap(), data, "复制退路落盘的字节要与 .part 一致");
        assert_eq!(fs::read(target.join("报告.bin")).unwrap(), b"previous", "原有文件不能被覆盖");
        assert!(!part.exists(), "落盘后 .part 要删掉");
        // 目标不存在：直接落到本名。
        let part = temp.path().join("b.part");
        fs::write(&part, &data).unwrap();
        let again = place_with(&part, &target, "另一份.bin", cross).unwrap();
        assert_eq!(again.file_name().unwrap().to_str().unwrap(), "另一份.bin");
        assert_eq!(fs::read(&again).unwrap(), data);
        assert!(!part.exists());
    }

    /// N13：终检失败的 .bad 副本只留一周，sweep 连它一起清；一周之内的留着。
    #[test]
    fn sweep_drops_stale_bad_copy() {
        let temp = tempfile::tempdir().unwrap();
        let data = sample(CHUNK_64K as usize * 2);
        let (_manifest, _card, store) = setup(temp.path(), &data, 2);
        let bad = store.mark_bad().unwrap();
        sweep(temp.path(), now()).unwrap();
        assert!(bad.exists(), "一周内的 .bad 是现场，不能清");
        backdate(&bad, 8 * 24 * 60 * 60);
        sweep(temp.path(), now()).unwrap();
        assert!(!bad.exists(), "过期的 .bad 要清掉");
    }
}

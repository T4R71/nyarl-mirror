//! 房间状态的落盘、独占锁与加封。
//!
//! 房间存储密钥有三条来源：Android 由 Java 侧经 `configure` 注入（Keystore 保护）；iOS 由
//! Swift 侧从 Keychain 读出 32 字节、经 `nyarl_configure` 注入进程内；桌面读数据根下的
//! `device.key`（0600，经 `sealed_box` 加封；Windows 上走 DPAPI）。
//! iOS 上**没有**注入就报错：既不创建也不读取 `keys/device.key`（见 `ios/README.md` §4.2）。
use super::client::Split;
use super::*;
#[cfg(not(windows))]
use crate::crypto::sealed_box;
use std::{
    cell::Cell,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(target_os = "android")]
static ANDROID: std::sync::OnceLock<(PathBuf, Zeroizing<[u8; 32]>)> = std::sync::OnceLock::new();
#[cfg(target_os = "android")]
pub(crate) fn configure(path: PathBuf, key: [u8; 32]) -> Result<()> {
    if let Some((existing, k)) = ANDROID.get() {
        if existing != &path || **k != key {
            return Err("房间存储已初始化".into());
        }
        return Ok(());
    }
    ANDROID
        .set((path, Zeroizing::new(key)))
        .map_err(|_| "房间存储已初始化".into())
}

/// 房间存储密钥的来源：iOS 只认进程内注入，桌面读/建 `device.key`。
///
/// Android 不走这里（它的钥在 [`ANDROID`] 里，房间根也由它给），Windows 的落盘那一支是
/// DPAPI（`protect` 的 `#[cfg(windows)]` 实现），都不经过本枚举。
#[cfg(all(not(target_os = "android"), any(test, not(windows))))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum KeyPolicy {
    /// 只认注入：没有注入就报错，绝不创建或读取 `keys/device.key`，也不静默生成新钥。
    InjectedOnly,
    /// 桌面：`<房间根>/keys/device.key`。
    DeviceFile,
}

#[cfg(all(not(target_os = "android"), any(test, not(windows))))]
impl KeyPolicy {
    /// 本目标的策略：iOS 只认注入，其余（桌面）读落盘密钥。
    pub(super) const fn platform() -> Self {
        if cfg!(target_os = "ios") {
            Self::InjectedOnly
        } else {
            Self::DeviceFile
        }
    }
}

/// iOS 上必须走「只认注入」这一支：这不是运行时判断，编译期就钉住（Windows 上测不到这条，
/// 所以用 `--target aarch64-apple-ios` 的编译检查来担保）。
#[cfg(all(target_os = "ios", not(test)))]
const _: () = assert!(matches!(KeyPolicy::platform(), KeyPolicy::InjectedOnly));

/// 按策略取钥：注入优先，而且**不碰盘**；没有注入时桌面读/建 `device.key`，
/// 只认注入的目标返回可读错误——静默生成一把新钥会让同一目录下已有房间全部打不开。
///
/// `injected` 由调用方给（iOS 读进程内的槽），测试因此不必改全局状态就能走两条路。
#[cfg(all(not(target_os = "android"), any(test, not(windows))))]
fn resolve_key(
    policy: KeyPolicy,
    injected: Option<Zeroizing<[u8; 32]>>,
    dir: &Path,
) -> Result<Zeroizing<[u8; 32]>> {
    if let Some(key) = injected {
        return Ok(key);
    }
    match policy {
        // 文案说清怎么修，且不带任何密钥字节：这里只有「没注入」这一件事。
        KeyPolicy::InjectedOnly => Err(
            "房间存储尚未解锁：缺少进程内注入的身份密钥（iOS 应从 Keychain 读出 32 字节后调 configure）"
                .into(),
        ),
        KeyPolicy::DeviceFile => {
            let file = device_key_path(dir)?;
            // Unix 上把放宽的 0600 收回来；Windows 走 DPAPI，没有这一支。
            #[cfg(unix)]
            tighten_device_key(&file)?;
            let bytes = Zeroizing::new(fs::read(file)?);
            Ok(Zeroizing::new(bytes.as_slice().try_into()?))
        }
    }
}
/// 房间根目录；incoming/ 也挂在它下面（设计 §3.1）。
pub(super) fn root() -> Result<PathBuf> {
    #[cfg(target_os = "android")]
    {
        Ok(ANDROID.get().ok_or("房间存储尚未解锁")?.0.clone())
    }
    #[cfg(not(target_os = "android"))]
    {
        // 数据根本身（含平台默认目录）已由 `brand::resolve_data_root` 在启动时定好，
        // 这里只拼房间子目录。
        Ok(crate::brand::data_root().join("rooms-v6"))
    }
}
/// 新布局的房间根：每个房间一个目录（`state.json` + `epoch-<seq>.bin` + 日志，设计 §3.1）。
pub(super) fn split_root() -> Result<PathBuf> {
    Ok(crate::brand::data_root().join("rooms-v7"))
}

/// 新布局里一个房间有没有快照：`state-<seq>.json` 任意一份都算（代数由交接决定）。
fn has_split_state(dir: &Path, id: &str) -> bool {
    fs::read_dir(dir.join(id)).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("state-") && name.ends_with(".json")
        })
    })
}

/// 这台机器上加过的房间：两种布局都算（旧 `.room` 与新目录并存，见设计 §5.1）。
pub fn saved_rooms() -> Vec<String> {
    let mut ids = Vec::new();
    if let Ok(dir) = root() {
        if let Ok(entries) = fs::read_dir(&dir) {
            ids.extend(entries.flatten().filter_map(|e| {
                e.file_name()
                    .to_str()?
                    .strip_suffix(".room")
                    .filter(|s| valid_id(s))
                    .map(str::to_owned)
            }));
        }
    }
    if let Ok(dir) = split_root() {
        if let Ok(entries) = fs::read_dir(&dir) {
            ids.extend(entries.flatten().filter_map(|e| {
                let name = e.file_name();
                let id = name.to_str()?;
                (valid_id(id) && has_split_state(&dir, id)).then(|| id.to_owned())
            }));
        }
    }
    ids.sort();
    ids.dedup();
    ids
}
/// 房间根目录：缺失就建，并把权限收成 0700。
///
/// 房间 id 就是这里的文件名，能列目录就等于能枚举这台机器上加过哪些房间。
fn ensure_room_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    crate::file_permissions::restrict_to_owner(dir)?;
    Ok(())
}

/// 生成 device.key：独占落盘，只有属主可读。
///
/// 已经被别人建好时沿用那一份（`persist_noclobber` 的 AlreadyExists）：换掉密钥
/// 会让同一个目录下已存在的房间全部打不开。
/// Windows 上没有 device.key（走 DPAPI），这几个只在 Unix 的生产路径上编译；
/// 测试仍然全平台编译，好让迁移逻辑在开发机上就跑得起来。
#[cfg(all(not(target_os = "android"), any(test, not(windows))))]
fn create_device_key(dir: &Path, file: &Path) -> Result<()> {
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    crate::file_permissions::restrict_to_owner(f.path())?;
    f.write_all(&nonce())?;
    f.as_file().sync_all()?;
    if let Err(e) = f.persist_noclobber(file) {
        if e.error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(e.error.into());
        }
    }
    Ok(())
}

/// 沿用下来的 device.key 若被放宽到组/其他人可读，就收回 0600。
///
/// 已经只属于属主的文件不动手：这样「从备份还原出来的只读密钥」不会因为一次 chmod
/// 失败而让房间打不开。
#[cfg(all(unix, not(any(windows, target_os = "android"))))]
fn tighten_device_key(file: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = fs::metadata(file)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        crate::file_permissions::restrict_to_owner(file)?;
    }
    Ok(())
}

#[cfg(not(any(unix, windows, target_os = "android")))]
fn tighten_device_key(_file: &Path) -> Result<()> {
    Ok(())
}

/// 设备密钥的独立子目录：`<房间根>/keys`。
///
/// 早先 `device.key` 与 `.room` 同根：能读到密钥文件就能解开这台机器上的所有房间。
/// 现在密钥单独一层目录（0700），房间根只留房间本身。
#[cfg(all(not(target_os = "android"), any(test, not(windows))))]
fn key_dir(dir: &Path) -> PathBuf {
    dir.join("keys")
}

/// 设备密钥的落点；需要时把旧布局（与 `.room` 同根）的那把钥搬过来。
///
/// 返回值是**应当使用**的密钥路径：新位置能用就用新的；旧钥搬不过去时返回旧路径、继续用
/// 旧钥——绝不能因为搬家失败就另造一把，那会让同一个目录下已有房间全部打不开。
/// 迁移幂等：新位置已就位就直接用，不会再动旧的。
#[cfg(all(not(target_os = "android"), any(test, not(windows))))]
fn device_key_path(dir: &Path) -> Result<PathBuf> {
    let keys = key_dir(dir);
    let new = keys.join("device.key");
    let old = dir.join("device.key");
    // 子目录建不出来（权限、被占位……）就守旧：已有房间能不能打开比目录布局重要
    let ready = fs::create_dir_all(&keys).is_ok()
        && crate::file_permissions::restrict_to_owner(&keys).is_ok();
    if !ready && old.exists() {
        return Ok(old);
    }
    if new.exists() {
        // 上次迁移只差删旧文件：内容一致才删，免得误删人手恢复回来的另一把钥
        if fs::read(&old).ok() == fs::read(&new).ok() {
            let _ = fs::remove_file(&old);
        }
        return Ok(new);
    }
    if !old.exists() {
        create_device_key(&keys, &new)?;
        return Ok(new);
    }
    // 旧布局：先在新位置落一份同样的钥，成了就删旧文件（删不掉——被另一个进程先删了、
    // 或者文件被占用——都不影响用新位置）；拷不过去就继续用旧钥，绝不另造一把
    if atomic(&new, &fs::read(&old)?).is_ok() {
        let _ = fs::remove_file(&old);
        return Ok(new);
    }
    Ok(old)
}

/// 整文件原子写：临时文件 → `sync_all` → 改名 →（Unix）目录 sync。
///
/// 日志建卷也走它（`client::journal::Log::create`）：新卷的文件头是快照交接的提交点之一。
pub(super) fn atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or("无效目录")?;
    let prefix = format!(
        ".{}.pending-",
        path.file_stem()
            .and_then(|s| s.to_str())
            .ok_or("无效房间文件")?
    );
    let mut f = tempfile::Builder::new().prefix(&prefix).tempfile_in(dir)?;
    crate::file_permissions::restrict_to_owner(f.path())?;
    f.write_all(bytes)?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(test)]
    super::stats::wrote(bytes.len());
    Ok(())
}
#[cfg(windows)]
pub(super) fn protect(input: &[u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    let src = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_ptr() as *mut _,
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        if encrypt {
            CryptProtectData(
                &src,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &src,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        }
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let v = unsafe {
        let slice = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let v = Zeroizing::new(slice.to_vec());
        zeroize::Zeroize::zeroize(slice);
        LocalFree(out.pbData.cast());
        v
    };
    Ok(v)
}
/// 进程内已经注入的身份密钥（iOS 的 `nyarl_configure` 装的那把）。桌面没有这条通道。
#[cfg(all(not(windows), not(target_os = "android")))]
fn injected_key() -> Option<Zeroizing<[u8; 32]>> {
    #[cfg(target_os = "ios")]
    {
        crate::ios::injected_key()
    }
    #[cfg(not(target_os = "ios"))]
    {
        None
    }
}
#[cfg(not(windows))]
fn platform_key() -> Result<Zeroizing<[u8; 32]>> {
    #[cfg(target_os = "android")]
    {
        return Ok(ANDROID.get().ok_or("房间存储尚未初始化")?.1.clone());
    }
    #[cfg(not(target_os = "android"))]
    {
        resolve_key(KeyPolicy::platform(), injected_key(), &root()?)
    }
}
#[cfg(not(windows))]
pub(super) fn protect(input: &[u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    let k = platform_key()?;
    Ok(Zeroizing::new(if encrypt {
        sealed_box::seal(&k, input)
    } else {
        sealed_box::open(&k, input)?
    }))
}
/// 状态文件的大小上限：解封之后整份解析，超过一页就不必再试了。
pub(super) const MAX_STATE: u64 = 32 * 1024 * 1024;

/// 一个房间在盘上的句柄（独占锁 + 载入 / 落盘）。
///
/// 两种布局并存（设计 §5.1）：`rooms-v6` 的整份 `.room` 是旧布局；新布局走
/// `rooms-v7/<id>/`（`state-<seq>.json` + `epoch-<e>.bin` + `journal-<seq>.log`，见
/// `client/layout.rs`）。旧房间在 `open` 时迁到新布局；迁不动就退回旧路径照读照写。
pub(super) struct Store {
    /// 旧布局的整份文件：`<rooms-v6>/<id>.room`
    legacy: PathBuf,
    /// 这份句柄的布局根：旧布局是 `rooms-v6`，新布局是 `rooms-v7`（`.lock`、`.wipe` 同根）
    root: PathBuf,
    /// 新布局的房间目录：`<布局根>/<id>`
    room: PathBuf,
    /// 新布局；旧布局（含迁移失败后的回落）是 None
    split: Option<Split>,
    _lock: fs::File,
    /// 迁移失败的提示：会话启动时报一次（文案里带旧文件路径）
    note: Cell<Option<String>>,
}
impl Store {
    pub fn open(id: &str) -> Result<Self> {
        if !valid_id(id) {
            return Err("房间标识无效".into());
        }
        let dir = root()?;
        ensure_room_dir(&dir)?;
        let v7 = split_root()?;
        ensure_room_dir(&v7)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(format!("{id}.lock")))?;
        #[cfg(target_os = "android")]
        {
            use std::os::fd::AsRawFd;
            // std's Unix file-lock implementation excludes Android. Bionic exposes flock.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return Err("这个房间已经打开".into());
                }
                return Err(err.into());
            }
        }
        #[cfg(not(target_os = "android"))]
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err("这个房间已经打开".into()),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        let prefix = format!(".{id}.pending-");
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry.file_name().to_string_lossy().starts_with(&prefix)
            {
                fs::remove_file(entry.path())?;
            }
        }
        Self::assemble(dir, v7, lock, id)
    }

    /// 定布局：新目录里有快照就走新的；只有旧 `.room` 就先迁一次（迁不动退回旧路径）。
    fn assemble(dir: PathBuf, v7: PathBuf, lock: fs::File, id: &str) -> Result<Self> {
        let legacy = dir.join(format!("{id}.room"));
        let room = v7.join(id);
        let mut note = None;
        let split = if Split::new(room.clone()).exists() {
            // 上一次迁移已经落位，只差旧文件改名：顺手收尾（失败了不影响开房间）
            let _ = client::migrate::retire(&legacy);
            true
        } else if legacy.exists() {
            match client::migrate::run(&legacy, &v7, id) {
                Ok(()) => true,
                Err(error) => {
                    note = Some(error.to_string());
                    false
                }
            }
        } else {
            true
        };
        if split {
            ensure_room_dir(&room)?;
        }
        Ok(Self {
            root: if split { v7 } else { dir },
            legacy,
            room: room.clone(),
            split: split.then(|| Split::new(room)),
            _lock: lock,
            note: Cell::new(note),
        })
    }

    /// 迁移失败的提示（带旧文件路径）；会话启动时报一次。
    pub(super) fn take_note(&self) -> Option<String> {
        self.note.take()
    }

    pub fn exists(&self) -> bool {
        match &self.split {
            Some(split) => split.exists(),
            None => self.legacy.exists(),
        }
    }

    /// 这个房间的文件所在目录：`.room` / 房间目录、`.lock`、`.parts/` 都在它下面。
    /// 解散时的本机清除按它定位（`Store::at` 的测试目录同样成立）。
    pub(super) fn dir(&self) -> &Path {
        &self.root
    }

    /// 测试用：房间目录（新布局的 `state-<seq>.json` 就在这里）。
    #[cfg(test)]
    pub(super) fn room_dir(&self) -> &Path {
        &self.room
    }

    /// 测试用：把房间状态指到给定目录，好让同一进程里的两个客户端各拿一份
    /// （真实路径由全局数据根决定，两边会落到同一个文件上）。
    #[cfg(test)]
    pub(in crate::network::board::durable) fn at(dir: &Path, id: &str) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(format!("{id}.lock")))?;
        Self::assemble(dir.to_path_buf(), dir.to_path_buf(), lock, id)
    }

    /// 新布局里某一代的本代凭据：`<房间目录>/epoch-<seq>.bin`
    #[cfg(test)]
    pub(super) fn epoch_path(&self, seq: u64) -> PathBuf {
        self.room.join(format!("epoch-{seq}.bin"))
    }

    /// 整份落盘（一次快照）。旧布局一个文件；新布局交接一份快照（见 `client::writer`）。
    ///
    /// 落盘失败一律报 [`StorageFailure`]：调用方据此结束会话，不留下盘上盘下不一致。
    pub fn save(&self, state: &client::Disk) -> Result<()> {
        let done = match &self.split {
            Some(split) => split.save(state),
            None => self.save_legacy(state),
        };
        done.map_err(|e| {
            if e.is::<StorageFailure>() {
                e
            } else {
                Box::new(StorageFailure(e.to_string())) as Error
            }
        })
    }

    fn save_legacy(&self, state: &client::Disk) -> Result<()> {
        let bytes = protect(&Zeroizing::new(json(state)?), true)?;
        atomic(&self.legacy, &bytes)
    }

    pub fn load(&self) -> Result<client::Disk> {
        match &self.split {
            Some(split) => split.load(),
            None => self.load_legacy(),
        }
    }

    fn load_legacy(&self) -> Result<client::Disk> {
        if fs::metadata(&self.legacy)?.len() > MAX_STATE {
            return Err("房间资料过大".into());
        }
        parse(&protect(&fs::read(&self.legacy)?, false)?)
    }

    pub fn forget(&self) -> Result<()> {
        if let Some(split) = &self.split {
            split.forget()?;
        }
        remove(&self.legacy, false)?;
        remove(&self.room, true)?;
        Ok(())
    }

    /// 发一条用户内容 / 控制帧之前：把这次发送占用的代内计数写进日志并 `sync_data`。
    ///
    /// 旧布局没有日志，照旧整份落盘：它本来就只能在整份写里推进代次。
    pub(super) fn reserve_send(
        &self,
        state: &client::Disk,
        epoch: u64,
        counter: u32,
    ) -> Result<()> {
        match &self.split {
            Some(split) => split.reserve_send(state, epoch, counter),
            None => self.save(state),
        }
    }

    /// 投递已解出：新布局把这条消息记进日志（`Recv`，不即时 sync），旧布局整份落盘。
    pub(super) fn record_delivery(
        &self,
        state: &client::Disk,
        epoch: u64,
        id: [u8; 32],
    ) -> Result<()> {
        match &self.split {
            Some(split) => split.record_delivery(epoch, id),
            None => self.save(state),
        }
    }

    /// 回执之前：新布局把攒下的追加 `sync` 掉（先持久后确认），到点顺带压一次；
    /// 旧布局把待确认位整份落盘。
    pub(super) fn persist_ack(&self, state: &client::Disk) -> Result<()> {
        match &self.split {
            Some(split) => split.persist_ack(state),
            None => self.save(state),
        }
    }

    /// 测试用：旧布局（整份 `.room`）会写多少字节——新布局每份快照的对照基线。
    #[cfg(test)]
    pub(super) fn whole_len(&self, state: &client::Disk) -> Result<usize> {
        Ok(protect(&Zeroizing::new(json(state)?), true)?.len())
    }

    /// 测试用：按旧布局把整份状态写到 `<根>/<id>.room`（造「升级前就有」的房间）。
    #[cfg(test)]
    pub(super) fn plant_legacy(&self, state: &client::Disk) -> Result<()> {
        atomic(&self.legacy, &protect(&Zeroizing::new(json(state)?), true)?)
    }

    /// 测试用：立刻排一次元数据压缩（不等落完），用来把两次交接排在一起。
    #[cfg(test)]
    pub(super) fn compact_now(&self, state: &client::Disk) -> Result<()> {
        match &self.split {
            Some(split) => split.compact_now(state),
            None => self.save(state),
        }
    }

    /// 测试用：载入时挑中的快照代数。
    #[cfg(test)]
    pub(super) fn picked(&self) -> u64 {
        self.split.as_ref().map_or(0, |split| split.picked())
    }
}

/// 删文件或目录，「本来就不在」也算成功（退出房间、解散重试都是幂等的）。
fn remove(path: &Path, dir: bool) -> Result<()> {
    let result = if dir {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[derive(Debug)]
pub(super) struct StorageFailure(pub(super) String);
impl std::fmt::Display for StorageFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "房间保存失败：{}", self.0)
    }
}
impl std::error::Error for StorageFailure {}

#[cfg(test)]
mod tests {
    use super::*;

    /// 权限位；非 Unix 上没有可断言的 POSIX 位。
    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// 正常路径：房间根目录不存在就建出来。
    #[test]
    fn ensure_room_dir_creates_the_rooms_directory() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("rooms-v6");
        ensure_room_dir(&dir).unwrap();
        assert!(dir.is_dir());
    }

    /// 拒绝路径：房间根目录位置上是个普通文件，不能当目录用。
    #[test]
    fn ensure_room_dir_rejects_a_plain_file() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("rooms-v6");
        fs::write(&dir, b"not a directory").unwrap();
        ensure_room_dir(&dir).expect_err("普通文件不能当房间目录");
    }

    /// 早先按 umask 建出来的 0755 房间目录会被收回 0700。
    #[cfg(unix)]
    #[test]
    fn ensure_room_dir_tightens_loose_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("rooms-v6");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_room_dir(&dir).unwrap();
        assert_eq!(mode_of(&dir), 0o700, "房间目录只留属主");
    }

    /// 正常路径：device.key 建出来是 32 字节、0600；再建一次沿用同一份。
    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn create_device_key_is_owner_only_and_reused() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let file = dir.join("device.key");
        create_device_key(dir, &file).unwrap();
        let first = fs::read(&file).unwrap();
        assert_eq!(first.len(), 32);
        assert_eq!(mode_of(&file), 0o600, "device.key 只留属主");
        create_device_key(dir, &file).unwrap();
        assert_eq!(
            fs::read(&file).unwrap(),
            first,
            "已有的 device.key 不能被换掉"
        );
    }

    /// 拒绝路径：父目录不存在时不能凭空写 device.key。
    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn create_device_key_rejects_missing_directory() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("no-such-dir");
        let file = missing.join("device.key");
        create_device_key(&missing, &file).expect_err("父目录不存在必须报错");
        assert!(!file.exists());
    }

    /// 新布局：密钥落在独立的 keys/ 子目录（Unix 上目录 0700、文件 0600），房间根上不再有设备密钥。
    #[cfg(not(target_os = "android"))]
    #[test]
    fn device_key_lives_in_its_own_directory() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let path = device_key_path(dir).unwrap();
        assert_eq!(path, dir.join("keys").join("device.key"));
        assert_eq!(fs::read(&path).unwrap().len(), 32);
        assert!(!dir.join("device.key").exists(), "房间根上不该再有密钥");
        #[cfg(unix)]
        {
            assert_eq!(mode_of(&dir.join("keys")), 0o700, "密钥目录只留属主");
            assert_eq!(mode_of(&path), 0o600, "device.key 只留属主");
        }
    }

    /// 旧布局：与 .room 同根的 device.key 搬进 keys/，搬一次就够，再走一次还是同一把钥。
    #[cfg(not(target_os = "android"))]
    #[test]
    fn legacy_device_key_migrates_once_and_stays_idempotent() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let legacy = dir.join("device.key");
        fs::write(&legacy, [0x17u8; 32]).unwrap();
        let path = device_key_path(dir).unwrap();
        assert_eq!(path, dir.join("keys").join("device.key"));
        assert_eq!(fs::read(&path).unwrap(), [0x17u8; 32], "搬过去的是同一把钥");
        assert!(!legacy.exists(), "旧位置那份要删掉");
        #[cfg(unix)]
        assert_eq!(mode_of(&path), 0o600, "搬完只留属主");
        // 幂等：再走一次还是同一个路径、同一把钥
        assert_eq!(device_key_path(dir).unwrap(), path);
        assert_eq!(fs::read(&path).unwrap(), [0x17u8; 32]);
    }

    /// 迁移失败不能丢钥：keys/ 建不出来时退回旧位置，用旧钥仍解得开原有房间资料。
    #[cfg(not(target_os = "android"))]
    #[test]
    fn failed_key_migration_keeps_the_legacy_key() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let legacy = dir.join("device.key");
        fs::write(&legacy, [0x2au8; 32]).unwrap();
        // 占位：keys 位置上放一个普通文件，迁移必然失败
        fs::write(dir.join("keys"), b"not a directory").unwrap();
        let path = device_key_path(dir).unwrap();
        assert_eq!(path, legacy, "迁移失败必须退回旧钥");
        assert_eq!(fs::read(&path).unwrap(), [0x2au8; 32], "旧钥内容不能被动");
        // protect() 读的就是这份字节：同一把钥照样解得开落过盘的房间资料
        #[cfg(not(windows))]
        {
            let key: [u8; 32] = fs::read(&path).unwrap().try_into().unwrap();
            let sealed = sealed_box::seal(&key, b"room");
            assert_eq!(sealed_box::open(&key, &sealed).unwrap(), b"room");
        }
    }

    /// 放宽到 0644 的 device.key 收回 0600；已经是 0600 的再调一次也不出错。
    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn tighten_device_key_restores_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("device.key");
        fs::write(&file, [0x11u8; 32]).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        tighten_device_key(&file).unwrap();
        assert_eq!(mode_of(&file), 0o600);
        tighten_device_key(&file).unwrap();
        assert_eq!(mode_of(&file), 0o600);
    }

    /// 注入优先：给了进程内的钥就用它，而且不建 keys/ 目录、不落 device.key。
    /// iOS 走的就是这条（`KeyPolicy::InjectedOnly`）。
    #[cfg(not(target_os = "android"))]
    #[test]
    fn injected_key_wins_and_leaves_no_device_key() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let injected = [0x5au8; 32];
        let key =
            resolve_key(KeyPolicy::InjectedOnly, Some(Zeroizing::new(injected)), dir).unwrap();
        assert_eq!(*key, injected, "用的必须是注入的那把");
        assert!(!dir.join("keys").exists(), "注入后不该建 keys/ 目录");
        assert!(!dir.join("device.key").exists(), "注入后不该落 device.key");
    }

    /// 桌面策略（`DeviceFile`）下注入同样优先：这一步就是「建房不产生 device.key」。
    #[cfg(not(target_os = "android"))]
    #[test]
    fn injected_key_short_circuits_the_file_policy() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let injected = [0x3cu8; 32];
        let key = resolve_key(KeyPolicy::platform(), Some(Zeroizing::new(injected)), dir).unwrap();
        assert_eq!(*key, injected);
        assert!(!dir.join("keys").exists(), "注入后不该建 keys/ 目录");
        assert!(!dir.join("device.key").exists(), "注入后不该落 device.key");
    }

    /// 没有注入：只认注入的策略报可读错误，盘上不多出任何东西，也不静默造一把新钥。
    #[cfg(not(target_os = "android"))]
    #[test]
    fn injected_only_policy_fails_without_writing_a_key() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let error = resolve_key(KeyPolicy::InjectedOnly, None, dir).expect_err("没有注入必须报错");
        let text = error.to_string();
        assert!(
            text.contains("身份密钥"),
            "错误要让用户看懂该做什么：{text}"
        );
        assert!(!dir.join("keys").exists(), "报错路径也不能建 keys/ 目录");
        assert!(
            !dir.join("device.key").exists(),
            "报错路径也不能落 device.key"
        );
    }

    /// 桌面的策略仍是落盘那一支：别把 `platform()` 顺手改成只认注入。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn desktop_policy_is_the_device_key_file() {
        assert_eq!(KeyPolicy::platform(), KeyPolicy::DeviceFile);
    }

    /// 桌面现状不变：没有注入时第一份 device.key 由落盘生成，再取还是同一把。
    #[cfg(not(target_os = "android"))]
    #[test]
    fn device_file_policy_still_creates_and_reuses_the_key() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let key = resolve_key(KeyPolicy::DeviceFile, None, dir).unwrap();
        let file = dir.join("keys").join("device.key");
        assert_eq!(
            fs::read(&file).unwrap().as_slice(),
            key.as_slice(),
            "桌面用落盘的钥"
        );
        assert_eq!(
            *resolve_key(KeyPolicy::DeviceFile, None, dir).unwrap(),
            *key,
            "再取一次不能换钥"
        );
    }
}

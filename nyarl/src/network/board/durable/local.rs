use super::*;
#[cfg(not(windows))]
use crate::crypto::sealed_box;
use std::{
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
/// 房间根目录；incoming/ 也挂在它下面（设计 §3.1）。
pub(super) fn root() -> Result<PathBuf> {
    #[cfg(target_os = "android")]
    {
        Ok(ANDROID.get().ok_or("房间存储尚未解锁")?.0.clone())
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(crate::brand::data_root().join("rooms-v6"))
    }
}
pub fn saved_rooms() -> Vec<String> {
    let Ok(dir) = root() else { return vec![] };
    let Ok(entries) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut ids: Vec<_> = entries
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_suffix(".room")
                .filter(|s| valid_id(s))
                .map(str::to_owned)
        })
        .collect();
    ids.sort();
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
#[cfg(not(any(windows, target_os = "android")))]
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

fn atomic(path: &Path, bytes: &[u8]) -> Result<()> {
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
    Ok(())
}
#[cfg(windows)]
fn protect(input: &[u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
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
#[cfg(not(windows))]
fn platform_key() -> Result<Zeroizing<[u8; 32]>> {
    #[cfg(target_os = "android")]
    {
        return Ok(ANDROID.get().ok_or("房间存储尚未初始化")?.1.clone());
    }
    #[cfg(not(target_os = "android"))]
    {
        let dir = root()?;
        let file = dir.join("device.key");
        if !file.exists() {
            create_device_key(&dir, &file)?;
        }
        tighten_device_key(&file)?;
        Ok(Zeroizing::new(
            Zeroizing::new(fs::read(file)?).as_slice().try_into()?,
        ))
    }
}
#[cfg(not(windows))]
fn protect(input: &[u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    let k = platform_key()?;
    Ok(Zeroizing::new(if encrypt {
        sealed_box::seal(&k, input)
    } else {
        sealed_box::open(&k, input)?
    }))
}
pub(super) struct Store {
    path: PathBuf,
    _lock: fs::File,
}
impl Store {
    pub fn open(id: &str) -> Result<Self> {
        if !valid_id(id) {
            return Err("房间标识无效".into());
        }
        let dir = root()?;
        ensure_room_dir(&dir)?;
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
        Ok(Self {
            path: dir.join(format!("{id}.room")),
            _lock: lock,
        })
    }
    pub fn exists(&self) -> bool {
        self.path.exists()
    }
    pub fn save(&self, state: &client::Disk) -> Result<()> {
        let write = || atomic(&self.path, &protect(&Zeroizing::new(json(state)?), true)?);
        write().map_err(|e| Box::new(StorageFailure(e.to_string())) as Error)
    }
    pub fn load(&self) -> Result<client::Disk> {
        if fs::metadata(&self.path)?.len() > 32 * 1024 * 1024 {
            return Err("房间资料过大".into());
        }
        parse(&protect(&fs::read(&self.path)?, false)?)
    }
    pub fn forget(&self) -> Result<()> {
        fs::remove_file(&self.path)?;
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct StorageFailure(String);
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
        assert_eq!(fs::read(&file).unwrap(), first, "已有的 device.key 不能被换掉");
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
}


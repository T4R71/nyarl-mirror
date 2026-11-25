//! daemon 的本地状态文件：运行端口 + 一次性 auth token。
//!
//! 文件权限按「仅当前用户可读写」设置：Unix 上 0600；Windows 上用只授予
//! 所有者（OWNER RIGHTS）与 SYSTEM 的受保护 DACL。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 状态文件名（放在 daemon 的数据目录里，名字见 `crate::brand`）
pub const STATE_FILE: &str = crate::brand::STATE_FILE_NAME;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonState {
    pub port: u16,
    pub token: String,
    pub pid: u32,
}

#[must_use]
pub fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_FILE)
}

/// 写入状态文件，并把权限收紧到当前用户
pub fn write_state(data_dir: &Path, state: &DaemonState) -> Result<(), String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {e}"))?;
    let path = state_path(data_dir);
    let data = serde_json::to_vec(state).map_err(|e| format!("encode daemon state: {e}"))?;
    write_owner_only_file(&path, &data)
}

/// 写一份「仅当前用户可读写」的文件：Unix 用 0600 打开，Windows 落盘后套只授
/// 所有者与 SYSTEM 的受保护 DACL。设备锚密钥文件与状态文件共用这条路径。
pub(crate) fn write_owner_only_file(path: &Path, data: &[u8]) -> Result<(), String> {
    write_private_file(path, data)?;
    restrict_to_owner(path)
}

/// 读取状态文件；缺失或损坏都当作「没有 daemon」
#[must_use]
pub fn read_state(data_dir: &Path) -> Option<DaemonState> {
    let data = std::fs::read(state_path(data_dir)).ok()?;
    serde_json::from_slice::<DaemonState>(&data).ok()
}

pub fn remove_state(data_dir: &Path) {
    _ = std::fs::remove_file(state_path(data_dir));
}

#[cfg(unix)]
fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("open daemon state: {e}"))?;
    file.write_all(data)
        .map_err(|e| format!("write daemon state: {e}"))?;
    file.flush().map_err(|e| format!("flush daemon state: {e}"))
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, data: &[u8]) -> Result<(), String> {
    std::fs::write(path, data).map_err(|e| format!("write daemon state: {e}"))
}

/// Windows：用受保护 DACL 把访问权只留给所有者与 SYSTEM（等价于 0600）
#[cfg(windows)]
fn restrict_to_owner(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{SetFileSecurityW, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    const SDDL_REVISION_1: u32 = 1;
    // D:P = 受保护 DACL；A;;FA;;;OW = 所有者完全控制；A;;FA;;;SY = SYSTEM 完全控制
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut descriptor_size = 0u32;
    let built = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut descriptor_size,
        )
    };
    if built == 0 {
        return Err(format!(
            "build security descriptor: {}",
            std::io::Error::last_os_error()
        ));
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let applied = unsafe { SetFileSecurityW(wide.as_ptr(), DACL_SECURITY_INFORMATION, descriptor) };
    let error = std::io::Error::last_os_error();
    unsafe {
        LocalFree(descriptor.cast());
    }
    if applied == 0 {
        return Err(format!("apply daemon state ACL: {error}"));
    }
    Ok(())
}

#[cfg(not(windows))]
fn restrict_to_owner(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips_through_the_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let state = DaemonState {
            port: 45678,
            token: "deadbeef".to_owned(),
            pid: 42,
        };
        write_state(dir.path(), &state).expect("write state");
        let read_back = read_state(dir.path()).expect("read state");
        assert_eq!(read_back.port, 45678);
        assert_eq!(read_back.token, "deadbeef");
        assert_eq!(read_back.pid, 42);
        remove_state(dir.path());
        assert!(read_state(dir.path()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn state_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("temp dir");
        let state = DaemonState {
            port: 1,
            token: "t".to_owned(),
            pid: 1,
        };
        write_state(dir.path(), &state).expect("write state");
        let mode = std::fs::metadata(state_path(dir.path()))
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

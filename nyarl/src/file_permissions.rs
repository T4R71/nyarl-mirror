use std::path::Path;

#[cfg(windows)]
pub(crate) fn restrict_to_owner(path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{
        SetFileSecurityW, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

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

/// 非 Windows（Unix）：目录 0700、文件 0600——只留属主可读写。
///
/// 路径必须已经存在：不存在时报错，而不是安静地什么都不做。「以为收紧了、其实没碰」
/// 比报错更难查。
#[cfg(unix)]
pub(crate) fn restrict_to_owner(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("stat {} for permission fixup: {error}", path.display()))?;
    let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|error| format!("chmod {} to {mode:o}: {error}", path.display()))
}

/// 既不是 Windows 也不是 Unix：没有可用的权限位，保持空操作。
#[cfg(not(any(windows, unix)))]
pub(crate) fn restrict_to_owner(_path: &Path) -> Result<(), String> {
    Ok(())
}

// 只剩 Unix 权限位相关的断言；非 Unix 上这个模块为空，不需要编译。
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// 权限位；非 Unix 上没有可断言的 POSIX 位。
    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn restrict_to_owner_tightens_file_and_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("state");
        std::fs::write(&file, b"x").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        restrict_to_owner(&file).unwrap();
        assert_eq!(mode_of(&file), 0o600, "文件必须是 0600");

        let nested = dir.path().join("nested");
        std::fs::create_dir(&nested).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
        restrict_to_owner(&nested).unwrap();
        assert_eq!(mode_of(&nested), 0o700, "目录必须是 0700");
    }
}

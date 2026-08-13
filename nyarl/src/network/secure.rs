//! 安全内存管理
//!
//! `SecureBuf`: locked-memory + zeroize wrapper.
//! `secure_init`: apply process-level crash hardening before sensitive I/O.

use std::sync::atomic::Ordering;

/// 安全缓冲区：mlock 锁定 + 自动 memzero
pub struct SecureBuf<const N: usize> {
    data: [u8; N],
    locked: bool,
}

impl<const N: usize> SecureBuf<N> {
    /// Copy an exact-length value into locked memory.
    ///
    /// # Errors
    ///
    /// Returns an error when the source length is not exactly `N` or the OS
    /// refuses to lock the backing pages.
    pub fn try_from_slice(src: &[u8]) -> std::io::Result<Self> {
        if src.len() != N {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "secure buffer length mismatch: expected {N}, got {}",
                    src.len()
                ),
            ));
        }

        let mut buf = Self {
            data: [0u8; N],
            locked: false,
        };
        buf.lock()?;
        buf.locked = true;
        buf.data.copy_from_slice(src);
        Ok(buf)
    }

    /// 返回内部数据的引用
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.data
    }

    /// Lock the backing pages so key material cannot be paged out.
    fn lock(&self) -> std::io::Result<()> {
        if N == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "secure buffer cannot be empty",
            ));
        }
        let ptr = self.data.as_ptr();
        let len = self.data.len();
        #[cfg(unix)]
        {
            let status = unsafe { libc::mlock(ptr.cast(), len) };
            if status != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        #[cfg(windows)]
        {
            let status = unsafe {
                extern "system" {
                    fn VirtualLock(lpAddress: *mut std::ffi::c_void, dwSize: usize) -> i32;
                }
                VirtualLock(ptr.cast_mut().cast(), len)
            };
            if status == 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        #[cfg(not(any(unix, windows)))]
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "locked memory is unsupported on this platform",
        ));
        #[cfg(any(unix, windows))]
        Ok(())
    }
}

impl<const N: usize> Drop for SecureBuf<N> {
    fn drop(&mut self) {
        // 安全清零
        for byte in &mut self.data {
            *byte = 0;
        }
        // 使用 compiler fence 防优化跳过
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        if !self.locked {
            return;
        }

        // 解锁内存页
        #[cfg(unix)]
        unsafe {
            libc::munlock(
                self.data.as_ptr() as *const std::ffi::c_void,
                self.data.len(),
            );
        }
        #[cfg(windows)]
        unsafe {
            // kernel32 FFI: VirtualUnlock
            extern "system" {
                fn VirtualUnlock(lpAddress: *mut std::ffi::c_void, dwSize: usize) -> i32;
            }
            VirtualUnlock(self.data.as_ptr().cast_mut().cast(), self.data.len());
        }
    }
}

impl<const N: usize> AsMut<[u8]> for SecureBuf<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl<const N: usize> AsRef<[u8]> for SecureBuf<N> {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// Initialize the process security environment before any sensitive I/O.
pub fn secure_init() {
    disable_core_dump();
}

fn disable_core_dump() {
    #[cfg(unix)]
    unsafe {
        // RLIMIT_CORE = 0 禁止生成 core dump
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &rlim);
    }
    #[cfg(windows)]
    unsafe {
        // Windows: kernel32 FFI 调用 SetErrorMode，不依赖 windows-sys 特性
        extern "system" {
            fn SetErrorMode(mode: u32) -> u32;
        }
        const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
        const SEM_FAILCRITICALERRORS: u32 = 0x0001;
        SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
    }
}

#[cfg(test)]
mod tests {
    use super::SecureBuf;

    #[test]
    fn secure_buffer_rejects_non_exact_input() {
        let Err(error) = SecureBuf::<32>::try_from_slice(&[0x41; 31]) else {
            panic!("non-exact secure buffer input was accepted");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}

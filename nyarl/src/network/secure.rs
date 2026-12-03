//! 安全内存管理
//!
//! `SecureBuf`: locked-memory + zeroize wrapper.
//! `secure_init`: apply process-level crash hardening before sensitive I/O.

use zeroize::Zeroize as _;

/// 安全缓冲区：mlock 锁定 + 自动 memzero
pub struct SecureBuf<const N: usize> {
    // An OS allocation owns whole pages. Dropping one key cannot unlock another.
    data: std::ptr::NonNull<[u8; N]>,
}

// The allocation is uniquely owned and only exposed through Rust borrows.
unsafe impl<const N: usize> Send for SecureBuf<N> {}
unsafe impl<const N: usize> Sync for SecureBuf<N> {}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    #[cfg(test)]
    fn VirtualAlloc(
        address: *mut std::ffi::c_void,
        size: usize,
        kind: u32,
        protection: u32,
    ) -> *mut std::ffi::c_void;
    fn VirtualFree(address: *mut std::ffi::c_void, size: usize, kind: u32) -> i32;
    #[cfg(test)]
    fn VirtualLock(address: *mut std::ffi::c_void, size: usize) -> i32;
    fn VirtualUnlock(address: *mut std::ffi::c_void, size: usize) -> i32;
}

impl<const N: usize> SecureBuf<N> {
    #[cfg(test)]
    fn try_from_slice(src: &[u8]) -> std::io::Result<Self> {
        if N == 0 || src.len() != N {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid locked buffer length",
            ));
        }
        #[cfg(unix)]
        let address = unsafe {
            let ptr = libc::mmap(
                std::ptr::null_mut(),
                N,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if ptr == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error());
            }
            if libc::mlock(ptr, N) != 0 {
                let error = std::io::Error::last_os_error();
                libc::munmap(ptr, N);
                return Err(error);
            }
            // 锁定页不进核心转储。只有 linux/android 有这个常量（macOS 没有，那边由
            // `secure_init` 的 RLIMIT_CORE=0 兜底）；失败不拒绝启动：可用性优先。
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let _ = libc::madvise(ptr, N, libc::MADV_DONTDUMP);
            }
            ptr
        };
        #[cfg(windows)]
        let address = unsafe {
            let ptr = VirtualAlloc(std::ptr::null_mut(), N, 0x3000, 0x04);
            if ptr.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            if VirtualLock(ptr, N) == 0 {
                let error = std::io::Error::last_os_error();
                VirtualFree(ptr, 0, 0x8000);
                return Err(error);
            }
            ptr
        };
        #[cfg(not(any(unix, windows)))]
        return Err(std::io::ErrorKind::Unsupported.into());
        #[cfg(any(unix, windows))]
        {
            let mut buf = Self {
                data: std::ptr::NonNull::new(address.cast())
                    .ok_or(std::io::ErrorKind::OutOfMemory)?,
            };
            buf.as_mut().copy_from_slice(src);
            Ok(buf)
        }
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        unsafe { self.data.as_ref() }
    }
}
impl<const N: usize> Drop for SecureBuf<N> {
    fn drop(&mut self) {
        self.as_mut().zeroize();
        let ptr = self.data.as_ptr().cast();
        #[cfg(unix)]
        unsafe {
            libc::munlock(ptr, N);
            libc::munmap(ptr, N);
        }
        #[cfg(windows)]
        unsafe {
            VirtualUnlock(ptr, N);
            VirtualFree(ptr, 0, 0x8000);
        }
    }
}

impl<const N: usize> AsMut<[u8]> for SecureBuf<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        unsafe { self.data.as_mut() }
    }
}
impl<const N: usize> AsRef<[u8]> for SecureBuf<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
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

    /// 构造路径照旧：内容原样可读（新增的 MADV_DONTDUMP 不改变可见行为）
    #[test]
    fn secure_buffer_keeps_its_input() {
        let buf = SecureBuf::<16>::try_from_slice(&[0x5a; 16]).expect("16 字节应当能建起来");
        assert!(buf.as_bytes().iter().all(|byte| *byte == 0x5a));
    }

    #[test]
    fn secure_buffer_rejects_non_exact_input() {
        let Err(error) = SecureBuf::<32>::try_from_slice(&[0x41; 31]) else {
            panic!("non-exact secure buffer input was accepted");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}

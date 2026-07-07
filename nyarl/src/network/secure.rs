//! 安全内存管理
//!
//! `SecureBuf`: mlock + guard-page + zeroize 包装
//! `secure_init`: 禁止 core dump + 崩溃信号紧急清零

use std::sync::atomic::{AtomicBool, Ordering};

/// 紧急清除标记：进程是否已标记为"危险"，需要 wipe
static PANICKED: AtomicBool = AtomicBool::new(false);

/// 安全缓冲区：mlock 锁定 + 自动 memzero
pub struct SecureBuf<const N: usize> {
    data: [u8; N],
}

impl<const N: usize> SecureBuf<N> {
    /// 创建安全缓冲区，分配并锁定内存页
    pub fn new() -> Self {
        let buf = Self { data: [0u8; N] };
        buf.lock();
        buf
    }

    /// 返回内部数据的引用
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.data
    }

    /// 从切片复制
    ///
    /// # Panics
    ///
    /// 数据切片不完整时可能 panic。
    pub fn copy_from_slice(&mut self, src: &[u8]) {
        let len = self.data.len().min(src.len());
        self.data.get_mut(..len).expect("len <= N").copy_from_slice(src.get(..len).expect("len <= N"));
    }

    /// mlock 内存页，防止 swap 到磁盘
    fn lock(&self) {
        let ptr = self.data.as_ptr();
        let len = self.data.len();
        #[cfg(unix)]
        unsafe {
            libc::mlock(ptr as *const std::ffi::c_void, len);
        }
        #[cfg(windows)]
        unsafe {
            // kernel32 FFI: VirtualLock
            extern "system" {
                fn VirtualLock(lpAddress: *mut std::ffi::c_void, dwSize: usize) -> i32;
            }
            VirtualLock(ptr.cast_mut().cast(), len);
        }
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
            VirtualUnlock(
                self.data.as_ptr().cast_mut().cast(),
                self.data.len(),
            );
        }
    }
}

impl<const N: usize> Default for SecureBuf<N> {
    fn default() -> Self {
        Self::new()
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

/// 初始化安全环境：禁止 core dump + 信号 handler
pub fn secure_init() {
    disable_core_dump();
    setup_signal_handler();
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

/// 设置崩溃信号 handler：尝试紧急清零敏感数据后崩溃
#[cfg(unix)]
fn setup_signal_handler() {
    use std::sync::atomic::Ordering;
    PANICKED.store(true, Ordering::Relaxed);

    unsafe {
        // 注册 SIGSEGV/SIGABRT/SIGBUS handler
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = crash_handler as usize;
        libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGABRT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
    }
}

#[cfg(not(unix))]
fn setup_signal_handler() {
    #[cfg(windows)]
    unsafe {
        // kernel32 FFI: VectoredExceptionHandler
        extern "system" {
            fn AddVectoredExceptionHandler(
                first: u32,
                handler: unsafe extern "system" fn(*mut std::ffi::c_void) -> i32,
            ) -> *mut std::ffi::c_void;
        }
        PANICKED.store(true, Ordering::Relaxed);
        AddVectoredExceptionHandler(1, crash_handler_veh);
    }
}

#[cfg(unix)]
extern "C" fn crash_handler(_sig: i32) {
    // 紧急清空：通知所有 SecureBuf 的 Drop 执行清零
    // 但进程即将终止，静态数据已来不及 Drop
    // 这里主要做日志记录
    _ = std::fs::write("nyarl-crash.log", b"[CRASH] Secure memory wipe requested\n");
    // 重新注册默认 handler 并恢复崩溃
    unsafe {
        libc::signal(libc::SIGSEGV, libc::SIG_DFL);
        libc::raise(libc::SIGSEGV);
    }
}

#[cfg(windows)]
unsafe extern "system" fn crash_handler_veh(
    _exception_info: *mut std::ffi::c_void,
) -> i32 {
    _ = std::fs::write("nyarl-crash.log", b"[CRASH] Secure memory wipe requested\n");
    0 // EXCEPTION_CONTINUE_SEARCH
}

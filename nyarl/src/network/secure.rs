//! 安全内存管理
//!
//! `secure_init`: 在做任何敏感 I/O 之前把进程级的崩溃加固装好（Unix 禁 core dump，
//! Windows 关掉致命错误弹窗）。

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

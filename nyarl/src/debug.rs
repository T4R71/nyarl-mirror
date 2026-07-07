//! 调试日志 — 写入 nyarl.log 文件，用于诊断闪退问题
//! 仅 Debug 构建或设置 `NYARL_DEBUG=1` 环境变量时启用
use std::io::Write as _;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

static LOG_ENABLED: AtomicBool = AtomicBool::new(false);
static LOG_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);

pub fn init_debug_log() {
    LOG_ENABLED.store(true, Ordering::Relaxed);
    let log_path = std::path::Path::new("nyarl.log");
    if let Ok(f) = std::fs::File::create(log_path) {
        *LOG_FILE.lock() = Some(f);
    }
}

pub fn debug_log(msg: &str) {
    if !LOG_ENABLED.load(Ordering::Relaxed) { return; }
    let mut guard = LOG_FILE.lock();
    if let Some(ref mut f) = *guard {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        _ = writeln!(f, "[{ts}] {msg}");
        _ = f.flush();
    }
}

#[macro_export]
macro_rules! dlog {
    ($($arg:tt)*) => {
        $crate::debug::debug_log(&format!($($arg)*))
    };
}

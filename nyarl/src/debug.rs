//! Debug-only file logging.
//!
//! Release binaries never create a plaintext diagnostic log. This is a
//! compile-time boundary rather than a runtime setting that could be enabled
//! accidentally on a production profile.
use parking_lot::Mutex;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};

static LOG_ENABLED: AtomicBool = AtomicBool::new(false);
static LOG_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);

pub fn init_debug_log() {
    #[cfg(debug_assertions)]
    {
        // 日志跟着数据根走：--data-root 之后日志不再落进进程当前目录。
        let data_root = crate::brand::data_root();
        if let Err(error) = crate::brand::migrate_legacy_log(&data_root) {
            eprintln!("log migration failed: {error}");
        }
        // 数据根可能还不存在（--data-root 指向新建目录）：先建目录再落日志。
        _ = std::fs::create_dir_all(&data_root);
        let log_path = crate::brand::log_path();
        if let Ok(f) = std::fs::File::create(&log_path) {
            *LOG_FILE.lock() = Some(f);
            LOG_ENABLED.store(true, Ordering::Release);
        }
    }

    #[cfg(not(debug_assertions))]
    {
        LOG_ENABLED.store(false, Ordering::Release);
        *LOG_FILE.lock() = None;
    }
}

pub fn debug_log(msg: &str) {
    if !LOG_ENABLED.load(Ordering::Relaxed) {
        return;
    }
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
    ($($arg:tt)*) => {{
        #[cfg(debug_assertions)]
        {
            $crate::debug::debug_log(&format!($($arg)*));
        }
    }};
}

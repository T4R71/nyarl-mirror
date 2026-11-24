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
        if let Err(error) = crate::brand::migrate_legacy_log(std::path::Path::new(".")) {
            eprintln!("log migration failed: {error}");
        }
        let log_path = std::path::Path::new(crate::brand::LOG_FILE_NAME);
        if let Ok(f) = std::fs::File::create(log_path) {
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

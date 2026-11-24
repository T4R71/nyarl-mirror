//! nyarl-daemon：常驻进程，负责网络、加密、存储与应用状态机。
//!
//! 前端（`nyarl`）通过本地 IPC 发输入事件、收状态快照。

macro_rules! log {
    ($($arg:tt)*) => {{
        let s = format!($($arg)*);
        _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{}\n", s));
        nyarl::debug::debug_log(&s);
    }};
}

fn init_log() {
    nyarl::debug::init_debug_log();
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("PANIC: {info}");
        _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{msg}\n"));
        nyarl::debug::debug_log(&format!("PANIC: {info}"));
        if let Some(loc) = info.location() {
            nyarl::debug::debug_log(&format!(
                "  at {}:{}:{}",
                loc.file(),
                loc.line(),
                loc.column()
            ));
        }
    }));
}

fn main() {
    nyarl::network::secure::secure_init();
    init_log();

    let args: Vec<String> = std::env::args().collect();

    // 聊天窗口子进程模式：daemon 派生的子窗口复用同一个二进制
    if args.iter().any(|a| a == "--chat-window") {
        let get_arg = |name: &str| -> Option<String> {
            args.iter().position(|a| a == name).and_then(|i| {
                args.get(i.checked_add(1).expect("i won't overflow"))
                    .cloned()
            })
        };
        let ipc_port: u16 = get_arg("--ipc-port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let auth_token = get_arg("--auth-token")
            .or_else(|| std::env::var("NYARL_IPC_TOKEN").ok())
            .unwrap_or_default();
        let target = get_arg("--target").unwrap_or_default();
        if ipc_port == 0 || auth_token.is_empty() || target.is_empty() {
            eprintln!(
                "Usage: {} --chat-window --ipc-port PORT --target HEX",
                nyarl::brand::DAEMON_BINARY_NAME
            );
            std::process::exit(1);
        }
        match nyarl::ui::chat_window::run_chat_window(ipc_port, &auth_token, &target) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("Chat window error: {e}");
                std::process::exit(1);
            }
        }
    }

    log!(
        "=== {} started (pid {}) ===",
        nyarl::brand::DISPLAY_NAME,
        std::process::id()
    );
    match nyarl::daemon::server::run() {
        Ok(()) => log!("=== {} stopped ===", nyarl::brand::DISPLAY_NAME),
        Err(e) => {
            log!("=== {} failed: {e} ===", nyarl::brand::DISPLAY_NAME);
            eprintln!("{}: {e}", nyarl::brand::DISPLAY_NAME);
            std::process::exit(1);
        }
    }
}

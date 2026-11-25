//! nyarl TUI 前端：只负责启动/连接 nyarl-daemon、渲染与输入。
//!
//! 网络、加密、存储与应用状态机都在 `nyarl-daemon` 里；本进程把键鼠事件送过去，
//! 把 daemon 回推的状态快照渲染出来。

use nyarl::app::App;
use nyarl::daemon::client::DaemonClient;
use nyarl::ipc::mirror;
use nyarl::store::config::AppConfig;
use nyarl::ui::term::{remote::run_tui_remote, TuiState};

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
    log!("=== {} 启动 ===", nyarl::brand::DISPLAY_NAME);
}

/// 除 `--data-root` 之外还有没有别的参数（前端与 daemon 都只认这一个开关）。
fn has_unknown_args(args: &[String], skip: usize) -> bool {
    let mut iter = args.iter().skip(skip);
    while let Some(arg) = iter.next() {
        if arg == "--data-root" {
            _ = iter.next();
        } else if !arg.starts_with("--data-root=") {
            return true;
        }
    }
    false
}

fn main() {
    nyarl::network::secure::secure_init();

    let args: Vec<String> = std::env::args().collect();
    // 数据根：--data-root → NYARL_DATA_ROOT → 当前目录。日志、状态文件、聊天窗口
    // 子进程都要看同一个根，所以先装好再开日志，并把结果写回环境给子进程继承。
    let explicit_root = nyarl::brand::data_root_from_args(args.iter().skip(1).cloned());
    let root = nyarl::brand::resolve_data_root(explicit_root);
    nyarl::brand::set_data_root(&root);
    std::env::set_var(nyarl::brand::DATA_ROOT_ENV, &root);

    init_log();

    // 聊天窗口子进程模式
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
                nyarl::brand::BINARY_NAME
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

    let mut config = AppConfig::load();
    if let Some(port) = std::env::var("NYARL_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
    {
        config.port = port;
    }
    let port = config.port;

    if has_unknown_args(&args, 1) {
        eprintln!("Unsupported command-line arguments");
        std::process::exit(2);
    }

    log!("连接 {} 守护进程（端口 {port}）...", nyarl::brand::DISPLAY_NAME);
    let (mut client, snapshot) = match DaemonClient::connect_or_spawn(port) {
        Ok(ready) => ready,
        Err(e) => {
            eprintln!("无法连接 {} 守护进程：{e}", nyarl::brand::DISPLAY_NAME);
            log!("连接 {} 守护进程失败: {e}", nyarl::brand::DISPLAY_NAME);
            std::process::exit(1);
        }
    };
    log!("{} 守护进程已连接", nyarl::brand::DISPLAY_NAME);

    let mut app = App::new_remote(port);
    let mut tui = TuiState::new();
    mirror::apply(&snapshot, &mut app, &mut tui);

    match run_tui_remote(&mut client, &mut app, &mut tui) {
        Ok(()) => log!("终端正常退出"),
        Err(e) => {
            log!("终端错误: {e}");
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

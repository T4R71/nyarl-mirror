use nyarl::app::App;
use nyarl::store::config::AppConfig;
use nyarl::store::storage::AppStorage;
use nyarl::ui::term::{run_tui, TuiState};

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
    log!("=== nyarl started ===");
}

fn main() {
    nyarl::network::secure::secure_init();
    init_log();

    let args: Vec<String> = std::env::args().collect();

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
            eprintln!("Usage: nyarl --chat-window --ipc-port PORT --target HEX");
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

    if args.len() != 1 {
        eprintln!("Unsupported command-line arguments");
        std::process::exit(2);
    }

    log!("创建 Tokio 运行时...");
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_e) => {
            log!("致命错误: 无法创建 Tokio 运行时");
            std::process::exit(1);
        }
    };
    log!("Tokio 运行时已就绪");

    log!("进入异步初始化...");
    let gui_app = rt.block_on(async {
        log!("[init] 加载配置...");

        let data_dir = format!("./nyarl-data-{port}");
        let tor_data_dir = std::path::Path::new(&data_dir).join("tor");

        // 始终后台启动 Tor（不阻塞，失败不报错）
        {
            let bridge = if config.tor_bridge.is_empty() {
                None
            } else {
                Some(config.tor_bridge.as_str())
            };
            let bridge_owned = bridge.map(std::borrow::ToOwned::to_owned);
            tokio::spawn(async move {
                match nyarl::network::tor::init_tor_client(bridge_owned.as_deref(), &tor_data_dir)
                    .await
                {
                    Ok(()) => log!("[Tor] 就绪"),
                    Err(e) => {
                        log!("[Tor] 不可用: {} — 匿名开关将灰化", e);
                        nyarl::store::config::TOR_FAILED
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            });
        }

        log!("[init] 数据目录: {}", data_dir);
        let storage = match AppStorage::open(&data_dir) {
            Ok(s) => s,
            Err(_e) => {
                log!("[init] 无法打开存储");
                std::process::exit(1);
            }
        };
        log!("[init] 存储已打开");
        let storage_arc = std::sync::Arc::new(storage);
        let ipc_storage = storage_arc.clone();
        nyarl::store::config::init_db(storage_arc.clone());

        let (_dummy_tx, _dummy_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt_handle = tokio::runtime::Handle::current();
        let app = App::new_minimal(
            port,
            storage_arc,
            std::path::PathBuf::from(&data_dir),
            _dummy_tx,
            rt_handle,
        );
        log!("[init] 状态已创建");
        (app, ipc_storage)
    });

    let (mut gui_app, ipc_storage) = gui_app;

    // 启动 IPC 服务端（聊天子进程通信）
    let ipc_result = {
        let room_names: Vec<(String, String)> = gui_app
            .room
            .rooms
            .iter()
            .map(|(rid, name)| (hex::encode(rid), name.clone()))
            .collect();
        rt.block_on(nyarl::ipc::server::IpcServer::start_with_handler(
            move |target: &str| -> (String, Vec<nyarl::app::Message>) {
                let title = room_names
                    .iter()
                    .find(|(rid_hex, _)| rid_hex == target)
                    .map_or_else(
                        || {
                            let short = if target.len() > 12 {
                                &target[..12]
                            } else {
                                target
                            };
                            format!("Nyarl - {short}")
                        },
                        |(_, name)| format!("Nyarl - {name}"),
                    );
                let msgs = if target.len() == 64 {
                    if let Ok(bytes) = hex::decode(target) {
                        if bytes.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes);
                            nyarl::store::history::load_room_messages(&ipc_storage, &arr)
                                .unwrap_or_default()
                        } else {
                            vec![]
                        }
                    } else {
                        vec![]
                    }
                } else {
                    vec![]
                };
                nyarl::dlog!(
                    "[IPC] on_hello target={} title={} msgs_count={}",
                    target,
                    title,
                    msgs.len()
                );
                (title, msgs)
            },
        ))
    };
    match ipc_result {
        Ok(ipc_server) => {
            log!("[IPC] 服务端已启动，端口: {}", ipc_server.port);
            gui_app.ipc_server = Some(ipc_server);
        }
        Err(e) => {
            log!("[IPC] 服务端启动失败: {}", e);
        }
    }

    log!("初始化完成，启动 TUI...");

    let is_first = gui_app.auth.is_first;

    // 直接启动 TUI，登录/引导由 TUI 负责
    log!("启动终端界面...");
    let _rt_guard = rt;

    // 启动 OS 锁屏监听（后台线程）
    {
        let on_lock = std::sync::Arc::new(move || {
            nyarl::auth::passphrase::screen_lock_wipe();
        });
        let on_unlock = std::sync::Arc::new(move || {
            nyarl::dlog!("[lock] OS unlock detected; application passphrase is still required");
        });
        nyarl::app::lock::start_lock_monitor(on_lock, on_unlock);
    }

    let mut tui_state = TuiState::new();

    if is_first {
        // First use: collect the mandatory application passphrase before the
        // in-memory identity seed can be committed.
        if let Err(e) = gui_app.prepare_first_use() {
            gui_app.auth.passphrase_error = e;
        }
        tui_state.onboarding.onboarding_step = 1;
        gui_app.auth.onboarding_step = 1;
    } else {
        let login_mode = gui_app
            .storage
            .as_ref()
            .ok_or("storage unavailable")
            .and_then(|storage| {
                nyarl::auth::passphrase::login_mode(storage).map_err(|_| "login policy unavailable")
            });
        match login_mode {
            Ok(nyarl::auth::passphrase::LoginMode::Passphrase) => {
                log!("[main] waiting for passphrase authentication");
                tui_state.login.show_login = true;
            }
            Ok(nyarl::auth::passphrase::LoginMode::UnsupportedLegacy) => {
                gui_app.auth.passphrase_error =
                    "Legacy identity profiles cannot be recovered or migrated".into();
                tui_state.login.show_login = true;
            }
            Ok(nyarl::auth::passphrase::LoginMode::Uninitialized) | Err(_) => {
                gui_app.auth.passphrase_error = "Login policy is unavailable".into();
                tui_state.login.show_login = true;
            }
        }
    }

    match run_tui(&mut gui_app, &mut tui_state) {
        Ok(()) => log!("终端正常退出"),
        Err(e) => log!("终端错误: {}", e),
    }
    _rt_guard.block_on(nyarl::network::tor::shutdown_tor_client());
}

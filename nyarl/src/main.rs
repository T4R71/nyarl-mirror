use nyarl::store::storage::AppStorage;
use nyarl::store::config::AppConfig;
use nyarl::app::App;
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
            nyarl::debug::debug_log(&format!("  at {}:{}:{}", loc.file(), loc.line(), loc.column()));
        }
    }));
    log!("=== nyarl started ===");
}

fn main() {
    init_log();

    let args: Vec<String> = std::env::args().collect();

    // 聊天窗口子进程模式
    if args.iter().any(|a| a == "--chat-window") {
            let get_arg = |name: &str| -> Option<String> {
                args.iter().position(|a| a == name)
                    .and_then(|i| args.get(i.checked_add(1).expect("i won't overflow")).cloned())
            };
            let ipc_port: u16 = get_arg("--ipc-port")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let auth_token = get_arg("--auth-token").unwrap_or_default();
            let target = get_arg("--target").unwrap_or_default();
            if ipc_port == 0 || auth_token.is_empty() || target.is_empty() {
                eprintln!("Usage: nyarl --chat-window --ipc-port PORT --auth-token TOKEN --target HEX");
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

    // 房间子进程模式（由中继管理进程 spawn）
    if args.iter().any(|a| a == "--room-process") {
        let get_arg = |name: &str| -> Option<String> {
            args.iter().position(|a| a == name)
                .and_then(|i| args.get(i.checked_add(1).expect("i won't overflow")).cloned())
        };
        let room_port: u16 = get_arg("--room-process")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let room_id_hex = args.iter()
            .skip_while(|a| *a != "--room-process")
            .nth(2)  // --room-process PORT ROOM_ID [CONFIG]
            .cloned()
            .unwrap_or_default();
        let config_json = args.iter()
            .skip_while(|a| *a != "--room-process")
            .nth(3)
            .cloned()
            .unwrap_or_default();

        if room_port == 0 || room_id_hex.is_empty() {
            eprintln!("Usage: nyarl --room-process PORT ROOM_ID [CONFIG]");
            std::process::exit(1);
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            nyarl::network::relay::room::run_room_process(room_port, &room_id_hex, &config_json).await
        });
        return;
    }

    let config = AppConfig::load();
    let port = config.port;

    // CLI 调试模式
    if args.iter().any(|a| a == "cli") {
        if let Err(e) = nyarl::cli::run(port) {
            eprintln!("CLI error: {e}");
            std::process::exit(1);
        }
        return;
    }

    // 中继服务器模式（通过配置文件模式触发）
    if config.mode == "relay-server" {
        log!("启动中继服务端，端口 {}", port);
        let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(_e) => { log!("致命错误: 无法创建 Tokio 运行时"); std::process::exit(1); }
        };
        rt.block_on(async {
            if let Err(_e) = nyarl::network::relay::run_manager(port).await {
                log!("[Relay] 错误");
            }
        });
        return;
    }

    log!("创建 Tokio 运行时...");
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(_e) => { log!("致命错误: 无法创建 Tokio 运行时"); std::process::exit(1); }
    };
    log!("Tokio 运行时已就绪");

    log!("进入异步初始化...");
    let gui_app = rt.block_on(async {
        log!("[init] 加载配置...");

        // 始终后台启动 Tor（不阻塞，失败不报错）
        {
            let bridge = if config.tor_bridge.is_empty() { None } else { Some(config.tor_bridge.as_str()) };
            let bridge_owned = bridge.map(std::borrow::ToOwned::to_owned);
            tokio::spawn(async move {
                match nyarl::network::tor::init_tor_client(bridge_owned.as_deref()).await {
                    Ok(()) => log!("[Tor] 就绪"),
                    Err(e) => {
                        log!("[Tor] 不可用: {} — 匿名开关将灰化", e);
                        nyarl::store::config::TOR_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            });
        }

        let data_dir = format!("./nyarl-data-{port}");
        log!("[init] 数据目录: {}", data_dir);
        let storage = match AppStorage::open(&data_dir) {
            Ok(s) => s,
            Err(_e) => { log!("[init] 无法打开存储"); std::process::exit(1); }
        };
        log!("[init] 存储已打开");
        let storage_arc = std::sync::Arc::new(storage);
        let ipc_storage = storage_arc.clone();
        nyarl::store::config::init_db(storage_arc.clone());

        let (_dummy_tx, _dummy_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt_handle = tokio::runtime::Handle::current();
        let app = App::new_minimal(port, storage_arc, std::path::PathBuf::from(&data_dir), _dummy_tx, rt_handle);
        log!("[init] 状态已创建");
        (app, ipc_storage)
    });

    let (mut gui_app, ipc_storage) = gui_app;

    // 启动 IPC 服务端（聊天子进程通信）
    let ipc_result = {
        let room_names: Vec<(String, String)> = gui_app.room.rooms.iter()
            .map(|(rid, name)| (hex::encode(rid), name.clone()))
            .collect();
        rt.block_on(nyarl::ipc::server::IpcServer::start_with_handler(
            move |target: &str| -> (String, Vec<nyarl::app::Message>) {
                let title = room_names.iter()
                    .find(|(rid_hex, _)| rid_hex == target).map_or_else(|| {
                        let short = if target.len() > 12 { &target[..12] } else { target };
                        format!("Nyarl - {short}")
                    }, |(_, name)| format!("Nyarl - {name}"));
                let msgs = if target.len() == 64 {
                    if let Ok(bytes) = hex::decode(target) {
                        if bytes.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes);
                            nyarl::store::history::load_room_messages(&ipc_storage, &arr).unwrap_or_default()
                        } else { vec![] }
                    } else { vec![] }
                } else { vec![] };
                nyarl::dlog!("[IPC] on_hello target={} title={} msgs_count={}", target, title, msgs.len());
                (title, msgs)
            }
        ))
    };
    match ipc_result {
        Ok(ipc_server) => {
            log!("[IPC] 服务端已启动，端口: {}, token: {}", ipc_server.port, ipc_server.auth_token);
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
            if let Some(storage) = nyarl::store::config::get_db() {
                if let Err(e) = nyarl::auth::passphrase::screen_unlock_restore(storage.as_ref()) {
                    nyarl::dlog!("[lock] restore failed: {e:?}");
                }
            }
        });
        nyarl::app::lock::start_lock_monitor(on_lock, on_unlock);
    }

    let mut tui_state = TuiState::new();

    // 启动 TUI 前自动执行 TPM 解封
    if cfg!(debug_assertions) {
        log!("[debug] 自动 TPM 解封...");
        gui_app.setup_auto_tpm();
        // 等待 setup 完成
        for _ in 0..100 {
            gui_app.poll_setup_result();
            if gui_app.net.identity_loaded { break; }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        log!("[debug] 初始化完成, identity_loaded={}, is_first={}", gui_app.net.identity_loaded, is_first);
    } else if is_first {
        // 首次使用：显示助记词引导
        gui_app.setup_auto_tpm();
        tui_state.onboarding.onboarding_step = 1;
        gui_app.auth.onboarding_step = 1;
    } else {
        // 非首次：TPM 自动解封
        gui_app.setup_auto_tpm();
        // 轮询等待 setup 完成
        for _ in 0..100 {
            gui_app.poll_setup_result();
            if gui_app.net.identity_loaded { break; }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if gui_app.net.identity_loaded {
            log!("[main] TPM 自动解封成功");
            tui_state.login.show_login = false;
            // 检查是否设置了 PIN
            if let Some(ref storage) = gui_app.storage {
                if nyarl::auth::passphrase::has_pin(storage) {
                    // 检查永久锁定
                    if nyarl::auth::passphrase::is_pin_permanently_locked(storage) {
                        gui_app.auth.pin_locked_permanent = true;
                        tui_state.login.show_login = true;
                        log!("[main] PIN 永久锁定，需要恢复");
                    } else {
                        // 检查临时锁定
                        match nyarl::auth::passphrase::check_lockout(storage, "pin") {
                            Ok(0) => {
                                tui_state.dialogs.show_pin = true;
                            }
                            Ok(secs) => {
                                let mins = secs / 60;
                                let s = secs % 60;
                                gui_app.auth.passphrase_error = format!("PIN locked {mins}m{s}s");
                                tui_state.dialogs.show_pin = true;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        } else {
            log!("[main] TPM 解封失败，需要恢复");
            tui_state.login.show_login = true;
        }
    }

    match run_tui(&mut gui_app, &mut tui_state) {
        Ok(()) => log!("终端正常退出"),
        Err(e) => log!("终端错误: {}", e),
    }
}
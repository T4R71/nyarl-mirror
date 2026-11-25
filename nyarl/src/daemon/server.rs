//! daemon 端：持有 `App`/`TuiState`，对外提供本地 IPC。

use crate::app::App;
use crate::ipc::mirror;
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::ipc::token::{self, DaemonState};
use crate::store::config::AppConfig;
use crate::store::storage::AppStorage;
use crate::ui::term::state::TuiState;
use crate::ui::term::{self as term_ui, KeyOutcome};
use rand::RngCore as _;
use std::collections::HashMap;
use std::path::PathBuf;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// daemon 事件循环的入向消息
enum LoopMsg {
    Joined(u64, tokio::sync::mpsc::UnboundedSender<String>),
    Client(u64, ClientMsg),
    Left(u64),
}

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// 停止请求位：IPC 的 `shutdown` 帧与进程信号（SIGTERM / 控制台关闭）都只置这一位，
/// 事件循环下一轮看到就收尾。这样信号处理只需一次原子写，不必在信号上下文里做别的。
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

/// 先到的那个停止请求说了算，只用于日志。
static SHUTDOWN_REASON: Mutex<Option<&'static str>> = Mutex::new(None);

/// 事件循环为什么退出。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopExit {
    /// 入向通道全断了
    ClientsGone,
    /// 收到停止请求：IPC `shutdown` / SIGTERM / 控制台关闭
    Shutdown,
}

/// 请求 daemon 优雅停止（幂等：重复请求只记第一次的原因）。
pub fn request_shutdown(reason: &'static str) {
    if !SHUTDOWN_REQUESTED.swap(true, Ordering::SeqCst) {
        *SHUTDOWN_REASON.lock() = Some(reason);
        crate::dlog!("[daemon] 收到停止请求: {reason}");
    }
}

fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

fn shutdown_reason() -> &'static str {
    SHUTDOWN_REASON.lock().unwrap_or("未记录")
}

/// 一条入向消息处理完后的动作：是否要强制推一次快照、是否要停下来。
#[derive(Debug, Clone, Copy, Default)]
struct Step {
    broadcast: bool,
    stop: bool,
}

impl Step {
    const fn keep(broadcast: bool) -> Self {
        Self {
            broadcast,
            stop: false,
        }
    }
}

/// 启动 daemon 并进入事件循环（阻塞）
///
/// # Errors
///
/// 当存储打不开、端口绑定失败或另一个 daemon 已在运行时返回错误。
pub fn run() -> Result<(), String> {
    let mut config = AppConfig::load();
    if let Some(port) = std::env::var("NYARL_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
    {
        config.port = port;
    }
    let port = config.port;
    // 数据根由 nyarl-daemon 启动时从 --data-root / NYARL_DATA_ROOT 装好，这里只读。
    let data_root = crate::brand::data_root();
    let report = crate::brand::migrate_legacy_layout(&data_root, port)?;
    if report.migrated > 0 {
        crate::dlog!("[daemon] 数据布局迁移完成：{} 项", report.migrated);
    }
    let data_path = crate::brand::data_dir_for_port(port);
    let data_dir = data_path.to_string_lossy().into_owned();
    crate::dlog!(
        "[daemon] 数据根 {}，数据目录 {}",
        data_root.display(),
        data_path.display()
    );

    // 设备锚：硬件锚不可用时改用数据根下的软件锚，并如实上报安全等级下降。
    // NYARL_DEVICE_ANCHOR=hardware 时不允许降级，这里会直接失败。
    let anchor_status = crate::auth::anchor::init(&data_root)
        .map_err(|error| format!("设备锚初始化失败: {error}"))?;
    crate::dlog!(
        "[daemon] 设备锚 {}（{}）",
        anchor_status.code(),
        anchor_status.detail
    );
    if let Some(notice) = anchor_status.degraded_notice() {
        eprintln!("{}: {notice}", crate::brand::DISPLAY_NAME);
        crate::dlog!("[daemon] {notice}");
    }

    if let Some(state) = token::read_state(&data_path) {
        if crate::daemon::client::DaemonClient::probe(&state) {
            return Err(format!(
                "另一个 {} 守护进程已在运行（端口 {}）；先结束它再启动",
                crate::brand::DISPLAY_NAME,
                state.port
            ));
        }
    }

    let mut token_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut token_bytes);
    let auth_token = hex::encode(token_bytes);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("create tokio runtime: {e}"))?;

    let mut app = rt.block_on(init_app(port, &data_dir))?;

    let mut tui = TuiState::new();
    init_ui_state(&mut app, &mut tui);
    // 选择结果进状态：前端仪表盘与设置面板都从这里读。
    app.cfg.cfg_device_anchor = anchor_status.code().to_owned();

    let listener = rt
        .block_on(TcpListener::bind("127.0.0.1:0"))
        .map_err(|e| format!("IPC bind: {e}"))?;
    let bound_port = listener
        .local_addr()
        .map_err(|e| format!("IPC addr: {e}"))?
        .port();
    let state = DaemonState {
        port: bound_port,
        token: auth_token.clone(),
        pid: std::process::id(),
    };
    token::write_state(&data_path, &state)?;
    crate::dlog!("[daemon] IPC 就绪 127.0.0.1:{bound_port}");

    let (loop_tx, loop_rx) = std::sync::mpsc::channel::<LoopMsg>();
    {
        let accept_tx = loop_tx.clone();
        rt.spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, addr)) => {
                        let tx = accept_tx.clone();
                        let token = auth_token.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(stream, &token, tx).await {
                                crate::dlog!("[daemon] 连接 {addr} 结束: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        crate::dlog!("[daemon] accept 失败: {e}");
                        break;
                    }
                }
            }
        });
    }

    install_stop_handlers(&rt)?;

    let result = event_loop(&mut app, &mut tui, &loop_rx);
    if matches!(result, Ok(LoopExit::Shutdown)) {
        crate::dlog!(
            "[daemon] 停止请求（{}）：flush 容器、关网络、退出",
            shutdown_reason()
        );
    }
    finish(&mut app, &data_path);
    rt.block_on(crate::network::tor::shutdown_tor_client());
    result.map(|_exit| ())
}

/// 停止时序里落盘那一步：flush 容器（含 fsync 与压缩）、删掉状态文件。
///
/// 容器 `close()` 之后同一进程内再写会报 "container is closed"——这是有意的：
/// 停止之后不该再有写入悄悄落盘。
fn finish(app: &App, data_path: &std::path::Path) {
    match app.storage.as_ref() {
        Some(storage) => {
            storage.db.close();
            crate::dlog!("[daemon] 容器已 flush 并关闭");
        }
        None => crate::dlog!("[daemon] 无存储句柄，跳过 flush"),
    }
    token::remove_state(data_path);
}

/// 装停止信号：Unix 收 SIGTERM/SIGINT，Windows 收控制台关闭/CTRL_C/CTRL_BREAK。
///
/// 处理函数只置停止位，实际收尾都在事件循环所在的线程里做。
fn install_stop_handlers(rt: &tokio::runtime::Runtime) -> Result<(), String> {
    let _ = &rt;
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate =
            signal(SignalKind::terminate()).map_err(|e| format!("注册 SIGTERM 失败: {e}"))?;
        let mut interrupt =
            signal(SignalKind::interrupt()).map_err(|e| format!("注册 SIGINT 失败: {e}"))?;
        rt.spawn(async move {
            tokio::select! {
                _ = terminate.recv() => request_shutdown("SIGTERM"),
                _ = interrupt.recv() => request_shutdown("SIGINT"),
            }
        });
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{
            SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
            CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        };

        /// 控制台事件回来时只置停止位。
        unsafe extern "system" fn handler(event: u32) -> i32 {
            let reason = match event {
                CTRL_C_EVENT => "CTRL_C",
                CTRL_BREAK_EVENT => "CTRL_BREAK",
                CTRL_CLOSE_EVENT => "控制台关闭",
                CTRL_LOGOFF_EVENT => "会话注销",
                CTRL_SHUTDOWN_EVENT => "系统关机",
                _ => "控制台事件",
            };
            request_shutdown(reason);
            1
        }

        // 没有控制台（后台拉起）时注册会失败：那不是错误，停止入口仍有 IPC shutdown。
        let registered = unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
        if registered == 0 {
            crate::dlog!("[daemon] 控制台关闭事件未注册（无控制台），停止入口为 IPC shutdown");
        }
    }
    Ok(())
}

/// 建 App：存储、Tor 后台上线、配置库（顺序与旧 `main.rs` 一致）
async fn init_app(port: u16, data_dir: &str) -> Result<App, String> {
    let config = AppConfig::load();
    let tor_data_dir = std::path::Path::new(data_dir).join("tor");
    {
        let bridge = if config.tor_bridge.is_empty() {
            None
        } else {
            Some(config.tor_bridge.clone())
        };
        tokio::spawn(async move {
            match crate::network::tor::init_tor_client(bridge.as_deref(), &tor_data_dir).await {
                Ok(()) => crate::dlog!("[Tor] 就绪"),
                Err(e) => {
                    crate::dlog!("[Tor] 不可用: {e} — 匿名开关将灰化");
                    crate::store::config::TOR_FAILED.store(true, Ordering::Relaxed);
                }
            }
        });
    }

    let storage = AppStorage::open(data_dir).map_err(|_| "无法打开存储".to_owned())?;
    let storage_arc = Arc::new(storage);
    crate::store::config::init_db(storage_arc.clone());

    let (dummy_tx, _dummy_rx) = tokio::sync::mpsc::unbounded_channel();
    let rt_handle = tokio::runtime::Handle::current();
    let app = App::new_minimal(
        port,
        storage_arc,
        PathBuf::from(data_dir),
        dummy_tx,
        rt_handle,
    );
    Ok(app)
}

/// 初始界面状态：首用时进入引导，其余按登录策略进入登录页（与旧 `main.rs` 一致）
fn init_ui_state(app: &mut App, tui: &mut TuiState) {
    let is_first = app.auth.is_first;
    if is_first {
        if let Err(e) = app.prepare_first_use() {
            app.auth.passphrase_error = e;
        }
        tui.onboarding.onboarding_step = 1;
        app.auth.onboarding_step = 1;
    } else {
        let login_mode = app
            .storage
            .as_ref()
            .ok_or("storage unavailable")
            .and_then(|storage| {
                crate::auth::passphrase::login_mode(storage).map_err(|_| "login policy unavailable")
            });
        match login_mode {
            Ok(crate::auth::passphrase::LoginMode::Passphrase) => {
                tui.login.show_login = true;
            }
            Ok(crate::auth::passphrase::LoginMode::UnsupportedLegacy) => {
                app.auth.passphrase_error =
                    "Legacy identity profiles cannot be recovered or migrated".into();
                tui.login.show_login = true;
            }
            Ok(crate::auth::passphrase::LoginMode::Uninitialized) | Err(_) => {
                app.auth.passphrase_error = "Login policy is unavailable".into();
                tui.login.show_login = true;
            }
        }
    }
}

async fn handle_connection(
    stream: TcpStream,
    expected_token: &str,
    loop_tx: Sender<LoopMsg>,
) -> Result<(), String> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    let read = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .map_err(|_| "hello timeout".to_owned())?
        .map_err(|e| format!("read hello: {e}"))?;
    if read == 0 {
        return Err("客户端未发送 hello".into());
    }
    let hello: ClientMsg =
        serde_json::from_str(line.trim_end()).map_err(|e| format!("parse hello: {e}"))?;
    let ClientMsg::Hello { token: received } = hello else {
        return Err("首帧必须是 hello".into());
    };
    if !bool::from(received.as_bytes().ct_eq(expected_token.as_bytes())) {
        let frame = serde_json::to_vec(&DaemonMsg::Error {
            message: "auth failed".to_owned(),
        })
        .unwrap_or_default();
        _ = write_half.write_all(&frame).await;
        _ = write_half.write_all(b"\n").await;
        return Err("auth failed".into());
    }

    let ready = serde_json::to_vec(&DaemonMsg::Ready).unwrap_or_default();
    write_half
        .write_all(&ready)
        .await
        .map_err(|e| format!("write ready: {e}"))?;
    write_half
        .write_all(b"\n")
        .await
        .map_err(|e| format!("write ready: {e}"))?;

    let client_id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    if loop_tx.send(LoopMsg::Joined(client_id, out_tx)).is_err() {
        return Err("daemon loop gone".into());
    }

    loop {
        line.clear();
        tokio::select! {
            read = reader.read_line(&mut line) => {
                let n = read.map_err(|e| format!("read frame: {e}"))?;
                if n == 0 {
                    break;
                }
                if line.len() > crate::ipc::proto::MAX_FRAME_BYTES {
                    return Err("frame too large".into());
                }
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<ClientMsg>(trimmed) {
                    Ok(msg) => {
                        if loop_tx.send(LoopMsg::Client(client_id, msg)).is_err() {
                            break;
                        }
                    }
                    Err(e) => crate::dlog!("[daemon] 帧解析失败: {e}"),
                }
            }
            out = out_rx.recv() => {
                let Some(payload) = out else { break };
                write_half
                    .write_all(payload.as_bytes())
                    .await
                    .map_err(|e| format!("write frame: {e}"))?;
                write_half
                    .write_all(b"\n")
                    .await
                    .map_err(|e| format!("write frame: {e}"))?;
            }
        }
    }

    _ = loop_tx.send(LoopMsg::Left(client_id));
    Ok(())
}

fn event_loop(
    app: &mut App,
    tui: &mut TuiState,
    loop_rx: &std::sync::mpsc::Receiver<LoopMsg>,
) -> Result<LoopExit, String> {
    let mut clients: HashMap<u64, tokio::sync::mpsc::UnboundedSender<String>> = HashMap::new();
    let mut last_snapshot = String::new();
    let mut force_broadcast = true;

    loop {
        // 1. 前端的输入事件
        let first = loop_rx.recv_timeout(Duration::from_millis(16));
        let mut stop = false;
        match first {
            Ok(msg) => {
                let step = handle_loop_msg(app, tui, msg, &mut clients);
                force_broadcast |= step.broadcast;
                stop |= step.stop;
                while let Ok(more) = loop_rx.try_recv() {
                    let step = handle_loop_msg(app, tui, more, &mut clients);
                    force_broadcast |= step.broadcast;
                    stop |= step.stop;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(LoopExit::ClientsGone),
        }

        // 2. 停止请求（IPC shutdown / SIGTERM / 控制台关闭）：不再推进状态机，
        //    直接交给调用方 flush 落盘。
        if stop || shutdown_requested() {
            return Ok(LoopExit::Shutdown);
        }

        // 3. 状态机推进（与本地模式 run_tui 的轮次工作一致）
        app.poll_setup_result();
        if crate::store::config::TOR_FAILED.load(Ordering::Relaxed)
            && !tui.dialogs.show_tor_fallback_popup
        {
            tui.dialogs.show_tor_fallback_popup = true;
        }
        term_ui::sync_file_list(app, tui);
        if let Some(rx) = app.net.event_rx.as_mut() {
            let events: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
            for event in events {
                crate::app::handle_net_event(app, event);
            }
        }

        // 4. 推快照
        if clients.is_empty() {
            last_snapshot.clear();
            continue;
        }
        let snapshot = mirror::capture(app, tui);
        let payload = serde_json::to_string(&DaemonMsg::Snapshot(Box::new(snapshot)))
            .map_err(|e| format!("encode snapshot: {e}"))?;
        if force_broadcast || payload != last_snapshot {
            clients.retain(|_, out| out.send(payload.clone()).is_ok());
            last_snapshot.clone_from(&payload);
            force_broadcast = false;
        }
    }
}

/// 处理一条入向消息，返回要做的动作（是否强制推快照、是否停机）。
fn handle_loop_msg(
    app: &mut App,
    tui: &mut TuiState,
    msg: LoopMsg,
    clients: &mut HashMap<u64, tokio::sync::mpsc::UnboundedSender<String>>,
) -> Step {
    match msg {
        LoopMsg::Joined(id, out) => {
            crate::dlog!("[daemon] 前端已连接 id={id}");
            clients.insert(id, out);
            Step::keep(true)
        }
        LoopMsg::Left(id) => {
            crate::dlog!("[daemon] 前端断开 id={id}");
            clients.remove(&id);
            Step::keep(false)
        }
        LoopMsg::Client(id, msg) => match msg {
            ClientMsg::Hello { .. } => Step::keep(false),
            ClientMsg::Bye => {
                clients.remove(&id);
                Step::keep(false)
            }
            // 停止命令：到这里已经过 hello 的 token 校验（未认证连接在握手阶段就被断开）。
            ClientMsg::Shutdown => {
                crate::dlog!("[daemon] 前端 id={id} 请求停止");
                request_shutdown("IPC shutdown");
                Step {
                    broadcast: false,
                    stop: true,
                }
            }
            ClientMsg::Key { .. } => {
                let Some(key) = msg.key_event() else {
                    return Step::keep(false);
                };
                if term_ui::dispatch_terminal_key(app, tui, key) == KeyOutcome::Exit {
                    send_exit(clients, id, "已退出");
                }
                Step::keep(true)
            }
            ClientMsg::Mouse { .. } => Step::keep(false),
            ClientMsg::Paste { text } => {
                term_ui::handle_terminal_paste(app, tui, &text);
                Step::keep(true)
            }
            ClientMsg::Clipboard { result } => {
                if let Some(text) = app.ui.pending_clipboard.take() {
                    match result {
                        Some(true) => app.add_msg(
                            crate::app::MsgDir::System,
                            "",
                            &crate::ui::l10n::tr_fmt1("msg_copied", &text),
                        ),
                        Some(false) => app.add_msg(
                            crate::app::MsgDir::System,
                            "",
                            crate::ui::l10n::tr("msg_copy_failed"),
                        ),
                        None => {}
                    }
                }
                Step::keep(true)
            }
        },
    }
}

fn send_exit(
    clients: &HashMap<u64, tokio::sync::mpsc::UnboundedSender<String>>,
    id: u64,
    message: &str,
) {
    if let Some(out) = clients.get(&id) {
        let frame = serde_json::to_string(&DaemonMsg::Exit {
            message: message.to_owned(),
        })
        .unwrap_or_default();
        _ = out.send(frame);
    }
}

/// 复位停止位与停止原因（进程级静态量）。
///
/// 两处用处：同一进程内第二次启动 daemon（C ABI 的 `nl_start` 重启路径）之前，
/// 以及单测之间——都不能继承上一次的停止请求。
pub fn reset_shutdown_state() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    *SHUTDOWN_REASON.lock() = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::passphrase::{self, LoginMode};
    use crate::store::storage::AppStorage;

    /// 停止全序列：IPC `shutdown` → 事件循环以 Shutdown 退出 → finish() flush 容器 →
    /// 状态文件删除，重开容器后数据仍在。
    #[test]
    fn shutdown_command_exits_event_loop_and_flushes_container() {
        reset_shutdown_state();
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().to_path_buf();

        let storage = Arc::new(AppStorage::open(&data_dir.to_string_lossy()).unwrap());
        passphrase::set_login_passphrase(&storage, "CorrectHorse9", &[0x77u8; 32])
            .expect("写入口令档案");
        assert_eq!(
            passphrase::login_mode(&storage).unwrap(),
            LoginMode::Passphrase,
            "档案应已落地"
        );
        let state = token::DaemonState {
            port: 1,
            token: "ab".repeat(32),
            pid: std::process::id(),
        };
        token::write_state(&data_dir, &state).unwrap();
        assert!(token::read_state(&data_dir).is_some(), "状态文件应已写入");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (cmd_tx, _cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::new_minimal(0, storage.clone(), data_dir.clone(), cmd_tx, rt.handle().clone());
        let mut tui = TuiState::new();

        let (loop_tx, loop_rx) = std::sync::mpsc::channel();
        loop_tx
            .send(LoopMsg::Client(1, ClientMsg::Shutdown))
            .unwrap();
        drop(loop_tx);

        assert_eq!(
            event_loop(&mut app, &mut tui, &loop_rx).unwrap(),
            LoopExit::Shutdown,
            "shutdown 帧必须让事件循环以 Shutdown 退出"
        );
        assert!(shutdown_requested(), "停止位应已置上");
        assert_eq!(shutdown_reason(), "IPC shutdown", "停止原因应记下来源");

        // run() 在事件循环之后做的就是这两步：落盘 + 删状态文件。
        finish(&app, &data_dir);
        assert!(
            storage.db.write_tx().is_err(),
            "停止之后容器应已关闭，不再接受写入"
        );
        assert!(
            token::read_state(&data_dir).is_none(),
            "daemon 退出后状态文件必须删掉，否则前端会连一个死端口"
        );

        drop(app);
        drop(storage);
        let reopened = AppStorage::open(&data_dir.to_string_lossy()).unwrap();
        assert_eq!(
            passphrase::login_mode(&reopened).unwrap(),
            LoginMode::Passphrase,
            "停止流程之后的容器必须还能打开：flush 真的落盘了"
        );

        reset_shutdown_state();
    }
}

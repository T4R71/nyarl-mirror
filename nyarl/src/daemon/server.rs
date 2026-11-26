//! daemon 端：持有 `App`/`TuiState`，对外提供本地 IPC。

use crate::app::App;
use crate::ipc::mirror;
use crate::ipc::proto::{ClientMsg, DaemonMsg};
use crate::ipc::semantic::{self, MessageCursor, SemanticCmd, SemanticEvt, SemanticState};
use crate::network::node::NetEvent;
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

/// 口令命令（`Setup` / `Unlock`）的异步收口。
///
/// 这两条命令都会把身份与网络初始化交给后台线程，真正的结果要等
/// [`App::poll_setup_result`] 收回来才能回，所以先记「结果回到哪个 id」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingAuth {
    client: u64,
    cmd: u64,
    kind: AuthCmd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthCmd {
    Setup,
    Unlock,
}

/// daemon 事件循环的入向消息
enum LoopMsg {
    Joined(u64, ClientKind, tokio::sync::mpsc::UnboundedSender<String>),
    Client(u64, ClientMsg),
    /// 语义通道的命令：`(客户端, 前端自增 id, 命令)`（契约 §三.3）
    Semantic(u64, u64, SemanticCmd),
    Left(u64),
}

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// 一条连接走哪条通道（由首帧 `Hello.kind` 决定，契约 §2.2）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientKind {
    /// 镜像：收整份渲染快照（旧 TUI / FFI 走这条）
    Mirror,
    /// 语义：收 `Evt`，不收快照
    Semantic,
}

impl ClientKind {
    /// 缺省是镜像，未知值也按镜像处理并记日志（旧前端不认 `kind`，不能因此连不上）
    fn from_hello(kind: Option<&str>) -> Self {
        match kind {
            None => Self::Mirror,
            Some("semantic") => Self::Semantic,
            Some(other) => {
                crate::dlog!("[daemon] 未知的 Hello.kind={other:?}，按镜像处理");
                Self::Mirror
            }
        }
    }

    const fn wants_snapshot(self) -> bool {
        matches!(self, Self::Mirror)
    }

    const fn wants_evt(self) -> bool {
        matches!(self, Self::Semantic)
    }
}

/// 一个已登记的前端连接：走哪条通道 + 出向队列
struct Client {
    kind: ClientKind,
    out: tokio::sync::mpsc::UnboundedSender<String>,
}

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
        eprintln!("{notice}");
        crate::dlog!("[daemon] {notice}");
    }

    if let Some(state) = token::read_state(&data_path) {
        if crate::daemon::client::DaemonClient::probe(&state) {
            return Err(format!(
                "另一个守护进程已在运行（端口 {}）；先结束它再启动",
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
    let ClientMsg::Hello {
        token: received,
        kind,
    } = hello
    else {
        return Err("首帧必须是 hello".into());
    };
    let client_kind = ClientKind::from_hello(kind.as_deref());
    if !bool::from(received.as_bytes().ct_eq(expected_token.as_bytes())) {
        let frame = serde_json::to_vec(&DaemonMsg::Error {
            message: "auth failed".to_owned(),
        })
        .unwrap_or_default();
        _ = write_half.write_all(&frame).await;
        _ = write_half.write_all(b"\n").await;
        return Err("auth failed".into());
    }

    // 镜像客户端：先回握手 Ready（旧前端一帧不改也能跑）
    // 语义客户端：不发这条空 Ready，它的第一帧是下面的 Evt(Ready{state})
    if client_kind.wants_snapshot() {
        let ready = serde_json::to_vec(&DaemonMsg::Ready).unwrap_or_default();
        write_half
            .write_all(&ready)
            .await
            .map_err(|e| format!("write ready: {e}"))?;
        write_half
            .write_all(b"\n")
            .await
            .map_err(|e| format!("write ready: {e}"))?;
    }

    let client_id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    if loop_tx
        .send(LoopMsg::Joined(client_id, client_kind, out_tx))
        .is_err()
    {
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
                    // 语义命令直接转成事件循环的入向消息（契约 §三.3）
                    Ok(ClientMsg::Cmd { id, cmd }) => {
                        if loop_tx.send(LoopMsg::Semantic(client_id, id, cmd)).is_err() {
                            break;
                        }
                    }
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
    let mut clients: HashMap<u64, Client> = HashMap::new();
    let mut last_snapshot = String::new();
    let mut force_broadcast = true;
    // 上一次推给语义客户端的整份状态：变化才推（契约 §2.6）
    let mut last_evt_state: Option<SemanticState> = None;
    // 等邀请码的客户端：客户端 id → 房间 hex。`GenerateInvite` 只发请求，
    // 码要等中继签完回来（见 3a 里的 `RoomInviteGenerated` 分支），所以先记在这里。
    let mut invite_wait: HashMap<u64, String> = HashMap::new();
    // 在跑的口令命令：后台初始化回来之后才知道这次的 id 该回什么（见 finish_auth_cmd）
    let mut pending_auth: Option<PendingAuth> = None;

    loop {
        // 1. 前端的输入事件
        let first = loop_rx.recv_timeout(Duration::from_millis(16));
        let mut stop = false;
        match first {
            Ok(msg) => {
                let step = handle_loop_msg(
                    app,
                    tui,
                    msg,
                    &mut clients,
                    &mut last_evt_state,
                    &mut invite_wait,
                    &mut pending_auth,
                );
                force_broadcast |= step.broadcast;
                stop |= step.stop;
                while let Ok(more) = loop_rx.try_recv() {
                    let step = handle_loop_msg(
                        app,
                        tui,
                        more,
                        &mut clients,
                        &mut last_evt_state,
                        &mut invite_wait,
                        &mut pending_auth,
                    );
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
        //    口令命令的异步结果也在这里收口：setup_pending 由真变假 = 后台初始化回来了。
        let setup_was_running = app.setup_pending;
        app.poll_setup_result();
        if setup_was_running && !app.setup_pending {
            if let Some(pending) = pending_auth.take() {
                finish_auth_cmd(app, &mut clients, &mut last_evt_state, pending);
            }
        }
        if crate::store::config::TOR_FAILED.load(Ordering::Relaxed)
            && !tui.dialogs.show_tor_fallback_popup
        {
            tui.dialogs.show_tor_fallback_popup = true;
        }
        term_ui::sync_file_list(app, tui);

        // 3a. 网络事件 → App，并把新增的消息报给语义客户端。
        //     消息要到 handle_net_event 里才被解密成可读的一条，所以按「消息表新增
        //     了什么」取：1v1 消息、系统提示、房间密文共用这条出口。
        if let Some(rx) = app.net.event_rx.as_mut() {
            let events: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
            let mut cursor = MessageCursor::new(app);
            let mut errors: Vec<String> = Vec::new();
            for event in events {
                // 网络错误要带稳定短串（契约 §2.6）：底层失败归 `io`
                if let NetEvent::Error(message) = &event {
                    errors.push(message.clone());
                    broadcast_evt(
                        &mut clients,
                        &SemanticEvt::Error {
                            code: semantic::code::IO.to_owned(),
                            message: message.clone(),
                        },
                    );
                }
                // 邀请码要等 `handle_net_event` 里签完才成形（`issue_bound_room_invite`），
                // 所以先记下房间，处理完再看 `pending_clipboard` 里有没有新码。还要比一次
                // 处理前的值：没变就是没签成（失败原文已作为 `System` 事件广播出去）。
                let invited_room = match &event {
                    NetEvent::RoomInviteGenerated { room_id, .. } => Some(hex::encode(room_id)),
                    _ => None,
                };
                let code_before = app.ui.pending_clipboard.clone();
                crate::app::handle_net_event(app, event);
                let Some(room_hex) = invited_room else {
                    continue;
                };
                if app.ui.pending_clipboard == code_before {
                    continue;
                }
                let Some(code) = app.ui.pending_clipboard.clone() else {
                    continue;
                };
                for (client, evt) in invite_evts(&mut invite_wait, &room_hex, &code) {
                    push_evt(&mut clients, client, &evt);
                }
            }
            let now = semantic::now_ms();
            for evt in cursor.drain(app, now) {
                // 已经用 Error（带 code）报过的那条不再重复报成 System
                if let SemanticEvt::System { text } = &evt {
                    if errors.iter().any(|e| text.contains(e.as_str())) {
                        continue;
                    }
                }
                broadcast_evt(&mut clients, &evt);
            }
        }

        // 3b. 状态变化才推 State（与快照同一套「变了才发」思路）
        if clients.values().any(|c| c.kind.wants_evt()) {
            let state = SemanticState::from_app(app);
            let changed = match &last_evt_state {
                Some(prev) => !state.same(prev),
                None => true,
            };
            if changed {
                broadcast_evt(
                    &mut clients,
                    &SemanticEvt::State {
                        state: state.clone(),
                    },
                );
                last_evt_state = Some(state);
            }
        }

        // 4. 推快照：只给镜像客户端（契约 §3.3）
        if clients.is_empty() {
            last_snapshot.clear();
            continue;
        }
        if clients.values().any(|c| c.kind.wants_snapshot()) {
            let snapshot = mirror::capture(app, tui);
            let payload = serde_json::to_string(&DaemonMsg::Snapshot(Box::new(snapshot)))
                .map_err(|e| format!("encode snapshot: {e}"))?;
            if force_broadcast || payload != last_snapshot {
                clients.retain(|_, client| {
                    !client.kind.wants_snapshot() || client.out.send(payload.clone()).is_ok()
                });
                last_snapshot.clone_from(&payload);
            }
        } else {
            last_snapshot.clear();
        }
        force_broadcast = false;
    }
}

/// 处理一条入向消息，返回要做的动作（是否强制推快照、是否停机）。
fn handle_loop_msg(
    app: &mut App,
    tui: &mut TuiState,
    msg: LoopMsg,
    clients: &mut HashMap<u64, Client>,
    last_evt_state: &mut Option<SemanticState>,
    invite_wait: &mut HashMap<u64, String>,
    pending_auth: &mut Option<PendingAuth>,
) -> Step {
    match msg {
        LoopMsg::Joined(id, kind, out) => {
            crate::dlog!("[daemon] 前端已连接 id={id} kind={kind:?}");
            if kind.wants_evt() {
                // 语义客户端的第一帧必须是 Ready { state }（契约 §2.6）
                let state = SemanticState::from_app(app);
                if out
                    .send(encode_evt(&SemanticEvt::Ready {
                        state: state.clone(),
                    }))
                    .is_err()
                {
                    return Step::keep(false);
                }
                *last_evt_state = Some(state);
            }
            clients.insert(id, Client { kind, out });
            Step::keep(true)
        }
        LoopMsg::Semantic(id, cmd_id, cmd) => handle_semantic_cmd(
            app,
            tui,
            clients,
            last_evt_state,
            invite_wait,
            pending_auth,
            id,
            cmd_id,
            cmd,
        ),
        LoopMsg::Left(id) => {
            crate::dlog!("[daemon] 前端断开 id={id}");
            clients.remove(&id);
            invite_wait.remove(&id);
            Step::keep(false)
        }
        LoopMsg::Client(id, msg) => match msg {
            ClientMsg::Hello { .. } => Step::keep(false),
            // 语义命令在连接层就转成了 LoopMsg::Semantic（见 handle_connection）
            ClientMsg::Cmd { .. } => Step::keep(false),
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

/// 语义事件 → 一行 JSON 帧
fn encode_evt(evt: &SemanticEvt) -> String {
    serde_json::to_string(&DaemonMsg::Evt(Box::new(evt.clone()))).unwrap_or_default()
}

/// 只给指定客户端的语义事件（命令结果用）
fn push_evt(clients: &mut HashMap<u64, Client>, id: u64, evt: &SemanticEvt) {
    let frame = encode_evt(evt);
    if let Some(client) = clients.get(&id) {
        if client.kind.wants_evt() {
            _ = client.out.send(frame);
        }
    }
}

/// 广播给所有语义客户端；镜像客户端不受影响
fn broadcast_evt(clients: &mut HashMap<u64, Client>, evt: &SemanticEvt) {
    let frame = encode_evt(evt);
    clients.retain(|_, client| {
        !client.kind.wants_evt() || client.out.send(frame.clone()).is_ok()
    });
}

/// 语义命令失败：`code` 取契约 §2.6 的稳定短串
///
/// 契约只给了五个码：`not_connected` / `no_room` / `not_member` / `io` / `unsupported`。
/// 本文件的用法：
/// - `not_connected`：需要 1v1 会话
/// - `no_room`：房间参数解析不到（不存在 / 前缀歧义 / 未选中）
/// - `not_member`：需要房间成员状态（无房间密钥、peers 不在 MLS 树里）
/// - `unsupported`：daemon 侧没有该能力（建房无建房码、主动断开、默认房间不能退出、未知配置键）
/// - `io`：其余执行层失败（邀请码解析、配置落盘、消息未落地）
#[derive(Debug)]
struct SemanticFailure {
    code: &'static str,
    message: String,
}

impl SemanticFailure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// 执行一条语义命令。
///
/// `Done.ok` 的含义：daemon 受理并执行了这条命令。异步结果（连接、邀请码、踢人落盘）
/// 以随后的 `System` / `State` / `Invite` 事件为准；能当场判定落地的命令（`SendText`、
/// `CreateRoom`）额外校验。
fn handle_semantic_cmd(
    app: &mut App,
    tui: &mut TuiState,
    clients: &mut HashMap<u64, Client>,
    last_evt_state: &mut Option<SemanticState>,
    invite_wait: &mut HashMap<u64, String>,
    pending_auth: &mut Option<PendingAuth>,
    client_id: u64,
    cmd_id: u64,
    cmd: SemanticCmd,
) -> Step {
    if !clients
        .get(&client_id)
        .is_some_and(|c| c.kind.wants_evt())
    {
        crate::dlog!("[daemon] 镜像连接 id={client_id} 发来语义命令，已忽略");
        return Step::keep(false);
    }

    // Refresh：不改状态，直接回一条 State（契约 §2.5）
    if matches!(cmd, SemanticCmd::Refresh) {
        let state = SemanticState::from_app(app);
        push_evt(
            clients,
            client_id,
            &SemanticEvt::State {
                state: state.clone(),
            },
        );
        *last_evt_state = Some(state);
        push_evt(
            clients,
            client_id,
            &SemanticEvt::Done {
                id: cmd_id,
                ok: true,
                detail: "state".to_owned(),
            },
        );
        return Step::keep(false);
    }

    // 命令自己也会往消息表里写（`SendText` 的本地回显、房间信箱提示），而 3a 的
    // 网络事件水位在命令之后才建：这里先取一份水位，命令完把新增的报给发起命令的
    // 那个客户端；网络侧水位随后建立，因此同一条消息不会报两次。
    let mut cursor = MessageCursor::new(app);
    match run_semantic_cmd(app, tui, &cmd, client_id, cmd_id, invite_wait, pending_auth) {
        Ok(detail) => {
            for evt in echo_evts(&mut cursor, app) {
                push_evt(clients, client_id, &evt);
            }
            push_evt(
                clients,
                client_id,
                &SemanticEvt::Done {
                    id: cmd_id,
                    ok: true,
                    detail,
                },
            );
            // 命令可能改了房间/配置：让镜像客户端也拿到新快照
            Step::keep(true)
        }
        Err(failure) => {
            push_evt(
                clients,
                client_id,
                &SemanticEvt::Error {
                    code: failure.code.to_owned(),
                    message: failure.message.clone(),
                },
            );
            push_evt(
                clients,
                client_id,
                &SemanticEvt::Done {
                    id: cmd_id,
                    ok: false,
                    detail: failure.message,
                },
            );
            Step::keep(false)
        }
    }
}

/// 命令 → service 层函数的映射（契约 §2.5）
fn run_semantic_cmd(
    app: &mut App,
    tui: &mut TuiState,
    cmd: &SemanticCmd,
    client_id: u64,
    cmd_id: u64,
    invite_wait: &mut HashMap<u64, String>,
    pending_auth: &mut Option<PendingAuth>,
) -> Result<String, SemanticFailure> {
    match cmd {
        SemanticCmd::SendText { room, text } => send_text(app, tui, room.as_deref(), text),
        SemanticCmd::CreateRoom { name, create_code } => {
            create_room(app, name, create_code.as_deref())
        }
        SemanticCmd::JoinRoom { invite } => {
            let invite = invite.trim();
            if invite.is_empty() {
                return Err(SemanticFailure::new(
                    semantic::code::IO,
                    "邀请码为空",
                ));
            }
            match crate::format::parse_room_invite(invite) {
                Ok(crate::format::ParsedRoomCode::DevelopmentInvite(parsed)) => {
                    crate::service::room::join_room(app, parsed);
                    Ok("已发送入房请求".to_owned())
                }
                Ok(_) => Err(SemanticFailure::new(
                    semantic::code::UNSUPPORTED,
                    "这不是房间加入邀请码",
                )),
                Err(e) => Err(SemanticFailure::new(
                    semantic::code::IO,
                    format!("邀请码解析失败: {e}"),
                )),
            }
        }
        SemanticCmd::GenerateInvite { room } => {
            let (rid, idx) = resolve_room(app, room)?;
            app.room.selected_room = Some(idx);
            crate::service::room::generate_room_invite(app);
            let rid_hex = hex::encode(rid);
            // 完整邀请码由中继签完才回来（见 event_loop 的 `RoomInviteGenerated` 分支），
            // 这里只登记「谁在等哪个房间」。
            invite_wait.insert(client_id, rid_hex.clone());
            Ok(format!("已请求为房间 {rid_hex} 生成邀请码"))
        }
        SemanticCmd::Kick { room, peer } => kick(app, room, peer),
        SemanticCmd::Leave { room } => {
            let (rid, _) = resolve_room(app, room)?;
            if rid == crate::app::helpers::default_room_id() {
                return Err(SemanticFailure::new(
                    semantic::code::UNSUPPORTED,
                    "本地默认房间不能退出",
                ));
            }
            if !app.room.room_keys.contains_key(&rid) {
                return Err(SemanticFailure::new(
                    semantic::code::NOT_MEMBER,
                    "本地没有该房间的加密状态",
                ));
            }
            crate::service::membership::leave_room(app, &hex::encode(rid));
            Ok("已退群，房间密钥轮换已开始".to_owned())
        }
        SemanticCmd::Pin { room, pinned } => {
            let (rid, _) = resolve_room(app, room)?;
            crate::service::room::set_room_pinned(app, &hex::encode(rid), *pinned);
            Ok(if *pinned {
                format!("已固定房间 {}", hex::encode(rid))
            } else {
                format!("已取消固定房间 {}", hex::encode(rid))
            })
        }
        SemanticCmd::SetConfig { key, value } => set_config(app, key, value),
        SemanticCmd::Connect { target } => {
            if target.trim().is_empty() {
                return Err(SemanticFailure::new(
                    semantic::code::IO,
                    "连接目标为空",
                ));
            }
            crate::service::connect::handle_connect(app, target);
            Ok("已发起连接".to_owned())
        }
        // 底层目前没有主动断开能力（契约 §2.5）
        SemanticCmd::Disconnect => Err(SemanticFailure::new(
            semantic::code::UNSUPPORTED,
            "daemon 目前没有主动断开连接的能力",
        )),
        // 前端断开：关掉自己这条连接即可，daemon 不停（沿旧 Bye 语义）
        SemanticCmd::Quit => Ok("bye".to_owned()),
        SemanticCmd::Refresh => Ok("state".to_owned()),
        // 口令命令在未解锁时也要能跑：它们是唯一不经过 TUI 登录页的解锁入口
        SemanticCmd::Setup { passphrase } => {
            setup_profile(app, passphrase, client_id, cmd_id, pending_auth)
        }
        SemanticCmd::Unlock { passphrase } => {
            unlock_profile(app, passphrase, client_id, cmd_id, pending_auth)
        }
    }
}

/// 口令命令的异步结果：把最终结果回到发起命令的那个 id 上，并推一份新状态。
///
/// `Done.ok` 取 `poll_setup_result` 落下的那句 `passphrase_error`：成功路径会清空它，
/// 失败路径会写上原因（口令错、锁定、旧格式、网络初始化失败……）。
fn finish_auth_cmd(
    app: &App,
    clients: &mut HashMap<u64, Client>,
    last_evt_state: &mut Option<SemanticState>,
    pending: PendingAuth,
) {
    let ok = app.auth.passphrase_error.is_empty();
    let detail = if ok {
        "身份已就绪".to_owned()
    } else {
        app.auth.passphrase_error.clone()
    };
    let state = SemanticState::from_app(app);
    push_evt(
        clients,
        pending.client,
        &SemanticEvt::State {
            state: state.clone(),
        },
    );
    *last_evt_state = Some(state);
    push_evt(
        clients,
        pending.client,
        &SemanticEvt::Done {
            id: pending.cmd,
            ok,
            detail,
        },
    );
    crate::dlog!("[daemon] {:?} 完成：ok={}", pending.kind, ok);
}

/// 首次初始化：空档案上设口令并建身份。
///
/// 口令派生与容器初始化在 `finalize_setup` 里同步做完（几秒），身份与网络在后台建，
/// 结果由 `poll_setup_result` 收（见 [`finish_auth_cmd`]）。
fn setup_profile(
    app: &mut App,
    passphrase: &semantic::Passphrase,
    client: u64,
    cmd: u64,
    pending: &mut Option<PendingAuth>,
) -> Result<String, SemanticFailure> {
    let mode = match app.storage.as_ref() {
        Some(storage) => crate::auth::passphrase::login_mode(storage),
        None => {
            return Err(SemanticFailure::new(
                semantic::code::IO,
                "存储不可用（初始化正在进行）",
            ))
        }
    };
    match mode {
        Ok(crate::auth::passphrase::LoginMode::Uninitialized) => {}
        Ok(crate::auth::passphrase::LoginMode::Passphrase) => {
            return Err(SemanticFailure::new(
                semantic::code::ALREADY_INITIALIZED,
                "这个数据根已经设过口令了，用 Unlock 解锁",
            ))
        }
        Ok(crate::auth::passphrase::LoginMode::UnsupportedLegacy) => {
            return Err(SemanticFailure::new(
                semantic::code::UNSUPPORTED,
                "这是旧格式档案，不能在本机重建：换一个数据根，或销毁旧档案后重来",
            ))
        }
        Err(error) => {
            return Err(SemanticFailure::new(
                semantic::code::IO,
                format!("认证状态不可用: {error}"),
            ))
        }
    }
    // 规则与 daemon 侧 `set_login_passphrase` 同一套，先在本机判一次，错因才说得清
    if crate::auth::passphrase::validate_login_passphrase(passphrase.expose()).is_err() {
        return Err(SemanticFailure::new(
            semantic::code::WEAK_PASSPHRASE,
            "口令至少 10 位，且至少包含小写字母、大写字母、数字中的两类",
        ));
    }
    app.prepare_first_use().map_err(|error| {
        SemanticFailure::new(semantic::code::IO, format!("准备身份失败: {error}"))
    })?;
    app.finalize_setup(passphrase.expose()).map_err(|error| {
        SemanticFailure::new(semantic::code::IO, format!("创建口令失败: {error}"))
    })?;
    *pending = Some(PendingAuth {
        client,
        cmd,
        kind: AuthCmd::Setup,
    });
    Ok("正在创建身份".to_owned())
}

/// 用口令解锁已有档案（重启后的登录入口）。
///
/// 顺序：锁定检查 → 一次口令命中（同时取回身份种子并解锁容器）→ 清失败计数 →
/// 后台建身份与网络。错口令只记一次失败尝试，文案与「档案不存在」是同一条。
fn unlock_profile(
    app: &mut App,
    passphrase: &semantic::Passphrase,
    client: u64,
    cmd: u64,
    pending: &mut Option<PendingAuth>,
) -> Result<String, SemanticFailure> {
    const ACCOUNT: &str = "default";
    let storage = match app.storage.as_ref() {
        Some(storage) => storage.clone(),
        None => {
            return Err(SemanticFailure::new(
                semantic::code::IO,
                "存储不可用（初始化正在进行）",
            ))
        }
    };
    match crate::auth::passphrase::login_mode(&storage) {
        Ok(crate::auth::passphrase::LoginMode::Passphrase) => {}
        Ok(crate::auth::passphrase::LoginMode::Uninitialized) => {
            return Err(SemanticFailure::new(
                semantic::code::NOT_INITIALIZED,
                "这个数据根还没有口令，先用 Setup 创建",
            ))
        }
        Ok(crate::auth::passphrase::LoginMode::UnsupportedLegacy) => {
            return Err(SemanticFailure::new(
                semantic::code::UNSUPPORTED,
                "这是旧格式档案，不能在本机解锁：换一个数据根，或销毁旧档案后重来",
            ))
        }
        Err(error) => {
            return Err(SemanticFailure::new(
                semantic::code::IO,
                format!("认证状态不可用: {error}"),
            ))
        }
    }
    // 锁定期间一次派生都不做：剩余秒数原样回给前端做倒计时
    match crate::auth::passphrase::check_lockout(&storage, ACCOUNT) {
        Ok(0) => {}
        Ok(remaining) => {
            return Err(SemanticFailure::new(
                semantic::code::LOCKED_OUT,
                remaining.to_string(),
            ))
        }
        // 读不出锁定状态就按锁定处理（与 daemon 侧其余路径同一策略）
        Err(error) => {
            return Err(SemanticFailure::new(
                semantic::code::LOCKED_OUT,
                format!("锁定状态不可用，按锁定处理: {error}"),
            ))
        }
    }
    // 一次命中：两个密钥槽做同样的派生与恒定时间比较，命中即解锁容器并取回种子。
    // 没有「这个用户不存在」这种分支可讲，错口令与错档案都是同一条 Err(BAD_PASSPHRASE)。
    let identity_seed = match crate::auth::passphrase::unlock_login_identity_seed(
        &storage,
        passphrase.expose(),
    ) {
        Ok(Some(seed)) => seed,
        Ok(None) => {
            let lock_secs = crate::auth::passphrase::record_failed_attempt(&storage, ACCOUNT)
                .map_err(|error| {
                    SemanticFailure::new(
                        semantic::code::IO,
                        format!("记录失败尝试失败: {error}"),
                    )
                })?;
            if lock_secs > 0 {
                return Err(SemanticFailure::new(
                    semantic::code::LOCKED_OUT,
                    lock_secs.to_string(),
                ));
            }
            return Err(SemanticFailure::new(
                semantic::code::BAD_PASSPHRASE,
                "口令不正确",
            ));
        }
        Err(error) => {
            return Err(SemanticFailure::new(
                semantic::code::IO,
                format!("口令校验失败: {error}"),
            ))
        }
    };
    crate::auth::passphrase::clear_failed_attempts(&storage, ACCOUNT).map_err(|error| {
        SemanticFailure::new(semantic::code::IO, format!("清除失败计数失败: {error}"))
    })?;
    app.resume_login_with_seed(identity_seed).map_err(|error| {
        SemanticFailure::new(semantic::code::IO, format!("载入身份失败: {error}"))
    })?;
    *pending = Some(PendingAuth {
        client,
        cmd,
        kind: AuthCmd::Unlock,
    });
    Ok("已解锁，正在载入身份".to_owned())
}

/// 建房：语义命令只带房间名与创建码，其余取 TUI 建房弹窗的默认值。
///
/// 创建码是 `create_room` 必需的输入：里面带着中继地址、TLS 指纹与中继签名公钥，
/// 本机造不出来，只能由中继管理员签发（TUI 的 `/createroom` 与创建房间弹窗收的也是同一串）。
fn create_room(
    app: &mut App,
    name: &str,
    create_code: Option<&str>,
) -> Result<String, SemanticFailure> {
    let name = name.trim();
    if name.is_empty() {
        return Err(SemanticFailure::new(semantic::code::IO, "房间名不能为空"));
    }
    let Some(code) = create_code.map(str::trim).filter(|code| !code.is_empty()) else {
        return Err(SemanticFailure::new(
            semantic::code::UNSUPPORTED,
            "创建房间需要中继管理员签发的创建码：在「创建房间」弹窗里连同房间名一起粘上（同 TUI 的 /createroom）",
        ));
    };
    let capability = match crate::format::parse_room_invite(code) {
        Ok(crate::format::ParsedRoomCode::DevelopmentCreate(capability)) => capability,
        Ok(_) => {
            return Err(SemanticFailure::new(
                semantic::code::UNSUPPORTED,
                "这是房间邀请码，不是创建码：加入房间用 JoinRoom",
            ))
        }
        Err(error) => {
            return Err(SemanticFailure::new(
                semantic::code::IO,
                format!("创建码解析失败: {error}"),
            ))
        }
    };
    let before = app.room.rooms.len();
    // 邀请策略与审批开关沿用 TUI 建房弹窗的默认值（`RoomFormState::default`：0 / 需要审批）
    crate::service::room::create_room(app, &capability, name, 0, true);
    if app.room.rooms.len() <= before {
        return Err(SemanticFailure::new(
            semantic::code::IO,
            "建房未落地：创建码过期/无效、口令未解锁或存储不可用（系统提示里有具体原因）",
        ));
    }
    let idx = app.room.rooms.len() - 1;
    let rid = app.room.rooms[idx].0;
    app.room.selected_room = Some(idx);
    Ok(hex::encode(rid))
}

/// 命令期新增的消息与系统提示：只报给发起命令的客户端（`SendText` 的自有回显就在这里）。
///
/// 只取 `Message` 与 `System`：`State` 由 3b 统一推，`Done` 由命令自身回。
fn echo_evts(cursor: &mut MessageCursor, app: &App) -> Vec<SemanticEvt> {
    cursor
        .drain(app, semantic::now_ms())
        .into_iter()
        .filter(|evt| matches!(evt, SemanticEvt::Message { .. } | SemanticEvt::System { .. }))
        .collect()
}

/// 中继回来的邀请码 → 发起过 `GenerateInvite` 的那个客户端一条 `Invite`。
///
/// 顺手摘掉已满足的等待项；同一客户端再发一次 `GenerateInvite` 会覆盖旧的等待房间。
fn invite_evts(
    invite_wait: &mut HashMap<u64, String>,
    room_hex: &str,
    code: &str,
) -> Vec<(u64, SemanticEvt)> {
    let waiting: Vec<u64> = invite_wait
        .iter()
        .filter(|(_, room)| room.as_str() == room_hex)
        .map(|(client, _)| *client)
        .collect();
    waiting
        .into_iter()
        .map(|client| {
            invite_wait.remove(&client);
            (
                client,
                SemanticEvt::Invite {
                    room: room_hex.to_owned(),
                    code: code.to_owned(),
                },
            )
        })
        .collect()
}

/// 发送文本：`room` 为空走 1v1，否则先选中房间再走房间发送
fn send_text(
    app: &mut App,
    tui: &mut TuiState,
    room: Option<&str>,
    text: &str,
) -> Result<String, SemanticFailure> {
    let text = text.trim();
    if text.is_empty() {
        return Ok("空文本，未发送".to_owned());
    }
    match room {
        Some(arg) => {
            let (rid, idx) = resolve_room(app, arg)?;
            app.room.selected_room = Some(idx);
            let before = room_msg_count(app, &rid);
            crate::service::room::send_room_msg(app, text);
            if room_msg_count(app, &rid) > before {
                Ok(format!("已发送到房间 {}", hex::encode(rid)))
            } else {
                Err(SemanticFailure::new(
                    semantic::code::IO,
                    "房间消息未落地：房间密钥不可用或中继未就绪",
                ))
            }
        }
        None => {
            if app.net.user_tx.is_none() {
                return Err(SemanticFailure::new(
                    semantic::code::NOT_CONNECTED,
                    "没有 1v1 会话",
                ));
            }
            let before = app.ui.messages.len();
            // 沿用既有输入路径（包括 `/` 开头的命令解释），不另写一份发送逻辑
            app.ui.input_text = text.to_owned();
            crate::app::commands::exec_input(app, tui);
            app.ui.input_text.clear();
            if app.ui.messages.len() > before {
                Ok("已发送到 1v1 会话".to_owned())
            } else {
                Err(SemanticFailure::new(
                    semantic::code::IO,
                    "1v1 消息未落地",
                ))
            }
        }
    }
}

/// 踢人：先校验权限和成员，再交给 service（那里会把错误写成系统提示）
fn kick(app: &mut App, room: &str, peer: &str) -> Result<String, SemanticFailure> {
    let (rid, _) = resolve_room(app, room)?;
    let self_peer = app.net.peer_id_hex.clone();
    match app.room.room_creators.get(&rid) {
        Some(creator) if *creator == self_peer => {}
        Some(_) => {
            return Err(SemanticFailure::new(
                semantic::code::UNSUPPORTED,
                "只有房间创建者可以移出成员",
            ))
        }
        None => {
            return Err(SemanticFailure::new(
                semantic::code::UNSUPPORTED,
                "未记录该房间的创建者，无法确认踢人权限",
            ))
        }
    }
    let Some(state) = app.room.room_keys.get(&rid) else {
        return Err(SemanticFailure::new(
            semantic::code::NOT_MEMBER,
            "本地没有该房间的加密状态",
        ));
    };
    let prefix = peer.trim();
    if prefix.is_empty() {
        return Err(SemanticFailure::new(
            semantic::code::NOT_MEMBER,
            "没有给出成员 peer id 前缀",
        ));
    }
    let hits: Vec<String> = state
        .member_peer_ids()
        .into_iter()
        .filter(|p| p.starts_with(prefix))
        .collect();
    let target = match hits.as_slice() {
        [only] => only.clone(),
        [] => {
            return Err(SemanticFailure::new(
                semantic::code::NOT_MEMBER,
                format!("MLS 树里没有 peer id 以 {prefix} 开头的成员"),
            ))
        }
        many => {
            return Err(SemanticFailure::new(
                semantic::code::NOT_MEMBER,
                format!("peer id 前缀 {prefix} 命中 {} 个成员，请写长一点", many.len()),
            ))
        }
    };
    if target == self_peer {
        return Err(SemanticFailure::new(
            semantic::code::UNSUPPORTED,
            "不能移出自己，用 Leave",
        ));
    }
    crate::service::membership::kick_member(app, &format!("{target} {}", hex::encode(rid)));
    Ok(format!("已移出 {target}"))
}

/// 语义命令里的房间参数：hex 前缀唯一匹配；空串 = 当前选中房间
fn resolve_room(app: &App, arg: &str) -> Result<([u8; 32], usize), SemanticFailure> {
    let arg = arg.trim();
    if arg.is_empty() {
        return app
            .room
            .selected_room
            .and_then(|idx| app.room.rooms.get(idx).map(|(rid, _)| (*rid, idx)))
            .ok_or_else(|| SemanticFailure::new(semantic::code::NO_ROOM, "没有选中的房间"));
    }
    let prefix = arg.trim_start_matches("0x").to_ascii_lowercase();
    let hits: Vec<(usize, [u8; 32])> = app
        .room
        .rooms
        .iter()
        .enumerate()
        .filter(|(_, (rid, _))| hex::encode(rid).starts_with(&prefix))
        .map(|(idx, (rid, _))| (idx, *rid))
        .collect();
    match hits.as_slice() {
        [] => Err(SemanticFailure::new(
            semantic::code::NO_ROOM,
            format!("没有房间号以 {prefix} 开头的房间"),
        )),
        [(idx, rid)] => Ok((*rid, *idx)),
        many => Err(SemanticFailure::new(
            semantic::code::NO_ROOM,
            format!("房间号前缀 {prefix} 命中 {} 个房间，请写长一点", many.len()),
        )),
    }
}

/// 该房间在内存里有多少条消息：当前房间进 `ui.messages`，其余进 `message_cache`
fn room_msg_count(app: &App, rid: &[u8; 32]) -> usize {
    let hex_id = hex::encode(rid);
    let shown = app
        .ui
        .messages
        .iter()
        .filter(|m| m.room_id.as_deref() == Some(hex_id.as_str()))
        .count();
    shown + app.room.message_cache.get(rid).map_or(0, Vec::len)
}

/// 设置一个配置项：写盘后同步界面镜像字段（同 `dialogs::apply_settings` 的字段映射）
fn set_config(app: &mut App, key: &str, value: &str) -> Result<String, SemanticFailure> {
    let mut cfg = AppConfig::load();
    let invalid = || {
        SemanticFailure::new(
            semantic::code::IO,
            format!("配置项 {key} 的取值无效: {value}"),
        )
    };
    let as_bool = || match value.trim().to_ascii_lowercase().as_str() {
        "on" | "1" | "true" | "yes" => Some(true),
        "off" | "0" | "false" | "no" => Some(false),
        _ => None,
    };
    match key {
        "port" => cfg.port = value.trim().parse().map_err(|_| invalid())?,
        "download_dir" => cfg.download_dir = value.to_owned(),
        "storage_dir" => cfg.storage_dir = value.to_owned(),
        "compression" => cfg.compression = as_bool().ok_or_else(invalid)?,
        "compression_level" => cfg.compression_level = value.trim().parse().map_err(|_| invalid())?,
        "mode" => {
            if !matches!(value.trim(), "direct" | "relay" | "tor") {
                return Err(invalid());
            }
            cfg.mode = value.trim().to_owned();
        }
        "tor_bridge" => cfg.tor_bridge = value.to_owned(),
        "username" => cfg.username = value.to_owned(),
        "lang" => {
            cfg.lang = match value.trim() {
                "zh" | "0" => "zh".to_owned(),
                "en" | "1" => "en".to_owned(),
                _ => return Err(invalid()),
            }
        }
        "device_lock" => cfg.device_lock = as_bool().ok_or_else(invalid)?,
        "tpm_enabled" => cfg.tpm_enabled = as_bool().ok_or_else(invalid)?,
        "use_tor" => cfg.use_tor = as_bool().ok_or_else(invalid)?,
        "allow_public_endpoint" => cfg.allow_public_endpoint = as_bool().ok_or_else(invalid)?,
        other => {
            return Err(SemanticFailure::new(
                semantic::code::UNSUPPORTED,
                format!("未知配置键 {other}"),
            ))
        }
    }
    // `AppConfig::save` 在口令未解锁时静默不写：先报错，不谎报成功
    if !crate::auth::passphrase::is_unlocked() {
        return Err(SemanticFailure::new(
            semantic::code::IO,
            "口令未解锁，配置无法落盘",
        ));
    }
    cfg.save();

    // 立即生效：界面读的镜像字段与压缩开关（与 apply_settings 一致）
    app.cfg.cfg_port_str = cfg.port.to_string();
    app.cfg.cfg_compression = cfg.compression;
    app.cfg.cfg_compression_level = cfg.compression_level.to_string();
    app.cfg.cfg_device_lock = cfg.device_lock;
    app.cfg.cfg_pin_enabled = cfg.tpm_enabled;
    app.cfg.cfg_username.clone_from(&cfg.username);
    app.cfg.cfg_lang = usize::from(cfg.lang == "en");
    app.cfg.cfg_tor_bridge.clone_from(&cfg.tor_bridge);
    app.cfg.cfg_download_dir.clone_from(&cfg.download_dir);
    app.cfg.cfg_storage_dir.clone_from(&cfg.storage_dir);
    crate::store::config::COMPRESSION_ENABLED.store(cfg.compression, Ordering::Relaxed);
    crate::store::config::COMPRESSION_LEVEL.store(cfg.compression_level, Ordering::Relaxed);
    Ok(format!("已保存 {key}"))
}

fn send_exit(clients: &HashMap<u64, Client>, id: u64, message: &str) {
    if let Some(client) = clients.get(&id) {
        let frame = serde_json::to_string(&DaemonMsg::Exit {
            message: message.to_owned(),
        })
        .unwrap_or_default();
        _ = client.out.send(frame);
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

    /// 建房 / 发消息 / 邀请码三条要一个能落盘的真 App：存储、口令缓存、命令通道都得真。
    struct Fixture {
        app: App,
        _cmd_rx: tokio::sync::mpsc::UnboundedReceiver<crate::network::node::NetCmd>,
        _runtime: tokio::runtime::Runtime,
        _dir: tempfile::TempDir,
    }

    fn fixture() -> Fixture {
        passphrase::set_cached_key_for_test([0x5Bu8; 32]);
        let dir = tempfile::tempdir().expect("temp dir");
        let storage = Arc::new(AppStorage::open(dir.path().to_string_lossy().as_ref()).expect("存储"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let app = App::new_minimal(
            45999,
            storage,
            dir.path().to_path_buf(),
            cmd_tx,
            runtime.handle().clone(),
        );
        Fixture {
            app,
            _cmd_rx: cmd_rx,
            _runtime: runtime,
            _dir: dir,
        }
    }

    /// 中继管理员会签发的那种创建码（同 `nyarl-relay` 的 `gen N` 输出格式）。
    fn create_code() -> String {
        let relay_signing_pk = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32])
            .verifying_key()
            .to_bytes();
        let now = crate::room_protocol::unix_time_ms().expect("clock");
        crate::room_protocol::format_room_create_code(
            "relay.example",
            9443,
            &[0x11; 32],
            &relay_signing_pk,
            crate::store::config::TransportPolicy::TorRequired,
            now,
            &[0x23; 16],
        )
        .expect("创建码")
    }

    /// 建房：走 daemon 的命令表（`run_semantic_cmd`），`Done.detail` 回房间 hex，
    /// 且 `State` 里立刻能看到它、界面已选中它。
    #[test]
    fn create_room_lands_a_real_room_and_reports_its_id() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let mut tui = TuiState::default();
        let mut wait = HashMap::new();
        let code = create_code();
        let detail = run_semantic_cmd(
            &mut fixture.app,
            &mut tui,
            &SemanticCmd::CreateRoom {
                name: " 群里 ".to_owned(),
                create_code: Some(code),
            },
            7,
            0,
            &mut wait,
            &mut None,
        )
        .expect("建房应成功");
        assert_eq!(detail.len(), 64, "detail 要是房间 id hex: {detail}");
        let state = SemanticState::from_app(&fixture.app);
        assert!(
            state.rooms.iter().any(|room| room.id == detail),
            "State 里要有新房间: {state:?}"
        );
        let idx = fixture.app.room.selected_room.expect("要选中新房间");
        assert_eq!(hex::encode(fixture.app.room.rooms[idx].0), detail);
        assert_eq!(fixture.app.room.rooms[idx].1, "群里", "房间名要去掉首尾空白");
    }

    /// 没有创建码时回 `unsupported` 并说清缺什么，不能伪造一个房。
    #[test]
    fn create_room_without_a_create_code_says_what_is_missing() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let mut tui = TuiState::default();
        let mut wait = HashMap::new();
        let before = fixture.app.room.rooms.len();
        let error = run_semantic_cmd(
            &mut fixture.app,
            &mut tui,
            &SemanticCmd::CreateRoom {
                name: "群里".to_owned(),
                create_code: None,
            },
            7,
            0,
            &mut wait,
            &mut None,
        )
        .expect_err("没码应失败");
        assert_eq!(error.code, semantic::code::UNSUPPORTED);
        assert!(error.message.contains("创建码"), "{}", error.message);
        assert_eq!(fixture.app.room.rooms.len(), before, "失败不能留下半个房间");
    }

    /// 自有回显：`SendText` 落下的那条 `Message{mine: true}` 只报一次（且只报给发命令的人）。
    #[test]
    fn send_text_echoes_exactly_one_mine_message() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let mut tui = TuiState::default();
        let mut wait = HashMap::new();
        // 本地房间不走网络：消息只落内存，正好用来验纯命令期的回显
        let rid = crate::app::helpers::default_room_id();
        fixture.app.room.room_keys.insert(
            rid,
            crate::crypto::mls_group::MlsGroupState::create(rid.to_vec(), "me", 0, false)
                .expect("mls"),
        );
        fixture.app.room.rooms.push((rid, "本地".to_owned()));
        fixture.app.room.selected_room = Some(0);

        let mut cursor = MessageCursor::new(&fixture.app);
        run_semantic_cmd(
            &mut fixture.app,
            &mut tui,
            &SemanticCmd::SendText {
                room: Some(hex::encode(rid)),
                text: "我自己发的".to_owned(),
            },
            7,
            0,
            &mut wait,
            &mut None,
        )
        .expect("发送应成功");
        let evts = echo_evts(&mut cursor, &fixture.app);
        let mine: Vec<_> = evts
            .iter()
            .filter_map(|evt| match evt {
                SemanticEvt::Message {
                    room, text, mine: true, ..
                } => Some((room.clone(), text.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(mine.len(), 1, "自有消息只应报一条: {evts:?}");
        assert_eq!(mine[0].0, hex::encode(rid));
        assert_eq!(mine[0].1, "我自己发的");
        assert!(
            echo_evts(&mut cursor, &fixture.app).is_empty(),
            "同一条消息不能报第二次"
        );
    }

    /// 邀请码：中继签完的原文整串交给发起请求的客户端（且只给它），格式与 TUI 生成的同款。
    #[test]
    fn invite_bridge_hands_the_full_code_to_the_requester_only() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let mut tui = TuiState::default();
        let code = create_code();
        let room_hex = run_semantic_cmd(
            &mut fixture.app,
            &mut tui,
            &SemanticCmd::CreateRoom {
                name: "群里".to_owned(),
                create_code: Some(code),
            },
            7,
            0,
            &mut HashMap::new(),
            &mut None,
        )
        .expect("建房应成功");
        let rid: [u8; 32] = hex::decode(&room_hex)
            .expect("hex")
            .try_into()
            .expect("32 字节");

        let mut wait: HashMap<u64, String> = HashMap::new();
        let detail = run_semantic_cmd(
            &mut fixture.app,
            &mut tui,
            &SemanticCmd::GenerateInvite {
                room: room_hex.clone(),
            },
            7,
            0,
            &mut wait,
            &mut None,
        )
        .expect("生成邀请码的请求应被受理");
        assert!(!detail.contains("nyarl-room-invite"), "Done 不带码本身: {detail}");
        // 8 号客户端等的是别的房间：不该收到这条
        wait.insert(8, "aa".repeat(32));

        // 中继回来的是 invite core，码要 `handle_net_event` 里签完才成形
        let genesis = fixture
            .app
            .room
            .room_keys
            .get(&rid)
            .and_then(|state| state.development_room_genesis())
            .expect("房间 genesis");
        let now = crate::room_protocol::unix_time_ms().expect("clock");
        let core = crate::room_protocol::DevelopmentRoomInviteCore::new(
            genesis,
            "relay.example".to_owned(),
            9443,
            [0x11; 32],
            [0x23; 16],
            now,
            now + crate::room_protocol::DEVELOPMENT_INVITE_TTL_MS,
        )
        .expect("invite core");

        let before = fixture.app.ui.pending_clipboard.clone();
        crate::app::handle_net_event(
            &mut fixture.app,
            NetEvent::RoomInviteGenerated { room_id: rid, core },
        );
        assert_ne!(fixture.app.ui.pending_clipboard, before, "中继回来应有新码");
        let pending = fixture.app.ui.pending_clipboard.clone().expect("邀请码");

        let delivered = invite_evts(&mut wait, &room_hex, &pending);
        assert_eq!(delivered.len(), 1, "只发给等这个房间的客户端: {delivered:?}");
        assert_eq!(delivered[0].0, 7);
        match &delivered[0].1 {
            SemanticEvt::Invite { room, code } => {
                assert_eq!(room, &room_hex);
                assert_eq!(code, &pending, "必须是完整原文，不能截断");
                assert!(!code.is_empty());
                match crate::format::parse_room_invite(code) {
                    Ok(crate::room_protocol::ParsedRoomCode::DevelopmentInvite(_)) => {}
                    other => panic!("邀请码解析不成 DevelopmentInvite: {other:?}"),
                }
            }
            other => panic!("应回 Invite: {other:?}"),
        }
        assert!(wait.contains_key(&8), "别处等着的客户端不该被摘掉");
        assert!(
            invite_evts(&mut wait, &room_hex, &pending).is_empty(),
            "同一个码不能重发"
        );
    }
}

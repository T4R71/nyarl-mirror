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

    loop {
        // 1. 前端的输入事件
        let first = loop_rx.recv_timeout(Duration::from_millis(16));
        let mut stop = false;
        match first {
            Ok(msg) => {
                let step = handle_loop_msg(app, tui, msg, &mut clients, &mut last_evt_state);
                force_broadcast |= step.broadcast;
                stop |= step.stop;
                while let Ok(more) = loop_rx.try_recv() {
                    let step = handle_loop_msg(app, tui, more, &mut clients, &mut last_evt_state);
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
                crate::app::handle_net_event(app, event);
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
        LoopMsg::Semantic(id, cmd_id, cmd) => {
            handle_semantic_cmd(app, tui, clients, last_evt_state, id, cmd_id, cmd)
        }
        LoopMsg::Left(id) => {
            crate::dlog!("[daemon] 前端断开 id={id}");
            clients.remove(&id);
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
/// 以随后的 `System` / `State` 事件为准；能当场判定落地的命令（`SendText`）额外校验。
fn handle_semantic_cmd(
    app: &mut App,
    tui: &mut TuiState,
    clients: &mut HashMap<u64, Client>,
    last_evt_state: &mut Option<SemanticState>,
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

    match run_semantic_cmd(app, tui, &cmd) {
        Ok(detail) => {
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
) -> Result<String, SemanticFailure> {
    match cmd {
        SemanticCmd::SendText { room, text } => send_text(app, tui, room.as_deref(), text),
        SemanticCmd::CreateRoom { .. } => Err(SemanticFailure::new(
            semantic::code::UNSUPPORTED,
            "创建房间需要认证建房码，语义命令只带房间名，无法构造 DevelopmentRoomCreateCapability",
        )),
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
            Ok(format!(
                "已请求为房间 {} 生成邀请码；完整邀请码只进 daemon 剪贴板（语义通道暂无 Invite 事件）",
                hex::encode(rid)
            ))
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
    }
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
}

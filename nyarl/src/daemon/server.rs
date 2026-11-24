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
use std::sync::atomic::{AtomicU64, Ordering};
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
    let data_dir = crate::daemon::data_dir_for_port(port);
    let data_path = PathBuf::from(&data_dir);

    if let Some(state) = token::read_state(&data_path) {
        if crate::daemon::client::DaemonClient::probe(&state) {
            return Err(format!(
                "另一个 nyarl-daemon 已在运行（端口 {}）；先结束它再启动",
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

    let (mut app, ipc_storage) = rt.block_on(init_app(port, &data_dir))?;

    // 聊天子窗口 IPC 服务端（沿用原 main.rs 的行为）
    {
        let room_names: Vec<(String, String)> = app
            .room
            .rooms
            .iter()
            .map(|(rid, name)| (hex::encode(rid), name.clone()))
            .collect();
        match rt.block_on(crate::ipc::server::IpcServer::start_with_handler(
            move |target: &str| -> (String, Vec<crate::app::Message>) {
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
                            crate::store::history::load_room_messages(&ipc_storage, &arr)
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
                (title, msgs)
            },
        )) {
            Ok(server) => {
                crate::dlog!("[daemon] 聊天子窗口 IPC 端口: {}", server.port);
                app.ipc_server = Some(server);
            }
            Err(e) => crate::dlog!("[daemon] 聊天子窗口 IPC 启动失败: {e}"),
        }
    }

    let mut tui = TuiState::new();
    init_ui_state(&mut app, &mut tui);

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

    let result = event_loop(&mut app, &mut tui, &loop_rx);
    token::remove_state(&data_path);
    rt.block_on(crate::network::tor::shutdown_tor_client());
    result
}

/// 建 App：存储、Tor 后台上线、配置库（顺序与旧 `main.rs` 一致）
async fn init_app(port: u16, data_dir: &str) -> Result<(App, Arc<AppStorage>), String> {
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
    let ipc_storage = storage_arc.clone();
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
    Ok((app, ipc_storage))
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
) -> Result<(), String> {
    let mut clients: HashMap<u64, tokio::sync::mpsc::UnboundedSender<String>> = HashMap::new();
    let mut last_snapshot = String::new();
    let mut force_broadcast = true;

    loop {
        // 1. 前端的输入事件
        let first = loop_rx.recv_timeout(Duration::from_millis(16));
        match first {
            Ok(msg) => {
                force_broadcast |= handle_loop_msg(app, tui, msg, &mut clients);
                while let Ok(more) = loop_rx.try_recv() {
                    force_broadcast |= handle_loop_msg(app, tui, more, &mut clients);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        // 2. 状态机推进（与本地模式 run_tui 的轮次工作一致）
        app.poll_setup_result();
        if crate::store::config::TOR_FAILED.load(Ordering::Relaxed)
            && !tui.dialogs.show_tor_fallback_popup
        {
            tui.dialogs.show_tor_fallback_popup = true;
        }
        term_ui::sync_file_list(app, tui);
        term_ui::poll_chat_ipc(app, tui);
        if let Some(rx) = app.net.event_rx.as_mut() {
            let events: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
            for event in events {
                crate::app::handle_net_event(app, event);
            }
        }

        // 3. 推快照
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
    Ok(())
}

/// 返回 true 表示需要强制推一次快照（有前端新加入）
fn handle_loop_msg(
    app: &mut App,
    tui: &mut TuiState,
    msg: LoopMsg,
    clients: &mut HashMap<u64, tokio::sync::mpsc::UnboundedSender<String>>,
) -> bool {
    match msg {
        LoopMsg::Joined(id, out) => {
            crate::dlog!("[daemon] 前端已连接 id={id}");
            clients.insert(id, out);
            true
        }
        LoopMsg::Left(id) => {
            crate::dlog!("[daemon] 前端断开 id={id}");
            clients.remove(&id);
            false
        }
        LoopMsg::Client(id, msg) => match msg {
            ClientMsg::Hello { .. } => false,
            ClientMsg::Bye => {
                clients.remove(&id);
                false
            }
            ClientMsg::Key { .. } => {
                let Some(key) = msg.key_event() else {
                    return false;
                };
                if term_ui::dispatch_terminal_key(app, tui, key) == KeyOutcome::Exit {
                    send_exit(clients, id, "已退出");
                }
                true
            }
            ClientMsg::Mouse {
                kind,
                column,
                row,
                width,
                height,
            } => {
                crate::ui::term::mouse::handle_mouse_event(
                    app,
                    tui,
                    kind.to_kind(),
                    column,
                    row,
                    width,
                    height,
                );
                true
            }
            ClientMsg::Paste { text } => {
                term_ui::handle_terminal_paste(app, tui, &text);
                true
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
                true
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

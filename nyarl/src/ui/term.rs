pub mod input;
pub mod layout;
pub mod mouse;
pub mod remote;
pub mod state;

pub use state::*;

use crate::app::{handle_net_event, App};
use crate::ui::l10n;
use crossterm::{
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::io;
use std::time::{Duration, Instant};

/// 按键处理结果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOutcome {
    Continue,
    Exit,
}

/// 一个按键的完整处理：退出键 → Tor 回退弹窗退出键 → 交给 `input::handle_key_event`。
///
/// 本地模式（`run_tui`）与 daemon 模式共用这一份规则。
pub fn dispatch_terminal_key(app: &mut App, tui: &mut TuiState, key: KeyEvent) -> KeyOutcome {
    tui.needs_redraw = true;

    // 退出键处理
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return KeyOutcome::Exit;
    }
    if key.code == KeyCode::F(10) {
        return KeyOutcome::Exit;
    }

    // Tor 回退弹窗退出键
    if tui.dialogs.show_tor_fallback_popup {
        match key.code {
            KeyCode::Esc | KeyCode::Char('n' | 'N' | 'q' | 'Q') => return KeyOutcome::Exit,
            _ => {}
        }
    }

    if input::handle_key_event(app, tui, key) {
        tui.needs_redraw = true;
    }
    KeyOutcome::Continue
}

/// 粘贴处理：文件路径 → 打开发送弹窗；否则追加到当前输入框。
pub fn handle_terminal_paste(app: &mut App, tui: &mut TuiState, text: &str) {
    tui.needs_redraw = true;

    // 去掉拖放粘贴时多余的空格和换行
    let trimmed = text.trim().trim_matches('"').trim_matches('\'');
    let has_path_sep = trimmed.contains('\\') || trimmed.contains('/');
    let path_exists = std::path::Path::new(trimmed).exists();

    if tui.dialogs.show_file_input {
        // 已经在文件弹窗中 → 直接填入路径
        tui.dialogs.file_input_path = trimmed.to_owned();
    } else if path_exists || has_path_sep {
        // 发现文件路径 → 打开文件发送弹窗并填入
        tui.dialogs.show_file_input = true;
        tui.dialogs.file_input_path = trimmed.to_owned();
    } else {
        // 普通粘贴文本 → 追加到当前输入框
        if tui.dialogs.show_room_chat {
            app.ui.room_input_text.push_str(trimmed);
        } else {
            app.ui.input_text.push_str(trimmed);
        }
    }
}

/// 收取聊天子窗口 IPC 队列里的消息并分派
pub fn poll_chat_ipc(app: &mut App, tui: &mut TuiState) {
    let mut messages: Vec<(String, String)> = Vec::new();
    if let Some(ipc) = app.ipc_server.as_ref() {
        let mut queue = ipc.message_queue.lock();
        while !queue.is_empty() {
            messages.push(queue.remove(0));
        }
    }
    for (target, text) in messages {
        if let Some(action) = text.strip_prefix("__toolbar__") {
            if target.len() == 64 {
                if let Ok(bytes) = hex::decode(&target) {
                    if bytes.len() == 32 {
                        let mut rid = [0u8; 32];
                        rid.copy_from_slice(&bytes);
                        match action {
                            "invite" => {
                                if let Some(idx) = app.room.rooms.iter().position(|(r, _)| *r == rid) {
                                    app.room.selected_room = Some(idx);
                                    crate::service::room::generate_room_invite(app);
                                }
                            }
                            "file" => {
                                tui.dialogs.show_file_input = true;
                            }
                            "room_files" => {
                                if let Some(idx) = app.room.rooms.iter().position(|(r, _)| *r == rid) {
                                    app.room.selected_room = Some(idx);
                                    crate::service::file::list_room_files(app);
                                }
                            }
                            "room_settings" => {
                                tui.dialogs.show_room_settings = true;
                            }
                            "settings" => {
                                tui.dialogs.connect_use_tor =
                                    crate::store::config::AppConfig::load().use_tor;
                                tui.dialogs.show_settings = true;
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                match action {
                    "file" => {
                        tui.dialogs.show_file_input = true;
                    }
                    "safety" => {
                        tui.dialogs.show_safety_popup = true;
                    }
                    "settings" => {
                        tui.dialogs.connect_use_tor = crate::store::config::AppConfig::load().use_tor;
                        tui.dialogs.show_settings = true;
                    }
                    _ => {}
                }
            }
        } else if target.len() == 64 {
            if let Ok(bytes) = hex::decode(&target) {
                if bytes.len() == 32 {
                    let mut rid = [0u8; 32];
                    rid.copy_from_slice(&bytes);
                    if let Some(idx) = app.room.rooms.iter().position(|(r, _)| *r == rid) {
                        app.room.selected_room = Some(idx);
                        crate::service::room::send_room_msg(app, &text);
                    }
                }
            }
        } else if let Some(ref tx) = app.net.user_tx {
            _ = tx.send(crate::network::node::UserMsg::Text(text));
        }
    }
}

/// 把 `app.ui.room_file_list_json` 解析进房间文件列表面板
pub fn sync_file_list(app: &mut App, tui: &mut TuiState) {
    if !app.ui.room_file_list_json.is_empty() && !tui.dialogs.show_room_file_list {
        let json = std::mem::take(&mut app.ui.room_file_list_json);
        if let Ok(entries) = serde_json::from_str::<Vec<crate::ui::term::state::FileListEntry>>(&json)
        {
            tui.dialogs.room_file_list_parsed = entries;
            tui.dialogs.room_file_list_selected = 0;
            tui.dialogs.show_room_file_list = true;
        }
    }
}

/// 自动复制邀请码到系统剪贴板（结果写回消息区）
pub fn copy_pending_clipboard(app: &mut App) {
    if let Some(ref text) = app.ui.pending_clipboard {
        if let Ok(mut ctx) = arboard::Clipboard::new() {
            if ctx.set_text(text).is_ok() {
                app.add_msg(
                    crate::app::MsgDir::System,
                    "",
                    &l10n::tr_fmt1("msg_copied", text),
                );
            } else {
                app.add_msg(crate::app::MsgDir::System, "", l10n::tr("msg_copy_failed"));
            }
        }
        app.ui.pending_clipboard = None;
    }
}

/// TUI 主循环（本地模式：网络与存储在进程内）
///
/// # Errors
///
/// 返回 `io::Error` 当终端操作失败时。
pub fn run_tui(app: &mut App, tui: &mut TuiState) -> Result<(), io::Error> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(
        stdout,
        EnterAlternateScreen,
        crossterm::event::EnableMouseCapture
    )?;
    execute!(stdout, EnableBracketedPaste)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let tick_rate = Duration::from_millis(50);
    let mut last_tick = Instant::now();

    loop {
        // 自动 poll setup 结果
        app.poll_setup_result();

        // 检查 Tor 失败回退弹窗
        if crate::store::config::TOR_FAILED.load(std::sync::atomic::Ordering::Relaxed)
            && !tui.dialogs.show_tor_fallback_popup
        {
            tui.dialogs.show_tor_fallback_popup = true;
        }

        // 同步文件列表数据
        sync_file_list(app, tui);

        terminal.draw(|f| layout::render_ui(f, app, tui))?;

        // IPC message queue polling
        poll_chat_ipc(app, tui);

        // 自动复制邀请码到系统剪贴板
        copy_pending_clipboard(app);

        let timeout = tick_rate
            .checked_sub(last_tick.elapsed())
            .unwrap_or(Duration::ZERO);

        // Poll network events
        if let Some(ref mut rx) = app.net.event_rx {
            let net_events: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
            for evt in net_events {
                handle_net_event(app, evt);
            }
        }

        if event::poll(timeout)? {
            let raw_event = event::read()?;
            crate::dlog!("[TUI] RawEvent: {:?}", raw_event);
            match raw_event {
                Event::Key(key) => {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    if dispatch_terminal_key(app, tui, key) == KeyOutcome::Exit {
                        break;
                    }
                }
                Event::Mouse(mouse) => {
                    crate::dlog!(
                        "[TUI] Mouse event kind={:?} col={} row={}",
                        mouse.kind,
                        mouse.column,
                        mouse.row
                    );
                    tui.needs_redraw = true;
                    if mouse::handle_mouse_event(
                        app,
                        tui,
                        mouse.kind,
                        mouse.column,
                        mouse.row,
                        terminal.size()?.width,
                        terminal.size()?.height,
                    ) {
                        tui.needs_redraw = true;
                    }
                }
                Event::Paste(text) => {
                    handle_terminal_paste(app, tui, &text);
                }
                _ => {}
            }
        }

        if last_tick.elapsed() >= tick_rate {
            last_tick = Instant::now();
        }
    }

    execute!(
        terminal.backend_mut(),
        DisableBracketedPaste,
        LeaveAlternateScreen,
        crossterm::event::DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    Ok(())
}

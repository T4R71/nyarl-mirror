//! 前端（远程模式）主循环：把终端事件送给 daemon，把 daemon 回推的快照渲染出来。
//!
//! 这里没有业务逻辑：所有命令、状态机、加密与存储都在 daemon 进程里。

use crate::app::App;
use crate::daemon::client::DaemonClient;
use crate::ipc::mirror;
use crate::ipc::proto::{ClientMsg, DaemonMsg, MouseKindMsg};
use crate::ui::term::{layout, TuiState};
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::io;
use std::time::{Duration, Instant};

/// 远程模式主循环
///
/// # Errors
///
/// 终端操作失败、daemon 报错或连接断开时返回错误（消息可直接展示给用户）。
pub fn run_tui_remote(
    client: &mut DaemonClient,
    app: &mut App,
    tui: &mut TuiState,
) -> Result<(), String> {
    enable_raw_mode().map_err(|e| format!("终端原始模式失败: {e}"))?;
    let mut stdout = io::stdout();
    execute!(
        stdout,
        EnterAlternateScreen,
        crossterm::event::EnableMouseCapture
    )
    .map_err(|e| format!("进入备用屏幕失败: {e}"))?;
    execute!(stdout, crossterm::event::EnableBracketedPaste)
        .map_err(|e| format!("开启粘贴模式失败: {e}"))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal =
        Terminal::new(backend).map_err(|e| format!("初始化终端失败: {e}"))?;
    _ = terminal.clear();

    let result = event_loop(client, app, tui, &mut terminal);

    let _ = execute!(
        terminal.backend_mut(),
        crossterm::event::DisableBracketedPaste,
        LeaveAlternateScreen,
        crossterm::event::DisableMouseCapture
    );
    let _ = terminal.show_cursor();
    result
}

fn event_loop(
    client: &mut DaemonClient,
    app: &mut App,
    tui: &mut TuiState,
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
) -> Result<(), String> {
    let tick_rate = Duration::from_millis(50);
    let mut last_tick = Instant::now();

    loop {
        // 1. daemon 回推的状态
        for frame in client.poll()? {
            match frame {
                DaemonMsg::Snapshot(snapshot) => mirror::apply(&snapshot, app, tui),
                DaemonMsg::Exit { message } => {
                    return Err(format!("nyarl-daemon 结束了会话：{message}"));
                }
                DaemonMsg::Error { message } => return Err(format!("nyarl-daemon 报错：{message}")),
                DaemonMsg::Ready => {}
            }
        }

        // 2. 剪贴板由前端做，结果回告 daemon
        copy_pending_clipboard(client, app)?;

        terminal
            .draw(|f| layout::render_ui(f, app, tui))
            .map_err(|e| format!("渲染失败: {e}"))?;

        let timeout = tick_rate
            .checked_sub(last_tick.elapsed())
            .unwrap_or(Duration::ZERO);

        if event::poll(timeout).map_err(|e| format!("轮询终端事件失败: {e}"))? {
            let raw = event::read().map_err(|e| format!("读取终端事件失败: {e}"))?;
            match raw {
                Event::Key(key) => {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    tui.needs_redraw = true;
                    if is_local_exit_key(&key) {
                        client.send(&ClientMsg::Bye)?;
                        return Ok(());
                    }
                    client.send(&ClientMsg::key(key))?;
                }
                Event::Mouse(mouse) => {
                    tui.needs_redraw = true;
                    let size = terminal
                        .size()
                        .map_err(|e| format!("读取终端尺寸失败: {e}"))?;
                    client.send(&ClientMsg::Mouse {
                        kind: MouseKindMsg::from_kind(mouse.kind),
                        column: mouse.column,
                        row: mouse.row,
                        width: size.width,
                        height: size.height,
                    })?;
                }
                Event::Paste(text) => {
                    tui.needs_redraw = true;
                    client.send(&ClientMsg::Paste { text })?;
                }
                _ => {}
            }
        }

        if last_tick.elapsed() >= tick_rate {
            last_tick = Instant::now();
        }
    }
}

/// Ctrl+C / F10：前端直接退出，不依赖 daemon 是否还在
fn is_local_exit_key(key: &KeyEvent) -> bool {
    (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL))
        || key.code == KeyCode::F(10)
}

/// 邀请码自动复制：本进程操作剪贴板，daemon 只负责消息记录
fn copy_pending_clipboard(client: &mut DaemonClient, app: &mut App) -> Result<(), String> {
    let Some(text) = app.ui.pending_clipboard.clone() else {
        return Ok(());
    };
    let result = match arboard::Clipboard::new() {
        Ok(mut ctx) => Some(ctx.set_text(text).is_ok()),
        Err(_) => None,
    };
    app.ui.pending_clipboard = None;
    client.send(&ClientMsg::Clipboard { result })
}

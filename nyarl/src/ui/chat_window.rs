//! 聊天窗口子进程（独立 TUI）
//! 通过 IPC 连接主进程，渲染独立聊天窗口（含上下文工具栏）。

use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crossterm::event::{DisableMouseCapture, EnableMouseCapture};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers, MouseEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
    Frame, Terminal,
};

use crate::ui::theme;

// ── 后台事件 ──

enum IpcEvent {
    Message {
        sender: String,
        text: String,
        time: String,
    },
    System(String),
    Title(String),
    Shutdown,
}

fn now_time() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        (secs / 3600) % 24,
        (secs / 60) % 60,
        secs % 60
    )
}

/// 工具栏选中索引
struct ToolbarState {
    selected: usize,
}

impl ToolbarState {
    fn new() -> Self {
        Self { selected: 0 }
    }
    fn count(&self, is_room: bool) -> usize {
        if is_room {
            6
        } else {
            4
        }
    }
    fn left(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }
    fn right(&mut self, is_room: bool) {
        let max = self.count(is_room).saturating_sub(1);
        if self.selected < max {
            self.selected = self.selected.saturating_add(1);
        }
    }
}

pub fn run_chat_window(
    ipc_port: u16,
    auth_token: &str,
    target: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let is_room = target.len() == 64;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;

    rt.block_on(async {
        // 1. 连接 IPC
        let mut stream = TcpStream::connect(format!("127.0.0.1:{ipc_port}"))
            .await
            .map_err(|e| format!("IPC connect: {e}"))?;

        // 2. 声明 target 后使用该 target 的一次性 token 认证
        let hello = serde_json::json!({"type": "hello", "target": target});
        crate::ipc::write_frame(&mut stream, &serde_json::to_vec(&hello).unwrap()).await?;
        crate::ipc::write_frame(&mut stream, auth_token.as_bytes()).await?;
        let ack_data = crate::ipc::read_frame(&mut stream).await?;
        let ack: serde_json::Value = serde_json::from_slice(&ack_data)?;
        if ack.get("type").and_then(|v| v.as_str()) != Some("ack") {
            return Err("Auth failed".to_owned().into());
        }

        // 3. 读取初始 title + history（共 2 帧）
        let mut messages: Vec<crate::app::Message> = Vec::new();
        let mut window_title = String::new();
        let mut got_title = false;
        let mut got_history = false;

        while !got_title || !got_history {
            match crate::ipc::read_frame(&mut stream).await {
                Ok(data) => {
                    let v: serde_json::Value = serde_json::from_slice(&data).unwrap_or_default();
                    match v.get("type").and_then(|t| t.as_str()) {
                        Some("title") => {
                            if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                window_title = name.to_owned();
                            }
                            got_title = true;
                        }
                        Some("history") => {
                            if let Some(msgs) = v.get("msgs")
                                .and_then(|m| serde_json::from_value::<Vec<crate::app::Message>>(m.clone()).ok())
                            {
                                messages = msgs;
                            }
                            got_history = true;
                        }
                        Some("shutdown") => return Ok(()),
                        _ => {}
                    }
                }
                Err(e) => {
                    return Err(format!("Init read error: {e} (got title={got_title} history={got_history})").into());
                }
            }
        }

        // 5. 拆分 stream + 后台 reader / writer task
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<IpcEvent>(256);
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(64);

        // 后台读取 task
        tokio::spawn(async move {
            loop {
                match crate::ipc::read_frame(&mut reader).await {
                    Ok(data) => {
                        let v: serde_json::Value = match serde_json::from_slice(&data) {
                            Ok(v) => v, Err(_) => continue,
                        };
                        match v.get("type").and_then(|t| t.as_str()) {
                            Some("msg") => {
                                let sender = v.get("sender").and_then(|s| s.as_str()).unwrap_or("").to_owned();
                                let text = v.get("text").and_then(|s| s.as_str()).unwrap_or("").to_owned();
                                let time = v.get("time").and_then(|s| s.as_str()).unwrap_or("").to_owned();
                                _ = tx.try_send(IpcEvent::Message { sender, text, time });
                            }
                            Some("system") => {
                                let text = v.get("text").and_then(|s| s.as_str()).unwrap_or("").to_owned();
                                _ = tx.try_send(IpcEvent::System(text));
                            }
                            Some("shutdown") => { _ = tx.try_send(IpcEvent::Shutdown); return; }
                            Some("title") => {
                                if let Some(name) = v.get("name").and_then(|n| n.as_str()) {
                                    _ = tx.try_send(IpcEvent::Title(name.to_owned()));
                                }
                            }
                            _ => {}
                        }
                    }
                    Err(_) => return, // 连接断开
                }
            }
        });

        // 后台写入 task（消费 write_tx  channel）
        tokio::spawn(async move {
            while let Some(data) = write_rx.recv().await {
                if crate::ipc::write_frame(&mut writer, &data).await.is_err() {
                    break;
                }
            }
        });

        // 6. TUI
        enable_raw_mode()?;
        let mut stdout = std::io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;
        terminal.clear()?;

        let mut input_text = String::new();
        let mut scroll_offset: usize = 0;
        let mut running = true;
        let mut toolbar = ToolbarState::new();
        let mut input_focused = true; // Tab 切换工具栏↔输入

        let tui_result: Result<(), Box<dyn std::error::Error>> = (|| {
            while running {
                // 处理 IPC 事件（非阻塞）
                while let Ok(event) = rx.try_recv() {
                    match event {
                        IpcEvent::Message { sender, text, time } => {
                            messages.push(crate::app::Message {
                                dir: "Received".into(), sender, text, time, room_id: None,
                            });
                            scroll_offset = 0;
                        }
                        IpcEvent::System(text) => {
                            messages.push(crate::app::Message {
                                dir: "System".into(), sender: String::new(), text, time: String::new(), room_id: None,
                            });
                            scroll_offset = 0;
                        }
                        IpcEvent::Title(name) => { window_title = name; }
                        IpcEvent::Shutdown => { running = false; }
                    }
                }
                if !running { break; }

                // 键盘/鼠标
                if event::poll(std::time::Duration::from_millis(50))? {
                    match event::read()? {
                        Event::Mouse(mouse) => {
                            match mouse.kind {
                                MouseEventKind::Down(_) => {
                                    if mouse.row == 0 {
                                        input_focused = false;
                                    }
                                    let term_size = crossterm::terminal::size().unwrap_or((80, 24));
                                    if mouse.row >= term_size.1.saturating_sub(3) {
                                        input_focused = true;
                                    }
                                }
                                MouseEventKind::ScrollDown => {
                                    let total = messages.len();
                                    if total > 0 { scroll_offset = scroll_offset.saturating_add(1).min(total.saturating_sub(1)); }
                                }
                                MouseEventKind::ScrollUp => {
                                    scroll_offset = scroll_offset.saturating_sub(1);
                                }
                                _ => {}
                            }
                        }
                        Event::Key(key)
                            if (key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat) => {
                                match key.code {
                                    KeyCode::Esc => {
                                        if input_focused && !input_text.is_empty() {
                                            input_text.clear();
                                        } else {
                                            running = false;
                                        }
                                    }
                                    KeyCode::Char('c') if key.modifiers == KeyModifiers::CONTROL => { running = false; }
                                    KeyCode::Tab => { input_focused = !input_focused; }

                                    // ── 输入模式 ──
                                    KeyCode::Enter if input_focused => {
                                        let text = input_text.trim().to_owned();
                                        if !text.is_empty() {
                                            let send_msg = serde_json::json!({"type": "send", "text": text});
                                            _ = write_tx.try_send(serde_json::to_vec(&send_msg).unwrap());
                                            messages.push(crate::app::Message {
                                                dir: "Sent".into(), sender: "我".into(),
                                                text: text.clone(), time: now_time(), room_id: None,
                                            });
                                            input_text.clear();
                                            scroll_offset = 0;
                                        }
                                    }
                                    KeyCode::Char(c) if input_focused => { input_text.push(c); }
                                    KeyCode::Backspace if input_focused => { input_text.pop(); }
                                    KeyCode::Up if input_focused => {
                                        let total = messages.len();
                                        if total > 0 { scroll_offset = scroll_offset.saturating_add(1).min(total.saturating_sub(1)); }
                                    }
                                    KeyCode::Down if input_focused => {
                                        scroll_offset = scroll_offset.saturating_sub(1);
                                    }

                                    // ── 工具栏模式 ──
                                    KeyCode::Enter if !input_focused => {
                                        let action = if is_room {
                                            match toolbar.selected {
                                                0 => "invite",
                                                1 => "file",
                                                2 => "room_files",
                                                3 => "disconnect",
                                                4 => "room_settings",
                                                5 => "settings",
                                                _ => "",
                                            }
                                        } else {
                                            match toolbar.selected {
                                                0 => "file",
                                                1 => "safety",
                                                2 => "disconnect",
                                                3 => "settings",
                                                _ => "",
                                            }
                                        };
                                        if action == "disconnect" {
                                            running = false;
                                        } else if !action.is_empty() {
                                            let ta = serde_json::json!({"type": "toolbar", "action": action});
                                            _ = write_tx.try_send(serde_json::to_vec(&ta).unwrap());
                                        }
                                    }
                                    KeyCode::Left | KeyCode::Char('h') if !input_focused => { toolbar.left(); }
                                    KeyCode::Right | KeyCode::Char('l') if !input_focused => { toolbar.right(is_room); }

                                    _ => {}
                                }
                            }                        _ => {}                }
                }

                // 渲染
                terminal.draw(|f| {
                    render_chat_window(f, &ChatWindowCtx {
                        messages: &messages,
                        input_text: &input_text,
                        title: &window_title,
                        scroll_offset,
                        toolbar: &toolbar,
                        is_room,
                        input_focused,
                    });
                })?;
            }
            Ok(())
        })();

        _ = disable_raw_mode();
        _ = execute!(terminal.backend_mut(), DisableMouseCapture, LeaveAlternateScreen);
        _ = terminal.show_cursor();
        let close_msg = serde_json::json!({"type": "close"});
        _ = write_tx.try_send(serde_json::to_vec(&close_msg).unwrap());
        tui_result
    })
}

// ── 渲染 ──

struct ChatWindowCtx<'a> {
    messages: &'a [crate::app::Message],
    input_text: &'a str,
    title: &'a str,
    scroll_offset: usize,
    toolbar: &'a ToolbarState,
    is_room: bool,
    input_focused: bool,
}

fn render_chat_window(f: &mut Frame, ctx: &ChatWindowCtx<'_>) {
    let area = f.area();
    let main_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // 工具栏
            Constraint::Min(1),    // 消息
            Constraint::Length(3), // 输入
        ])
        .split(area);

    // ── 工具栏 ──
    let button_keys: &[&str] = if ctx.is_room {
        &["[邀请]", "[文件]", "[群文件]", "[断开]", "[房间]", "[设置]"]
    } else {
        &["[文件]", "[安全码]", "[断开]", "[设置]"]
    };
    let mut spans: Vec<Span> = Vec::new();
    let sep = Span::styled(" │ ", Style::default().fg(theme::BORDER_SUBTLE));
    for (i, label) in button_keys.iter().enumerate() {
        if i > 0 {
            spans.push(sep.clone());
        }
        let style = if !ctx.input_focused {
            if i == ctx.toolbar.selected {
                Style::default()
                    .fg(theme::ACCENT_GLOW)
                    .add_modifier(Modifier::REVERSED)
            } else {
                Style::default().fg(theme::TEXT_SECONDARY)
            }
        } else {
            Style::default().fg(theme::TEXT_MUTED)
        };
        spans.push(Span::styled(*label, style));
    }
    let toolbar_line = Line::from(spans);
    f.render_widget(
        Paragraph::new(toolbar_line).style(Style::default().bg(theme::BG_SURFACE)),
        *main_layout.first().expect("layout has 3 rows"),
    );

    // ── 消息列表 ──
    let title_text = if ctx.title.is_empty() {
        " 聊天 ".to_owned()
    } else {
        format!(" {} ", ctx.title)
    };
    let msg_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(title_text);
    let inner = msg_block.inner(*main_layout.get(1).expect("layout has 3 rows"));

    let mut lines: Vec<Line> = Vec::new();
    for msg in ctx.messages {
        match msg.dir.as_str() {
            "System" => {
                lines.push(Line::from(Span::styled(
                    format!("══ {} ══", msg.text),
                    Style::default()
                        .fg(theme::MSG_SYSTEM)
                        .add_modifier(Modifier::ITALIC),
                )));
            }
            _ => {
                let is_me = msg.dir == "Sent";
                let sender_color = if is_me {
                    theme::ACCENT_GLOW
                } else {
                    theme::TEXT_PRIMARY
                };
                let prefix = if is_me { "我" } else { &msg.sender };
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", msg.time),
                        Style::default().fg(theme::TEXT_MUTED),
                    ),
                    Span::styled(
                        format!("{prefix} "),
                        Style::default()
                            .fg(sender_color)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(&msg.text, Style::default().fg(theme::TEXT_PRIMARY)),
                ]));
            }
        }
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "暂无消息",
            Style::default().fg(theme::TEXT_MUTED),
        )));
    }
    let visible_lines = usize::from(inner.height).saturating_sub(1);
    let max_scroll = lines.len().saturating_sub(visible_lines);
    let scroll = ctx.scroll_offset.min(max_scroll);
    f.render_widget(
        Paragraph::new(lines)
            .block(msg_block)
            .scroll((u16::try_from(scroll).unwrap_or(u16::MAX), 0))
            .wrap(Wrap { trim: false }),
        *main_layout.get(1).expect("layout has 3 rows"),
    );

    // ── 输入栏 ──
    let border_color = if ctx.input_focused {
        theme::ACCENT_GLOW
    } else {
        theme::BORDER_SUBTLE
    };
    let input_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(format!(
            " {} ",
            if ctx.input_focused {
                "输入 (Tab切换工具栏)"
            } else {
                "输入"
            }
        ));
    f.render_widget(
        Paragraph::new(ctx.input_text.to_owned())
            .block(input_block)
            .style(Style::default().fg(theme::TEXT_PRIMARY)),
        *main_layout.get(2).expect("layout has 3 rows"),
    );
}

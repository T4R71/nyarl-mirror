use crate::app::App;
use crate::ui::l10n;
use crate::ui::term::{PanelFocus, TuiState};
use crate::ui::theme;

use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
    Frame,
};

/// 渲染消息列表
pub fn render_messages(
    f: &mut Frame,
    area: Rect,
    app: &mut App,
    tui: &mut TuiState,
    focused: bool,
) {
    let border_color = if focused {
        theme::ACCENT_GLOW
    } else {
        theme::BORDER_SUBTLE
    };

    let title = if tui.dialogs.show_room_chat {
        if let Some(idx) = app.room.selected_room {
            if let Some((_rid, name)) = app.room.rooms.get(idx) {
                format!(" {} ", l10n::tr_fmt1("panel_room_chat_title", name))
            } else {
                format!(" {} ", l10n::tr("messages"))
            }
        } else {
            format!(" {} ", l10n::tr("messages"))
        }
    } else if app.net.has_1v1 {
        let peer = if app.net.peer_id_hex.len() >= 12 {
            &app.net.peer_id_hex[..12]
        } else {
            &app.net.peer_id_hex
        };
        format!(" {} ", l10n::tr_fmt1("panel_1v1_title", &peer))
    } else {
        format!(" {} ", l10n::tr("messages"))
    };

    let block = Block::default()
        .borders(Borders::TOP | Borders::LEFT | Borders::RIGHT)
        .border_style(Style::default().fg(border_color))
        .title(title);

    let inner = block.inner(area);

    // 构建消息行
    let mut lines: Vec<Line> = Vec::new();

    for (i, msg) in app.ui.messages.iter().enumerate() {
        let is_system = msg.dir == "System";

        if is_system {
            let line = Line::from(Span::styled(
                format!("══ {} ══", msg.text),
                Style::default()
                    .fg(theme::MSG_SYSTEM)
                    .add_modifier(Modifier::ITALIC),
            ));
            lines.push(line);
        } else {
            let sender = &msg.sender;

            // 反 OCR：检查该行是否在鼠标拖选范围内
            let row = area
                .y
                .saturating_add(1)
                .saturating_add(u16::try_from(i).unwrap_or(u16::MAX));
            let is_revealed = if tui.mouse_down {
                if let (Some(start), Some(cur)) = (tui.mouse_start, tui.mouse_current) {
                    let min_row = start.1.min(cur.1);
                    let max_row = start.1.max(cur.1);
                    row >= min_row && row <= max_row
                } else {
                    false
                }
            } else {
                false
            };

            let text_display = if is_revealed {
                msg.text.clone()
            } else {
                theme::obfuscate_message(&msg.text)
            };

            let is_me = msg.dir == "Sent";
            let sender_color = if is_me {
                theme::ACCENT_GLOW
            } else {
                theme::TEXT_PRIMARY
            };
            let prefix = if is_me { l10n::tr("me") } else { sender };

            let time_span = Span::styled(
                format!("[{}] ", msg.time),
                Style::default().fg(theme::TEXT_MUTED),
            );
            let sender_span = Span::styled(
                format!("{prefix} "),
                Style::default()
                    .fg(sender_color)
                    .add_modifier(Modifier::BOLD),
            );
            let text_span = Span::styled(text_display, Style::default().fg(theme::TEXT_PRIMARY));

            lines.push(Line::from(vec![time_span, sender_span, text_span]));
        }
    }

    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            l10n::tr("no_messages"),
            Style::default().fg(theme::TEXT_MUTED),
        )));
    }

    let messages_len = lines.len();
    let inner_h = usize::from(inner.height);
    let scroll = tui
        .messages_scroll
        .min(messages_len.saturating_sub(inner_h));

    let p = Paragraph::new(lines)
        .block(block)
        .scroll((u16::try_from(scroll).unwrap_or(u16::MAX), 0))
        .wrap(Wrap { trim: false });

    f.render_widget(p, area);
}

/// 渲染输入栏
pub fn render_input(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState, focused: bool) {
    let border_color = if focused {
        theme::ACCENT_GLOW
    } else {
        theme::BORDER_SUBTLE
    };

    let indicator = if tui.dialogs.show_room_chat {
        l10n::tr("input_room_chat")
    } else {
        l10n::tr("input_label")
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(format!(" {indicator} "));

    let display_text = if tui.dialogs.show_room_chat {
        app.ui.room_input_text.clone()
    } else {
        app.ui.input_text.clone()
    };

    let p = Paragraph::new(display_text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, area);
}

pub fn render_toolbar(
    f: &mut Frame,
    area: Rect,
    _app: &mut App,
    tui: &mut TuiState,
    focused: bool,
) {
    let border_color = if focused {
        theme::ACCENT_GLOW
    } else {
        theme::BORDER_SUBTLE
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(format!(" {} ", crate::ui::l10n::tr("nav_title")));

    let inner = block.inner(area);
    let button_keys: &[&str] = &[
        "toolbar_rooms",
        "toolbar_connect",
        "toolbar_create",
        "toolbar_settings",
    ];
    let mut lines: Vec<Line> = Vec::new();

    tui.toolbar_button_rects.clear();
    for (i, key) in button_keys.iter().enumerate() {
        let is_active = match i {
            0 => tui.show_rooms_view,
            1 => tui.dialogs.show_connect_popup,
            2 => tui.dialogs.show_create_room,
            3 => tui.dialogs.show_settings,
            _ => false,
        };
        let selected = i == tui.toolbar_selected && focused;
        let text = crate::ui::l10n::tr(key);
        let prefix = if selected || (is_active && !focused) {
            "▶ "
        } else {
            "  "
        };
        let label = format!("{prefix}{text}");

        let style = if selected || (is_active && !focused) {
            Style::default()
                .fg(theme::ACCENT_GLOW)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else if focused {
            Style::default().fg(theme::TEXT_SECONDARY)
        } else {
            Style::default().fg(theme::TEXT_MUTED)
        };
        lines.push(Line::from(Span::styled(label, style)));

        // 存储每个按钮的 Y 坐标 (行)
        let btn_y = inner.y.saturating_add(u16::try_from(i).unwrap_or(u16::MAX));
        tui.toolbar_button_rects
            .push((btn_y, btn_y.saturating_add(1)));
    }

    let p = Paragraph::new(lines)
        .block(block)
        .style(Style::default().bg(theme::BG_SURFACE));
    f.render_widget(p, area);
}

/// 返回当前状态下工具栏的按钮数量
pub fn toolbar_button_count(_app: &App, _tui: &TuiState) -> usize {
    4
}

/// 处理工具栏按钮的 Enter 事件（始终使用 launcher 模式）
pub fn handle_toolbar_enter(_app: &mut App, tui: &mut TuiState) {
    // 先关闭所有面板（包括群组列表）
    tui.dialogs.show_settings = false;
    tui.dialogs.show_create_room = false;
    tui.dialogs.show_join_room = false;
    tui.dialogs.show_connect_popup = false;
    tui.dialogs.show_relay_popup = false;
    tui.dialogs.show_disconnect_popup = false;
    tui.dialogs.show_safety_popup = false;
    tui.dialogs.show_room_settings = false;
    tui.dialogs.show_file_input = false;
    tui.dialogs.show_room_file_list = false;
    tui.show_rooms_view = false;

    let use_tor = crate::store::config::AppConfig::load().use_tor;
    crate::dlog!(
        "[TUI] handle_toolbar_enter called, toolbar_selected={}",
        tui.toolbar_selected
    );
    match tui.toolbar_selected {
        0 => {
            crate::dlog!("[TUI] handle_toolbar_enter: opening rooms_view");
            tui.show_rooms_view = true;
            tui.focused_panel = PanelFocus::Rooms;
        }
        1 => {
            crate::dlog!("[TUI] handle_toolbar_enter: opening connect_popup");
            tui.dialogs.show_connect_popup = true;
            tui.dialogs.connect_use_tor = use_tor;
            tui.focused_panel = PanelFocus::Rooms;
        }
        2 => {
            crate::dlog!("[TUI] handle_toolbar_enter: opening create_room");
            tui.dialogs.show_create_room = true;
            tui.room_form.create_room_error.clear();
            tui.room_form.create_room_use_tor = use_tor;
            tui.focused_panel = PanelFocus::Rooms;
        }
        3 => {
            crate::dlog!("[TUI] handle_toolbar_enter: opening settings");
            tui.dialogs.show_settings = true;
            tui.dialogs.connect_use_tor = use_tor;
            tui.focused_panel = PanelFocus::Rooms;
        }
        _ => {}
    }
}

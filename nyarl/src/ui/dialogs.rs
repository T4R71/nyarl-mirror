use crate::app::App;
use crate::store::config::AppConfig;
use crate::ui::l10n;
use crate::ui::term::state::TuiState;
use crate::ui::theme;

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};

/// 渲染选项列表：每项一行，选中项高亮
fn render_list_rows(f: &mut Frame, inner: Rect, items: &[String], selected: usize, focused: bool) {
    let hl = Style::default()
        .fg(theme::ACCENT_GLOW)
        .add_modifier(Modifier::BOLD | Modifier::REVERSED);
    let normal = Style::default().fg(theme::TEXT_PRIMARY);

    let lines: Vec<Line> = items
        .iter()
        .enumerate()
        .map(|(i, text)| {
            let style = if focused && i == selected { hl } else { normal };
            Line::from(Span::styled(format!("  {text}"), style))
        })
        .collect();

    f.render_widget(Paragraph::new(lines), inner);
}

/// 渲染选项列表，跳过空字符串项（空字符串渲染为空行但不可选中）
fn render_list_rows_skip_empty(
    f: &mut Frame,
    inner: Rect,
    items: &[String],
    selected: usize,
    focused: bool,
) {
    let hl = Style::default()
        .fg(theme::ACCENT_GLOW)
        .add_modifier(Modifier::BOLD | Modifier::REVERSED);
    let normal = Style::default().fg(theme::TEXT_PRIMARY);

    let mut visible_idx = 0usize;
    let lines: Vec<Line> = items
        .iter()
        .map(|text| {
            if text.is_empty() {
                Line::from(Span::raw(""))
            } else {
                let is_selected = focused && visible_idx == selected;
                visible_idx = visible_idx.saturating_add(1);
                let style = if is_selected { hl } else { normal };
                Line::from(Span::styled(format!("  {text}"), style))
            }
        })
        .collect();

    f.render_widget(Paragraph::new(lines), inner);
}

/// Helper to create a centered popup area
fn popup_area(area: Rect, percent_x: u16, percent_y: u16) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(
                (area
                    .height
                    .saturating_mul(100_u16.saturating_sub(percent_y)))
                    / 200,
            ),
            Constraint::Length((area.height.saturating_mul(percent_y)) / 100),
            Constraint::Length(
                (area
                    .height
                    .saturating_mul(100_u16.saturating_sub(percent_y)))
                    / 200,
            ),
        ])
        .split(area);

    let horizontal_layout = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(
                (area.width.saturating_mul(100_u16.saturating_sub(percent_x))) / 200,
            ),
            Constraint::Length((area.width.saturating_mul(percent_x)) / 100),
            Constraint::Length(
                (area.width.saturating_mul(100_u16.saturating_sub(percent_x))) / 200,
            ),
        ])
        .split(*popup_layout.get(1).expect("popup has 2 rows"));
    *horizontal_layout
        .get(1)
        .expect("horizontal layout has 2 cols")
}

fn popup_area_with_min(area: Rect, percent_x: u16, percent_y: u16, min_w: u16, min_h: u16) -> Rect {
    let popup = popup_area(area, percent_x, percent_y);
    let width = popup.width.max(min_w).min(area.width);
    let height = popup.height.max(min_h).min(area.height);

    Rect {
        x: area.x.saturating_add(area.width.saturating_sub(width) / 2),
        y: area
            .y
            .saturating_add(area.height.saturating_sub(height) / 2),
        width,
        height,
    }
}

/// 设置弹窗（可编辑）
pub fn render_settings_popup(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState) {
    let popup = popup_area(area, 55, 50);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(
            " {} ({}) ",
            l10n::tr("settings_title"),
            l10n::tr("settings_popup_hint")
        ))
        .style(Style::default().bg(theme::BG_SURFACE));

    let cursor = |field: usize| {
        if tui.dialogs.settings_edit_field == field {
            " ►"
        } else {
            "  "
        }
    };

    let comp_str: String = if app.cfg.cfg_compression {
        app.cfg.cfg_compression_level.clone()
    } else {
        l10n::tr("settings_off").to_owned()
    };
    let device_lock_str = if app.cfg.cfg_device_lock {
        l10n::tr("settings_on")
    } else {
        l10n::tr("settings_off_val")
    };
    let tpm_str = if app.cfg.cfg_pin_enabled {
        l10n::tr("settings_on")
    } else {
        l10n::tr("settings_off_val")
    };
    let tpm_avail = if crate::auth::tpm::is_tpm_available() {
        l10n::tr("settings_tpm_available")
    } else {
        l10n::tr("settings_tpm_na")
    };

    let text = format!(
        "{}{}  {}\n\n{}{} {}\n\n{}{} {}\n\n{}{}{}{}\n\n\n{}{}",
        cursor(0),
        l10n::tr("port"),
        app.cfg.cfg_port_str,
        cursor(1),
        "{}:",
        l10n::tr("compression"),
        comp_str,
        cursor(2),
        l10n::tr("settings_device_lock"),
        device_lock_str,
        cursor(3),
        l10n::tr("settings_tpm_bind"),
        tpm_str,
        tpm_avail,
        l10n::tr("settings_save_hint"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, popup);
}

/// 内联渲染设置面板（替换右侧房间列表区域）
pub fn render_settings_inline(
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
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(format!(" {} (Esc 关闭) ", l10n::tr("settings_title")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let comp_str: String = if app.cfg.cfg_compression {
        app.cfg.cfg_compression_level.clone()
    } else {
        l10n::tr("settings_off").to_owned()
    };
    let device_lock_str = if app.cfg.cfg_device_lock {
        l10n::tr("settings_on")
    } else {
        l10n::tr("settings_off_val")
    };
    let tpm_str = if app.cfg.cfg_pin_enabled {
        l10n::tr("settings_on")
    } else {
        l10n::tr("settings_off_val")
    };
    let tpm_avail = if crate::auth::tpm::is_tpm_available() {
        l10n::tr("settings_tpm_available")
    } else {
        l10n::tr("settings_tpm_na")
    };
    let tor_ready = crate::network::tor::is_tor_ready();
    let use_tor_str = if tor_ready {
        if crate::store::config::AppConfig::load().use_tor {
            l10n::tr("settings_on")
        } else {
            l10n::tr("settings_off_val")
        }
    } else {
        l10n::tr("settings_tor_na")
    };
    let tor_label = if tor_ready {
        l10n::tr("settings_use_tor_1v1")
    } else {
        l10n::tr("settings_use_tor_na")
    };
    let lang_str = if app.cfg.cfg_lang == 1 {
        "English"
    } else {
        "中文"
    };
    let username_str = if app.cfg.cfg_username.is_empty() {
        l10n::tr("not_set")
    } else {
        app.cfg.cfg_username.as_str()
    };
    let download_str = if app.cfg.cfg_download_dir.is_empty() {
        "downloads"
    } else {
        app.cfg.cfg_download_dir.as_str()
    };
    let storage_str = if app.cfg.cfg_storage_dir.is_empty() {
        "vault"
    } else {
        app.cfg.cfg_storage_dir.as_str()
    };
    let tor_bridge_str = if app.cfg.cfg_tor_bridge.is_empty() {
        l10n::tr("empty")
    } else {
        &app.cfg.cfg_tor_bridge[..app.cfg.cfg_tor_bridge.len().min(40)]
    };

    let items: Vec<String> = vec![
        format!("{}  {}", l10n::tr("port"), app.cfg.cfg_port_str),
        format!("{}: {}", l10n::tr("compression"), comp_str),
        format!("{} {}", l10n::tr("settings_device_lock"), device_lock_str),
        format!(
            "{} {} {}",
            l10n::tr("settings_tpm_bind"),
            tpm_str,
            tpm_avail
        ),
        format!("{} {}", tor_label, use_tor_str),
        format!("{} {}", l10n::tr("settings_username"), username_str),
        format!("{} {}", l10n::tr("lang"), lang_str),
        format!("{} {}", l10n::tr("settings_tor_bridge"), tor_bridge_str),
        format!("{} {}", l10n::tr("settings_download_dir"), download_str),
        format!("{} {}", l10n::tr("settings_storage_dir"), storage_str),
    ];
    render_list_rows(f, inner, &items, tui.dialogs.settings_edit_field, focused);

    // F5 提示
    let hint_y = inner
        .y
        .saturating_add(u16::try_from(items.len()).unwrap_or(u16::MAX));
    let hint_area = Rect::new(inner.x, hint_y, inner.width, 1);
    let hint = Paragraph::new(Span::styled(
        format!("  F5 {}", l10n::tr("settings_save_hint")),
        Style::default().fg(theme::TEXT_MUTED),
    ));
    f.render_widget(hint, hint_area);
}

/// 内联渲染创建房间（替换右侧房间列表区域）
pub fn render_create_room_inline(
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
        .title(format!(" {} (Esc 关闭) ", l10n::tr("create_room_title")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let inner = block.inner(area);
    f.render_widget(block, area);

    // 输入框（索引 0）
    let label_style = if focused && tui.room_form.create_room_focus == 0 {
        Style::default()
            .fg(theme::ACCENT_GLOW)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED)
    } else {
        Style::default().fg(theme::TEXT_PRIMARY)
    };
    let value_style = Style::default().fg(theme::TEXT_PRIMARY);
    let input_block = Block::default()
        .borders(Borders::ALL)
        .border_style(
            Style::default().fg(if focused && tui.room_form.create_room_focus == 0 {
                theme::ACCENT_GLOW
            } else {
                theme::BORDER_SUBTLE
            }),
        );
    let input_text = if tui.room_form.create_room_name.is_empty() {
        l10n::tr("create_code_empty")
    } else {
        tui.room_form.create_room_name.as_str()
    };
    let input_area = Rect::new(inner.x, inner.y, inner.width, 3);
    let label = format!("{}: ", l10n::tr("create_code_label"));
    let input_line = Line::from(vec![
        Span::styled(label, label_style),
        Span::styled(input_text, value_style),
    ]);
    let input_p = Paragraph::new(input_line).block(input_block);
    f.render_widget(input_p, input_area);

    if !tui.room_form.create_room_error.is_empty() {
        let error_area = Rect::new(inner.x, inner.y.saturating_add(3), inner.width, 1);
        let error = Paragraph::new(tui.room_form.create_room_error.as_str())
            .style(Style::default().fg(theme::WARNING_RED));
        f.render_widget(error, error_area);
    }

    // 选项列表（索引 1-4）
    let tor_ready = crate::network::tor::is_tor_ready();
    let tor_check = if tor_ready {
        if tui.room_form.create_room_use_tor {
            "[✓]"
        } else {
            "[ ]"
        }
    } else {
        "[✗] ⚠"
    };
    let tor_label = if tor_ready {
        l10n::tr("settings_use_tor_relay")
    } else {
        l10n::tr("settings_tor_na")
    };

    let list_items: Vec<String> = vec![
        format!(
            "{}: {}",
            l10n::tr("room_policy_label"),
            match tui.room_form.create_room_invite_policy {
                1 => "所有人可邀请",
                _ => "仅创建者可邀请",
            }
        ),
        format!(
            "{}: {}",
            l10n::tr("room_approval_label"),
            if tui.room_form.create_room_approval {
                l10n::tr("settings_yes")
            } else {
                l10n::tr("settings_no")
            }
        ),
        format!("{} {}", tor_check, tor_label),
        String::new(),
        format!("[ {} ]", l10n::tr("confirm_button")),
    ];
    let list_area = Rect::new(
        inner.x,
        inner.y.saturating_add(5),
        inner.width,
        inner.height.saturating_sub(5),
    );
    let list_focused = focused && tui.room_form.create_room_focus != 0;
    render_list_rows_skip_empty(
        f,
        list_area,
        &list_items,
        tui.room_form.create_room_focus.saturating_sub(1),
        list_focused,
    );
}

/// 内联渲染加入房间（替换右侧房间列表区域）
pub fn render_join_room_inline(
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
        .title(format!(" {} (Esc 关闭) ", l10n::tr("join_room_title")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let inner = block.inner(area);
    f.render_widget(block, area);

    // 输入框（索引 0）
    let label_style = if focused && tui.room_form.join_room_focus == 0 {
        Style::default()
            .fg(theme::ACCENT_GLOW)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED)
    } else {
        Style::default().fg(theme::TEXT_PRIMARY)
    };
    let value_style = Style::default().fg(theme::TEXT_PRIMARY);
    let input_block = Block::default()
        .borders(Borders::ALL)
        .border_style(
            Style::default().fg(if focused && tui.room_form.join_room_focus == 0 {
                theme::ACCENT_GLOW
            } else {
                theme::BORDER_SUBTLE
            }),
        );
    let input_area = Rect::new(inner.x, inner.y, inner.width, 3);
    let label = format!("{}: ", l10n::tr("invite_code_label"));
    let input_line = Line::from(vec![
        Span::styled(label, label_style),
        Span::styled(&tui.room_form.join_room_id, value_style),
    ]);
    let input_p = Paragraph::new(input_line).block(input_block);
    f.render_widget(input_p, input_area);

    if !tui.room_form.join_room_error.is_empty() {
        let error_area = Rect::new(inner.x, inner.y.saturating_add(3), inner.width, 1);
        let error = Paragraph::new(tui.room_form.join_room_error.as_str())
            .style(Style::default().fg(theme::WARNING_RED));
        f.render_widget(error, error_area);
    }

    // 选项列表（索引 1-2）
    let tor_ready = crate::network::tor::is_tor_ready();
    let tor_check = if tor_ready {
        if tui.room_form.join_room_use_tor {
            "[✓]"
        } else {
            "[ ]"
        }
    } else {
        "[✗] ⚠"
    };
    let tor_label = if tor_ready {
        l10n::tr("settings_use_tor_relay")
    } else {
        l10n::tr("settings_tor_na")
    };

    let list_items: Vec<String> = vec![
        format!("{} {}", tor_check, tor_label),
        String::new(),
        format!("[ {} ]", l10n::tr("confirm_button")),
    ];
    let list_area = Rect::new(
        inner.x,
        inner.y.saturating_add(5),
        inner.width,
        inner.height.saturating_sub(5),
    );
    let list_focused = focused && tui.room_form.join_room_focus != 0;
    render_list_rows_skip_empty(
        f,
        list_area,
        &list_items,
        tui.room_form.join_room_focus.saturating_sub(1),
        list_focused,
    );
}

/// 内联渲染连接（替换右侧房间列表区域）
pub fn render_connect_inline(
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
        .title(format!(" {} (Esc 关闭) ", l10n::tr("connect")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let inner = block.inner(area);
    f.render_widget(block, area);

    // 输入框（索引 0）
    let label_style = if focused && tui.dialogs.connect_focus == 0 {
        Style::default()
            .fg(theme::ACCENT_GLOW)
            .add_modifier(Modifier::BOLD | Modifier::REVERSED)
    } else {
        Style::default().fg(theme::TEXT_PRIMARY)
    };
    let value_style = Style::default().fg(theme::TEXT_PRIMARY);
    let input_block = Block::default()
        .borders(Borders::ALL)
        .border_style(
            Style::default().fg(if focused && tui.dialogs.connect_focus == 0 {
                theme::ACCENT_GLOW
            } else {
                theme::BORDER_SUBTLE
            }),
        );
    let input_area = Rect::new(inner.x, inner.y, inner.width, 3);
    let label = format!("{}: ", l10n::tr("connect_address"));
    let input_line = Line::from(vec![
        Span::styled(label, label_style),
        Span::styled(&tui.dialogs.connect_input, value_style),
    ]);
    let input_p = Paragraph::new(input_line).block(input_block);
    f.render_widget(input_p, input_area);

    // 错误提示
    if !tui.dialogs.connect_error.is_empty() {
        let err_area = Rect::new(inner.x, inner.y.saturating_add(3), inner.width, 1);
        let err_p = Paragraph::new(Span::styled(
            format!("  ⚠ {}", tui.dialogs.connect_error),
            Style::default().fg(theme::WARNING_RED),
        ));
        f.render_widget(err_p, err_area);
    }

    // 确认按钮（索引 1）
    let list_items: Vec<String> =
        vec![String::new(), format!("[ {} ]", l10n::tr("confirm_button"))];
    let list_area = Rect::new(
        inner.x,
        inner.y.saturating_add(4),
        inner.width,
        inner.height.saturating_sub(4),
    );
    let list_focused = focused && tui.dialogs.connect_focus != 0;
    render_list_rows_skip_empty(
        f,
        list_area,
        &list_items,
        tui.dialogs.connect_focus.saturating_sub(1),
        list_focused,
    );
}

/// 内联渲染中继设置（替换右侧房间列表区域）
pub fn render_relay_inline(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} (Esc 关闭) ", l10n::tr("relay_setup")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let reason = match tui.dialogs.relay_popup_reason.as_str() {
        "create" => l10n::tr("relay_need_create"),
        "join" => l10n::tr("relay_need_join"),
        "send" => l10n::tr("relay_need_send"),
        _ => l10n::tr("relay_no_config"),
    };
    let text = format!(
        "{}\n\n{}\n\n{}",
        reason,
        l10n::tr("relay_option_settings"),
        l10n::tr("relay_open_settings_hint"),
    );
    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, area);
}

/// 内联渲染断开确认（替换右侧房间列表区域）
pub fn render_disconnect_inline(
    f: &mut Frame,
    area: Rect,
    app: &mut App,
    _tui: &mut TuiState,
    focused: bool,
) {
    let border_color = if focused {
        theme::WARNING_RED
    } else {
        theme::BORDER_SUBTLE
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(format!(
            " {} (Enter 确认 / Esc 取消) ",
            l10n::tr("popup_disconnect")
        ))
        .style(Style::default().bg(theme::BG_SURFACE));
    let has_1v1 = app.net.has_1v1;
    let has_rooms = !app.room.rooms.is_empty();
    let msg = if has_1v1 && has_rooms {
        l10n::tr("disconnect_both")
    } else if has_1v1 {
        l10n::tr("disconnect_1v1")
    } else if has_rooms {
        l10n::tr("disconnect_room")
    } else {
        l10n::tr("disconnect_none")
    };
    let text = format!(
        "{}\n\n{}\n\n{}",
        l10n::tr("disconnect_confirm"),
        msg,
        l10n::tr("disconnect_hint")
    );
    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, area);
}

/// 内联渲染安全码（替换右侧房间列表区域）
pub fn render_safety_inline(
    f: &mut Frame,
    area: Rect,
    app: &mut App,
    _tui: &mut TuiState,
    focused: bool,
) {
    let border_color = if focused {
        theme::GREEN_ACCENT
    } else {
        theme::BORDER_SUBTLE
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(format!(" {} (Esc 关闭) ", l10n::tr("popup_safety")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let text = format!(
        "{}{}\n\n{}{}\n\n{}\n\n{}",
        l10n::tr("peer_id_label"),
        app.net.peer_id_hex,
        l10n::tr("safety_code"),
        app.net.safety_code,
        l10n::tr("safety_verify_hint"),
        l10n::tr("popup_close_hint"),
    );
    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, area);
}

/// 内联渲染房间设置（替换右侧房间列表区域）
pub fn render_room_settings_inline(
    f: &mut Frame,
    area: Rect,
    app: &mut App,
    _tui: &mut TuiState,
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
        .title(format!(" {} (Esc 关闭) ", l10n::tr("popup_room_settings")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let (room_name, room_id_str) = app
        .room
        .selected_room
        .and_then(|idx| app.room.rooms.get(idx))
        .map(|(rid, name)| (name.clone(), hex::encode(rid)))
        .unwrap_or((l10n::tr("empty").to_owned(), String::new()));
    let selected_rid = app
        .room
        .selected_room
        .and_then(|idx| app.room.rooms.get(idx))
        .map(|(rid, _)| *rid);
    let has_key = selected_rid.is_some_and(|rid| app.room_has_pq_room_key(&rid));
    let tor_str = selected_rid.map_or(l10n::tr("settings_off_val"), |rid| {
        app.room_transport_label(&rid)
    });
    let text = format!(
        "{}{}\n\n{}{}...\n\n{}{}\n\n{}{}\n\n{}",
        l10n::tr("settings_name"),
        room_name,
        l10n::tr("peer_id_label"),
        if room_id_str.len() > 16 {
            &room_id_str[..16]
        } else {
            &room_id_str
        },
        l10n::tr("settings_room_crypto"),
        if has_key {
            l10n::tr("set")
        } else {
            l10n::tr("not_set")
        },
        l10n::tr("settings_use_tor_relay"),
        tor_str,
        l10n::tr("popup_close_hint"),
    );
    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, area);
}

/// 内联渲染文件输入（替换右侧房间列表区域）
pub fn render_file_input_inline(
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
        .title(format!(" {} (Esc 关闭) ", l10n::tr("popup_send_file")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let text = format!(
        "{}\n\n{}{}\n\n{}",
        l10n::tr("file_drag_hint"),
        l10n::tr("file_path_label"),
        tui.dialogs.file_input_path,
        l10n::tr("file_send_hint"),
    );
    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, area);
}

/// 内联渲染群文件列表（替换右侧房间列表区域）
pub fn render_room_file_list_inline(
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
        .title(format!(
            " {} (Esc 关闭, ↑↓ 选择) ",
            l10n::tr("popup_room_files")
        ))
        .style(Style::default().bg(theme::BG_SURFACE));
    let inner = block.inner(area);
    f.render_widget(block, area);

    // 标题行
    let title_area = Rect::new(inner.x, inner.y, inner.width, 2);
    let title_text = format!("  {}\n", l10n::tr("room_file_list_hint"));
    let title_p = Paragraph::new(Span::styled(
        title_text,
        Style::default().fg(theme::TEXT_MUTED),
    ));
    f.render_widget(title_p, title_area);

    if tui.dialogs.room_file_list_parsed.is_empty() {
        let empty_area = Rect::new(inner.x, inner.y.saturating_add(2), inner.width, 1);
        let empty_p = Paragraph::new(Span::styled(
            format!("  {}", l10n::tr("room_file_none")),
            Style::default().fg(theme::TEXT_MUTED),
        ));
        f.render_widget(empty_p, empty_area);
    } else {
        let items: Vec<String> = tui
            .dialogs
            .room_file_list_parsed
            .iter()
            .map(|entry| {
                #[expect(clippy::as_conversions)]
                let size_str = if entry.size >= 1_000_000 {
                    format!("{:.1}MB", entry.size as f64 / 1_000_000.0)
                } else if entry.size >= 1_000 {
                    format!("{:.1}KB", entry.size as f64 / 1_000.0)
                } else {
                    format!("{}B", entry.size)
                };
                let ts_str = {
                    let secs = entry.ts % 86400;
                    format!("{:02}:{:02}", secs / 3600, (secs / 60) % 60)
                };
                format!("{}  {}  {}", entry.name, size_str, ts_str)
            })
            .collect();
        let list_inner = Rect::new(
            inner.x,
            inner.y.saturating_add(2),
            inner.width,
            inner.height.saturating_sub(2),
        );
        render_list_rows(
            f,
            list_inner,
            &items,
            tui.dialogs.room_file_list_selected,
            focused,
        );
    }
}

/// 应用设置更改
pub fn apply_settings(app: &mut App) {
    let mut cfg = AppConfig::load();
    if let Ok(p) = app.cfg.cfg_port_str.parse::<u16>() {
        cfg.port = p;
    }
    cfg.compression = app.cfg.cfg_compression;
    if let Ok(l) = app.cfg.cfg_compression_level.parse::<u8>() {
        cfg.compression_level = l;
    }
    cfg.device_lock = app.cfg.cfg_device_lock;
    cfg.tpm_enabled = app.cfg.cfg_pin_enabled;
    cfg.username = app.cfg.cfg_username.clone();
    cfg.lang = if app.cfg.cfg_lang == 1 {
        "en".into()
    } else {
        "zh".into()
    };
    cfg.tor_bridge = app.cfg.cfg_tor_bridge.clone();
    cfg.download_dir = app.cfg.cfg_download_dir.clone();
    cfg.storage_dir = app.cfg.cfg_storage_dir.clone();
    cfg.save();
    crate::store::config::COMPRESSION_ENABLED
        .store(cfg.compression, std::sync::atomic::Ordering::Relaxed);
    crate::store::config::COMPRESSION_LEVEL
        .store(cfg.compression_level, std::sync::atomic::Ordering::Relaxed);
    app.add_msg(
        crate::app::MsgDir::System,
        "",
        l10n::tr("msg_settings_saved"),
    );
}

/// 创建房间弹窗
pub fn render_create_room_popup(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState) {
    let popup = popup_area(area, 40, 25);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("create_room_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let text = format!(
        "{} {}\n{} {}\n{} {}\n\n{}",
        l10n::tr("room_name_label"),
        if tui.room_form.create_room_name.is_empty() {
            l10n::tr("room_name_empty")
        } else {
            tui.room_form.create_room_name.as_str()
        },
        l10n::tr("room_policy_label"),
        match tui.room_form.create_room_invite_policy {
            1 => l10n::tr("room_policy_all"),
            _ => l10n::tr("room_policy_owner"),
        },
        l10n::tr("room_approval_label"),
        if tui.room_form.create_room_approval {
            l10n::tr("settings_yes")
        } else {
            l10n::tr("settings_no")
        },
        l10n::tr("popup_create_hint"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, popup);
}

/// 加入房间弹窗
pub fn render_join_room_popup(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState) {
    let popup = popup_area(area, 40, 25);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("join_room_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let text = format!(
        "{} {}\n\n{}",
        l10n::tr("room_id_label"),
        tui.room_form.join_room_id,
        l10n::tr("popup_join_hint"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, popup);
}

/// 连接弹窗
pub fn render_connect_popup(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState) {
    let popup = popup_area(area, 40, 20);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("connect")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let text = format!(
        "{} {}\n\n{}",
        l10n::tr("connect_address"),
        tui.dialogs.connect_input,
        l10n::tr("popup_connect_hint"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, popup);
}

/// 中继设置弹窗
pub fn render_relay_popup(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState) {
    let popup = popup_area(area, 50, 30);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("relay_setup")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let reason = match tui.dialogs.relay_popup_reason.as_str() {
        "create" => l10n::tr("relay_need_create"),
        "join" => l10n::tr("relay_need_join"),
        "send" => l10n::tr("relay_need_send"),
        _ => l10n::tr("relay_no_config"),
    };

    let text = format!(
        "{}\n\n{}\n\n{}",
        reason,
        l10n::tr("relay_option_settings"),
        l10n::tr("relay_open_settings_hint"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, popup);
}

pub fn render_tor_fallback_popup(f: &mut Frame, area: Rect) {
    let popup = popup_area(area, 55, 30);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::WARNING_RED))
        .title(format!(" {} ", l10n::tr("tor_unavailable")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let text = format!(
        "{}\n\n{}\n\n{}\n{}",
        l10n::tr("tor_bootstrap_failed"),
        l10n::tr("tor_direct_warn"),
        l10n::tr("tor_fallback_action"),
        l10n::tr("tor_exit_action"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, popup);
}

/// 执行创建房间弹窗确认。成功返回 true，失败返回 false。
pub fn do_create_room_dialog(app: &mut App, tui: &mut TuiState) -> bool {
    let input = tui.room_form.create_room_name.trim().to_owned();
    if input.is_empty() {
        tui.room_form.create_room_error = l10n::tr("create_code_empty_hint").to_owned();
        app.add_msg(
            crate::app::MsgDir::System,
            "",
            l10n::tr("create_code_empty_hint"),
        );
        return false;
    }
    match crate::format::parse_room_invite(&input) {
        Ok(crate::format::ParsedRoomCode::DevelopmentCreate(capability)) => {
            tui.room_form.create_room_error.clear();
            let room_name = crate::ui::l10n::random_room_name(crate::ui::l10n::is_en());
            crate::service::room::create_room(
                app,
                &capability,
                &room_name,
                u8::try_from(tui.room_form.create_room_invite_policy).unwrap_or(0),
                tui.room_form.create_room_approval,
            );
            tui.dialogs.show_create_room = false;
            tui.room_form.create_room_name.clear();
            app.add_msg(crate::app::MsgDir::System, "", l10n::tr("create_room_sent"));
            tui.dialogs.show_success_popup = true;
            tui.dialogs.success_popup_msg = l10n::tr("create_room_sent").to_owned();
            true
        }
        Ok(_) => {
            tui.room_form.create_room_error = l10n::tr("create_code_not_create").to_owned();
            app.add_msg(
                crate::app::MsgDir::System,
                "",
                l10n::tr("create_code_not_create"),
            );
            false
        }
        Err(e) => {
            tui.room_form.create_room_error = format!(
                "{}: {}",
                l10n::tr("create_code_invalid"),
                e
            );
            app.add_msg(
                crate::app::MsgDir::System,
                "",
                &format!("{}: {}", l10n::tr("create_code_invalid"), e),
            );
            false
        }
    }
}

/// 执行加入房间弹窗确认。成功返回 true，失败返回 false。
pub fn do_join_room_dialog(app: &mut App, tui: &mut TuiState) -> bool {
    let input = tui.room_form.join_room_id.trim().to_owned();
    if input.is_empty() {
        tui.room_form.join_room_error = l10n::tr("invite_code_empty_hint").to_owned();
        app.add_msg(
            crate::app::MsgDir::System,
            "",
            l10n::tr("invite_code_empty_hint"),
        );
        return false;
    }
    match crate::format::parse_room_invite(&input) {
        Ok(crate::format::ParsedRoomCode::DevelopmentInvite(invite)) => {
            tui.room_form.join_room_error.clear();
            crate::service::room::join_room(app, invite);
            tui.dialogs.show_join_room = false;
            tui.room_form.join_room_id.clear();
            app.add_msg(crate::app::MsgDir::System, "", l10n::tr("join_room_sent"));
            tui.dialogs.show_success_popup = true;
            tui.dialogs.success_popup_msg = l10n::tr("join_room_sent").to_owned();
            return true;
        }
        Ok(_) => {
            tui.room_form.join_room_error = l10n::tr("invite_code_not_invite").to_owned();
            app.add_msg(
                crate::app::MsgDir::System,
                "",
                l10n::tr("invite_code_not_invite"),
            );
        }
        Err(e) => {
            tui.room_form.join_room_error = format!(
                "{}: {}",
                l10n::tr("invite_code_invalid"),
                e
            );
            app.add_msg(
                crate::app::MsgDir::System,
                "",
                &format!("{}: {}", l10n::tr("invite_code_invalid"), e),
            );
        }
    }
    false
}

/// 渲染成功提示弹窗
pub fn render_success_popup(f: &mut Frame, area: Rect, tui: &mut TuiState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::GREEN_ACCENT))
        .title(" ✓ ")
        .style(Style::default().bg(theme::BG_SURFACE));
    let text = format!(
        "\n  {}\n\n  [Enter/Esc] {}",
        tui.dialogs.success_popup_msg,
        l10n::tr("popup_close_hint")
    );
    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    let popup = popup_area(area, 40, 20);
    f.render_widget(Clear, popup);
    f.render_widget(p, popup);
}

/// 断开连接确认弹窗
pub fn render_disconnect_popup(f: &mut Frame, area: Rect, app: &mut App, _tui: &mut TuiState) {
    let popup = popup_area(area, 40, 20);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::WARNING_RED))
        .title(format!(" {} ", l10n::tr("popup_disconnect")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let has_1v1 = app.net.has_1v1;
    let has_rooms = !app.room.rooms.is_empty();

    let msg = if has_1v1 && has_rooms {
        l10n::tr("disconnect_both")
    } else if has_1v1 {
        l10n::tr("disconnect_1v1")
    } else if has_rooms {
        l10n::tr("disconnect_room")
    } else {
        l10n::tr("disconnect_none")
    };

    let text = format!(
        "{}\n\n{}\n\n{}",
        l10n::tr("disconnect_confirm"),
        msg,
        l10n::tr("disconnect_hint"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, popup);
}

/// 安全码弹窗
pub fn render_safety_popup(f: &mut Frame, area: Rect, app: &mut App, _tui: &mut TuiState) {
    let popup = popup_area(area, 50, 25);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::GREEN_ACCENT))
        .title(format!(" {} ", l10n::tr("popup_safety")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let text = format!(
        "{} {}\n\n{} {}\n\n{}\n\n{}",
        l10n::tr("peer_id_label"),
        app.net.peer_id_hex,
        l10n::tr("safety_code"),
        app.net.safety_code,
        l10n::tr("safety_verify_hint"),
        l10n::tr("popup_close_hint"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, popup);
}

/// 房间设置弹窗
pub fn render_room_settings_popup(f: &mut Frame, area: Rect, app: &mut App, _tui: &mut TuiState) {
    let popup = popup_area(area, 45, 25);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("popup_room_settings")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let (room_name, room_id_str) = app
        .room
        .selected_room
        .and_then(|idx| app.room.rooms.get(idx))
        .map(|(rid, name)| (name.clone(), hex::encode(rid)))
        .unwrap_or((l10n::tr("empty").to_owned(), String::new()));

    let has_key = app
        .room
        .selected_room
        .and_then(|idx| app.room.rooms.get(idx))
        .is_some_and(|(rid, _)| app.room_has_pq_room_key(rid));

    let text = format!(
        "{} {}\n\n{} {}...\n\n{} {}\n\n{}",
        l10n::tr("settings_name"),
        room_name,
        l10n::tr("peer_id_label"),
        if room_id_str.len() > 16 {
            &room_id_str[..16]
        } else {
            &room_id_str
        },
        l10n::tr("settings_room_crypto"),
        if has_key {
            l10n::tr("set")
        } else {
            l10n::tr("not_set")
        },
        l10n::tr("popup_close_hint"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, popup);
}

/// 文件路径输入弹窗
pub fn render_file_input_popup(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState) {
    let popup = popup_area(area, 55, 25);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("popup_send_file")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let text = format!(
        "{}\n\n{} {}\n\n{}",
        l10n::tr("file_drag_hint"),
        l10n::tr("file_path_label"),
        tui.dialogs.file_input_path,
        l10n::tr("file_send_hint"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));

    f.render_widget(p, popup);
}

/// 群文件列表弹窗
pub fn render_room_file_list_popup(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState) {
    let popup = popup_area(area, 60, 60);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("popup_room_files")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled(
        l10n::tr("room_file_list_hint"),
        Style::default().fg(theme::TEXT_MUTED),
    )));
    lines.push(Line::from(Span::raw("")));

    if tui.dialogs.room_file_list_parsed.is_empty() {
        lines.push(Line::from(Span::styled(
            l10n::tr("room_file_none"),
            Style::default().fg(theme::TEXT_MUTED),
        )));
    } else {
        for (i, entry) in tui.dialogs.room_file_list_parsed.iter().enumerate() {
            let selected = i == tui.dialogs.room_file_list_selected;
            let prefix = if selected { "▶ " } else { "  " };
            #[expect(clippy::as_conversions)]
            let size_str = if entry.size >= 1_000_000 {
                format!("{:.1}MB", entry.size as f64 / 1_000_000.0)
            } else if entry.size >= 1_000 {
                format!("{:.1}KB", entry.size as f64 / 1_000.0)
            } else {
                format!("{}B", entry.size)
            };

            // 时间格式化
            let ts_str = {
                let secs = entry.ts % 86400;
                let hours = secs / 3600;
                let mins = (secs / 60) % 60;
                format!("{hours:02}:{mins:02}")
            };

            let display = format!("{}{}  {}  {}", prefix, entry.name, size_str, ts_str);
            let style = if selected {
                Style::default()
                    .fg(theme::ACCENT_GLOW)
                    .add_modifier(Modifier::BOLD | Modifier::REVERSED)
            } else {
                Style::default().fg(theme::TEXT_PRIMARY)
            };
            lines.push(Line::from(Span::styled(display, style)));
        }
    }

    let p = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    f.render_widget(p, popup);
}

/// 渲染 PIN 输入弹窗（登录后检查）
pub fn render_pin_popup(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState) {
    let popup = popup_area_with_min(area, 40, 30, 40, 7);
    f.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(" PIN ")
        .style(Style::default().bg(theme::BG_SURFACE));
    let masked = "●".repeat(tui.dialogs.pin_input.len());
    let error = if app.auth.passphrase_error.is_empty() {
        String::new()
    } else {
        format!("\n  {}", app.auth.passphrase_error)
    };
    let hint = if app.auth.pin_locked_permanent {
        l10n::tr("pin_permanent_locked")
    } else {
        l10n::tr("pin_prompt")
    };
    let text = format!("\n  {hint}\n\n  > {masked}{error}");
    f.render_widget(
        Paragraph::new(text)
            .block(block)
            .style(Style::default().fg(theme::TEXT_PRIMARY)),
        popup,
    );
}

use crate::app::App;
use crate::ui::chat;
use crate::ui::dialogs;
use crate::ui::l10n;
use crate::ui::login;
use crate::ui::onboarding;
use crate::ui::rooms;
use crate::ui::term::state::TuiState;
use crate::ui::theme;
use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::Style,
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

/// 渲染主界面布局
pub fn render_ui(f: &mut Frame, app: &mut App, tui: &mut TuiState) {
    let area = f.area();

    if tui.onboarding.onboarding_step > 0 {
        onboarding::render_onboarding(f, area, app, tui);
        return;
    }
    if tui.login.show_login {
        if app.auth.pin_locked_permanent {
            login::render_permanent_lock(f, area, app);
        } else {
            login::render_login(f, area, app, tui);
        }
        return;
    }
    if tui.dialogs.show_tor_fallback_popup {
        dialogs::render_tor_fallback_popup(f, area);
        return;
    }

    // 主界面：上(左导航+右房间) + 下(仪表)
    let main_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(3)])
        .split(area);

    // 上方：左 25% 导航 + 右 75% 房间
    let main_top = *main_layout.first().expect("layout has 2 rows");
    let top_layout = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(25), Constraint::Percentage(75)])
        .split(main_top);

    let nav_area = *top_layout.first().expect("top has 2 cols");
    let rooms_area = *top_layout.get(1).expect("top has 2 cols");
    let dash_area = *main_layout.get(1).expect("layout has 2 rows");

    // 导航面板
    let nav_focused = matches!(
        tui.focused_panel,
        crate::ui::term::state::PanelFocus::Toolbar
    );
    chat::render_toolbar(f, nav_area, app, tui, nav_focused);

    // 右侧面板
    let rooms_focused = matches!(tui.focused_panel, crate::ui::term::state::PanelFocus::Rooms);
    if tui.dialogs.show_settings {
        dialogs::render_settings_inline(f, rooms_area, app, tui, rooms_focused);
    } else if tui.dialogs.show_create_room {
        dialogs::render_create_room_inline(f, rooms_area, app, tui, rooms_focused);
    } else if tui.dialogs.show_join_room {
        dialogs::render_join_room_inline(f, rooms_area, app, tui, rooms_focused);
    } else if tui.dialogs.show_connect_popup {
        dialogs::render_connect_inline(f, rooms_area, app, tui, rooms_focused);
    } else if tui.dialogs.show_success_popup {
        dialogs::render_success_popup(f, area, tui);
        return;
    } else if tui.dialogs.show_relay_popup {
        dialogs::render_relay_inline(f, rooms_area, app, tui);
    } else if tui.dialogs.show_disconnect_popup {
        dialogs::render_disconnect_inline(f, rooms_area, app, tui, rooms_focused);
    } else if tui.dialogs.show_safety_popup {
        dialogs::render_safety_inline(f, rooms_area, app, tui, rooms_focused);
    } else if tui.dialogs.show_room_settings {
        dialogs::render_room_settings_inline(f, rooms_area, app, tui, rooms_focused);
    } else if tui.dialogs.show_file_input {
        dialogs::render_file_input_inline(f, rooms_area, app, tui, rooms_focused);
    } else if tui.dialogs.show_room_file_list {
        dialogs::render_room_file_list_inline(f, rooms_area, app, tui, rooms_focused);
    } else if tui.show_rooms_view {
        rooms::render_rooms(f, rooms_area, app, tui, rooms_focused);
    } else {
        tui.fake_log.update();
        tui.fake_log.render(f, rooms_area);
    }

    // ── 仪表面板 ──
    let dash_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::BORDER_SUBTLE))
        .title(format!(" {} ", l10n::tr("dashboard_title")));

    let short_id = if app.net.peer_id_hex.len() >= 10 {
        &app.net.peer_id_hex[..10]
    } else if !app.net.peer_id_hex.is_empty() {
        &app.net.peer_id_hex
    } else {
        "----"
    };
    let room_count = app.room.rooms.len();
    let has_1v1 = if app.net.has_1v1 { " ● 1v1" } else { "" };

    let dash_text = format!(
        " 🆔 {} │ 🔌 端口 {} │ 📁 {} 个群组{} ",
        short_id, app.net.port, room_count, has_1v1
    );
    let dash_span = Span::styled(dash_text, Style::default().fg(theme::TEXT_PRIMARY));
    let dash_p = Paragraph::new(Line::from(dash_span))
        .block(dash_block)
        .style(Style::default().bg(theme::BG_SURFACE));
    f.render_widget(dash_p, dash_area);

    // 存储面板矩形
    tui.panel_toolbar_rect = (nav_area.x, nav_area.y, nav_area.width, nav_area.height);
    tui.panel_rooms_rect = (
        rooms_area.x,
        rooms_area.y,
        rooms_area.width,
        rooms_area.height,
    );
    tui.panel_messages_rect = (0, 0, 0, 0);
    tui.panel_input_rect = (0, 0, 0, 0);

    // PIN 弹窗覆盖层
    if tui.dialogs.show_pin {
        dialogs::render_pin_popup(f, area, app, tui);
    }
}

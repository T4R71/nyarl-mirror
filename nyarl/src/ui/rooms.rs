use crate::app::App;
use crate::ui::term::TuiState;
use crate::ui::l10n;
use crate::ui::theme;

use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
    Frame,
};

/// 渲染群组列表（左侧面板）
pub fn render_rooms(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState, focused: bool) {
    let border_color = if focused { theme::ACCENT_GLOW } else { theme::BORDER_SUBTLE };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .title(format!(" {} ", l10n::tr("rooms")));

    let mut lines: Vec<Line> = Vec::new();

    lines.push(Line::from(Span::styled(
        format!("  {}", l10n::tr("rooms_hint")),
        Style::default().fg(theme::TEXT_MUTED),
    )));
    lines.push(Line::from(Span::styled(
        "",
        Style::default(),
    )));

    for (i, (_rid, name)) in app.room.rooms.iter().enumerate() {
        let selected = i == tui.rooms_list_selected;
        let prefix = if selected { "▶ " } else { "  " };
        let display = format!("{prefix}{name}");

        let style = if selected {
            Style::default().fg(theme::ACCENT_GLOW).add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::default().fg(theme::TEXT_PRIMARY)
        };

        lines.push(Line::from(Span::styled(display, style)));
    }

    if app.room.rooms.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("  {}", l10n::tr("rooms_empty")),
            Style::default().fg(theme::TEXT_MUTED),
        )));
    }

    let p = Paragraph::new(lines)
        .block(block)
        .style(Style::default().bg(theme::BG_SURFACE))
        .wrap(Wrap { trim: false });

    f.render_widget(p, area);
}

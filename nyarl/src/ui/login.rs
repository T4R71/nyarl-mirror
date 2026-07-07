use crate::app::App;
use crate::ui::term::TuiState;
use crate::ui::l10n;
use crate::ui::theme;

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::Style,
    widgets::{Block, Borders, Clear, Paragraph},
    Frame,
};

/// 居中弹窗区域
fn popup_area(area: Rect, percent_x: u16, percent_y: u16) -> Rect {
    let top_margin = area.height.saturating_mul((100_u16).saturating_sub(percent_y)) / 200;
    let mid_height = area.height.saturating_mul(percent_y) / 100;
    let bot_margin = area.height.saturating_mul((100_u16).saturating_sub(percent_y)) / 200;

    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(top_margin),
            Constraint::Length(mid_height),
            Constraint::Length(bot_margin),
        ])
        .split(area);

    let left_margin = area.width.saturating_mul((100_u16).saturating_sub(percent_x)) / 200;
    let mid_width = area.width.saturating_mul(percent_x) / 100;
    let right_margin = area.width.saturating_mul((100_u16).saturating_sub(percent_x)) / 200;

    let popup_center = *popup_layout.get(1).expect("popup has 2 rows");
    let inner = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(left_margin),
            Constraint::Length(mid_width),
            Constraint::Length(right_margin),
        ])
        .split(popup_center);
    *inner.get(1).expect("popup inner has 2 cols")
}

/// 渲染登录界面
pub fn render_login(f: &mut Frame, area: Rect, app: &mut App, _tui: &mut TuiState) {
    let popup = popup_area(area, 45, 25);
    f.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("login_title")))
        .style(Style::default().bg(theme::BG_SURFACE));
    
    let status = if app.setup_pending {
        l10n::tr("login_unlocking_tpm")
    } else {
        l10n::tr("login_welcome")
    };
    
    let text = format!("\n  {status}\n\n  [Enter] {}  [Esc] {}", l10n::tr("return_button"), l10n::tr("login_quit"));
    f.render_widget(Paragraph::new(text).block(block).style(Style::default().fg(theme::TEXT_PRIMARY)), popup);
}

/// 渲染恢复模式（PIN 永久锁定后显示）
pub fn render_recovery(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState) {
    let popup = popup_area(area, 60, 50);
    f.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("login_recovery")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let status = if app.setup_pending {
        l10n::tr("login_recovering")
    } else if !app.auth.passphrase_error.is_empty() {
        &app.auth.passphrase_error
    } else {
        l10n::tr("login_recovery_hint")
    };

    let text = format!(
        "{}\n\n  > {}\n\n  {}: {}\n\n  [Enter] {}  [Esc] {}",
        status,
        tui.login.recovery_mnemonic,
        l10n::tr("ob_passphrase_title"),
        "●".repeat(tui.login.recovery_passphrase.len()),
        l10n::tr("return_button"),
        l10n::tr("login_quit"),
    );

    f.render_widget(Paragraph::new(text).block(block).style(Style::default().fg(theme::TEXT_PRIMARY)), popup);
}

/// 处理登录按键
pub fn handle_login_key(app: &mut App, tui: &mut TuiState, key: ratatui::crossterm::event::KeyCode) -> bool {
    let _en = app.cfg.cfg_lang == 1;

    let is_keyfile = app.storage.as_ref()
        .and_then(|s| s.db.get(b"auth:default").ok().flatten())
        .and_then(|v| v.first().copied())
        .map(|v| v == 0x02)
        .unwrap_or(false);

    match key {
        ratatui::crossterm::event::KeyCode::Enter => {
            app.setup_auto_tpm();
        }
        ratatui::crossterm::event::KeyCode::Backspace => {
            if is_keyfile {
                tui.login.login_keyfile_path.pop();
            } else {
                tui.login.login_password.pop();
            }
        }
        ratatui::crossterm::event::KeyCode::Char(ch) => {
            if !tui.debounce_char(ch) { return false; }
            if ch.is_ascii_graphic() || ch == '/' || ch == '\\' || ch == '.' || ch == ':' || ch == '-' || ch == '_' || ch == ' ' {
                if is_keyfile {
                    tui.login.login_keyfile_path.push(ch);
                } else {
                    tui.login.login_password.push(ch);
                }
            }
        }
        _ => {}
    }
    false
}
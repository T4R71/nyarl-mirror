use crate::app::App;
use crate::ui::l10n;
use crate::ui::term::TuiState;
use crate::ui::theme;

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::Style,
    widgets::{Block, Borders, Clear, Paragraph},
    Frame,
};

/// 居中弹窗区域
fn popup_area(area: Rect, percent_x: u16, percent_y: u16) -> Rect {
    let top_margin = area
        .height
        .saturating_mul((100_u16).saturating_sub(percent_y))
        / 200;
    let mid_height = area.height.saturating_mul(percent_y) / 100;
    let bot_margin = area
        .height
        .saturating_mul((100_u16).saturating_sub(percent_y))
        / 200;

    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(top_margin),
            Constraint::Length(mid_height),
            Constraint::Length(bot_margin),
        ])
        .split(area);

    let left_margin = area
        .width
        .saturating_mul((100_u16).saturating_sub(percent_x))
        / 200;
    let mid_width = area.width.saturating_mul(percent_x) / 100;
    let right_margin = area
        .width
        .saturating_mul((100_u16).saturating_sub(percent_x))
        / 200;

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
pub fn render_login(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState) {
    if app.net.identity_loaded {
        use zeroize::Zeroize as _;
        tui.login.login_password.zeroize();
        if let Some(ref storage) = app.storage {
            match crate::auth::passphrase::is_pin_permanently_locked(storage) {
                Ok(true) => {
                    app.auth.pin_locked_permanent = true;
                    return;
                }
                Ok(false) => {}
                Err(e) => {
                    app.auth.passphrase_error = format!("Authentication state unavailable: {e}");
                    tui.dialogs.show_pin = true;
                    tui.login.show_login = false;
                    return;
                }
            }
            match crate::auth::passphrase::has_pin(storage) {
                Ok(has_pin) => tui.dialogs.show_pin = has_pin,
                Err(e) => {
                    app.auth.passphrase_error = format!("Authentication state unavailable: {e}");
                    tui.dialogs.show_pin = true;
                    tui.login.show_login = false;
                    return;
                }
            }
        } else {
            app.auth.passphrase_error = "Authentication storage unavailable".into();
            tui.dialogs.show_pin = true;
        }
        tui.login.show_login = false;
        return;
    }

    let popup = popup_area(area, 55, 50);
    f.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("login_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let status = if app.setup_pending {
        "Unlocking..."
    } else if !app.auth.passphrase_error.is_empty() {
        &app.auth.passphrase_error
    } else {
        l10n::tr("login_welcome")
    };

    let prompt = l10n::tr("login_passphrase");

    let text = format!(
        "\n  {status}\n\n  {prompt} {}\n\n  [Enter] {}  [Esc] {}",
        "●".repeat(tui.login.login_password.chars().count()),
        l10n::tr("return_button"),
        l10n::tr("login_quit")
    );
    f.render_widget(
        Paragraph::new(text)
            .block(block)
            .style(Style::default().fg(theme::TEXT_PRIMARY)),
        popup,
    );
}

/// Render the terminal state reached after the optional UI PIN exhausts its
/// allowed attempts. This state intentionally offers no recovery input.
pub fn render_permanent_lock(f: &mut Frame, area: Rect, app: &App) {
    let popup = popup_area(area, 60, 50);
    f.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("pin_permanent_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let status = if !app.auth.passphrase_error.is_empty() {
        &app.auth.passphrase_error
    } else {
        l10n::tr("pin_permanent_locked")
    };

    let text = format!("\n  {status}\n");

    f.render_widget(
        Paragraph::new(text)
            .block(block)
            .style(Style::default().fg(theme::TEXT_PRIMARY)),
        popup,
    );
}

/// 处理登录按键
pub fn handle_login_key(
    app: &mut App,
    tui: &mut TuiState,
    key: ratatui::crossterm::event::KeyCode,
) -> bool {
    let _en = app.cfg.cfg_lang == 1;

    match key {
        ratatui::crossterm::event::KeyCode::Enter => {
            app.try_setup(&tui.login.login_password);
        }
        ratatui::crossterm::event::KeyCode::Backspace => {
            tui.login.login_password.pop();
        }
        ratatui::crossterm::event::KeyCode::Char(ch) => {
            if !tui.debounce_char(ch) {
                return false;
            }
            if (ch.is_ascii_graphic()
                || ch == '/'
                || ch == '\\'
                || ch == '.'
                || ch == ':'
                || ch == '-'
                || ch == '_'
                || ch == ' ')
                && tui.login.login_password.len() < 256
            {
                tui.login.login_password.push(ch);
            }
        }
        _ => {}
    }
    false
}

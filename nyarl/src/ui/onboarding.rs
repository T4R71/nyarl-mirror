use crate::app::App;
use crate::ui::term::TuiState;
use crate::ui::clickable_list::ClickableList;
use crate::ui::l10n;
use crate::ui::theme;

use ratatui::{
    layout::Rect,
    style::Style,
    text::Span,
    widgets::{Block, Borders, Paragraph},
    Frame,
};

/// 渲染引导流程
pub fn render_onboarding(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState) {
    let en = app.cfg.cfg_lang == 1;

    match tui.onboarding.onboarding_step {
        1 => render_step_lang(f, area, app, tui),
        2 => render_step_nickname(f, area, app, tui, en),
        3 => render_step_mnemonic(f, area, app, tui, en),
        4 => render_step_passphrase(f, area, app, tui, en),
        5 => render_step_pin(f, area, app, tui, en),
        6 => render_step_confirm(f, area, app, tui, en),
        _ => {}
    }
}

fn render_step_lang(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("onboarding_title")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let items: Vec<String> = vec![
        "中文".to_owned(),
        "English".to_owned(),
    ];
    let sel = if tui.onboarding.onboarding_lang_choice == 2 { 1 } else { 0 };
    ClickableList::render_with_prefix(f, inner, &items, sel, true, "▶ ");

    // 底部提示
    let hint_area = Rect::new(inner.x, inner.y.saturating_add(u16::try_from(items.len()).unwrap_or(u16::MAX).saturating_add(1)), inner.width, 1);
    let hint = format!("[↑↓] {}  [Enter] {}  [Esc] {}", l10n::tr("ob_auth_switch"), l10n::tr("ob_auth_select"), l10n::tr("login_quit"));
    let p = Paragraph::new(Span::styled(hint, Style::default().fg(theme::TEXT_MUTED)));
    f.render_widget(p, hint_area);
}

fn render_step_nickname(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState, _en: bool) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("ob_step2_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let text = format!(
        "\n  {}\n\n  > {}\n\n  [Enter] Confirm  [Esc] Back",
        l10n::tr("ob_nickname_label"),
        tui.onboarding.onboarding_nickname,
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, area);
}



fn render_step_mnemonic(f: &mut Frame, area: Rect, app: &mut App, _tui: &mut TuiState, _en: bool) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} - {}", l10n::tr("onboarding_title"), l10n::tr("ob_step3_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let hint = format!(
        "\n  {}\n\n  {}\n\n  [Enter] {}  [Esc] {}",
        l10n::tr("ob_mnemonic_hint"),
        app.mnemonic_phrase.as_deref().unwrap_or("(waiting...)"),
        l10n::tr("return_button"),
        l10n::tr("login_quit"),
    );
    let p = Paragraph::new(hint).block(block).style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, area);
}

fn render_step_passphrase(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState, _en: bool) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} - {}", l10n::tr("onboarding_title"), l10n::tr("ob_passphrase_title")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let masked = "\u{25cf}".repeat(tui.onboarding.onboarding_passphrase.len());
    let hint = format!(
        "\n  {}\n\n  > {}\n\n  [Enter] {}  [Esc] {}  [Tab] {}",
        l10n::tr("ob_passphrase_hint"),
        masked,
        l10n::tr("return_button"),
        l10n::tr("login_quit"),
        l10n::tr("ob_pin_skip"),
    );
    f.render_widget(Paragraph::new(hint).block(block).style(Style::default().fg(theme::TEXT_PRIMARY)), area);
}

fn render_step_pin(f: &mut Frame, area: Rect, _app: &mut App, tui: &mut TuiState, _en: bool) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} - PIN", l10n::tr("onboarding_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let masked = "\u{25cf}".repeat(tui.onboarding.onboarding_pin.len());
    let hint_text = format!(
        "\n  {}\n\n  {}\n  > {}\n\n  [Enter] {}  [Esc] {}  [Tab] {}",
        l10n::tr("ob_pin_hint"),
        l10n::tr("ob_pin_label"),
        masked,
        l10n::tr("return_button"),
        l10n::tr("login_quit"),
        l10n::tr("ob_pin_skip"),
    );
    f.render_widget(Paragraph::new(hint_text).block(block).style(Style::default().fg(theme::TEXT_PRIMARY)), area);
}

fn render_step_confirm(f: &mut Frame, area: Rect, app: &mut App, _tui: &mut TuiState, _en: bool) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("onboarding_title")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let lang_name = if app.cfg.cfg_lang == 1 { "English" } else { "中文" };
    let status = if app.net.identity_loaded { "OK" } else if app.setup_pending { "..." } else { "Ready" };
    let text = format!(
        "\n\n  {}: {}\n\n  {}: {}\n\n  {}\n\n  [Enter] {}  [Esc] {}",
        l10n::tr("lang"), lang_name,
        l10n::tr("settings_username"), app.ui.username,
        status,
        l10n::tr("return_button"),
        l10n::tr("login_quit"),
    );
    f.render_widget(Paragraph::new(text).block(block).style(Style::default().fg(theme::TEXT_PRIMARY)), area);
}

/// 处理鼠标点击事件
pub fn handle_onboarding_mouse(_app: &mut App, tui: &mut TuiState, column: u16, row: u16, term_width: u16, term_height: u16) -> bool {
    // 全屏区域
    let area = Rect::new(0, 0, term_width, term_height);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" {} ", l10n::tr("onboarding_title")))
        .style(Style::default().bg(theme::BG_SURFACE));
    let inner = block.inner(area);

    if tui.onboarding.onboarding_step == 1 {
        let items: Vec<String> = vec!["中文".to_owned(), "English".to_owned()];
        if let Some(idx) = ClickableList::hit_test_with_prefix(column, row, inner, &items, "▶ ") {
            tui.onboarding.onboarding_lang_choice = if idx == 1 { 2 } else { 1 };
            return true;
        }
    }
    false
}

/// 处理按键事件（KeyCode）
pub fn handle_onboarding_key(app: &mut App, tui: &mut TuiState, key: ratatui::crossterm::event::KeyCode) -> bool {
    let _en = app.cfg.cfg_lang == 1;

    match tui.onboarding.onboarding_step {
        1 => {
            // 语言选择：方向键切换，边界停止
            match key {
                ratatui::crossterm::event::KeyCode::Up => {
                    if tui.onboarding.onboarding_lang_choice == 2 {
                        tui.onboarding.onboarding_lang_choice = 1;
                    }
                }
                ratatui::crossterm::event::KeyCode::Down => {
                    if tui.onboarding.onboarding_lang_choice == 1 {
                        tui.onboarding.onboarding_lang_choice = 2;
                    }
                }
                ratatui::crossterm::event::KeyCode::Enter => {
                    let choice = if tui.onboarding.onboarding_lang_choice == 2 { 2 } else { 1 };
                    if choice == 2 {
                        crate::ui::l10n::set_lang_en();
                        app.cfg.cfg_lang = 1;
                    } else {
                        crate::ui::l10n::set_lang_zh();
                        app.cfg.cfg_lang = 0;
                    }
                    tui.onboarding.onboarding_step = 2;
                    tui.onboarding.onboarding_nickname.clear();
                }
                ratatui::crossterm::event::KeyCode::Esc => {
                    // 退出程序
                    return false; // 由主循环的 Ctrl+C 处理
                }
                _ => {}
            }
        }
        2 => {
            // 昵称输入
            match key {
                ratatui::crossterm::event::KeyCode::Enter => {
                    app.ui.username = if tui.onboarding.onboarding_nickname.is_empty() {
                        crate::ui::l10n::random_username(app.cfg.cfg_lang == 1)
                    } else {
                        tui.onboarding.onboarding_nickname.clone()
                    };
                    tui.onboarding.onboarding_step = 3;
                    tui.onboarding.onboarding_auth_selection = 1;
                }
                ratatui::crossterm::event::KeyCode::Backspace => {
                    tui.onboarding.onboarding_nickname.pop();
                }
                ratatui::crossterm::event::KeyCode::Esc => {
                    tui.onboarding.onboarding_step = 1;
                }
                ratatui::crossterm::event::KeyCode::Char(ch) => {
                    if !tui.debounce_char(ch) { return false; }
                    if ch.is_ascii_graphic() || ch == ' ' || ch == '-' || ch == '_' {
                        tui.onboarding.onboarding_nickname.push(ch);
                    }
                }
                _ => {}
            }
        }
        3 => {
            match key {
                ratatui::crossterm::event::KeyCode::Enter => {
                    // 确认已抄写助记词 → passphrase 步骤
                    app.auth.mnemonic_saved = true;
                    tui.onboarding.onboarding_step = 4;
                }
                ratatui::crossterm::event::KeyCode::Esc => {
                    tui.onboarding.onboarding_step = 2;
                }
                _ => {}
            }
        }
        4 => {
            // passphrase（可选，可直接 Tab 跳过）
            match key {
                ratatui::crossterm::event::KeyCode::Enter | ratatui::crossterm::event::KeyCode::Tab => {
                    // 保存 passphrase 并完成种子设置
                    let pp = tui.onboarding.onboarding_passphrase.clone();
                    if let Err(e) = app.finalize_setup(&pp) {
                        app.auth.passphrase_error = e;
                        return false;
                    }
                    app.auth.recovery_passphrase_set = !pp.is_empty();
                    tui.onboarding.onboarding_step = 5;
                }
                ratatui::crossterm::event::KeyCode::Backspace => {
                    tui.onboarding.onboarding_passphrase.pop();
                }
                ratatui::crossterm::event::KeyCode::Esc => {
                    tui.onboarding.onboarding_step = 3;
                }
                ratatui::crossterm::event::KeyCode::Char(ch) => {
                    if !tui.debounce_char(ch) { return false; }
                    if ch.is_ascii_graphic() || ch == ' ' {
                        tui.onboarding.onboarding_passphrase.push(ch);
                    }
                }
                _ => {}
            }
        }
        5 => {
            // PIN 设置（可选，可直接跳过）
            match key {
                ratatui::crossterm::event::KeyCode::Enter | ratatui::crossterm::event::KeyCode::Tab => {
                    // 保存 PIN（如果输入了的话）
                    if !tui.onboarding.onboarding_pin.is_empty() {
                        if let Some(ref storage) = app.storage {
                            if let Err(e) = crate::auth::passphrase::set_pin(&storage.db, &tui.onboarding.onboarding_pin) {
                                app.auth.passphrase_error = format!("PIN: {e:?}");
                                return false;
                            }
                        }
                        app.auth.pin_enabled = true;
                        app.cfg.cfg_pin_enabled = true;
                    }
                    tui.onboarding.onboarding_step = 6;
                }
                ratatui::crossterm::event::KeyCode::Backspace => {
                    tui.onboarding.onboarding_pin.pop();
                }
                ratatui::crossterm::event::KeyCode::Esc => {
                    tui.onboarding.onboarding_step = 4;
                }
                ratatui::crossterm::event::KeyCode::Char(ch) => {
                    if !tui.debounce_char(ch) { return false; }
                    if ch.is_ascii_digit() && tui.onboarding.onboarding_pin.len() < 8 {
                        tui.onboarding.onboarding_pin.push(ch);
                    }
                }
                _ => {}
            }
        }
        6 => {
            // 确认：按 Enter 结束
            match key {
                ratatui::crossterm::event::KeyCode::Enter => {
                    if app.net.identity_loaded || !app.setup_pending {
                        tui.onboarding.onboarding_step = 0;
                        return true;
                    }
                }
                ratatui::crossterm::event::KeyCode::Esc => {
                    tui.onboarding.onboarding_step = 5;
                }
                _ => {}
            }
        }
        _ => {}
    }
    false
}
use crate::app::App;
use crate::ui::term::TuiState;
use crate::store::config::AppConfig;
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
        3 => render_step_auth(f, area, app, tui, en),
        4 => render_step_confirm(f, area, app, tui, en),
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



fn render_step_auth(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState, _en: bool) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("ob_step3_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    if tui.onboarding.onboarding_auth_mode == 1 {
        // 密码输入模式 — 保持原样
        let masked_pwd = "●".repeat(app.auth.ob_auth_password.len());
        let masked_confirm = "●".repeat(app.auth.ob_auth_confirm.len());
        let error_line = if app.auth.passphrase_error.is_empty() {
            String::new()
        } else {
            format!("\n  ⚠ {}", app.auth.passphrase_error)
        };
        let text = format!(
            "\n  {}\n  > {}\n\n  {}\n  > {}{}\n\n  [Enter] {}  [Esc] {}",
            if tui.onboarding.onboarding_password_focus { "▶ 密码:" } else { "  密码:" },
            masked_pwd,
            if !tui.onboarding.onboarding_password_focus { "▶ 确认:" } else { "  确认:" },
            masked_confirm,
            error_line,
            l10n::tr("return_button"),
            l10n::tr("login_quit"),
        );
        let p = Paragraph::new(text).block(block).style(Style::default().fg(theme::TEXT_PRIMARY));
        f.render_widget(p, area);
    } else {
        let inner = block.inner(area);
        f.render_widget(block, area);

        let items: Vec<String> = vec![
            l10n::tr("ob_auth_keyfile").to_owned(),
            l10n::tr("ob_auth_password").to_owned(),
        ];
        let sel = if tui.onboarding.onboarding_auth_selection == 2 { 1 } else { 0 };
        ClickableList::render_with_prefix(f, inner, &items, sel, true, "▶ ");

        // 底部提示
        let hint_area = Rect::new(inner.x, inner.y.saturating_add(u16::try_from(items.len()).unwrap_or(u16::MAX).saturating_add(1)), inner.width, 1);
        let hint = format!("[↑↓] {}  [Enter] {}  [Esc] {}", l10n::tr("ob_auth_switch"), l10n::tr("ob_auth_select"), l10n::tr("login_quit"));
        let p = Paragraph::new(Span::styled(hint, Style::default().fg(theme::TEXT_MUTED)));
        f.render_widget(p, hint_area);
    }
}

fn render_step_confirm(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState, _en: bool) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("onboarding_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let lang_name = if app.cfg.cfg_lang == 1 { "English" } else { "中文" };

    let auth_line = if tui.onboarding.onboarding_auth_mode == 1 {
        // 密码模式
        format!("{}: {}", l10n::tr("ob_auth_password"), "●●●●●●")
    } else {
        // 密钥文件模式
        let keyfile_path = app.auth.ob_keyfile_path.clone();
        let keyfile_display = if keyfile_path.is_empty() {
            l10n::tr("login_auto_detect")
        } else {
            &keyfile_path
        };
        format!("{}: {}", l10n::tr("login_keyfile_path"), keyfile_display)
    };

    let status = if app.net.identity_loaded {
        "✓ 初始化完成"
    } else if app.setup_pending {
        "⟳ 正在生成密钥..."
    } else {
        "准备就绪"
    };

    let text = format!(
        "\n\n  {}: {}\n\n  {}: {}\n\n  {}\n\n\n  {}\n\n  [Enter] {}  [Esc] {}",
        l10n::tr("lang"), lang_name,
        l10n::tr("settings_username"), app.ui.username,
        auth_line,
        status,
        l10n::tr("return_button"),
        l10n::tr("login_quit"),
    );

    let p = Paragraph::new(text)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, area);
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

    match tui.onboarding.onboarding_step {
        1 => {
            let items: Vec<String> = vec!["中文".to_owned(), "English".to_owned()];
            if let Some(idx) = ClickableList::hit_test_with_prefix(column, row, inner, &items, "▶ ") {
                tui.onboarding.onboarding_lang_choice = if idx == 1 { 2 } else { 1 };
                return true;
            }
        }
        3
            if tui.onboarding.onboarding_auth_mode == 0 => {
                let items: Vec<String> = vec![
                    l10n::tr("ob_auth_keyfile").to_owned(),
                    l10n::tr("ob_auth_password").to_owned(),
                ];
                if let Some(idx) = ClickableList::hit_test_with_prefix(column, row, inner, &items, "▶ ") {
                    tui.onboarding.onboarding_auth_selection = if idx == 1 { 2 } else { 1 };
                    return true;
                }
            }
        _ => {}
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
            // 认证方式选择：默认密钥文件
            match key {
                ratatui::crossterm::event::KeyCode::Up => {
                    if tui.onboarding.onboarding_auth_selection == 2 {
                        tui.onboarding.onboarding_auth_selection = 1;
                    }
                }
                ratatui::crossterm::event::KeyCode::Down => {
                    if tui.onboarding.onboarding_auth_selection == 1 {
                        tui.onboarding.onboarding_auth_selection = 2;
                    }
                }
                ratatui::crossterm::event::KeyCode::Enter => {
                    if tui.onboarding.onboarding_auth_selection == 1 {
                        // 密钥文件：自动生成
                        let keyfile_name = format!("nyarl-key-{}.key",
                            hex::encode(crate::crypto::identity::random_bytes(4)));
                        let keyfile_path = std::path::PathBuf::from(&keyfile_name);
                        let seed = crate::crypto::identity::random_bytes(32);
                        if let Err(e) = std::fs::write(&keyfile_path, &seed) {
                            app.auth.passphrase_error = format!("无法创建密钥文件: {e}");
                            return false;
                        }
                        let abs_path = keyfile_path.canonicalize()
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or(keyfile_name);
                        app.auth.ob_keyfile_path = abs_path.clone();

                        let mut cfg = AppConfig::load();
                        cfg.lang = if app.cfg.cfg_lang == 1 { "en".into() } else { "zh".into() };
                        cfg.username = app.ui.username.clone();
                        cfg.save();
                        crate::auth::passphrase::set_username(&app.ui.username);

                        app.setup_after_seed_with_keyfile(Some(abs_path));
                        tui.onboarding.onboarding_step = 4;
                    } else {
                        // 密码模式：进入密码输入
                        tui.onboarding.onboarding_auth_mode = 1;
                        tui.onboarding.onboarding_password_focus = true;
                        app.auth.ob_auth_password.clear();
                        app.auth.ob_auth_confirm.clear();
                    }
                }
                ratatui::crossterm::event::KeyCode::Esc => {
                    if tui.onboarding.onboarding_auth_mode == 1 {
                        tui.onboarding.onboarding_auth_mode = 0;
                    } else {
                        tui.onboarding.onboarding_step = 2;
                    }
                }
                _ => {}
            }
            // 密码输入子模式
            if tui.onboarding.onboarding_auth_mode == 1 {
                match key {
                    ratatui::crossterm::event::KeyCode::Enter => {
                        if tui.onboarding.onboarding_password_focus {
                            if app.auth.ob_auth_password.len() < 10 {
                                app.auth.passphrase_error = (if _en { "Too short (min 10)" } else { "太短 (至少10位)" }).into();
                                return false;
                            }
                            app.auth.passphrase_error.clear();
                            tui.onboarding.onboarding_password_focus = false;
                        } else {
                            if app.auth.ob_auth_password != app.auth.ob_auth_confirm {
                                app.auth.passphrase_error = (if _en { "Mismatch" } else { "两次输入不一致" }).into();
                                return false;
                            }
                            app.auth.passphrase_error.clear();
                            let mut cfg = AppConfig::load();
                            cfg.lang = if app.cfg.cfg_lang == 1 { "en".into() } else { "zh".into() };
                            cfg.username = app.ui.username.clone();
                            cfg.save();
                            crate::auth::passphrase::set_username(&app.ui.username);
                            let pwd = app.auth.ob_auth_password.clone();
                            app.try_setup(&pwd);
                            tui.onboarding.onboarding_step = 4;
                        }
                    }
                    ratatui::crossterm::event::KeyCode::Backspace => {
                        if tui.onboarding.onboarding_password_focus {
                            app.auth.ob_auth_password.pop();
                        } else {
                            app.auth.ob_auth_confirm.pop();
                        }
                    }
                    ratatui::crossterm::event::KeyCode::Char(ch) => {
                        if !tui.debounce_char(ch) { return false; }
                        if tui.onboarding.onboarding_password_focus {
                            app.auth.ob_auth_password.push(ch);
                        } else {
                            app.auth.ob_auth_confirm.push(ch);
                        }
                    }
                    _ => {}
                }
            }
        }
        4 => {
            // 确认：按 Enter 结束
            match key {
                ratatui::crossterm::event::KeyCode::Enter => {
                    if app.net.identity_loaded || !app.setup_pending {
                        tui.onboarding.onboarding_step = 0;
                        return true;
                    }
                }
                ratatui::crossterm::event::KeyCode::Esc => {
                    tui.onboarding.onboarding_step = 3;
                }
                _ => {}
            }
        }
        _ => {}
    }
    false
}
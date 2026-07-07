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
pub fn render_login(f: &mut Frame, area: Rect, app: &mut App, tui: &mut TuiState) {
    let popup = popup_area(area, 45, 35);
    f.render_widget(Clear, popup);

    let _en = app.cfg.cfg_lang == 1;

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme::ACCENT_GLOW))
        .title(format!(" {} ", l10n::tr("login_title")))
        .style(Style::default().bg(theme::BG_SURFACE));

    let is_keyfile = tui.login.login_is_keyfile;

    let masked = if tui.login.login_password.is_empty() {
        String::new()
    } else {
        "●".repeat(tui.login.login_password.len())
    };

    let status_line = if !tui.login.login_error.is_empty() {
        format!("\n  ⚠ {}", tui.login.login_error)
    } else if app.net.identity_loaded {
        format!("\n  ✓ {}", l10n::tr("login_unlocked"))
    } else if app.setup_pending {
        format!("\n  ⟳ {}", l10n::tr("login_loading"))
    } else {
        String::new()
    };

    let body = if is_keyfile {
        let keyfile_display = if tui.login.login_keyfile_path.is_empty() {
            l10n::tr("login_auto_detect")
        } else {
            &tui.login.login_keyfile_path
        };
        format!(
            "\n  {}\n  > {}\n{}\n\n  [Enter] {}  [Esc] {}",
            l10n::tr("login_keyfile_path"),
            keyfile_display,
            status_line,
            l10n::tr("return_button"),
            l10n::tr("login_quit"),
        )
    } else {
        format!(
            "\n  {}\n  > {}\n{}\n\n  [Enter] {}  [Esc] {}",
            l10n::tr("login_passphrase"),
            masked,
            status_line,
            l10n::tr("return_button"),
            l10n::tr("login_quit"),
        )
    };

    let p = Paragraph::new(body)
        .block(block)
        .style(Style::default().fg(theme::TEXT_PRIMARY));
    f.render_widget(p, popup);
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
            if is_keyfile {
                // 密钥文件登录
                let db = match app.storage.as_ref() {
                    Some(s) => s,
                    None => { return false; }
                };

                let key_data: Option<Vec<u8>> = if tui.login.login_keyfile_path.is_empty() {
                    // 自动检测
                    let saved_path = crate::auth::passphrase::get_keyfile_path(&db.db);
                    let from_saved = saved_path.and_then(|path| {
                        let data = std::fs::read(&path).ok()?;
                        if data.len() == 32 { Some(data) } else { None }
                    });

                    from_saved.or_else(|| {
                        if let Ok(entries) = std::fs::read_dir(".") {
                            for entry in entries.flatten() {
                                let name = entry.file_name().to_string_lossy().to_string();
                                if name.starts_with("nyarl-key-") && name.ends_with(".key") {
                                    let data = std::fs::read(entry.path()).ok()?;
                                    if data.len() == 32 {
                                        if let Ok(full_path) = entry.path().canonicalize() {
                                            if let Err(e) = crate::auth::passphrase::save_keyfile_path(
                                                &db.db, &full_path.to_string_lossy()
                                            ) {
                                                eprintln!("[login] 保存密钥文件路径失败: {e}");
                                            }
                                        }
                                        return Some(data);
                                    }
                                }
                            }
                        }
                        None
                    })
                } else {
                    std::fs::read(&tui.login.login_keyfile_path).ok()
                        .and_then(|d| if d.len() == 32 { Some(d) } else { None })
                };

        match key_data {
            Some(data) => {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&data);
                let stored = match db.db.get(b"auth:default") {
                    Ok(Some(v)) => v,
                    _ => { tui.login.login_error = l10n::tr("login_no_auth").to_owned(); return false; }
                };
                match crate::auth::passphrase::unlock_with_seed(&seed, &stored) {
                    Ok(()) => {
                        if !tui.login.login_keyfile_path.is_empty() {
                            if let Err(e) = crate::auth::passphrase::save_keyfile_path(&db.db, &tui.login.login_keyfile_path) {
                                eprintln!("[login] 保存密钥文件路径失败: {e}");
                            }
                        }
                        if let Err(e) = crate::auth::passphrase::clear_failed_attempts(&db.db, "default") {
                            eprintln!("[login] 清除失败记录失败: {e}");
                        }
                        app.setup_after_seed();
                        tui.login.show_login = false;
                        return true;
                    }
                    Err(_) => {
                        tui.login.login_error = l10n::tr("login_wrong_keyfile").to_owned();
                    }
                }
            }
            None => {
                tui.login.login_error = l10n::tr("login_keyfile_not_found").to_owned();
            }
                }
            } else {
                // 密码登录
                app.try_setup(&tui.login.login_password);
            }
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
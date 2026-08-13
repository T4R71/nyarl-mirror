use crate::app::App;
use crate::ui::clickable_list::ClickableList;
use crate::ui::l10n;
use crate::ui::onboarding;
use crate::ui::term::state::{PanelFocus, TuiState};
use crossterm::event::MouseEventKind;
use ratatui::layout::Rect;

/// 判断坐标是否在矩形内
const fn point_in_rect(x: u16, y: u16, rect: (u16, u16, u16, u16)) -> bool {
    let (rx, ry, rw, rh) = rect;
    x >= rx && x < rx.saturating_add(rw) && y >= ry && y < ry.saturating_add(rh)
}

/// 处理鼠标点击事件
fn handle_mouse_click(app: &mut App, tui: &mut TuiState, column: u16, row: u16) {
    if point_in_rect(column, row, tui.panel_toolbar_rect) {
        let mut clicked: Option<usize> = None;
        for (i, &(sy, ey)) in tui.toolbar_button_rects.iter().enumerate() {
            if row >= sy && row < ey {
                clicked = Some(i);
                break;
            }
        }
        if let Some(idx) = clicked {
            tui.toolbar_selected = idx;
            tui.focused_panel = PanelFocus::Toolbar;
            crate::ui::chat::handle_toolbar_enter(app, tui);
        }
    } else if point_in_rect(column, row, tui.panel_rooms_rect) {
        tui.focused_panel = PanelFocus::Rooms;
        let (rx, ry, rw, rh) = tui.panel_rooms_rect;
        // 构造 block inner 区域（跳过边框）
        let inner = Rect::new(
            rx.saturating_add(1),
            ry.saturating_add(1),
            rw.saturating_sub(2),
            rh.saturating_sub(2),
        );

        if tui.dialogs.show_settings {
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
            if let Some(idx) = ClickableList::hit_test(column, row, inner, &items) {
                tui.dialogs.settings_edit_field = idx;
            }
        } else if tui.dialogs.show_create_room {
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
            let items: Vec<String> = vec![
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
            // 输入框占 3 行，错误提示保留 1 行，列表从 inner.y + 5 开始。
            let list_inner = Rect::new(
                inner.x,
                inner.y.saturating_add(5),
                inner.width,
                inner.height.saturating_sub(5),
            );
            if let Some(idx) = ClickableList::hit_test_skip_empty(column, row, list_inner, &items) {
                tui.room_form.create_room_focus = idx.saturating_add(1); // +1 因为索引 0 是输入框
            }
        } else if tui.dialogs.show_connect_popup {
            let items: Vec<String> =
                vec![String::new(), format!("[ {} ]", l10n::tr("confirm_button"))];
            let list_inner = Rect::new(
                inner.x,
                inner.y.saturating_add(4),
                inner.width,
                inner.height.saturating_sub(4),
            );
            if let Some(idx) = ClickableList::hit_test_skip_empty(column, row, list_inner, &items) {
                tui.dialogs.connect_focus = idx.saturating_add(1);
            }
        } else if tui.dialogs.show_join_room {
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
            let items: Vec<String> = vec![
                format!("{} {}", tor_check, tor_label),
                String::new(),
                format!("[ {} ]", l10n::tr("confirm_button")),
            ];
            let list_inner = Rect::new(
                inner.x,
                inner.y.saturating_add(5),
                inner.width,
                inner.height.saturating_sub(5),
            );
            if let Some(idx) = ClickableList::hit_test_skip_empty(column, row, list_inner, &items) {
                tui.room_form.join_room_focus = idx.saturating_add(1);
            }
        } else if tui.dialogs.show_room_file_list {
            if !tui.dialogs.room_file_list_parsed.is_empty() {
                let items: Vec<String> = tui
                    .dialogs
                    .room_file_list_parsed
                    .iter()
                    .map(|entry| {
                        let size_str = if entry.size >= 1_000_000 {
                            format!(
                                "{}.{:01}MB",
                                entry.size / 1_000_000,
                                (entry.size % 1_000_000) / 100_000
                            )
                        } else if entry.size >= 1_000 {
                            format!("{}.{:01}KB", entry.size / 1_000, (entry.size % 1_000) / 100)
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
                // 文件列表有标题行，跳过前 2 行
                let list_inner = Rect::new(
                    inner.x,
                    inner.y.saturating_add(2),
                    inner.width,
                    inner.height.saturating_sub(2),
                );
                if let Some(idx) = ClickableList::hit_test(column, row, list_inner, &items) {
                    tui.dialogs.room_file_list_selected = idx;
                }
            }
        } else if !app.room.rooms.is_empty() {
            // 房间列表：每行一个房间
            let items: Vec<String> = app
                .room
                .rooms
                .iter()
                .map(|(_, name)| name.clone())
                .collect();
            if let Some(idx) = ClickableList::hit_test(column, row, inner, &items) {
                tui.rooms_list_selected = idx;
                if idx < app.room.rooms.len() {
                    let (rid, _) = *app.room.rooms.get(idx).expect("room exists");
                    let rid_hex = hex::encode(rid);
                    crate::dlog!(
                        "[TUI] mouse click room idx={} rid_hex={}",
                        idx,
                        &rid_hex[..16.min(rid_hex.len())]
                    );
                    match &app.ipc_server {
                        Some(ipc) => {
                            let ok = ipc.spawn_child(&rid_hex);
                            crate::dlog!(
                                "[TUI] mouse spawn_child({}) = {}",
                                &rid_hex[..16.min(rid_hex.len())],
                                ok
                            );
                        }
                        None => {
                            crate::dlog!("[TUI] mouse ipc_server is None!");
                        }
                    }
                }
            }
        }
    }
}

/// 处理鼠标事件。返回 true 表示需要重绘。
pub fn handle_mouse_event(
    app: &mut App,
    tui: &mut TuiState,
    kind: MouseEventKind,
    column: u16,
    row: u16,
    term_width: u16,
    term_height: u16,
) -> bool {
    // onboarding 页面鼠标处理
    if tui.onboarding.onboarding_step > 0 {
        if kind == MouseEventKind::Up(crossterm::event::MouseButton::Left) {
            onboarding::handle_onboarding_mouse(app, tui, column, row, term_width, term_height);
        }
        return true;
    }

    match kind {
        MouseEventKind::Down(_button) => {
            tui.mouse_down = true;
            tui.mouse_start = Some((column, row));
            tui.mouse_current = Some((column, row));
        }
        MouseEventKind::Drag(_button) => {
            tui.mouse_current = Some((column, row));
        }
        MouseEventKind::Up(_button) => {
            if !tui.mouse_down || tui.mouse_start == Some((column, row)) {
                handle_mouse_click(app, tui, column, row);
            }
            tui.mouse_down = false;
            tui.mouse_start = None;
            tui.mouse_current = None;
        }
        MouseEventKind::ScrollDown => {
            tui.messages_scroll = tui.messages_scroll.saturating_add(1);
        }
        MouseEventKind::ScrollUp => {
            tui.messages_scroll = tui.messages_scroll.saturating_sub(1);
        }
        _ => {}
    }
    true
}

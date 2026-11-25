use crate::app::App;
use crate::ui::term::state::{PanelFocus, TuiState};
use crate::ui::{dialogs, l10n, login, onboarding};
use crossterm::event::{KeyCode, KeyEvent};

/// 处理键盘事件。返回 true 表示需要重绘。
/// 不处理 Ctrl+C、F10、Tor 回退弹窗退出键 —— 这些由 `run_tui` 处理。
///
/// # Panics
///
/// 当内部调用 `unwrap()` 或索引操作失败时 panic。
pub fn handle_key_event(app: &mut App, tui: &mut TuiState, key: KeyEvent) -> bool {
    if key.kind != crossterm::event::KeyEventKind::Press {
        return false;
    }

    // 引导模式
    if tui.onboarding.onboarding_step > 0 {
        if !tui.debounce_any() {
            return false;
        }
        let _done = onboarding::handle_onboarding_key(app, tui, key.code);
        return true;
    }

    // 登录模式
    if tui.login.show_login {
        let done = login::handle_login_key(app, tui, key.code);
        if done {
            tui.login.show_login = false;
        }
        return true;
    }

    // PIN 输入弹窗
    if tui.dialogs.show_pin {
        match key.code {
            KeyCode::Enter => {
                let storage = match app.storage.as_ref() {
                    Some(s) => s,
                    None => return false,
                };
                // 检查永久锁定
                match crate::auth::passphrase::is_pin_permanently_locked(storage) {
                    Ok(true) => {
                        app.auth.pin_locked_permanent = true;
                        return true;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        app.auth.passphrase_error =
                            format!("Authentication state unavailable: {e}");
                        tui.dialogs.pin_input.clear();
                        return true;
                    }
                }
                match crate::auth::passphrase::check_lockout(storage, "pin") {
                    Ok(remaining) if remaining > 0 => {
                        let mins = remaining / 60;
                        let secs = remaining % 60;
                        app.auth.passphrase_error = format!("Locked {mins}m{secs}s");
                        tui.dialogs.pin_input.clear();
                        return true;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        app.auth.passphrase_error =
                            format!("Authentication state unavailable: {e}");
                        tui.dialogs.pin_input.clear();
                        return true;
                    }
                }
                // 验证 PIN
                match crate::auth::passphrase::verify_pin(storage, &tui.dialogs.pin_input) {
                    Ok(true) => {
                        if let Err(e) =
                            crate::auth::passphrase::clear_failed_attempts(storage, "pin")
                        {
                            app.auth.passphrase_error =
                                format!("Authentication state unavailable: {e}");
                            tui.dialogs.pin_input.clear();
                            return true;
                        }
                        tui.dialogs.show_pin = false;
                        tui.dialogs.pin_input.clear();
                        app.auth.passphrase_error.clear();
                    }
                    Ok(false) => {
                        let remaining =
                            match crate::auth::passphrase::record_failed_attempt(storage, "pin") {
                                Ok(remaining) => remaining,
                                Err(e) => {
                                    app.auth.passphrase_error =
                                        format!("Authentication state unavailable: {e}");
                                    tui.dialogs.pin_input.clear();
                                    return true;
                                }
                            };
                        let permanently_locked =
                            match crate::auth::passphrase::is_pin_permanently_locked(storage) {
                                Ok(locked) => locked,
                                Err(e) => {
                                    app.auth.passphrase_error =
                                        format!("Authentication state unavailable: {e}");
                                    tui.dialogs.pin_input.clear();
                                    return true;
                                }
                            };
                        if permanently_locked {
                            app.auth.pin_locked_permanent = true;
                            app.auth.passphrase_error =
                                l10n::tr("pin_permanent_locked").to_string();
                        } else if remaining > 0 {
                            let mins = remaining / 60;
                            let secs = remaining % 60;
                            app.auth.passphrase_error = format!("Locked {mins}m{secs}s");
                        } else {
                            app.auth.passphrase_error = l10n::tr("pin_wrong").to_string();
                        }
                        tui.dialogs.pin_input.clear();
                    }
                    Err(e) => {
                        app.auth.passphrase_error =
                            format!("Authentication state unavailable: {e}");
                        tui.dialogs.pin_input.clear();
                    }
                }
                return true;
            }
            KeyCode::Backspace => {
                tui.dialogs.pin_input.pop();
                return true;
            }
            KeyCode::Char(ch) if ch.is_ascii_digit() && tui.dialogs.pin_input.len() < 8 => {
                tui.dialogs.pin_input.push(ch);
                return true;
            }
            _ => return true,
        }
    }

    // 成功弹窗
    if tui.dialogs.show_success_popup {
        match key.code {
            KeyCode::Enter | KeyCode::Esc => {
                tui.dialogs.show_success_popup = false;
                return true;
            }
            _ => return false,
        }
    }

    // Tor 回退弹窗（YES 处理；NO/Exit 由 run_tui 处理）
    if tui.dialogs.show_tor_fallback_popup {
        match key.code {
            KeyCode::Enter | KeyCode::Char('y' | 'Y') => {
                let mut cfg = crate::store::config::AppConfig::load();
                cfg.use_tor = false;
                cfg.save();
                crate::store::config::TOR_FAILED.store(false, std::sync::atomic::Ordering::Relaxed);
                tui.dialogs.show_tor_fallback_popup = false;
                return true;
            }
            _ => return false,
        }
    }

    match key.code {
        KeyCode::Tab => {
            tui.focused_panel = match tui.focused_panel {
                PanelFocus::Toolbar => PanelFocus::Rooms,
                _ => PanelFocus::Toolbar,
            };
            if tui.focused_panel == PanelFocus::Toolbar {
                tui.toolbar_selected = 0;
            }
        }
        KeyCode::Enter => {
            if tui.dialogs.show_settings && matches!(tui.focused_panel, PanelFocus::Rooms) {
                match tui.dialogs.settings_edit_field {
                    1 => app.cfg.cfg_compression = !app.cfg.cfg_compression,
                    2 => app.cfg.cfg_device_lock = !app.cfg.cfg_device_lock,
                    3 => {
                        if crate::auth::tpm::is_tpm_available() {
                            app.cfg.cfg_pin_enabled = !app.cfg.cfg_pin_enabled;
                        }
                    }
                    4 => {
                        if crate::network::tor::is_tor_ready() {
                            let mut cfg = crate::store::config::AppConfig::load();
                            cfg.use_tor = !cfg.use_tor;
                            cfg.save();
                        }
                    }
                    6 => {
                        app.cfg.cfg_lang = usize::from(app.cfg.cfg_lang == 0);
                    }
                    _ => {}
                }
            } else if tui.dialogs.show_create_room && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                match tui.room_form.create_room_focus {
                    4 => {
                        if dialogs::do_create_room_dialog(app, tui) {
                            tui.dialogs.show_create_room = false;
                        }
                    }
                    1 => {
                        tui.room_form.create_room_invite_policy =
                            usize::from(tui.room_form.create_room_invite_policy == 0);
                    }
                    2 => {
                        tui.room_form.create_room_approval = !tui.room_form.create_room_approval;
                    }
                    3 if crate::network::tor::is_tor_ready() => {
                        tui.room_form.create_room_use_tor = !tui.room_form.create_room_use_tor;
                    }
                    _ => {}
                }
            } else if tui.dialogs.show_join_room && matches!(tui.focused_panel, PanelFocus::Rooms) {
                match tui.room_form.join_room_focus {
                    2 => {
                        if dialogs::do_join_room_dialog(app, tui) {
                            tui.dialogs.show_join_room = false;
                        }
                    }
                    1 if crate::network::tor::is_tor_ready() => {
                        tui.room_form.join_room_use_tor = !tui.room_form.join_room_use_tor;
                    }
                    _ => {}
                }
            } else if tui.dialogs.show_connect_popup
                && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                if tui.dialogs.connect_focus == 1 {
                    let input = tui.dialogs.connect_input.trim().to_owned();
                    tui.dialogs.connect_error.clear();
                    if !input.is_empty() {
                        if crate::format::decode_invite(&input).is_ok() {
                            tui.dialogs.show_connect_popup = false;
                            tui.dialogs.connect_input.clear();
                            crate::service::connect::handle_connect(app, &input);
                        } else {
                            tui.dialogs.connect_error =
                                l10n::tr("connect_invalid_invite").to_owned();
                        }
                    }
                }
            } else if tui.dialogs.show_disconnect_popup
                && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                tui.dialogs.show_disconnect_popup = false;
                if app.net.has_1v1 {
                    app.net.user_tx = None;
                    app.net.has_1v1 = false;
                    app.add_msg(
                        crate::app::MsgDir::System,
                        "",
                        l10n::tr("msg_disconnected_1v1"),
                    );
                } else if !app.room.rooms.is_empty() {
                    if let Some(idx) = app.room.selected_room {
                        if let Some((rid, name)) = app.room.rooms.get(idx) {
                            let default_rid = crate::app::helpers::default_room_id();
                            if *rid == default_rid {
                                app.add_msg(
                                    crate::app::MsgDir::System,
                                    "",
                                    l10n::tr("msg_local_room_keep"),
                                );
                            } else {
                                let rid = *rid;
                                let name = name.clone();
                                app.room.rooms.remove(idx);
                                app.room.room_keys.remove(&rid);
                                // 丢本地密钥派生源：删掉落盘的房间状态（含 PqRoomKey 与代记录），
                                // 否则重启后会被重新加载，历史又变得可解密。
                                if let Some(storage) = app.storage.as_ref() {
                                    let db_key = format!("room:state:{}", hex::encode(rid));
                                    _ = crate::store::storage::AppStorage::ks_write(
                                        &storage.db,
                                        &storage.rooms_ks,
                                        |tx, ks| {
                                            tx.remove(ks, db_key.as_bytes());
                                            Ok(())
                                        },
                                    );
                                }
                                app.room.selected_room = if app.room.rooms.is_empty() {
                                    None
                                } else {
                                    Some(0)
                                };
                                app.add_msg(
                                    crate::app::MsgDir::System,
                                    "",
                                    &l10n::tr_fmt1("msg_left_room", &name),
                                );
                            }
                        }
                    }
                }
            } else if tui.dialogs.show_file_input && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                let path = tui.dialogs.file_input_path.trim().to_owned();
                tui.dialogs.show_file_input = false;
                tui.dialogs.file_input_path.clear();
                if !path.is_empty() {
                    crate::service::file::send_file(app, &path);
                }
            } else if tui.dialogs.show_room_file_list
                && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                if !tui.dialogs.room_file_list_parsed.is_empty() {
                    let idx = tui.dialogs.room_file_list_selected;
                    if idx < tui.dialogs.room_file_list_parsed.len() {
                        let entry = tui.dialogs.room_file_list_parsed.get(idx).unwrap();
                        app.add_msg(
                            crate::app::MsgDir::System,
                            "",
                            &l10n::tr_fmt1("msg_download_start", &entry.name),
                        );
                        if entry.file_id_hex.starts_with("local_") {
                            let local_id = entry.file_id_hex.trim_start_matches("local_");
                            crate::service::file::download_local_file(app, local_id, &entry.name);
                        } else {
                            crate::service::file::download_file_chunk(app, &entry.file_id_hex, 0);
                        }
                        tui.dialogs.show_room_file_list = false;
                    }
                }
            } else if tui.dialogs.show_safety_popup
                && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                tui.dialogs.show_safety_popup = false;
            } else if tui.dialogs.show_room_settings
                && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                tui.dialogs.show_room_settings = false;
            } else {
                match tui.focused_panel {
                    PanelFocus::Rooms => {}
                    PanelFocus::Toolbar => {
                        crate::dlog!("[TUI] Enter key: focused_panel=Toolbar, about to call handle_toolbar_enter");
                        crate::ui::chat::handle_toolbar_enter(app, tui);
                        crate::dlog!("[TUI] After handle_toolbar_enter: show_create_room={}, show_connect_popup={}, focused_panel={:?}", tui.dialogs.show_create_room, tui.dialogs.show_connect_popup, tui.focused_panel);
                    }
                    // 输入框：回车发送。有选中房间走房间发送，否则走 1v1 / 命令
                    PanelFocus::Input => {
                        if app.room.selected_room.is_some() {
                            crate::app::commands::exec_room_input(app, tui);
                        } else {
                            crate::app::commands::exec_input(app, tui);
                        }
                        tui.needs_redraw = true;
                    }
                    PanelFocus::Messages => {}
                }
            }
        }
        KeyCode::Esc => {
            if tui.show_rooms_view {
                tui.show_rooms_view = false;
                return true;
            }
            if tui.dialogs.show_settings {
                tui.dialogs.show_settings = false;
                return true;
            }
            if tui.dialogs.show_create_room {
                tui.dialogs.show_create_room = false;
                return true;
            }
            if tui.dialogs.show_join_room {
                tui.dialogs.show_join_room = false;
                return true;
            }
            if tui.dialogs.show_connect_popup {
                tui.dialogs.show_connect_popup = false;
                tui.dialogs.connect_error.clear();
                return true;
            }
            if tui.dialogs.show_relay_popup {
                tui.dialogs.show_relay_popup = false;
                return true;
            }
            if tui.dialogs.show_disconnect_popup {
                tui.dialogs.show_disconnect_popup = false;
                return true;
            }
            if tui.dialogs.show_safety_popup {
                tui.dialogs.show_safety_popup = false;
                return true;
            }
            if tui.dialogs.show_room_settings {
                tui.dialogs.show_room_settings = false;
                return true;
            }
            if tui.dialogs.show_file_input {
                tui.dialogs.show_file_input = false;
                return true;
            }
            if tui.dialogs.show_room_file_list {
                tui.dialogs.show_room_file_list = false;
                return true;
            }
        }
        KeyCode::Up | KeyCode::Down | KeyCode::Char('k' | 'j') => {
            handle_up_down(app, tui, key.code);
        }
        KeyCode::Char(ch) => {
            let use_loose_debounce = tui.dialogs.show_file_input
                || app.ui.input_text.contains('\\')
                || app.ui.room_input_text.contains('\\');
            if use_loose_debounce {
                let now = std::time::Instant::now();
                let elapsed = now.duration_since(tui.last_key_time);
                let is_dup = tui.last_key_char == Some(ch) && elapsed.as_millis() < 20;
                tui.last_key_time = now;
                tui.last_key_char = Some(ch);
                if is_dup {
                    return true;
                }
            } else if !tui.debounce_char(ch) {
                return true;
            }
            if tui.dialogs.show_settings && matches!(tui.focused_panel, PanelFocus::Rooms) {
                match tui.dialogs.settings_edit_field {
                    0 => app.cfg.cfg_port_str.push(ch),
                    1 => app.cfg.cfg_compression_level.push(ch),
                    5 => app.cfg.cfg_username.push(ch),
                    7 => app.cfg.cfg_tor_bridge.push(ch),
                    8 => app.cfg.cfg_download_dir.push(ch),
                    9 => app.cfg.cfg_storage_dir.push(ch),
                    _ => {}
                }
            } else if tui.dialogs.show_create_room
                && matches!(tui.focused_panel, PanelFocus::Rooms)
                && tui.room_form.create_room_focus == 0
            {
                tui.room_form.create_room_error.clear();
                tui.room_form.create_room_name.push(ch);
            } else if tui.dialogs.show_join_room
                && matches!(tui.focused_panel, PanelFocus::Rooms)
                && tui.room_form.join_room_focus == 0
            {
                tui.room_form.join_room_error.clear();
                tui.room_form.join_room_id.push(ch);
            } else if tui.dialogs.show_connect_popup
                && matches!(tui.focused_panel, PanelFocus::Rooms)
                && tui.dialogs.connect_focus == 0
            {
                tui.dialogs.connect_error.clear();
                tui.dialogs.connect_input.push(ch);
            } else if tui.dialogs.show_file_input && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                tui.dialogs.file_input_path.push(ch);
            }
        }
        KeyCode::Backspace => {
            if tui.dialogs.show_settings && matches!(tui.focused_panel, PanelFocus::Rooms) {
                match tui.dialogs.settings_edit_field {
                    0 => {
                        app.cfg.cfg_port_str.pop();
                    }
                    1 => {
                        app.cfg.cfg_compression_level.pop();
                    }
                    5 => {
                        app.cfg.cfg_username.pop();
                    }
                    7 => {
                        app.cfg.cfg_tor_bridge.pop();
                    }
                    8 => {
                        app.cfg.cfg_download_dir.pop();
                    }
                    9 => {
                        app.cfg.cfg_storage_dir.pop();
                    }
                    _ => {}
                }
            } else if tui.dialogs.show_connect_popup
                && matches!(tui.focused_panel, PanelFocus::Rooms)
                && tui.dialogs.connect_focus == 0
            {
                tui.dialogs.connect_input.pop();
            } else if tui.dialogs.show_file_input && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                tui.dialogs.file_input_path.pop();
            } else if tui.dialogs.show_create_room
                && matches!(tui.focused_panel, PanelFocus::Rooms)
                && tui.room_form.create_room_focus == 0
            {
                tui.room_form.create_room_error.clear();
                tui.room_form.create_room_name.pop();
            } else if tui.dialogs.show_join_room
                && matches!(tui.focused_panel, PanelFocus::Rooms)
                && tui.room_form.join_room_focus == 0
            {
                tui.room_form.join_room_error.clear();
                tui.room_form.join_room_id.pop();
            }
        }
        KeyCode::F(5) => {
            if tui.dialogs.show_settings {
                dialogs::apply_settings(app);
                tui.dialogs.show_settings = false;
            } else {
                tui.dialogs.show_settings = true;
            }
        }
        _ => {}
    }
    true
}

/// 处理 Up/Down 键导航
///
/// # Panics
///
/// 当内部调用 `unwrap()` 失败时 panic。
fn handle_up_down(app: &mut App, tui: &mut TuiState, key: KeyCode) -> bool {
    match key {
        KeyCode::Up | KeyCode::Char('k') => {
            if tui.dialogs.show_create_room && matches!(tui.focused_panel, PanelFocus::Rooms) {
                if tui.room_form.create_room_focus > 0 {
                    tui.room_form.create_room_focus =
                        tui.room_form.create_room_focus.wrapping_sub(1);
                }
            } else if tui.dialogs.show_join_room && matches!(tui.focused_panel, PanelFocus::Rooms) {
                if tui.room_form.join_room_focus > 0 {
                    tui.room_form.join_room_focus = tui.room_form.join_room_focus.wrapping_sub(1);
                }
            } else if tui.dialogs.show_connect_popup
                && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                if tui.dialogs.connect_focus > 0 {
                    tui.dialogs.connect_focus = tui.dialogs.connect_focus.wrapping_sub(1);
                }
            } else if tui.dialogs.show_room_file_list
                && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                if tui.dialogs.room_file_list_selected > 0 {
                    tui.dialogs.room_file_list_selected =
                        tui.dialogs.room_file_list_selected.wrapping_sub(1);
                }
            } else if tui.dialogs.show_settings && matches!(tui.focused_panel, PanelFocus::Rooms) {
                if tui.dialogs.settings_edit_field > 0 {
                    tui.dialogs.settings_edit_field =
                        tui.dialogs.settings_edit_field.wrapping_sub(1);
                }
            } else {
                match tui.focused_panel {
                    PanelFocus::Toolbar => {
                        if tui.toolbar_selected > 0 {
                            tui.toolbar_selected = tui.toolbar_selected.wrapping_sub(1);
                        }
                    }
                    PanelFocus::Rooms => {
                        if tui.rooms_list_selected > 0 {
                            tui.rooms_list_selected = tui.rooms_list_selected.wrapping_sub(1);
                        }
                    }
                    PanelFocus::Messages if tui.messages_scroll > 0 => {
                        tui.messages_scroll = tui.messages_scroll.wrapping_sub(1);
                    }
                    PanelFocus::Messages | PanelFocus::Input => {}
                }
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if tui.dialogs.show_create_room && matches!(tui.focused_panel, PanelFocus::Rooms) {
                if tui.room_form.create_room_focus < 4 {
                    tui.room_form.create_room_focus =
                        tui.room_form.create_room_focus.wrapping_add(1);
                }
            } else if tui.dialogs.show_join_room && matches!(tui.focused_panel, PanelFocus::Rooms) {
                if tui.room_form.join_room_focus < 2 {
                    tui.room_form.join_room_focus = tui.room_form.join_room_focus.wrapping_add(1);
                }
            } else if tui.dialogs.show_connect_popup
                && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                if tui.dialogs.connect_focus < 1 {
                    tui.dialogs.connect_focus = tui.dialogs.connect_focus.wrapping_add(1);
                }
            } else if tui.dialogs.show_room_file_list
                && matches!(tui.focused_panel, PanelFocus::Rooms)
            {
                if tui.dialogs.room_file_list_selected.wrapping_add(1)
                    < tui.dialogs.room_file_list_parsed.len()
                {
                    tui.dialogs.room_file_list_selected =
                        tui.dialogs.room_file_list_selected.wrapping_add(1);
                }
            } else if tui.dialogs.show_settings && matches!(tui.focused_panel, PanelFocus::Rooms) {
                if tui.dialogs.settings_edit_field < 9 {
                    tui.dialogs.settings_edit_field =
                        tui.dialogs.settings_edit_field.wrapping_add(1);
                }
            } else {
                match tui.focused_panel {
                    PanelFocus::Toolbar => {
                        let max_btn = crate::ui::chat::toolbar_button_count(app, tui);
                        if tui.toolbar_selected.wrapping_add(1) < max_btn {
                            tui.toolbar_selected = tui.toolbar_selected.wrapping_add(1);
                        }
                    }
                    PanelFocus::Rooms => {
                        if tui.rooms_list_selected.wrapping_add(1) < app.room.rooms.len() {
                            tui.rooms_list_selected = tui.rooms_list_selected.wrapping_add(1);
                            if let Some(room) = app.room.rooms.get(tui.rooms_list_selected) {
                                app.room.selected_room =
                                    app.room.rooms.iter().position(|(rid, _)| rid == &room.0);
                            }
                        }
                    }
                    PanelFocus::Messages => {
                        tui.messages_scroll = tui.messages_scroll.wrapping_add(1);
                    }
                    PanelFocus::Input => {}
                }
            }
        }
        _ => return false,
    }
    true
}

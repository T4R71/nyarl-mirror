//! 状态快照的采集与回放：daemon 采集，前端回放到自己的 `App`/`TuiState`。
//!
//! 渲染代码只读这些字段，因此前端不需要任何业务逻辑，行为与 daemon 侧完全一致。

use crate::app::App;
use crate::ipc::proto::{
    AppSnapshot, CfgSnapshot, TuiSnapshot, UiSnapshot,
};
use crate::ui::term::state::TuiState;

/// 采集一份可渲染快照
#[must_use]
pub fn capture(app: &App, tui: &TuiState) -> UiSnapshot {
    let rooms: Vec<([u8; 32], String)> = app.room.rooms.clone();
    let room_has_key = rooms
        .iter()
        .map(|(rid, _)| {
            (
                hex::encode(rid),
                app.room
                    .room_keys
                    .get(rid)
                    .map(|state| state.has_pq_room_key())
                    .unwrap_or(false),
            )
        })
        .collect();
    let room_transport = rooms
        .iter()
        .map(|(rid, _)| (hex::encode(rid), transport_code(app, rid)))
        .collect();
    UiSnapshot {
        lang: crate::ui::l10n::lang_code(),
        app: AppSnapshot {
            messages: app.ui.messages.clone(),
            rooms: rooms
                .iter()
                .map(|(rid, name)| (hex::encode(rid), name.clone()))
                .collect(),
            selected_room: app.room.selected_room,
            input_text: app.ui.input_text.clone(),
            room_input_text: app.ui.room_input_text.clone(),
            peer_id_hex: app.net.peer_id_hex.clone(),
            safety_code: app.net.safety_code.clone(),
            identity_loaded: app.net.identity_loaded,
            port: app.net.port,
            status_text: app.net.status_text.clone(),
            has_1v1: app.net.has_1v1,
            pending_clipboard: app.ui.pending_clipboard.clone(),
            room_file_list_json: app.ui.room_file_list_json.clone(),
            popup_msg: app.ui.popup_msg.clone(),
            username: app.ui.username.clone(),
            show_username_popup: app.ui.show_username_popup,
            setup_pending: app.setup_pending,
            is_first: app.auth.is_first,
            passphrase_error: app.auth.passphrase_error.clone(),
            pin_locked_permanent: app.auth.pin_locked_permanent,
            pin_enabled: app.auth.pin_enabled,
            room_has_key,
            room_transport,
            cfg: CfgSnapshot {
                lang: app.cfg.cfg_lang,
                compression: app.cfg.cfg_compression,
                compression_level: app.cfg.cfg_compression_level.clone(),
                port_str: app.cfg.cfg_port_str.clone(),
                status: app.cfg.cfg_status.clone(),
                device_lock: app.cfg.cfg_device_lock,
                pin_enabled: app.cfg.cfg_pin_enabled,
                username: app.cfg.cfg_username.clone(),
                download_dir: app.cfg.cfg_download_dir.clone(),
                storage_dir: app.cfg.cfg_storage_dir.clone(),
                tor_bridge: app.cfg.cfg_tor_bridge.clone(),
                device_anchor: app.cfg.cfg_device_anchor.clone(),
            },
        },
        tui: TuiSnapshot {
            dialogs: tui.dialogs.clone(),
            room_form: tui.room_form.clone(),
            onboarding: tui.onboarding.clone(),
            login: tui.login.clone(),
            focused_panel: tui.focused_panel,
            toolbar_selected: tui.toolbar_selected,
            rooms_list_selected: tui.rooms_list_selected,
            messages_scroll: tui.messages_scroll,
            show_rooms_view: tui.show_rooms_view,
        },
    }
}

/// 传输策略码：0=Tor 必需，1=仅本地直连，2=未知/不可用
fn transport_code(app: &App, room_id: &[u8; 32]) -> u8 {
    let Some(storage) = app.storage.as_ref() else {
        return 2;
    };
    match crate::store::config::room_transport_policy(storage, room_id) {
        Ok(crate::store::config::TransportPolicy::TorRequired) => 0,
        Ok(crate::store::config::TransportPolicy::DirectLocalOnly) => 1,
        Err(_) => 2,
    }
}

/// 把 daemon 快照写进前端本地的 `App`/`TuiState`
pub fn apply(snapshot: &UiSnapshot, app: &mut App, tui: &mut TuiState) {
    if snapshot.lang == 1 {
        crate::ui::l10n::set_lang_en();
    } else {
        crate::ui::l10n::set_lang_zh();
    }

    let snap = &snapshot.app;
    app.ui.messages = snap.messages.clone();
    app.room.rooms = decode_rooms(&snap.rooms);
    app.room.selected_room = snap.selected_room;
    app.ui.input_text.clone_from(&snap.input_text);
    app.ui.room_input_text.clone_from(&snap.room_input_text);
    app.net.peer_id_hex.clone_from(&snap.peer_id_hex);
    app.net.safety_code.clone_from(&snap.safety_code);
    app.net.identity_loaded = snap.identity_loaded;
    app.net.port = snap.port;
    app.net.status_text.clone_from(&snap.status_text);
    app.net.has_1v1 = snap.has_1v1;
    app.ui.pending_clipboard.clone_from(&snap.pending_clipboard);
    app.ui.room_file_list_json.clone_from(&snap.room_file_list_json);
    app.ui.popup_msg.clone_from(&snap.popup_msg);
    app.ui.username.clone_from(&snap.username);
    app.ui.show_username_popup = snap.show_username_popup;
    app.setup_pending = snap.setup_pending;
    app.auth.is_first = snap.is_first;
    app.auth.passphrase_error.clone_from(&snap.passphrase_error);
    app.auth.pin_locked_permanent = snap.pin_locked_permanent;
    app.auth.pin_enabled = snap.pin_enabled;

    app.mirror.room_has_key = snap
        .room_has_key
        .iter()
        .filter_map(|(hex_id, has_key)| Some((decode_room_id(hex_id)?, *has_key)))
        .collect();
    app.mirror.room_transport = snap
        .room_transport
        .iter()
        .filter_map(|(hex_id, code)| Some((decode_room_id(hex_id)?, *code)))
        .collect();

    let cfg = &snap.cfg;
    app.cfg.cfg_lang = cfg.lang;
    app.cfg.cfg_compression = cfg.compression;
    app.cfg.cfg_compression_level.clone_from(&cfg.compression_level);
    app.cfg.cfg_port_str.clone_from(&cfg.port_str);
    app.cfg.cfg_status.clone_from(&cfg.status);
    app.cfg.cfg_device_lock = cfg.device_lock;
    app.cfg.cfg_pin_enabled = cfg.pin_enabled;
    app.cfg.cfg_username.clone_from(&cfg.username);
    app.cfg.cfg_download_dir.clone_from(&cfg.download_dir);
    app.cfg.cfg_storage_dir.clone_from(&cfg.storage_dir);
    app.cfg.cfg_tor_bridge.clone_from(&cfg.tor_bridge);
    app.cfg.cfg_device_anchor.clone_from(&cfg.device_anchor);

    let tui_snap = &snapshot.tui;
    tui.dialogs = tui_snap.dialogs.clone();
    tui.room_form = tui_snap.room_form.clone();
    tui.onboarding = tui_snap.onboarding.clone();
    tui.login = tui_snap.login.clone();
    tui.focused_panel = tui_snap.focused_panel;
    tui.toolbar_selected = tui_snap.toolbar_selected;
    tui.rooms_list_selected = tui_snap.rooms_list_selected;
    tui.messages_scroll = tui_snap.messages_scroll;
    tui.show_rooms_view = tui_snap.show_rooms_view;
    tui.needs_redraw = true;
}

fn decode_rooms(rooms: &[(String, String)]) -> Vec<([u8; 32], String)> {
    rooms
        .iter()
        .filter_map(|(hex_id, name)| Some((decode_room_id(hex_id)?, name.clone())))
        .collect()
}

fn decode_room_id(hex_id: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_id).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

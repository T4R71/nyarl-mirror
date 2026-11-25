use crate::app::{App, MsgDir};
use crate::network::node::UserMsg;
use crate::ui::l10n;
use crate::ui::term::TuiState;

/// 开关类配置项在界面上的取值文案
fn on_off_label(enabled: bool) -> &'static str {
    if enabled {
        l10n::tr("settings_on")
    } else {
        l10n::tr("settings_off_val")
    }
}

/// `/allowpublic [on|off]` 的目标值：空参数取反，认不出的参数返回 `None`。
fn allow_public_target(arg: &str, current: bool) -> Option<bool> {
    match arg.trim().to_ascii_lowercase().as_str() {
        "" => Some(!current),
        "on" | "1" | "true" | "yes" => Some(true),
        "off" | "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// 执行房间输入（已连接房间时使用）
pub fn exec_room_input(app: &mut App, tui: &mut TuiState) {
    let text = app.ui.room_input_text.trim().to_owned();
    if text.is_empty() {
        return;
    }
    app.ui.room_input_text.clear();
    app.ui.auto_scroll = true;

    if text.starts_with('/') {
        app.ui.input_text = text;
        exec_input(app, tui);
        return;
    }

    if let Some(idx) = app.room.selected_room {
        if let Some((rid, _name)) = app.room.rooms.get(idx) {
            let rid = *rid;
            let default_rid = crate::app::helpers::default_room_id();

            // 本地房间不需要中继
            if rid == default_rid {
                crate::service::room::send_room_msg(app, &text);
                return;
            }

            let relay = app.room.room_relays.get(&rid).cloned().unwrap_or_default();
            if relay.is_empty() {
                tui.dialogs.show_relay_popup = true;
                tui.dialogs.relay_popup_reason = "send".into();
                return;
            }

            crate::service::room::send_room_msg(app, &text);
        }
    } else {
        app.add_msg(MsgDir::System, "", l10n::tr("msg_no_room_selected"));
    }
}

/// 执行主输入（聊天命令或普通消息）
pub fn exec_input(app: &mut App, tui: &mut TuiState) {
    let text = app.ui.input_text.trim().to_owned();
    if text.is_empty() {
        return;
    }
    app.ui.input_text.clear();
    app.ui.auto_scroll = true;

    if let Some(stripped) = text.strip_prefix('/') {
        let parts: Vec<&str> = stripped.splitn(3, ' ').collect();
        let Some(&cmd) = parts.first() else {
            app.add_msg(MsgDir::System, "", "空命令");
            return;
        };
        match cmd {
            "connect" => {
                if parts.len() > 1 {
                    let target = parts.get(1..).unwrap_or(&[]).join(" ");
                    crate::service::connect::handle_connect(app, &target);
                } else {
                    app.add_msg(MsgDir::System, "", l10n::tr("cmd_usage_connect"));
                }
            }
            "invite" => {
                if app.room.selected_room.is_some() {
                    crate::service::room::generate_room_invite(app);
                } else {
                    crate::service::invite::generate_invite(app);
                }
            }

            "roominfo" => {
                crate::service::room::room_info(app);
            }

            "pin" => {
                let arg = parts.get(1..).unwrap_or(&[]).join(" ");
                crate::service::room::set_room_pinned(app, &arg, true);
            }

            "unpin" => {
                let arg = parts.get(1..).unwrap_or(&[]).join(" ");
                crate::service::room::set_room_pinned(app, &arg, false);
            }

            "kick" => {
                let arg = parts.get(1..).unwrap_or(&[]).join(" ");
                crate::service::membership::kick_member(app, &arg);
            }

            "leave" => {
                let arg = parts.get(1..).unwrap_or(&[]).join(" ");
                crate::service::membership::leave_room(app, &arg);
            }

            "help" | "h" => {
                let help = [
                    l10n::tr("help_connect"),
                    l10n::tr("help_invite"),
                    l10n::tr("help_createroom"),
                    l10n::tr("help_joinroom"),
                    l10n::tr("help_roominfo"),
                    l10n::tr("help_kick"),
                    l10n::tr("help_leave"),
                    l10n::tr("help_pin"),
                    l10n::tr("help_unpin"),
                    l10n::tr("help_sendfile"),
                    l10n::tr("help_settings"),
                    l10n::tr("help_status"),
                    l10n::tr("help_allowpublic"),
                    l10n::tr("help_clear"),
                ];
                for h in &help {
                    app.add_msg(MsgDir::System, "", h);
                }
            }
            "clear" => {
                app.ui.messages.clear();
                app.add_msg(MsgDir::System, "", l10n::tr("messages_cleared"));
            }
            "status" => {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &l10n::tr_fmt1("msg_peer_id", &app.net.peer_id_hex),
                );
                app.add_msg(
                    MsgDir::System,
                    "",
                    &l10n::tr_fmt1("msg_safety_code", &app.net.safety_code),
                );
                app.add_msg(
                    MsgDir::System,
                    "",
                    &l10n::tr_fmt1(
                        "msg_allow_public_endpoint",
                        &on_off_label(crate::store::config::allow_public_endpoint()),
                    ),
                );
            }
            "allowpublic" => {
                let arg = parts.get(1).copied().unwrap_or("");
                let current = crate::store::config::allow_public_endpoint();
                let Some(want) = allow_public_target(arg, current) else {
                    app.add_msg(
                        MsgDir::System,
                        "",
                        &l10n::tr_fmt1("cmd_usage_allowpublic", &on_off_label(current)),
                    );
                    return;
                };
                // 写回配置时 `sync_globals` 会同步运行时开关，下一次地址通告即生效。
                let mut cfg = crate::store::config::AppConfig::load();
                cfg.allow_public_endpoint = want;
                cfg.save();
                let actual = crate::store::config::allow_public_endpoint();
                let message = if actual == want {
                    l10n::tr(if want {
                        "msg_allow_public_endpoint_on"
                    } else {
                        "msg_allow_public_endpoint_off"
                    })
                    .to_owned()
                } else {
                    l10n::tr_fmt1("msg_allow_public_endpoint_failed", &on_off_label(actual))
                };
                app.add_msg(MsgDir::System, "", &message);
            }
            "settings" | "set" => {
                tui.dialogs.show_settings = true;
            }
            "sendfile" => {
                let path = if parts.len() > 1 {
                    parts.get(1).expect("parts has 2+").to_owned()
                } else {
                    app.add_msg(MsgDir::System, "", l10n::tr("cmd_usage_sendfile"));
                    return;
                };
                crate::service::file::send_file(app, path);
            }
            "createroom" => {
                if parts.len() > 1 {
                    if let Ok(room_code) =
                        crate::format::parse_room_invite(parts.get(1).expect("parts has 2+"))
                    {
                        if let crate::format::ParsedRoomCode::DevelopmentCreate(capability) =
                            room_code
                        {
                            let room_name = if parts.len() > 2 {
                                parts.get(2).copied().expect("parts has 3+").to_owned()
                            } else {
                                "NewRoom".to_owned()
                            };
                            crate::service::room::create_room(
                                app,
                                &capability,
                                &room_name,
                                u8::try_from(tui.room_form.create_room_invite_policy).unwrap_or(0),
                                tui.room_form.create_room_approval,
                            );
                        } else {
                            app.add_msg(
                                MsgDir::System,
                                "",
                                "This is an invite code, not a create code. Use /joinroom",
                            );
                        }
                    } else {
                        app.add_msg(
                            MsgDir::System,
                            "",
                            "Invalid authenticated room creation code",
                        );
                    }
                } else {
                    app.add_msg(MsgDir::System, "", l10n::tr("cmd_usage_createroom"));
                }
            }
            "joinroom" => {
                if parts.len() > 1 {
                    if let Ok(room_code) =
                        crate::format::parse_room_invite(parts.get(1).expect("parts has 2+"))
                    {
                        if let crate::format::ParsedRoomCode::DevelopmentInvite(invite) = room_code {
                            crate::service::room::join_room(app, invite);
                        } else {
                            app.add_msg(
                                MsgDir::System,
                                "",
                                "This is a create code, not an invite code. Use /createroom",
                            );
                        }
                    } else {
                        app.add_msg(
                            MsgDir::System,
                            "",
                            "Invalid authenticated room invitation",
                        );
                    }
                } else {
                    app.add_msg(
                        MsgDir::System,
                        "",
                        "Usage: /joinroom <authenticated-room-invite>",
                    );
                }
            }

            "roomconfig" => {
                if parts.len() > 1 {
                    let config_json = parts.get(1..).unwrap_or(&[]).join(" ");
                    crate::service::file::update_room_config(app, &config_json);
                } else {
                    app.add_msg(MsgDir::System, "", "Usage: /roomconfig <json>");
                }
            }

            // 假库口令：只动容器头部的假库密钥槽。/duress 故意不进 /help，两个库
            // 看到的帮助文本因此完全一致。
            "duress" => {
                let Some(storage) = app.storage.clone() else {
                    app.add_msg(MsgDir::System, "", l10n::tr("msg_storage_unavailable"));
                    return;
                };
                match parts.get(1).copied() {
                    Some("set") => {
                        let passphrase = parts.get(2..).unwrap_or(&[]).join(" ");
                        if passphrase.trim().is_empty() {
                            app.add_msg(MsgDir::System, "", l10n::tr("cmd_usage_duress"));
                            return;
                        }
                        match crate::auth::passphrase::set_duress_passphrase(&storage, &passphrase) {
                            Ok(()) => app.add_msg(MsgDir::System, "", l10n::tr("msg_duress_set")),
                            Err(error) => app.add_msg(
                                MsgDir::System,
                                "",
                                &l10n::tr_fmt1("msg_duress_failed", &format!("{error:?}")),
                            ),
                        }
                    }
                    Some("clear") => {
                        match crate::auth::passphrase::clear_duress_passphrase(&storage) {
                            Ok(()) => {
                                app.add_msg(MsgDir::System, "", l10n::tr("msg_duress_cleared"));
                            }
                            Err(error) => app.add_msg(
                                MsgDir::System,
                                "",
                                &l10n::tr_fmt1("msg_duress_failed", &format!("{error:?}")),
                            ),
                        }
                    }
                    _ => app.add_msg(MsgDir::System, "", l10n::tr("cmd_usage_duress")),
                }
            }

            _ => app.add_msg(MsgDir::System, "", &format!("Unknown command: /{cmd}")),
        }
    } else if let Some(ref tx) = app.net.user_tx {
        _ = tx.send(UserMsg::Text(text.clone()));
        app.add_msg(MsgDir::Sent, "Me", &text);
    } else {
        app.add_msg(
            MsgDir::System,
            "",
            "No active session. Paste an invite code or use /connect.",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_public_argument_parsing() {
        // 空参数取反
        assert_eq!(allow_public_target("", false), Some(true));
        assert_eq!(allow_public_target("  ", true), Some(false));
        for on in ["on", "ON", "1", "true", "yes", " on "] {
            assert_eq!(allow_public_target(on, false), Some(true), "{on}");
            assert_eq!(allow_public_target(on, true), Some(true), "{on}");
        }
        for off in ["off", "OFF", "0", "false", "no"] {
            assert_eq!(allow_public_target(off, false), Some(false), "{off}");
            assert_eq!(allow_public_target(off, true), Some(false), "{off}");
        }
        for rejected in ["maybe", "onoff", "2", "on \u{2013}x"] {
            assert_eq!(allow_public_target(rejected, false), None, "{rejected}");
        }
    }

    #[test]
    fn allow_public_endpoint_strings_exist_in_both_languages() {
        for key in [
            "help_allowpublic",
            "msg_allow_public_endpoint",
            "msg_allow_public_endpoint_on",
            "msg_allow_public_endpoint_off",
            "msg_allow_public_endpoint_failed",
            "cmd_usage_allowpublic",
            "settings_on",
            "settings_off_val",
        ] {
            assert!(l10n::has_key(0, key), "中文缺少 {key}");
            assert!(l10n::has_key(1, key), "英文缺少 {key}");
        }
    }
}

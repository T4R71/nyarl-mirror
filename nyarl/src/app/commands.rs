use crate::app::{App, MsgDir};
use crate::network::node::UserMsg;
use crate::ui::l10n;
use crate::ui::term::TuiState;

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

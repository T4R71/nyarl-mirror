use crate::app::{App, Message, MsgDir};
use crate::network::node::NetCmd;
use crate::ui::l10n;

/// 创建 MLS 群聊房间
#[allow(clippy::too_many_arguments)]
pub fn create_room(
    app: &mut App,
    relay_addr: &str,
    tls_fingerprint: [u8; 32],
    room_name: &str,
    policy: u8,
    approval: bool,
    use_tor: bool,
    create_token: &[u8; 16],
) {
    let mut rid = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rid);
    match crate::crypto::mls_group::MlsGroupState::create(rid.to_vec(), room_name, policy, approval)
    {
        Ok(state) => {
            if let Some(ref storage) = app.storage {
                let _ = (|| -> Result<(), crate::error::PqcError> {
                    let enc_key = crate::crypto::mls_group::derive_room_key(&rid)?;
                    let data = state.serialize_encrypted(&enc_key)?;
                    let db_key = format!("room:state:{}", hex::encode(rid));
                    crate::store::storage::AppStorage::ks_write(
                        &storage.db,
                        &storage.rooms_ks,
                        |tx, ks| {
                            tx.insert(ks, db_key.as_bytes(), &data);
                            Ok(())
                        },
                    )?;
                    Ok(())
                })();
            }
            app.room.room_keys.insert(rid, state);
            app.room.rooms.push((rid, room_name.to_owned()));
            app.room.room_relays.insert(rid, relay_addr.to_owned());
            app.room
                .room_relay_fingerprints
                .insert(rid, tls_fingerprint);
            app.send_cmd(NetCmd::CreateRoom {
                relay: relay_addr.to_owned(),
                tls_fingerprint,
                room_name: room_name.to_owned(),
                room_id: rid,
                create_token: *create_token,
                use_tor,
            });
            if let Some(ref storage) = app.storage {
                crate::store::config::set_room_use_tor(storage, &rid, use_tor);
            }
            app.add_msg(MsgDir::System, "", l10n::tr("msg_room_created"));
            app.add_msg(
                MsgDir::System,
                "",
                &l10n::tr_fmt1("room_id_share", &hex::encode(rid)),
            );
            app.add_msg(MsgDir::System, "", l10n::tr("msg_room_creator_hint"));
        }
        Err(e) => app.add_msg(
            MsgDir::System,
            "",
            &l10n::tr_fmt1("mls_init_error", &format!("{e:?}")),
        ),
    }
}

/// 加入 MLS 群聊房间
pub fn join_room(
    app: &mut App,
    relay_addr: &str,
    tls_fingerprint: [u8; 32],
    rid: [u8; 32],
    use_tor: bool,
    invite_token: &[u8; 16],
) {
    let rid_hex = hex::encode(rid);
    let short_name = l10n::tr_fmt1(
        "room_default_name",
        &rid_hex[..8.min(rid_hex.len())].to_string(),
    );
    match crate::crypto::mls_group::MlsGroupState::prepare_joiner("User") {
        Ok(state) => {
            if let Some(ref storage) = app.storage {
                let _ = (|| -> Result<(), crate::error::PqcError> {
                    let enc_key = crate::crypto::mls_group::derive_room_key(&rid)?;
                    let data = state.serialize_encrypted(&enc_key)?;
                    let db_key = format!("room:state:{}", hex::encode(rid));
                    crate::store::storage::AppStorage::ks_write(
                        &storage.db,
                        &storage.rooms_ks,
                        |tx, ks| {
                            tx.insert(ks, db_key.as_bytes(), &data);
                            Ok(())
                        },
                    )?;
                    Ok(())
                })();
            }
            let kp_bytes = state.export_key_package().unwrap_or_default();
            let kp_hex = hex::encode(&kp_bytes);
            app.room.room_keys.insert(rid, state);
            app.room.rooms.push((rid, short_name));
            app.room.room_relays.insert(rid, relay_addr.to_owned());
            app.room
                .room_relay_fingerprints
                .insert(rid, tls_fingerprint);
            app.send_cmd(NetCmd::JoinRoom {
                relay: relay_addr.to_owned(),
                tls_fingerprint,
                room_id: rid,
                invite_token: *invite_token,
                use_tor,
            });
            if let Some(ref storage) = app.storage {
                crate::store::config::set_room_use_tor(storage, &rid, use_tor);
            }
            app.add_msg(
                MsgDir::System,
                "",
                &l10n::tr_fmt1("msg_joined_room_id", &rid_hex),
            );
            app.add_msg(MsgDir::System, "", l10n::tr("msg_send_kp_hint"));
            app.add_msg(
                MsgDir::System,
                "",
                &l10n::tr_fmt1("msg_keypackage", &kp_hex),
            );
        }
        Err(e) => app.add_msg(
            MsgDir::System,
            "",
            &l10n::tr_fmt1("join_error", &format!("{e:?}")),
        ),
    }
}

/// 发送房间消息
pub fn send_room_msg(app: &mut App, content: &str) {
    if app.room.selected_room.is_none() {
        app.add_msg(MsgDir::System, "", l10n::tr("msg_no_room_selected"));
        return;
    }
    if let Some(idx) = app.room.selected_room {
        if let Some((rid, _name)) = app.room.rooms.get(idx) {
            let rid = *rid;
            let default_rid = crate::app::helpers::default_room_id();
            let is_local = rid == default_rid;

            if let Some(state) = app.room.room_keys.get_mut(&rid) {
                match state.encrypt_message(content.as_bytes()) {
                    Ok(ct) => {
                        // Create message with room_id and display
                        let mut msg = Message::from_parts(
                            MsgDir::Sent,
                            "Me",
                            content,
                            crate::app::helpers::now_time(),
                        );
                        msg.room_id = Some(hex::encode(rid));
                        app.ui.messages.push(msg.clone());

                        // All room messages are persisted
                        if let Some(ref storage) = app.storage {
                            let rid_copy = rid;
                            let msg_copy = msg.clone();
                            if let Err(e) =
                                crate::store::history::append_message(storage, &msg_copy, &rid_copy)
                            {
                                crate::dlog!("[history] room append failed: {:?}", e);
                            }
                        }

                        if is_local {
                            // Local room: no network send needed
                        } else {
                            // Online room: send via relay
                            let relay = app.room.room_relays.get(&rid).cloned().unwrap_or_default();
                            let Some(&tls_fingerprint) =
                                app.room.room_relay_fingerprints.get(&rid)
                            else {
                                app.add_msg(MsgDir::System, "", "房间 TLS 指纹缺失");
                                return;
                            };
                            let use_tor = app.storage.as_ref().is_some_and(|storage| {
                                crate::store::config::room_use_tor(storage, &rid)
                            });
                            app.send_cmd(NetCmd::RoomMsg {
                                relay,
                                tls_fingerprint,
                                room_id: rid,
                                text: ct,
                                use_tor,
                            });
                            if let Some(ref storage) = app.storage {
                                if let Some(state) = app.room.room_keys.get(&rid) {
                                    let _ = (|| -> Result<(), crate::error::PqcError> {
                                        let enc_key =
                                            crate::crypto::mls_group::derive_room_key(&rid)?;
                                        let data = state.serialize_encrypted(&enc_key)?;
                                        let db_key = format!("room:state:{}", hex::encode(rid));
                                        crate::store::storage::AppStorage::ks_write(
                                            &storage.db,
                                            &storage.rooms_ks,
                                            |tx, ks| {
                                                tx.insert(ks, db_key.as_bytes(), &data);
                                                Ok(())
                                            },
                                        )?;
                                        Ok(())
                                    })();
                                }
                            }
                        }
                    }
                    Err(e) => app.add_msg(
                        MsgDir::System,
                        "",
                        &l10n::tr_fmt1("encrypt_error", &format!("{e:?}")),
                    ),
                }
            } else {
                app.add_msg(MsgDir::System, "", l10n::tr("msg_room_key_unavail"));
            }
        }
    }
}

/// 显示房间信息
pub fn room_info(app: &mut App) {
    if let Some(idx) = app.room.selected_room {
        let (rid, name) = app
            .room
            .rooms
            .get(idx)
            .map(|(r, n)| (*r, n.clone()))
            .unwrap_or(([0u8; 32], String::new()));
        if name.is_empty() {
            app.add_msg(MsgDir::System, "", l10n::tr("msg_no_room_selected"));
        } else {
            let rid_hex = hex::encode(rid);
            app.add_msg(MsgDir::System, "", &l10n::tr_fmt1("room_label", &name));
            app.add_msg(
                MsgDir::System,
                "",
                &l10n::tr_fmt1("msg_room_id_short", &rid_hex[..16].to_string()),
            );
            let has_key = app
                .room
                .room_keys
                .get(&rid)
                .is_some_and(|s| s.has_pq_room_key());
            app.add_msg(
                MsgDir::System,
                "",
                &l10n::tr_fmt1(
                    "msg_pq_key_status",
                    &if has_key {
                        l10n::tr("set")
                    } else {
                        l10n::tr("not_set")
                    },
                ),
            );
        }
        return;
    }
    app.add_msg(MsgDir::System, "", l10n::tr("msg_no_room_selected"));
}

/// 生成房间邀请码
pub fn generate_room_invite(app: &mut App) {
    if let Some(idx) = app.room.selected_room {
        if let Some((rid, _name)) = app.room.rooms.get(idx) {
            let relay = app.room.room_relays.get(rid).cloned().unwrap_or_default();
            let Some(&tls_fingerprint) = app.room.room_relay_fingerprints.get(rid) else {
                app.add_msg(MsgDir::System, "", "房间 TLS 指纹缺失");
                return;
            };
            let use_tor = app
                .storage
                .as_ref()
                .is_some_and(|storage| crate::store::config::room_use_tor(storage, rid));
            app.send_cmd(NetCmd::RoomInviteGen {
                relay,
                tls_fingerprint,
                room_id: *rid,
                use_tor,
            });
            return;
        }
    }
    app.add_msg(MsgDir::System, "", l10n::tr("msg_no_room_selected"));
}

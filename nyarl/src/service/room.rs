use crate::app::{App, Message, MsgDir};
use crate::network::node::NetCmd;
use crate::room_protocol::{
    DevelopmentRoomCreateCapability, DevelopmentRoomGenesisCore, DevelopmentRoomInvite,
};
use crate::store::config::TransportPolicy;
use crate::ui::l10n;

pub(crate) fn required_room_transport_policy(app: &mut App, rid: &[u8; 32]) -> Option<TransportPolicy> {
    let result = app.storage.as_ref().map_or_else(
        || {
            Err(crate::error::PqcError::Storage(
                "application storage is unavailable".into(),
            ))
        },
        |storage| crate::store::config::room_transport_policy(storage, rid),
    );
    match result {
        Ok(policy) => Some(policy),
        Err(error) => {
            app.add_msg(
                MsgDir::System,
                "",
                &format!("房间传输策略不可验证，已禁止联网: {error}"),
            );
            None
        }
    }
}

fn relay_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 创建 MLS 群聊房间
pub fn create_room(
    app: &mut App,
    capability: &DevelopmentRoomCreateCapability,
    room_name: &str,
    invite_policy: u8,
    approval: bool,
) {
    let validation = crate::room_protocol::unix_time_ms()
        .and_then(|now_ms| capability.validate_at(now_ms));
    if let Err(error) = validation {
        app.add_msg(
            MsgDir::System,
            "",
            &format!("房间创建能力无效，未发送建房请求: {error}"),
        );
        return;
    }
    let transport_policy = capability.transport_policy;
    let mut rid = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rid);
    match crate::crypto::mls_group::MlsGroupState::create(
        rid.to_vec(),
        &app.net.peer_id_hex,
        invite_policy,
        approval,
    ) {
        Ok(mut state) => {
            let genesis = match DevelopmentRoomGenesisCore::new(
                rid,
                capability.relay_tls_fingerprint,
                transport_policy,
                state.room_auth_public_key(),
            )
            .map_err(crate::error::PqcError::Crypto)
            .and_then(|core| state.sign_and_bind_development_room_genesis(core))
            {
                Ok(genesis) => genesis,
                Err(error) => {
                    app.add_msg(
                        MsgDir::System,
                        "",
                        &format!("房间创世绑定失败，未发送建房请求: {error}"),
                    );
                    return;
                }
            };
            let persist_result = app.storage.as_ref().map_or_else(
                || {
                    Err(crate::error::PqcError::Storage(
                        "application storage is unavailable".into(),
                    ))
                },
                |storage| {
                    let enc_key = crate::crypto::mls_group::derive_room_key(&rid)?;
                    let data = state.serialize_encrypted(&enc_key)?;
                    crate::store::config::initialize_room_state_and_transport_policy(
                        storage,
                        &rid,
                        &data,
                        transport_policy,
                    )
                },
            );
            if let Err(error) = persist_result {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("房间初始化未持久化，未发送建房请求: {error}"),
                );
                return;
            }
            app.room.room_keys.insert(rid, state);
            app.room.rooms.push((rid, room_name.to_owned()));
            let relay_addr = relay_endpoint(&capability.relay_host, capability.relay_port);
            app.room.room_relays.insert(rid, relay_addr.clone());
            app.room
                .room_relay_fingerprints
                .insert(rid, capability.relay_tls_fingerprint);
            app.send_cmd(NetCmd::CreateRoom {
                relay: relay_addr,
                tls_fingerprint: capability.relay_tls_fingerprint,
                room_name: room_name.to_owned(),
                room_id: rid,
                capability: capability.clone(),
                room_genesis: genesis,
            });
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
    invite: DevelopmentRoomInvite,
) {
    let validation =
        crate::room_protocol::unix_time_ms().and_then(|now_ms| invite.verify_at(now_ms));
    if let Err(error) = validation {
        app.add_msg(
            MsgDir::System,
            "",
            &format!("房间邀请认证失败，未发送入房请求: {error}"),
        );
        return;
    }
    let rid = invite.core.room_id;
    // 邀请绑定：加入凭据必须来自邀请码 `#` 后缀。没带就明确报错，不降级放行——
    // 否则创建者会拒发 Welcome，而本机还会白等一场。
    let Some(join_secret) = invite.join_secret else {
        app.add_msg(MsgDir::System, "", "邀请码缺少加入凭据，请让创建者重新生成");
        return;
    };
    let transport_policy = invite.core.transport_policy;
    let rid_hex = hex::encode(rid);
    let short_name = l10n::tr_fmt1(
        "room_default_name",
        &rid_hex[..8.min(rid_hex.len())].to_string(),
    );
    // 凭据用本机 peer id：后续发射 Welcome 时创建者会校验 KeyPackage 凭据等于已认证 peer id，
    // 移除成员也按同一凭据定位叶子。
    let self_peer = app.net.peer_id_hex.clone();
    match crate::crypto::mls_group::MlsGroupState::prepare_joiner(&self_peer) {
        Ok(mut state) => {
            if let Err(error) = state.bind_development_room_genesis(invite.genesis.clone()) {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("加入房间创世绑定失败，未发送入房请求: {error}"),
                );
                return;
            }
            let kp_bytes = match state.export_key_package() {
                Ok(key_package) => key_package,
                Err(error) => {
                    app.add_msg(
                        MsgDir::System,
                        "",
                        &format!("加入房间密钥包生成失败: {error}"),
                    );
                    return;
                }
            };
            let persist_result = app.storage.as_ref().map_or_else(
                || {
                    Err(crate::error::PqcError::Storage(
                        "application storage is unavailable".into(),
                    ))
                },
                |storage| {
                    let enc_key = crate::crypto::mls_group::derive_room_key(&rid)?;
                    let data = state.serialize_encrypted(&enc_key)?;
                    crate::store::config::initialize_room_state_and_transport_policy(
                        storage,
                        &rid,
                        &data,
                        transport_policy,
                    )
                },
            );
            if let Err(error) = persist_result {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("加入状态未持久化，未发送入房请求: {error}"),
                );
                return;
            }
            let kp_hex = hex::encode(&kp_bytes);
            app.room.room_keys.insert(rid, state);
            // 加入凭据一路带到 KeyPackage（`NetEvent::RoomJoined` / `SessionReady` 两处发送点）
            app.room.invite_binding.begin_joining(rid, join_secret);
            app.room.rooms.push((rid, short_name));
            let relay_addr = relay_endpoint(&invite.core.relay_host, invite.core.relay_port);
            app.room.room_relays.insert(rid, relay_addr.clone());
            app.room
                .room_relay_fingerprints
                .insert(rid, invite.core.relay_tls_fingerprint);
            app.send_cmd(NetCmd::JoinRoom {
                relay: relay_addr,
                tls_fingerprint: invite.core.relay_tls_fingerprint,
                room_id: rid,
                invite_token: invite.core.invite_token,
                room_genesis: invite.genesis,
            });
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
            // The KeyPackage is sent only after the pinned relay confirms the room creator's
            // identity in `NetEvent::RoomJoined`.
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

            let network_route = if is_local {
                None
            } else {
                let relay = app.room.room_relays.get(&rid).cloned().unwrap_or_default();
                if relay.is_empty() {
                    app.add_msg(MsgDir::System, "", "房间 Relay 地址缺失");
                    return;
                }
                let Some(&tls_fingerprint) = app.room.room_relay_fingerprints.get(&rid) else {
                    app.add_msg(MsgDir::System, "", "房间 TLS 指纹缺失");
                    return;
                };
                let Some(transport_policy) = required_room_transport_policy(app, &rid) else {
                    return;
                };
                Some((relay, tls_fingerprint, transport_policy))
            };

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
                        } else if let Some((relay, tls_fingerprint, transport_policy)) =
                            network_route
                        {
                            // Online room: send via relay
                            app.send_cmd(NetCmd::RoomMsg {
                                relay,
                                tls_fingerprint,
                                room_id: rid,
                                text: ct,
                                use_tor: transport_policy.requires_tor(),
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
                    "msg_room_crypto_status",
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
            let rid = *rid;
            let relay = app.room.room_relays.get(&rid).cloned().unwrap_or_default();
            let Some(&tls_fingerprint) = app.room.room_relay_fingerprints.get(&rid) else {
                app.add_msg(MsgDir::System, "", "房间 TLS 指纹缺失");
                return;
            };
            let Some(transport_policy) = required_room_transport_policy(app, &rid) else {
                return;
            };
            let Some(room_genesis) = app
                .room
                .room_keys
                .get(&rid)
                .and_then(|state| state.development_room_genesis())
                .cloned()
            else {
                app.add_msg(
                    MsgDir::System,
                    "",
                    "房间创世状态缺失，已禁止生成邀请码",
                );
                return;
            };
            if room_genesis.core.transport_policy != transport_policy
                || room_genesis.core.relay_tls_fingerprint != tls_fingerprint
            {
                app.add_msg(
                    MsgDir::System,
                    "",
                    "房间创世状态与本地传输记录不一致，已禁止生成邀请码",
                );
                return;
            }
            app.send_cmd(NetCmd::RoomInviteGen {
                relay,
                tls_fingerprint,
                room_id: rid,
                room_genesis,
            });
            return;
        }
    }
    app.add_msg(MsgDir::System, "", l10n::tr("msg_no_room_selected"));
}

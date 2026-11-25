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
/// 把中继签名通告的「下一张证书」指纹写进备用位，并持久化。
///
/// 通告只改备用位：当前生效的主指纹永远保留，直到运维真的换证。
/// 主备相同、全零或空通告一律忽略（`with_backup` 负责判定），不影响连接。
pub fn apply_relay_next_fingerprint(app: &mut App, room_id: &[u8; 32], next: Option<[u8; 32]>) {
    let Some(next) = next else {
        return;
    };
    let Some(current) = app.room.room_relay_fingerprints.get(room_id).copied() else {
        return;
    };
    let updated = match current.with_backup(Some(next)) {
        Ok(updated) => updated,
        Err(error) => {
            app.add_msg(
                MsgDir::System,
                "",
                &format!("中继备用证书指纹无效，已忽略: {error}"),
            );
            return;
        }
    };
    if updated == current {
        return;
    }
    app.room.room_relay_fingerprints.insert(*room_id, updated);
    let persisted = match app.storage.as_deref() {
        Some(storage) => {
            crate::store::config::set_room_relay_fingerprints(storage, room_id, &updated)
        }
        None => Err(crate::error::PqcError::Storage(
            "application storage is unavailable".into(),
        )),
    };
    if let Err(error) = persisted {
        app.add_msg(
            MsgDir::System,
            "",
            &format!("中继备用证书指纹未持久化: {error}"),
        );
        return;
    }
    app.add_msg(
        MsgDir::System,
        "",
        &format!("中继备用证书指纹已登记: {}", hex::encode(next)),
    );
}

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
            let genesis = match DevelopmentRoomGenesisCore::new_with_fingerprints(
                rid,
                capability.relay_tls_fingerprints,
                capability.relay_signing_public_key,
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
                    )?;
                    crate::store::config::set_room_relay_fingerprints(
                        storage,
                        &rid,
                        &capability.relay_tls_fingerprints,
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
                .insert(rid, capability.relay_tls_fingerprints);
            app.send_cmd(NetCmd::CreateRoom {
                relay: relay_addr,
                tls_fingerprint: capability.relay_tls_fingerprints,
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
                    )?;
                    crate::store::config::set_room_relay_fingerprints(
                        storage,
                        &rid,
                        &invite.core.relay_tls_fingerprints,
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
                .insert(rid, invite.core.relay_tls_fingerprints);
            // 直连优先：先按邀请码里的地址逐条尝试与创建者建 1v1 会话（失败逐条上报），
            // 房间本身仍需经中继加入，因此这里的路径状态随后会被中继路径覆盖为可见值。
            dial_invite_endpoints(app, &invite, &relay_addr);
            app.send_cmd(NetCmd::JoinRoom {
                relay: relay_addr,
                tls_fingerprint: invite.core.relay_tls_fingerprints,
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

/// 按邀请码里携带的直连地址，逐条尝试与房间创建者建立 1v1 会话。
///
/// peer_id 与创建者不符的条目在这里就被剔除（不参与连接），全部直连失败时
/// node 会上报落到中继的路径，界面不会静默。
fn dial_invite_endpoints(app: &mut App, invite: &DevelopmentRoomInvite, relay_addr: &str) {
    let rejected = invite.core.rejected_endpoint_count();
    if rejected > 0 {
        app.add_msg(
            MsgDir::System,
            "",
            &format!("邀请码里有 {rejected} 个直连地址的 peer_id 与创建者不符，已忽略"),
        );
    }
    let direct = invite.core.direct_endpoints();
    let creator_pk = invite.core.creator_identity_pk;
    if direct.is_empty() {
        app.add_msg(
            MsgDir::System,
            "",
            &format!("邀请码没有可用的直连地址（旧版邀请码只能走中继）：本次走中继 {relay_addr}"),
        );
        return;
    }
    let candidates: Vec<crate::network::node::DirectCandidate> = direct
        .iter()
        .map(|(addr, peer_id)| crate::network::node::DirectCandidate {
            addr: addr.clone(),
            expected_peer_id: Some(*peer_id),
            expected_peer_pk: creator_pk,
        })
        .collect();
    app.add_msg(
        MsgDir::System,
        "",
        &format!(
            "串行尝试 {} 个直连地址与创建者建会话，全部失败则走中继 {relay_addr}",
            candidates.len()
        ),
    );
    app.send_cmd(NetCmd::Connect {
        candidates,
        use_tor: invite.core.transport_policy.requires_tor(),
        expected_peer_pk: creator_pk,
        relay_fallback: Some(relay_addr.to_owned()),
    });
}

/// 房间消息的统一落点：先进内存（每房间有上限）；只有用户固定过的房间才写加密历史。
///
/// `remember` 为 false 表示调用方已把这条消息递给了子窗口，daemon 不再自己留一份。
pub fn record_room_message(app: &mut App, room_id: &[u8; 32], msg: &Message, remember: bool) {
    if remember {
        app.push_room_message(room_id, msg.clone());
    }
    if !app.room.is_pinned(room_id) {
        return;
    }
    let Some(storage) = app.storage.as_ref() else {
        return;
    };
    // 历史密钥派生源是该房间自己的 PqRoomKey（当前代 + 保留代），与 data_key 无关。
    let keys = crate::app::helpers::room_history_keys(app, room_id);
    if let Err(e) = crate::store::history::append_message(storage, msg, room_id, &keys) {
        crate::dlog!("[history] room append failed: {:?}", e);
        app.add_msg(
            MsgDir::System,
            "",
            &format!(
                "房间 {} 的历史消息未写入（房间密钥不可用）: {e}",
                hex::encode(room_id)
            ),
        );
    }
    // 旧格式条目迁移失败只提示一次
    if let Some(notice) = crate::store::history::take_history_notice() {
        app.add_msg(MsgDir::System, "", &notice);
    }
}

/// 房间的显示用简称：名称 + 房间号前 8 位
fn room_label(app: &App, room_id: &[u8; 32]) -> String {
    let hex_id = hex::encode(room_id);
    let short: String = hex_id.chars().take(8).collect();
    match app.room.rooms.iter().find(|(rid, _)| rid == room_id) {
        Some((_, name)) if !name.is_empty() => format!("{name} ({short})"),
        _ => short,
    }
}

/// 把命令行里的房间号前缀解成房间；空参数用当前选中房间
fn resolve_room_arg(app: &App, arg: &str) -> Result<[u8; 32], String> {
    let arg = arg.trim();
    if arg.is_empty() {
        return app
            .room
            .selected_room
            .and_then(|idx| app.room.rooms.get(idx))
            .map(|(rid, _)| *rid)
            .ok_or_else(|| l10n::tr("msg_pin_no_room").to_owned());
    }
    let prefix = arg.to_ascii_lowercase();
    let matched: Vec<[u8; 32]> = app
        .room
        .rooms
        .iter()
        .filter(|(rid, _)| hex::encode(rid).starts_with(&prefix))
        .map(|(rid, _)| *rid)
        .collect();
    match matched.as_slice() {
        [] => Err(l10n::tr_fmt1("msg_pin_unknown_room", &arg)),
        [only] => Ok(*only),
        many => {
            let list: Vec<String> = many.iter().map(|rid| room_label(app, rid)).collect();
            Err(l10n::tr_fmt1("msg_pin_ambiguous", &list.join("、")))
        }
    }
}

/// `/pin` / `/unpin`：固定或取消固定房间，立即把固定状态落盘。
///
/// 固定只对之后的消息生效（不补写此前的内存消息）；取消固定只停写、不删已写历史。
pub fn set_room_pinned(app: &mut App, arg: &str, pinned: bool) {
    let room_id = match resolve_room_arg(app, arg) {
        Ok(rid) => rid,
        Err(msg) => {
            app.add_msg(MsgDir::System, "", &msg);
            return;
        }
    };
    let label = room_label(app, &room_id);
    if app.room.is_pinned(&room_id) == pinned {
        let key = if pinned {
            "msg_pin_already"
        } else {
            "msg_unpin_already"
        };
        app.add_msg(MsgDir::System, "", &l10n::tr_fmt1(key, &label));
        return;
    }
    app.room.set_pinned(room_id, pinned);
    if let Err(error) = crate::app::helpers::persist_room_pinned(app, &room_id) {
        // 落盘失败就回滚内存标记：不能“看着已固定、重启却没固定”
        app.room.set_pinned(room_id, !pinned);
        app.add_msg(
            MsgDir::System,
            "",
            &l10n::tr_fmt1("msg_pin_save_failed", &error),
        );
        return;
    }
    let key = if pinned {
        "msg_pinned"
    } else {
        "msg_unpinned"
    };
    app.add_msg(MsgDir::System, "", &l10n::tr_fmt1(key, &label));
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
                // 本条消息在房间内的序号：MLS 加密计数器，扇出去重键的一半
                let message_seq = u64::from(state.encrypt_counter);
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
                        // 只进内存（每房间有上限）；固定过的房间才写加密历史
                        record_room_message(app, &rid, &msg, true);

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
                                text: ct.clone(),
                                use_tor: transport_policy.requires_tor(),
                            });
                            // 成员不在线：把同一份房间密文按每个成员的 PMK 标签投到信箱。
                            // 一次 0x20 多标签，密文只上传这一次；超过上限降级并提示。
                            let outcome = crate::app::mailbox_flow::fanout_room_message(
                                app,
                                &rid,
                                message_seq,
                                &ct,
                            );
                            crate::app::mailbox_flow::room_fanout_notice(app, &rid, &outcome);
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
                || !tls_fingerprint.matches(&room_genesis.core.primary_relay_tls_fingerprint())
                || room_genesis.core.relay_tls_fingerprints != tls_fingerprint
            {
                app.add_msg(
                    MsgDir::System,
                    "",
                    "房间创世状态与本地传输记录不一致，已禁止生成邀请码",
                );
                return;
            }
            // 邀请码带上本机可达直连地址（1..=3 条），每条绑定本机 peer_id；
            // 没有可用网卡地址时就只带中继地址，收码方会明确看到「只能走中继」。
            let listen_port = app.net.port;
            let endpoints = crate::network::local_direct_endpoints(listen_port);
            if endpoints.is_empty() {
                app.add_msg(
                    MsgDir::System,
                    "",
                    "本机没有可用的直连地址，邀请码只带中继地址",
                );
            }
            app.send_cmd(NetCmd::RoomInviteGen {
                relay,
                tls_fingerprint,
                room_id: rid,
                room_genesis,
                endpoints,
            });
            return;
        }
    }
    app.add_msg(MsgDir::System, "", l10n::tr("msg_no_room_selected"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::events::handle_net_event;
    use crate::app::types::{Message, MsgDir, MAX_MEMORY_MESSAGES_PER_ROOM};
    use crate::auth::passphrase;
    use crate::crypto::mls_group::MlsGroupState;
    use crate::network::node::{NetCmd, NetEvent};
    use crate::store::storage::AppStorage;
    use std::path::PathBuf;
    use std::sync::Arc;

    struct RoomFixture {
        app: App,
        _cmd_rx: tokio::sync::mpsc::UnboundedReceiver<NetCmd>,
        _runtime: tokio::runtime::Runtime,
        _dir: tempfile::TempDir,
    }

    fn fixture() -> RoomFixture {
        passphrase::set_cached_key_for_test([0x5Bu8; 32]);
        let dir = tempfile::tempdir().expect("temp dir");
        let storage = Arc::new(
            AppStorage::open(dir.path().to_string_lossy().as_ref()).expect("open storage"),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let app = App::new_minimal(
            45999,
            storage,
            PathBuf::from(dir.path()),
            cmd_tx,
            runtime.handle().clone(),
        );
        RoomFixture {
            app,
            _cmd_rx: cmd_rx,
            _runtime: runtime,
            _dir: dir,
        }
    }

    fn storage_of(app: &App) -> Arc<AppStorage> {
        app.storage.as_ref().expect("storage").clone()
    }

    fn history(app: &App, room_id: &[u8; 32]) -> Vec<Message> {
        let keys = crate::app::helpers::room_history_keys(app, room_id);
        crate::store::history::load_room_messages(&storage_of(app), room_id, &keys)
            .expect("load history")
            .messages
    }

    fn msg(text: &str) -> Message {
        Message::from_parts(MsgDir::Received, "peer", text, "00:00:00".into())
    }

    fn select_room(app: &mut App, room_id: [u8; 32], name: &str) {
        app.room.rooms.push((room_id, name.to_owned()));
        app.room.selected_room = Some(app.room.rooms.len() - 1);
    }

    /// 造一对真实 MLS 成员：sender 加密，receiver 放进 App 做解密端
    fn mls_pair(room_id: [u8; 32]) -> (MlsGroupState, MlsGroupState) {
        let mut sender = MlsGroupState::create(room_id.to_vec(), "peer", 0, false).expect("create");
        let mut receiver = MlsGroupState::prepare_joiner("me").expect("joiner");
        let kp = receiver.export_key_package().expect("key package");
        let (welcome, tree) = sender.produce_welcome(&kp).expect("welcome");
        receiver.join_from_welcome(&welcome, &tree).expect("join");
        let pq_key = sender.pq_room_key_bytes().expect("pq key");
        receiver.install_initial_pq_room_key(pq_key);
        (sender, receiver)
    }

    /// 造一份真实签名过的房间邀请码；endpoints 为 None 时是旧版（不带直连地址）。
    fn room_invite(
        room_id: [u8; 32],
        endpoints: Option<([u8; 32], Vec<(String, [u8; 32])>)>,
    ) -> DevelopmentRoomInvite {
        let mut creator =
            MlsGroupState::create(room_id.to_vec(), "creator", 0, false).expect("creator");
        let relay_signing_pk = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32])
            .verifying_key()
            .to_bytes();
        let genesis_core = DevelopmentRoomGenesisCore::new(
            room_id,
            [0x11; 32],
            relay_signing_pk,
            crate::store::config::TransportPolicy::TorRequired,
            creator.room_auth_public_key(),
        )
        .expect("genesis core");
        creator
            .sign_and_bind_development_room_genesis(genesis_core)
            .expect("bind genesis");
        let now = crate::room_protocol::unix_time_ms().expect("clock");
        let mut core = crate::room_protocol::DevelopmentRoomInviteCore::new(
            creator.development_room_genesis().expect("genesis"),
            "relay.example".to_owned(),
            9443,
            [0x11; 32],
            [0x23; 16],
            now,
            now + crate::room_protocol::DEVELOPMENT_INVITE_TTL_MS,
        )
        .expect("invite core");
        if let Some((creator_pk, endpoints)) = endpoints {
            core = core
                .with_direct_endpoints(creator_pk, endpoints)
                .expect("direct endpoints");
        }
        let mut invite = creator
            .sign_development_room_invite(core)
            .expect("sign invite");
        invite.join_secret = Some([0x44; 32]);
        invite
    }

    fn system_texts(app: &App) -> Vec<String> {
        app.ui
            .messages
            .iter()
            .filter(|message| message.dir == "System")
            .map(|message| message.text.clone())
            .collect()
    }

    fn drain_cmds(cmd_rx: &mut tokio::sync::mpsc::UnboundedReceiver<NetCmd>) -> Vec<NetCmd> {
        let mut out = Vec::new();
        while let Ok(cmd) = cmd_rx.try_recv() {
            out.push(cmd);
        }
        out
    }

    #[test]
    fn invite_without_endpoints_joins_through_relay_and_says_so() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let room_id = [0x31u8; 32];
        let invite = room_invite(room_id, None);
        join_room(&mut fixture.app, invite);

        let texts = system_texts(&fixture.app);
        assert!(
            texts.iter().any(|text| text.contains("只能走中继")),
            "旧邀请码必须明说只能走中继: {texts:?}"
        );
        let cmds = drain_cmds(&mut fixture._cmd_rx);
        assert!(
            cmds.iter()
                .any(|cmd| matches!(cmd, NetCmd::JoinRoom { .. })),
            "仍然要经中继入房"
        );
        assert!(
            !cmds.iter().any(|cmd| matches!(cmd, NetCmd::Connect { .. })),
            "没有直连地址时不得发起直连"
        );
    }

    #[test]
    fn invite_endpoints_are_dialed_in_order_with_only_creator_bound_ones() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let room_id = [0x32u8; 32];
        let creator_pk = ed25519_dalek::SigningKey::from_bytes(&[0x62; 32])
            .verifying_key()
            .to_bytes();
        let creator_peer_id = crate::crypto::kdf::peer_id_from_pk(&creator_pk);
        let stranger_peer_id = crate::crypto::kdf::peer_id_from_pk(&[0x63; 32]);
        let endpoints = vec![
            ("10.9.9.1:9001".to_owned(), creator_peer_id),
            ("10.9.9.2:9002".to_owned(), stranger_peer_id),
            ("10.9.9.3:9003".to_owned(), creator_peer_id),
        ];
        let invite = room_invite(room_id, Some((creator_pk, endpoints)));
        join_room(&mut fixture.app, invite);

        let cmds = drain_cmds(&mut fixture._cmd_rx);
        let connect = cmds
            .iter()
            .find_map(|cmd| match cmd {
                NetCmd::Connect {
                    candidates,
                    relay_fallback,
                    ..
                } => Some((candidates.clone(), relay_fallback.clone())),
                _ => None,
            })
            .expect("直连优先：必须发起候选连接");
        let addrs: Vec<&str> = connect.0.iter().map(|c| c.addr.as_str()).collect();
        assert_eq!(addrs, vec!["10.9.9.1:9001", "10.9.9.3:9003"]);
        assert!(connect
            .0
            .iter()
            .all(|c| c.expected_peer_id == Some(creator_peer_id)));
        assert!(
            connect.1.is_some(),
            "直连全失败时必须带着中继回落地址"
        );
        let texts = system_texts(&fixture.app);
        assert!(
            texts
                .iter()
                .any(|text| text.contains("1 个直连地址的 peer_id 与创建者不符")),
            "{texts:?}"
        );
    }

    #[test]
    fn path_changed_is_visible_and_relay_is_never_silent() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let peer = "b".repeat(64);
        handle_net_event(
            &mut fixture.app,
            NetEvent::PathChanged {
                peer_id: peer.clone(),
                path: crate::network::node::PathKind::Relay,
            },
        );
        assert_eq!(
            fixture.app.net.current_path,
            crate::network::node::PathKind::Relay
        );
        assert_eq!(
            fixture.app.net.peer_paths.get(&peer),
            Some(&crate::network::node::PathKind::Relay)
        );
        let texts = system_texts(&fixture.app);
        assert!(
            texts.iter().any(|text| text.contains("中继")),
            "中继路径必须在界面上明确可见: {texts:?}"
        );

        handle_net_event(
            &mut fixture.app,
            NetEvent::PathChanged {
                peer_id: peer.clone(),
                path: crate::network::node::PathKind::Direct,
            },
        );
        assert_eq!(
            fixture.app.net.current_path,
            crate::network::node::PathKind::Direct
        );
        assert_eq!(
            fixture.app.net.peer_paths.get(&peer),
            Some(&crate::network::node::PathKind::Direct)
        );
    }

    /// 给房间装一份真实 PqRoomKey：历史密钥现在只由房间密钥派生，
    /// 没有它就不写历史（也不退回 data_key）。
    fn install_room_key(app: &mut App, room_id: [u8; 32]) {
        let (_sender, receiver) = mls_pair(room_id);
        app.room.room_keys.insert(room_id, receiver);
    }

    #[test]
    fn unpinned_room_message_is_not_persisted_to_history() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let room_id = [0x21u8; 32];
        select_room(&mut fixture.app, room_id, "temp-room");

        // 走真实事件入口：收到一条能解开的房间消息
        let (mut sender, receiver) = mls_pair(room_id);
        fixture.app.room.room_keys.insert(room_id, receiver);
        let data = sender.encrypt_message(b"hello temp").expect("encrypt");
        handle_net_event(
            &mut fixture.app,
            NetEvent::RoomMessage {
                room_id,
                from: "peer".into(),
                data,
            },
        );

        assert!(
            history(&fixture.app, &room_id).is_empty(),
            "未固定房间不得写历史"
        );
        assert!(
            fixture
                .app
                .ui
                .messages
                .iter()
                .any(|m| m.text.contains("hello temp")),
            "消息仍在内存里"
        );
    }

    #[test]
    fn pin_writes_history_from_the_pin_moment_on() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let room_id = [0x22u8; 32];
        select_room(&mut fixture.app, room_id, "pinned-room");
        install_room_key(&mut fixture.app, room_id);

        record_room_message(&mut fixture.app, &room_id, &msg("before-pin"), true);
        assert!(history(&fixture.app, &room_id).is_empty());

        set_room_pinned(&mut fixture.app, "", true);
        assert!(fixture.app.room.is_pinned(&room_id));
        assert!(
            history(&fixture.app, &room_id).is_empty(),
            "固定前的消息不补写"
        );
        assert!(
            crate::app::helpers::load_pinned_rooms(&storage_of(&fixture.app)).contains(&room_id),
            "固定状态立即落盘"
        );
        assert!(
            fixture
                .app
                .ui
                .messages
                .iter()
                .any(|m| m.dir == "System" && m.text.contains("pinned-room")),
            "固定后给系统提示"
        );

        record_room_message(&mut fixture.app, &room_id, &msg("after-pin"), true);
        let stored = history(&fixture.app, &room_id);
        assert_eq!(stored.len(), 1);
        assert!(
            stored[0].text.contains("after-pin"),
            "固定后只写固定之后的消息"
        );
    }

    #[test]
    fn unpin_stops_writing_but_keeps_written_history() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let room_id = [0x23u8; 32];
        select_room(&mut fixture.app, room_id, "unpin-room");
        install_room_key(&mut fixture.app, room_id);

        set_room_pinned(&mut fixture.app, "", true);
        record_room_message(&mut fixture.app, &room_id, &msg("m1"), true);
        assert_eq!(history(&fixture.app, &room_id).len(), 1);

        set_room_pinned(&mut fixture.app, "", false);
        assert!(!fixture.app.room.is_pinned(&room_id));
        assert!(
            !crate::app::helpers::load_pinned_rooms(&storage_of(&fixture.app)).contains(&room_id),
            "取消固定立即落盘"
        );
        record_room_message(&mut fixture.app, &room_id, &msg("m2"), true);
        assert_eq!(history(&fixture.app, &room_id).len(), 1, "解固定后停写");

        // 再 /pin：继续追加，旧记录不重复
        set_room_pinned(&mut fixture.app, "", true);
        record_room_message(&mut fixture.app, &room_id, &msg("m3"), true);
        let stored = history(&fixture.app, &room_id);
        assert_eq!(stored.len(), 2);
        assert!(stored[1].text.contains("m3"));
    }

    #[test]
    fn pinned_state_roundtrips_and_missing_record_means_unpinned() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let room_id = [0x24u8; 32];
        let storage = storage_of(&fixture.app);

        // 旧库无记录 → 未固定
        assert!(crate::app::helpers::load_pinned_rooms(&storage).is_empty());

        fixture.app.room.set_pinned(room_id, true);
        crate::app::helpers::persist_room_pinned(&fixture.app, &room_id).expect("persist pin");
        let loaded = crate::app::helpers::load_pinned_rooms(&storage);
        assert!(loaded.contains(&room_id));
        assert_eq!(loaded.len(), 1);

        // 解固定后记录被删，读回未固定
        fixture.app.room.set_pinned(room_id, false);
        crate::app::helpers::persist_room_pinned(&fixture.app, &room_id).expect("persist unpin");
        assert!(crate::app::helpers::load_pinned_rooms(&storage).is_empty());

        let raw = AppStorage::ks_read(&storage.db, &storage.rooms_ks, |snap, ks| {
            Ok(snap
                .iter(ks)
                .filter_map(|item| item.into_inner().ok())
                .filter(|(k, _)| k.starts_with(b"room:pinned:"))
                .map(|(k, _)| k.to_vec())
                .collect::<Vec<Vec<u8>>>())
        })
        .expect("read keyspace");
        assert!(raw.is_empty(), "解固定后不留记录");
    }

    #[test]
    fn pin_accepts_room_id_prefix_and_rejects_bad_ones() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let first = [0xA1u8; 32];
        let second = [0xB2u8; 32];
        select_room(&mut fixture.app, first, "first-room");
        fixture.app.room.rooms.push((second, "second-room".into()));

        // 当前房间不是目标：按前缀指定第二个房间
        set_room_pinned(&mut fixture.app, "b2", true);
        assert!(fixture.app.room.is_pinned(&second));
        assert!(!fixture.app.room.is_pinned(&first), "当前房间不应被连带固定");
        assert!(
            crate::app::helpers::load_pinned_rooms(&storage_of(&fixture.app)).contains(&second)
        );

        // 空参数回到当前房间
        set_room_pinned(&mut fixture.app, "", true);
        assert!(fixture.app.room.is_pinned(&first));

        // 无匹配与重复固定都有提示，且不改状态
        let before = fixture.app.ui.messages.len();
        set_room_pinned(&mut fixture.app, "ffff", true);
        set_room_pinned(&mut fixture.app, "", true);
        assert!(fixture.app.ui.messages.len() >= before + 2);
        assert!(fixture.app.room.is_pinned(&first));
    }

    #[test]
    fn slash_pin_and_unpin_reach_the_pin_gate() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let room_id = [0x26u8; 32];
        select_room(&mut fixture.app, room_id, "cmd-room");
        install_room_key(&mut fixture.app, room_id);
        let mut tui = crate::ui::term::TuiState::new();

        let prefix = hex::encode(room_id);
        fixture.app.ui.input_text = format!("/pin {}", &prefix[..4]);
        crate::app::commands::exec_input(&mut fixture.app, &mut tui);
        assert!(fixture.app.room.is_pinned(&room_id), "/pin 前缀应固定该房间");
        record_room_message(&mut fixture.app, &room_id, &msg("via-command"), true);
        assert_eq!(history(&fixture.app, &room_id).len(), 1);

        fixture.app.ui.input_text = "/unpin".to_owned();
        crate::app::commands::exec_input(&mut fixture.app, &mut tui);
        assert!(!fixture.app.room.is_pinned(&room_id), "/unpin 应取消固定");
        record_room_message(&mut fixture.app, &room_id, &msg("after-unpin"), true);
        assert_eq!(history(&fixture.app, &room_id).len(), 1);
    }

    #[test]
    fn in_memory_messages_drop_the_oldest_beyond_the_cap() {
        let _guard = passphrase::cached_key_test_lock();
        let mut fixture = fixture();
        let room_id = [0x25u8; 32];
        // 房间未选中 → 进 message_cache
        fixture.app.room.rooms.push((room_id, "memory-room".into()));
        for index in 0..(MAX_MEMORY_MESSAGES_PER_ROOM + 10) {
            record_room_message(&mut fixture.app, &room_id, &msg(&format!("m-{index}")), true);
        }

        let cache = fixture
            .app
            .room
            .message_cache
            .get(&room_id)
            .expect("cache");
        assert_eq!(cache.len(), MAX_MEMORY_MESSAGES_PER_ROOM);
        assert!(!cache.iter().any(|m| m.text == "m-0"), "最旧的被丢弃");
        assert!(
            cache.iter().any(|m| m.text == "m-509"),
            "最新一条仍在内存里"
        );
        assert!(
            cache.iter().any(|m| m.dir == "System"),
            "溢出时给一次系统提示"
        );
        assert!(
            history(&fixture.app, &room_id).is_empty(),
            "未固定房间不落盘"
        );
    }
}


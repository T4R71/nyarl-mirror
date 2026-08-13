use crate::app::helpers::now_time;
use crate::app::types::{App, FileReceive, MsgDir};
use crate::network::node::{NetEvent, UserMsg};
use crate::store::storage::AppStorage;
use blake2::Digest as _;
use fjall::Readable;
use subtle::ConstantTimeEq as _;

fn persist_room_state(app: &App, room_id: &[u8; 32]) -> Result<(), crate::error::PqcError> {
    let Some(storage) = app.storage.as_ref() else {
        return Ok(());
    };
    let Some(state) = app.room.room_keys.get(room_id) else {
        return Ok(());
    };
    let enc_key = crate::crypto::mls_group::derive_room_key(room_id)?;
    let data = state.serialize_encrypted(&enc_key)?;
    let db_key = format!("room:state:{}", hex::encode(room_id));
    AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
        tx.insert(ks, db_key.as_bytes(), &data);
        Ok(())
    })
}

fn relay_identity_matches(peer_id_hex: &str, identity_pk: &[u8; 32]) -> bool {
    if ed25519_dalek::VerifyingKey::from_bytes(identity_pk).is_err() {
        return false;
    }
    let digest = blake2::Blake2b512::digest(identity_pk);
    digest
        .get(..32)
        .is_some_and(|peer_id| hex::encode(peer_id) == peer_id_hex)
}

fn authorize_mls_peer(
    app: &mut App,
    room_id: [u8; 32],
    peer_id_hex: String,
    identity_pk: [u8; 32],
) -> bool {
    if !relay_identity_matches(&peer_id_hex, &identity_pk) {
        app.add_msg(
            MsgDir::System,
            "",
            "拒绝 relay 成员授权: peer_id 与身份密钥不匹配",
        );
        return false;
    }
    let key = (room_id, peer_id_hex);
    if !app.room.authorized_mls_peers.contains_key(&key)
        && app.room.authorized_mls_peers.len() >= 256
    {
        app.add_msg(MsgDir::System, "", "拒绝 relay 成员授权: 待处理成员过多");
        return false;
    }
    app.room.authorized_mls_peers.insert(key, identity_pk);
    true
}

fn send_or_queue_peer_message(app: &mut App, peer_id_hex: String, msg: UserMsg) -> bool {
    let pending = if let Some(router) = app.net.user_tx.as_ref() {
        match router.send_to_peer(&peer_id_hex, msg) {
            Ok(()) => return true,
            Err(msg) => msg,
        }
    } else {
        msg
    };
    if app.room.pending_peer_messages.len() >= 256 {
        app.room.pending_peer_messages.remove(0);
    }
    app.room.pending_peer_messages.push((peer_id_hex, pending));
    false
}

fn remove_stored_key_package(app: &mut App, peer_room_key: &str) {
    app.room.peer_key_packages.remove(peer_room_key);
    if let Some(storage) = app.storage.as_ref() {
        let db_key = format!("peer_kp:{peer_room_key}");
        _ = AppStorage::ks_write(&storage.db, &storage.peers_ks, |tx, ks| {
            tx.remove(ks, db_key.as_bytes());
            Ok(())
        });
    }
}

fn try_issue_mls_welcome(app: &mut App, room_id: [u8; 32], from: &str) -> bool {
    let authorization_key = (room_id, from.to_owned());
    if !app
        .room
        .authorized_mls_peers
        .contains_key(&authorization_key)
    {
        return false;
    }
    let room_hex = hex::encode(room_id);
    let peer_room_key = format!("{room_hex}:{from}");
    let Some(key_package) = app.room.peer_key_packages.get(&peer_room_key).cloned() else {
        return false;
    };
    let result = app.room.room_keys.get_mut(&room_id).and_then(|state| {
        if !state.is_creator() || state.is_pending_join() {
            return None;
        }
        let pq_room_key = state.pq_room_key_bytes()?;
        Some(
            state
                .produce_welcome(&key_package)
                .map(|(welcome, ratchet_tree)| (welcome, ratchet_tree, pq_room_key)),
        )
    });
    let short = &from[..12.min(from.len())];
    match result {
        Some(Ok((welcome, ratchet_tree, pq_room_key))) => {
            if let Err(e) = persist_room_state(app, &room_id) {
                app.add_msg(MsgDir::System, "", &format!("保存 MLS 状态失败: {e}"));
                return true;
            }
            let sent = send_or_queue_peer_message(
                app,
                from.to_owned(),
                UserMsg::MlsWelcome {
                    room_id,
                    welcome,
                    ratchet_tree,
                    pq_room_key,
                },
            );
            app.room.authorized_mls_peers.remove(&authorization_key);
            remove_stored_key_package(app, &peer_room_key);
            let status = if sent {
                "发送"
            } else {
                "排队等待会话后发送"
            };
            app.add_msg(
                MsgDir::System,
                "",
                &format!("已向 {short} {status}房间 {room_hex} 的 MLS Welcome"),
            );
        }
        Some(Err(e)) => app.add_msg(MsgDir::System, "", &format!("生成 MLS Welcome 失败: {e}")),
        None => return false,
    }
    true
}

/// Handle network events from the P2P node
pub fn handle_net_event(app: &mut App, evt: NetEvent) {
    match evt {
        NetEvent::Listening(p) => {
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt1("listening_port", &p),
            );
            let short_id = if app.net.peer_id_hex.len() >= 12 {
                &app.net.peer_id_hex[..12]
            } else {
                &app.net.peer_id_hex
            };
            app.net.status_text = crate::ui::l10n::tr_fmt2("port_peerid", &p, &short_id);
        }
        NetEvent::Connected { addr } => {
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt1("connected_to", &addr),
            );
        }
        NetEvent::PeerIdentified { peer_id_hex, .. } => {
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt1("peer_identified", &peer_id_hex),
            );
        }
        NetEvent::SessionReady {
            peer_id_hex,
            session_id,
            user_tx: utx,
            peer_pk,
        } => {
            let router = app
                .net
                .user_tx
                .get_or_insert_with(crate::network::node::SessionRouter::default)
                .clone();
            router.insert(peer_id_hex.clone(), session_id, utx);
            let mut still_pending = Vec::new();
            for (target, msg) in std::mem::take(&mut app.room.pending_peer_messages) {
                if target == peer_id_hex {
                    if let Err(msg) = router.send_to_peer(&peer_id_hex, msg) {
                        still_pending.push((target, msg));
                    }
                } else {
                    still_pending.push((target, msg));
                }
            }
            app.room.pending_peer_messages = still_pending;
            app.net.has_1v1 = true;
            app.net.status_text = crate::ui::l10n::tr_fmt1("session_with", &&peer_id_hex[..12]);
            app.add_msg(MsgDir::System, "", crate::ui::l10n::tr("e2e_established"));
            // 弹出聊天窗口
            if let Some(ref ipc) = app.ipc_server {
                ipc.spawn_child(&peer_id_hex);
            }
            let real_pk = match ed25519_dalek::VerifyingKey::from_bytes(&peer_pk) {
                Ok(k) => k,
                Err(_) => return,
            };
            let safety_code = crate::crypto::identity::Identity::safety_code(&real_pk);
            // 检查密钥是否变化（MITM 检测）
            let mut mitm_warnings: Vec<String> = Vec::new();
            if let Some(ref storage) = app.storage {
                let peer_pk_key = format!("peer_pk:{peer_id_hex}");
                let stored_pk = AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
                    snap.get(ks, peer_pk_key.as_bytes())
                        .map(|opt| opt.map(|v| v.as_ref().to_vec()))
                        .map_err(|e| crate::error::PqcError::Storage(format!("get: {e}")))
                })
                .ok()
                .flatten();
                match stored_pk {
                    Some(ref spk) if spk.as_slice() != &peer_pk[..] => {
                        mitm_warnings.push(format!(
                            "⚠️ WARNING: {}'s identity key has CHANGED! Possible MITM attack!",
                            &peer_id_hex[..12]
                        ));
                        _ = AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
                            tx.insert(ks, peer_pk_key.as_bytes(), peer_pk);
                            Ok(())
                        });
                    }
                    None => {
                        _ = AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
                            tx.insert(ks, peer_pk_key.as_bytes(), peer_pk);
                            Ok(())
                        });
                        mitm_warnings
                            .push(crate::ui::l10n::tr_fmt1("new_peer", &&peer_id_hex[..12]));
                        mitm_warnings.push(format!("Safety code: {safety_code}"));
                    }
                    _ => {}
                }
            }
            for w in mitm_warnings {
                app.add_msg(MsgDir::System, "", &w);
            }
            // Send every pending room KeyPackage over the newly established peer session.
            let pending_key_packages: Vec<([u8; 32], Vec<u8>)> = app
                .room
                .room_keys
                .iter()
                .filter(|(_, state)| state.is_pending_join())
                .filter_map(|(room_id, state)| {
                    state.export_key_package().ok().map(|data| (*room_id, data))
                })
                .collect();
            for (room_id, data) in pending_key_packages {
                _ = router.send_to_peer(&peer_id_hex, UserMsg::KeyPackage { room_id, data });
            }
        }
        NetEvent::Message { from, text } => {
            let routed = app.ipc_server.as_ref().is_some_and(|ipc| {
                ipc.send_to_child(
                    &from,
                    crate::ipc::IpcToChild::Msg {
                        sender: if from.len() > 12 {
                            from[..12].to_string()
                        } else {
                            from.clone()
                        },
                        text: text.clone(),
                        time: now_time(),
                    },
                )
            });
            if !routed {
                app.add_msg(
                    MsgDir::Received,
                    if from.len() > 16 { &from[..16] } else { &from },
                    &text,
                );
            }
        }
        NetEvent::FileStartRx {
            from,
            name,
            total_chunks,
            chunk_size,
            merkle_root,
        } => {
            let safe_name = match crate::service::file::sanitize_download_basename(&name) {
                Ok(name) => name,
                Err(e) => {
                    app.add_msg(MsgDir::System, "", &format!("拒绝接收文件: {e}"));
                    return;
                }
            };
            if total_chunks == 0
                || total_chunks > 1_000_000
                || chunk_size == 0
                || usize::try_from(chunk_size).unwrap_or(usize::MAX)
                    > crate::network::transport::MAX_FRAME_SIZE
            {
                app.add_msg(MsgDir::System, "", "拒绝接收文件: 分块布局无效");
                return;
            }
            let out_dir = crate::service::file::download_dir();
            if std::fs::create_dir_all(&out_dir).is_err() {
                app.add_msg(MsgDir::System, "", "无法创建下载目录");
                return;
            }
            let part_path = out_dir.join(format!("{safe_name}.nyarl.part"));
            if part_path.parent() != Some(out_dir.as_path()) {
                app.add_msg(MsgDir::System, "", "拒绝接收文件: 输出路径越界");
                return;
            }
            let mut received_chunks = std::collections::HashSet::new();
            if let Ok(manifest_json) =
                std::fs::read_to_string(out_dir.join(format!("{safe_name}.nyarl.manifest")))
            {
                if let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&manifest_json) {
                    if manifest.get("merkle_root").and_then(|v| v.as_str())
                        == Some(&hex::encode(merkle_root))
                    {
                        if let Some(chunks) = manifest.get("received").and_then(|v| v.as_array()) {
                            for c in chunks {
                                if let Some(idx) = c.as_u64() {
                                    let idx = u32::try_from(idx).unwrap_or(u32::MAX);
                                    if idx < total_chunks {
                                        received_chunks.insert(idx);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !received_chunks.is_empty() {
                if let Some(ref tx) = app.net.user_tx {
                    _ = tx.send_to_peer(
                        &from,
                        UserMsg::FileResume {
                            merkle_root,
                            received_chunks: received_chunks.iter().copied().collect(),
                        },
                    );
                }
            }
            let file = if !received_chunks.is_empty() {
                std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(false)
                    .open(&part_path)
                    .ok()
            } else {
                std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&part_path)
                    .ok()
            };
            app.ui.file_rx = Some(FileReceive {
                name: safe_name.clone(),
                total_chunks,
                chunk_size,
                merkle_root,
                part_path,
                file,
                received_count: u32::try_from(received_chunks.len()).unwrap_or(u32::MAX),
                received_chunks,
                room_id: None,
                file_id: None,
                decrypt_key: None,
                expected_size: None,
                expected_root: None,
            });
            app.add_msg(
                MsgDir::System,
                "",
                &format!(
                    "Receiving file: {} ({} chunks, {} KB each)",
                    safe_name,
                    total_chunks,
                    chunk_size / 1024
                ),
            );
        }
        NetEvent::FileChunkRx {
            data,
            chunk_idx,
            leaf_hash,
            proof,
            ..
        } => {
            if let Some(ref mut fr) = app.ui.file_rx {
                if chunk_idx >= fr.total_chunks
                    || data.is_empty()
                    || data.len() > usize::try_from(fr.chunk_size).unwrap_or(usize::MAX)
                {
                    app.ui.file_rx = None;
                    app.add_msg(MsgDir::System, "", "拒绝文件分块: 索引或长度无效");
                    return;
                }
                if fr.received_chunks.contains(&chunk_idx) {
                    return;
                }
                let computed_leaf = crate::crypto::file_integrity::leaf_hash(&data);
                if !bool::from(computed_leaf.ct_eq(&leaf_hash)) {
                    app.ui.file_rx = None;
                    app.add_msg(
                        MsgDir::System,
                        "",
                        &format!("❌ Chunk {chunk_idx} leaf hash mismatch!"),
                    );
                    return;
                }
                if !crate::crypto::file_integrity::verify_merkle_chunk(
                    &computed_leaf,
                    &proof,
                    chunk_idx,
                    &fr.merkle_root,
                ) {
                    app.ui.file_rx = None;
                    app.add_msg(
                        MsgDir::System,
                        "",
                        &format!("❌ Chunk {chunk_idx} Merkle verification failed!"),
                    );
                    return;
                }
                if let Some(ref mut f) = fr.file {
                    let offset = u64::from(chunk_idx).saturating_mul(u64::from(fr.chunk_size));
                    use std::io::{Seek as _, Write as _};
                    if f.seek(std::io::SeekFrom::Start(offset)).is_err()
                        || f.write_all(&data).is_err()
                    {
                        app.ui.file_rx = None;
                        app.add_msg(MsgDir::System, "", "写入文件分块失败");
                        return;
                    }
                }
                fr.received_chunks.insert(chunk_idx);
                fr.received_count = u32::try_from(fr.received_chunks.len()).unwrap_or(u32::MAX);
            }
        }
        NetEvent::FileEndRx { .. } => {
            app.ui.file_rx = None;
        }
        NetEvent::FileResumeRx {
            received_chunks, ..
        } => {
            app.add_msg(
                MsgDir::System,
                "",
                &format!("Resume request: skipping {} chunks", received_chunks.len()),
            );
        }
        NetEvent::KeyPackageRx {
            from,
            room_id,
            data,
        } => {
            if !app
                .room
                .room_keys
                .get(&room_id)
                .is_some_and(|state| state.is_creator() && !state.is_pending_join())
            {
                app.add_msg(MsgDir::System, "", "忽略非创建者房间的 KeyPackage");
                return;
            }
            let room_hex = hex::encode(room_id);
            let peer_room_key = format!("{room_hex}:{from}");
            app.room
                .peer_key_packages
                .insert(peer_room_key.clone(), data.clone());
            // 持久化（KeyPackage 是公开数据，无需加密）
            if let Some(ref storage) = app.storage {
                let db_key = format!("peer_kp:{peer_room_key}");
                _ = AppStorage::ks_write(&storage.db, &storage.peers_ks, |tx, ks| {
                    tx.insert(ks, db_key.as_bytes(), &data[..]);
                    Ok(())
                });
            }
            // 上限保护：超过 256 条时淘汰字母序最小的
            if app.room.peer_key_packages.len() > 256 {
                let mut keys: Vec<String> = app.room.peer_key_packages.keys().cloned().collect();
                keys.sort();
                while app.room.peer_key_packages.len() > 256 {
                    if let Some(oldest) = keys.first() {
                        app.room.peer_key_packages.remove(oldest);
                        if let Some(ref storage) = app.storage {
                            let old_key = format!("peer_kp:{oldest}");
                            _ = AppStorage::ks_write(&storage.db, &storage.peers_ks, |tx, ks| {
                                tx.remove(ks, old_key.as_bytes());
                                Ok(())
                            });
                        }
                        keys.remove(0);
                    } else {
                        break;
                    }
                }
            }
            let short = if from.len() > 12 { &from[..12] } else { &from };
            if !try_issue_mls_welcome(app, room_id, &from) {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("已暂存来自 {short} 的 KeyPackage，等待 relay 成员加入回执"),
                );
            }
        }
        NetEvent::MlsWelcomeRx {
            from,
            room_id,
            welcome,
            ratchet_tree,
            pq_room_key,
        } => {
            let authorization_key = (room_id, from.clone());
            if !app
                .room
                .authorized_mls_peers
                .contains_key(&authorization_key)
            {
                app.add_msg(
                    MsgDir::System,
                    "",
                    "拒绝 MLS Welcome: 发送者未获 relay 身份授权",
                );
                return;
            }
            let joined = app
                .room
                .room_keys
                .get_mut(&room_id)
                .ok_or_else(|| "房间状态不存在".to_owned())
                .and_then(|state| {
                    if !state.is_pending_join() {
                        return Err("房间已经完成 MLS 加入".to_owned());
                    }
                    state
                        .join_from_welcome(&welcome, &ratchet_tree)
                        .map_err(|e| e.to_string())?;
                    state.set_pq_room_key(pq_room_key);
                    Ok(())
                });
            match joined {
                Ok(()) => match persist_room_state(app, &room_id) {
                    Ok(()) => {
                        app.room.authorized_mls_peers.remove(&authorization_key);
                        app.add_msg(
                            MsgDir::System,
                            "",
                            &format!(
                                "已通过 {} 加入房间 {} 的 MLS 群组",
                                &from[..12.min(from.len())],
                                hex::encode(room_id)
                            ),
                        );
                    }
                    Err(e) => app.add_msg(
                        MsgDir::System,
                        "",
                        &format!("MLS 已加入，但保存状态失败: {e}"),
                    ),
                },
                Err(e) => app.add_msg(MsgDir::System, "", &format!("MLS Welcome 处理失败: {e}")),
            }
        }
        NetEvent::Disconnected {
            peer_id_hex: peer,
            session_id,
        } => {
            if let Some(ref ipc) = app.ipc_server {
                ipc.kill_child(&peer);
            }
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt1("disconnected", &&peer[..12.min(peer.len())]),
            );
            let has_sessions = app
                .net
                .user_tx
                .as_ref()
                .is_some_and(|router| router.remove(&peer, &session_id));
            app.net.has_1v1 = has_sessions;
            if !has_sessions {
                app.net.user_tx = None;
                app.net.status_text = crate::ui::l10n::tr_fmt1("port_status", &app.net.port);
            }
        }
        NetEvent::Info(msg) => {
            app.add_msg(MsgDir::System, "", &msg);
        }
        NetEvent::Error(msg) => {
            app.add_msg(MsgDir::System, "", &crate::ui::l10n::tr_fmt1("error", &msg));
        }
        NetEvent::RoomCreated { room_id, room_name } => {
            let rid_hex = hex::encode(room_id);
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt2("room_created", &room_name, &rid_hex),
            );
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt1("share_room_id", &rid_hex),
            );
        }
        NetEvent::RoomJoined {
            room_id,
            creator_peer_id_hex,
            creator_identity_pk,
        } => {
            if !authorize_mls_peer(
                app,
                room_id,
                creator_peer_id_hex.clone(),
                creator_identity_pk,
            ) {
                return;
            }
            let key_package = app
                .room
                .room_keys
                .get(&room_id)
                .filter(|state| state.is_pending_join())
                .and_then(|state| state.export_key_package().ok());
            if let Some(data) = key_package {
                let sent = send_or_queue_peer_message(
                    app,
                    creator_peer_id_hex,
                    UserMsg::KeyPackage { room_id, data },
                );
                if !sent {
                    app.add_msg(
                        MsgDir::System,
                        "",
                        "KeyPackage 已排队，等待与房间创建者建立 1v1 会话",
                    );
                }
            }
            app.add_msg(
                MsgDir::System,
                "",
                &format!("Joined room {}", hex::encode(room_id)),
            );
        }
        NetEvent::RoomMemberJoined {
            room_id,
            peer_id_hex,
            identity_pk,
        } => {
            if !authorize_mls_peer(app, room_id, peer_id_hex.clone(), identity_pk) {
                return;
            }
            if !try_issue_mls_welcome(app, room_id, &peer_id_hex) {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!(
                        "relay 已认证成员 {} 加入房间，等待其 KeyPackage",
                        &peer_id_hex[..12.min(peer_id_hex.len())]
                    ),
                );
            }
        }
        NetEvent::RoomMessage {
            room_id,
            from,
            data,
        } => {
            let short = if from.len() > 12 { &from[..12] } else { &from };
            // 先解密（可能修改 MLS 状态如合并 commit），再保存
            let decrypt_result = if let Some(state) = app.room.room_keys.get_mut(&room_id) {
                state.decrypt_message(&data)
            } else {
                let sliced = hex::encode(data.get(..16).unwrap_or(&data));
                app.add_msg(
                    MsgDir::System,
                    "",
                    &crate::ui::l10n::tr_fmt2("unencrypted_msg", &short, &sliced),
                );
                return;
            };
            match decrypt_result {
                Ok(plaintext) => {
                    let mut msg = crate::app::types::Message::from_parts(
                        MsgDir::Received,
                        short,
                        &format!("[Room] {}", String::from_utf8_lossy(&plaintext)),
                        now_time(),
                    );
                    msg.room_id = Some(hex::encode(room_id));

                    let room_hex = hex::encode(room_id);
                    let routed = app.ipc_server.as_ref().is_some_and(|ipc| {
                        ipc.send_to_child(
                            &room_hex,
                            crate::ipc::IpcToChild::Msg {
                                sender: short.to_owned(),
                                text: format!("[Room] {}", String::from_utf8_lossy(&plaintext)),
                                time: msg.time.clone(),
                            },
                        )
                    });
                    if !routed {
                        // Only display if this room is currently selected
                        let is_current_room = app
                            .room
                            .selected_room
                            .and_then(|idx| app.room.rooms.get(idx))
                            .map(|(rid, _)| *rid == room_id)
                            .unwrap_or(false);
                        if is_current_room {
                            app.ui.messages.push(msg.clone());
                        } else {
                            // Store in cache
                            app.room
                                .message_cache
                                .entry(room_id)
                                .or_default()
                                .push(msg.clone());
                        }
                    }

                    // Persist all room messages
                    if let Some(ref storage) = app.storage {
                        let rid = room_id;
                        let m = msg.clone();
                        if let Err(e) = crate::store::history::append_message(storage, &m, &rid) {
                            crate::dlog!("[history] room append failed: {:?}", e);
                        }
                    }
                    if let Some(ref storage) = app.storage {
                        if let Some(state) = app.room.room_keys.get(&room_id) {
                            let rid = room_id;
                            let _ = (|| -> Result<(), crate::error::PqcError> {
                                let enc_key = crate::crypto::mls_group::derive_room_key(&rid)?;
                                let data = state.serialize_encrypted(&enc_key)?;
                                let db_key = format!("room:state:{}", hex::encode(rid));
                                AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
                                    tx.insert(ks, db_key.as_bytes(), &data);
                                    Ok(())
                                })?;
                                Ok(())
                            })();
                        }
                    }
                }
                Err(e) => app.add_msg(
                    MsgDir::System,
                    "",
                    &crate::ui::l10n::tr_fmt1("decrypt_error", &e),
                ),
            }
        }
        NetEvent::RoomFileUploaded {
            room_id: _,
            file_id_hex: _,
            name,
            size,
        } => {
            app.add_msg(
                MsgDir::System,
                "",
                &format!("[群文件] {name} 已上传 ({size} bytes)"),
            );
        }
        NetEvent::RoomFileListRx {
            room_id: _,
            files_json,
        } => {
            let count = serde_json::from_str::<Vec<serde_json::Value>>(&files_json)
                .map(|v| v.len())
                .unwrap_or(0);
            app.add_msg(MsgDir::System, "", &format!("群文件列表: {count} 个文件"));
            app.ui.room_file_list_json = files_json;
        }
        NetEvent::RoomFileChunkRx {
            room_id,
            file_id_hex,
            chunk_idx,
            data,
            is_last: _,
        } => {
            crate::service::file::handle_room_file_chunk(
                app,
                room_id,
                &file_id_hex,
                chunk_idx,
                &data,
            );
        }
        NetEvent::RoomConfigUpdated { room_id: _ } => {
            app.add_msg(MsgDir::System, "", "房间配置已更新");
        }
        NetEvent::RoomInviteGenerated { room_id, core } => {
            let code = app
                .room
                .room_keys
                .get(&room_id)
                .ok_or_else(|| "房间密钥状态缺失，无法签署邀请码".to_owned())
                .and_then(|state| {
                    state
                        .sign_development_room_invite(core)
                        .map_err(|error| error.to_string())
                })
                .and_then(|invite| crate::format::format_room_invite_code(&invite));
            match code {
                Ok(code) => {
                    app.ui.pending_clipboard = Some(code.clone());
                    app.add_msg(
                        MsgDir::System,
                        "",
                        &crate::ui::l10n::tr_fmt1("msg_room_invite", &code),
                    );
                }
                Err(error) => app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("邀请码签署失败: {error}"),
                ),
            }
        }
    }
}

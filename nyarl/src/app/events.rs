use crate::app::helpers::now_time;
use crate::app::types::{App, FileReceive, MsgDir};
use crate::network::node::{NetEvent, UserMsg};
use crate::store::storage::AppStorage;
use fjall::Readable;
use subtle::ConstantTimeEq as _;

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
            user_tx: utx,
            peer_pk,
            ..
        } => {
            app.net.user_tx = Some(utx.clone());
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
            // 自动发送 MLS KeyPackage（确定性选择：取 room_id 最小的房间的 KP）
            let kp_to_send = app
                .room
                .room_keys
                .iter()
                .min_by_key(|(k, _)| *k)
                .and_then(|(_, rk)| rk.export_key_package().ok());
            if let Some(kp_bytes) = kp_to_send {
                _ = utx.send(UserMsg::KeyPackage(kp_bytes));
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
            name,
            total_chunks,
            chunk_size,
            merkle_root,
            ..
        } => {
            let out_dir = std::env::current_dir()
                .unwrap_or_default()
                .join("downloads");
            _ = std::fs::create_dir_all(&out_dir);
            let part_path = out_dir.join(format!("{name}.nyarl.part"));
            let mut received_chunks = Vec::new();
            if let Ok(manifest_json) =
                std::fs::read_to_string(out_dir.join(format!("{name}.nyarl.manifest")))
            {
                if let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&manifest_json) {
                    if manifest.get("merkle_root").and_then(|v| v.as_str())
                        == Some(&hex::encode(merkle_root))
                    {
                        if let Some(chunks) = manifest.get("received").and_then(|v| v.as_array()) {
                            for c in chunks {
                                if let Some(idx) = c.as_u64() {
                                    received_chunks.push(u32::try_from(idx).unwrap_or(u32::MAX));
                                }
                            }
                        }
                    }
                }
            }
            if !received_chunks.is_empty() {
                if let Some(ref tx) = app.net.user_tx {
                    _ = tx.send(UserMsg::FileResume {
                        merkle_root,
                        received_chunks: received_chunks.clone(),
                    });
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
                name: name.clone(),
                total_chunks,
                chunk_size,
                merkle_root,
                part_path,
                file,
                received_count: u32::try_from(received_chunks.len()).unwrap_or(u32::MAX),
            });
            app.add_msg(
                MsgDir::System,
                "",
                &format!(
                    "Receiving file: {} ({} chunks, {} KB each)",
                    name,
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
                    if f.seek(std::io::SeekFrom::Start(offset)).is_ok() {
                        _ = f.write_all(&data);
                    }
                }
                fr.received_count = fr.received_count.saturating_add(1);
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
        NetEvent::KeyPackageRx { from, data } => {
            app.room
                .peer_key_packages
                .insert(from.clone(), data.clone());
            // 持久化（KeyPackage 是公开数据，无需加密）
            if let Some(ref storage) = app.storage {
                let db_key = format!("peer_kp:{from}");
                _ = AppStorage::ks_write(&storage.db, &storage.peers_ks, |tx, ks| {
                    tx.insert(ks, db_key.as_bytes(), &data[..]);
                    Ok(())
                });
            }
            // 上限保护：超过 256 条时淘汰字母序最小的
            if app.room.peer_key_packages.len() > 256 {
                if let Some(ref storage) = app.storage {
                    let mut keys: Vec<String> =
                        app.room.peer_key_packages.keys().cloned().collect();
                    keys.sort();
                    while app.room.peer_key_packages.len() > 256 {
                        if let Some(oldest) = keys.first() {
                            app.room.peer_key_packages.remove(oldest);
                            let old_key = format!("peer_kp:{oldest}");
                            _ = AppStorage::ks_write(&storage.db, &storage.peers_ks, |tx, ks| {
                                tx.remove(ks, old_key.as_bytes());
                                Ok(())
                            });
                            keys.remove(0);
                        } else {
                            break;
                        }
                    }
                }
            }
            let short = if from.len() > 12 { &from[..12] } else { &from };
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt1("kp_received", &short),
            );
        }
        NetEvent::Disconnected(peer) => {
            if let Some(ref ipc) = app.ipc_server {
                ipc.kill_child(&peer);
            }
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt1("disconnected", &&peer[..12.min(peer.len())]),
            );
            app.net.user_tx = None;
            app.net.has_1v1 = false;
            app.net.status_text = crate::ui::l10n::tr_fmt1("port_status", &app.net.port);
        }
        NetEvent::Info(msg) => {
            app.add_msg(MsgDir::System, "", &msg);
        }
        NetEvent::Error(msg) => {
            app.add_msg(MsgDir::System, "", &crate::ui::l10n::tr_fmt1("error", &msg));
        }
        NetEvent::RoomCreated {
            room_id,
            room_name,
            pq_key: _,
        } => {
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
        NetEvent::RoomJoined { room_id } => {
            app.add_msg(
                MsgDir::System,
                "",
                &format!("Joined room {}", hex::encode(room_id)),
            );
        }
        NetEvent::RoomMessage {
            room_id,
            from,
            text,
        } => {
            let short = if from.len() > 12 { &from[..12] } else { &from };
            // 先解密（可能修改 MLS 状态如合并 commit），再保存
            let decrypt_result = if let Some(state) = app.room.room_keys.get_mut(&room_id) {
                state.decrypt_message(text.as_bytes())
            } else {
                let raw_s = String::from_utf8_lossy(text.as_bytes());
                let sliced: String = raw_s[..32.min(text.len())].to_string();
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
            room_id: _,
            file_id_hex,
            chunk_idx,
            data: _,
            is_last,
        } => {
            if is_last {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!(
                        "文件块 {} 下载完成 (共 {})",
                        file_id_hex,
                        chunk_idx.saturating_add(1)
                    ),
                );
            }
        }
        NetEvent::RoomKeyUpdate {
            room_id: _,
            new_key: _,
            prev_key: _,
        } => {
            app.add_msg(MsgDir::System, "", "中继房间密钥事件已忽略");
        }
        NetEvent::RoomConfigUpdated { room_id: _ } => {
            app.add_msg(MsgDir::System, "", "房间配置已更新");
        }
        NetEvent::RoomInviteGenerated { room_id: _, code } => {
            app.ui.pending_clipboard = Some(code.clone());
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt1("msg_room_invite", &code),
            );
        }
    }
}

use crate::app::helpers::now_time;
use crate::app::types::{App, FileReceive, MsgDir, MAX_PENDING_INVITE_SECRETS};
use crate::network::node::{NetEvent, UserMsg};
use crate::store::storage::AppStorage;
use blake2::Digest as _;
use subtle::ConstantTimeEq as _;

pub(crate) fn persist_room_state(app: &App, room_id: &[u8; 32]) -> Result<(), crate::error::PqcError> {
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

/// 房间密文去重：同一份密文（relay 广播与信箱副本）只解密展示一次，
/// 避免重复投递被 MLS 重放保护拒掉后刷出一条解密错误。
fn room_ciphertext_seen(room_id: &[u8; 32], data: &[u8]) -> bool {
    use std::sync::{Mutex, OnceLock};
    const CAP: usize = 512;
    static SEEN: OnceLock<Mutex<Vec<([u8; 32], [u8; 8])>>> = OnceLock::new();
    let digest = blake2::Blake2s256::digest(data);
    let mut hash = [0u8; 8];
    if let Some(head) = digest.get(..8) {
        hash.copy_from_slice(head);
    }
    let list = SEEN.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = match list.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let key = (*room_id, hash);
    if guard.contains(&key) {
        return true;
    }
    if guard.len() >= CAP {
        guard.remove(0);
    }
    guard.push(key);
    false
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

pub(crate) fn send_or_queue_peer_message(
    app: &mut App,
    peer_id_hex: String,
    msg: UserMsg,
) -> bool {
    let pending = if let Some(router) = app.net.user_tx.as_ref() {
        match router.send_to_peer(&peer_id_hex, msg) {
            Ok(()) => return true,
            Err(msg) => msg,
        }
    } else {
        msg
    };
    // 对端离线：先按标签投递到中继（保留 23-24 小时），投不进去才落本地队列。
    let deposit_result = crate::app::mailbox_flow::deposit(app, &peer_id_hex, &pending);
    match deposit_result {
        Ok(()) => return true,
        Err(reason) => {
            // 同一个对端只提示一次，避免每条消息都刷屏
            if crate::app::mailbox_flow::notice_once(&reason) {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("离线投递不可用：{reason}；消息先存在本机队列，对端上线后重试"),
                );
            }
        }
    }
    if app.room.pending_peer_messages.len() >= 256 {
        app.room.pending_peer_messages.remove(0);
    }
    app.room.pending_peer_messages.push((peer_id_hex, pending));
    false
}

/// 房间密钥更新的接收方判定（不变量：只认创建者、代号严格递增、必须已有房间状态）
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RoomKeyUpdateDecision {
    Accept,
    NoRoomState,
    NoCreator,
    NotCreator,
    StaleGeneration { current: u32 },
}

/// 纯判定：`creator` 是本地记录的该房间创建者 peer id，`current_generation` 是房间内现有代号
pub(crate) fn room_key_update_decision(
    creator: Option<&str>,
    current_generation: Option<u32>,
    from: &str,
    generation: u32,
) -> RoomKeyUpdateDecision {
    let Some(current) = current_generation else {
        return RoomKeyUpdateDecision::NoRoomState;
    };
    let Some(creator) = creator else {
        return RoomKeyUpdateDecision::NoCreator;
    };
    if creator != from {
        return RoomKeyUpdateDecision::NotCreator;
    }
    if generation <= current {
        return RoomKeyUpdateDecision::StaleGeneration { current };
    }
    RoomKeyUpdateDecision::Accept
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
    // 邀请绑定：只有凭一次性加入凭据核销过的对端才能拿到 Welcome。
    // 这一条与 relay 身份授权必须同时满足：中继知道自己掌握的 invite_token，也知道
    // 它自己铸的 peer_id，但它拿不到邀请码 `#` 后面的 secret，因此发不出 KeyPackage。
    if !app.room.invite_binding.is_verified(&room_id, from) {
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
        let pq_room_key_handoff = state.pq_room_key_handoff().ok()?.encode();
        Some(
            state
                .produce_welcome(&key_package)
                .map(|(welcome, ratchet_tree)| (welcome, ratchet_tree, pq_room_key_handoff)),
        )
    });
    let short = &from[..12.min(from.len())];
    match result {
        Some(Ok((welcome, ratchet_tree, pq_room_key_handoff))) => {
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
                    pq_room_key_handoff,
                },
            );
            app.room.authorized_mls_peers.remove(&authorization_key);
            app.room.invite_binding.forget_verified(&room_id, from);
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

/// 签发带一次性加入凭据的邀请码：CSPRNG 生成 secret → 登记为待用并加密持久化 → 追加到邀请码 `#` 后缀。
/// 中继看不到后缀部分，因此即使它知道 `invite_token` 也伪造不出合法的加入请求。
fn issue_bound_room_invite(
    app: &mut App,
    room_id: [u8; 32],
    core: crate::room_protocol::DevelopmentRoomInviteCore,
) -> Result<String, String> {
    crate::app::helpers::ensure_room_invite_secrets_loaded(app)?;
    let used = app
        .room
        .invite_binding
        .pending
        .get(&room_id)
        .map_or(0, Vec::len);
    if used >= MAX_PENDING_INVITE_SECRETS {
        return Err(format!(
            "该房间已有 {used} 个未使用的邀请凭据，达到上限 {MAX_PENDING_INVITE_SECRETS}，已拒绝签发新邀请；请先使用已有邀请或重新创建房间"
        ));
    }
    let mut join_secret = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut join_secret);
    let mut invite = app
        .room
        .room_keys
        .get(&room_id)
        .ok_or_else(|| "房间密钥状态缺失，无法签署邀请码".to_owned())
        .and_then(|state| {
            state
                .sign_development_room_invite(core)
                .map_err(|error| error.to_string())
        })?;
    invite.join_secret = Some(join_secret);
    let code = crate::format::format_room_invite_code(&invite)?;
    if !app.room.invite_binding.register(room_id, join_secret) {
        return Err(format!(
            "该房间待用邀请凭据已达上限 {MAX_PENDING_INVITE_SECRETS}，已拒绝签发新邀请"
        ));
    }
    if let Err(error) = crate::app::helpers::persist_room_invite_secrets(app, &room_id) {
        // 存不下去就不签发：一次性语义靠存储兑现，不能只活在内存里
        app.room.invite_binding.release(&room_id, &join_secret);
        return Err(error);
    }
    Ok(code)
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
            // 重启后继续按已持久化的 PMK 补拉信箱：不依赖对端先上线
            let polled = crate::app::mailbox_flow::poll_all_known(app);
            if polled > 0 {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("按已保存的信箱密钥向 {polled} 个对端补拉离线消息"),
                );
            }
            // 房间信箱同样按已持久化的 PMK 补拉：房间消息不等成员先上线
            let rooms = crate::app::mailbox_flow::poll_all_rooms(app);
            if rooms > 0 {
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("向 {rooms} 个房间的信箱补拉离线房间消息"),
                );
            }
        }
        NetEvent::Connected { addr } => {
            app.add_msg(
                MsgDir::System,
                "",
                &crate::ui::l10n::tr_fmt1("connected_to", &addr),
            );
        }
        NetEvent::PathChanged { peer_id, path } => {
            app.net.current_path = path;
            if !peer_id.is_empty() {
                app.net.peer_paths.insert(peer_id.clone(), path);
            }
            let short = if peer_id.len() >= 12 {
                &peer_id[..12]
            } else {
                &peer_id[..]
            };
            let line = if peer_id.is_empty() {
                format!("路径: {}", crate::ui::l10n::path_label(path))
            } else {
                format!(
                    "路径: {}（对端 {short}）",
                    crate::ui::l10n::path_label(path)
                )
            };
            app.add_msg(MsgDir::System, "", &line);
        }
        NetEvent::AddressAnnounceRx { from, endpoints } => {
            let short = if from.len() >= 12 {
                &from[..12]
            } else {
                &from[..]
            };
            let list = endpoints
                .iter()
                .map(|endpoint| endpoint.addr.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            app.add_msg(
                MsgDir::System,
                "",
                &format!(
                    "收到对端 {short} 送达的 {} 个地址通告: {list}",
                    endpoints.len()
                ),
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
                    let flushed_room = match &msg {
                        UserMsg::KeyPackage { room_id, .. } => Some(*room_id),
                        _ => None,
                    };
                    if let Err(msg) = router.send_to_peer(&peer_id_hex, msg) {
                        still_pending.push((target, msg));
                    } else if let Some(room_id) = flushed_room {
                        app.room.invite_binding.mark_joining_sent(room_id);
                    }
                } else {
                    still_pending.push((target, msg));
                }
            }
            app.room.pending_peer_messages = still_pending;
            app.net.has_1v1 = true;
            app.net.status_text = crate::ui::l10n::tr_fmt1("session_with", &&peer_id_hex[..12]);
            app.add_msg(MsgDir::System, "", crate::ui::l10n::tr("e2e_established"));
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
                // 邀请码里的一次性加入凭据必须随 KeyPackage 带上；没有就不发（fail closed）
                if app.room.invite_binding.joining_already_sent(&room_id) {
                    continue;
                }
                let Some(join_secret) = app.room.invite_binding.joining.get(&room_id).copied() else {
                    continue;
                };
                if router
                    .send_to_peer(
                        &peer_id_hex,
                        UserMsg::KeyPackage {
                            room_id,
                            join_secret,
                            data,
                        },
                    )
                    .is_ok()
                {
                    app.room.invite_binding.mark_joining_sent(room_id);
                }
            }
        }
        NetEvent::Message { from, text } => {
            let sender: String = from.chars().take(16).collect();
            app.add_msg(MsgDir::Received, &sender, &text);
            // 先拉后继续：对端在线了，把它在离线期间写进信箱的行取回来
            _ = crate::app::mailbox_flow::poll_throttled(app, &from);
        }
        NetEvent::PeerMailboxPmk { peer_id_hex, pmk } => {
            match crate::app::mailbox_flow::store_pmk(app, &peer_id_hex, &pmk) {
                Ok(()) => {
                    // 刚拿到信箱密钥：开始收这个对端的离线消息；房间也按新密钥重拉一轮
                    _ = crate::app::mailbox_flow::poll_throttled(app, &peer_id_hex);
                    _ = crate::app::mailbox_flow::poll_all_rooms(app);
                }
                Err(e) => app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("信箱密钥保存失败（重启后需重新握手才能收离线消息）：{e}"),
                ),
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
            join_secret,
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
            // KeyPackage 声明的凭据必须是这个已认证对端的 peer id，
            // 否则攻击者可占用别人的凭据加入，导致后续按凭据移除时踢错叶子。
            match crate::crypto::mls_group::MlsGroupState::key_package_credential_identity(&data) {
                Ok(identity) if identity == from.as_bytes() => {}
                Ok(_) => {
                    app.add_msg(
                        MsgDir::System,
                        "",
                        &format!(
                            "拒绝 KeyPackage: 凭据与已认证 peer id {} 不一致",
                            &from[..12.min(from.len())]
                        ),
                    );
                    return;
                }
                Err(e) => {
                    app.add_msg(MsgDir::System, "", &format!("拒绝 KeyPackage: {e}"));
                    return;
                }
            }
            let room_hex = hex::encode(room_id);
            let peer_room_key = format!("{room_hex}:{from}");
            // 邀请绑定：核销一次性加入凭据。未命中/已被用过 → 拒绝，且绝不允许发 Welcome。
            if let Err(error) = crate::app::helpers::ensure_room_invite_secrets_loaded(app) {
                app.room.invite_binding.forget_verified(&room_id, &from);
                remove_stored_key_package(app, &peer_room_key);
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("拒绝未授权的加入请求: {error}"),
                );
                return;
            }
            if !app.room.invite_binding.consume(room_id, &from, &join_secret) {
                app.room.invite_binding.forget_verified(&room_id, &from);
                remove_stored_key_package(app, &peer_room_key);
                app.add_msg(MsgDir::System, "", "拒绝未授权的加入请求");
                return;
            }
            if let Err(error) = crate::app::helpers::persist_room_invite_secrets(app, &room_id) {
                // 核销没能落盘：撤销授权并拒绝，否则重启后同一凭据会被重用
                app.room.invite_binding.forget_verified(&room_id, &from);
                app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("拒绝未授权的加入请求: {error}"),
                );
                return;
            }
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
            let short: String = from.chars().take(12).collect();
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
            pq_room_key_handoff,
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
                    let handoff = crate::crypto::mls_group::PqRoomKeyHandoff::decode(
                        &pq_room_key_handoff,
                    )
                    .map_err(|e| e.to_string())?;
                    state
                        .install_pq_room_key_handoff(&handoff)
                        .map_err(|e| e.to_string())?;
                    Ok(())
                });
            match joined {
                Ok(()) => match persist_room_state(app, &room_id) {
                    Ok(()) => {
                        app.room.authorized_mls_peers.remove(&authorization_key);
                        // 加入成功：加入凭据已用掉，不再重复携带
                        app.room.invite_binding.joining.remove(&room_id);
                        app.room.invite_binding.joining_sent.remove(&room_id);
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
        NetEvent::RoomKeyUpdateRx {
            from,
            room_id,
            generation,
            key,
        } => {
            let short: String = from.chars().take(12).collect();
            let room_hex = hex::encode(room_id);
            let current_generation = app
                .room
                .room_keys
                .get(&room_id)
                .map(crate::crypto::mls_group::MlsGroupState::pq_room_key_gen);
            let creator = app.room.room_creators.get(&room_id).map(String::as_str);
            match room_key_update_decision(creator, current_generation, &from, generation) {
                RoomKeyUpdateDecision::Accept => {
                    let applied = app
                        .room
                        .room_keys
                        .get_mut(&room_id)
                        .is_some_and(|state| state.set_pq_room_key(key, generation));
                    if !applied {
                        app.add_msg(
                            MsgDir::System,
                            "",
                            &format!("丢弃房间 {room_hex} 的密钥更新: 代号 {generation} 未生效"),
                        );
                        return;
                    }
                    match persist_room_state(app, &room_id) {
                        Ok(()) => app.add_msg(
                            MsgDir::System,
                            "",
                            &format!(
                                "已接受 {short} 的房间 {room_hex} 密钥更新（代号 {generation}），旧密钥已覆盖"
                            ),
                        ),
                        Err(e) => app.add_msg(
                            MsgDir::System,
                            "",
                            &format!(
                                "房间 {room_hex} 密钥已更新到代号 {generation}，但保存状态失败: {e}"
                            ),
                        ),
                    }
                }
                RoomKeyUpdateDecision::NoRoomState => app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("拒绝房间密钥更新: 本地没有房间 {room_hex} 的状态"),
                ),
                RoomKeyUpdateDecision::NoCreator => app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("拒绝房间 {room_hex} 的密钥更新: 未记录房间创建者，无法验证发送者"),
                ),
                RoomKeyUpdateDecision::NotCreator => app.add_msg(
                    MsgDir::System,
                    "",
                    &format!("拒绝房间 {room_hex} 的密钥更新: {short} 不是房间创建者"),
                ),
                RoomKeyUpdateDecision::StaleGeneration { current } => app.add_msg(
                    MsgDir::System,
                    "",
                    &format!(
                        "丢弃房间 {room_hex} 的密钥更新: 代号 {generation} 不大于当前 {current}"
                    ),
                ),
            }
        }
        NetEvent::Disconnected {
            peer_id_hex: peer,
            session_id,
        } => {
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
        NetEvent::RoomCreated {
            room_id,
            room_name,
            next_tls_fingerprint,
        } => {
            crate::service::room::apply_relay_next_fingerprint(app, &room_id, next_tls_fingerprint);
            // 自己建的房：创建者就是本机，后续踢人与密钥分发都以它为准
            let self_peer = app.net.peer_id_hex.clone();
            app.room.room_creators.insert(room_id, self_peer);
            if let Err(e) = crate::app::helpers::persist_room_creator(app, &room_id) {
                app.add_msg(MsgDir::System, "", &format!("记录房间创建者失败: {e}"));
            }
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
            next_tls_fingerprint,
        } => {
            crate::service::room::apply_relay_next_fingerprint(app, &room_id, next_tls_fingerprint);
            if !authorize_mls_peer(
                app,
                room_id,
                creator_peer_id_hex.clone(),
                creator_identity_pk,
            ) {
                return;
            }
            // 创建者身份以 relay 回执的 creator_peer_id 为准，后续房间密钥更新只接受它
            app.room
                .room_creators
                .insert(room_id, creator_peer_id_hex.clone());
            if let Err(e) = crate::app::helpers::persist_room_creator(app, &room_id) {
                app.add_msg(MsgDir::System, "", &format!("记录房间创建者失败: {e}"));
            }
            let key_package = app
                .room
                .room_keys
                .get(&room_id)
                .filter(|state| state.is_pending_join())
                .and_then(|state| state.export_key_package().ok());
            if let Some(data) = key_package {
                // KeyPackage 必须携带邀请码里的加入凭据，否则创建者会拒绝。
                // 一份凭据只发一次：重复到达的同一凭据会被创建者当重放，并撤销已登记的授权。
                if !app.room.invite_binding.joining_already_sent(&room_id) {
                    match app.room.invite_binding.joining.get(&room_id).copied() {
                        Some(join_secret) => {
                            let sent = send_or_queue_peer_message(
                                app,
                                creator_peer_id_hex,
                                UserMsg::KeyPackage {
                                    room_id,
                                    join_secret,
                                    data,
                                },
                            );
                            if sent {
                                app.room.invite_binding.mark_joining_sent(room_id);
                            } else {
                                app.add_msg(
                                    MsgDir::System,
                                    "",
                                    "KeyPackage 已排队，等待与房间创建者建立 1v1 会话",
                                );
                            }
                        }
                        None => app.add_msg(
                            MsgDir::System,
                            "",
                            "邀请码缺少加入凭据，已取消发送 KeyPackage，请向创建者索取新的邀请码",
                        ),
                    }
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
            let short: String = from.chars().take(12).collect();
            // 同一份密文只处理一次：relay 广播与信箱副本可能同时到达
            if room_ciphertext_seen(&room_id, &data) {
                return;
            }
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
                Ok(plaintext) if plaintext == b"_COMMIT_ACK_" => {
                    // MLS commit 已在 decrypt_message 内合入本地群组状态
                    if let Err(e) = persist_room_state(app, &room_id) {
                        app.add_msg(
                            MsgDir::System,
                            "",
                            &format!(
                                "房间 {} 的成员变更已合入，但保存状态失败: {e}",
                                hex::encode(room_id)
                            ),
                        );
                        return;
                    }
                    app.add_msg(
                        MsgDir::System,
                        "",
                        &format!("房间 {} 的成员变更已合入（来自 {short}）", hex::encode(room_id)),
                    );
                }
                Ok(plaintext) => {
                    let mut msg = crate::app::types::Message::from_parts(
                        MsgDir::Received,
                        &short,
                        &format!("[Room] {}", String::from_utf8_lossy(&plaintext)),
                        now_time(),
                    );
                    msg.room_id = Some(hex::encode(room_id));

                    // 只进内存（未固定房间重启即消失）；固定过的房间才写加密历史
                    crate::service::room::record_room_message(app, &room_id, &msg, true);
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
            match issue_bound_room_invite(app, room_id, core) {
                Ok(code) => {
                    // 完整邀请码（含一次性加入凭据）只放进剪贴板；系统消息里只显示主体部分，
                    // 避免凭据出现在消息这类留存面上。
                    let visible = code
                        .split_once('#')
                        .map_or_else(|| code.clone(), |(base, _suffix)| base.to_owned());
                    app.ui.pending_clipboard = Some(code);
                    app.add_msg(
                        MsgDir::System,
                        "",
                        &crate::ui::l10n::tr_fmt1("msg_room_invite", &visible),
                    );
                    app.add_msg(
                        MsgDir::System,
                        "",
                        "完整邀请码（含一次性加入凭据）已复制到剪贴板，请把剪贴板内容整段发给对方；# 之后那段不能省",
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

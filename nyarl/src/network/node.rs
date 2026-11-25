pub mod announce;
pub mod connect_plan;
pub mod dedup;
pub mod inbound;
pub mod outbound;
pub mod room_reader;
pub mod session;
pub mod types;
pub mod wire;

pub use connect_plan::DirectCandidate;
pub use types::*;

use crate::crypto::identity::Identity;
use crate::crypto::prekey::PreKeyPool;
use crate::error::PqcError;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

pub struct P2PNode {
    identity: Arc<Identity>,
    prekey_pool: PreKeyPool,
    event_tx: mpsc::UnboundedSender<NetEvent>,
    cmd_rx: mpsc::UnboundedReceiver<NetCmd>,
}

impl P2PNode {
    pub fn spawn(
        identity: Identity,
        prekey_pool: PreKeyPool,
    ) -> (
        mpsc::UnboundedSender<NetCmd>,
        mpsc::UnboundedReceiver<NetEvent>,
    ) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let et = event_tx.clone();
        let node = Self {
            identity: Arc::new(identity),
            prekey_pool,
            event_tx: et,
            cmd_rx,
        };
        tokio::spawn(async move {
            _ = node.run().await;
        });
        (cmd_tx, event_rx)
    }

    async fn run(mut self) -> Result<(), PqcError> {
        let mut listener: Option<TcpListener> = None;
        let mut listen_port: u16 = 0;
        let inbound_limiter = Arc::new(tokio::sync::Semaphore::new(50));
        // 本进程共享的对端地址通告表（每 peer 最多 3 条）
        let address_book = Arc::new(parking_lot::Mutex::new(announce::PeerAddressBook::default()));
        let room_endpoints = Arc::new(parking_lot::RwLock::new(HashMap::<[u8; 32], String>::new()));
        // 每个房间的中继长期签名公钥：建房/入房时从 genesis 固定，后续操作只查表。
        let room_trust = Arc::new(parking_lot::RwLock::new(HashMap::<[u8; 32], [u8; 32]>::new()));
        loop {
            tokio::select! {
                cmd = self.cmd_rx.recv() => {
                    match cmd {
                        Some(NetCmd::Listen(port)) => {
                            match crate::network::transport::bind_tcp(port).await {
                                Ok((l, actual_port)) => {
                                    listener = Some(l);
                                    listen_port = actual_port;
                                    _ = self.event_tx.send(NetEvent::Listening(actual_port));
                                }
                                Err(e) => { _ = self.event_tx.send(NetEvent::Error(format!("TCP bind failed: {e}"))); }
                            }
                        }
                        Some(NetCmd::Connect { candidates, use_tor, expected_peer_pk, relay_fallback }) => {
                            let id = Arc::clone(&self.identity);
                            let mut bp = self.prekey_pool.take_bundle(&self.identity).ok();
                            let tx = self.event_tx.clone();
                            let book = Arc::clone(&address_book);
                            let local = crate::network::local_direct_endpoints(listen_port);
                            tokio::spawn(async move {
                                // 没有候选时也必须显式上报，不能默默什么都不做
                                if candidates.is_empty() {
                                    _ = tx.send(NetEvent::Error("邀请码没有可用的直连地址".into()));
                                    _ = tx.send(NetEvent::PathChanged {
                                        peer_id: String::new(),
                                        path: connect_plan::fallback_path_kind(relay_fallback.is_some()),
                                    });
                                    return;
                                }
                                let outcome = connect_plan::try_candidates(
                                    &candidates,
                                    connect_plan::DIRECT_ATTEMPT_TIMEOUT,
                                    connect_plan::DIRECT_TOTAL_BUDGET,
                                    |candidate| {
                                        let id = Arc::clone(&id);
                                        let bp = bp.take();
                                        let tx = tx.clone();
                                        let book = Arc::clone(&book);
                                        let local = local.clone();
                                        let expected_pk = candidate.expected_peer_pk.or(expected_peer_pk);
                                        let expected_id = candidate.expected_peer_id;
                                        let addr = candidate.addr.clone();
                                        async move {
                                            outbound::handle_outbound(
                                                id,
                                                addr,
                                                expected_pk,
                                                expected_id,
                                                bp,
                                                tx,
                                                use_tor,
                                                local,
                                                book,
                                            )
                                            .await
                                            .map_err(|e| e.to_string())
                                        }
                                    },
                                )
                                .await;
                                for failure in outcome.failures() {
                                    _ = tx.send(NetEvent::Info(format!(
                                        "直连候选 {} 失败: {}",
                                        failure.addr, failure.error
                                    )));
                                }
                                if let Some(addr) = outcome.connected_addr() {
                                    _ = tx.send(NetEvent::Info(format!("已直连 {addr}")));
                                    return;
                                }
                                let path = connect_plan::fallback_path_kind(relay_fallback.is_some());
                                match relay_fallback {
                                    Some(relay) => {
                                        _ = tx.send(NetEvent::Info(format!(
                                            "直连全部失败，改走中继 {relay}"
                                        )));
                                    }
                                    None => {
                                        _ = tx.send(NetEvent::Error(
                                            "直连全部失败，且邀请码没有中继地址".into(),
                                        ));
                                    }
                                }
                                _ = tx.send(NetEvent::PathChanged {
                                    peer_id: candidates
                                        .first()
                                        .and_then(|c| c.expected_peer_id)
                                        .map(hex::encode)
                                        .unwrap_or_default(),
                                    path,
                                });
                            });
                        }
                        Some(NetCmd::CreateRoom { relay, tls_fingerprint, room_name, room_id, capability, room_genesis }) => {
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let identity_pk = *self.identity.verifying_key.as_bytes();
                            let tx = self.event_tx.clone();
                            let endpoints = Arc::clone(&room_endpoints);
                            let trust = Arc::clone(&room_trust);
                            tokio::spawn(async move {
                                let use_tor = room_genesis.core.transport_policy.requires_tor();
                                match crate::network::relay::relay_create_room(&relay, tls_fingerprint, &pid, &room_id, &identity_pk, &capability, &id, &room_genesis).await {
                                    Ok((stream, history, endpoint, tk, next_tls_fingerprint)) => {
                                        endpoints.write().insert(room_id, endpoint.clone());
                                        trust
                                            .write()
                                            .insert(room_id, room_genesis.core.relay_signing_public_key);
                                        _ = tx.send(NetEvent::RoomCreated {
                                            room_id,
                                            room_name,
                                            next_tls_fingerprint,
                                        });
                                        for (sender, ct) in history {
                                            _ = tx.send(NetEvent::RoomMessage {
                                                room_id,
                                                from: hex::encode(sender),
                                                data: ct,
                                            });
                                        }
                                        room_reader::spawn_room_reader(endpoint, tls_fingerprint, room_id, room_genesis.core.relay_signing_public_key, room_genesis.hash(), pid, identity_pk, id, tx, stream, tk, use_tor);
                                    }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::JoinRoom { relay, tls_fingerprint, room_id, invite_token, room_genesis }) => {
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let identity_pk = *self.identity.verifying_key.as_bytes();
                            let tx = self.event_tx.clone();
                            let endpoints = Arc::clone(&room_endpoints);
                            let trust = Arc::clone(&room_trust);
                            tokio::spawn(async move {
                                let use_tor = room_genesis.core.transport_policy.requires_tor();
                                match crate::network::relay::relay_join_room(&relay, tls_fingerprint, &pid, &room_id, &identity_pk, &invite_token, &id, &room_genesis).await {
                                    Ok((stream, history, endpoint, creator_peer_id, creator_identity_pk, tk, next_tls_fingerprint)) => {
                                        endpoints.write().insert(room_id, endpoint.clone());
                                        trust
                                            .write()
                                            .insert(room_id, room_genesis.core.relay_signing_public_key);
                                        _ = tx.send(NetEvent::RoomJoined {
                                            room_id,
                                            creator_peer_id_hex: hex::encode(creator_peer_id),
                                            creator_identity_pk,
                                            next_tls_fingerprint,
                                        });
                                        // 房间走中继：路径必须显式可见，不允许静默
                                        _ = tx.send(NetEvent::PathChanged {
                                            peer_id: hex::encode(creator_peer_id),
                                            path: PathKind::Relay,
                                        });
                                        for (sender, ct) in history {
                                            _ = tx.send(NetEvent::RoomMessage {
                                                room_id,
                                                from: hex::encode(sender),
                                                data: ct,
                                            });
                                        }
                                        room_reader::spawn_room_reader(endpoint, tls_fingerprint, room_id, room_genesis.core.relay_signing_public_key, room_genesis.hash(), pid, identity_pk, id, tx, stream, tk, use_tor);
                                    }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomMsg { relay, tls_fingerprint, room_id, text, use_tor }) => {
                            let endpoint = room_endpoints.read().get(&room_id).cloned().unwrap_or(relay);
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("房间的中继签名公钥未知：请先建房或入房".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                if let Err(e) = crate::network::relay::relay_send_room_msg(
                                    &endpoint, tls_fingerprint, &relay_signing_public_key, &pid, &room_id, &text, &id, use_tor,
                                ).await {
                                    _ = tx.send(NetEvent::Error(format!("RoomMsg send failed: {e}")));
                                }
                            });
                        }
                        Some(NetCmd::MailboxSend { peer_id_hex, pmk, room_id, relay_addr, tls_fingerprint, plaintext, use_tor }) => {
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("信箱不可用：房间的中继签名公钥未知".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                let endpoint = crate::network::mailbox::Endpoint {
                                    relay_addr: &relay_addr,
                                    tls_fingerprint,
                                    relay_signing_public_key: &relay_signing_public_key,
                                    use_tor,
                                };
                                let now_ms = match crate::room_protocol::unix_time_ms() {
                                    Ok(now) => now,
                                    Err(e) => {
                                        _ = tx.send(NetEvent::Error(format!("信箱投递失败：本地时钟不可用（{e}）")));
                                        return;
                                    }
                                };
                                let peer = match crate::network::mailbox::peer_id_from_hex(&peer_id_hex) {
                                    Ok(peer) => peer,
                                    Err(e) => {
                                        _ = tx.send(NetEvent::Error(format!("信箱投递失败：{e}")));
                                        return;
                                    }
                                };
                                match crate::network::mailbox::deliver_direct(
                                    &endpoint, &id, &pid, &peer, &pmk, now_ms, &plaintext,
                                )
                                .await
                                {
                                    Ok(count) => {
                                        _ = tx.send(NetEvent::Info(format!(
                                            "对端离线：消息已按标签投递到中继（{count} 个标签，中继上保留 23-24 小时）"
                                        )));
                                    }
                                    Err(e) => {
                                        _ = tx.send(NetEvent::Error(format!("信箱投递失败：{e}；消息未送达对端")));
                                    }
                                }
                            });
                        }
                        Some(NetCmd::MailboxPoll { peer_id_hex, pmk, room_id, relay_addr, tls_fingerprint, use_tor }) => {
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("信箱不可用：房间的中继签名公钥未知".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                let endpoint = crate::network::mailbox::Endpoint {
                                    relay_addr: &relay_addr,
                                    tls_fingerprint,
                                    relay_signing_public_key: &relay_signing_public_key,
                                    use_tor,
                                };
                                let now_ms = match crate::room_protocol::unix_time_ms() {
                                    Ok(now) => now,
                                    Err(_e) => return,
                                };
                                let peer = match crate::network::mailbox::peer_id_from_hex(&peer_id_hex) {
                                    Ok(peer) => peer,
                                    Err(_e) => return,
                                };
                                match crate::network::mailbox::drain_direct(
                                    &endpoint, &id, &pid, &peer, &pmk, now_ms,
                                )
                                .await
                                {
                                    Ok((plaintexts, failed)) => {
                                        // 取回的信封与在线会话载荷同格式，走同一条分发路径
                                        for plain in plaintexts {
                                            if let Err(e) = wire::dispatch_decrypted(&tx, &peer_id_hex, &plain) {
                                                _ = tx.send(NetEvent::Error(format!("信箱消息解析失败：{e}")));
                                            }
                                        }
                                        if failed > 0 {
                                            _ = tx.send(NetEvent::Error(format!(
                                                "信箱里有 {failed} 条无法解密（信箱密钥不匹配），已保留在中继"
                                            )));
                                        }
                                    }
                                    Err(e) => {
                                        _ = tx.send(NetEvent::Info(format!("信箱拉取失败：{e}")));
                                    }
                                }
                            });
                        }
                        Some(NetCmd::MailboxSendRoom { room_id, relay_addr, tls_fingerprint, recipients, ciphertext, use_tor }) => {
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("信箱不可用：房间的中继签名公钥未知".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                let endpoint = crate::network::mailbox::Endpoint {
                                    relay_addr: &relay_addr,
                                    tls_fingerprint,
                                    relay_signing_public_key: &relay_signing_public_key,
                                    use_tor,
                                };
                                let now_ms = match crate::room_protocol::unix_time_ms() {
                                    Ok(now) => now,
                                    Err(e) => {
                                        _ = tx.send(NetEvent::Error(format!("房间离线投递失败：本地时钟不可用（{e}）")));
                                        return;
                                    }
                                };
                                match crate::network::mailbox::deliver_room(
                                    &endpoint, &id, &pid, &room_id, &recipients, now_ms, &ciphertext,
                                )
                                .await
                                {
                                    Ok(count) => {
                                        _ = tx.send(NetEvent::Info(format!(
                                            "房间 {} 的离线副本已按标签投递（{count} 个标签，中继上保留 23-24 小时）",
                                            hex::encode(room_id)
                                        )));
                                    }
                                    Err(e) => {
                                        _ = tx.send(NetEvent::Error(format!(
                                            "房间 {} 离线投递失败：{e}",
                                            hex::encode(room_id)
                                        )));
                                    }
                                }
                            });
                        }
                        Some(NetCmd::MailboxPollRoom { room_id, relay_addr, tls_fingerprint, peers, use_tor }) => {
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("信箱不可用：房间的中继签名公钥未知".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                let endpoint = crate::network::mailbox::Endpoint {
                                    relay_addr: &relay_addr,
                                    tls_fingerprint,
                                    relay_signing_public_key: &relay_signing_public_key,
                                    use_tor,
                                };
                                let now_ms = match crate::room_protocol::unix_time_ms() {
                                    Ok(now) => now,
                                    Err(_e) => return,
                                };
                                match crate::network::mailbox::drain_room(
                                    &endpoint, &id, &pid, &room_id, &peers, now_ms,
                                )
                                .await
                                {
                                    Ok((messages, _acked)) => {
                                        // 取回的密文与 relay 广播同格式，走同一条解密/展示路径
                                        for (sender, data) in messages {
                                            _ = tx.send(NetEvent::RoomMessage {
                                                room_id,
                                                from: hex::encode(sender),
                                                data,
                                            });
                                        }
                                    }
                                    Err(e) => {
                                        _ = tx.send(NetEvent::Info(format!(
                                            "房间 {} 的信箱拉取失败：{e}",
                                            hex::encode(room_id)
                                        )));
                                    }
                                }
                            });
                        }
                        Some(NetCmd::RoomFileUpload { relay, tls_fingerprint, room_id, path, file_id, name, size, total_chunks, file_key, wrapped_key, root_hash, use_tor }) => {
                            let endpoint = room_endpoints.read().get(&room_id).cloned().unwrap_or(relay);
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("房间的中继签名公钥未知：请先建房或入房".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                let upload = async {
                                    let ctx = crate::network::relay::RelayCtx { relay_addr: &endpoint, tls_fingerprint, my_id: &pid, room_id: &room_id, relay_signing_public_key: &relay_signing_public_key };
                                    let meta = crate::network::relay::FileUploadMeta { name: &name, size, total_chunks, wrapped_key: &wrapped_key };
                                    crate::network::relay::relay_file_upload_init(&ctx, &file_id, &meta, &id, &root_hash, use_tor).await?;
                                    let mut file = tokio::fs::File::open(&path)
                                        .await
                                        .map_err(|e| format!("open upload file: {e}"))?;
                                    let chunk_size = u64::from(crate::service::file::ROOM_FILE_CHUNK_SIZE);
                                    for chunk_idx in 0..total_chunks {
                                        let offset = u64::from(chunk_idx).saturating_mul(chunk_size);
                                        let remaining = size.saturating_sub(offset);
                                        let plain_len = usize::try_from(remaining.min(chunk_size))
                                            .map_err(|_e| "upload chunk size overflow".to_owned())?;
                                        let mut plain = vec![0u8; plain_len];
                                        file.read_exact(&mut plain)
                                            .await
                                            .map_err(|e| format!("read upload chunk {chunk_idx}: {e}"))?;
                                        let encrypted = crate::crypto::sealed_box::seal(&file_key, &plain);
                                        crate::network::relay::relay_file_upload_data(
                                            &ctx,
                                            &file_id,
                                            chunk_idx,
                                            &encrypted,
                                            &id,
                                            use_tor,
                                        )
                                        .await?;
                                    }
                                    crate::network::relay::relay_file_upload_done(
                                        &endpoint,
                                        tls_fingerprint,
                                        &relay_signing_public_key,
                                        &pid,
                                        &room_id,
                                        &file_id,
                                        &id,
                                        use_tor,
                                    )
                                    .await
                                }
                                .await;
                                match upload {
                                    Ok(()) => {
                                        _ = tx.send(NetEvent::RoomFileUploaded {
                                            room_id,
                                            file_id_hex: hex::encode(file_id),
                                            name,
                                            size,
                                        });
                                    }
                                    Err(e) => {
                                        _ = tx.send(NetEvent::Error(format!("文件上传失败: {e}")));
                                    }
                                }
                            });
                        }
                        Some(NetCmd::RoomFileList { relay, tls_fingerprint, room_id, use_tor }) => {
                            let endpoint = room_endpoints.read().get(&room_id).cloned().unwrap_or(relay);
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("房间的中继签名公钥未知：请先建房或入房".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_file_list(&endpoint, tls_fingerprint, &relay_signing_public_key, &pid, &room_id, &id, use_tor).await {
                                    Ok(files_json) => { _ = tx.send(NetEvent::RoomFileListRx { room_id, files_json }); }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomFileDownload { relay, tls_fingerprint, room_id, file_id, chunk_idx, use_tor }) => {
                            let endpoint = room_endpoints.read().get(&room_id).cloned().unwrap_or(relay);
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("房间的中继签名公钥未知：请先建房或入房".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_file_download(&endpoint, tls_fingerprint, &relay_signing_public_key, &pid, &room_id, &file_id, chunk_idx, &id, use_tor).await {
                                    Ok(data) => {
                                        let is_last = data.is_empty();
                                        _ = tx.send(NetEvent::RoomFileChunkRx { room_id, file_id_hex: hex::encode(file_id), chunk_idx, data, is_last });
                                    }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomConfigUpdate { relay, tls_fingerprint, room_id, config_json, use_tor }) => {
                            let endpoint = room_endpoints.read().get(&room_id).cloned().unwrap_or(relay);
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("房间的中继签名公钥未知：请先建房或入房".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_config_update(&endpoint, tls_fingerprint, &relay_signing_public_key, &pid, &room_id, &config_json, &id, use_tor).await {
                                    Ok(()) => { _ = tx.send(NetEvent::RoomConfigUpdated { room_id }); }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomFileDelete { relay, tls_fingerprint, room_id, file_id, use_tor }) => {
                            let endpoint = room_endpoints.read().get(&room_id).cloned().unwrap_or(relay);
                            let Some(relay_signing_public_key) = room_trust.read().get(&room_id).copied() else {
                                _ = self.event_tx.send(NetEvent::Error("房间的中继签名公钥未知：请先建房或入房".into()));
                                continue;
                            };
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_file_delete(&endpoint, tls_fingerprint, &relay_signing_public_key, &pid, &room_id, &file_id, &id, use_tor).await {
                                    Ok(()) => { _ = tx.send(NetEvent::Info("文件已删除".into())); }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomInviteGen { relay, tls_fingerprint, room_id, room_genesis, endpoints }) => {
                            let endpoint = room_endpoints.read().get(&room_id).cloned().unwrap_or_else(|| relay.clone());
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let identity_pk = *self.identity.verifying_key.as_bytes();
                            // 邀请码最多带 3 条直连地址：多出来的本机地址直接截掉，
                            // 不让它把整张邀请码搞成生成失败。
                            let invite_endpoints: Vec<(String, [u8; 32])> = endpoints
                                .into_iter()
                                .take(crate::room_protocol::MAX_INVITE_DIRECT_ENDPOINTS)
                                .map(|addr| (addr, pid))
                                .collect();
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_generate_room_invite_core(&endpoint, &relay, tls_fingerprint, &pid, &room_id, &id, &room_genesis, Some(identity_pk), invite_endpoints).await {
                                    Ok(core) => { _ = tx.send(NetEvent::RoomInviteGenerated { room_id, core }); }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        None => break,
                    }
                }
                result = async {
                    match listener.as_ref() { Some(l) => l.accept().await, None => std::future::pending().await }
                } => {
                    if let Ok((stream, addr)) = result {
                        let id = Arc::clone(&self.identity);
                        let tx = self.event_tx.clone();
                        let limiter = inbound_limiter.clone();
                        let Ok(permit) = limiter.acquire_owned().await else { continue };
                        let bp = self.prekey_pool.take_bundle(&self.identity).ok();
                        let book = Arc::clone(&address_book);
                        let local = crate::network::local_direct_endpoints(listen_port);
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = inbound::handle_inbound(id, stream, addr, bp, tx.clone(), local, book).await {
                                _ = tx.send(NetEvent::Error(format!("Inbound failed: {e}")));
                            }
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

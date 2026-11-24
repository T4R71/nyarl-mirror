pub mod inbound;
pub mod outbound;
pub mod room_reader;
pub mod session;
pub mod types;
pub mod wire;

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
        let inbound_limiter = Arc::new(tokio::sync::Semaphore::new(50));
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
                                    _ = self.event_tx.send(NetEvent::Listening(actual_port));
                                }
                                Err(e) => { _ = self.event_tx.send(NetEvent::Error(format!("TCP bind failed: {e}"))); }
                            }
                        }
                        Some(NetCmd::Connect { addr: addr_str, use_tor, expected_peer_pk }) => {
                            let id = Arc::clone(&self.identity);
                            let bp = self.prekey_pool.take_bundle(&self.identity).ok();
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                if let Err(e) = outbound::handle_outbound(id, addr_str, expected_peer_pk, bp, tx.clone(), use_tor).await {
                                    _ = tx.send(NetEvent::Error(format!("Connect failed: {e}")));
                                }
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
                                    Ok((stream, history, endpoint, tk)) => {
                                        endpoints.write().insert(room_id, endpoint.clone());
                                        trust
                                            .write()
                                            .insert(room_id, room_genesis.core.relay_signing_public_key);
                                        _ = tx.send(NetEvent::RoomCreated { room_id, room_name });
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
                                    Ok((stream, history, endpoint, creator_peer_id, creator_identity_pk, tk)) => {
                                        endpoints.write().insert(room_id, endpoint.clone());
                                        trust
                                            .write()
                                            .insert(room_id, room_genesis.core.relay_signing_public_key);
                                        _ = tx.send(NetEvent::RoomJoined {
                                            room_id,
                                            creator_peer_id_hex: hex::encode(creator_peer_id),
                                            creator_identity_pk,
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
                        Some(NetCmd::RoomInviteGen { relay, tls_fingerprint, room_id, room_genesis }) => {
                            let endpoint = room_endpoints.read().get(&room_id).cloned().unwrap_or_else(|| relay.clone());
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_generate_room_invite_core(&endpoint, &relay, tls_fingerprint, &pid, &room_id, &id, &room_genesis).await {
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
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = inbound::handle_inbound(id, stream, addr, bp, tx.clone()).await {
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

pub mod types;
pub mod wire;
pub mod inbound;
pub mod outbound;
pub mod session;
pub mod room_reader;

pub use types::*;

use crate::error::PqcError;
use crate::crypto::identity::Identity;
use crate::crypto::prekey::PreKeyPool;
use std::sync::Arc;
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
    ) -> (mpsc::UnboundedSender<NetCmd>, mpsc::UnboundedReceiver<NetEvent>) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let et = event_tx.clone();
        let node = Self {
            identity: Arc::new(identity), prekey_pool,
            event_tx: et, cmd_rx,
        };
        tokio::spawn(async move { _ = node.run().await; });
        (cmd_tx, event_rx)
    }

    async fn run(mut self) -> Result<(), PqcError> {
        let mut listener: Option<TcpListener> = None;
        let inbound_limiter = Arc::new(tokio::sync::Semaphore::new(50));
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
                        Some(NetCmd::Connect { addr: addr_str, use_tor }) => {
                            let id = Arc::clone(&self.identity);
                            let bp = self.prekey_pool.take_bundle(&self.identity).ok();
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                if let Err(e) = outbound::handle_outbound(id, addr_str, bp, tx.clone(), use_tor).await {
                                    _ = tx.send(NetEvent::Error(format!("Connect failed: {e}")));
                                }
                            });
                        }
                        Some(NetCmd::CreateRoom { relay, room_name, room_id, create_token, use_tor }) => {
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let identity_pk = *self.identity.verifying_key.as_bytes();
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_create_room(&relay, &pid, &room_id, &identity_pk, &create_token, use_tor).await {
                                    Ok((stream, pq_key, history)) => {
                                        _ = tx.send(NetEvent::RoomCreated { room_id, room_name, pq_key });
                                        for (sender, ct) in history {
                                            _ = tx.send(NetEvent::RoomMessage {
                                                room_id,
                                                from: hex::encode(sender),
                                                text: hex::encode(&ct),
                                            });
                                        }
                                        room_reader::spawn_room_reader(relay, room_id, pid, identity_pk, tx, stream);
                                    }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::JoinRoom { relay, room_id, invite_token, use_tor }) => {
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let identity_pk = *self.identity.verifying_key.as_bytes();
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_join_room(&relay, &pid, &room_id, &identity_pk, &invite_token, use_tor).await {
                                    Ok((stream, _pq_key, history)) => {
                                        _ = tx.send(NetEvent::RoomJoined { room_id });
                                        for (sender, ct) in history {
                                            _ = tx.send(NetEvent::RoomMessage {
                                                room_id,
                                                from: hex::encode(sender),
                                                text: hex::encode(&ct),
                                            });
                                        }
                                        room_reader::spawn_room_reader(relay, room_id, pid, identity_pk, tx, stream);
                                    }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomMsg { relay, room_id, text, use_tor }) => {
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                if let Err(e) = crate::network::relay::relay_send_room_msg(
                                    &relay, &pid, &room_id, &text, &id, use_tor,
                                ).await {
                                    _ = tx.send(NetEvent::Error(format!("RoomMsg send failed: {e}")));
                                }
                            });
                        }
                        Some(NetCmd::RoomFileUpload { relay, room_id, file_id, name, size, total_chunks, wrapped_key, use_tor }) => {
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                let ctx = crate::network::relay::RelayCtx { relay_addr: &relay, my_id: &pid, room_id: &room_id };
                                let meta = crate::network::relay::FileUploadMeta { name: &name, size, total_chunks, wrapped_key: &wrapped_key };
                                match crate::network::relay::relay_file_upload_init(&ctx, &file_id, &meta, &id, None, use_tor).await {
                                    Ok(()) => { _ = tx.send(NetEvent::Info(format!("文件上传初始化成功: {name}"))); }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomFileChunk { relay, room_id, file_id, chunk_idx, data, use_tor }) => {
                            let _id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_file_upload_data(&relay, &pid, &room_id, &file_id, chunk_idx, &data, use_tor).await {
                                    Ok(()) => {}
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomFileDone { relay, room_id, file_id, use_tor }) => {
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_file_upload_done(&relay, &pid, &room_id, &file_id, &id, use_tor).await {
                                    Ok(()) => { _ = tx.send(NetEvent::Info("文件上传完成".into())); }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomFileList { relay, room_id, use_tor }) => {
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_file_list(&relay, &pid, &room_id, use_tor).await {
                                    Ok(files_json) => { _ = tx.send(NetEvent::RoomFileListRx { room_id, files_json }); }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomFileDownload { relay, room_id, file_id, chunk_idx, use_tor }) => {
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_file_download(&relay, &pid, &room_id, &file_id, chunk_idx, use_tor).await {
                                    Ok(data) => {
                                        let is_last = data.is_empty();
                                        _ = tx.send(NetEvent::RoomFileChunkRx { room_id, file_id_hex: hex::encode(file_id), chunk_idx, data, is_last });
                                    }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomGetKey { relay, room_id, use_tor }) => {
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_get_room_key(&relay, &pid, &room_id, use_tor).await {
                                    Ok((_stream, _new_key)) => { _ = tx.send(NetEvent::Info("获取到房间密钥".to_owned())); }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomConfigUpdate { relay, room_id, config_json, use_tor }) => {
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_config_update(&relay, &pid, &room_id, &config_json, &id, use_tor).await {
                                    Ok(()) => { _ = tx.send(NetEvent::RoomConfigUpdated { room_id }); }
                                    Err(e) => { _ = tx.send(NetEvent::Error(e)); }
                                }
                            });
                        }
                        Some(NetCmd::RoomFileDelete { relay, room_id, file_id, use_tor }) => {
                            let id = Arc::clone(&self.identity);
                            let pid = crate::network::relay::peer_id(&self.identity);
                            let tx = self.event_tx.clone();
                            tokio::spawn(async move {
                                match crate::network::relay::relay_file_delete(&relay, &pid, &room_id, &file_id, &id, use_tor).await {
                                    Ok(()) => { _ = tx.send(NetEvent::Info("文件已删除".into())); }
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
                        let bp = self.prekey_pool.take_bundle(&self.identity).ok();
                        let tx = self.event_tx.clone();
                        let limiter = inbound_limiter.clone();
                        tokio::spawn(async move {
                            let Ok(_permit) = limiter.acquire().await else { return };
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

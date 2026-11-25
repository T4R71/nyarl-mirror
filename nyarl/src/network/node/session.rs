use super::announce::{self, PeerAddressBook};
use super::dedup::SessionDedup;
use super::types::{AsyncStream, NetEvent, PathKind, UserMsg};
use super::wire::{dispatch_session_payload, encode_user_msg, new_sid, ADDRESS_ANNOUNCE};
use crate::crypto::message::{
    deserialize_message, serialize_message, MessageBody, MessageHeader, MessageType,
};
use crate::crypto::ratchet::RatchetState;
use crate::error::PqcError;
use std::sync::Arc;
use tokio::sync::mpsc;

/// 会话建立后要一并落地的东西。
pub(super) struct SessionContext {
    /// 本会话实际走的路径（直连 / 中继），供界面展示
    pub path: PathKind,
    /// 建链后第一条发出的本机地址通告（已签名）
    pub announce: Option<UserMsg>,
    /// 本进程共享的对端地址通告表（每 peer 最多 3 条）
    pub address_book: Arc<parking_lot::Mutex<PeerAddressBook>>,
}

/// Spawn bidirectional read/write tasks for an established session.
pub(super) async fn spawn_bidirectional_from_boxed(
    stream: Box<dyn AsyncStream>,
    ratchet: RatchetState,
    peer_id_hex: String,
    peer_pk: [u8; 32],
    event_tx: mpsc::UnboundedSender<NetEvent>,
    transport_key: crate::network::transport::Channel,
    ctx: SessionContext,
) -> Result<(), PqcError> {
    let SessionContext {
        path,
        announce,
        address_book,
    } = ctx;
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let (user_tx, mut user_rx) = mpsc::unbounded_channel::<UserMsg>();
    let ratchet = Arc::new(tokio::sync::Mutex::new(ratchet));
    let sid = new_sid();
    _ = event_tx.send(NetEvent::SessionReady {
        peer_id_hex: peer_id_hex.clone(),
        session_id: sid,
        peer_pk,
        user_tx: user_tx.clone(),
    });
    // 路径必须显式可见：建链成功即上报，不允许静默（中继路径尤其不能藏）
    _ = event_tx.send(NetEvent::PathChanged {
        peer_id: peer_id_hex.clone(),
        path,
    });
    if let Some(announce) = announce {
        _ = user_tx.send(announce);
    }

    let t_key = Arc::new(transport_key);

    // Read task
    let pid = peer_id_hex.clone();
    let tx = event_tx.clone();
    let r_ratchet = ratchet.clone();
    let r_key = t_key.clone();
    let book = address_book;
    tokio::spawn(async move {
        let mut dedup = SessionDedup::new();
        loop {
            let data = match crate::network::transport::recv(&mut read_half, &r_key).await {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("[Net] 传输层收帧失败，关闭会话: {e}");
                    break;
                }
            };
            if let Ok((_, MessageBody::RatchetMessage { ciphertext })) = deserialize_message(&data)
            {
                let mut r = r_ratchet.lock().await;
                if let Ok(plain) = r.decrypt(&ciphertext) {
                    drop(r);
                    if plain.first() == Some(&ADDRESS_ANNOUNCE) {
                        // 地址通告只在这里接受：发布者身份就是本会话握手的身份公钥
                        let body = plain.get(1..).unwrap_or_default();
                        match crate::room_protocol::unix_time_ms() {
                            Ok(now_ms) => {
                                match announce::accept(&peer_pk, body, now_ms) {
                                    Ok(accepted) => {
                                        let bound = announce::bound_endpoints(&accepted, &peer_pk);
                                        // 接收侧策略：公网地址默认不接受（本地未显式允许时直接丢弃并计数）
                                        let (endpoints, ignored_public) = announce::filter_received(
                                            &bound,
                                            crate::store::config::allow_public_endpoint(),
                                        );
                                        if ignored_public > 0 {
                                            _ = tx.send(NetEvent::Info(format!(
                                                "忽略来自 {pid} 的 {ignored_public} 条公网地址通告（本机未开启 allow_public_endpoint）"
                                            )));
                                        }
                                        if endpoints.is_empty() {
                                            eprintln!("[Net] 对端 {pid} 的地址通告没有可用地址，已忽略");
                                            continue;
                                        }
                                        match book.lock().insert(&pid, endpoints.clone()) {
                                            Ok(kept) => {
                                                _ = tx.send(NetEvent::AddressAnnounceRx {
                                                    from: pid.clone(),
                                                    endpoints,
                                                });
                                                eprintln!("[Net] 对端 {pid} 通告地址，保留 {kept} 条");
                                            }
                                            Err(e) => {
                                                _ = tx.send(NetEvent::Info(format!(
                                                    "丢弃来自 {pid} 的地址通告: {e}"
                                                )));
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        _ = tx.send(NetEvent::Info(format!(
                                            "丢弃来自 {pid} 的地址通告: {e}"
                                        )));
                                    }
                                }
                            }
                            Err(e) => {
                                _ = tx.send(NetEvent::Info(format!(
                                    "丢弃来自 {pid} 的地址通告: 本机时钟不可用（{e}）"
                                )));
                            }
                        }
                        continue;
                    }
                    _ = dispatch_session_payload(&tx, &pid, &plain, &mut dedup);
                }
            }
        }
        _ = tx.send(NetEvent::Disconnected {
            peer_id_hex: pid,
            session_id: sid,
        });
    });

    // Write task
    let w_ratchet = ratchet.clone();
    let w_key = t_key;
    tokio::spawn(async move {
        // 会话内单调序号：接收方按 (sender_peer_id, session_seq) 去重，重复投递不二次展示
        let mut next_seq: u64 = 0;
        while let Some(msg) = user_rx.recv().await {
            let msg = match msg {
                UserMsg::Text(text) => {
                    let session_seq = next_seq;
                    next_seq = next_seq.wrapping_add(1);
                    UserMsg::TaggedText { session_seq, text }
                }
                other => other,
            };
            let payload = encode_user_msg(&msg);
            let mut r = w_ratchet.lock().await;
            let enc = match r.encrypt(&payload) {
                Ok(out) => crate::crypto::ratchet::RatchetState::serialize_output(&out),
                Err(_) => continue,
            };
            drop(r);
            let hdr = MessageHeader {
                version: 1,
                msg_type: MessageType::RatchetMessage,
                session_id: sid,
            };
            let body = MessageBody::RatchetMessage { ciphertext: enc };
            let wire = serialize_message(&hdr, &body);
            let res = crate::network::transport::send(&mut write_half, &w_key, &wire).await;
            if res.is_err() {
                break;
            }
        }
    });
    Ok(())
}

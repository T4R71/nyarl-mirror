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

/// 被拒收的帧必须让用户看见：静默丢弃会让 0x05 KeyPackage 这类拒绝变成
/// 「对方发了但什么都没发生」。
fn reject(
    tx: &mpsc::UnboundedSender<NetEvent>,
    peer: &str,
    what: &str,
    error: &PqcError,
) {
    eprintln!("[Net] 消息被拒收：来自 {peer} 的{what}: {error}");
    _ = tx.send(NetEvent::Error(format!(
        "消息被拒收：来自 {peer} 的{what}（{}）: {error}",
        error.category()
    )));
}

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
                let decrypted = r.decrypt(&ciphertext);
                if let Err(error) = &decrypted {
                    drop(r);
                    reject(&tx, &pid, "帧无法解密", error);
                    continue;
                }
                if let Ok(plain) = decrypted {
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
                    if let Err(error) = dispatch_session_payload(&tx, &pid, &plain, &mut dedup) {
                        reject(&tx, &pid, "载荷未被处理", &error);
                    }
                }
            } else {
                // 信封本身不对也不能静默：它要么是协议不符，要么就是被篡改过。
                match deserialize_message(&data) {
                    Ok(_) => reject(
                        &tx,
                        &pid,
                        "会话帧不是棘轮消息",
                        &PqcError::Format("unexpected session message type".into()),
                    ),
                    Err(error) => reject(&tx, &pid, "帧信封无法解析", &error),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ratchet::RatchetRole;
    use zeroize::Zeroizing;

    const TRANSPORT_KEY: [u8; 32] = [0x5a; 32];

    /// 一对 TX/RX 链配对的棘轮：发起方用于发帧，接受方交给会话。
    fn paired_ratchets() -> (RatchetState, RatchetState) {
        let root = Zeroizing::new([0x11u8; 32]);
        let chain = Zeroizing::new([0x22u8; 32]);
        let session = RatchetState::new_with_role(
            root.clone(),
            chain.clone(),
            Zeroizing::new([0x33u8; 32]),
            [0x55u8; 32],
            [0x66u8; 32],
            RatchetRole::Responder,
        )
        .expect("responder ratchet");
        let peer = RatchetState::new_with_role(
            root,
            chain,
            Zeroizing::new([0x44u8; 32]),
            [0x66u8; 32],
            [0x55u8; 32],
            RatchetRole::Initiator,
        )
        .expect("initiator ratchet");
        (session, peer)
    }

    fn session_context() -> SessionContext {
        SessionContext {
            path: PathKind::Direct,
            announce: None,
            address_book: Arc::new(parking_lot::Mutex::new(PeerAddressBook::default())),
        }
    }

    async fn spawn_session() -> (
        tokio::io::DuplexStream,
        mpsc::UnboundedReceiver<NetEvent>,
        RatchetState,
    ) {
        let (session_io, peer_io) = tokio::io::duplex(256 * 1024);
        let (session_ratchet, peer_ratchet) = paired_ratchets();
        let (tx, rx) = mpsc::unbounded_channel();
        spawn_bidirectional_from_boxed(
            Box::new(session_io),
            session_ratchet,
            "peer-hex".to_owned(),
            [0x77u8; 32],
            tx,
            crate::network::transport::Channel::server(&TRANSPORT_KEY),
            session_context(),
        )
        .await
        .expect("spawn session");
        (peer_io, rx, peer_ratchet)
    }

    async fn send_session_frame(
        peer_io: &mut tokio::io::DuplexStream,
        ciphertext: Vec<u8>,
    ) {
        // 每条连接一个发送通道：序号必须从 0 单调递增，两端才都认可。
        let chan = crate::network::transport::Channel::client(&TRANSPORT_KEY);
        let wire = serialize_message(
            &MessageHeader {
                version: 1,
                msg_type: MessageType::RatchetMessage,
                session_id: [0u8; 32],
            },
            &MessageBody::RatchetMessage { ciphertext },
        );
        crate::network::transport::send(peer_io, &chan, &wire)
            .await
            .expect("send test frame");
    }

    /// 取第一条可见错误事件；中间的事件（SessionReady / PathChanged）跳过。
    async fn next_error(rx: &mut mpsc::UnboundedReceiver<NetEvent>) -> String {
        for _ in 0..8 {
            match tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await {
                Ok(Some(NetEvent::Error(text))) => return text,
                Ok(Some(_)) => continue,
                Ok(None) | Err(_) => break,
            }
        }
        panic!("会话没有把拒收报成可见错误事件");
    }

    #[tokio::test]
    async fn undecryptable_frame_produces_a_visible_error_event() {
        let (mut peer_io, mut rx, _peer_ratchet) = spawn_session().await;
        send_session_frame(&mut peer_io, vec![0x77u8; 96]).await;

        let text = next_error(&mut rx).await;
        assert!(text.contains("消息被拒收"), "{text}");
        assert!(text.contains("peer-hex"), "{text}");
        assert!(text.contains("帧无法解密"), "{text}");
        assert!(text.contains('（'), "缺少原因类别: {text}");
    }

    #[tokio::test]
    async fn legacy_key_package_rejection_reaches_the_user() {
        let (mut peer_io, mut rx, mut peer_ratchet) = spawn_session().await;
        let output = peer_ratchet.encrypt(&[0x05]).expect("encrypt 0x05 probe");
        send_session_frame(&mut peer_io, RatchetState::serialize_output(&output)).await;

        let text = next_error(&mut rx).await;
        assert!(text.contains("消息被拒收"), "{text}");
        assert!(
            text.contains("KeyPackage"),
            "0x05 拒收必须对用户可见且说清原因: {text}"
        );
    }
}

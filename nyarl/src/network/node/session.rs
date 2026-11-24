use super::types::{AsyncStream, NetEvent, UserMsg};
use super::wire::{dispatch_decrypted, encode_user_msg, new_sid};
use crate::crypto::message::{
    deserialize_message, serialize_message, MessageBody, MessageHeader, MessageType,
};
use crate::crypto::ratchet::RatchetState;
use crate::error::PqcError;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Spawn bidirectional read/write tasks for an established session.
pub(super) async fn spawn_bidirectional_from_boxed(
    stream: Box<dyn AsyncStream>,
    ratchet: RatchetState,
    peer_id_hex: String,
    peer_pk: [u8; 32],
    event_tx: mpsc::UnboundedSender<NetEvent>,
    transport_key: crate::network::transport::Channel,
) -> Result<(), PqcError> {
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let (user_tx, mut user_rx) = mpsc::unbounded_channel::<UserMsg>();
    let ratchet = Arc::new(tokio::sync::Mutex::new(ratchet));
    let sid = new_sid();
    _ = event_tx.send(NetEvent::SessionReady {
        peer_id_hex: peer_id_hex.clone(),
        session_id: sid,
        peer_pk,
        user_tx,
    });

    let t_key = Arc::new(transport_key);

    // Read task
    let pid = peer_id_hex.clone();
    let tx = event_tx.clone();
    let r_ratchet = ratchet.clone();
    let r_key = t_key.clone();
    tokio::spawn(async move {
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
                    _ = dispatch_decrypted(&tx, &pid, &plain);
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
        while let Some(msg) = user_rx.recv().await {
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

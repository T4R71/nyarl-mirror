use crate::error::PqcError;
use crate::crypto::ratchet::RatchetState;
use crate::crypto::message::{serialize_message, deserialize_message, MessageHeader, MessageBody, MessageType};
use super::types::{UserMsg, NetEvent, AsyncStream};
use super::wire::{encode_user_msg, dispatch_decrypted, new_sid};
use tokio::sync::mpsc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use std::sync::Arc;

/// Spawn bidirectional read/write tasks for an established session.
pub(super) async fn spawn_bidirectional_from_boxed(
    stream: Box<dyn AsyncStream>, ratchet: RatchetState,
    peer_id_hex: String,
    peer_pk: [u8; 32],
    event_tx: mpsc::UnboundedSender<NetEvent>,
    transport_key: Option<[u8; 32]>,
) -> Result<(), PqcError> {
    let stream = Arc::new(tokio::sync::Mutex::new(stream));
    let (user_tx, mut user_rx) = mpsc::unbounded_channel::<UserMsg>();
    let ratchet = Arc::new(tokio::sync::Mutex::new(ratchet));
    let sid = new_sid();
    _ = event_tx.send(NetEvent::SessionReady {
        peer_id_hex: peer_id_hex.clone(), session_id: sid, peer_pk, user_tx,
    });

    let t_key = transport_key;

    // Read task
    let pid = peer_id_hex.clone();
    let tx = event_tx.clone();
    let r_ratchet = ratchet.clone();
    let r_stream = stream.clone();
    let r_key = t_key;
    tokio::spawn(async move {
        loop {
            let data = {
                {
                    let stream_ref = &r_stream;
                    let mut s = stream_ref.lock().await;
                    if let Some(ref k) = r_key {
                        match crate::network::transport::recv(&mut *s, k).await {
                            Ok(d) => d,
                            Err(_) => break,
                        }
                    } else {
                        let mut lb = [0u8; 4];
                        if s.read_exact(&mut lb).await.is_err() { break; }
                        let len = usize::try_from(u32::from_le_bytes(lb)).unwrap_or(0);
                        if len > 10_000_000 { break; }
                        let mut data = vec![0u8; len];
                        if s.read_exact(&mut data).await.is_err() { break; }
                        data
                    }
                }
            };
            if let Ok((_, MessageBody::RatchetMessage { ciphertext })) = deserialize_message(&data) {
                let mut r = r_ratchet.lock().await;
                if let Ok(plain) = r.decrypt(&ciphertext) {
                    drop(r);
                    _ = dispatch_decrypted(&tx, &pid, &plain);
                }
            }
        }
        _ = tx.send(NetEvent::Disconnected(pid));
    });

    // Write task
    let w_ratchet = ratchet.clone();
    let w_stream = stream.clone();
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
            let hdr = MessageHeader { version: 1, msg_type: MessageType::RatchetMessage, session_id: sid };
            let body = MessageBody::RatchetMessage { ciphertext: enc };
            let wire = serialize_message(&hdr, &body);
            let res = {
                {
                    let stream_ref = &w_stream;
                    let mut s = stream_ref.lock().await;
                    if let Some(ref k) = w_key {
                        crate::network::transport::send(&mut *s, k, &wire).await
                    } else {
                        let len = u32::try_from(wire.len()).unwrap_or(u32::MAX);
                        if s.write_all(&len.to_le_bytes()).await.is_err() { break; }
                        if s.write_all(&wire).await.is_err() { break; }
                        Ok(())
                    }
                }
            };
            if res.is_err() { break; }
        }
    });
    Ok(())
}

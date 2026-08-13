use super::types::{AsyncStream, NetEvent};
use crate::crypto::identity::Identity;
use blake2::Digest as _;
use std::sync::Arc;
use tokio::sync::mpsc;

enum RoomStreamFrame {
    Message {
        sender: [u8; 32],
        data: Vec<u8>,
    },
    MemberJoined {
        peer_id: [u8; 32],
        identity_pk: [u8; 32],
    },
}

/// Background reader with auto-reconnect for room streams.
/// On disconnect: exponential backoff → `relay_join_room` → deduplicate history → resume.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_room_reader(
    relay_addr: String,
    tls_fingerprint: [u8; 32],
    room_id: [u8; 32],
    genesis_hash: [u8; 32],
    my_id: [u8; 32],
    identity_pk: [u8; 32],
    identity: Arc<Identity>,
    tx: mpsc::UnboundedSender<NetEvent>,
    initial_stream: Box<dyn AsyncStream>,
    use_tor: bool,
) {
    tokio::spawn(async move {
        let mut stream = initial_stream;
        let mut backoff_ms: u64 = 1000;
        let max_backoff_ms: u64 = 30000;
        let max_retries: u32 = 5;
        let mut retries: u32 = 0;
        let mut seen: Vec<[u8; 8]> = Vec::with_capacity(200); // dedup ring buffer

        loop {
            if let Ok(data) = read_room_frame(&mut stream).await {
                match parse_room_stream_frame(&data) {
                    Ok(RoomStreamFrame::Message { sender, data }) => {
                        let h = msg_hash(&data);
                        if seen.len() >= 200 {
                            seen.remove(0);
                        }
                        seen.push(h);

                        _ = tx.send(NetEvent::RoomMessage {
                            room_id,
                            from: hex::encode(sender),
                            data,
                        });
                    }
                    Ok(RoomStreamFrame::MemberJoined {
                        peer_id,
                        identity_pk,
                    }) => {
                        _ = tx.send(NetEvent::RoomMemberJoined {
                            room_id,
                            peer_id_hex: hex::encode(peer_id),
                            identity_pk,
                        });
                    }
                    Err(e) => {
                        _ = tx.send(NetEvent::Error(format!(
                            "Room {} rejected an invalid relay frame: {}",
                            hex::encode(room_id),
                            e
                        )));
                    }
                }
            } else {
                if retries >= max_retries {
                    _ = tx.send(NetEvent::Error(format!(
                        "Room {} disconnected after {} retries",
                        hex::encode(room_id),
                        max_retries
                    )));
                    return;
                }

                retries = retries.saturating_add(1);
                _ = tx.send(NetEvent::Info(format!(
                    "Room {} reconnecting ({}/{})...",
                    hex::encode(room_id),
                    retries,
                    max_retries
                )));

                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms.saturating_mul(2)).min(max_backoff_ms);

                match crate::network::relay::relay_rejoin_room(
                    &relay_addr,
                    tls_fingerprint,
                    &my_id,
                    &room_id,
                    &identity_pk,
                    &genesis_hash,
                    &identity,
                    use_tor,
                )
                .await
                {
                    Ok((new_stream, history, _creator_peer_id, _creator_identity_pk)) => {
                        stream = new_stream;
                        backoff_ms = 1000;
                        retries = 0;

                        let mut new_count: u32 = 0;
                        for (sender, ct) in history {
                            let h = msg_hash(&ct);
                            if !seen.contains(&h) {
                                if seen.len() >= 200 {
                                    seen.remove(0);
                                }
                                seen.push(h);
                                _ = tx.send(NetEvent::RoomMessage {
                                    room_id,
                                    from: hex::encode(sender),
                                    data: ct,
                                });
                                new_count = new_count.saturating_add(1);
                            }
                        }

                        _ = tx.send(NetEvent::Info(format!(
                            "Room {} reconnected, {} new messages",
                            hex::encode(room_id),
                            new_count
                        )));
                    }
                    Err(e) => {
                        _ = tx.send(NetEvent::Error(format!(
                            "Room {} reconnect failed: {}",
                            hex::encode(room_id),
                            e
                        )));
                    }
                }
            }
        }
    });
}

fn parse_room_stream_frame(data: &[u8]) -> Result<RoomStreamFrame, &'static str> {
    use crate::network::relay::protocol::{
        ROOM_STREAM_MAGIC, ROOM_STREAM_MEMBER_JOINED, ROOM_STREAM_MESSAGE,
    };

    let header_len = ROOM_STREAM_MAGIC
        .len()
        .checked_add(1)
        .ok_or("frame overflow")?;
    if data.len() < header_len || data.get(..ROOM_STREAM_MAGIC.len()) != Some(ROOM_STREAM_MAGIC) {
        return Err("invalid stream envelope");
    }
    let kind = *data
        .get(ROOM_STREAM_MAGIC.len())
        .ok_or("missing frame type")?;
    let payload = data.get(header_len..).ok_or("missing frame payload")?;
    match kind {
        ROOM_STREAM_MESSAGE => {
            if payload.len() < 32 {
                return Err("message frame too short");
            }
            let sender = payload
                .get(..32)
                .ok_or("message sender missing")?
                .try_into()
                .map_err(|_e| "message sender invalid")?;
            let message = payload.get(32..).ok_or("message payload missing")?.to_vec();
            if message.is_empty() || message.len() > 1_000_000 {
                return Err("message payload size invalid");
            }
            Ok(RoomStreamFrame::Message {
                sender,
                data: message,
            })
        }
        ROOM_STREAM_MEMBER_JOINED => {
            if payload.len() != 64 {
                return Err("member receipt size invalid");
            }
            let peer_id = payload
                .get(..32)
                .ok_or("member peer id missing")?
                .try_into()
                .map_err(|_e| "member peer id invalid")?;
            let identity_pk = payload
                .get(32..64)
                .ok_or("member identity missing")?
                .try_into()
                .map_err(|_e| "member identity invalid")?;
            Ok(RoomStreamFrame::MemberJoined {
                peer_id,
                identity_pk,
            })
        }
        _ => Err("unsupported stream frame type"),
    }
}

/// Hash MLS ciphertext for dedup tracking: first 8 bytes of `BLAKE2s256`
fn msg_hash(data: &[u8]) -> [u8; 8] {
    let digest = blake2::Blake2s256::digest(data);
    let mut h = [0u8; 8];
    h.copy_from_slice(digest.get(..8).expect("digest always >= 8"));
    h
}

/// Read one frame from `serve_room_member` relay: [len:4][data]
async fn read_room_frame(stream: &mut dyn AsyncStream) -> Result<Vec<u8>, std::io::Error> {
    use tokio::io::AsyncReadExt as _;
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = usize::try_from(u32::from_le_bytes(len_buf)).unwrap_or(0);
    if len > 10_000_000 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut data = vec![0u8; len];
    stream.read_exact(&mut data).await?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::relay::protocol::{
        room_stream_frame, ROOM_STREAM_MEMBER_JOINED, ROOM_STREAM_MESSAGE,
    };

    #[test]
    fn relay_message_envelope_preserves_sender_and_opaque_ciphertext() {
        let sender = [0x11; 32];
        let ciphertext = room_stream_frame(ROOM_STREAM_MEMBER_JOINED, &[&[0xAA; 64]]);
        let frame = room_stream_frame(ROOM_STREAM_MESSAGE, &[&sender, &ciphertext]);
        match parse_room_stream_frame(&frame).expect("message frame") {
            RoomStreamFrame::Message {
                sender: actual_sender,
                data,
            } => {
                assert_eq!(actual_sender, sender);
                assert_eq!(data, ciphertext);
            }
            RoomStreamFrame::MemberJoined { .. } => panic!("ciphertext misclassified as control"),
        }
    }

    #[test]
    fn relay_member_receipt_requires_exact_authenticated_envelope() {
        let peer_id = [0x22; 32];
        let identity_pk = [0x33; 32];
        let frame = room_stream_frame(ROOM_STREAM_MEMBER_JOINED, &[&peer_id, &identity_pk]);
        match parse_room_stream_frame(&frame).expect("member receipt") {
            RoomStreamFrame::MemberJoined {
                peer_id: actual_peer,
                identity_pk: actual_identity,
            } => {
                assert_eq!(actual_peer, peer_id);
                assert_eq!(actual_identity, identity_pk);
            }
            RoomStreamFrame::Message { .. } => panic!("receipt parsed as message"),
        }

        assert!(parse_room_stream_frame(&frame[1..]).is_err());
        let mut trailing = frame;
        trailing.push(0);
        assert!(parse_room_stream_frame(&trailing).is_err());
    }
}

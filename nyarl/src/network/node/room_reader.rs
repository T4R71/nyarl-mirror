use super::types::{AsyncStream, NetEvent};
use crate::crypto::identity::Identity;
use blake2::Digest as _;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Background reader with auto-reconnect for room streams.
/// On disconnect: exponential backoff → `relay_join_room` → deduplicate history → resume.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_room_reader(
    relay_addr: String,
    tls_fingerprint: [u8; 32],
    room_id: [u8; 32],
    my_id: [u8; 32],
    identity_pk: [u8; 32],
    identity: Arc<Identity>,
    tx: mpsc::UnboundedSender<NetEvent>,
    initial_stream: Box<dyn AsyncStream>,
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
                let h = msg_hash(&data);
                if seen.len() >= 200 {
                    seen.remove(0);
                }
                seen.push(h);

                _ = tx.send(NetEvent::RoomMessage {
                    room_id,
                    from: String::new(),
                    text: hex::encode(&data),
                });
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

                match crate::network::relay::relay_join_room(
                    &relay_addr,
                    tls_fingerprint,
                    &my_id,
                    &room_id,
                    &identity_pk,
                    &[0u8; 16],
                    &identity,
                    false,
                )
                .await
                {
                    Ok((new_stream, history)) => {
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
                                    text: hex::encode(&ct),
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

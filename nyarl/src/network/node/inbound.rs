use super::announce::{self, PeerAddressBook};
use super::session::{spawn_bidirectional_from_boxed, SessionContext};
use super::types::{NetEvent, PathKind};
use super::wire::ser_bundle;
use crate::crypto::identity::Identity;
use crate::crypto::kdf::derive_transport_key;
use crate::crypto::prekey::{PreKey, PreKeyBundle};
use crate::crypto::ratchet::RatchetState;
use crate::error::PqcError;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// Handle an incoming TCP connection: perform handshake and spawn session.
pub(super) async fn handle_inbound(
    identity: Arc<Identity>,
    mut stream: TcpStream,
    addr: SocketAddr,
    bundle_and_key: Option<(PreKeyBundle, PreKey)>,
    event_tx: mpsc::UnboundedSender<NetEvent>,
    local_endpoints: Vec<String>,
    address_book: Arc<parking_lot::Mutex<PeerAddressBook>>,
) -> Result<(), PqcError> {
    let (bundle, prekey) = bundle_and_key.ok_or_else(|| PqcError::Crypto("No prekey".into()))?;
    let addr = addr.to_string();
    _ = event_tx.send(NetEvent::Connected { addr: addr.clone() });

    let eph_sk = crate::crypto::random_x25519_scalar();
    let ephemeral_pk = crate::crypto::x25519_pk_from_sk(&eph_sk);
    let mut peer_eph_pk = [0u8; 32];
    stream.read_exact(&mut peer_eph_pk).await?;
    stream.write_all(&ephemeral_pk).await?;
    let shared = x25519_dalek::x25519(*eph_sk, peer_eph_pk);
    drop(eph_sk);
    if shared.iter().all(|byte| *byte == 0) {
        return Err(PqcError::Crypto(
            "X25519 低阶点：对端临时公钥会得到全零共享密钥".into(),
        ));
    }
    let transport_key =
        crate::network::transport::Channel::server(&derive_transport_key(&shared));

    crate::network::transport::send(
        &mut stream,
        &transport_key,
        identity.verifying_key.as_bytes(),
    )
    .await?;
    let pk_enc = crate::network::transport::recv(&mut stream, &transport_key).await?;
    let pk_bytes: [u8; 32] = pk_enc
        .as_slice()
        .try_into()
        .map_err(|_e| PqcError::Crypto("pk len".into()))?;
    let peer_pk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_e| PqcError::Crypto("Invalid peer PK".into()))?;
    let hash = dryoc::generichash::GenericHash::hash_with_defaults_to_vec::<
        _,
        dryoc::generichash::Key,
    >(&pk_bytes, None)
    .map_err(|_e| PqcError::Crypto("Hash failed".into()))?;
    let mut pid = [0u8; 32];
    pid.copy_from_slice(hash.get(..32).unwrap());
    let peer_id_hex = hex::encode(pid);
    _ = event_tx.send(NetEvent::PeerIdentified {
        addr,
        peer_id_hex: peer_id_hex.clone(),
    });
    let bd = ser_bundle(&bundle);
    crate::network::transport::send(&mut stream, &transport_key, &bd).await?;
    let hm = crate::network::transport::recv(&mut stream, &transport_key).await?;
    let result = crate::crypto::handshake::complete_handshake(&hm, &identity, &prekey, &peer_pk)?;
    // 信箱 PMK：必须在 root_key 被移进棘轮之前派生；两端用同一对 peer id。
    let mailbox_pmk = crate::network::mailbox::derive_pmk(
        &result.root_key,
        &crate::network::relay::peer_id(&identity),
        &pid,
    )
    .ok();
    if let Some(pmk) = mailbox_pmk {
        _ = event_tx.send(NetEvent::PeerMailboxPmk {
            peer_id_hex: peer_id_hex.clone(),
            pmk,
        });
    }
    let mut ratchet = RatchetState::new_with_role(
        result.root_key,
        result.chain_key,
        result.our_ratchet_sk,
        result.our_ratchet_pk,
        result.peer_ratchet_pk,
        result.role,
    )?;
    ratchet.initialize_pq(&result.our_pq_dk, &result.peer_pq_pk)?;
    let announce = crate::room_protocol::unix_time_ms()
        .ok()
        .and_then(|now_ms| announce::local_announce(&identity, &local_endpoints, now_ms));
    spawn_bidirectional_from_boxed(
        Box::new(stream),
        ratchet,
        peer_id_hex,
        pk_bytes,
        event_tx,
        transport_key,
        SessionContext {
            path: PathKind::Direct,
            announce,
            address_book,
        },
    )
    .await
}

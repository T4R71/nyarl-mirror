use crate::error::PqcError;
use crate::crypto::identity::Identity;
use crate::crypto::prekey::{PreKeyBundle, PreKey};
use crate::crypto::kdf::derive_transport_key;
use crate::crypto::ratchet::RatchetState;
use super::types::{NetEvent, AsyncStream};
use super::wire::{de_bundle};
use super::session::spawn_bidirectional_from_boxed;
use tokio::sync::mpsc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use std::net::SocketAddr;
use std::sync::Arc;

/// Handle an outbound connection: parse address, connect via Tor or TCP, then run stream handshake.
pub(super) async fn handle_outbound(
    identity: Arc<Identity>, addr_str: String,
    _bp: Option<(PreKeyBundle, PreKey)>, event_tx: mpsc::UnboundedSender<NetEvent>,
    use_tor: bool,
) -> Result<(), PqcError> {
    let addr: SocketAddr = addr_str.parse().map_err(|_e| PqcError::Network("Invalid addr".into()))?;
    let (host, port_str) = crate::network::tor::parse_host_port(&addr_str)
        .map_err(PqcError::Network)?;
    let stream = crate::network::tor::connect_with_tor(host, port_str, use_tor).await
        .map_err(PqcError::Network)?;
    handle_outbound_stream(identity, addr, stream, event_tx).await
}

async fn handle_outbound_stream(
    identity: Arc<Identity>,
    addr: SocketAddr,
    mut stream: Box<dyn AsyncStream>,
    event_tx: mpsc::UnboundedSender<NetEvent>,
) -> Result<(), PqcError> {
    _ = event_tx.send(NetEvent::Connected { addr });

    let eph_sk = crate::crypto::random_x25519_scalar();
    let ephemeral_pk = crate::crypto::x25519_pk_from_sk(&eph_sk);
    stream.write_all(&ephemeral_pk).await?;
    let mut peer_eph_pk = [0u8; 32];
    stream.read_exact(&mut peer_eph_pk).await?;
    let shared = x25519_dalek::x25519(*eph_sk, peer_eph_pk);
    drop(eph_sk);
    let transport_key = derive_transport_key(&shared);

    let pk_enc = crate::network::transport::recv(&mut stream, &transport_key).await?;
    let pk: [u8; 32] = pk_enc.as_slice().try_into().map_err(|_e| PqcError::Crypto("pk len".into()))?;
    let peer_pk = ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .map_err(|_e| PqcError::Crypto("Invalid peer PK".into()))?;
    crate::network::transport::send(&mut stream, &transport_key, identity.verifying_key.as_bytes()).await?;
    let hash = dryoc::generichash::GenericHash::hash_with_defaults_to_vec::<_, dryoc::generichash::Key>(
        &pk, None).map_err(|_e| PqcError::Crypto("Hash failed".into()))?;
    let mut pid = [0u8; 32]; pid.copy_from_slice(hash.get(..32).unwrap());
    let peer_id_hex = hex::encode(pid);
    _ = event_tx.send(NetEvent::PeerIdentified { addr, peer_id_hex: peer_id_hex.clone() });
    let bd_enc = crate::network::transport::recv(&mut stream, &transport_key).await?;
    let bundle = de_bundle(&bd_enc)?;
    let result = crate::crypto::handshake::initiate_handshake(&identity, &peer_pk, &bundle)?;
    crate::network::transport::send(&mut stream, &transport_key, &result.initial_message).await?;
    let ratchet = RatchetState::new(result.root_key, result.chain_key,
        result.our_ratchet_sk, result.our_ratchet_pk, result.peer_ratchet_pk)?;
    spawn_bidirectional_from_boxed(stream, ratchet, peer_id_hex, pk, event_tx, Some(transport_key)).await
}

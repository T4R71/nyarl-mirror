use super::announce::{self, PeerAddressBook};
use super::session::{spawn_bidirectional_from_boxed, SessionContext};
use super::types::{AsyncStream, NetEvent, PathKind};
use super::wire::de_bundle;
use crate::crypto::identity::Identity;
use crate::crypto::kdf::derive_transport_key;
use crate::crypto::prekey::{PreKey, PreKeyBundle};
use crate::crypto::ratchet::RatchetState;
use crate::error::PqcError;
use std::sync::Arc;
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

/// Handle an outbound connection: parse address, connect via Tor or TCP, then run stream handshake.
///
/// `expected_peer_pk` 来自邀请码里的 creator_pk：一旦给了，对端展示的身份公钥
/// 必须逐字节相等，否则立即断开。没有这一步时，链路上的任何人只要转发连接，
/// 就能把自己插入双方会话并读发明文。
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_outbound(
    identity: Arc<Identity>,
    addr_str: String,
    expected_peer_pk: Option<[u8; 32]>,
    expected_peer_id: Option<[u8; 32]>,
    _bp: Option<(PreKeyBundle, PreKey)>,
    event_tx: mpsc::UnboundedSender<NetEvent>,
    use_tor: bool,
    local_endpoints: Vec<String>,
    address_book: Arc<parking_lot::Mutex<PeerAddressBook>>,
) -> Result<(), PqcError> {
    let (host, port) =
        crate::network::tor::parse_host_port(&addr_str).map_err(PqcError::Network)?;
    let stream = crate::network::tor::connect_with_tor(host, port, use_tor)
        .await
        .map_err(PqcError::Network)?;
    handle_outbound_stream(
        identity,
        addr_str,
        expected_peer_pk,
        expected_peer_id,
        stream,
        event_tx,
        local_endpoints,
        address_book,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_outbound_stream(
    identity: Arc<Identity>,
    addr: String,
    expected_peer_pk: Option<[u8; 32]>,
    expected_peer_id: Option<[u8; 32]>,
    mut stream: Box<dyn AsyncStream>,
    event_tx: mpsc::UnboundedSender<NetEvent>,
    local_endpoints: Vec<String>,
    address_book: Arc<parking_lot::Mutex<PeerAddressBook>>,
) -> Result<(), PqcError> {
    _ = event_tx.send(NetEvent::Connected { addr: addr.clone() });

    let eph_sk = crate::crypto::random_x25519_scalar();
    let ephemeral_pk = crate::crypto::x25519_pk_from_sk(&eph_sk);
    stream.write_all(&ephemeral_pk).await?;
    let mut peer_eph_pk = [0u8; 32];
    stream.read_exact(&mut peer_eph_pk).await?;
    let shared = x25519_dalek::x25519(*eph_sk, peer_eph_pk);
    drop(eph_sk);
    if shared.iter().all(|byte| *byte == 0) {
        return Err(PqcError::Crypto(
            "X25519 低阶点：对端临时公钥会得到全零共享密钥".into(),
        ));
    }
    let transport_key =
        crate::network::transport::Channel::client(&derive_transport_key(&shared));

    let pk_enc = crate::network::transport::recv(&mut stream, &transport_key).await?;
    let pk: [u8; 32] = pk_enc
        .as_slice()
        .try_into()
        .map_err(|_e| PqcError::Crypto("pk len".into()))?;
    if let Some(expected) = expected_peer_pk {
        if !bool::from(expected.as_slice().ct_eq(pk.as_slice())) {
            return Err(PqcError::Crypto(
                "对端身份公钥与邀请码不一致，已断开连接（可能被中间人替换）".into(),
            ));
        }
    }
    let peer_pk = ed25519_dalek::VerifyingKey::from_bytes(&pk)
        .map_err(|_e| PqcError::Crypto("Invalid peer PK".into()))?;
    crate::network::transport::send(
        &mut stream,
        &transport_key,
        identity.verifying_key.as_bytes(),
    )
    .await?;
    let hash = dryoc::generichash::GenericHash::hash_with_defaults_to_vec::<
        _,
        dryoc::generichash::Key,
    >(&pk, None)
    .map_err(|_e| PqcError::Crypto("Hash failed".into()))?;
    let mut pid = [0u8; 32];
    pid.copy_from_slice(hash.get(..32).unwrap());
    let peer_id_hex = hex::encode(pid);
    _ = event_tx.send(NetEvent::PeerIdentified {
        addr: addr.clone(),
        peer_id_hex: peer_id_hex.clone(),
    });
    if let Some(expected) = expected_peer_id {
        if !bool::from(expected.ct_eq(&pid)) {
            return Err(PqcError::Crypto(
                "对端 peer_id 与邀请码声明的地址归属不一致，已断开连接".into(),
            ));
        }
    }
    let bd_enc = crate::network::transport::recv(&mut stream, &transport_key).await?;
    let bundle = de_bundle(&bd_enc)?;
    let result = crate::crypto::handshake::initiate_handshake(&identity, &peer_pk, &bundle)?;
    crate::network::transport::send(&mut stream, &transport_key, &result.initial_message).await?;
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
        stream,
        ratchet,
        peer_id_hex,
        pk,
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

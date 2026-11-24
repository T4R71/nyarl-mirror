use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use crate::network::tls::Fingerprint;
use crate::room_protocol::{
    DevelopmentRoomCreateCapability, DevelopmentRoomInviteCore, SignedDevelopmentRoomGenesis,
};

#[derive(Debug, Clone)]
pub enum UserMsg {
    Text(String),
    /// File transfer v2: `chunk_size` byte chunks, Merkle tree per-chunk verification
    FileStart {
        name: String,
        total_chunks: u32,
        chunk_size: u32,
        merkle_root: [u8; 32],
    },
    FileChunk {
        data: Vec<u8>,
        chunk_idx: u32,
        leaf_hash: [u8; 32],
        proof: Vec<[u8; 32]>,
    },
    FileEnd {
        merkle_root: [u8; 32],
    },
    /// Resume request: sender already has these chunks, skip them
    FileResume {
        merkle_root: [u8; 32],
        received_chunks: Vec<u32>,
    },
    /// MLS `KeyPackage` exchange for a specific room, bound to a one-time join secret.
    KeyPackage {
        room_id: [u8; 32],
        /// 邀请码里的一次性加入凭据；中继看不到它，创建者据此授权 Welcome
        join_secret: [u8; 32],
        data: Vec<u8>,
    },
    /// MLS Welcome, ratchet tree, and room-layer key returned by a room member.
    MlsWelcome {
        room_id: [u8; 32],
        welcome: Vec<u8>,
        ratchet_tree: Vec<u8>,
        /// `PqRoomKeyHandoff::encode()` 的结果：密钥 + 内层棘轮状态
        pq_room_key_handoff: Vec<u8>,
    },
    /// 房间密钥轮换：成员移除/退群后由创建者经 1v1 会话分发新密钥
    RoomKeyUpdate {
        room_id: [u8; 32],
        generation: u32,
        key: [u8; 32],
    },
}

#[derive(Default)]
struct SessionRouterState {
    sessions: HashMap<(String, [u8; 32]), mpsc::UnboundedSender<UserMsg>>,
    default: Option<(String, [u8; 32])>,
}

/// Routes 1v1 messages to the newest session while retaining older peer sessions.
#[derive(Clone, Default)]
pub struct SessionRouter {
    inner: Arc<Mutex<SessionRouterState>>,
}

impl SessionRouter {
    pub fn insert(
        &self,
        peer_id_hex: String,
        session_id: [u8; 32],
        tx: mpsc::UnboundedSender<UserMsg>,
    ) {
        let mut state = self.inner.lock();
        let key = (peer_id_hex, session_id);
        state.sessions.insert(key.clone(), tx);
        state.default = Some(key);
    }

    pub fn remove(&self, peer_id_hex: &str, session_id: &[u8; 32]) -> bool {
        let mut state = self.inner.lock();
        let key = (peer_id_hex.to_owned(), *session_id);
        state.sessions.remove(&key);
        if state.default.as_ref() == Some(&key) {
            state.default = state.sessions.keys().next().cloned();
        }
        !state.sessions.is_empty()
    }

    pub fn send(&self, msg: UserMsg) -> Result<(), UserMsg> {
        let tx = {
            let state = self.inner.lock();
            state
                .default
                .as_ref()
                .and_then(|key| state.sessions.get(key))
                .cloned()
        };
        let Some(tx) = tx else { return Err(msg) };
        tx.send(msg).map_err(|e| e.0)
    }

    pub fn send_to_peer(&self, peer_id_hex: &str, msg: UserMsg) -> Result<(), UserMsg> {
        let tx = {
            let state = self.inner.lock();
            let preferred = state
                .default
                .as_ref()
                .filter(|(peer, _)| peer == peer_id_hex)
                .and_then(|key| state.sessions.get(key));
            preferred
                .or_else(|| {
                    state
                        .sessions
                        .iter()
                        .find(|((peer, _), _)| peer == peer_id_hex)
                        .map(|(_, tx)| tx)
                })
                .cloned()
        };
        let Some(tx) = tx else { return Err(msg) };
        tx.send(msg).map_err(|e| e.0)
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().sessions.is_empty()
    }
}

#[derive(Debug)]
pub enum NetEvent {
    Listening(u16),
    Connected {
        addr: String,
    },
    PeerIdentified {
        addr: String,
        peer_id_hex: String,
    },
    SessionReady {
        peer_id_hex: String,
        session_id: [u8; 32],
        peer_pk: [u8; 32],
        user_tx: mpsc::UnboundedSender<UserMsg>,
    },
    Message {
        from: String,
        text: String,
    },
    FileStartRx {
        from: String,
        name: String,
        total_chunks: u32,
        chunk_size: u32,
        merkle_root: [u8; 32],
    },
    FileChunkRx {
        from: String,
        data: Vec<u8>,
        chunk_idx: u32,
        leaf_hash: [u8; 32],
        proof: Vec<[u8; 32]>,
    },
    FileEndRx {
        from: String,
        merkle_root: [u8; 32],
    },
    FileResumeRx {
        from: String,
        merkle_root: [u8; 32],
        received_chunks: Vec<u32>,
    },
    /// MLS `KeyPackage` received from peer
    KeyPackageRx {
        from: String,
        room_id: [u8; 32],
        join_secret: [u8; 32],
        data: Vec<u8>,
    },
    MlsWelcomeRx {
        from: String,
        room_id: [u8; 32],
        welcome: Vec<u8>,
        ratchet_tree: Vec<u8>,
        /// `PqRoomKeyHandoff::encode()` 的结果：密钥 + 内层棘轮状态
        pq_room_key_handoff: Vec<u8>,
    },
    /// 收到房间密钥更新（只在 1v1 PQ 会话里到达，`from` 是已认证对端）
    RoomKeyUpdateRx {
        from: String,
        room_id: [u8; 32],
        generation: u32,
        key: [u8; 32],
    },
    Info(String),
    Error(String),
    Disconnected {
        peer_id_hex: String,
        session_id: [u8; 32],
    },
    RoomCreated {
        room_id: [u8; 32],
        room_name: String,
    },
    RoomJoined {
        room_id: [u8; 32],
        creator_peer_id_hex: String,
        creator_identity_pk: [u8; 32],
    },
    RoomMemberJoined {
        room_id: [u8; 32],
        peer_id_hex: String,
        identity_pk: [u8; 32],
    },
    RoomMessage {
        room_id: [u8; 32],
        from: String,
        data: Vec<u8>,
    },
    /// 文件上传结果
    RoomFileUploaded {
        room_id: [u8; 32],
        file_id_hex: String,
        name: String,
        size: u64,
    },
    /// 文件列表响应
    RoomFileListRx {
        room_id: [u8; 32],
        files_json: String,
    },
    /// 文件块下载响应（data 为空表示已传完）
    RoomFileChunkRx {
        room_id: [u8; 32],
        file_id_hex: String,
        chunk_idx: u32,
        data: Vec<u8>,
        is_last: bool,
    },
    /// 房间配置已更新
    RoomConfigUpdated {
        room_id: [u8; 32],
    },
    RoomInviteGenerated {
        room_id: [u8; 32],
        core: DevelopmentRoomInviteCore,
    },
}

#[derive(Debug)]
pub enum NetCmd {
    Listen(u16),
    Connect {
        addr: String,
        use_tor: bool,
        /// 邀请码里声明的对端身份公钥；一旦给出，握手时必须逐字节匹配。
        expected_peer_pk: Option<[u8; 32]>,
    },
    CreateRoom {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_name: String,
        room_id: [u8; 32],
        capability: DevelopmentRoomCreateCapability,
        room_genesis: SignedDevelopmentRoomGenesis,
    },
    JoinRoom {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        invite_token: [u8; 16],
        room_genesis: SignedDevelopmentRoomGenesis,
    },
    RoomMsg {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        text: Vec<u8>,
        use_tor: bool,
    },
    /// 房间文件上传
    RoomFileUpload {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        path: std::path::PathBuf,
        file_id: [u8; 16],
        name: String,
        size: u64,
        total_chunks: u32,
        file_key: [u8; 32],
        wrapped_key: Vec<u8>,
        root_hash: [u8; 32],
        use_tor: bool,
    },
    /// 请求文件列表
    RoomFileList {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        use_tor: bool,
    },
    /// 下载文件块
    RoomFileDownload {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        file_id: [u8; 16],
        chunk_idx: u32,
        use_tor: bool,
    },
    /// 更新房间配置
    RoomConfigUpdate {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        config_json: String,
        use_tor: bool,
    },
    /// 删除房间文件
    RoomFileDelete {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        file_id: [u8; 16],
        use_tor: bool,
    },
    RoomInviteGen {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        room_genesis: SignedDevelopmentRoomGenesis,
    },
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

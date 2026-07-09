use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use crate::network::tls::Fingerprint;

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
    /// MLS `KeyPackage` exchange (auto-sent after 1v1 handshake)
    KeyPackage(Vec<u8>),
}

#[derive(Debug)]
pub enum NetEvent {
    Listening(u16),
    Connected {
        addr: SocketAddr,
    },
    PeerIdentified {
        addr: SocketAddr,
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
        data: Vec<u8>,
    },
    Info(String),
    Error(String),
    Disconnected(String),
    RoomCreated {
        room_id: [u8; 32],
        room_name: String,
    },
    RoomJoined {
        room_id: [u8; 32],
    },
    RoomMessage {
        room_id: [u8; 32],
        from: String,
        text: String,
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
        code: String,
    },
}

#[derive(Debug)]
pub enum NetCmd {
    Listen(u16),
    Connect {
        addr: String,
        use_tor: bool,
    },
    CreateRoom {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_name: String,
        room_id: [u8; 32],
        create_token: [u8; 16],
        use_tor: bool,
    },
    JoinRoom {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        invite_token: [u8; 16],
        use_tor: bool,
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
        file_id: [u8; 16],
        name: String,
        size: u64,
        total_chunks: u32,
        wrapped_key: Vec<u8>,
        root_hash: [u8; 32],
        use_tor: bool,
    },
    RoomFileChunk {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        file_id: [u8; 16],
        chunk_idx: u32,
        data: Vec<u8>,
        use_tor: bool,
    },
    RoomFileDone {
        relay: String,
        tls_fingerprint: Fingerprint,
        room_id: [u8; 32],
        file_id: [u8; 16],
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
        use_tor: bool,
    },
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

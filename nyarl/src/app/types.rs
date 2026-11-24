use crate::crypto::mls_group::MlsGroupState;
use crate::network::node::{NetCmd, NetEvent, UserMsg};
use crate::store::storage::AppStorage;
use parking_lot::Mutex as ParkingMutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// 文件进度类型
pub type FileProgress = Arc<ParkingMutex<Option<(String, u64, u64, bool)>>>;

/// 应用初始化结果类型
pub type AppInitResult = (
    AppStorage,
    Option<tokio::runtime::Handle>,
    mpsc::UnboundedSender<NetCmd>,
    mpsc::UnboundedReceiver<NetEvent>,
    String,
    String,
    String,
    [u8; 32],
    Vec<Message>,
);

#[derive(Clone)]
pub enum MsgDir {
    Sent,
    Received,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub dir: String,
    pub sender: String,
    pub text: String,
    pub time: String,
    #[serde(default)]
    pub room_id: Option<String>,
}

impl Message {
    pub fn from_parts(dir: MsgDir, sender: &str, text: &str, time: String) -> Self {
        let dir_str = match dir {
            MsgDir::Sent => "Sent",
            MsgDir::Received => "Received",
            MsgDir::System => "System",
        };
        Self {
            dir: dir_str.to_owned(),
            sender: sender.to_owned(),
            text: text.to_owned(),
            time,
            room_id: None,
        }
    }
}

pub struct FileReceive {
    pub name: String,
    pub total_chunks: u32,
    pub chunk_size: u32,
    pub merkle_root: [u8; 32],
    pub part_path: std::path::PathBuf,
    pub file: Option<std::fs::File>,
    pub received_count: u32,
    pub received_chunks: HashSet<u32>,
    pub room_id: Option<[u8; 32]>,
    pub file_id: Option<[u8; 16]>,
    pub decrypt_key: Option<[u8; 32]>,
    pub expected_size: Option<u64>,
    pub expected_root: Option<[u8; 32]>,
}

/// 网络相关字段
pub struct AppNet {
    pub peer_id_hex: String,
    pub safety_code: String,
    pub identity_pk_hex: String,
    pub identity_pk_bytes: [u8; 32],
    pub identity_loaded: bool,
    pub port: u16,
    pub cmd_tx: Option<mpsc::UnboundedSender<NetCmd>>,
    pub event_rx: Option<mpsc::UnboundedReceiver<NetEvent>>,
    pub user_tx: Option<crate::network::node::SessionRouter>,
    pub status_text: String,
    pub has_1v1: bool,
}

/// UI 状态字段
pub struct AppUI {
    pub messages: Vec<Message>,
    pub input_text: String,
    pub room_input_text: String,
    pub auto_scroll: bool,
    pub popup_msg: Option<String>,
    pub pending_clipboard: Option<String>,
    pub file_rx: Option<FileReceive>,
    pub file_progress: FileProgress,
    pub username: String,
    pub show_username_popup: bool,
    pub room_file_list_json: String,
}

/// 认证/引导字段
pub struct AppAuth {
    pub is_first: bool,
    pub passphrase_error: String,
    pub onboarding_step: u8,
    pub ob_compression: bool,
    pub ob_compression_level: String,
    pub ob_self_destruct: bool,
    pub ob_auth_error: String,
    pub pin_enabled: bool,
    pub pin_hash: [u8; 32],
    pub pin_locked_permanent: bool,
}

/// 房间/群组相关字段
pub struct AppRoom {
    pub room_keys: HashMap<[u8; 32], MlsGroupState>,
    pub rooms: Vec<([u8; 32], String)>,
    pub selected_room: Option<usize>,
    pub peer_key_packages: HashMap<String, Vec<u8>>,
    pub message_cache: HashMap<[u8; 32], Vec<Message>>,
    pub room_relays: HashMap<[u8; 32], String>, // room_id → relay_addr
    pub room_relay_fingerprints: HashMap<[u8; 32], [u8; 32]>, // room_id → tls fingerprint
    /// Relay-authenticated identities allowed to complete the room's MLS join flow.
    pub authorized_mls_peers: HashMap<([u8; 32], String), [u8; 32]>,
    /// MLS control messages waiting for a matching authenticated 1v1 session.
    pub pending_peer_messages: Vec<(String, UserMsg)>,
    /// 房间创建者 peer id（来自 relay 加入/创建回执的 `creator_peer_id`）
    /// 房间密钥更新只接受来自这里记的创建者
    pub room_creators: HashMap<[u8; 32], String>,
}

/// 配置相关字段
pub struct AppCfg {
    pub cfg_tor_bridge: String,
    pub cfg_compression: bool,
    pub cfg_compression_level: String,
    pub cfg_port_str: String,
    pub cfg_status: String,
    pub cfg_lang: usize,
    pub cfg_device_lock: bool,
    pub cfg_pin_enabled: bool,
    pub cfg_username: String,
    pub cfg_download_dir: String,
    pub cfg_storage_dir: String,
}

pub struct App {
    // 生命周期
    pub data_dir: PathBuf,
    pub storage: Option<Arc<AppStorage>>,
    pub runtime: Option<tokio::runtime::Handle>,
    pub setup_pending: bool,
    pub(crate) setup_shared: Option<Arc<ParkingMutex<Option<SetupPayload>>>>,
    pub(crate) pending_identity_seed: Option<Zeroizing<[u8; 32]>>,

    // 子结构体
    pub net: AppNet,
    pub ui: AppUI,
    pub auth: AppAuth,
    pub room: AppRoom,
    pub cfg: AppCfg,
    pub ipc_server: Option<crate::ipc::server::IpcServer>,
}

pub(crate) struct SetupPayload {
    pub(crate) storage: Option<Arc<AppStorage>>,
    pub(crate) runtime: Option<tokio::runtime::Handle>,
    pub(crate) cmd_tx: Option<mpsc::UnboundedSender<NetCmd>>,
    pub(crate) event_rx: Option<mpsc::UnboundedReceiver<NetEvent>>,
    pub(crate) peer_id_hex: String,
    pub(crate) safety_code: String,
    pub(crate) identity_pk_hex: String,
    pub(crate) identity_pk_bytes: [u8; 32],
    pub(crate) messages: Vec<Message>,
    pub(crate) error: Option<String>,
    pub(crate) pending_identity_seed: Option<Zeroizing<[u8; 32]>>,
    pub(crate) is_first: bool,
}

impl SetupPayload {
    pub(crate) fn success(tuple: AppInitResult) -> Self {
        Self {
            storage: Some(Arc::new(tuple.0)),
            runtime: tuple.1,
            cmd_tx: Some(tuple.2),
            event_rx: Some(tuple.3),
            peer_id_hex: tuple.4,
            safety_code: tuple.5,
            identity_pk_hex: tuple.6,
            identity_pk_bytes: tuple.7,
            messages: tuple.8,
            error: None,
            pending_identity_seed: None,
            is_first: false,
        }
    }
    pub(crate) fn error_with(
        storage: Option<Arc<AppStorage>>,
        runtime: Option<tokio::runtime::Handle>,
        e: String,
    ) -> Self {
        Self {
            storage,
            runtime,
            cmd_tx: None,
            event_rx: None,
            peer_id_hex: String::new(),
            safety_code: String::new(),
            identity_pk_hex: String::new(),
            identity_pk_bytes: [0u8; 32],
            messages: Vec::new(),
            error: Some(e),
            pending_identity_seed: None,
            is_first: false,
        }
    }
}

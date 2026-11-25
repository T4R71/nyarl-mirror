use crate::crypto::mls_group::MlsGroupState;
use crate::network::node::{NetCmd, NetEvent, PathKind, UserMsg};
use crate::store::storage::AppStorage;
use parking_lot::Mutex as ParkingMutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use subtle::ConstantTimeEq as _;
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
    /// 当前链路的路径（直连 / 中继 / 未知），状态栏与聊天头部展示
    pub current_path: PathKind,
    /// peer_id → 该对端的路径
    pub peer_paths: HashMap<String, PathKind>,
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

/// 每个房间最多保留的未使用一次性加入凭据数量。
/// 超出后拒绝签发新邀请，避免无限堆积的待用 secret。
pub const MAX_PENDING_INVITE_SECRETS: usize = 32;

/// 邀请绑定状态（P0-1）：把房间准入绑定到一份只存在于邀请码里的一次性加入凭据。
///
/// 创建者只能向「出示了有效加入凭据」的对端发送 MLS Welcome，因此中继自己知道的
/// `invite_token` 不再足以伪造成员并导出房间密钥。
#[derive(Default)]
pub struct InviteBinding {
    /// 创建者：room_id → 未使用的一次性加入凭据
    pub pending: HashMap<[u8; 32], Vec<[u8; 32]>>,
    /// `pending` 是否已从加密存储载入
    pub loaded: bool,
    /// 已凭有效加入凭据核销、允许发 Welcome 的 (room_id, peer_id)
    pub verified: HashSet<([u8; 32], String)>,
    /// 加入方：room_id → 邀请码里取出的加入凭据，KeyPackage 用它携带
    pub joining: HashMap<[u8; 32], [u8; 32]>,
    /// 加入方：已经向传输层交出过带凭据 KeyPackage 的房间。
    /// 一次性凭据只能发一次：创建者把重复到达的同一凭据当成重放并撤销授权。
    pub joining_sent: HashSet<[u8; 32]>,
}

impl InviteBinding {
    /// 签发邀请时登记待用凭据。返回 `false` 表示该房间待用凭据已达上限。
    pub fn register(&mut self, room_id: [u8; 32], secret: [u8; 32]) -> bool {
        let entry = self.pending.entry(room_id).or_default();
        if entry.len() >= MAX_PENDING_INVITE_SECRETS {
            return false;
        }
        entry.push(secret);
        true
    }

    /// 核销：命中则从待用集合移除并登记为可发 Welcome；未命中则撤销该对端的待发授权。
    /// 一次性：同一个 secret 只能成功核销一次。
    pub fn consume(&mut self, room_id: [u8; 32], peer_id: &str, secret: &[u8; 32]) -> bool {
        let matched = self.take_matching(&room_id, secret);
        let key = (room_id, peer_id.to_owned());
        if matched {
            self.verified.insert(key);
        } else {
            self.verified.remove(&key);
        }
        matched
    }

    /// 该对端是否已凭有效加入凭据核销过（发 Welcome 的前置条件之一）
    pub fn is_verified(&self, room_id: &[u8; 32], peer_id: &str) -> bool {
        self.verified.contains(&(*room_id, peer_id.to_owned()))
    }

    /// Welcome 发出（或放弃发送）后清除待发授权
    pub fn forget_verified(&mut self, room_id: &[u8; 32], peer_id: &str) {
        self.verified.remove(&(*room_id, peer_id.to_owned()));
    }

    /// 签发失败回滚：把刚登记但没能落盘的凭据撤下
    pub fn release(&mut self, room_id: &[u8; 32], secret: &[u8; 32]) -> bool {
        self.take_matching(room_id, secret)
    }

    /// 加入方登记一份新的加入凭据；同一房间的旧凭据与“已发送”标记一并作废
    pub fn begin_joining(&mut self, room_id: [u8; 32], join_secret: [u8; 32]) {
        self.joining.insert(room_id, join_secret);
        self.joining_sent.remove(&room_id);
    }

    /// 该房间的加入凭据是否已交给传输层（一份凭据只发一次）
    pub fn joining_already_sent(&self, room_id: &[u8; 32]) -> bool {
        self.joining_sent.contains(room_id)
    }

    pub fn mark_joining_sent(&mut self, room_id: [u8; 32]) {
        self.joining_sent.insert(room_id);
    }

    fn take_matching(&mut self, room_id: &[u8; 32], secret: &[u8; 32]) -> bool {
        let Some(entry) = self.pending.get_mut(room_id) else {
            return false;
        };
        // 常量时间比较且全量扫描：不因命中位置不同而提前返回
        let mut matched_index = None;
        for (index, candidate) in entry.iter().enumerate() {
            if bool::from(candidate.ct_eq(secret)) && matched_index.is_none() {
                matched_index = Some(index);
            }
        }
        let Some(index) = matched_index else {
            return false;
        };
        entry.swap_remove(index);
        let empty = entry.is_empty();
        if empty {
            self.pending.remove(room_id);
        }
        true
    }
}

/// 房间/群组相关字段
pub struct AppRoom {
    pub room_keys: HashMap<[u8; 32], MlsGroupState>,
    pub rooms: Vec<([u8; 32], String)>,
    pub selected_room: Option<usize>,
    pub peer_key_packages: HashMap<String, Vec<u8>>,
    pub message_cache: HashMap<[u8; 32], Vec<Message>>,
    pub room_relays: HashMap<[u8; 32], String>, // room_id → relay_addr
    /// room_id → 中继 TLS 指纹集合（主 + 备用位）。
    pub room_relay_fingerprints: HashMap<[u8; 32], crate::network::tls::FingerprintSet>,
    /// Relay-authenticated identities allowed to complete the room's MLS join flow.
    pub authorized_mls_peers: HashMap<([u8; 32], String), [u8; 32]>,
    /// MLS control messages waiting for a matching authenticated 1v1 session.
    pub pending_peer_messages: Vec<(String, UserMsg)>,
    /// 房间创建者 peer id（来自 relay 加入/创建回执的 `creator_peer_id`）
    /// 房间密钥更新只接受来自这里记的创建者
    pub room_creators: HashMap<[u8; 32], String>,
    /// 邀请绑定：一次性加入凭据的待用集合与已核销状态
    pub invite_binding: InviteBinding,
    /// 用户手动固定的房间。只有这些房间的聊天消息写进加密历史；
    /// 空集 = 全部临时。落盘记录是 `room:pinned:<room_hex>`，记录缺失按未固定读。
    pub pinned_rooms: HashSet<[u8; 32]>,
}

/// 每个房间在内存里保留的消息条数上限（未固定房间的历史只活在内存里）。
pub const MAX_MEMORY_MESSAGES_PER_ROOM: usize = 500;

impl AppRoom {
    /// 该房间是否已被用户固定（固定后才写加密历史）
    #[must_use]
    pub fn is_pinned(&self, room_id: &[u8; 32]) -> bool {
        self.pinned_rooms.contains(room_id)
    }

    /// 改内存中的固定标记；落盘由 `app::helpers::persist_room_pinned` 负责
    pub fn set_pinned(&mut self, room_id: [u8; 32], pinned: bool) {
        if pinned {
            self.pinned_rooms.insert(room_id);
        } else {
            self.pinned_rooms.remove(&room_id);
        }
    }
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
    /// 本轮设备锚短码（daemon 采集，前端只读渲染）：`hardware` / `software`。
    pub cfg_device_anchor: String,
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
    /// 远程（daemon 驱动）模式下的镜像字段
    pub mirror: AppMirror,
}

/// 远程模式下由 daemon 下发、本地无法自行计算的渲染字段
#[derive(Default)]
pub struct AppMirror {
    /// 是否由 daemon 驱动（前端不持有网络与存储句柄）
    pub remote: bool,
    /// 房间 id → 是否持有 PQ 房间密钥
    pub room_has_key: HashMap<[u8; 32], bool>,
    /// 房间 id → 传输策略码：0=Tor 必需，1=仅本地直连，2=未知/不可用
    pub room_transport: HashMap<[u8; 32], u8>,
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

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: [u8; 32] = [0x11; 32];

    #[test]
    fn unknown_secret_does_not_authorize_a_welcome() {
        let mut binding = InviteBinding::default();
        assert!(binding.register(ROOM, [0x22; 32]));
        assert!(!binding.consume(ROOM, "peer-a", &[0x33; 32]));
        assert!(!binding.is_verified(&ROOM, "peer-a"));
        assert!(!binding.consume(ROOM, "peer-b", &[0x44; 32]));
        assert!(!binding.is_verified(&ROOM, "peer-b"));
        assert_eq!(binding.pending.get(&ROOM).map(Vec::len), Some(1));
    }

    #[test]
    fn consumed_secret_is_single_use() {
        let mut binding = InviteBinding::default();
        assert!(binding.register(ROOM, [0x22; 32]));
        assert!(binding.consume(ROOM, "peer-a", &[0x22; 32]));
        assert!(binding.is_verified(&ROOM, "peer-a"));
        assert_eq!(binding.pending.get(&ROOM).map(Vec::len), None);

        // 同一 secret 的第二次请求被拒，并撤销已登记的发 Welcome 授权
        assert!(!binding.consume(ROOM, "peer-a", &[0x22; 32]));
        assert!(!binding.is_verified(&ROOM, "peer-a"));
    }

    #[test]
    fn secret_of_one_room_is_not_valid_in_another() {
        let mut binding = InviteBinding::default();
        assert!(binding.register(ROOM, [0x22; 32]));
        assert!(!binding.consume([0x44; 32], "peer-a", &[0x22; 32]));
        assert!(!binding.is_verified(&[0x44; 32], "peer-a"));
        assert_eq!(binding.pending.get(&ROOM).map(Vec::len), Some(1));
    }

    #[test]
    fn joining_secret_is_marked_sent_once_per_room() {
        let mut binding = InviteBinding::default();
        binding.joining.insert(ROOM, [0x22; 32]);
        assert!(!binding.joining_already_sent(&ROOM));
        binding.mark_joining_sent(ROOM);
        assert!(binding.joining_already_sent(&ROOM));
        assert!(!binding.joining_already_sent(&[0x44; 32]));
        assert_eq!(binding.joining.get(&ROOM), Some(&[0x22; 32]));
        // 换一份新凭据重试入房时，“已发送”标记必须清掉，否则新的 KeyPackage 发不出去
        binding.begin_joining(ROOM, [0x55; 32]);
        assert!(!binding.joining_already_sent(&ROOM));
        assert_eq!(binding.joining.get(&ROOM), Some(&[0x55; 32]));
    }

    #[test]
    fn pending_secrets_per_room_are_capped() {
        let mut binding = InviteBinding::default();
        for index in 0..MAX_PENDING_INVITE_SECRETS {
            let mut secret = [0u8; 32];
            secret[0] = u8::try_from(index).unwrap();
            assert!(binding.register(ROOM, secret));
        }
        assert!(!binding.register(ROOM, [0xff; 32]));
        assert_eq!(
            binding.pending.get(&ROOM).map(Vec::len),
            Some(MAX_PENDING_INVITE_SECRETS)
        );
    }
}

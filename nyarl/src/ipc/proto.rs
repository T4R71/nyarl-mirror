//! daemon ⇄ 前端 的本地 IPC 协议：换行分隔的 JSON 帧（一行一帧）。
//!
//! 前端只负责渲染与输入：键鼠/粘贴事件经 [`ClientMsg`] 送给 daemon，daemon 用
//! 同一套 `App`/`TuiState` 状态机处理后回推 [`DaemonMsg::Snapshot`]。

use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
};
use serde::{Deserialize, Serialize};

/// 单帧上限，防止畸形输入占满内存。
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

// ── 输入事件 ──

/// 可跨进程传递的按键（crossterm `KeyCode` 的可序列化子集）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCodeMsg {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Tab,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Delete,
    Insert,
    Function(u8),
    /// 前端不认识的按键；daemon 侧映射为 `KeyCode::Null`（落到通配分支）。
    Other,
}

impl KeyCodeMsg {
    #[must_use]
    pub const fn from_key_code(code: KeyCode) -> Self {
        match code {
            KeyCode::Char(ch) => Self::Char(ch),
            KeyCode::Enter => Self::Enter,
            KeyCode::Esc => Self::Esc,
            KeyCode::Backspace => Self::Backspace,
            KeyCode::Tab => Self::Tab,
            KeyCode::Left => Self::Left,
            KeyCode::Right => Self::Right,
            KeyCode::Up => Self::Up,
            KeyCode::Down => Self::Down,
            KeyCode::Home => Self::Home,
            KeyCode::End => Self::End,
            KeyCode::PageUp => Self::PageUp,
            KeyCode::PageDown => Self::PageDown,
            KeyCode::Delete => Self::Delete,
            KeyCode::Insert => Self::Insert,
            KeyCode::F(n) => Self::Function(n),
            _ => Self::Other,
        }
    }

    #[must_use]
    pub const fn to_key_code(self) -> KeyCode {
        match self {
            Self::Char(ch) => KeyCode::Char(ch),
            Self::Enter => KeyCode::Enter,
            Self::Esc => KeyCode::Esc,
            Self::Backspace => KeyCode::Backspace,
            Self::Tab => KeyCode::Tab,
            Self::Left => KeyCode::Left,
            Self::Right => KeyCode::Right,
            Self::Up => KeyCode::Up,
            Self::Down => KeyCode::Down,
            Self::Home => KeyCode::Home,
            Self::End => KeyCode::End,
            Self::PageUp => KeyCode::PageUp,
            Self::PageDown => KeyCode::PageDown,
            Self::Delete => KeyCode::Delete,
            Self::Insert => KeyCode::Insert,
            Self::Function(n) => KeyCode::F(n),
            Self::Other => KeyCode::Null,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonMsg {
    Left,
    Right,
    Middle,
    Other,
}

impl MouseButtonMsg {
    #[must_use]
    const fn from_button(button: MouseButton) -> Self {
        match button {
            MouseButton::Left => Self::Left,
            MouseButton::Right => Self::Right,
            MouseButton::Middle => Self::Middle,
        }
    }

    #[must_use]
    const fn to_button(self) -> MouseButton {
        match self {
            Self::Left => MouseButton::Left,
            Self::Right => MouseButton::Right,
            Self::Middle | Self::Other => MouseButton::Left,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseKindMsg {
    Down(MouseButtonMsg),
    Up(MouseButtonMsg),
    Drag(MouseButtonMsg),
    Move,
    ScrollUp,
    ScrollDown,
}

impl MouseKindMsg {
    #[must_use]
    pub const fn from_kind(kind: MouseEventKind) -> Self {
        match kind {
            MouseEventKind::Down(button) => Self::Down(MouseButtonMsg::from_button(button)),
            MouseEventKind::Up(button) => Self::Up(MouseButtonMsg::from_button(button)),
            MouseEventKind::Drag(button) => Self::Drag(MouseButtonMsg::from_button(button)),
            MouseEventKind::Moved => Self::Move,
            MouseEventKind::ScrollUp => Self::ScrollUp,
            MouseEventKind::ScrollDown => Self::ScrollDown,
            MouseEventKind::ScrollLeft | MouseEventKind::ScrollRight => Self::Move,
        }
    }

    #[must_use]
    pub const fn to_kind(self) -> MouseEventKind {
        match self {
            Self::Down(button) => MouseEventKind::Down(button.to_button()),
            Self::Up(button) => MouseEventKind::Up(button.to_button()),
            Self::Drag(button) => MouseEventKind::Drag(button.to_button()),
            Self::Move => MouseEventKind::Moved,
            Self::ScrollUp => MouseEventKind::ScrollUp,
            Self::ScrollDown => MouseEventKind::ScrollDown,
        }
    }
}

// ── 帧 ──

/// 前端 → daemon
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientMsg {
    /// 首帧：认证 token（daemon 启动时生成，写在本地状态文件里）
    ///
    /// `kind`：缺省/None = 镜像通道（收整份渲染快照）；`"semantic"` = 语义通道
    /// （收 `Evt`，不收快照）。缺省值让旧前端一行不改也能连上（契约 §六）。
    Hello {
        token: String,
        #[serde(default)]
        kind: Option<String>,
    },
    /// 语义通道的命令帧：`id` 由前端自增，daemon 在 `Done` 里原样回传
    Cmd {
        id: u64,
        cmd: crate::ipc::semantic::SemanticCmd,
    },
    Key {
        code: KeyCodeMsg,
        modifiers: u8,
    },
    Mouse {
        kind: MouseKindMsg,
        column: u16,
        row: u16,
        width: u16,
        height: u16,
    },
    Paste {
        text: String,
    },
    /// 前端报告剪贴板结果：None=剪贴板打不开，Some(true)=已复制，Some(false)=复制失败
    Clipboard { result: Option<bool> },
    /// 前端主动退出（Ctrl+C / F10）
    Bye,
    /// 请求 daemon 优雅停止：flush 容器、关网络、退出进程。
    ///
    /// 只有经 `hello` 认证过的连接能发：daemon 侧先校验 token，之后才把帧交给
    /// 事件循环，未认证的连接在握手阶段就被断开。
    Shutdown,
}

impl ClientMsg {
    #[must_use]
    pub fn key(key: KeyEvent) -> Self {
        Self::Key {
            code: KeyCodeMsg::from_key_code(key.code),
            modifiers: key.modifiers.bits(),
        }
    }

    /// 还原为 crossterm 按键事件（恒为 Press）
    #[must_use]
    pub fn key_event(&self) -> Option<KeyEvent> {
        match self {
            Self::Key { code, modifiers } => {
                let mut event = KeyEvent::new(code.to_key_code(), KeyModifiers::from_bits_truncate(*modifiers));
                event.kind = KeyEventKind::Press;
                Some(event)
            }
            _ => None,
        }
    }
}

/// daemon → 前端
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum DaemonMsg {
    /// 认证通过
    Ready,
    Snapshot(Box<UiSnapshot>),
    /// 语义通道事件（只发给 `Hello.kind == "semantic"` 的连接）
    Evt(Box<crate::ipc::semantic::SemanticEvt>),
    /// daemon 侧判定该退出（例如 Tor 回退弹窗按了退出键）
    Exit { message: String },
    Error { message: String },
}

/// 一次完整的可渲染状态：`App` 的渲染字段 + `TuiState` 的可序列化字段。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSnapshot {
    pub lang: u8,
    pub app: AppSnapshot,
    pub tui: TuiSnapshot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppSnapshot {
    pub messages: Vec<crate::app::Message>,
    /// (room_id hex, 名称)
    pub rooms: Vec<(String, String)>,
    pub selected_room: Option<usize>,
    pub input_text: String,
    pub room_input_text: String,
    pub peer_id_hex: String,
    pub safety_code: String,
    pub identity_loaded: bool,
    pub port: u16,
    pub status_text: String,
    pub has_1v1: bool,
    pub pending_clipboard: Option<String>,
    pub room_file_list_json: String,
    pub popup_msg: Option<String>,
    pub username: String,
    pub show_username_popup: bool,
    pub setup_pending: bool,
    pub is_first: bool,
    pub passphrase_error: String,
    pub pin_locked_permanent: bool,
    pub pin_enabled: bool,
    /// (room_id hex, 该房间是否有 PQ 房间密钥)
    pub room_has_key: Vec<(String, bool)>,
    /// (room_id hex, 传输策略码：0=Tor 必需，1=仅本地直连，2=未知/不可用)
    pub room_transport: Vec<(String, u8)>,
    pub cfg: CfgSnapshot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CfgSnapshot {
    pub lang: usize,
    pub compression: bool,
    pub compression_level: String,
    pub port_str: String,
    pub status: String,
    pub device_lock: bool,
    pub pin_enabled: bool,
    pub username: String,
    pub download_dir: String,
    pub storage_dir: String,
    pub tor_bridge: String,
    /// 本轮设备锚短码：`hardware` / `software`（空串 = 未初始化）。
    /// 降级（无硬件锚）时界面与仪表盘必须能直接看到。
    #[serde(default)]
    pub device_anchor: String,
}

/// `TuiState` 里可跨进程传递的部分（渲染与输入所需）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuiSnapshot {
    pub dialogs: crate::ui::term::state::DialogState,
    pub room_form: crate::ui::term::state::RoomFormState,
    pub onboarding: crate::ui::term::state::OnboardingUiState,
    pub login: crate::ui::term::state::LoginUiState,
    pub focused_panel: crate::ui::term::state::PanelFocus,
    pub toolbar_selected: usize,
    pub rooms_list_selected: usize,
    pub messages_scroll: usize,
    pub show_rooms_view: bool,
}

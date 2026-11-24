use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FileListEntry {
    pub file_id_hex: String,
    pub name: String,
    pub size: u64,
    #[serde(default)]
    pub total_chunks: u32,
    pub ts: u64,
    #[serde(default)]
    pub uploader: String,
    #[serde(default)]
    pub wrapped_key: String,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, Serialize, Deserialize)]
pub enum PanelFocus {
    Toolbar,
    Rooms,
    Messages,
    Input,
}

// ── 子结构体 ──

/// 弹窗相关状态
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DialogState {
    pub show_settings: bool,
    pub settings_edit_field: usize,
    pub show_create_room: bool,
    pub show_join_room: bool,
    pub show_room_chat: bool,
    pub show_tor_fallback_popup: bool,
    pub show_relay_popup: bool,
    pub show_success_popup: bool,
    pub success_popup_msg: String,
    pub pin_input: String,
    pub show_pin: bool,
    pub relay_popup_reason: String,
    pub relay_popup_rid: Option<[u8; 32]>,
    pub show_connect_popup: bool,
    pub connect_input: String,
    pub connect_use_tor: bool,
    pub connect_focus: usize,
    pub connect_error: String,
    pub show_disconnect_popup: bool,
    pub show_safety_popup: bool,
    pub show_room_settings: bool,
    pub show_file_input: bool,
    pub file_input_path: String,
    pub show_room_file_list: bool,
    pub room_file_list_json: String,
    pub room_file_list_parsed: Vec<FileListEntry>,
    pub room_file_list_selected: usize,
}

/// 创建/加入房间表单状态
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomFormState {
    pub create_room_name: String,
    pub create_room_error: String,
    pub create_room_invite_policy: usize,
    pub create_room_approval: bool,
    pub create_room_use_tor: bool,
    pub create_room_focus: usize,
    pub join_room_id: String,
    pub join_room_error: String,
    pub join_room_focus: usize,
    pub join_room_use_tor: bool,
}

impl Default for RoomFormState {
    fn default() -> Self {
        Self {
            create_room_name: String::new(),
            create_room_error: String::new(),
            create_room_invite_policy: 0,
            create_room_approval: true,
            create_room_use_tor: false,
            create_room_focus: 0,
            join_room_id: String::new(),
            join_room_error: String::new(),
            join_room_focus: 0,
            join_room_use_tor: false,
        }
    }
}

/// Onboarding 引导状态
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingUiState {
    pub onboarding_step: u8,
    pub onboarding_lang_choice: u8,
    pub onboarding_nickname: String,
    pub onboarding_auth_mode: u8,
    pub onboarding_auth_selection: u8,
    pub onboarding_pref_focus: usize,
    pub onboarding_password_focus: bool,
    pub onboarding_pin: String,
    pub onboarding_passphrase: String,
}

impl Default for OnboardingUiState {
    fn default() -> Self {
        Self {
            onboarding_step: 0,
            onboarding_lang_choice: 1,
            onboarding_nickname: String::new(),
            onboarding_auth_mode: 0,
            onboarding_auth_selection: 1,
            onboarding_pref_focus: 0,
            onboarding_password_focus: true,
            onboarding_pin: String::new(),
            onboarding_passphrase: String::new(),
        }
    }
}

/// 登录界面状态
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LoginUiState {
    pub show_login: bool,
    pub login_password: String,
    pub login_error: String,
}

pub struct TuiState {
    pub dialogs: DialogState,
    pub room_form: RoomFormState,
    pub onboarding: OnboardingUiState,
    pub login: LoginUiState,

    pub focused_panel: PanelFocus,
    pub toolbar_selected: usize,
    pub rooms_list_selected: usize,
    pub messages_scroll: usize,
    pub mouse_down: bool,
    pub mouse_start: Option<(u16, u16)>,
    pub mouse_current: Option<(u16, u16)>,
    pub panel_toolbar_rect: (u16, u16, u16, u16),
    pub panel_rooms_rect: (u16, u16, u16, u16),
    pub panel_messages_rect: (u16, u16, u16, u16),
    pub panel_input_rect: (u16, u16, u16, u16),
    pub show_rooms_view: bool,
    pub toolbar_button_rects: Vec<(u16, u16)>,

    pub needs_redraw: bool,
    pub fake_log: crate::ui::fake_log::FakeLog,

    pub last_key_time: std::time::Instant,
    pub last_key_char: Option<char>,
    pub last_any_time: std::time::Instant,
}

impl Default for TuiState {
    fn default() -> Self {
        Self::new()
    }
}

impl TuiState {
    pub fn new() -> Self {
        Self {
            dialogs: DialogState::default(),
            room_form: RoomFormState::default(),
            onboarding: OnboardingUiState::default(),
            login: LoginUiState::default(),
            focused_panel: PanelFocus::Rooms,
            toolbar_selected: 0,
            rooms_list_selected: 0,
            messages_scroll: 0,
            mouse_down: false,
            mouse_start: None,
            mouse_current: None,
            panel_toolbar_rect: (0, 0, 0, 0),
            panel_rooms_rect: (0, 0, 0, 0),
            panel_messages_rect: (0, 0, 0, 0),
            panel_input_rect: (0, 0, 0, 0),
            show_rooms_view: false,
            toolbar_button_rects: Vec::new(),
            needs_redraw: true,
            last_key_time: std::time::Instant::now(),
            last_key_char: None,
            fake_log: crate::ui::fake_log::FakeLog::new(100),
            last_any_time: std::time::Instant::now(),
        }
    }

    pub fn debounce_any(&mut self) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_any_time);
        let is_dup = elapsed.as_millis() < 150;
        self.last_any_time = now;
        !is_dup
    }

    pub fn debounce_char(&mut self, ch: char) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_key_time);
        let is_dup = self.last_key_char == Some(ch) && elapsed.as_millis() < 80;
        self.last_key_time = now;
        self.last_key_char = Some(ch);
        !is_dup
    }
}

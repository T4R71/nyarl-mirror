use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use nyarl::app::{App, MsgDir};
use nyarl::network::node::NetCmd;
use nyarl::network::tls::FingerprintSet;
use nyarl::store::storage::AppStorage;
use nyarl::ui::term::{input, layout, PanelFocus, TuiState};
use nyarl::ui::{dialogs, l10n};
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::Terminal;
use tempfile::TempDir;
use tokio::runtime::Runtime;

static UI_TEST_LOCK: Mutex<()> = Mutex::new(());

struct Fixture {
    app: App,
    tui: TuiState,
    cmd_rx: tokio::sync::mpsc::UnboundedReceiver<NetCmd>,
    _runtime: Runtime,
    _dir: TempDir,
}

fn fixture() -> Fixture {
    l10n::set_lang_zh();
    nyarl::auth::passphrase::set_cached_key_for_test([0xC7; 32]);

    let dir = tempfile::tempdir().expect("temp dir");
    let storage = AppStorage::open(path_str(dir.path())).expect("open storage");
    let storage = Arc::new(storage);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut app = App::new_minimal(
        45555,
        storage,
        PathBuf::from(dir.path()),
        cmd_tx,
        runtime.handle().clone(),
    );
    app.net.peer_id_hex = "abcdefabcdefabcdefabcdefabcdefab".to_owned();
    app.net.identity_loaded = true;

    Fixture {
        app,
        tui: TuiState::new(),
        cmd_rx,
        _runtime: runtime,
        _dir: dir,
    }
}

fn path_str(path: &std::path::Path) -> &str {
    path.to_str().expect("test path is valid UTF-8")
}

fn render_to_string(app: &mut App, tui: &mut TuiState, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal
        .draw(|frame| layout::render_ui(frame, app, tui))
        .expect("draw");
    buffer_to_string(terminal.backend().buffer())
}

fn lock_ui_tests() -> std::sync::MutexGuard<'static, ()> {
    UI_TEST_LOCK.lock().unwrap_or_else(|err| err.into_inner())
}

fn buffer_to_string(buffer: &Buffer) -> String {
    let width = usize::from(buffer.area().width);
    let mut text = String::new();

    for row in buffer.content().chunks(width) {
        for cell in row {
            text.push_str(cell.symbol());
        }
        text.push('\n');
    }

    text
}

fn compact(text: &str) -> String {
    text.chars().filter(|ch| *ch != ' ').collect()
}

fn assert_screen_contains(screen: &str, expected: &str) {
    let compact_screen = compact(screen);
    let compact_expected = compact(expected);
    assert!(
        screen.contains(expected) || compact_screen.contains(&compact_expected),
        "{screen}"
    );
}

fn press(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn type_chars(app: &mut App, tui: &mut TuiState, text: &str) {
    for ch in text.chars() {
        tui.last_key_time = Instant::now()
            .checked_sub(Duration::from_millis(100))
            .unwrap();
        assert!(input::handle_key_event(app, tui, press(KeyCode::Char(ch))));
    }
}

#[test]
fn main_screen_renders_core_panels() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.app.room.rooms.push(([1u8; 32], "本地群组".to_owned()));
    fx.app.room.selected_room = Some(0);
    fx.tui.show_rooms_view = true;

    // 当前用哪把设备锚必须常驻在仪表盘上：降级得看得见
    fx.app.cfg.cfg_device_anchor = "software".to_owned();
    let screen = render_to_string(&mut fx.app, &mut fx.tui, 120, 32);

    assert_screen_contains(&screen, "导航");
    assert_screen_contains(&screen, "群组");
    assert_screen_contains(&screen, "仪表");
    assert_screen_contains(&screen, "本地群组");
    assert_screen_contains(&screen, "端口 45555");
    assert_screen_contains(&screen, "软件锚");

    fx.app.cfg.cfg_device_anchor = "hardware".to_owned();
    let screen = render_to_string(&mut fx.app, &mut fx.tui, 120, 32);
    assert_screen_contains(&screen, "硬件锚");
    assert!(!screen.contains("软件锚"), "用硬件锚时不该显示降级标签");
}

#[test]
fn common_viewports_keep_core_surfaces_visible() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.app.room.rooms.push(([1u8; 32], "本地群组".to_owned()));
    fx.app.room.selected_room = Some(0);
    fx.app.add_msg(MsgDir::System, "", "系统提示");
    fx.app.add_msg(MsgDir::Received, "Alice", "你好，Nyarl");
    fx.tui.show_rooms_view = true;

    for (width, height) in [(80, 24), (100, 30), (120, 40)] {
        let screen = render_to_string(&mut fx.app, &mut fx.tui, width, height);
        assert_screen_contains(&screen, "导航");
        assert_screen_contains(&screen, "群组");
        assert_screen_contains(&screen, "仪表");
        assert_screen_contains(&screen, "本地群组");
        assert_screen_contains(&screen, "端口 45555");
    }
}

#[test]
fn pin_popup_masks_input_and_shows_error() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.tui.dialogs.show_pin = true;
    fx.tui.dialogs.pin_input = "1234".to_owned();
    fx.app.auth.passphrase_error = "PIN 错误".to_owned();

    let screen = render_to_string(&mut fx.app, &mut fx.tui, 100, 28);

    assert_screen_contains(&screen, "PIN");
    assert_screen_contains(&screen, "输入 PIN 解锁");
    assert_screen_contains(&screen, "PIN 错误");
    assert_screen_contains(&screen, "●●●●");
    assert!(!screen.contains("1234"), "{screen}");
}

#[test]
fn onboarding_pin_masks_input_and_can_render_on_small_viewport() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.tui.onboarding.onboarding_step = 4;
    fx.tui.onboarding.onboarding_pin = "87654321".to_owned();

    let screen = render_to_string(&mut fx.app, &mut fx.tui, 80, 20);

    assert_screen_contains(&screen, "PIN");
    assert_screen_contains(&screen, "●●●●●●●●");
    assert!(!screen.contains("87654321"), "{screen}");
}

#[test]
fn login_and_permanent_lock_screens_render_without_recovery_input() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.app.net.identity_loaded = false;
    fx.tui.login.show_login = true;

    let login_screen = render_to_string(&mut fx.app, &mut fx.tui, 100, 28);
    assert_screen_contains(&login_screen, "登录");
    assert_screen_contains(&login_screen, "解锁");
    assert!(!login_screen.contains("(missing"), "{login_screen}");

    fx.app.auth.pin_locked_permanent = true;
    fx.app.auth.passphrase_error.clear();

    let locked_screen = render_to_string(&mut fx.app, &mut fx.tui, 120, 32);
    assert_screen_contains(&locked_screen, "身份已锁定");
    assert_screen_contains(&locked_screen, "不提供恢复");
    assert!(!locked_screen.contains("助记词"), "{locked_screen}");
}

#[test]
fn keyboard_focus_cycles_between_toolbar_and_rooms() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();

    assert_eq!(fx.tui.focused_panel, PanelFocus::Rooms);

    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Tab)
    ));
    assert_eq!(fx.tui.focused_panel, PanelFocus::Toolbar);
    assert_eq!(fx.tui.toolbar_selected, 0);

    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Down)
    ));
    assert_eq!(fx.tui.toolbar_selected, 1);

    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Tab)
    ));
    assert_eq!(fx.tui.focused_panel, PanelFocus::Rooms);
}

#[test]
fn toolbar_can_open_create_room_and_type_name() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.tui.focused_panel = PanelFocus::Toolbar;
    fx.tui.toolbar_selected = 2;

    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Enter)
    ));
    assert!(fx.tui.dialogs.show_create_room);
    assert_eq!(fx.tui.focused_panel, PanelFocus::Rooms);

    type_chars(&mut fx.app, &mut fx.tui, "Alpha");

    assert_eq!(fx.tui.room_form.create_room_name, "Alpha");

    let screen = render_to_string(&mut fx.app, &mut fx.tui, 120, 32);
    assert_screen_contains(&screen, "创建群组");
    assert!(screen.contains("Alpha"), "{screen}");
}

#[test]
fn create_room_form_navigation_and_escape_are_predictable() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.tui.focused_panel = PanelFocus::Toolbar;
    fx.tui.toolbar_selected = 2;

    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Enter)
    ));
    type_chars(&mut fx.app, &mut fx.tui, "LongName");

    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Down)
    ));
    assert_eq!(fx.tui.room_form.create_room_focus, 1);

    let old_policy = fx.tui.room_form.create_room_invite_policy;
    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Enter)
    ));
    assert_ne!(fx.tui.room_form.create_room_invite_policy, old_policy);

    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Esc)
    ));
    assert!(!fx.tui.dialogs.show_create_room);
    assert_eq!(fx.tui.focused_panel, PanelFocus::Rooms);
}

#[test]
fn create_room_form_shows_inline_error_on_invalid_create_code() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.tui.focused_panel = PanelFocus::Toolbar;
    fx.tui.toolbar_selected = 2;

    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Enter)
    ));
    type_chars(&mut fx.app, &mut fx.tui, "deadbeefdeadbeefdeadbeefdeadbeef");

    for _ in 0..4 {
        assert!(input::handle_key_event(
            &mut fx.app,
            &mut fx.tui,
            press(KeyCode::Down)
        ));
    }
    assert_eq!(fx.tui.room_form.create_room_focus, 4);

    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Enter)
    ));
    assert!(fx.tui.dialogs.show_create_room);
    assert!(!fx.tui.room_form.create_room_error.is_empty());

    let screen = render_to_string(&mut fx.app, &mut fx.tui, 120, 32);
    assert_screen_contains(&screen, "创建码无效");
}

#[test]
fn room_tor_requests_are_not_downgraded_when_tor_is_not_ready() {
    let _guard = lock_ui_tests();
    assert!(!nyarl::network::tor::is_tor_ready());

    let fingerprint = [0x31_u8; 32];
    // relay 签名公钥必须是真实曲线点，不能是任意 32 字节。
    let relay_signer = ed25519_dalek::SigningKey::from_bytes(&[0x72; 32]);
    let relay_signing_public_key = relay_signer.verifying_key().to_bytes();
    let token = [0x42_u8; 16];
    let room_id = [0x53_u8; 32];
    let issued_at_ms = nyarl::room_protocol::unix_time_ms().expect("read wall clock");

    let mut create = fixture();
    create.tui.room_form.create_room_name = nyarl::format::format_room_create_code(
        "relay.example",
        443,
        &fingerprint,
        &relay_signing_public_key,
        nyarl::store::config::TransportPolicy::TorRequired,
        issued_at_ms,
        &token,
    )
    .expect("format create capability");
    create.tui.room_form.create_room_use_tor = true;
    assert!(dialogs::do_create_room_dialog(
        &mut create.app,
        &mut create.tui
    ));
    let created_room_id = match create.cmd_rx.try_recv() {
        Ok(NetCmd::CreateRoom {
            room_id,
            room_genesis,
            ..
        }) if room_genesis.core.transport_policy
            == nyarl::store::config::TransportPolicy::TorRequired => room_id,
        other => panic!("unexpected create command: {other:?}"),
    };
    assert_eq!(
        nyarl::store::config::room_transport_policy(
            create.app.storage.as_deref().unwrap(),
            &created_room_id
        )
        .unwrap(),
        nyarl::store::config::TransportPolicy::TorRequired
    );

    let mut join = fixture();
    let room_signer = ed25519_dalek::SigningKey::from_bytes(&[0x64; 32]);
    let genesis_core = nyarl::room_protocol::DevelopmentRoomGenesisCore::new(
        room_id,
        fingerprint,
        relay_signing_public_key,
        nyarl::store::config::TransportPolicy::TorRequired,
        room_signer.verifying_key().to_bytes(),
    )
    .expect("test genesis core");
    let genesis = nyarl::room_protocol::SignedDevelopmentRoomGenesis::sign(
        genesis_core,
        &room_signer,
    )
    .expect("sign test genesis");
    let invite_core = nyarl::room_protocol::DevelopmentRoomInviteCore::new(
        &genesis,
        "relay.example".to_owned(),
        443,
        fingerprint,
        token,
        issued_at_ms,
        issued_at_ms + nyarl::room_protocol::DEVELOPMENT_INVITE_TTL_MS,
    )
    .expect("test invite core");
    let mut invite = nyarl::room_protocol::DevelopmentRoomInvite::sign(
        genesis,
        invite_core,
        &room_signer,
    )
    .expect("sign test invite");
    // 邀请绑定：邀请码必须携带一次性加入凭据，否则入房请求会被拒绝
    invite.join_secret = Some([0x42u8; 32]);
    join.tui.room_form.join_room_id =
        nyarl::format::format_room_invite_code(&invite).expect("format invite code");
    join.tui.room_form.join_room_use_tor = true;
    assert!(dialogs::do_join_room_dialog(&mut join.app, &mut join.tui));
    assert!(matches!(
        join.cmd_rx.try_recv(),
        Ok(NetCmd::JoinRoom { room_genesis, .. })
            if room_genesis.core.transport_policy
                == nyarl::store::config::TransportPolicy::TorRequired
    ));
    assert_eq!(
        nyarl::store::config::room_transport_policy(join.app.storage.as_deref().unwrap(), &room_id)
            .unwrap(),
        nyarl::store::config::TransportPolicy::TorRequired
    );
}

#[test]
fn missing_room_transport_policy_blocks_network_commands() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    let room_id = [0x81; 32];
    fx.app.room.rooms.push((room_id, "policy-missing".into()));
    fx.app.room.selected_room = Some(0);
    fx.app
        .room
        .room_relays
        .insert(room_id, "127.0.0.1:9443".into());
    fx.app
        .room
        .room_relay_fingerprints
        .insert(room_id, FingerprintSet::single([0x92; 32]));

    nyarl::service::room::generate_room_invite(&mut fx.app);

    assert!(matches!(
        fx.cmd_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    assert!(fx
        .app
        .ui
        .messages
        .iter()
        .any(|message| message.text.contains("传输策略不可验证")));
}

#[test]
fn long_names_wide_chars_and_empty_states_render_without_leaking_layout_state() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    let long_room =
        "超长群组名称-用于测试中文宽字符和很长很长的房间名称-ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    fx.app.room.rooms.push(([7u8; 32], long_room.to_owned()));
    fx.app.room.selected_room = Some(0);
    fx.app.add_msg(
        MsgDir::Received,
        "测试用户",
        "这是一条包含中文、ASCII、1234567890 和很长内容的消息，用于确认渲染不会 panic。",
    );
    fx.app.ui.input_text = "输入框长文本-abcdefghijklmnopqrstuvwxyz-中文".to_owned();
    fx.tui.show_rooms_view = true;

    let screen = render_to_string(&mut fx.app, &mut fx.tui, 80, 24);
    assert_screen_contains(&screen, "群组");
    assert_screen_contains(&screen, "超长群组名称");
    assert_screen_contains(&screen, "ABCD");

    fx.app.room.rooms.clear();
    fx.app.room.selected_room = None;
    fx.app.ui.messages.clear();
    let empty_screen = render_to_string(&mut fx.app, &mut fx.tui, 80, 24);
    assert_screen_contains(&empty_screen, "群组");
}

#[test]
fn success_and_error_popups_close_without_losing_sensitive_masking() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.tui.dialogs.show_success_popup = true;
    fx.tui.dialogs.success_popup_msg = "操作完成".to_owned();

    let screen = render_to_string(&mut fx.app, &mut fx.tui, 100, 28);
    assert_screen_contains(&screen, "操作完成");
    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Enter)
    ));
    assert!(!fx.tui.dialogs.show_success_popup);

    fx.tui.dialogs.show_pin = true;
    fx.tui.dialogs.pin_input = "9999".to_owned();
    let pin_screen = render_to_string(&mut fx.app, &mut fx.tui, 80, 20);
    assert_screen_contains(&pin_screen, "●●●●");
    assert!(!pin_screen.contains("9999"), "{pin_screen}");
}

#[test]
fn representative_tui_states_render_on_small_viewports() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();

    for (width, height) in [(60, 16), (80, 20), (120, 32)] {
        let _screen = render_to_string(&mut fx.app, &mut fx.tui, width, height);

        fx.tui.dialogs.show_pin = true;
        let _screen = render_to_string(&mut fx.app, &mut fx.tui, width, height);
        fx.tui.dialogs.show_pin = false;

        fx.tui.dialogs.show_create_room = true;
        let _screen = render_to_string(&mut fx.app, &mut fx.tui, width, height);
        fx.tui.dialogs.show_create_room = false;

        fx.tui.login.show_login = true;
        let _screen = render_to_string(&mut fx.app, &mut fx.tui, width, height);
        fx.tui.login.show_login = false;
    }
}

/// 默认主视图必须真的画出消息区与输入框。
///
/// 回归用例：layout::render_ui 曾经漏掉「普通聊天视图」这条 else 分支，
/// chat::render_messages 与 chat::render_input 在生产代码里没有任何调用点，
/// 打开软件后右侧整块空白。
#[test]
fn default_view_renders_message_panel_and_input_box() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.app.add_msg(MsgDir::Sent, "", "hello-from-regression-test");

    let screen = render_to_string(&mut fx.app, &mut fx.tui, 100, 30);
    assert_screen_contains(&screen, l10n::tr("messages"));
    assert_screen_contains(&screen, l10n::tr("input_label"));
    // 消息区不能是空面板：至少要出现刚加进去的那条消息正文
    assert!(
        screen.contains("hello-from-regression-test"),
        "聊天主视图没有渲染消息正文（曾被无条件打码成 ▓）:\n{screen}"
    );
}

/// 焦点在输入框时回车要真的把文本交给发送路径。
///
/// 回归用例：Enter 分支曾只处理 Toolbar，输入框里的东西永远发不出去。
#[test]
fn enter_in_input_panel_routes_text_to_send_path() {
    let _guard = lock_ui_tests();
    let mut fx = fixture();
    fx.tui.focused_panel = PanelFocus::Input;

    // 1) 没有选中房间：走 1v1 / 命令路径（/status 不改网络状态，只出一条系统提示）
    fx.app.ui.input_text = "/status".to_owned();
    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Enter)
    ));
    assert!(fx.app.ui.input_text.is_empty(), "发送后应清空输入框");
    assert!(fx.tui.needs_redraw, "发送后应要求重绘");
    assert!(
        fx.app
            .ui
            .messages
            .iter()
            .any(|m| m.text.contains(&fx.app.net.peer_id_hex)),
        "回车应真的执行了 /status"
    );

    // 2) 选中房间：走房间输入路径（以 / 开头的仍当命令解释）
    fx.app.room.rooms.push(([9u8; 32], "本地群组".to_owned()));
    fx.app.room.selected_room = Some(0);
    fx.app.ui.room_input_text = "/status".to_owned();
    assert!(input::handle_key_event(
        &mut fx.app,
        &mut fx.tui,
        press(KeyCode::Enter)
    ));
    assert!(
        fx.app.ui.room_input_text.is_empty(),
        "房间输入框发送后应清空"
    );
}

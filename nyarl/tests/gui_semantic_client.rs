//! GUI 语义客户端（`IpcBackend`）对真 daemon 的端到端：真起 `nyarl-daemon` 子进程，
//! 走换行分隔的 JSON 帧。
//!
//! 覆盖：连上并收 `Ready` → `Refresh` 回 `State` + `Done` → 命令的 `Done` 按 id 各自对上。

use nyarl::ipc::semantic::{SemanticCmd, SemanticEvt};
use nyarl::ipc::token;
use nyarl::ui::gui::client::{Backend, IpcBackend};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const READY_TIMEOUT: Duration = Duration::from_secs(60);
const EVENT_TIMEOUT: Duration = Duration::from_secs(20);

struct DaemonChild {
    child: Child,
}

impl Drop for DaemonChild {
    fn drop(&mut self) {
        _ = self.child.kill();
        _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    listener.local_addr().expect("local addr").port()
}

fn spawn_daemon(dir: &Path, port: u16) -> DaemonChild {
    let child = Command::new(env!("CARGO_BIN_EXE_nyarl-daemon"))
        .arg("--data-root")
        .arg(dir)
        // 软件锚：本机有没有 TPM 都走同一条路径
        .env("NYARL_DEVICE_ANCHOR", "software")
        .env("NYARL_PORT", port.to_string())
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nyarl-daemon");
    DaemonChild { child }
}

fn wait_for_state(dir: &Path) -> token::DaemonState {
    let deadline = Instant::now() + READY_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(state) = token::read_state(dir) {
            return state;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("状态文件没有出现: {}", dir.display());
}

/// 一直排空事件到 seen 里出现满足条件的一条。
///
/// 收下的事件全部留在 seen 里：界面每帧也是全排空，不能因为先等到了 A 就把同一批里的 B 丢掉。
fn wait_for(
    backend: &mut IpcBackend,
    seen: &mut Vec<SemanticEvt>,
    what: &str,
    pred: impl Fn(&SemanticEvt) -> bool,
) {
    let deadline = Instant::now() + EVENT_TIMEOUT;
    while Instant::now() < deadline {
        seen.extend(backend.poll());
        if seen.iter().any(&pred) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("等不到 {what}，已收到: {seen:?}");
}

/// 一个不存在的房间号（全 f）：`Pin` 必然回 `no_room`，用来验证 id 各自对上。
const NO_SUCH_ROOM: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

#[test]
fn gui_backend_connects_and_correlates_command_ids() {
    let temp = tempfile::tempdir().expect("temp dir");
    let port = free_port();
    let child = spawn_daemon(temp.path(), port);
    let state = wait_for_state(&temp.path().join(nyarl::brand::data_dir_name_for_port(port)));
    assert!(state.token.len() >= 32, "token 应有足够熵");

    // `IpcBackend` 按 `brand::data_root()` 找状态文件（daemon 由 `--data-root` 指到同一个根）
    nyarl::brand::set_data_root(temp.path());
    let mut backend = IpcBackend::start(port);

    let mut seen: Vec<SemanticEvt> = Vec::new();
    wait_for(&mut backend, &mut seen, "Ready", |evt| {
        matches!(evt, SemanticEvt::Ready { .. })
    });
    let ready_state = seen
        .iter()
        .find_map(|evt| match evt {
            SemanticEvt::Ready { state } => Some(state.clone()),
            _ => None,
        })
        .expect("Ready 里带状态");
    assert_eq!(ready_state.port, port, "状态里的端口应与连上的端口一致");
    assert!(
        ready_state.peer_id.is_empty() && ready_state.rooms.is_empty(),
        "全新数据根没有可用身份与房间（界面据此提示先在终端初始化）: {ready_state:?}"
    );

    // 两条命令连着发：`Done` 必须各自带回正确的 id（界面靠它写结果提示）
    let _ignored = backend.dispatch(1, SemanticCmd::Refresh);
    let _ignored = backend.dispatch(
        2,
        SemanticCmd::Pin {
            room: NO_SUCH_ROOM.to_owned(),
            pinned: true,
        },
    );

    wait_for(&mut backend, &mut seen, "Done{id:1}", |evt| {
        matches!(evt, SemanticEvt::Done { id: 1, .. })
    });
    assert!(
        seen.iter()
            .any(|evt| matches!(evt, SemanticEvt::Done { id: 1, ok: true, .. })),
        "Refresh 应成功: {seen:?}"
    );
    assert!(
        seen.iter().any(|evt| matches!(evt, SemanticEvt::State { .. })),
        "Refresh 应带回一份状态: {seen:?}"
    );

    wait_for(&mut backend, &mut seen, "Done{id:2}", |evt| {
        matches!(evt, SemanticEvt::Done { id: 2, .. })
    });
    assert!(
        seen.iter()
            .any(|evt| matches!(evt, SemanticEvt::Done { id: 2, ok: false, .. })),
        "不存在的房间号应让 Pin 失败: {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|evt| matches!(evt, SemanticEvt::Error { code, .. } if code == "no_room")),
        "Pin 失败应回 no_room: {seen:?}"
    );

    drop(child);
}

//! daemon ⇄ 前端 IPC 的端到端冒烟：真起 nyarl-daemon 子进程，走 json 行帧。
//!
//! 覆盖：拉起 daemon → 读 token 连上 → 收到首个快照 → 输入帧改变状态并回推 →
//! 杀掉 daemon 后前端拿到明确的断开错误。

use nyarl::daemon::client::DaemonClient;
use nyarl::ipc::proto::{ClientMsg, DaemonMsg, KeyCodeMsg, UiSnapshot};
use nyarl::ipc::token;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const READY_TIMEOUT: Duration = Duration::from_secs(60);
const FRAME_TIMEOUT: Duration = Duration::from_secs(20);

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
    panic!(
        "daemon state file did not appear in data dir: {}",
        dir.display()
    );
}

/// 发一个按键帧。前端按键有 150ms 去抖（与进程内模式同一份代码），帧间要留间隔。
fn send_key(client: &mut DaemonClient, code: KeyCodeMsg) {
    std::thread::sleep(Duration::from_millis(200));
    client
        .send(&ClientMsg::Key {
            code,
            modifiers: 0,
        })
        .expect("send key frame");
}

fn next_snapshot(client: &mut DaemonClient) -> UiSnapshot {
    let deadline = Instant::now() + FRAME_TIMEOUT;
    while Instant::now() < deadline {
        let frames = client.poll().expect("poll daemon frames");
        for frame in frames {
            if let DaemonMsg::Snapshot(snapshot) = frame {
                return *snapshot;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("no snapshot within {FRAME_TIMEOUT:?}");
}

#[test]
fn daemon_accepts_token_round_trips_input_and_reports_disconnect() {
    let temp = tempfile::tempdir().expect("temp dir");
    let port = free_port();
    let data_dir = nyarl::brand::data_dir_for_port(port);
    let child = spawn_daemon(temp.path(), port);

    let state = wait_for_state(&temp.path().join(&data_dir));
    assert!(state.port > 0, "状态文件里带 IPC 端口");
    assert!(state.token.len() >= 32, "token 应有足够熵");
    assert!(state.pid > 0, "状态文件里带 pid");

    // 错 token 必须被拒
    let wrong = token::DaemonState {
        port: state.port,
        token: "00".repeat(state.token.len()),
        pid: state.pid,
    };
    assert!(
        DaemonClient::connect(&wrong).is_err(),
        "错误 token 不应连上"
    );

    let (mut client, first) = DaemonClient::connect(&state).expect("connect with real token");
    assert!(first.app.is_first, "全新 profile 应处于首次使用状态");
    assert_eq!(first.tui.onboarding.onboarding_step, 1, "应停在引导第一步");

    // 输入帧：粘贴文本 → daemon 状态机写入输入框 → 新快照回推
    client
        .send(&ClientMsg::Paste {
            text: "hello-ipc".to_owned(),
        })
        .expect("send paste");
    let after_paste = next_snapshot(&mut client);
    assert_eq!(
        after_paste.app.input_text, "hello-ipc",
        "输入应经 daemon 处理后回推"
    );

    // 键帧：引导第一步是语言选择，Down 把选择从 1 换到 2，再回推快照
    assert_ne!(
        after_paste.tui.onboarding.onboarding_lang_choice, 2,
        "初始语言选择不是英文"
    );
    send_key(&mut client, KeyCodeMsg::Down);
    let after_key = next_snapshot(&mut client);
    assert_eq!(
        after_key.tui.onboarding.onboarding_lang_choice, 2,
        "按键应经 daemon 状态机处理并回推"
    );

    // 连续两个 Enter：语言选定 → 昵称默认 → 走到认证选择，命令由 daemon 状态机执行
    send_key(&mut client, KeyCodeMsg::Enter);
    let step2 = next_snapshot(&mut client);
    assert_eq!(step2.tui.onboarding.onboarding_step, 2, "Enter 应推进到昵称输入");
    // 前面 Down 把语言选择切到了 English，Enter 选定后 daemon 的 l10n 切英文、快照带 lang=1
    assert_eq!(step2.lang, 1, "选定英文后语言码应为 1");

    send_key(&mut client, KeyCodeMsg::Enter);
    let step3 = next_snapshot(&mut client);
    assert_eq!(step3.tui.onboarding.onboarding_step, 3, "第二个 Enter 应推进到认证选择");
    assert!(
        !step3.app.username.is_empty(),
        "daemon 侧应已生成昵称并回推"
    );

    // daemon 退出 → 前端必须拿到明确错误
    drop(child);
    let deadline = Instant::now() + FRAME_TIMEOUT;
    let mut disconnect_error = String::new();
    while Instant::now() < deadline {
        match client.poll() {
            Ok(_) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                disconnect_error = e;
                break;
            }
        }
    }
    assert!(
        disconnect_error.contains("守护进程已退出"),
        "daemon 退出时应给出明确提示，实际: {disconnect_error:?}"
    );
    let lowered = disconnect_error.to_ascii_lowercase();
    assert!(
        !lowered.contains("nyarl") && !lowered.contains("archive"),
        "断连提示不该出现产品名，实际: {disconnect_error:?}"
    );
}

/// `shutdown` 帧让 daemon 自己退出；`--data-root` 注入的根承载全部落盘产物。
#[test]
fn shutdown_command_stops_daemon_and_keeps_paths_under_injected_root() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().join("injected-root");
    std::fs::create_dir_all(&root).expect("create injected root");
    let port = free_port();
    let data_path = root.join(nyarl::brand::data_dir_name_for_port(port));

    let mut child = Command::new(env!("CARGO_BIN_EXE_nyarl-daemon"))
        .arg("--data-root")
        .arg(&root)
        // 软件锚：本机有没有 TPM 都走同一条路径，测试才可判定
        .env("NYARL_DEVICE_ANCHOR", "software")
        .env("NYARL_PORT", port.to_string())
        // 工作目录故意不是数据根：路径只能来自 --data-root
        .current_dir(temp.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn nyarl-daemon");

    let state = wait_for_state(&data_path);
    assert!(state.token.len() >= 32, "token 应有足够熵");
    assert!(data_path.is_dir(), "数据目录应落在注入的根下");
    assert!(
        root.join(nyarl::brand::LOG_FILE_NAME).is_file(),
        "日志应落在注入的数据根下: {}",
        root.join(nyarl::brand::LOG_FILE_NAME).display()
    );
    assert!(
        root.join(nyarl::brand::SOFTWARE_ANCHOR_FILE_NAME).is_file(),
        "软件锚密钥应落在注入的数据根下"
    );
    for leaked in [
        nyarl::brand::LOG_FILE_NAME,
        nyarl::brand::SOFTWARE_ANCHOR_FILE_NAME,
    ] {
        assert!(
            !temp.path().join(leaked).exists(),
            "{leaked} 不该写进进程当前目录"
        );
    }
    assert!(
        !temp
            .path()
            .join(nyarl::brand::data_dir_name_for_port(port))
            .exists(),
        "数据目录不该出现在进程当前目录"
    );

    let (mut client, _first) = DaemonClient::connect(&state).expect("connect with real token");
    client.send(&ClientMsg::Shutdown).expect("send shutdown");

    // 优雅退出：进程自己结束且退出码为 0（不是被 kill 掉的）
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if Instant::now() >= deadline {
            _ = child.kill();
            _ = child.wait();
            panic!("daemon 未在 60s 内响应 shutdown 退出");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        status.success(),
        "shutdown 应走正常退出路径（flush 后返回 Ok），实际 {status:?}"
    );

    assert!(
        token::read_state(&data_path).is_none(),
        "daemon 退出后状态文件必须删掉"
    );
    let container = data_path.join(nyarl::brand::CONTAINER_FILE_NAME);
    let len = std::fs::metadata(&container)
        .expect("容器文件应存在")
        .len();
    assert!(
        len >= nyarl::store::container::HEADER_LEN as u64,
        "容器文件至少含头部，实际 {len} 字节"
    );

    // 同一个注入根上的软件锚仍能打开 daemon 停止后的容器：flush 落盘且锚没换。
    nyarl::auth::anchor::init(&root).expect("init anchor on injected root");
    nyarl::store::storage::AppStorage::open(&data_path.to_string_lossy())
        .expect("daemon 停止后容器应能重新打开");
}

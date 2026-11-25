//! GUI 真机联调的无头引导 / 登录驱动（脚手架，`#[ignore]`，默认不跑）。
//!
//! daemon 自己不画界面：引导页与登录页的按键都从 IPC 的 `Key` 帧进来
//! （`src/daemon/server.rs` 的 `ClientMsg::Key` → `term_ui::dispatch_terminal_key`）。
//! 所以没有终端也能把一次性的初始化走完，好让 `nyarl-gui` 之后连上同一个 daemon 截图。
//!
//! 用法（先起 daemon）：
//!
//! ```text
//! NYARL_PORT=45781 target/debug/nyarl-daemon.exe --data-root I:/K/scratch/gui-e2e2
//! NYARL_E2E_ROOT=I:/K/scratch/gui-e2e2 NYARL_E2E_PORT=45781 \
//!   cargo test --test gui_e2e_driver -- --ignored --nocapture
//! ```
//!
//! 口令只从环境变量 `NYARL_E2E_PASSPHRASE` 读，不写进任何文件与日志；只在数据根
//! 还是空白（首次使用）时才会真正建身份，已经有身份时什么也不做。

use nyarl::ipc::proto::{ClientMsg, DaemonMsg, KeyCodeMsg};
use nyarl::ipc::semantic::{SemanticCmd, SemanticEvt};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// `TuiState::debounce_any`（150ms）/ `debounce_char`（同字符 80ms）会吃掉挨太近的按键，
/// 所以每个键之间留 200ms。
const KEY_GAP: Duration = Duration::from_millis(200);

fn send(stream: &mut TcpStream, msg: &ClientMsg) {
    let line = serde_json::to_string(msg).expect("encode frame");
    stream
        .write_all(format!("{line}\n").as_bytes())
        .expect("write frame");
    stream.flush().expect("flush");
}

fn key(stream: &mut TcpStream, code: KeyCodeMsg) {
    send(stream, &ClientMsg::Key { code, modifiers: 0 });
    std::thread::sleep(KEY_GAP);
}

fn type_text(stream: &mut TcpStream, text: &str) {
    for ch in text.chars() {
        key(stream, KeyCodeMsg::Char(ch));
    }
}

#[test]
#[ignore = "需要先起 daemon；真机联调用，默认不跑"]
fn onboard_a_fresh_data_root_and_unlock_it() {
    let root = PathBuf::from(std::env::var("NYARL_E2E_ROOT").expect("NYARL_E2E_ROOT"));
    let passphrase = std::env::var("NYARL_E2E_PASSPHRASE").expect("NYARL_E2E_PASSPHRASE");

    // 端口从状态文件取：daemon 以配置文件里的端口为准，环境变量不一定生效。
    // 状态目录按目录名的数字后缀找（一个数据根可以有多个端口的目录）。
    let state_dir = std::fs::read_dir(&root)
        .expect("数据根")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("data-") && path.join("state.json").is_file())
        })
        .expect("daemon 状态目录（daemon 起了吗？）");
    let state = nyarl::ipc::token::read_state(&state_dir).expect("daemon 状态文件");
    let port = state.port;

    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect daemon");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    send(
        &mut stream,
        &ClientMsg::Hello {
            token: state.token.clone(),
            kind: Some("semantic".to_owned()),
        },
    );

    // 语言 → 中文（直接回车）；昵称；口令；PIN 跳过；确认
    key(&mut stream, KeyCodeMsg::Enter);
    type_text(&mut stream, "e2e-tester");
    key(&mut stream, KeyCodeMsg::Enter);
    type_text(&mut stream, &passphrase);
    key(&mut stream, KeyCodeMsg::Enter);
    // Argon2id 派生 + 身份落盘要几秒
    std::thread::sleep(Duration::from_secs(8));
    key(&mut stream, KeyCodeMsg::Enter);
    key(&mut stream, KeyCodeMsg::Enter);
    std::thread::sleep(Duration::from_secs(2));

    // 用 Refresh 拿一份状态：有 peer id 就说明身份已建好、存储已解锁
    send(
        &mut stream,
        &ClientMsg::Cmd {
            id: 1,
            cmd: SemanticCmd::Refresh,
        },
    );
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut line = String::new();
    let mut peer_id = None;
    while Instant::now() < deadline && peer_id.is_none() {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            continue;
        }
        let Ok(DaemonMsg::Evt(evt)) = serde_json::from_str::<DaemonMsg>(line.trim_end()) else {
            continue;
        };
        if let SemanticEvt::State { state } = *evt {
            peer_id = Some(state.peer_id);
        }
    }
    let peer_id = peer_id.expect("等不到 State");
    assert!(
        !peer_id.is_empty(),
        "身份没建起来：引导按键没走完（看 daemon 日志）"
    );
    println!("identity ready: peer_id 长度 {}", peer_id.len());
}

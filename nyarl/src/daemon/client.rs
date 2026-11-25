//! 前端侧：读 token、拉起 daemon（若未运行）、收发 JSON 行帧。

use crate::ipc::proto::{ClientMsg, DaemonMsg, UiSnapshot};
use crate::ipc::token::{self, DaemonState};
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// daemon 进程没了：给用户看的提示（前端据此退出并说明原因）
fn daemon_gone() -> String {
    "守护进程已退出（连接断开），重新启动会自动拉起".to_owned()
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 就绪等待上限：daemon 要打开存储、起 Tor 后台任务
const SPAWN_TIMEOUT: Duration = Duration::from_secs(30);

pub struct DaemonClient {
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl DaemonClient {
    /// 连接已运行的 daemon，完成握手并取回首个状态快照
    ///
    /// # Errors
    ///
    /// 连接失败、认证失败或对方在握手完成前断开时返回错误。
    pub fn connect(state: &DaemonState) -> Result<(Self, UiSnapshot), String> {
        let mut client = Self::open(state, None)?;

        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        while Instant::now() < deadline {
            for frame in client.poll()? {
                match frame {
                    DaemonMsg::Snapshot(snapshot) => return Ok((client, *snapshot)),
                    DaemonMsg::Error { message } => return Err(format!("daemon 拒绝连接: {message}")),
                    DaemonMsg::Exit { message } => {
                        return Err(format!("daemon 结束会话: {message}"))
                    }
                    DaemonMsg::Ready => {}
                    // 镜像客户端不认语义事件：语义通道的帧到这里直接丢
                    DaemonMsg::Evt(_) => {}
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err("等待 daemon 首个快照超时".to_owned())
    }

    /// 语义通道：连上并按契约 §2.2 发 `Hello { kind: Some("semantic") }`。
    ///
    /// 不等首个快照：语义客户端的第一帧是 `Evt(Ready { state })`，由调用方的读循环收。
    ///
    /// # Errors
    ///
    /// 连接失败或首帧写不出去时返回错误。
    pub fn connect_semantic(state: &DaemonState) -> Result<Self, String> {
        Self::open(state, Some("semantic"))
    }

    /// 建连、设置读写超时、写下首帧 `Hello`。
    ///
    /// `kind` 决定这条连接走哪条通道（`None` = 镜像，`Some("semantic")` = 语义）。
    fn open(state: &DaemonState, kind: Option<&str>) -> Result<Self, String> {
        let stream = TcpStream::connect(("127.0.0.1", state.port))
            .map_err(|e| format!("连接 127.0.0.1:{} 失败: {e}", state.port))?;
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .map_err(|e| format!("设置读超时失败: {e}"))?;
        stream
            .set_nodelay(true)
            .map_err(|e| format!("设置 no-delay 失败: {e}"))?;

        let mut client = Self {
            stream,
            buffer: Vec::new(),
        };
        client.send(&ClientMsg::Hello {
            token: state.token.clone(),
            kind: kind.map(str::to_owned),
        })?;
        Ok(client)
    }

    /// 尝试确认某份状态文件背后是否真有 daemon 在跑
    #[must_use]
    pub fn probe(state: &DaemonState) -> bool {
        let Ok(stream) = TcpStream::connect(("127.0.0.1", state.port)) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        let mut stream = stream;
        let hello = serde_json::to_vec(&ClientMsg::Hello {
            token: state.token.clone(),
            kind: None,
        })
        .unwrap_or_default();
        let mut frame = hello;
        frame.push(b'\n');
        if stream.write_all(&frame).is_err() {
            return false;
        }
        let mut buf = [0u8; 64];
        matches!(stream.read(&mut buf), Ok(n) if n > 0)
    }

    /// 读走所有已到达的帧；EOF / 连接被重置都视为「daemon 已退出」
    ///
    /// # Errors
    ///
    /// 连接被对端关闭、读写失败或帧无法解析时返回错误。
    pub fn poll(&mut self) -> Result<Vec<DaemonMsg>, String> {
        let mut chunk = [0u8; 65536];
        for _ in 0..64 {
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(daemon_gone()),
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                    break;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                // daemon 进程被结束：Windows 给 WSAECONNRESET，Unix 给 EOF/EPIPE
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::UnexpectedEof
                            | ErrorKind::BrokenPipe
                    ) =>
                {
                    return Err(daemon_gone());
                }
                Err(e) => return Err(format!("读 daemon 帧失败: {e}")),
            }
        }

        let mut frames = Vec::new();
        while let Some(position) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=position).collect();
            let text = String::from_utf8_lossy(&line[..line.len().saturating_sub(1)]);
            let trimmed = text.trim_end_matches('\r').trim();
            if trimmed.is_empty() {
                continue;
            }
            frames.push(
                serde_json::from_str::<DaemonMsg>(trimmed)
                    .map_err(|e| format!("解析 daemon 帧失败: {e}"))?,
            );
        }
        Ok(frames)
    }

    /// 发送一帧
    ///
    /// # Errors
    ///
    /// 写失败时返回错误。
    pub fn send(&mut self, msg: &ClientMsg) -> Result<(), String> {
        let mut payload =
            serde_json::to_vec(msg).map_err(|e| format!("编码前端帧失败: {e}"))?;
        payload.push(b'\n');
        self.stream
            .write_all(&payload)
            .map_err(|e| format!("写 daemon 帧失败: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("刷新 daemon 帧失败: {e}"))
    }

    /// 连接 daemon；未运行时拉起并等待就绪
    ///
    /// # Errors
    ///
    /// 拉不起来或在超时内没就绪时返回错误。
    pub fn connect_or_spawn(port: u16) -> Result<(Self, UiSnapshot), String> {
        let data_path = data_dir(port);
        if let Some(state) = token::read_state(&data_path) {
            if let Ok(ready) = Self::connect(&state) {
                return Ok(ready);
            }
        }

        spawn_daemon(port)?;
        eprintln!("正在等待守护进程就绪…");

        let deadline = Instant::now() + SPAWN_TIMEOUT;
        let mut last_error = String::from("状态文件未出现");
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
            let Some(state) = token::read_state(&data_path) else {
                continue;
            };
            match Self::connect(&state) {
                Ok(ready) => return Ok(ready),
                Err(e) => last_error = e,
            }
        }
        Err(format!("守护进程未在 {SPAWN_TIMEOUT:?} 内就绪: {last_error}"))
    }
}

fn data_dir(port: u16) -> PathBuf {
    PathBuf::from(crate::daemon::data_dir_for_port(port))
}

pub(crate) fn daemon_exe() -> PathBuf {
    if let Ok(current) = std::env::current_exe() {
        let sibling =
            current.with_file_name(format!("nyarl-daemon{}", std::env::consts::EXE_SUFFIX));
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("nyarl-daemon")
}

/// 拉起 daemon：数据根与 `--data-root` 都从 [`crate::brand`] 取，端口走 `NYARL_PORT`。
///
/// 前端（TUI 与 GUI）共用这一份启动逻辑，不各写一份。
pub(crate) fn spawn_daemon(port: u16) -> Result<(), String> {
    let exe = daemon_exe();
    let mut command = std::process::Command::new(&exe);
    // 显式把数据根交给 daemon：不依赖子进程的工作目录，也不依赖环境继承。
    command
        .arg("--data-root")
        .arg(crate::brand::data_root())
        .env(crate::brand::DATA_ROOT_ENV, crate::brand::data_root())
        .env("NYARL_PORT", port.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        // CREATE_NO_WINDOW：后台常驻，不抢前台控制台
        command.creation_flags(0x0800_0000);
    }
    command
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("启动 {} 失败: {e}", exe.display()))
}


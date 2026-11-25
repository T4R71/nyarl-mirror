//! C ABI 骨架（移动端外壳用）：daemon 跑在宿主进程的后台线程里。
//!
//! 外壳只驱动五个函数：`nl_start` / `nl_feed` / `nl_poll` / `nl_stop` / `nl_free`
//! （外加只读的 `nl_version`）。帧格式与现有本地 IPC 完全一致：就是
//! [`crate::ipc::proto`] 里换行分隔的 JSON 帧。`nl_feed` 把一帧写进 daemon 自己的
//! IPC 端点，`nl_poll` 从同一条连接取回一帧——这条连接与 TUI 前端走的是同一份代码
//! 路径（同一个监听器、同一次 token 校验、同一份长度校验），FFI 不新增协议。
//!
//! ## 线程模型
//!
//! - `nl_start` 拉起的线程名是 `nyarl-daemon`，事件循环、网络、存储都在它里跑；
//! - 导出函数之间用一把 [`Mutex`] 串行化：任意线程都能调，但同一时刻只有一个在跑；
//! - 跨线程只传帧字节，不传 `App` / `TuiState` / 闭包；
//! - 空指针、长度 0、超长帧都在 C 边界返回错误码；panic 一律转成 [`NL_E_INTERNAL`]，
//!   不展开进 C 调用方。

use crate::ipc::proto::{ClientMsg, DaemonMsg, MAX_FRAME_BYTES};
use crate::ipc::token::{self, DaemonState};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::ffi::{c_char, CStr};
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::TcpStream;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

// ── 错误码 ──

/// 成功。
pub const NL_OK: i32 = 0;
/// 指针为空（`data_root` / `bytes` / `buf` / `out_len`）。
pub const NL_E_NULL: i32 = -1;
/// 长度或内容为空。
pub const NL_E_EMPTY: i32 = -2;
/// 帧超过 [`NL_MAX_FRAME_BYTES`]。
pub const NL_E_TOO_LARGE: i32 = -3;
/// 帧不是合法的 [`ClientMsg`]（与 daemon 的解析同源）。
pub const NL_E_BAD_FRAME: i32 = -4;
/// daemon 没在跑：先调 `nl_start`。
pub const NL_E_NOT_STARTED: i32 = -5;
/// daemon 已在跑：先 `nl_stop` 再重启。
pub const NL_E_ALREADY_STARTED: i32 = -6;
/// 缓冲装不下一帧；`*out_len` 给出所需字节数，帧仍在队列里。
pub const NL_E_BUFFER_TOO_SMALL: i32 = -7;
/// `nl_poll` 在 [`POLL_TIMEOUT`] 内没等到帧。
pub const NL_E_TIMEOUT: i32 = -8;
/// IPC 连接读写失败（daemon 已退出等）。
pub const NL_E_IO: i32 = -9;
/// daemon 没能在 [`START_TIMEOUT`] 内就绪，或启动线程直接失败。
pub const NL_E_START_FAILED: i32 = -10;
/// 内部错误（被挡在 C 边界的 panic、线程 join 失败）。
pub const NL_E_INTERNAL: i32 = -11;

// ── 上限与超时 ──

/// FFI 侧单帧上限：1 MiB。
///
/// IPC 自身（[`MAX_FRAME_BYTES`] = 8 MiB）更宽，这里按移动端外壳的帧都很小的前提
/// 收紧；超出的在进 daemon 之前就被拒。
pub const NL_MAX_FRAME_BYTES: usize = 1024 * 1024;
const _: () = assert!(NL_MAX_FRAME_BYTES <= MAX_FRAME_BYTES);

/// daemon 从拉起线程到 IPC 可用（写完状态文件 + 握手成功）的上限。
pub const START_TIMEOUT: Duration = Duration::from_secs(30);
/// `nl_poll` 等一帧的上限；到点返回 [`NL_E_TIMEOUT`]。
pub const POLL_TIMEOUT: Duration = Duration::from_millis(2000);
/// 等待 `nl_start` 握手时的上限（daemon 已经回过 hello）。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 单次 socket 读的超时，用来让 `nl_poll` 的 deadline 能按时生效。
const READ_TIMEOUT: Duration = Duration::from_millis(50);
/// 单次 socket 写的超时，避免对端不收时永久阻塞。
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

// ── 帧字节 ──

/// 与宿主内 daemon 的 IPC 连接：只传帧字节。
struct Link {
    stream: TcpStream,
    /// 已切好、还没交给调用方的完整帧（按到达顺序）。
    frames: VecDeque<Vec<u8>>,
    /// 已读到、还没凑成一行的尾巴。
    tail: Vec<u8>,
}

impl Link {
    /// 连上 daemon 的 IPC 端点并完成 token 握手；`ready` 帧被吃掉，其余帧留在队列里。
    fn connect(state: &DaemonState) -> Result<Self, String> {
        let stream = TcpStream::connect(("127.0.0.1", state.port))
            .map_err(|e| format!("连接 IPC 127.0.0.1:{} 失败: {e}", state.port))?;
        stream
            .set_read_timeout(Some(READ_TIMEOUT))
            .map_err(|e| format!("设置读超时失败: {e}"))?;
        stream
            .set_write_timeout(Some(WRITE_TIMEOUT))
            .map_err(|e| format!("设置写超时失败: {e}"))?;
        stream
            .set_nodelay(true)
            .map_err(|e| format!("设置 no-delay 失败: {e}"))?;

        let mut link = Self {
            stream,
            frames: VecDeque::new(),
            tail: Vec::new(),
        };
        let hello = serde_json::to_vec(&ClientMsg::Hello {
            token: state.token.clone(),
            kind: None,
        })
        .map_err(|e| format!("编码 hello 帧失败: {e}"))?;
        link.write_frame(&hello)?;
        link.await_ready()?;
        Ok(link)
    }

    /// 等 daemon 的第一帧并校验它就是 `ready`。
    fn await_ready(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        loop {
            self.pump()?;
            if !self.frames.is_empty() {
                break;
            }
            if Instant::now() >= deadline {
                return Err("等待 daemon ready 帧超时".to_owned());
            }
        }
        let Some(first) = self.frames.pop_front() else {
            return Err("ready 帧丢失".to_owned());
        };
        match serde_json::from_slice::<DaemonMsg>(&first) {
            Ok(DaemonMsg::Ready) => Ok(()),
            Ok(DaemonMsg::Error { message }) => Err(format!("daemon 拒绝连接: {message}")),
            Ok(other) => Err(format!("daemon 首帧不是 ready: {other:?}")),
            Err(e) => Err(format!("解析 daemon 首帧失败: {e}")),
        }
    }

    /// 读一次 socket，把凑成行的帧放进 `frames`（与 `DaemonClient::poll` 同一套切法）。
    fn pump(&mut self) -> Result<(), String> {
        let mut chunk = [0u8; 16 * 1024];
        match self.stream.read(&mut chunk) {
            Ok(0) => return Err("daemon IPC 连接已关闭".to_owned()),
            Ok(n) => self.tail.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(format!("读 daemon 帧失败: {e}")),
        }
        while let Some(position) = self.tail.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.tail.drain(..=position).collect();
            let line = strip_newline(&line);
            if !line.is_empty() {
                self.frames.push_back(line.to_vec());
            }
        }
        // 一直没有换行说明对端在灌一个超大帧：别让它无界增长。
        if self.tail.len() > MAX_FRAME_BYTES {
            return Err("daemon 帧超过 IPC 上限".to_owned());
        }
        Ok(())
    }

    /// 写一帧：帧字节原样写出，后面补一个换行（与 IPC 的行切分一致）。
    fn write_frame(&mut self, frame: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(frame)
            .and_then(|()| self.stream.write_all(b"\n"))
            .and_then(|()| self.stream.flush())
            .map_err(|e| format!("写 daemon 帧失败: {e}"))
    }
}

/// 去掉行尾的 `\n` 与紧邻的 `\r`，其余字节不动。
fn strip_newline(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

// ── 全局状态 ──

/// 宿主内 daemon 的后台线程。
struct Daemon {
    join: Option<std::thread::JoinHandle<()>>,
    /// 线程里的退出结果：`None` = 还在跑。
    outcome: Arc<Mutex<Option<Result<(), String>>>>,
}

impl Daemon {
    /// 等后台线程结束；重复调用是空操作。
    fn join_thread(&mut self) {
        if let Some(join) = self.join.take() {
            if join.join().is_err() {
                crate::dlog!("[ffi] daemon 线程 join 失败");
            }
        }
    }
}

/// 一次启动的全部状态：数据根、daemon 线程、IPC 连接。
struct FfiState {
    #[allow(dead_code)]
    root: PathBuf,
    daemon: Daemon,
    link: Link,
}

/// 全局状态。`None` = 没启动（`nl_free` 之后、`nl_start` 之前）。
static STATE: OnceLock<Mutex<Option<FfiState>>> = OnceLock::new();

fn slot() -> &'static Mutex<Option<FfiState>> {
    STATE.get_or_init(|| Mutex::new(None))
}

/// 把 C 边界上的 panic 挡在这里：任何展开都换成 [`NL_E_INTERNAL`]。
fn guard<F: FnOnce() -> i32>(body: F) -> i32 {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(code) => code,
        Err(_) => NL_E_INTERNAL,
    }
}

/// 在数据根下找回本进程刚写下的 daemon 状态文件（端口 + token + pid）。
///
/// daemon 的端口来自它自己读的配置，这里不猜端口：按数据目录前缀找，再按 pid 认领。
fn find_state(root: &Path) -> Option<DaemonState> {
    let pid = std::process::id();
    for entry in std::fs::read_dir(root).ok()?.flatten() {
        let name = entry.file_name();
        if !name
            .to_string_lossy()
            .starts_with(crate::brand::DATA_DIR_PREFIX)
        {
            continue;
        }
        if let Some(state) = token::read_state(&entry.path()) {
            if state.pid == pid {
                return Some(state);
            }
        }
    }
    None
}

// ── 导出函数 ──

/// 在后台线程启动 daemon（事件循环 + 网络 + 存储），就绪后返回 [`NL_OK`]。
///
/// `data_root` 是数据根目录（daemon 的容器、状态文件、设备锚都拼在它下面）；目录
/// 不存在会被创建。数据根在进程内只装一次（见 [`crate::brand::set_data_root`]），
/// 之后再调 `nl_start` 换根无效。
///
/// 返回值：[`NL_OK`] / [`NL_E_NULL`] / [`NL_E_EMPTY`] / [`NL_E_ALREADY_STARTED`] /
/// [`NL_E_START_FAILED`] / [`NL_E_INTERNAL`]。
///
/// # Safety
///
/// `data_root` 必须是以 `\0` 结尾的合法 C 字符串，且在调用期间保持有效。
#[no_mangle]
pub unsafe extern "C" fn nl_start(data_root: *const c_char) -> i32 {
    guard(|| {
        if data_root.is_null() {
            return NL_E_NULL;
        }
        let root = PathBuf::from(
            // SAFETY: 调用方契约（见上方 Safety 段）要求非空且以 \0 结尾、调用期间有效。
            unsafe { CStr::from_ptr(data_root) }
                .to_string_lossy()
                .into_owned(),
        );
        if root.as_os_str().is_empty() {
            return NL_E_EMPTY;
        }
        if slot().lock().is_some() {
            return NL_E_ALREADY_STARTED;
        }
        if let Err(e) = std::fs::create_dir_all(&root) {
            crate::dlog!("[ffi] 建数据根失败 {}: {e}", root.display());
            return NL_E_START_FAILED;
        }

        crate::brand::set_data_root(&root);
        std::env::set_var(crate::brand::DATA_ROOT_ENV, &root);
        crate::network::secure::secure_init();
        // 同一进程内重启：上一次 nl_stop 置上的停止位必须清掉，否则新 daemon 一进
        // 事件循环就退出。
        crate::daemon::server::reset_shutdown_state();

        let outcome: Arc<Mutex<Option<Result<(), String>>>> = Arc::new(Mutex::new(None));
        let thread_outcome = Arc::clone(&outcome);
        let join = match std::thread::Builder::new()
            .name("nyarl-daemon".to_owned())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(crate::daemon::server::run))
                    .unwrap_or_else(|_| Err("daemon 事件循环 panic".to_owned()));
                if let Err(error) = &result {
                    crate::dlog!("[ffi] daemon 退出: {error}");
                }
                *thread_outcome.lock() = Some(result);
            }) {
            Ok(handle) => handle,
            Err(e) => {
                crate::dlog!("[ffi] 拉起 daemon 线程失败: {e}");
                return NL_E_START_FAILED;
            }
        };

        let mut daemon = Daemon {
            join: Some(join),
            outcome,
        };
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            let exited = daemon.outcome.lock().clone();
            if let Some(result) = exited {
                match result {
                    Err(e) => crate::dlog!("[ffi] daemon 启动失败: {e}"),
                    Ok(()) => crate::dlog!("[ffi] daemon 在就绪前就退出了"),
                }
                daemon.join_thread();
                return NL_E_START_FAILED;
            }
            if let Some(state) = find_state(&root) {
                match Link::connect(&state) {
                    Ok(link) => {
                        *slot().lock() = Some(FfiState {
                            root,
                            daemon,
                            link,
                        });
                        crate::dlog!("[ffi] daemon 就绪，IPC 端口 {}", state.port);
                        return NL_OK;
                    }
                    Err(e) => crate::dlog!("[ffi] IPC 握手未完成: {e}"),
                }
            }
            if Instant::now() >= deadline {
                crate::dlog!("[ffi] daemon 未在 {START_TIMEOUT:?} 内就绪");
                crate::daemon::server::request_shutdown("FFI start timeout");
                daemon.join_thread();
                return NL_E_START_FAILED;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    })
}

/// 把一帧请求喂给宿主内 daemon。
///
/// `bytes` 是**一帧**的字节（换行分隔 JSON 帧的帧体，不带行尾也可）。长度上限
/// [`NL_MAX_FRAME_BYTES`]；内容必须能按 [`ClientMsg`] 解析（与 daemon 用的是同一个
/// serde 类型），否则在写过 socket 之前就报 [`NL_E_BAD_FRAME`]。字节在返回前已经
/// 写完，调用方可以立刻复用缓冲。
///
/// 返回值：[`NL_OK`] / [`NL_E_NULL`] / [`NL_E_EMPTY`] / [`NL_E_TOO_LARGE`] /
/// [`NL_E_BAD_FRAME`] / [`NL_E_NOT_STARTED`] / [`NL_E_IO`] / [`NL_E_INTERNAL`]。
///
/// # Safety
///
/// `bytes` 必须指向至少 `len` 个可读字节。
#[no_mangle]
pub unsafe extern "C" fn nl_feed(bytes: *const u8, len: usize) -> i32 {
    guard(|| {
        if bytes.is_null() {
            return NL_E_NULL;
        }
        if len == 0 {
            return NL_E_EMPTY;
        }
        if len > NL_MAX_FRAME_BYTES {
            return NL_E_TOO_LARGE;
        }
        // SAFETY: 调用方契约（见上方 Safety 段）保证 bytes 指向至少 len 个可读字节。
        let frame = strip_newline(unsafe { std::slice::from_raw_parts(bytes, len) });
        if frame.is_empty() {
            return NL_E_EMPTY;
        }
        if serde_json::from_slice::<ClientMsg>(frame).is_err() {
            return NL_E_BAD_FRAME;
        }
        let mut guard = slot().lock();
        let Some(state) = guard.as_mut() else {
            return NL_E_NOT_STARTED;
        };
        match state.link.write_frame(frame) {
            Ok(()) => NL_OK,
            Err(e) => {
                crate::dlog!("[ffi] nl_feed: {e}");
                NL_E_IO
            }
        }
    })
}

/// 取出一帧响应。
///
/// 帧被拷进调用方给的 `buf`（容量 `cap` 字节），实际长度写进 `*out_len`；**不补
/// `\0`**，也不截断。装不下时返回 [`NL_E_BUFFER_TOO_SMALL`]，此时 `*out_len` 是这帧
/// 真正需要的字节数，帧仍留在队列里，用同样或更大的缓冲再调一次就能拿到。
/// `cap` 为 0 时对非空帧恒为 `NL_E_BUFFER_TOO_SMALL`。
///
/// 队列空时最多等 [`POLL_TIMEOUT`]，等不到返回 [`NL_E_TIMEOUT`]。
///
/// 返回值：[`NL_OK`] / [`NL_E_NULL`] / [`NL_E_BUFFER_TOO_SMALL`] / [`NL_E_TIMEOUT`] /
/// [`NL_E_NOT_STARTED`] / [`NL_E_IO`] / [`NL_E_INTERNAL`]。
///
/// # Safety
///
/// `buf` 必须指向至少 `cap` 个可写字节，`out_len` 必须指向一个可写的 `usize`。
#[no_mangle]
pub unsafe extern "C" fn nl_poll(buf: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
    guard(|| {
        if buf.is_null() || out_len.is_null() {
            return NL_E_NULL;
        }
        let mut guard = slot().lock();
        let Some(state) = guard.as_mut() else {
            return NL_E_NOT_STARTED;
        };
        let deadline = Instant::now() + POLL_TIMEOUT;
        loop {
            if !state.link.frames.is_empty() {
                return deliver(&mut state.link.frames, buf, cap, out_len);
            }
            if Instant::now() >= deadline {
                return NL_E_TIMEOUT;
            }
            if let Err(e) = state.link.pump() {
                crate::dlog!("[ffi] nl_poll: {e}");
                return NL_E_IO;
            }
        }
    })
}

/// 把队首帧拷进调用方缓冲；装不下就原样留在队里，只回报所需长度。
fn deliver(frames: &mut VecDeque<Vec<u8>>, buf: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
    let Some(frame) = frames.front() else {
        return NL_E_TIMEOUT;
    };
    if frame.len() > cap {
        unsafe { out_len.write(frame.len()) };
        return NL_E_BUFFER_TOO_SMALL;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
        out_len.write(frame.len());
    }
    frames.pop_front();
    NL_OK
}

/// 触发优雅停止（flush 容器、关网络），阻塞到 daemon 线程结束。
///
/// 没在跑时直接返回 [`NL_OK`]（幂等）。停止之后 `nl_start` 可以再拉一次。
///
/// 返回值：[`NL_OK`] / [`NL_E_INTERNAL`]。
#[no_mangle]
pub extern "C" fn nl_stop() -> i32 {
    guard(|| {
        // 先把状态从全局槽里摘出来：join 期间不持锁，别的线程调用会看到「没在跑」。
        let Some(mut state) = slot().lock().take() else {
            return NL_OK;
        };
        crate::daemon::server::request_shutdown("FFI stop");
        // 先断开 IPC 连接，daemon 的连接任务看到 EOF 就收尾。
        drop(state.link);
        state.daemon.join_thread();
        NL_OK
    })
}

/// 释放全局状态；可重复调用，没启动时是空操作。
///
/// 等价于「先 `nl_stop`，再把槽清空」。数据根（进程级）不会被重置。
#[no_mangle]
pub extern "C" fn nl_free() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = nl_stop();
        *slot().lock() = None;
    }));
}

/// 静态版本串（`CARGO_PKG_VERSION`，`\0` 结尾）。
///
/// 指向进程级静态数据，调用方不要释放，生命周期覆盖整个进程。
#[no_mangle]
pub extern "C" fn nl_version() -> *const c_char {
    static VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");
    VERSION.as_ptr().cast()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: &[u8] = br#"{"t":"clipboard","result":null}"#;

    #[test]
    fn feed_rejects_null_empty_and_oversized_input() {
        assert_eq!(unsafe { nl_feed(std::ptr::null(), 4) }, NL_E_NULL);
        assert_eq!(unsafe { nl_feed(FRAME.as_ptr(), 0) }, NL_E_EMPTY);
        let oversized = vec![b' '; NL_MAX_FRAME_BYTES + 1];
        assert_eq!(
            unsafe { nl_feed(oversized.as_ptr(), oversized.len()) },
            NL_E_TOO_LARGE,
            "超过 1 MiB 的帧必须在进 daemon 之前被拒"
        );
    }

    #[test]
    fn feed_rejects_frames_the_daemon_cannot_parse() {
        let garbage = b"not json";
        assert_eq!(unsafe { nl_feed(garbage.as_ptr(), garbage.len()) }, NL_E_BAD_FRAME);
        let unknown = br#"{"t":"no_such_frame"}"#;
        assert_eq!(
            unsafe { nl_feed(unknown.as_ptr(), unknown.len()) },
            NL_E_BAD_FRAME,
            "未知的 t 与 daemon 一样解析失败，不能在 C 边界放行"
        );
    }

    #[test]
    fn frames_are_accepted_without_a_running_daemon() {
        // 校验在查「有没有启动」之前：帧合法就该报到 NOT_STARTED，而不是 BAD_FRAME。
        assert_eq!(unsafe { nl_feed(FRAME.as_ptr(), FRAME.len()) }, NL_E_NOT_STARTED);
    }

    #[test]
    fn poll_rejects_null_pointers() {
        let mut buf = [0u8; 32];
        let mut len = 0usize;
        assert_eq!(
            unsafe { nl_poll(std::ptr::null_mut(), buf.len(), &mut len) },
            NL_E_NULL
        );
        assert_eq!(
            unsafe { nl_poll(buf.as_mut_ptr(), buf.len(), std::ptr::null_mut()) },
            NL_E_NULL
        );
        assert_eq!(
            unsafe { nl_poll(buf.as_mut_ptr(), buf.len(), &mut len) },
            NL_E_NOT_STARTED
        );
    }

    #[test]
    fn poll_reports_the_required_length_and_keeps_the_frame() {
        let mut frames: VecDeque<Vec<u8>> = VecDeque::new();
        frames.push_back(b"{\"t\":\"ready\"}".to_vec());
        let mut buf = [0u8; 4];
        let mut len = 0usize;
        assert_eq!(
            deliver(&mut frames, buf.as_mut_ptr(), buf.len(), &mut len),
            NL_E_BUFFER_TOO_SMALL,
            "缓冲不足要报明确错误，不能截断"
        );
        assert_eq!(len, 13, "out_len 回报这一帧真正的长度");
        assert_eq!(frames.len(), 1, "装不下的帧必须留在队里");

        let mut big = [0u8; 32];
        assert_eq!(
            deliver(&mut frames, big.as_mut_ptr(), big.len(), &mut len),
            NL_OK
        );
        assert_eq!(&big[..len], b"{\"t\":\"ready\"}");
        assert!(frames.is_empty(), "交出去的帧必须出队");
    }

    #[test]
    fn poll_into_zero_capacity_buffer_needs_the_full_frame() {
        let mut frames: VecDeque<Vec<u8>> = VecDeque::new();
        frames.push_back(FRAME.to_vec());
        let mut buf = [0u8; 1];
        let mut len = 0usize;
        assert_eq!(
            deliver(&mut frames, buf.as_mut_ptr(), 0, &mut len),
            NL_E_BUFFER_TOO_SMALL
        );
        assert_eq!(len, FRAME.len());
    }

    #[test]
    fn stop_and_free_are_repeatable_without_a_start() {
        nl_free();
        assert_eq!(nl_stop(), NL_OK, "没启动时 stop 是幂等成功");
        assert_eq!(nl_stop(), NL_OK);
        nl_free();
        nl_free();
        assert_eq!(unsafe { nl_start(std::ptr::null()) }, NL_E_NULL);
        assert_eq!(nl_stop(), NL_OK);
    }

    #[test]
    fn version_is_a_static_c_string() {
        let version = unsafe { CStr::from_ptr(nl_version()) };
        assert_eq!(version.to_str().expect("utf-8 version"), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn newline_terminated_frames_are_trimmed_not_doubled() {
        assert_eq!(strip_newline(b"{\"t\":\"bye\"}\n"), b"{\"t\":\"bye\"}");
        assert_eq!(strip_newline(b"{\"t\":\"bye\"}\r\n"), b"{\"t\":\"bye\"}");
        assert_eq!(strip_newline(b"{\"t\":\"bye\"}"), b"{\"t\":\"bye\"}");
    }
}

//! `--board` 群聊主路径的端到端覆盖：真端口、真 TLS、真进程。
//!
//! 中继跑在测试进程内（[`nyarl::network::board::serve_at`]，自签证书 + 固定指纹），
//! 客户端跑 `nyarl` 二进制（`CARGO_BIN_EXE_nyarl`）的 `group create` /
//! `group join-code` / `group open`，两边全部经真实 TCP 与 TLS 握手。
//!
//! 覆盖：建房、凭邀请码入群、房主发文字成员收到、成员离线期间的中继暂存与重连补投、
//! 中继用同一数据目录重启后待投仍在，并且双方还能继续收发。

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 每一步等待的上限：超时就带诊断失败，不让 CI 悬挂。
const WAIT: Duration = Duration::from_secs(30);
/// `/quit` 之后等进程干净退出的宽限。
const QUIT_WAIT: Duration = Duration::from_secs(15);

/// 挑一个能 bind 的高位端口。
///
/// 本机实测：低位段端口（如 1522）即使已有监听者，跨进程回环连接也会被直接丢弃，
/// 客户端只能报 os error 10060 并等 20 秒超时；高位段（如 16789）同样的代码就正常。
/// 所以不从系统动态段里随手拿端口，只在 20000–59999 里挑一个现在能 bind 的。
fn free_addr() -> SocketAddr {
    let mut state = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| d.subsec_nanos() as u64)
        | 1;
    for _ in 0..256 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let port = 20_000 + (state >> 33) % 40_000;
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port as u16)) {
            let addr = listener.local_addr().expect("读本地地址失败");
            drop(listener);
            return addr;
        }
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("取一个空闲端口失败");
    let addr = listener.local_addr().expect("读本地地址失败");
    drop(listener);
    addr
}

fn port_open(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

/// 中继的 TLS 引脚：从它落盘的自签证书算出来，客户端拿它校验对端（真 TLS，不是明文直连）。
fn relay_pin(relay_root: &Path) -> String {
    let cert = relay_root.join("board-relay").join("cert.der");
    let der =
        std::fs::read(&cert).unwrap_or_else(|e| panic!("读不到中继证书 {}：{e}", cert.display()));
    let fingerprint = nyarl::network::tls::fingerprint_from_certificate_der(
        &der,
        nyarl::network::tls::FingerprintAlgorithm::Sha256,
    );
    nyarl::network::tls::FingerprintSet::single(fingerprint).format_hex()
}

/// 中继任务句柄的共享槽。
///
/// 句柄放在 [`Mutex`] 里而不是被谁独占，是因为客户端的失败信息也要读它：
/// 只有知道中继是活着还是已经退出，才能说清「等不到输出」到底是谁的问题。
/// 取退出结果要 `block_on` 掉句柄（`block_on` 消费它），所以句柄只取得走一次。
#[derive(Clone)]
struct RelayProbe {
    handle: Arc<Mutex<Option<tokio::task::JoinHandle<Result<(), String>>>>>,
}

impl RelayProbe {
    fn new(handle: tokio::task::JoinHandle<Result<(), String>>) -> Self {
        Self {
            handle: Arc::new(Mutex::new(Some(handle))),
        }
    }

    /// 中继已退出就取回它的退出结果，仍在运行就照实说。
    fn relay_status(&self, rt: &tokio::runtime::Runtime) -> String {
        let handle = {
            let mut slot = self
                .handle
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some(handle) = slot.as_ref() {
                if !handle.is_finished() {
                    return "中继仍在运行".to_owned();
                }
            }
            slot.take()
        };
        let Some(handle) = handle else {
            return "中继已退出：<退出结果已被读取>".to_owned();
        };
        match rt.block_on(handle) {
            Ok(Ok(())) => "中继已退出：Ok(())".to_owned(),
            Ok(Err(message)) => format!("中继已退出：Err({message})"),
            Err(error) => format!("中继已退出：Err(中继任务失败：{error})"),
        }
    }

    /// abort 掉 accept 循环并等任务真的结束（端口要放掉，后面的重启才成立）。
    fn abort(&self, rt: &tokio::runtime::Runtime) {
        let handle = self
            .handle
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.abort();
            let _ = rt.block_on(handle);
        }
    }
}

/// 进程内的中继任务。停掉它就是 abort 掉 accept 循环，等价于中继换一次进程。
struct Relay {
    probe: RelayProbe,
    addr: SocketAddr,
}

impl Relay {
    /// 起中继（自己挑端口）并等到真的在监听。
    fn start(rt: &tokio::runtime::Runtime, relay_root: &Path) -> Self {
        let deadline = Instant::now() + WAIT;
        let mut last = String::from("还没试过");
        while Instant::now() < deadline {
            let addr = free_addr();
            let budget = Duration::from_secs(10).min(deadline.saturating_duration_since(Instant::now()));
            if budget.is_zero() {
                break;
            }
            match Self::bind_on(rt, relay_root, addr, budget) {
                Ok(relay) => return relay,
                Err(error) => last = error,
            }
        }
        panic!("中继在 {WAIT:?} 内起不来：{last}");
    }

    /// 停掉旧中继，再用同一地址、同一数据目录起一个（客户端存的就是这个地址）。
    fn restart(self, rt: &tokio::runtime::Runtime, relay_root: &Path) -> Self {
        let addr = self.addr;
        self.stop(rt);
        match Self::bind_on(rt, relay_root, addr, WAIT) {
            Ok(relay) => relay,
            Err(error) => panic!("中继在 {addr} 上重启失败：{error}"),
        }
    }

    /// 在指定地址上起 serve_at，等到端口可连且证书已落盘。
    /// 端口可能刚被上一个实例放掉、数据目录的锁可能还没归还（长轮询连接正在收尾），
    /// 所以 `wait` 之内重试。
    fn bind_on(
        rt: &tokio::runtime::Runtime,
        relay_root: &Path,
        addr: SocketAddr,
        wait: Duration,
    ) -> Result<Self, String> {
        let cert = relay_root.join("board-relay").join("cert.der");
        let deadline = Instant::now() + wait;
        let mut last;
        loop {
            let handle = rt.spawn(nyarl::network::board::serve_at(addr));
            let ready_at = Instant::now() + Duration::from_secs(10);
            loop {
                if port_open(addr) && cert.exists() {
                    return Ok(Self {
                        probe: RelayProbe::new(handle),
                        addr,
                    });
                }
                if handle.is_finished() {
                    last = match rt.block_on(handle) {
                        Ok(Ok(())) => "中继没开始监听就退出了".to_owned(),
                        Ok(Err(e)) => format!("serve_at 返回错误：{e}"),
                        Err(e) => format!("中继任务失败：{e}"),
                    };
                    break;
                }
                if Instant::now() >= ready_at {
                    handle.abort();
                    last = "10 秒内没有开始监听".to_owned();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if Instant::now() >= deadline {
                return Err(last);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// 停中继，并确认端口真的关了（后面的重启才说明是「换了一次中继」）。
    fn stop(self, rt: &tokio::runtime::Runtime) {
        self.probe.abort(rt);
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            if !port_open(self.addr) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("中继 {} 在 {WAIT:?} 内没有停止监听", self.addr);
    }
}

/// 一个 `nyarl` 客户端进程：stdin 喂终端输入，stdout/stderr 收成带超时的行流。
struct Peer<'a> {
    label: &'static str,
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    seen: Vec<String>,
    exited: Option<ExitStatus>,
    /// 中继的句柄槽与运行时：失败信息要能说清中继是活着还是已经退出。
    relay: RelayProbe,
    rt: &'a tokio::runtime::Runtime,
}

impl<'a> Peer<'a> {
    fn spawn(
        label: &'static str,
        data_root: &Path,
        args: &[&str],
        relay: &Relay,
        rt: &'a tokio::runtime::Runtime,
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nyarl"));
        command
            .arg("--data-root")
            .arg(data_root)
            .args(args)
            .current_dir(data_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = command
            .spawn()
            .unwrap_or_else(|e| panic!("启动{label}失败：{e}"));
        let stdin = child.stdin.take().expect("子进程 stdin");
        let (tx, lines) = channel();
        let tx_err = tx.clone();
        let out = child.stdout.take().expect("子进程 stdout");
        std::thread::spawn(move || pipe_lines(out, tx, ""));
        let err = child.stderr.take().expect("子进程 stderr");
        std::thread::spawn(move || pipe_lines(err, tx_err, "stderr: "));
        Self {
            label,
            child,
            stdin: Some(stdin),
            lines,
            seen: Vec::new(),
            exited: None,
            relay: relay.probe.clone(),
            rt,
        }
    }

    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("子进程 stdin 已关闭");
        writeln!(stdin, "{line}")
            .unwrap_or_else(|e| panic!("{}写 stdin 失败：{e}", self.label));
        stdin
            .flush()
            .unwrap_or_else(|e| panic!("{}刷新 stdin 失败：{e}", self.label));
    }

    /// 等到某一行包含 `needle`，返回那一行；超时或进程退出就打印诊断后失败。
    fn expect(&mut self, needle: &str) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.fail(needle, "超时");
            }
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if self.seen.len() > 80 {
                        self.seen.remove(0);
                    }
                    if line.contains(needle) {
                        return line;
                    }
                }
                Err(RecvTimeoutError::Timeout) => self.fail(needle, "超时"),
                Err(RecvTimeoutError::Disconnected) => {
                    self.fail(needle, "进程已关闭输出")
                }
            }
        }
    }

    fn wait_exit(&mut self, wait: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + wait;
        loop {
            if let Some(status) = self.exited {
                return Some(status);
            }
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    self.exited = Some(status);
                    return Some(status);
                }
                Ok(None) => {}
                Err(e) => panic!("{}查退出状态失败：{e}", self.label),
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// 用 `/quit` 正常收尾（顺带验证干净退出码），等不到就杀掉并失败。
    fn close(&mut self) {
        if self.exited.is_some() {
            return;
        }
        self.send("/quit");
        let status = self.wait_exit(QUIT_WAIT);
        if status.is_some_and(|s| s.success()) {
            return;
        }
        self.child.kill().ok();
        let _ = self.child.wait();
        self.fail(
            "干净退出",
            &format!("/quit 之后 {QUIT_WAIT:?} 内没有以成功状态退出：{status:?}"),
        );
    }

    fn fail(&mut self, needle: &str, why: &str) -> ! {
        if self.exited.is_none() {
            self.exited = self.child.try_wait().ok().flatten();
        }
        // 客户端等不到输出时，中继侧的结局才是判据：它死了就是它的问题。
        let relay = self.relay.relay_status(self.rt);
        let seen = if self.seen.is_empty() {
            "<还没有任何输出>".to_owned()
        } else {
            self.seen.join("\n    ")
        };
        panic!(
            "{}等不到 {needle:?}（{why}）。退出状态：{:?}\n  中继状态：{relay}\n  最近输出：\n    {seen}",
            self.label, self.exited
        );
    }
}

impl Drop for Peer<'_> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn pipe_lines<R: Read + Send + 'static>(reader: R, tx: Sender<String>, prefix: &'static str) {
    let mut reader = BufReader::new(reader);
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        match reader.read_until(b'\n', &mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let text = String::from_utf8_lossy(&buffer);
        let line = format!(
            "{prefix}{}",
            text.trim_end_matches(|c| c == '\r' || c == '\n')
        );
        if tx.send(line).is_err() {
            return;
        }
    }
}

/// 取 `marker` 之后的第一个词（房间 id、邀请码都这样落在输出里）。
fn token_after(line: &str, marker: &str) -> String {
    let rest = line
        .split_once(marker)
        .map(|(_, rest)| rest)
        .unwrap_or_else(|| panic!("这一行里没有 {marker:?}：{line:?}"));
    rest.split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("{marker:?} 之后没有内容：{line:?}"))
        .to_owned()
}

#[test]
fn durable_room_offline_backlog_and_relay_restart() {
    let relay_root = tempfile::tempdir().expect("建中继临时目录");
    nyarl::brand::set_data_root(relay_root.path());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("建 tokio 运行时");
    let relay = Relay::start(&rt, relay_root.path());
    let address = relay.addr.to_string();
    let pin = relay_pin(relay_root.path());

    let owner_root = tempfile::tempdir().expect("建房主临时目录");
    let member_root = tempfile::tempdir().expect("建成员临时目录");

    // 1. 建房：房主在中继上开一个有历史的房间。
    let mut owner = Peer::spawn(
        "房主",
        owner_root.path(),
        &["group", "create", &address, &pin],
        &relay,
        &rt,
    );
    let room = token_after(&owner.expect("房间已打开 "), "房间已打开 ");
    owner.expect("已进入聊天");
    assert_eq!(room.len(), 64, "房间 id 应该是 64 位 hex，实际收到 {room:?}");

    // 2. 拿邀请码。
    owner.send("/invite");
    let code = token_after(&owner.expect("邀请码 "), "邀请码 ");
    assert!(!code.is_empty(), "邀请码不应为空");

    // 3. 第二个客户端用邀请码加入，落在同一个房间。
    let mut member = Peer::spawn("成员", member_root.path(), &["group", "join-code"], &relay, &rt);
    member.send(&code);
    let member_room = token_after(&member.expect("房间已打开 "), "房间已打开 ");
    assert_eq!(member_room, room, "成员加入的房间和房主不是同一个");
    member.expect("已进入聊天");

    // 4. 房主发一条，成员收到。
    owner.send("e2e-sync-1");
    owner.expect("我  e2e-sync-1");
    owner.expect("已提交投递");
    member.expect("  e2e-sync-1");

    // 5. 成员离线：中继暂存这一条，成员重连后补投。
    member.close();
    owner.send("e2e-offline-1");
    owner.expect("我  e2e-offline-1");
    owner.expect("已提交投递");
    let mut member = Peer::spawn("成员", member_root.path(), &["group", "open", &room], &relay, &rt);
    member.expect("已进入聊天");
    member.expect("  e2e-offline-1");

    // 6. 中继重启恢复：再积一条待投，然后换一次中继（同一数据目录、同一端口）。
    member.close();
    owner.send("e2e-restart-1");
    owner.expect("我  e2e-restart-1");
    owner.expect("已提交投递");
    owner.close();
    let relay = relay.restart(&rt, relay_root.path());

    let mut member = Peer::spawn("成员", member_root.path(), &["group", "open", &room], &relay, &rt);
    member.expect("已进入聊天");
    member.expect("  e2e-restart-1");

    let mut owner = Peer::spawn("房主", owner_root.path(), &["group", "open", &room], &relay, &rt);
    owner.expect("已进入聊天");
    owner.send("e2e-after-restart");
    owner.expect("我  e2e-after-restart");
    owner.expect("已提交投递");
    member.expect("  e2e-after-restart");

    member.close();
    owner.close();
    relay.stop(&rt);
}

//! `--board` 群聊主路径的端到端覆盖：真端口、真 TLS、真进程。
//!
//! 中继跑在测试进程内（[`nyarl::network::board::serve_listener`]，自签证书 + 固定指纹），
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

/// 每一步等待的上限：超时就带现场信息失败，不让 CI 悬挂。
const WAIT: Duration = Duration::from_secs(30);
/// `/quit` 之后等进程干净退出的宽限。
const QUIT_WAIT: Duration = Duration::from_secs(15);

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
/// 中继任务的退出结果句柄：`block_on` 消费句柄，所以只取得走一次。
type RelayHandle = tokio::task::JoinHandle<Result<(), String>>;

#[derive(Clone)]
struct RelayProbe {
    handle: Arc<Mutex<Option<RelayHandle>>>,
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
    /// 起中继：自己 bind 127.0.0.1:0 拿端口，把同一个监听器交给 serve_listener，
    /// 等证书落盘后再对这个端口探活一次；探活不通就换一个 :0 重来（最多 12 次）。
    ///
    /// 不「先挑端口、释放、再让产品重绑」的原因：本机存在被过滤的回环端口，
    /// 探测挑中的端口重绑之后客户端连不上（os error 10060）；交现成监听器就没有这个窗口。
    fn start(rt: &tokio::runtime::Runtime, relay_root: &Path) -> Self {
        let mut last = String::from("还没试过");
        for _ in 0..12 {
            let result = TcpListener::bind(("127.0.0.1", 0))
                .map_err(|error| format!("bind 127.0.0.1:0 失败：{error}"))
                .and_then(|listener| Self::serve_on_listener(rt, relay_root, listener));
            match result {
                Ok(relay) => return relay,
                Err(error) => last = error,
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("中继连试 12 次都起不来：{last}");
    }

    /// 停掉旧中继，再用同一地址、同一数据目录起一个（客户端存的就是这个地址）。
    ///
    /// 沿用同一端口（这个端口刚验过是通的），但 bind 失败也要重试：上一个实例可能还没放掉端口。
    fn restart(self, rt: &tokio::runtime::Runtime, relay_root: &Path) -> Self {
        let addr = self.addr;
        self.stop(rt);
        let deadline = Instant::now() + WAIT;
        let mut last = String::from("还没试过");
        while Instant::now() < deadline {
            let result = TcpListener::bind(addr)
                .map_err(|error| format!("重新 bind {addr} 失败：{error}"))
                .and_then(|listener| Self::serve_on_listener(rt, relay_root, listener));
            match result {
                Ok(relay) => return relay,
                Err(error) => last = error,
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("中继在 {addr} 上重启失败：{last}");
    }

    /// 把已绑好的监听器交给 [nyarl::network::board::serve_listener]，等证书落盘，再探活一次。
    /// 探活不通就 abort 掉这次任务并等它放掉端口，然后返回错误，由调用方换端口重来。
    fn serve_on_listener(
        rt: &tokio::runtime::Runtime,
        relay_root: &Path,
        listener: TcpListener,
    ) -> Result<Self, String> {
        let cert = relay_root.join("board-relay").join("cert.der");
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("设置监听器非阻塞失败：{error}"))?;
        let addr = listener
            .local_addr()
            .map_err(|error| format!("读监听器地址失败：{error}"))?;
        // from_std 要把这个监听器登记进运行时里的 IO 驱动，必须在运行时上下文中调用。
        let listener = {
            let _entered = rt.enter();
            tokio::net::TcpListener::from_std(listener)
                .map_err(|error| format!("把监听器交给 tokio 失败：{error}"))?
        };
        let mut handle = Some(rt.spawn(nyarl::network::board::serve_listener(listener)));
        // 证书落盘说明 TLS 身份已经生成；这一刻之前不做任何探活。
        let ready_at = Instant::now() + Duration::from_secs(10);
        while !cert.exists() {
            if handle.as_ref().expect("句柄还在").is_finished() {
                let finished = handle.take().expect("句柄还在");
                return Err(match rt.block_on(finished) {
                    Ok(Ok(())) => "中继没开始监听就退出了".to_owned(),
                    Ok(Err(error)) => format!("serve_listener 返回错误：{error}"),
                    Err(error) => format!("中继任务失败：{error}"),
                });
            }
            if Instant::now() >= ready_at {
                let timed_out = handle.take().expect("句柄还在");
                timed_out.abort();
                let _ = rt.block_on(timed_out);
                return Err("10 秒内没有等到证书落盘".to_owned());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // 探活：连上即关闭。机器负载高时回环连上也可能超过 1 秒，所以同一个端口给两次机会；
        // 两次都连不上才判定这个端口被过滤，换下一个 :0 重来。
        let mut alive = false;
        for _ in 0..2 {
            if TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok() {
                alive = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !alive {
            let refused = handle.take().expect("句柄还在");
            refused.abort();
            let _ = rt.block_on(refused);
            return Err(format!(
                "{addr} 探活失败（两次都连不上，判定这个回环端口被过滤）"
            ));
        }
        Ok(Self {
            probe: RelayProbe::new(handle.take().expect("句柄还在")),
            addr,
        })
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
        writeln!(stdin, "{line}").unwrap_or_else(|e| panic!("{}写 stdin 失败：{e}", self.label));
        stdin
            .flush()
            .unwrap_or_else(|e| panic!("{}刷新 stdin 失败：{e}", self.label));
    }

    /// 等一行包含 `needle` 的输出，最多等 `wait`：轮询用，没等到返回 None（不判失败）。
    fn wait_line(&mut self, needle: &str, wait: Duration) -> Option<String> {
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if self.seen.len() > 80 {
                        self.seen.remove(0);
                    }
                    if line.contains(needle) {
                        return Some(line);
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    /// 等到某一行包含 `needle`，返回那一行；超时或进程退出就打印现场输出后失败。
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
                Err(RecvTimeoutError::Disconnected) => self.fail(needle, "进程已关闭输出"),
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
        let line = format!("{prefix}{}", text.trim_end_matches(['\r', '\n']));
        if tx.send(line).is_err() {
            return;
        }
    }
}

/// 批准等待上限：房主反复 `/pending` 直到看见申请，不让测试悬挂。
const APPROVAL_WAIT: Duration = Duration::from_secs(10);
/// 单次 `/pending` 等回话的上限：中继在本机，正常情况下是毫秒级。
const PENDING_TICK: Duration = Duration::from_millis(500);

/// 房主反复 `/pending`，直到待批列表里出现第一行申请（上限 [`APPROVAL_WAIT`]），返回那一行。
fn await_pending(owner: &mut Peer) -> String {
    let deadline = Instant::now() + APPROVAL_WAIT;
    loop {
        owner.send("/pending");
        if let Some(row) = owner.wait_line("1) ", PENDING_TICK) {
            println!("待批申请：{row}");
            return row;
        }
        assert!(
            Instant::now() < deadline,
            "房主在 {APPROVAL_WAIT:?} 内没看到待批申请"
        );
    }
}

/// 房主显式批准第一位待批申请：`/approve 1`；「已批准」由调用方等。
fn approve_first(owner: &mut Peer) {
    await_pending(owner);
    owner.send("/approve 1");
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
    assert_eq!(
        room.len(),
        64,
        "房间 id 应该是 64 位 hex，实际收到 {room:?}"
    );

    // 2. 拿邀请码。
    owner.send("/invite");
    let code = token_after(&owner.expect("邀请码 "), "邀请码 ");
    assert!(!code.is_empty(), "邀请码不应为空");

    // 3. 第一次申请被房主拒绝：加入方停在「等待批准」，拒绝后退出等待并提示重新要码。
    let mut applicant = Peer::spawn(
        "申请者",
        member_root.path(),
        &["group", "join-code"],
        &relay,
        &rt,
    );
    applicant.send(&code);
    applicant.expect("已提交申请，等待房主批准");
    await_pending(&mut owner);
    owner.send("/reject 1");
    owner.expect("已拒绝");
    applicant.expect("重新索取邀请码");
    let rejected = applicant.wait_exit(WAIT).expect("申请被拒后进程应当退出");
    assert!(
        !rejected.success(),
        "申请被拒要以失败状态退出：{rejected:?}"
    );
    drop(applicant);

    // 4. 重新要码：同一份数据目录拿新码重新申请（旧申请要被新码顶掉），这次房主批准。
    owner.send("/invite");
    let code = token_after(&owner.expect("邀请码 "), "邀请码 ");
    let mut member = Peer::spawn(
        "成员",
        member_root.path(),
        &["group", "join-code"],
        &relay,
        &rt,
    );
    member.send(&code);
    member.expect("已提交申请，等待房主批准");
    approve_first(&mut owner);
    owner.expect("已批准");
    // 房主装到新一代（控制包回来再报一次「已进入聊天」）之后再发消息，代次才对得上。
    owner.expect("已进入聊天");
    let member_room = token_after(&member.expect("房间已打开 "), "房间已打开 ");
    assert_eq!(member_room, room, "成员加入的房间和房主不是同一个");
    member.expect("已进入聊天");

    // 5. 房主发一条，成员收到。
    owner.send("e2e-sync-1");
    owner.expect("我  e2e-sync-1");
    owner.expect("已提交投递");
    member.expect("  e2e-sync-1");

    // 6. 成员离线：中继暂存这一条，成员重连后补投。
    member.close();
    owner.send("e2e-offline-1");
    owner.expect("我  e2e-offline-1");
    owner.expect("已提交投递");
    let mut member = Peer::spawn(
        "成员",
        member_root.path(),
        &["group", "open", &room],
        &relay,
        &rt,
    );
    member.expect("已进入聊天");
    member.expect("  e2e-offline-1");

    // 7. 中继重启恢复：再积一条待投，然后换一次中继（同一数据目录、同一端口）。
    member.close();
    owner.send("e2e-restart-1");
    owner.expect("我  e2e-restart-1");
    owner.expect("已提交投递");
    owner.close();
    let relay = relay.restart(&rt, relay_root.path());

    let mut member = Peer::spawn(
        "成员",
        member_root.path(),
        &["group", "open", &room],
        &relay,
        &rt,
    );
    member.expect("已进入聊天");
    member.expect("  e2e-restart-1");

    let mut owner = Peer::spawn(
        "房主",
        owner_root.path(),
        &["group", "open", &room],
        &relay,
        &rt,
    );
    owner.expect("已进入聊天");
    owner.send("e2e-after-restart");
    owner.expect("我  e2e-after-restart");
    owner.expect("已提交投递");
    member.expect("  e2e-after-restart");

    member.close();
    owner.close();
    relay.stop(&rt);
}

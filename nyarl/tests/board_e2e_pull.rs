//! 拉取通道（NYB4，种子直传）的端到端覆盖：真端口、真 TLS、真进程、真磁盘文件。
//!
//! 中继跑在测试进程内（[`nyarl::network::board::serve_listener`]，自签证书 + 固定指纹），
//! 客户端跑 `nyarl` 二进制（`CARGO_BIN_EXE_nyarl`）的 `group create` / `group join-code`，
//! 卡片与拉取全部经真实 TCP 与 TLS 握手，24 MiB 从房主的磁盘经中继管道走到成员的磁盘。
//!
//! 覆盖：
//! 1. 房主 `/offer` 一张 24 MiB 卡片：房主「已报卡片 …」与成员「卡片 …」两行里的 cid 一致；
//! 2. 成员 `/pull <cid12>`：先出现「拉取 … 字节」进度行（不是本地拷贝），再出现「已存到 <路径>」；
//! 3. 收到的文件大小与内容（逐 64 KiB 块比较）与源文件完全一致，且落在成员自己的数据根下；
//! 4. 负例：房主 `/drop <cid12>` 之后，成员的 `/cards` 里不再列出这张卡片。

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 每一步等待的上限：超时就带现场信息失败，不让 CI 悬挂。
const WAIT: Duration = Duration::from_secs(30);
/// `/quit` 之后等进程干净退出的宽限。
const QUIT_WAIT: Duration = Duration::from_secs(15);
/// 24 MiB 经中继管道走完的上限（设计给「慢一点也别挂」的余量）。
const TRANSFER_WAIT: Duration = Duration::from_secs(120);
/// 撤卡消息送到成员并在 `/cards` 里生效的上限。
const DROP_WAIT: Duration = Duration::from_secs(10);
/// 失败信息里双方输出的行数。
const TAIL_LINES: usize = 30;
/// 尾巴里最多留多少行：诊断时能一次贴出整段，而不只是最后 30 行。
const TAIL_KEEP: usize = 800;

/// 源文件大小：24 MiB，远大于 `/send` 的 128 MiB 门限之外的分块路径，专覆盖种子直传。
const PULL_BYTES: u64 = 24 * 1024 * 1024;
/// 内容比较的块大小。
const BLOCK: usize = 64 * 1024;

/// 卡片行的开头（终端 `BoardEvent::Card` 的文案）。
const CARD_PREFIX: &str = "卡片 ";
/// 传输失败行的开头（terminal.rs 的 `PullFailed` 文案，带 cid 与方向）：等到它就没必要再空等满传输上限。
const FAIL_PREFIX: &str = "下载失败：";
/// 卡片表为空时 `/cards` 的答复（`pull_client` 的 `cards_text`）。
const NO_CARD: &str = "还没有收到卡片";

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

    /// abort 掉 accept 循环并等任务真的结束（端口要放掉）。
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

/// 进程内的中继任务。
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

/// 房主与成员共用的输出尾巴。
///
/// 两个进程的输出本来各收在各的通道里，可「等不到输出」时最有用的恰恰是**对面**最后说了什么
/// （卡片有没有 Post 出去、种子有没有接受请求），所以两边都往同一个尾巴里写，谁失败都能贴全。
#[derive(Clone)]
struct Tail(Arc<Mutex<VecDeque<String>>>);

impl Tail {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(VecDeque::new())))
    }

    fn push(&self, label: &str, line: &str) {
        let mut tail = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        tail.push_back(format!("{label}| {line}"));
        while tail.len() > TAIL_KEEP {
            tail.pop_front();
        }
    }

    /// 最后 `n` 行的渲染（`render` 是它取 [TAIL_LINES] 的特例）。
    fn render_tail(&self, n: usize) -> String {
        let tail = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        if tail.is_empty() {
            return "<还没有任何输出>".to_owned();
        }
        let from = tail.len().saturating_sub(n);
        tail.iter()
            .skip(from)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n    ")
    }

    fn render(&self) -> String {
        let tail = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        if tail.is_empty() {
            return "<还没有任何输出>".to_owned();
        }
        tail.iter().cloned().collect::<Vec<_>>().join("\n    ")
    }
}

/// 一个 `nyarl` 客户端进程：stdin 喂终端输入，stdout/stderr 收成带超时的行流。
struct Peer<'a> {
    label: &'static str,
    /// 进程起来的那一刻：每行都带相对时间，卡在哪一段靠它读。
    started: Instant,
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    /// 双方共用的输出尾巴（失败时打印）。
    tail: Tail,
    /// 本侧出现过的「拉取 … 字节」进度行：拉取方有，种子方没有。
    progress: Vec<String>,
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
        tail: &Tail,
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
            started: Instant::now(),
            tail: tail.clone(),
            progress: Vec::new(),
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

    /// 收一行到尾巴里，并挑出拉取进度行。
    fn record(&mut self, line: &str) {
        let stamped = format!("[{:>7.2}s] {line}", self.started.elapsed().as_secs_f64());
        self.tail.push(self.label, &stamped);
        if is_pull_progress(line) {
            self.progress.push(line.to_owned());
        }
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
                    self.record(&line);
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
        self.expect_within(needle, WAIT)
    }

    /// 同上，但等待上限可调（24 MiB 的拉取比一条消息慢得多）。
    fn expect_within(&mut self, needle: &str, wait: Duration) -> String {
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.fail(needle, &format!("{wait:?} 内超时"));
            }
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.record(&line);
                    if line.contains(needle) {
                        return line;
                    }
                }
                Err(RecvTimeoutError::Timeout) => self.fail(needle, &format!("{wait:?} 内超时")),
                Err(RecvTimeoutError::Disconnected) => self.fail(needle, "进程已关闭输出"),
            }
        }
    }

    /// 等「已存到 …」：中途出现「下载失败：…」就带着原因立刻失败，不空等满传输上限。
    fn expect_downloaded(&mut self, wait: Duration) -> String {
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // 超时前把整段尾巴（双方的、带相对时间）先铺出来，免得只看到最后 30 行。
                eprintln!(
                    "==== 超时前双方完整输出（末 200 行）====\n    {}",
                    self.tail.render_tail(200)
                );
                self.fail("已存到 ", &format!("{wait:?} 内超时"));
            }
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.record(&line);
                    if line.contains(FAIL_PREFIX) {
                        self.fail("已存到 ", &format!("拉取在半路失败：{line}"));
                    }
                    if line.contains("已存到 ") {
                        return line;
                    }
                }
                Err(RecvTimeoutError::Timeout) => self.fail("已存到 ", &format!("{wait:?} 内超时")),
                Err(RecvTimeoutError::Disconnected) => self.fail("已存到 ", "进程已关闭输出"),
            }
        }
    }

    /// 收下一行（不管内容），超时就失败。
    fn next_line(&mut self, wait: Duration) -> String {
        match self.lines.recv_timeout(wait) {
            Ok(line) => {
                self.record(&line);
                line
            }
            Err(RecvTimeoutError::Timeout) => self.fail("下一行输出", &format!("{wait:?} 内超时")),
            Err(RecvTimeoutError::Disconnected) => self.fail("下一行输出", "进程已关闭输出"),
        }
    }

    /// 发一次 `/cards` 并读回它的答复行：卡片表非空时是若干行「卡片 …」，
    /// 空表时是一行「还没有收到卡片」。本测试全程只注入一张卡片，所以答复就是一行。
    fn cards_answer(&mut self) -> String {
        self.send("/cards");
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.fail("/cards 的答复", &format!("{WAIT:?} 内超时"));
            }
            let line = self.next_line(left);
            if line == NO_CARD || line.starts_with(CARD_PREFIX) {
                return line;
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
        panic!(
            "{}等不到 {needle:?}（{why}）。退出状态：{:?}\n  中继状态：{relay}\n  双方最近 {TAIL_LINES} 行输出：\n    {}",
            self.label,
            self.exited,
            self.tail.render()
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

/// 拉取进度行：「拉取 <名> · <done>/<total> 字节」。
///
/// 与失败文案「下载失败：…」区分开：后者没有空格、也不带 `done/total`。
fn is_pull_progress(line: &str) -> bool {
    line.starts_with("拉取 ")
        && line.ends_with(" 字节")
        && line.contains('/')
        && !line.contains("下载失败")
}

/// 批准等待上限：房主反复 `/pending` 直到看见申请，不让测试悬挂。
const APPROVAL_WAIT: Duration = Duration::from_secs(10);
/// 单次 `/pending` 等回话的上限：中继在本机，正常情况下是毫秒级。
const PENDING_TICK: Duration = Duration::from_millis(500);

/// 房主显式批准第一位待批申请：先 `/pending` 轮询到列表里出现一行（上限 [`APPROVAL_WAIT`]），
/// 再 `/approve 1`；「已批准」由调用方等。
fn approve_first(owner: &mut Peer) {
    let deadline = Instant::now() + APPROVAL_WAIT;
    loop {
        owner.send("/pending");
        if let Some(row) = owner.wait_line("1) ", PENDING_TICK) {
            println!("待批申请：{row}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "房主在 {APPROVAL_WAIT:?} 内没看到待批申请"
        );
    }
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

/// 取 `marker` 之后的整行剩余部分（路径可能带空格，不能按词切）。
fn rest_after<'a>(line: &'a str, marker: &str) -> &'a str {
    line.split_once(marker)
        .map(|(_, rest)| rest)
        .unwrap_or_else(|| panic!("这一行里没有 {marker:?}：{line:?}"))
}

/// 从「… cid <前 12 位>…」里取那 12 位十六进制。
fn short_cid(line: &str) -> String {
    let token = token_after(line, "cid ");
    let hexed: String = token
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    assert!(!hexed.is_empty(), "cid 之后没有十六进制：{line:?}");
    hexed
}

/// 写一个内容可复算的伪随机文件：xorshift64 按 64 KiB 一块推进，内存里始终只有一块。
fn write_pseudorandom(path: &Path, len: u64) {
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut buf = vec![0u8; BLOCK];
    let mut file = File::create(path).unwrap_or_else(|e| panic!("建源文件失败：{e}"));
    let mut left = len;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        for byte in &mut buf[..n] {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        file.write_all(&buf[..n]).expect("写源文件失败");
        left -= n as u64;
    }
    file.sync_all().expect("fsync 源文件失败");
}

/// 把 `buf` 读满或读到文件尾，返回读到的字节数。
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> usize {
    let mut done = 0;
    while done < buf.len() {
        match reader.read(&mut buf[done..]) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) => panic!("比较时读文件失败：{e}"),
        }
    }
    done
}

/// 逐块比较两份文件：任何一块不同就报出偏移，内存里同时只有两块 64 KiB。
fn assert_same_bytes(src: &Path, dst: &Path, total: u64) {
    let mut a = BufReader::new(File::open(src).unwrap_or_else(|e| panic!("打开源文件失败：{e}")));
    let mut b = BufReader::new(File::open(dst).unwrap_or_else(|e| panic!("打开接收文件失败：{e}")));
    let mut buf_a = vec![0u8; BLOCK];
    let mut buf_b = vec![0u8; BLOCK];
    let mut offset: u64 = 0;
    loop {
        let n = read_full(&mut a, &mut buf_a);
        let m = read_full(&mut b, &mut buf_b);
        assert_eq!(
            n, m,
            "偏移 {offset} 处两边长度不同：源 {n} 字节，接收 {m} 字节"
        );
        if n == 0 {
            break;
        }
        assert_eq!(buf_a[..n], buf_b[..m], "偏移 {offset} 处的块内容不同");
        offset += n as u64;
    }
    assert_eq!(offset, total, "比完的字节数和预期大小不同");
}

#[test]
fn pull_large_file_by_cid() {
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
    let src_root = tempfile::tempdir().expect("建源文件临时目录");
    let tail = Tail::new();

    // 1. 建房 + 凭邀请码入群：两端都在同一个房间里。
    let mut owner = Peer::spawn(
        "房主",
        owner_root.path(),
        &["group", "create", &address, &pin],
        &relay,
        &tail,
        &rt,
    );
    let room = token_after(&owner.expect("房间已打开 "), "房间已打开 ");
    owner.expect("已进入聊天");
    owner.send("/invite");
    let code = token_after(&owner.expect("邀请码 "), "邀请码 ");

    let mut member = Peer::spawn(
        "成员",
        member_root.path(),
        &["group", "join-code"],
        &relay,
        &tail,
        &rt,
    );
    member.send(&code);
    // 新客户端不再自动入群：加入方停在「等待房主批准」，房主显式批准才放行。
    member.expect("已提交申请，等待房主批准");
    approve_first(&mut owner);
    owner.expect("已批准");
    // 房主装到新一代（控制包回来再报一次「已进入聊天」）之后再报卡片，代次才对得上。
    owner.expect("已进入聊天");
    let member_room = token_after(&member.expect("房间已打开 "), "房间已打开 ");
    assert_eq!(member_room, room, "成员加入的房间和房主不是同一个");
    member.expect("已进入聊天");

    // 2. 24 MiB 源文件：写盘时只记大小，不整份读进内存。
    let src = src_root.path().join("e2e-pull.bin");
    write_pseudorandom(&src, PULL_BYTES);
    let src_len = fs::metadata(&src).expect("读源文件属性").len();
    assert_eq!(src_len, PULL_BYTES, "源文件大小不对");

    // 3. 房主 /offer：卡片 Post 出去，房主报 cid，成员收到同一张卡片。
    owner.send(&format!("/offer {}", src.display()));
    let reported = owner.expect("已报卡片 ");
    let cid12 = short_cid(&reported);
    assert_eq!(cid12.len(), 12, "cid 前 12 位不是 12 位：{reported:?}");
    let card_line = member.expect(CARD_PREFIX);
    assert!(
        card_line.starts_with(CARD_PREFIX),
        "成员收到的不是卡片行：{card_line:?}"
    );
    assert!(
        card_line.contains(&cid12),
        "成员看到的卡片 cid 与房主报的不一致：{card_line:?}"
    );
    assert!(
        card_line.contains(&format!("{PULL_BYTES} 字节")),
        "卡片行里的字节数不是 24 MiB：{card_line:?}"
    );
    println!("卡片：{reported} / 成员侧：{card_line}");

    // 4. 成员 /pull：先有进度行（证明是拉取而非本地拷贝），再有「已存到」。
    let started = Instant::now();
    member.send(&format!("/pull {cid12}"));
    member.expect("已请求 ");
    let done = member.expect_downloaded(TRANSFER_WAIT);
    let elapsed = started.elapsed();
    let dest = PathBuf::from(rest_after(&done, "已存到 ").trim());
    println!("24 MiB 拉取耗时 {elapsed:?}，成员存到 {}", dest.display());

    // 5. 内容与源文件完全一致，而且确实落在成员自己的数据根下。
    let meta = fs::metadata(&dest).unwrap_or_else(|e| panic!("读不到 {}：{e}", dest.display()));
    assert_eq!(meta.len(), PULL_BYTES, "拉到的文件大小不对：{dest:?}");
    assert_same_bytes(&src, &dest, PULL_BYTES);
    assert!(
        dest.starts_with(member_root.path()),
        "拉到的文件不在成员数据根 {} 下：{}",
        member_root.path().display(),
        dest.display()
    );
    assert!(
        !member.progress.is_empty(),
        "成员侧没有出现过「拉取 … 字节」进度行，无法证明走的是拉取通道\n  双方最近输出：\n    {}",
        tail.render()
    );
    println!(
        "拉取进度证据：{} 行，首行 {}",
        member.progress.len(),
        member.progress[0]
    );

    // 6. 撤卡前：成员的 /cards 里就是这张卡片。
    let before_drop = member.cards_answer();
    assert!(
        before_drop.contains(&cid12),
        "撤卡前成员的 /cards 里应有 cid {cid12}：{before_drop:?}"
    );

    // 7. 负例：房主 /drop 之后，成员的 /cards 里不再有这张卡片（10 s 内生效）。
    owner.send(&format!("/drop {cid12}"));
    let dropped = owner.expect("已撤销卡片 ");
    println!("撤卡：{dropped}");
    let deadline = Instant::now() + DROP_WAIT;
    loop {
        let answer = member.cards_answer();
        if answer == NO_CARD {
            println!("撤卡后成员 /cards：{answer}");
            break;
        }
        assert!(
            instant_within(deadline),
            "{DROP_WAIT:?} 内成员 /cards 仍列出这张卡片：{answer:?}\n  双方最近输出：\n    {}",
            tail.render()
        );
        assert!(
            answer.contains(&cid12),
            "撤卡前成员的 /cards 里应有 cid {cid12}：{answer:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    member.close();
    owner.close();
    relay.stop(&rt);
}

/// 还没到 `deadline` 就返回 true（写在 `assert!` 里读起来比 `Instant::now() < deadline` 直白）。
fn instant_within(deadline: Instant) -> bool {
    Instant::now() < deadline
}

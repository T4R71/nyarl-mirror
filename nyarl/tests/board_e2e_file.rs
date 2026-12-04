//! 大文件分块传输的端到端覆盖：真端口、真 TLS、真进程、真磁盘文件。
//!
//! 中继跑在测试进程内（[`nyarl::network::board::serve_listener`]，自签证书 + 固定指纹），
//! 客户端跑 `nyarl` 二进制（`CARGO_BIN_EXE_nyarl`）的 `group create` / `group join-code`，
//! 房间与传输全部经真实 TCP 与 TLS 握手，文件真的从一块磁盘走到另一块磁盘。
//!
//! 覆盖：
//! 1. 12 MiB 文件 `/send`：成员侧出现「已存到 <路径>」，该路径的大小与内容与源文件逐块一致；
//!    成员 `rooms-v6/incoming/<xfer>/header` 记着 `count = 3`、`chunk_size = 4 MiB`，
//!    说明这 12 MiB 真的走了分片路径，而不是整份一次投递。
//! 2. 129 MiB 文件 `/send`：发送端本地拒绝（文案含「128」），成员不产生新的 incoming 目录。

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
/// 12 MiB 走完两遍扫描 + 4 帧投递 + 拼装的上限。
const TRANSFER_WAIT: Duration = Duration::from_secs(120);
/// 超限文件应在发送端本地立刻被拒，不用等网络。
const DENY_WAIT: Duration = Duration::from_secs(60);

/// 源文件大小：> 8 MiB，必然切成 3 片。
const LARGE_BYTES: u64 = 12 * 1024 * 1024;
/// 设计里固定的片大小（`durable/file.rs` 的 `CHUNK_SIZE`）。
const CHUNK_SIZE: u32 = 4 * 1024 * 1024;
/// 12 MiB / 4 MiB。
const EXPECTED_CHUNKS: u32 = 3;
/// 超限样本：比 128 MiB 上限多 1 MiB。
const TOO_BIG_BYTES: u64 = 129 * 1024 * 1024;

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
        self.expect_within(needle, WAIT)
    }

    /// 同上，但等待上限可调（大文件传输比一条消息慢得多）。
    fn expect_within(&mut self, needle: &str, wait: Duration) -> String {
        let deadline = Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.fail(needle, &format!("{wait:?} 内超时"));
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
                Err(RecvTimeoutError::Timeout) => self.fail(needle, &format!("{wait:?} 内超时")),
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
        let from = self.seen.len().saturating_sub(20);
        let seen = if self.seen.is_empty() {
            "<还没有任何输出>".to_owned()
        } else {
            self.seen[from..].join("\n    ")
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

/// 写一个内容可复算的 12 MiB 文件：xorshift64 逐字节，读到就能重算出同样的内容。
fn write_pseudorandom(path: &Path, len: u64) {
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut buf = vec![0u8; 64 * 1024];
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

/// 逐块比较两份文件：任何一块不同就报出偏移，内存里同时只有两块 1 MiB。
fn assert_same_bytes(src: &Path, dst: &Path, total: u64) {
    let mut a = BufReader::new(File::open(src).unwrap_or_else(|e| panic!("打开源文件失败：{e}")));
    let mut b = BufReader::new(File::open(dst).unwrap_or_else(|e| panic!("打开接收文件失败：{e}")));
    let mut buf_a = vec![0u8; 1024 * 1024];
    let mut buf_b = vec![0u8; 1024 * 1024];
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

/// `<data_root>/rooms-v6/incoming/` 下的 xfer 子目录，按名字排序。
fn incoming_dirs(data_root: &Path) -> Vec<PathBuf> {
    let dir = data_root.join("rooms-v6").join("incoming");
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            out.push(entry.path());
        }
    }
    out.sort();
    out
}

/// `.chunk` 片文件的名字（收全后会被删）。
fn chunk_names(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".chunk") {
            out.push(name);
        }
    }
    out.sort();
    out
}

/// header 帧里本次要断言的三项：`NYF1 kind version xfer(16) total(8) chunk(4) count(4) ...`
struct HeaderFacts {
    total: u64,
    chunk_size: u32,
    count: u32,
}

fn read_header_facts(path: &Path) -> HeaderFacts {
    let data = fs::read(path).unwrap_or_else(|e| panic!("读 header 失败 {}：{e}", path.display()));
    assert!(
        data.len() > 38 && &data[..4] == b"NYF1",
        "header 帧格式不对：前 4 字节 {:?}，长度 {}",
        &data[..data.len().min(4)],
        data.len()
    );
    HeaderFacts {
        total: u64::from_le_bytes(data[22..30].try_into().expect("total 字段")),
        chunk_size: u32::from_le_bytes(data[30..34].try_into().expect("chunk 字段")),
        count: u32::from_le_bytes(data[34..38].try_into().expect("count 字段")),
    }
}

#[test]
fn durable_large_file_chunked_transfer_and_size_limit() {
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

    // 1. 建房 + 凭邀请码入群：两端都在同一个房间里。
    let mut owner = Peer::spawn(
        "房主",
        owner_root.path(),
        &["group", "create", &address, &pin],
        &relay,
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
        &rt,
    );
    member.send(&code);
    // 新客户端不再自动入群：加入方停在「等待房主批准」，房主显式批准才放行。
    member.expect("已提交申请，等待房主批准");
    approve_first(&mut owner);
    owner.expect("已批准");
    // 房主装到新一代（控制包回来再报一次「已进入聊天」）之后再发文件，代次才对得上。
    owner.expect("已进入聊天");
    let member_room = token_after(&member.expect("房间已打开 "), "房间已打开 ");
    assert_eq!(member_room, room, "成员加入的房间和房主不是同一个");
    member.expect("已进入聊天");

    // 2. 12 MiB 源文件（内容可复算，不需要额外哈希依赖）。
    let src = src_root.path().join("e2e-large.bin");
    write_pseudorandom(&src, LARGE_BYTES);
    assert_eq!(
        fs::metadata(&src).expect("读源文件属性").len(),
        LARGE_BYTES,
        "源文件大小不对"
    );
    let before = incoming_dirs(member_root.path());

    // 3. 房主 /send 绝对路径。
    let started = Instant::now();
    owner.send(&format!("/send {}", src.display()));

    // 接收端收全之后才会打印 Ready：「…发来的文件 <名> · <字节> 字节」换行「已存到 <路径>」。
    let ready = member.expect_within("已存到 ", TRANSFER_WAIT);
    let elapsed = started.elapsed();
    let dest = PathBuf::from(rest_after(&ready, "已存到 ").trim());
    println!("12 MiB 传输耗时 {elapsed:?}，成员存到 {}", dest.display());

    // 4. 收下的文件必须和源文件逐字节一致，大小也一致。
    let meta = fs::metadata(&dest).unwrap_or_else(|e| panic!("读不到 {}：{e}", dest.display()));
    assert_eq!(meta.len(), LARGE_BYTES, "收到的文件大小不对：{dest:?}");
    assert_same_bytes(&src, &dest, LARGE_BYTES);
    // 发送端把整份投完后应报「全部片已投递」。
    owner.expect_within("全部片已投递", TRANSFER_WAIT);

    // 5. 分块证据：成员多了一个 xfer 目录，header 记着 3 片 × 4 MiB。
    let after = incoming_dirs(member_root.path());
    assert_eq!(
        after.len(),
        before.len() + 1,
        "接收端应多出一个 xfer 目录：之前 {before:?}，之后 {after:?}"
    );
    let xfer_dir = after
        .iter()
        .find(|dir| !before.contains(dir))
        .expect("找不到这次传输的 xfer 目录")
        .clone();
    assert_eq!(
        dest.parent(),
        Some(xfer_dir.as_path()),
        "「已存到」的路径应该就在这个 xfer 目录里"
    );
    let facts = read_header_facts(&xfer_dir.join("header"));
    assert_eq!(facts.total, LARGE_BYTES, "header 里的总字节数不对");
    assert_eq!(facts.chunk_size, CHUNK_SIZE, "header 里的片大小不是 4 MiB");
    assert_eq!(
        facts.count, EXPECTED_CHUNKS,
        "header 里的片数不是 {EXPECTED_CHUNKS}，说明没走分块"
    );
    assert!(
        xfer_dir.join("done").exists(),
        "收全后应有 done 标记：{:?}",
        xfer_dir
    );
    let leftovers = chunk_names(&xfer_dir);
    assert!(
        leftovers.is_empty(),
        "拼装完成后各片应被删掉，实际还剩 {leftovers:?}"
    );
    println!(
        "分块证据：{} 里 header 记 total={} chunk_size={} count={}，.chunk 残留 {:?}",
        xfer_dir.display(),
        facts.total,
        facts.chunk_size,
        facts.count,
        leftovers
    );

    // 6. 负例：129 MiB 超过 128 MiB 上限，发送端本地就拒，且接收端不产生新目录。
    let too_big = src_root.path().join("e2e-too-big.bin");
    let file = File::create(&too_big).expect("建超限文件");
    file.set_len(TOO_BIG_BYTES).expect("把超限文件拉到 129 MiB");
    drop(file);
    assert_eq!(
        fs::metadata(&too_big).expect("读超限文件属性").len(),
        TOO_BIG_BYTES,
        "超限样本大小不对"
    );

    let dirs_before_deny = incoming_dirs(member_root.path());
    owner.send(&format!("/send {}", too_big.display()));
    let deny = owner.expect_within("传输中止", DENY_WAIT);
    assert!(deny.contains("128"), "拒绝文案里应有上限 128：{deny:?}");
    println!("超限拒绝文案：{deny}");

    // 给可能的迟到帧一点时间，再断言接收端目录没变。
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        incoming_dirs(member_root.path()),
        dirs_before_deny,
        "超限文件不该在接收端产生新的 incoming 目录"
    );

    member.close();
    owner.close();
    relay.stop(&rt);
}

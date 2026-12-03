//! 量化预算门禁：scratch/next/incremental-persist.md §6.2 的上限与 §6.3 的测量方法。
//!
//! 三条用例都跑真回环：中继在测试进程内（serve_listener），客户端是 nyarl 子进程，数字直接
//! 从盘上读——客户端 <data-root>/rooms-v7/<room>/、中继 <data-root>/board-relay/rooms-v6/<room>/。
//!
//! 量的是「一次动作让目录里长了多少字节」（文件被重写但长度不变算 0，文件被删不算负），
//! 以及日志里的**记录条数**（journal-*.log 的帧格式：21 字节头 + [len:u32][kind:1][payload][crc:32]）。
//! 记录条数就是追加次数：一条消息一次 write_all（client/journal.rs 的 append_frame）。
//!
//! 第四条（32 人房 rotate：包数 = 32、总字节 ≤ 20 MiB）不在这里：集成测试建不出 32 人房
//! （31 次入群，每次入群都整树轮换；实测 32 人一次轮换 21.6 s / 15.2 MB）。那条的数字由
//! cargo test --lib capacity -- --nocapture 的探针给出，scratch/next/perf-probe/budget.sh
//! 负责复跑、新旧对照与判阈值。

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 1 KiB 正文：§6.2 的量纲（头部固定约 12.1 KB，正文 1 KiB 折算成 17.6 KB 的 blob）。
const TEXT: usize = 1024;
/// 每一步等待的上限。
const WAIT: Duration = Duration::from_secs(60);
/// 目录静下来的判据：隔这么久再采一次，两次相同就算静了。
const QUIET: Duration = Duration::from_millis(600);

/// 客户端发一条的日志与元数据上限（§6.2：Send 记录 21 B，含头摊销）。
const SEND_BUDGET: u64 = 1024;
/// 客户端收一条的上限（§6.2：Recv 记录 61 B）。
const RECV_BUDGET: u64 = 256;
/// 中继一条消息的元数据预算：§6.2 的 66 B Post + 7 × 42 B Ack，留余量。
const RELAY_META_BUDGET: u64 = 8 * 1024;
/// 中继一条消息最多碰几个文件（blob + 日志 + 状态）。
const RELAY_FILES_BUDGET: usize = 3;
/// §6.2 的 blob 尺寸（1 KiB 正文 → 17.6 KB），只打印，不设上限。
const BLOB_NOMINAL: u64 = 17_600;

/// 用例之间串行：brand::set_data_root 是进程级 OnceLock，中继的磁盘根全进程一份。
fn exclusive() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// 中继磁盘根：第一次用时建临时目录，整个测试二进制共用（set_data_root 只认第一次的值）。
fn relay_root() -> &'static Path {
    static ROOT: OnceLock<tempfile::TempDir> = OnceLock::new();
    let dir = ROOT.get_or_init(|| {
        let dir = tempfile::tempdir().expect("建中继数据根");
        nyarl::brand::set_data_root(dir.path());
        dir
    });
    dir.path()
}

fn port_open(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

/// 中继的 TLS 引脚：从它落盘的自签证书算出来，客户端拿它校验对端。
fn relay_pin(root: &Path) -> String {
    let cert = root.join("board-relay").join("cert.der");
    let der =
        std::fs::read(&cert).unwrap_or_else(|e| panic!("读不到中继证书 {}：{e}", cert.display()));
    let fingerprint = nyarl::network::tls::fingerprint_from_certificate_der(
        &der,
        nyarl::network::tls::FingerprintAlgorithm::Sha256,
    );
    nyarl::network::tls::FingerprintSet::single(fingerprint).format_hex()
}

/// 进程内的中继：自己 bind 127.0.0.1:0，把同一个监听器交给 serve_listener。
struct Relay {
    addr: SocketAddr,
    task: Option<tokio::task::JoinHandle<Result<(), String>>>,
}

impl Relay {
    fn start(rt: &tokio::runtime::Runtime) -> Self {
        // 数据根要在起 serve_listener 之前装好：它在自己的任务里读 brand::data_root()。
        let root = relay_root().to_path_buf();
        // from_std 要在运行时上下文里调。
        let _enter = rt.enter();
        let mut last = String::from("还没试过");
        for _ in 0..12 {
            let listener = match TcpListener::bind(("127.0.0.1", 0)) {
                Ok(listener) => listener,
                Err(error) => {
                    last = format!("bind 127.0.0.1:0 失败：{error}");
                    continue;
                }
            };
            let addr = listener.local_addr().expect("本地地址");
            // from_std 要求交出去的套接字已经是非阻塞的，否则 accept 会卡住反应堆线程。
            if let Err(error) = listener.set_nonblocking(true) {
                last = format!("设置监听器非阻塞失败：{error}");
                continue;
            }
            let listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(error) => {
                    last = format!("转 tokio 监听器失败：{error}");
                    continue;
                }
            };
            let task =
                rt.spawn(async move { nyarl::network::board::serve_listener(listener).await });
            let deadline = Instant::now() + WAIT;
            let mut ready = false;
            while Instant::now() < deadline {
                if root.join("board-relay").join("cert.der").exists() && port_open(addr) {
                    ready = true;
                    break;
                }
                if task.is_finished() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if ready {
                return Self {
                    addr,
                    task: Some(task),
                };
            }
            task.abort();
            last = format!("{addr} 没起来（证书或端口未就绪）");
        }
        panic!("中继连试 12 次都起不来：{last}");
    }

    fn stop(mut self, rt: &tokio::runtime::Runtime) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = rt.block_on(task);
        }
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

/// 一个 nyarl 客户端进程：stdin 喂终端输入，stdout/stderr 收成带超时的行流。
struct Peer {
    label: &'static str,
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    seen: Vec<String>,
}

impl Peer {
    fn spawn(label: &'static str, data_root: &Path, args: &[&str]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_nyarl"))
            .arg("--data-root")
            .arg(data_root)
            .args(args)
            .current_dir(data_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{label}启动失败：{e}"));
        let stdin = child.stdin.take().expect("子进程 stdin");
        let out = child.stdout.take().expect("子进程 stdout");
        let err = child.stderr.take().expect("子进程 stderr");
        let (tx, lines) = channel();
        let tx_err = tx.clone();
        std::thread::spawn(move || pipe_lines(out, tx, ""));
        std::thread::spawn(move || pipe_lines(err, tx_err, "stderr: "));
        Self {
            label,
            child,
            stdin: Some(stdin),
            lines,
            seen: Vec::new(),
        }
    }

    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("子进程 stdin 已关闭");
        writeln!(stdin, "{line}").unwrap_or_else(|e| panic!("{}写 stdin 失败：{e}", self.label));
        stdin
            .flush()
            .unwrap_or_else(|e| panic!("{}刷新 stdin 失败：{e}", self.label));
    }

    /// 等到某一行包含 needle，返回那一行；超时或进程退出就把现场输出带出来失败。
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
                    if self.seen.len() > 60 {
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

    fn fail(&mut self, needle: &str, why: &str) -> ! {
        let tail = self.seen.join(" | ");
        let _ = self.child.kill();
        panic!("{}等不到 {needle:?}（{why}）。最近输出：{tail}", self.label);
    }

    fn close(&mut self) {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = writeln!(stdin, "/quit");
            let _ = stdin.flush();
        }
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Peer {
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

/// 取 marker 之后的第一个词（房间 id、邀请码都这样落在输出里）。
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

/// 一个房间目录的字节快照：文件名 → 长度。
type Snapshot = BTreeMap<String, u64>;

fn snapshot(dir: &Path) -> Snapshot {
    let mut out = Snapshot::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
        out.insert(entry.file_name().to_string_lossy().into_owned(), len);
    }
    out
}

/// 采样到目录静下来：隔 QUIET 再采一次，两次相同就返回。
fn settle(dir: &Path) -> Snapshot {
    let deadline = Instant::now() + WAIT;
    let mut last = snapshot(dir);
    while Instant::now() < deadline {
        std::thread::sleep(QUIET);
        let now = snapshot(dir);
        if now == last {
            return now;
        }
        last = now;
    }
    last
}

/// 两快照之间「长了多少字节」：新文件算全长，已有文件算增量，删掉的算 0。
#[derive(Debug, Default, Clone, Copy)]
struct Growth {
    /// 全部文件长了多少字节
    bytes: u64,
    /// 长了字节的文件个数（= 写过的文件数）
    files: usize,
    /// 其中内容寻址的投递 blob（64 位十六进制文件名）
    blob_bytes: u64,
    /// blob 之外的一切（state 快照、日志卷、state.v6）
    meta_bytes: u64,
}

fn growth(before: &Snapshot, after: &Snapshot) -> Growth {
    let mut out = Growth::default();
    for (name, &len) in after {
        let old = before.get(name).copied().unwrap_or(0);
        if len <= old {
            continue;
        }
        let grew = len - old;
        out.bytes += grew;
        out.files += 1;
        if is_blob(name) {
            out.blob_bytes += grew;
        } else {
            out.meta_bytes += grew;
        }
    }
    out
}

/// 投递 blob 的文件名就是 64 位十六进制的内容指纹（server/state.rs 的 valid_id）。
fn is_blob(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 日志卷里的记录条数：21 字节文件头之后是 [len:u32][kind:1][payload][crc:32]。
///
/// 半条尾记录（正在写的那条）不算，与 journal::walk 的截断规则一致。
fn records_in(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("journal-") || !name.ends_with(".log") {
            continue;
        }
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        total += count_records(&bytes);
    }
    total
}

fn count_records(bytes: &[u8]) -> usize {
    record_kinds(bytes)
        .iter()
        .map(|(_, records, _)| records)
        .sum()
}

/// 一个目录里全部日志卷的记录，按 kind 归并。
fn kinds_in(dir: &Path) -> BTreeMap<u8, (usize, u64)> {
    let mut out: BTreeMap<u8, (usize, u64)> = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("journal-") || !name.ends_with(".log") {
            continue;
        }
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        for (kind, records, size) in record_kinds(&bytes) {
            let slot = out.entry(kind).or_insert((0, 0));
            slot.0 += records;
            slot.1 += size;
        }
    }
    out
}

/// 逐条读帧：返回 (kind, 条数, 该 kind 的字节总数)。
fn record_kinds(bytes: &[u8]) -> Vec<(u8, usize, u64)> {
    const HEADER: usize = 21;
    const OVERHEAD: usize = 9;
    let mut out: BTreeMap<u8, (usize, u64)> = BTreeMap::new();
    if bytes.len() < HEADER {
        return Vec::new();
    }
    let mut at = HEADER;
    while at + OVERHEAD <= bytes.len() {
        let len =
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
        let kind = bytes[at + 4];
        let end = at + OVERHEAD + len;
        if end > bytes.len() {
            break;
        }
        let slot = out.entry(kind).or_insert((0, 0));
        slot.0 += 1;
        slot.1 += (end - at) as u64;
        at = end;
    }
    out.into_iter()
        .map(|(kind, (records, size))| (kind, records, size))
        .collect()
}

/// 房间目录一层的字节与记录明细：客户端与中继都是这个形状。
#[derive(Debug, Clone)]
struct Room {
    bytes: Snapshot,
    records: usize,
    /// kind -> (条数, 字节)
    kinds: BTreeMap<u8, (usize, u64)>,
}

fn measure(dir: &Path) -> Room {
    Room {
        bytes: settle(dir),
        records: records_in(dir),
        kinds: kinds_in(dir),
    }
}

/// 一个目录里新长出来的记录，按 kind 归并：前一轮的快照与这一轮相减。
fn kinds_between(
    before: &BTreeMap<u8, (usize, u64)>,
    after: &BTreeMap<u8, (usize, u64)>,
) -> String {
    let mut parts = Vec::new();
    for (kind, &(records, bytes)) in after {
        let (old_records, old_bytes) = before.get(kind).copied().unwrap_or((0, 0));
        let added = records.saturating_sub(old_records);
        if added == 0 {
            continue;
        }
        parts.push(format!(
            "kind{kind} {added} 条 / {} B",
            bytes.saturating_sub(old_bytes)
        ));
    }
    if parts.is_empty() {
        return "无".to_owned();
    }
    parts.join("，")
}

fn client_room(data_root: &Path, room: &str) -> PathBuf {
    data_root.join("rooms-v7").join(room)
}

fn relay_room(room: &str) -> PathBuf {
    relay_root().join("board-relay").join("rooms-v6").join(room)
}

fn new_runtime(threads: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .expect("建 tokio 运行时")
}

/// 建房：返回（房主进程，房间 id）。
fn create_room(owner_root: &Path, relay: &Relay) -> (Peer, String) {
    let address = relay.addr.to_string();
    let pin = relay_pin(relay_root());
    let mut owner = Peer::spawn("房主", owner_root, &["group", "create", &address, &pin]);
    let room = token_after(&owner.expect("房间已打开 "), "房间已打开 ");
    owner.expect("已进入聊天");
    (owner, room)
}

/// 拉一位成员进房：一张新码、房主批准、两边都报「已进入聊天」。
fn join_member(owner: &mut Peer, label: &'static str, root: &Path, room: &str) -> Peer {
    owner.send("/invite");
    let code = token_after(&owner.expect("邀请码 "), "邀请码 ");
    let mut member = Peer::spawn(label, root, &["group", "join-code"]);
    member.send(&code);
    member.expect("已提交申请，等待房主批准");
    // 房主反复 /pending 直到看见申请：中继在本机，正常是毫秒级。
    let deadline = Instant::now() + WAIT;
    loop {
        owner.send("/pending");
        let mut seen = false;
        while let Ok(line) = owner.lines.recv_timeout(Duration::from_millis(400)) {
            owner.seen.push(line.clone());
            if line.contains("1) ") {
                seen = true;
                break;
            }
        }
        if seen {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "房主在 {WAIT:?} 内没看到待批申请"
        );
    }
    owner.send("/approve 1");
    owner.expect("已批准");
    owner.expect("已进入聊天");
    let joined = token_after(&member.expect("房间已打开 "), "房间已打开 ");
    assert_eq!(joined, room, "{label}加入的房间和房主不是同一个");
    member.expect("已进入聊天");
    member
}

/// 1 KiB 正文：正好 TEXT 个字符，避开会被终端当命令的首字符。
fn text(tag: &str) -> String {
    let mut line = String::from(tag);
    line.push_str(&"k".repeat(TEXT - tag.len()));
    line
}

#[test]
fn client_send_of_one_kib_text_is_one_append_under_one_kib() {
    let _guard = exclusive();
    let rt = new_runtime(2);
    let relay = Relay::start(&rt);
    let owner_root = tempfile::tempdir().expect("建房主临时目录");
    let member_root = tempfile::tempdir().expect("建成员临时目录");
    let (mut owner, room) = create_room(owner_root.path(), &relay);
    let mut member = join_member(&mut owner, "成员", member_root.path(), &room);

    let dir = client_room(owner_root.path(), &room);
    let before = measure(&dir);
    owner.send(&text("budget-send-"));
    owner.expect("已提交投递");
    let after = measure(&dir);
    let grew = growth(&before.bytes, &after.bytes);
    let appends = after.records.saturating_sub(before.records);

    println!(
        "客户端发一条 1 KiB 文本：日志追加 {appends} 条 / {} B；落盘点 {} 个 / {} B（budget: append <= 1, sync <= 1, bytes <= {SEND_BUDGET}，Send 记录定长 21 B）",
        grew.bytes, grew.files, grew.bytes
    );
    // 每个落盘点恰好一次 sync（journal 的 append + sync_data 一次；快照走 atomic 的一次 sync_all），
    // 所以「落盘点 <= 1」就是「sync <= 1」。
    assert!(
        grew.files <= 1,
        "客户端发一条只该有一个落盘点（一次 append + 一次 sync）：实测 {} 个文件长了字节，合计 {} B",
        grew.files,
        grew.bytes
    );
    assert!(
        appends <= 1,
        "客户端发一条只该追加 1 条日志记录：实测 {appends} 条 / {} B",
        grew.bytes
    );
    assert!(
        grew.bytes <= SEND_BUDGET,
        "客户端发一条 1 KiB 文本：实测 {} B，预算 <= {SEND_BUDGET} B",
        grew.bytes
    );
    // 给 perf-probe 的脚本读的定长行（budget.sh 用它拼对照表）。
    println!(
        "PERF client_send appends={appends} bytes={} durable={}",
        grew.bytes, grew.files
    );

    member.close();
    owner.close();
    relay.stop(&rt);
}

#[test]
fn client_receive_of_one_message_is_one_append_under_256_b() {
    let _guard = exclusive();
    let rt = new_runtime(2);
    let relay = Relay::start(&rt);
    let owner_root = tempfile::tempdir().expect("建房主临时目录");
    let member_root = tempfile::tempdir().expect("建成员临时目录");
    let (mut owner, room) = create_room(owner_root.path(), &relay);
    let mut member = join_member(&mut owner, "成员", member_root.path(), &room);

    let dir = client_room(member_root.path(), &room);
    let before = measure(&dir);
    let body = text("budget-recv-");
    owner.send(&body);
    owner.expect("已提交投递");
    member.expect(&format!("  {body}"));
    let after = measure(&dir);
    let grew = growth(&before.bytes, &after.bytes);
    let appends = after.records.saturating_sub(before.records);

    println!(
        "客户端收一条：日志追加 {appends} 条 / {} B；落盘点 {} 个 / {} B（budget: append <= 1, sync <= 1/批, bytes <= {RECV_BUDGET}，Recv 记录定长 61 B）",
        grew.bytes, grew.files, grew.bytes
    );
    // 收一条只在日志里追加，sync 由批（ack 之前）触发：落盘点 <= 1 即「一个批次一次 sync」。
    assert!(
        grew.files <= 1,
        "客户端收一条只该有一个落盘点（一次 append，批内一次 sync）：实测 {} 个文件长了字节，合计 {} B",
        grew.files,
        grew.bytes
    );
    assert!(
        appends <= 1,
        "客户端收一条只该追加 1 条日志记录：实测 {appends} 条 / {} B",
        grew.bytes
    );
    assert!(
        grew.bytes <= RECV_BUDGET,
        "客户端收一条：实测 {} B，预算 <= {RECV_BUDGET} B",
        grew.bytes
    );
    println!(
        "PERF client_receive appends={appends} bytes={} durable={}",
        grew.bytes, grew.files
    );

    member.close();
    owner.close();
    relay.stop(&rt);
}

#[test]
fn relay_room_of_eight_members_costs_le_8_kib_per_message() {
    let _guard = exclusive();
    let rt = new_runtime(4);
    let relay = Relay::start(&rt);
    let owner_root = tempfile::tempdir().expect("建房主临时目录");
    let (mut owner, room) = create_room(owner_root.path(), &relay);
    let mut roots: Vec<tempfile::TempDir> = Vec::new();
    for _ in 0..7 {
        let root = tempfile::tempdir().expect("建成员临时目录");
        let mut member = join_member(&mut owner, "成员", root.path(), &room);
        member.close();
        roots.push(root);
    }

    // 预热一轮：入群期间积在队列里的控制帧要先被成员收回，否则它们会在下面两轮里
    // 一起被确认，把「一条消息的回执」量成「一条消息 + 若干历史控制帧」。
    {
        let mut online = Vec::new();
        for root in &roots {
            let mut member = Peer::spawn("成员", root.path(), &["group", "open", &room]);
            member.expect("已进入聊天");
            online.push(member);
        }
        std::thread::sleep(Duration::from_secs(2));
        for member in &mut online {
            member.close();
        }
        settle(&relay_room(&room));
    }

    // 两轮都分两段量：成员离线时投递（blob 留在中继上），成员上线后再量回执那一段。
    // 这样 blob 与回执都能在盘上看到，不会被「全部确认后删 blob」抹平。
    let dir = relay_room(&room);
    let mut rounds = Vec::new();
    for round in 0..2 {
        let before = measure(&dir);
        let body = text(&format!("budget-relay-{round}-"));
        owner.send(&body);
        owner.expect("已提交投递");
        let posted = measure(&dir);
        let post = growth(&before.bytes, &posted.bytes);
        let post_kinds = kinds_between(&before.kinds, &posted.kinds);
        let mut online = Vec::new();
        for root in &roots {
            let mut member = Peer::spawn("成员", root.path(), &["group", "open", &room]);
            member.expect("已进入聊天");
            member.expect(&format!("  {body}"));
            online.push(member);
        }
        let acked = measure(&dir);
        let ack = growth(&posted.bytes, &acked.bytes);
        let ack_kinds = kinds_between(&posted.kinds, &acked.kinds);
        println!(
            "中继 @8 人 第 {} 轮：投递段 blob {} B + 元数据 {} B（{post_kinds}）；回执段元数据 {} B（{ack_kinds}）；单条元数据合计 {} B（budget: 元数据 <= {RELAY_META_BUDGET} B, Ack <= 64 B/条）；落盘点 {}+{} 个（budget: sync <= {RELAY_FILES_BUDGET}）",
            round + 1,
            post.blob_bytes,
            post.meta_bytes,
            ack.meta_bytes,
            post.meta_bytes + ack.meta_bytes,
            post.files,
            ack.files
        );
        assert!(
            post.blob_bytes >= BLOB_NOMINAL - 512,
            "中继 @8 人第 {} 轮：消息本体 blob 实测 {} B，§6.2 的名义值是 {BLOB_NOMINAL} B（不可省）",
            round + 1,
            post.blob_bytes
        );
        assert!(
            post.meta_bytes + ack.meta_bytes <= RELAY_META_BUDGET,
            "中继 @8 人第 {} 轮：一条消息的元数据写入实测 {} B（投递 {} + 回执 {}），预算 <= {RELAY_META_BUDGET} B",
            round + 1,
            post.meta_bytes + ack.meta_bytes,
            post.meta_bytes,
            ack.meta_bytes
        );
        assert!(
            ack.meta_bytes <= 7 * 64,
            "中继 @8 人第 {} 轮：7 条回执实测 {} B，预算 <= {} B（每条 42 B，上限 64 B）",
            round + 1,
            ack.meta_bytes,
            7 * 64
        );
        // blob 的 atomic、Post 记录的 append+sync、回执批的一次 sync：每个落盘点一次 sync。
        assert!(
            post.files + ack.files <= RELAY_FILES_BUDGET,
            "中继 @8 人第 {} 轮：一条消息有 {} 个落盘点（投递 {} + 回执 {}），预算 <= {RELAY_FILES_BUDGET} 次 sync",
            round + 1,
            post.files + ack.files,
            post.files,
            ack.files
        );
        println!(
            "PERF relay_message round={} blob={} post={} ack={} meta={} durable={}",
            round + 1,
            post.blob_bytes,
            post.meta_bytes,
            ack.meta_bytes,
            post.meta_bytes + ack.meta_bytes,
            post.files + ack.files
        );
        rounds.push((post, ack));
        for member in &mut online {
            member.close();
        }
    }

    // seen 环灌满前后单条成本不变的回归点：两轮逐项相等。
    assert_eq!(
        rounds[1].0.meta_bytes + rounds[1].1.meta_bytes,
        rounds[0].0.meta_bytes + rounds[0].1.meta_bytes,
        "两轮单条消息的元数据写入应当相等：第一轮 {} B，第二轮 {} B",
        rounds[0].0.meta_bytes + rounds[0].1.meta_bytes,
        rounds[1].0.meta_bytes + rounds[1].1.meta_bytes
    );
    assert_eq!(
        rounds[1].0.blob_bytes, rounds[0].0.blob_bytes,
        "两轮单条消息的 blob 字节应当相等：第一轮 {} B，第二轮 {} B",
        rounds[0].0.blob_bytes, rounds[1].0.blob_bytes
    );
    println!(
        "中继 @8 人：单条消息整房写入 {} B（blob {} B + 元数据 {} B），元数据预算 {RELAY_META_BUDGET} B",
        rounds[0].0.bytes + rounds[0].1.bytes,
        rounds[0].0.blob_bytes,
        rounds[0].0.meta_bytes + rounds[0].1.meta_bytes
    );

    owner.close();
    drop(roots);
    relay.stop(&rt);
}

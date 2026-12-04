use super::{
    admission::{Admission, Invite},
    attachment::{Attachment, Sending},
};
use super::{
    group::{fingerprint, Group, MAX_ARTIFACT},
    read_frame, write_frame, Frame, RelayEndpoint, Result, LIMIT,
};
use crate::network::tls::FingerprintSet;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::network::tor;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::io::BufRead;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::{sleep_until, Instant};
use zeroize::{Zeroize, Zeroizing};

pub(crate) enum BoardInput {
    Terminal(String),
    Displayed(String),
    Forget,
    Invite,
    File(Attachment),
    Say(String),
    Remove(String),
    /// 按路径发送大文件（≤128 MiB，分块 Post）；老路径仍走 File(Attachment)
    SendFile {
        path: String,
    },
    /// 停发一次大文件传输；已投的片留在中继，靠过期或确认释放（设计 §4.3）。
    /// 由 GUI/Android 派发；CLI 在发送期间只能敲 /cancel（见 outgoing::send）。
    #[allow(dead_code)]
    Cancel {
        xfer_id: [u8; 16],
    },
}

/// 一条待批申请（界面用）：申请设备、指纹短码、申请与到期时刻（Unix 秒）。
/// 移动端只转发事件、不读这些字段（桌面界面与 CLI 才读）；字段随事件一起构造，因此不裁剪。
#[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
#[derive(Clone, Debug)]
pub(crate) struct WaitEntry {
    pub who: String,
    pub short: String,
    pub claimed_at: u64,
    pub expires_at: u64,
    pub old: bool,
}

/// 一次传输失败发生在哪一侧：本机把卡片供出去（上传），还是本机拉别人的卡片（下载）。
///
/// 由产生失败的那一层定下（拉取任务 = [`Direction::Download`]，种子任务 = [`Direction::Upload`]），
/// 界面不再按「最早一单还在拉」去猜。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    Upload,
    Download,
}

impl Direction {
    /// 界面与终端文案里的方向词。
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Upload => "上传",
            Self::Download => "下载",
        }
    }
}

/// 移动端只转发事件、不读其中部分字段（桌面界面与 CLI 才读）。
#[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
pub(crate) enum BoardEvent {
    RoomReady {
        room: String,
        address: String,
        pin: String,
        device: String,
        members: Option<Vec<String>>,
    },
    DisplayToken(String),
    Connected {
        address: String,
        pin: String,
        owner: String,
        device: String,
        members: Vec<String>,
        request: Option<Vec<u8>>,
        tor: bool,
    },
    Message {
        author: Option<String>,
        text: String,
    },
    Members(Vec<String>),
    /// 房主的待批申请：每次全量，空列表表示没有（界面据此收起区块）。
    Pending(Vec<WaitEntry>),
    Sync(Vec<String>),
    Submitted {
        digest: [u8; 32],
        total: usize,
    },
    Delivered {
        author: String,
        digests: Vec<[u8; 32]>,
    },
    Invite(String),
    File {
        author: Option<String>,
        file: Attachment,
    },
    /// 拉取通道：新卡片（展示名、字节数、完整 cid、种子数）
    Card {
        name: String,
        size: u64,
        cid: String,
        seeds: usize,
    },
    /// 拉取或分享的进度
    Pull {
        name: String,
        done: u64,
        total: u64,
    },
    /// 拉取完成：已落盘的位置
    PullDone {
        name: String,
        path: String,
        size: u64,
    },
    /// 传输失败：哪张卡片（完整 cid）、哪个方向、原因
    PullFailed {
        cid: String,
        direction: Direction,
        reason: String,
    },
    /// 分块上传被中继以空间不足拒掉：已改成种子直传，界面上要点出这一跳
    SeedFallback {
        name: String,
        size: u64,
    },
    Problem(String),
    Removed,
    Info(String),
}

/// 大文件传输的进度状态（设计 §4.2）：发送侧走 Queued→Hashing→Sending，接收侧走
/// Receiving→Complete/Incomplete，两侧共用 Cancelled/Denied。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TransferState {
    Hashing,
    Queued,
    Sending,
    Awaiting,
    Receiving,
    Complete,
    Incomplete,
    Cancelled,
    Denied(String),
}

/// 进度文案：一条一行；发送期间本机暂停接收（设计 §5.5）。末尾的传输号给用户指认是哪一份
pub(super) fn transfer_text(
    xfer: &[u8; 16],
    name: &str,
    done: u64,
    total: u64,
    state: &TransferState,
) -> String {
    let percent = done.saturating_mul(100).checked_div(total).unwrap_or(100);
    let line = match state {
        TransferState::Hashing => format!("{name}：正在计算校验清单（{done}/{total} 字节）"),
        TransferState::Queued => format!("{name}：排队等待发送 · {total} 字节"),
        TransferState::Sending => {
            format!("{name}：已发送 {percent}%（{done}/{total} 字节），发送期间暂停接收")
        }
        TransferState::Awaiting => format!("{name}：全部片已投递，等待对方收全"),
        TransferState::Receiving => format!("{name}：已接收 {percent}%（{done}/{total} 字节）"),
        TransferState::Complete => format!("{name}：传输完成"),
        TransferState::Incomplete => format!("{name}：未收全（{done}/{total} 字节），等待补发"),
        TransferState::Cancelled => {
            format!("{name}：已停止发送；已投的片留在中继，等过期或对方确认释放")
        }
        TransferState::Denied(text) => format!("{name}：传输中止——{text}"),
    };
    format!("{line} · 传输 {}", hex::encode(&xfer[..4]))
}

/// 传输层播报给界面的一条通知；client 把它映射成 [BoardEvent]，接收侧单测直接看它。
#[derive(Clone, Debug)]
pub(crate) enum Notice {
    Transfer {
        xfer_id: [u8; 16],
        name: String,
        done: u64,
        total: u64,
        state: TransferState,
    },
    Ready {
        author: Option<String>,
        name: String,
        path: PathBuf,
        size: u64,
    },
    /// 分块上传没走通（中继空间不足）：这一条叫界面准备好接一张自己名下的种子卡片
    Fallback {
        name: String,
        size: u64,
    },
    Problem(String),
}

// durable 房间把对端消息正文、文件名原样送进终端，ESC(0x1b) 与 C0/C1 控制字符可改写光标、颜色、标题
// 或伪装成正常输出；这里在展示层统一剔除，防终端转义序列注入。
// 保留 \n 与 \t：多行消息与对齐的正常显示不能变（char::is_control 覆盖 C0、DEL 与 8-bit C1）。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn strip_control(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl BoardEvent {
    pub(super) fn cli_text(&self) -> Option<String> {
        // 过滤器套住整个 match：Message 之外的文件名、设备 id、邀请码、Info/Problem 同样可能是对端可控文本。
        Some(strip_control(&match self {
            Self::RoomReady { room, device, .. } => {
                format!("房间已打开 {room}\n本机群内设备 {device}\n已进入聊天")
            }
            Self::DisplayToken(_) => return None,
            Self::Connected {
                owner, device, tor, ..
            } => {
                let route = if *tor { "Tor" } else { "直连" };
                format!("无历史群组已连接（{route}）。群主身份指纹 {owner}\n本机群内设备 {device}\n/help 查看命令，/quit 结束并丢弃本次群状态。")
            }
            Self::Message { author, text } => {
                format!("{}  {text}", author.as_ref().map_or("我", |id| &id[..12]))
            }
            Self::Members(_) => "群成员已更新".into(),
            Self::Pending(items) => pending_text(items),
            Self::Sync(ids) if ids.is_empty() => "当前没有待确认的成员".into(),
            Self::Sync(ids) => format!(
                "{} 位成员近期未确认群名单，仍可发送（{}）",
                ids.len(),
                ids.iter()
                    .map(|id| &id[..12])
                    .collect::<Vec<_>>()
                    .join("、")
            ),
            Self::Submitted { total: 0, .. } => "已发出，房间内只有自己".into(),
            Self::Submitted { digest, total } => format!(
                "已发出 {} · 等待 {} 位成员确认接收",
                hex::encode(&digest[..6]),
                total
            ),
            Self::Delivered { author, digests } => format!(
                "{} 确认接收 {}",
                &author[..12],
                digests
                    .iter()
                    .map(|id| hex::encode(&id[..6]))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            Self::Removed => "本机已被移出群组".into(),
            Self::Card {
                name,
                size,
                cid,
                seeds,
            } => format!(
                "卡片 {name} · {size} 字节 · cid {}… · {seeds} 个种子",
                cid.get(..12).unwrap_or(cid)
            ),
            Self::Pull {
                name, done, total, ..
            } => format!("拉取 {name} · {done}/{total} 字节"),
            Self::PullDone { name, size, path } => {
                format!("已下载 {name} · {size} 字节\n已存到 {path}")
            }
            Self::PullFailed {
                cid,
                direction,
                reason,
            } => format!(
                "{}失败：{reason}（卡片 cid {}…）",
                direction.label(),
                cid.get(..12).unwrap_or(cid)
            ),
            // 终端侧已经在 Denied 那一行报过「改为直传」，这里不再重报一遍
            Self::SeedFallback { .. } => return None,
            Self::Info(line) => line.clone(),
            Self::Invite(code) => format!("邀请码 {code}"),
            Self::File { author, file } => format!(
                "{} 文件 {} · {} 字节",
                author.as_ref().map_or("我", |id| &id[..12]),
                file.name,
                file.data.len()
            ),
            Self::Problem(message) => message.clone(),
        }))
    }
}

/// 待批列表的终端文案：与 GUI 用同一份 [`WaitEntry`]，行序就是 `/approve` 的序号。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn pending_text(items: &[WaitEntry]) -> String {
    if items.is_empty() {
        return "没有待批的加入申请".to_owned();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut text = String::new();
    for (i, item) in items.iter().enumerate() {
        let waited = now.saturating_sub(item.claimed_at);
        let left = item.expires_at.saturating_sub(now);
        let old = if item.old {
            "（旧版邀请码）"
        } else {
            ""
        };
        text.push_str(&format!(
            "{}) {} 已等待 {waited} 秒 · 剩 {left} 秒{old}\n",
            i + 1,
            item.short
        ));
    }
    text.push_str("批准 /approve 序号 · 拒绝 /reject 序号（拒绝即作废那张邀请码）");
    text
}

const USAGE: &str = "nyarl group create HOST:PORT TLS_PIN\nnyarl group join HOST:PORT TLS_PIN OWNER_FINGERPRINT\n.onion 地址可追加 --bridge-file PATH";
fn key(s: &str) -> Result<[u8; 32]> {
    Ok(hex::decode(s)?
        .try_into()
        .map_err(|_| "指纹长度须为 32 字节")?)
}

fn read_file(path: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_ARTIFACT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ARTIFACT {
        return Err("文件过大".into());
    }
    Ok(bytes)
}
fn write_new(path: &str, bytes: &[u8]) -> Result<()> {
    let path = std::path::Path::new(path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    crate::file_permissions::restrict_to_owner(file.path())?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

fn command(
    group: &mut Group,
    line: &str,
    emit: &mut impl FnMut(String),
) -> Result<Option<Vec<u8>>> {
    if !line.starts_with('/') {
        return group.send(line).map(Some);
    }
    let args: Vec<_> = line.split_whitespace().collect();
    match args.as_slice() {
        ["/request", path] => {
            write_new(path, group.request())?;
            emit(format!("请通过已核实的渠道把申请文件和这个完整指纹交给群主 {}", hex::encode(fingerprint(group.request()))));
        }
        ["/approve", src, hash, dst] => {
            let control = group.approve(&read_file(src)?, &key(hash)?, |bytes| write_new(dst, bytes))?;
            emit(format!("已生成该设备的入群回执 {dst}"));
            return Ok(Some(control));
        }
        ["/accept", path] => { group.join(&read_file(path)?)?; emit("已加入".into()); }
        ["/kick", id] => return group.kick(id).map(Some),
        ["/members"] => { for id in group.members() { emit(id); } }
        _ => emit("/invite   /file PATH   /save PATH   /request FILE   /approve REQUEST SHA256 WELCOME   /accept WELCOME   /members   /kick DEVICE_ID   /quit".into()),
    }
    Ok(None)
}

// Retain one file for the terminal's explicit /save operation. GUI saves from its transcript.
#[derive(Default)]
struct Transfers {
    sending: Option<Sending>,
    last_file: Option<Attachment>,
}
impl Transfers {
    fn membership_changed(&mut self, emit: &mut impl FnMut(BoardEvent)) {
        if self.sending.take().is_some() {
            emit(BoardEvent::Problem(
                "成员已变更，文件传输已停止，请重新发送。".into(),
            ));
        }
    }
}

fn handle_input(
    group: &mut Group,
    admission: &mut Admission,
    files: &mut Transfers,
    action: BoardInput,
    service: (&str, &str),
    echo: &mut Option<String>,
    emit: &mut impl FnMut(BoardEvent),
) -> Result<Option<Vec<u8>>> {
    let action = match action {
        BoardInput::Terminal(s) if s == "/invite" => BoardInput::Invite,
        BoardInput::Terminal(s) if s.starts_with("/file ") => {
            BoardInput::File(Attachment::load(std::path::Path::new(s[6..].trim()))?)
        }
        BoardInput::Terminal(s) if s.starts_with("/save ") => {
            files
                .last_file
                .as_ref()
                .ok_or("还没有收到文件")?
                .save(std::path::Path::new(s[6..].trim()))?;
            emit(BoardEvent::Info("文件已保存".into()));
            return Ok(None);
        }
        BoardInput::Terminal(s) if !s.starts_with('/') => BoardInput::Say(s),
        other => other,
    };
    match action {
        BoardInput::Displayed(_) | BoardInput::Forget => Ok(None),
        BoardInput::Say(text) => {
            let cell = group.send(&text)?;
            *echo = Some(text);
            Ok(Some(cell))
        }
        BoardInput::Remove(device) => {
            let control = group.kick(&device)?;
            files.membership_changed(emit);
            emit(BoardEvent::Members(group.members()));
            Ok(Some(control))
        }
        BoardInput::Invite => {
            emit(BoardEvent::Invite(
                admission.issue(group, service.0, service.1)?,
            ));
            Ok(None)
        }
        BoardInput::File(file) => {
            if files.sending.is_some() || group.members().is_empty() {
                return Err("当前无法发送，请待上一项完成后重试。".into());
            }
            files.sending = Some(Sending::new(file));
            emit(BoardEvent::Info("正在发送文件…".into()));
            Ok(None)
        }
        // 分块大文件只走已保存的 durable 房间；这条链路没有分块通道
        BoardInput::SendFile { .. } => {
            emit(BoardEvent::Info("大文件传输只在已保存的群聊里可用".into()));
            Ok(None)
        }
        BoardInput::Cancel { .. } => Ok(None),
        BoardInput::Terminal(line) => {
            let out = command(group, &line, &mut |s| emit(BoardEvent::Info(s)))?;
            if out.is_some() {
                files.membership_changed(emit);
            }
            Ok(out)
        }
    }
}

struct Pending {
    digest: [u8; 32],
    deadline: Instant,
    // Assigned to the roster at submission, even if membership changes before the relay ACK.
    echo: Option<(BoardEvent, BoardEvent)>,
}

fn receive_cell(
    group: &mut Group,
    admission: &mut Admission,
    files: &mut Transfers,
    cell: &[u8],
    emit: &mut impl FnMut(BoardEvent),
) {
    let event = match admission.receive(group, cell) {
        Ok(true) => BoardEvent::Members(group.members()),
        Ok(false) => match group.receive(cell) {
            Ok(Some(event)) => event,
            Ok(None) => return,
            Err(_) => BoardEvent::Info("已拒绝一个无效或过期的群数据包".into()),
        },
        Err(_) => return,
    };
    match &event {
        BoardEvent::File { file, .. } => files.last_file = Some(file.clone()),
        BoardEvent::Members(_) => files.membership_changed(emit),
        _ => {}
    }
    // 旧格式对端发来的内容没有内层信封：照读，但必须让用户知道（设计 §10 决策 1）。
    let legacy = group.take_legacy_notice();
    if legacy && matches!(event, BoardEvent::Message { .. } | BoardEvent::File { .. }) {
        emit(BoardEvent::Info(
            "收到一条未加内层的旧格式消息（对端版本较旧）".into(),
        ));
    }
    emit(event);
}

async fn chat(
    mut group: Group,
    endpoint: &RelayEndpoint<'_>,
    pin: FingerprintSet,
    address: &str,
    invite: Option<Invite>,
    mut input: tokio::sync::mpsc::Receiver<BoardInput>,
    mut emit: impl FnMut(BoardEvent),
) -> Result<()> {
    let stream = endpoint.connect(pin).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let members = group.members();
    emit(BoardEvent::Connected {
        address: address.to_owned(),
        pin: pin.format_hex(),
        owner: group.owner(),
        device: group.device.clone(),
        request: members.is_empty().then(|| group.request().to_vec()),
        members,
        tor: endpoint.via_tor(),
    });
    let mut admission = Admission::new(invite);
    let mut files = Transfers::default();
    let service_pin = pin.format_hex();
    let mut pending: Option<Pending> = None;
    let mut previous_sync = None;
    // unconfirmed 名单一变就补一次房间密钥自愈（设计 §4.4 live）
    let mut resync_due = false;
    let mut last_epoch = group.epoch();
    let mut join_at = Instant::now();
    let mut presence_at = join_at;
    let mut repair_delay = Duration::from_secs(2);
    let mut repair_at = join_at + repair_delay;
    let mut housekeeping = tokio::time::interval(Duration::from_secs(10));
    housekeeping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        // Partial TLS frames survive input and timer wakeups. Dropping chat closes both halves.
        let reading = read_frame(&mut reader);
        tokio::pin!(reading);
        let frame = loop {
            if group.epoch() != last_epoch {
                last_epoch = group.epoch();
                repair_delay = Duration::from_secs(2);
                repair_at = Instant::now() + repair_delay;
            }
            if last_epoch.is_some() {
                let missing = group.unconfirmed(std::time::Instant::now());
                if previous_sync.as_ref() != Some(&missing) {
                    resync_due = !missing.is_empty();
                    emit(BoardEvent::Sync(missing.clone()));
                    previous_sync = Some(missing);
                }
            }
            let available = pending.is_none();
            let regular = available && admission.outbound.is_empty();
            let deadline = pending.as_ref().map_or_else(Instant::now, |p| p.deadline);
            let mut echo = None;
            let out = tokio::select! {
                incoming = &mut reading => break incoming?,
                _ = sleep_until(deadline), if !available => return Err("等待中继确认超时，请重新连接".into()),
                _ = housekeeping.tick() => {
                    group.expire_transient();
                    admission.expire(&group);
                    continue;
                }
                () = std::future::ready(()), if available && !regular => admission.outbound.pop_front(),
                _ = sleep_until(join_at), if regular && admission.joining() => {
                    join_at = Instant::now() + Duration::from_secs(4);
                    admission.request(&group)?
                }
                _ = sleep_until(presence_at), if regular && group.presence_needed() => {
                    presence_at = Instant::now() + Duration::from_millis(300);
                    Some(group.presence(std::time::Instant::now())?)
                }
                _ = sleep_until(repair_at), if regular && group.has_repairs() => {
                    repair_delay = (repair_delay * 2).min(Duration::from_secs(120));
                    repair_at = Instant::now() + repair_delay;
                    group.next_repair()?
                }
                () = std::future::ready(()), if regular && group.has_control() => group.take_control(),
                // 房主重发 op 1，其余成员发 op 2 请求（同一把房间密钥，新 nonce）
                () = std::future::ready(()), if regular && resync_due => {
                    resync_due = false;
                    if group.is_owner() {
                        group.queue_room_key()?;
                        None
                    } else {
                        Some(group.request_room_key()?)
                    }
                }
                action = input.recv(), if regular => {
                    let Some(action) = action else { return Ok(()) };
                    if let BoardInput::Terminal(line) = &action {
                        if line == "/quit" { return Ok(()) }
                        if line.is_empty() { continue }
                    }
                    let mut text = None;
                    match handle_input(&mut group, &mut admission, &mut files, action,
                        (address, &service_pin), &mut text, &mut emit) {
                        Ok(cell) => {
                            if let (Some(text), Some(slot)) = (text, &cell) {
                                let submitted = group.track_sent(slot, text.as_bytes());
                                echo = Some((BoardEvent::Message { author: None, text }, submitted));
                            }
                            cell
                        }
                        Err(e) => { emit(BoardEvent::Problem(e.to_string())); None }
                    }
                }
                () = std::future::ready(()), if regular && files.sending.is_some() => {
                    let tx = files.sending.as_mut().expect("active transfer");
                    match tx.next(&mut group) {
                        Ok((slot, finished)) => {
                            if let Some(file) = finished {
                                let submitted = group.track_sent(&slot, &file.data);
                                echo = Some((BoardEvent::File { author: None, file }, submitted));
                                files.sending = None;
                            }
                            Some(slot)
                        }
                        Err(e) => {
                            files.sending = None;
                            emit(BoardEvent::Problem(e.to_string()));
                            None
                        }
                    }
                }
            };
            if let Some(cell) = out {
                write_frame(&mut writer, &cell).await?;
                pending = Some(Pending {
                    digest: fingerprint(&cell),
                    deadline: Instant::now() + LIMIT,
                    echo,
                });
            }
        };
        match frame {
            Frame::Ack(digest) => {
                let confirmed = pending
                    .take()
                    .filter(|p| p.digest == digest)
                    .ok_or("中继确认与提交的密文不符")?;
                if let Some((event, submitted)) = confirmed.echo {
                    emit(event);
                    emit(submitted);
                }
            }
            Frame::Data(cell) => {
                receive_cell(&mut group, &mut admission, &mut files, &cell, &mut emit);
                if group.evicted() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn run_client(
    args: impl IntoIterator<Item = impl Into<String>>,
) -> std::result::Result<(), String> {
    let (tx, input) = tokio::sync::mpsc::channel(8);
    let display_tx = tx.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            let quit = line == "/quit";
            if tx.blocking_send(BoardInput::Terminal(line)).is_err() || quit {
                break;
            }
        }
        let _ = tx.blocking_send(BoardInput::Terminal("/quit".into()));
    });
    run_session(args.into_iter().map(Into::into).collect(), input, |event| {
        if let BoardEvent::DisplayToken(key) = &event {
            let tx = display_tx.clone();
            let key = key.clone();
            tokio::spawn(async move {
                let _ = tx.send(BoardInput::Displayed(key)).await;
            });
        }
        if let Some(line) = event.cli_text() {
            println!("{line}");
        }
    })
    .await
}

pub(crate) async fn run_session(
    args: Vec<String>,
    input: tokio::sync::mpsc::Receiver<BoardInput>,
    emit: impl FnMut(BoardEvent),
) -> std::result::Result<(), String> {
    let main = async {
        let mut args = Zeroizing::new(args);
        let (args, bridge_path) = match args.as_mut_slice() {
            [args @ .., flag, path] if flag == "--bridge-file" => (args, Some(path)),
            args => (args, None),
        };
        let persistent = matches!(args,[m,..] if m=="create"||m=="open"||m=="join-code");
        if persistent {
            let address = match args {
                [m, v] if m == "join-code" => super::address_for_invite(v)?,
                [m, room] if m == "open" => super::durable::address_for_room(room)?,
                [_, a, _] => a.clone(),
                _ => return Err(USAGE.into()),
            };
            let route = RelayEndpoint::parse(&address)?;
            if !route.via_tor() {
                if bridge_path.is_some() {
                    return Err("网桥只适用于 .onion 中继地址".into());
                }
                return super::durable::session(args, input, emit).await;
            }
            // parse 已经拒过 .onion；这里留一道兜底，保证永远到不了 tor::init_tor_client。
            #[cfg(any(target_os = "android", target_os = "ios"))]
            return Err(super::ONION_NEEDS_TOR.into());
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                let bridge = bridge_path
                    .map(|p| read_file(p))
                    .transpose()?
                    .map(String::from_utf8)
                    .transpose()?;
                tor::init_tor_client(
                    bridge.as_deref(),
                    &crate::brand::data_root().join("board-tor"),
                )
                .await?;
                let result = super::durable::session(args, input, emit).await;
                tor::shutdown_tor_client().await;
                return result;
            }
        }
        let invite = match args {
            [mode, code] if mode == "join-live-code" => {
                let invite = Invite::decode(code)?;
                code.zeroize();
                Some(invite)
            }
            _ => None,
        };
        let (address, pin, owner) = match args {
            [mode, _] if mode == "join-live-code" => {
                let i = invite.as_ref().ok_or("邀请码无效")?;
                (i.address.clone(), i.pin.clone(), Some(key(&i.owner)?))
            }
            [mode, address, pin] if mode == "create-live" => (address.clone(), pin.clone(), None),
            [mode, address, pin, owner] if mode == "join" => {
                (address.clone(), pin.clone(), Some(key(owner)?))
            }
            _ => return Err(USAGE.into()),
        };
        let endpoint = RelayEndpoint::parse(&address)?;
        let pins = FingerprintSet::parse_hex(&pin)?;
        let group = Group::new(owner)?;
        if !endpoint.via_tor() {
            if bridge_path.is_some() {
                return Err("网桥只适用于 .onion 中继地址".into());
            }
            return chat(group, &endpoint, pins, &address, invite, input, emit).await;
        }
        // 同上一处：parse 已经拒过 .onion，这里是第二道兜底。
        #[cfg(any(target_os = "android", target_os = "ios"))]
        return Err(super::ONION_NEEDS_TOR.into());
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let bridge = bridge_path
                .map(|path| read_file(path))
                .transpose()?
                .map(String::from_utf8)
                .transpose()?;
            tor::init_tor_client(
                bridge.as_deref(),
                &crate::brand::data_root().join("board-tor"),
            )
            .await?;
            let result = chat(group, &endpoint, pins, &address, invite, input, emit).await;
            tor::shutdown_tor_client().await;
            result
        }
    };
    main.await.map_err(|e| e.to_string())
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod tests {
    use super::*;

    fn message(text: &str) -> BoardEvent {
        BoardEvent::Message {
            author: Some("0123456789ab".into()),
            text: text.into(),
        }
    }

    #[test]
    fn pending_cli_text_keeps_the_queue_lines_and_the_next_step() {
        let items = vec![
            WaitEntry {
                who: "a".repeat(64),
                short: "aaaaaaaa".into(),
                claimed_at: 1_000,
                expires_at: 2_000,
                old: false,
            },
            WaitEntry {
                who: "b".repeat(64),
                short: "bbbbbbbb".into(),
                claimed_at: 1_000,
                expires_at: 2_000,
                old: true,
            },
        ];
        let text = pending_text(&items);
        assert!(text.starts_with("1) aaaaaaaa 已等待 "), "{text}");
        assert!(text.contains("2) bbbbbbbb"), "{text}");
        assert!(text.contains("（旧版邀请码）"), "{text}");
        assert!(text.ends_with("批准 /approve 序号 · 拒绝 /reject 序号（拒绝即作废那张邀请码）"));
        assert_eq!(pending_text(&[]), "没有待批的加入申请");
    }

    #[test]
    fn cli_text_drops_terminal_escape_sequences() {
        let line = message("a\u{1b}[2Jb\u{7}\u{9b}31m").cli_text().unwrap();
        assert_eq!(line, "0123456789ab  a [2Jb  31m");
        assert!(!line.chars().any(char::is_control));
    }

    #[test]
    fn cli_text_keeps_newline_and_tab() {
        let line = message("第一行\n第二行\t列").cli_text().unwrap();
        assert!(line.ends_with("第一行\n第二行\t列"));
    }

    #[test]
    fn cli_text_filters_every_variant_not_just_message() {
        let file = BoardEvent::File {
            author: Some("0123456789ab".into()),
            file: Attachment {
                name: "x\u{1b}[31m.txt".into(),
                data: std::sync::Arc::new(Zeroizing::new(Vec::new())),
            },
        };
        assert!(!file.cli_text().unwrap().contains('\u{1b}'));
        assert!(!BoardEvent::Info("\u{1b}]0;pwned\u{7}".into())
            .cli_text()
            .unwrap()
            .contains('\u{1b}'));
    }
}

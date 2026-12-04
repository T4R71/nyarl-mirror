//! Shared TLS listener for durable rooms and the legacy live protocol.
mod admission;
mod durable;
pub use durable::saved_rooms;
pub(crate) fn forget_local(id: &str) -> Result<()> {
    durable::forget_local(id)
}
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) fn saved_address(id: &str) -> Result<String> {
    durable::address_for_room(id)
}
#[cfg(target_os = "android")]
pub(crate) use durable::configure as configure_rooms;
pub(crate) fn address_for_invite(s: &str) -> Result<String> {
    durable::invite_address(s).map_err(|e| match e {
        // 旧格式自带的提示要原样透出：说成「粘贴不完整」会把用户引向错误的操作。
        durable::InviteFault::Old => durable::OLD_INVITE.into(),
        durable::InviteFault::Broken(_) => {
            if admission::Invite::decode(s).is_ok() {
                "这是旧版临时群的邀请码，请群主创建新版房间并重新邀请。".into()
            } else {
                "邀请码无效，请粘贴完整内容。".into()
            }
        }
    })
}
mod attachment;
pub(crate) use attachment::{Attachment, FILE_LIMIT};
mod group;
/// 分档阈值与「房间空间不足」的判据：GUI、CLI、拉取通道共用一处数字。
pub(crate) mod limits;
mod terminal;
pub(crate) use group::MAX_TEXT;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use terminal::run_client;
/// 传输方向：桌面界面按它把失败写成「上传/下载」，与后端产生失败的那一侧同名。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) use terminal::Direction;
pub(crate) use terminal::{run_session, BoardEvent, BoardInput, WaitEntry};

use crate::network::{
    endpoint::{parse_host_port, AsyncStream},
    tls::{connect_tls_pinned_set, FingerprintSet},
};
// accept_relay_tls 只在桌面中继里用；android 下这个模块名没有引用点，单独按平台引入才不报 unused。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::network::tls;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::network::tor;
use rand::RngCore as _;
use std::time::Duration;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    time::timeout,
};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use durable::pipe::relay::{Limits as PipeLimits, Registry as PipeRegistry};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tokio::sync::{broadcast, Semaphore};

const CELL: usize = 32768;
/// 持久群（NYB3）的成员上限，也就是每次轮换建出的 MLS 树叶子数。
///
/// 产品口径 8–32 人（`scratch/next/product-decisions.md`）。树按上限建满、叶子打乱，
/// 因此树规模不随真实人数变化，旁观者推不出群里有几个人；代价是每代快照与每人一份的
/// 轮换包都按 32 片算（实测数字见 `durable/capacity.rs`）。
///
/// 不能再往上调的两个硬约束：`durable/server/state.rs` 的等待位图是 `u32`（32 位，
/// 一位一位成员），以及轮换命令要装进单帧 `MAX_WIRE` 的预算。
pub(crate) const MAX_MEMBERS: usize = 32;
/// 旧版临时群（NYB1/NYB2，命令行 `create-live` / `join-live-code`）的成员上限。
///
/// 与持久群无关，也不随产品容量上调：这条通道一次成员变更要把每位成员的 ML-KEM 封装
/// 塞进同一个 32 KiB 的 cell，30 份封装（约 48 KiB）装不下；它已不由 GUI 创建，
/// 只剩显式的旧命令入口（见 `BOARD.md`「旧版临时群」）。
pub(crate) const LIVE_SLOTS: usize = 8;
/// 旧版临时群满员时的统一文案：邀请与批准两条路径共用一句，免得各说各的。
pub(crate) fn live_full_text() -> String {
    format!("临时群最多 {LIVE_SLOTS} 台设备，更多请用持久群")
}
/// 中继同时接受的 live 发布连接数（NYB2 广播通道）。与房间人数无关，是连接级配额。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const LIVE_PUBLISH_SLOTS: usize = 8;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const PUBLICATION_GAP: Duration = Duration::from_millis(125);
const LIMIT: Duration = Duration::from_secs(30);
/// H13/M14 首帧超时：TLS 握手并回显 magic 之后，客户端必须在 30 秒内发来第一帧的首字节。
///
/// 旧实现里这一读没有上限，一条只说 4 字节 magic、之后静默的连接会无限期占住 128 个
/// accept 许可之一；128 条这样的连接就能让中继不再接受任何新连接。取 30 秒等于 [`LIMIT`]：
/// 一次握手到首帧的正常往返，留足慢网络余量又不让人白占许可。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const FIRST_BYTE: Duration = Duration::from_secs(30);
/// live 空闲超时：订阅广播之后连续 120 秒没有来自客户端的数据就关掉连接、归还许可。
/// 正常发言远密于此；静默订阅者照旧收广播，客户端断线后按既有语义重连即可。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const LIVE_IDLE: Duration = Duration::from_secs(120);
const MAGIC: &[u8; 4] = b"NYB2";
const DATA: u8 = 1;
const ACK: u8 = 2;

/// 移动端遇到 `.onion` 的唯一文案：Tor 要一个独立进程，iOS 与 Android 都不许 fork/exec
/// 第三方二进制、App 里也没有可执行的 tor，所以只能改用直连中继地址。
///
/// 地址校验（[`RelayEndpoint::parse`]）与 `dial` 的兜底共用这一句，两处都不带平台前缀。
pub(crate) const ONION_NEEDS_TOR: &str =
    "iOS/Android 不能启动 Tor 进程，暂不支持 .onion 中继地址，请改用直连中继地址";

/// `.onion` 中继靠一个独立的 Tor 进程；这个枚举说的是**本目标**起不起得来。
///
/// 判定只有一处（[`Self::platform`]），地址校验按它走：`Mobile` 当场拒绝，到不了 spawn。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TorExit {
    /// 桌面：有 Tor 启动器（`network::tor`）。
    Process,
    /// 移动端：起不了 Tor 进程。
    Mobile,
}

impl TorExit {
    /// 本目标的出口能力。
    pub(crate) const fn platform() -> Self {
        if cfg!(any(target_os = "android", target_os = "ios")) {
            Self::Mobile
        } else {
            Self::Process
        }
    }

    /// `.onion` 在这个出口上能不能走；不能走就给用户那句 [`ONION_NEEDS_TOR`]。
    pub(crate) fn check_onion(self) -> std::result::Result<(), String> {
        match self {
            Self::Process => Ok(()),
            Self::Mobile => Err(ONION_NEEDS_TOR.to_owned()),
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct Publication {
    origin: u64,
    data: Vec<u8>,
    ack: [u8; 33],
}

enum Frame {
    Data(Vec<u8>),
    Ack([u8; 32]),
}

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;

fn noise(len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn serve(port: u16) -> std::result::Result<(), String> {
    serve_at(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn serve_at(bind: SocketAddr) -> std::result::Result<(), String> {
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("监听 {bind} 失败：{e}"))?;
    serve_listener(listener).await
}

/// 用调用方已经绑好的监听器起中继。
///
/// 调用方可以先 `bind :0` 拿到端口、自己确认这个回环端口连得上，再把同一个监听器交进来：
/// 于是没有「先探测、再释放、再重绑」的窗口——本机存在被过滤的回环端口，探测挑出来的
/// 端口一旦重绑，客户端照样连不上。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn serve_listener(listener: tokio::net::TcpListener) -> std::result::Result<(), String> {
    let root = crate::brand::data_root().join("board-relay");
    let identity = crate::network::tls::TlsCertIdentity::load_or_generate(
        root.join("cert.der"),
        root.join("key.der"),
        vec!["localhost".to_owned()],
        crate::network::tls::FingerprintAlgorithm::Sha256,
    )
    .map_err(|e| format!("中继 TLS 身份初始化失败：{e}"))?;
    let identity = Arc::new(identity);
    let hub = durable::server::Hub::open(root.join("rooms-v6")).map_err(|e| e.to_string())?;
    println!(
        "NYB3 {}  TLS SHA-256 {}",
        listener.local_addr().map_err(|e| e.to_string())?,
        hex::encode(identity.fingerprint())
    );
    serve_on(listener, identity, hub).await
}

/// 当前 unix 秒；取不到就给 0，配对表的过期判断只需单调前进。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 每条中继连接共享的那几样：只 clone `Arc`，随连接活到会话结束。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Clone)]
struct RelayShared {
    identity: Arc<crate::network::tls::TlsCertIdentity>,
    bus: broadcast::Sender<Arc<Publication>>,
    hub: Arc<durable::server::Hub>,
    live_capacity: Arc<Semaphore>,
    registry: Arc<PipeRegistry>,
    pipe_capacity: Arc<Semaphore>,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn serve_on(
    listener: tokio::net::TcpListener,
    identity: Arc<crate::network::tls::TlsCertIdentity>,
    hub: Arc<durable::server::Hub>,
) -> std::result::Result<(), String> {
    let (bus, _) = broadcast::channel::<Arc<Publication>>(64);
    // 管道连接单列池，避免大文件把 128 个 accept 许可全吃掉。
    let capacity = Arc::new(Semaphore::new(128));
    let pipe_capacity = Arc::new(Semaphore::new(64));
    let live_capacity = Arc::new(Semaphore::new(LIVE_PUBLISH_SLOTS));
    // NYB4 的配对表与记账全进程一份，随事件循环活到底。
    let registry = Arc::new(PipeRegistry::new(PipeLimits::default()));
    let shared = RelayShared {
        identity,
        bus,
        hub,
        live_capacity,
        registry,
        pipe_capacity,
    };
    let mut cleanup = tokio::time::interval(Duration::from_secs(15));
    // H13：长轮询等待者压满连接许可时按登记先后驱逐，正常空闲不踢（阈值判断在 Hub 内）。
    let mut evict = tokio::time::interval(Duration::from_secs(2));
    let mut id = 0u64;
    let mut accept_failures = 0u32;
    loop {
        let accepted = tokio::select! {
            a=listener.accept()=>a,
            _=cleanup.tick()=>{let h=shared.hub.clone();if !matches!(tokio::task::spawn_blocking(move||h.sweep()).await,Ok(Ok(()))){eprintln!("暂存清理失败，将自动重试");}continue;}
            _=evict.tick()=>{shared.hub.evict_waiters();shared.registry.sweep(unix_secs());continue;}
        };
        // 一次 accept 错误（对端在 accept 之前就发了 RST 之类）只丢这一条连接。
        let Some((socket, _)) = accept_outcome(accepted) else {
            accept_failures = accept_failures.saturating_add(1);
            if accept_failures >= 1 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            continue;
        };
        accept_failures = 0;
        let Ok(permit) = capacity.clone().try_acquire_owned() else {
            continue;
        };
        id = id.checked_add(1).ok_or("connection counter exhausted")?;
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = relay_session(socket, &shared, id).await;
        });
    }
}

/// accept 的结果：成功就放行这条连接，失败只记一行日志并跳过本次。
///
/// 判据只有一条——**失败不能终止监听循环**：Windows 上一个客户端被强行结束、
/// 在 accept 之前发了 RST，accept 就会返回错误；若此时退出，任何人都能一条连接打死中继。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn accept_outcome(
    result: std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>,
) -> Option<(tokio::net::TcpStream, std::net::SocketAddr)> {
    match result {
        Ok(accepted) => Some(accepted),
        Err(error) => {
            eprintln!("中继接受连接失败，已跳过这一条并继续监听：{error}");
            None
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn relay_session(socket: tokio::net::TcpStream, shared: &RelayShared, id: u64) -> Result<()> {
    socket.set_nodelay(true)?;
    let mut stream = timeout(
        LIMIT,
        tls::accept_relay_tls(socket, shared.identity.as_ref()),
    )
    .await??;
    let mut magic = [0; 4];
    timeout(LIMIT, stream.read_exact(&mut magic)).await??;
    if &magic == durable::MAGIC {
        return durable::server::serve(&mut stream, shared.hub.clone()).await;
    }
    // NYB4：大文件通道单列池，许可拿到就活到 serve 返回；池满只关这一条连接。
    if &magic == durable::pipe::MAGIC {
        let _permit = shared
            .pipe_capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| "中继管道连接已满")?;
        return durable::pipe::relay::serve(
            stream,
            &shared.hub,
            &shared.registry,
            PipeLimits::default(),
        )
        .await;
    }
    if &magic != MAGIC {
        return Err("中继协议版本不匹配".into());
    }
    // Subscribe before saying ready. A late connection never sees a retained publication.
    let mut incoming = shared.bus.subscribe();
    write_frame(&mut stream, MAGIC).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    // 防的是「8 条静默连接把全局 live 槽全占住」：说对 MAGIC 不需要任何认证，槽位
    // 改为第一次真的发数据时才占，未发言的连接不再占位（仍照旧转发广播给它）。
    let mut live: Option<tokio::sync::OwnedSemaphorePermit> = None;
    let mut first = true;
    let publish = async {
        loop {
            let mut data = vec![0u8; CELL + 1];
            data[0] = DATA;
            // H13/M14：首帧 30 秒、此后每帧间隔 120 秒，超时就断开这条连接、归还 accept 许可。
            read_frame_head(&mut reader, &mut data[1..2], &mut first, FRAME_WAITS).await?;
            if live.is_none() {
                live = Some(shared.live_capacity.clone().try_acquire_owned()?);
            }
            timeout(LIMIT, reader.read_exact(&mut data[2..])).await??;
            let mut ack = [ACK; 33];
            ack[1..].copy_from_slice(&group::fingerprint(&data[1..]));
            shared
                .bus
                .send(Arc::new(Publication {
                    origin: id,
                    data,
                    ack,
                }))
                .map_err(|_| "中继连接已关闭")?;
            tokio::time::sleep(PUBLICATION_GAP).await;
        }
    };
    let forward = async {
        loop {
            // A lagged receiver disconnects rather than silently skipping membership changes.
            let publication = incoming.recv().await?;
            let bytes = if publication.origin == id {
                publication.ack.as_slice()
            } else {
                &publication.data
            };
            write_frame(&mut writer, bytes).await?;
        }
    };
    tokio::select! { result = publish => result, result = forward => result }
}

pub struct RelayEndpoint<'a> {
    host: &'a str,
    port: u16,
    via_tor: bool,
}

impl<'a> RelayEndpoint<'a> {
    pub fn parse(address: &'a str) -> std::result::Result<Self, String> {
        Self::parse_on(address, TorExit::platform())
    }

    /// 按给定出口解析地址。`.onion` 在移动端当场拒绝（给的是 [`ONION_NEEDS_TOR`]），
    /// 于是所有走 [`Self::parse`] 的校验点（建房、邀请码、房间记录、命令行）共用同一句判定，
    /// 既不建连也不开 Tor。
    pub(crate) fn parse_on(address: &'a str, tor: TorExit) -> std::result::Result<Self, String> {
        let (host, port) = parse_host_port(address)?;
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.ends_with('.') || rustls::pki_types::ServerName::try_from(host).is_err() {
            return Err("中继地址须为 IP 或域名，可附端口".into());
        }
        let (name, suffix) = host.rsplit_once('.').unwrap_or(("", host));
        let via_tor = suffix.eq_ignore_ascii_case("onion");
        if via_tor
            && (name.len() != 56
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphabetic() || (b'2'..=b'7').contains(&b)))
        {
            return Err("无效的 v3 onion 地址".into());
        }
        if via_tor {
            // 移动端在这里就回头：地址不成立，后面不会有人去 spawn 一个 tor。
            tor.check_onion()?;
        }
        Ok(Self {
            host,
            port,
            via_tor,
        })
    }

    pub fn via_tor(&self) -> bool {
        self.via_tor
    }

    async fn connect(&self, pins: FingerprintSet) -> Result<Box<dyn AsyncStream>> {
        self.connect_protocol(pins, MAGIC).await
    }
    async fn connect_protocol(
        &self,
        pins: FingerprintSet,
        magic: &[u8; 4],
    ) -> Result<Box<dyn AsyncStream>> {
        let mut tls = self.dial(pins, magic).await?;
        let mut ready = [0; 4];
        let echoed = timeout(LIMIT, tls.read_exact(&mut ready)).await;
        if !matches!(echoed, Ok(Ok(_))) || &ready != magic {
            return Err("中继未就绪，请确认客户端和中继都已更新且有空余连接".into());
        }
        Ok(tls)
    }
    /// 建连到「magic 已写出去」这一步：socket（含 Tor 分支）→ 引脚校验的 TLS → 写 magic。
    ///
    /// 只做到这里，是因为各代协议的「就绪」定义不同：NYB2/NYB3 由中继回显 4 字节 magic，
    /// NYB4 则由中继先发 32 字节 challenge、没有回显。回显校验留在 [Self::connect_protocol]，
    /// 不读回显的通道走 [Self::connect_pipe]。
    async fn dial(&self, pins: FingerprintSet, magic: &[u8; 4]) -> Result<Box<dyn AsyncStream>> {
        timeout(LIMIT, async {
            let socket: Box<dyn AsyncStream> = if self.via_tor {
                // parse 已经在移动端拒掉 .onion；这里再挡一道，保证永远到不了 tor::tor_connect。
                #[cfg(any(target_os = "android", target_os = "ios"))]
                return Err(ONION_NEEDS_TOR.into());
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                {
                    Box::new(tor::tor_connect(self.host, self.port).await?)
                }
            } else {
                let connection = tokio::net::TcpStream::connect((self.host, self.port)).await;
                #[cfg(any(target_os = "android", target_os = "ios"))]
                let socket = connection.map_err(|_| "连不上房间服务，请检查网络和服务地址")?;
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                let socket = connection?;
                socket.set_nodelay(true)?;
                Box::new(socket)
            };
            let mut tls = connect_tls_pinned_set(socket, self.host, Some(pins)).await?;
            tls.write_all(magic).await?;
            tls.flush().await?;
            Ok::<Box<dyn AsyncStream>, Error>(Box::new(tls))
        })
        .await?
    }
    /// NYB4 管道通道：TLS 之后中继先发 32 字节 challenge、没有 4 字节就绪回显，
    /// 所以只建连不读回显，challenge 留给调用方（pull_client::admit）自己读。
    pub(crate) async fn connect_pipe(&self, pins: FingerprintSet) -> Result<Box<dyn AsyncStream>> {
        self.dial(pins, durable::pipe::MAGIC).await
    }
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<()> {
    timeout(LIMIT, async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await??;
    Ok(())
}

// Keep this future alive until a whole frame arrives. Idle connections have no read deadline.
async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> Result<Frame> {
    match stream.read_u8().await? {
        DATA => {
            let mut data = vec![0; CELL];
            timeout(LIMIT, stream.read_exact(&mut data)).await??;
            Ok(Frame::Data(data))
        }
        ACK => {
            let mut digest = [0; 32];
            timeout(LIMIT, stream.read_exact(&mut digest)).await??;
            Ok(Frame::Ack(digest))
        }
        _ => Err("无效的中继帧类型".into()),
    }
}

/// “等客户端下一个字节”的两个上限。抽成可注入的值，单测才能用毫秒级替换跑起
/// 真实计时；线上取 [`FIRST_BYTE`] 与 [`LIVE_IDLE`]。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Clone, Copy)]
struct FrameWaits {
    first: Duration,
    idle: Duration,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
const FRAME_WAITS: FrameWaits = FrameWaits {
    first: FIRST_BYTE,
    idle: LIVE_IDLE,
};

/// 等客户端下一帧的首字节：首帧用 [`FrameWaits::first`]，之后的帧间隔用 [`FrameWaits::idle`]。
///
/// 超时返回错误，调用方随即关掉连接；accept 许可随连接活，连接一关就归还（H13/M14）。
/// 只包住「下一个字节」，帧体照旧走 [`LIMIT`]，已发数据的连接语义不变。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn read_frame_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    head: &mut [u8],
    first: &mut bool,
    waits: FrameWaits,
) -> Result<()> {
    let deadline = if *first { waits.first } else { waits.idle };
    match timeout(deadline, reader.read_exact(head)).await {
        Ok(read) => {
            read?;
        }
        Err(_) => return Err("客户端长时间没有发来数据，已断开这条中继连接".into()),
    }
    *first = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::tls::TlsCertIdentity;

    #[test]
    fn board_routes_ips_and_dns_directly_and_reserves_onion_for_tor() {
        for (address, port) in [
            ("203.0.113.7:9443", 9443),
            ("relay.example", 9000),
            ("[2001:db8::1]:9001", 9001),
        ] {
            let relay = RelayEndpoint::parse(address).unwrap();
            assert!(!relay.via_tor());
            assert_eq!(relay.port, port);
        }
        let onion = format!("{}.ONION.:9000", "a".repeat(56));
        assert!(RelayEndpoint::parse(&onion).unwrap().via_tor());
        for invalid in [
            "bad.onion",
            "onion.",
            "bad.onion..:9000",
            "https://relay.example",
            "host:0",
        ] {
            assert!(RelayEndpoint::parse(invalid).is_err(), "{invalid}");
        }
    }

    /// 移动端拒 `.onion`、桌面照旧交给 Tor；直连地址两端都能过。
    #[test]
    fn mobile_refuses_onion_while_desktop_still_routes_it_through_tor() {
        let onion = format!("{}.onion:9000", "a".repeat(56));
        let desktop = RelayEndpoint::parse_on(&onion, TorExit::Process).unwrap();
        assert!(desktop.via_tor(), "桌面仍把 .onion 标成 Tor 出口");
        let Err(refused) = RelayEndpoint::parse_on(&onion, TorExit::Mobile) else {
            panic!("移动端必须拒 .onion");
        };
        assert_eq!(refused, ONION_NEEDS_TOR, "拒的时候给的是统一的那句话");
        assert!(refused.contains("Tor 进程"), "{refused}");
        assert!(refused.contains("直连中继地址"), "{refused}");
        for exit in [TorExit::Process, TorExit::Mobile] {
            for address in ["203.0.113.7:9443", "relay.example:9000"] {
                let relay = RelayEndpoint::parse_on(address, exit).unwrap();
                assert!(!relay.via_tor(), "{address} 在 {exit:?} 上仍是直连");
            }
            // 形状不对的 onion 先按格式拒，不会拿到「不能启动 Tor」这句更泛的文案。
            let Err(error) = RelayEndpoint::parse_on("bad.onion", exit) else {
                panic!("bad.onion 必须报错");
            };
            assert_eq!(error, "无效的 v3 onion 地址");
        }
    }

    #[tokio::test]
    async fn passive_subscribers_get_ordered_live_cells_without_sending_or_replaying_history() {
        let identity =
            Arc::new(TlsCertIdentity::generate_self_signed(vec!["localhost".into()]).unwrap());
        let pins = FingerprintSet::new(identity.fingerprint(), None).unwrap();
        let socket = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = socket.local_addr().unwrap().to_string();
        let store = tempfile::tempdir().unwrap();
        let server = tokio::spawn(serve_on(
            socket,
            identity,
            durable::server::Hub::open(store.path().into()).unwrap(),
        ));
        let relay = RelayEndpoint::parse(&address).unwrap();
        assert!(relay
            .connect(FingerprintSet::new([1; 32], None).unwrap())
            .await
            .is_err());
        let (a, b) = tokio::join!(relay.connect(pins), relay.connect(pins));
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        let first = noise(CELL);
        let second = noise(CELL);
        write_frame(&mut a, &first).await.unwrap();
        assert!(
            matches!(read_frame(&mut a).await.unwrap(), Frame::Ack(d) if d == group::fingerprint(&first))
        );
        let mut late = relay.connect(pins).await.unwrap();
        write_frame(&mut a, &second).await.unwrap();
        assert!(matches!(read_frame(&mut b).await.unwrap(), Frame::Data(d) if d == first));
        assert!(matches!(read_frame(&mut b).await.unwrap(), Frame::Data(d) if d == second));
        assert!(matches!(read_frame(&mut late).await.unwrap(), Frame::Data(d) if d == second));
        assert!(
            matches!(read_frame(&mut a).await.unwrap(), Frame::Ack(d) if d == group::fingerprint(&second))
        );
        assert!(timeout(Duration::from_secs(3), b.read_u8()).await.is_err());
        server.abort();
    }

    /// 防回归：说对 MAGIC 但从不发数据的连接不该占住 8 个全局 live 槽。
    /// 旧实现里第 9 条连接在握手时就失败，现在它照样能发布并拿到确认。
    #[tokio::test]
    async fn silent_live_connections_do_not_take_the_eight_publish_slots() {
        let identity =
            Arc::new(TlsCertIdentity::generate_self_signed(vec!["localhost".into()]).unwrap());
        let pins = FingerprintSet::new(identity.fingerprint(), None).unwrap();
        let socket = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = socket.local_addr().unwrap().to_string();
        let store = tempfile::tempdir().unwrap();
        let server = tokio::spawn(serve_on(
            socket,
            identity,
            durable::server::Hub::open(store.path().into()).unwrap(),
        ));
        let relay = RelayEndpoint::parse(&address).unwrap();
        let mut silent = Vec::new();
        for _ in 0..LIVE_PUBLISH_SLOTS + 2 {
            silent.push(relay.connect(pins).await.unwrap());
        }
        let mut publisher = relay.connect(pins).await.unwrap();
        let cell = noise(CELL);
        write_frame(&mut publisher, &cell).await.unwrap();
        assert!(
            matches!(read_frame(&mut publisher).await.unwrap(), Frame::Ack(d) if d == group::fingerprint(&cell))
        );
        // 静默连接照旧收到广播，只是不再占发布槽。
        assert!(matches!(read_frame(&mut silent[0]).await.unwrap(), Frame::Data(d) if d == cell));
        server.abort();
    }

    /// 防回归：8 个发布槽在连接断开后必须归还。占满后第 9 个发布者被断开，
    /// 前 8 条一断，新连接又能发布并拿到确认。
    #[tokio::test]
    async fn publish_slots_return_after_publishers_disconnect() {
        let identity =
            Arc::new(TlsCertIdentity::generate_self_signed(vec!["localhost".into()]).unwrap());
        let pins = FingerprintSet::new(identity.fingerprint(), None).unwrap();
        let socket = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = socket.local_addr().unwrap().to_string();
        let store = tempfile::tempdir().unwrap();
        let server = tokio::spawn(serve_on(
            socket,
            identity,
            durable::server::Hub::open(store.path().into()).unwrap(),
        ));
        let relay = RelayEndpoint::parse(&address).unwrap();
        let mut publishers = Vec::new();
        for _ in 0..LIVE_PUBLISH_SLOTS {
            let mut stream = relay.connect(pins).await.unwrap();
            let cell = noise(CELL);
            write_frame(&mut stream, &cell).await.unwrap();
            assert!(
                matches!(read_frame(&mut stream).await.unwrap(), Frame::Ack(d) if d == group::fingerprint(&cell))
            );
            publishers.push(stream);
        }
        // 槽已占满：第 9 个发布者的第一帧被拒，连接随之关闭。
        let mut ninth = relay.connect(pins).await.unwrap();
        let _ = write_frame(&mut ninth, &noise(CELL)).await;
        let closed = timeout(Duration::from_secs(5), read_frame(&mut ninth)).await;
        assert!(
            matches!(closed, Ok(Err(_))),
            "槽满时第 9 个发布者没有被断开（或一直挂着）"
        );
        drop(publishers);
        let mut accepted = false;
        for _ in 0..10 {
            let mut stream = relay.connect(pins).await.unwrap();
            let cell = noise(CELL);
            if write_frame(&mut stream, &cell).await.is_ok() {
                if let Ok(Ok(Frame::Ack(d))) =
                    timeout(Duration::from_secs(5), read_frame(&mut stream)).await
                {
                    if d == group::fingerprint(&cell) {
                        accepted = true;
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(accepted, "前 8 个发布者断开后槽位没有归还");
        server.abort();
    }

    /// 防回归：accept 出错（对端在 accept 之前就发了 RST）只跳过这一条，不能打死监听循环。
    #[test]
    fn accept_outcome_reports_io_errors_without_panicking() {
        assert!(accept_outcome(Err(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset
        )))
        .is_none());
        assert!(accept_outcome(Err(std::io::Error::from(
            std::io::ErrorKind::ConnectionAborted
        )))
        .is_none());
    }

    /// 成功接受到的连接必须原样放行（否则中继把所有人挡在外面）。
    #[tokio::test]
    async fn accept_outcome_passes_accepted_connections_through() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(async move { tokio::net::TcpStream::connect(address).await });
        let (stream, peer) =
            accept_outcome(listener.accept().await).expect("成功接受到的连接应被放行");
        let client = client.await.unwrap().unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        assert_eq!(stream.peer_addr().unwrap(), peer);
    }

    /// NYB4 的分流靠 magic 四字节：三个常量互不相同，否则会把大文件连接当成 NYB2/NYB3。
    /// Registry 没有起始状态，配额表必须从空开始，否则重启后的第一条传输就会被拒。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn pipe_magic_is_distinct_and_registry_starts_empty() {
        assert_ne!(durable::pipe::MAGIC, MAGIC);
        assert_ne!(durable::pipe::MAGIC, durable::MAGIC);
        assert_ne!(MAGIC, durable::MAGIC);
        let registry = PipeRegistry::new(PipeLimits::default());
        assert_eq!(registry.slots(), 0);
        let usage = registry.room_usage(&[7u8; 32]);
        assert_eq!(
            (usage.active, usage.bytes_24h, usage.transfers_24h),
            (0, 0, 0)
        );
    }

    /// H13/M14：说对 magic 之后不发数据的连接，首帧超时一到就必须断开（返回错误）；
    /// 已经发来首字节的连接不受首帧超时影响，并转入空闲上限。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[tokio::test]
    async fn silent_live_connection_is_closed_after_the_first_byte_timeout() {
        // 注入毫秒级替换值：线上首帧 30 秒，单测不真等 30 秒。
        let waits = FrameWaits {
            first: Duration::from_millis(50),
            idle: Duration::from_secs(30),
        };
        let (mut client, mut server) = tokio::io::duplex(8);
        let mut first = true;
        let mut head = [0u8; 1];
        let started = std::time::Instant::now();
        let closed = read_frame_head(&mut server, &mut head, &mut first, waits).await;
        assert!(closed.is_err(), "静默连接过了首帧超时仍然被保留");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "首帧超时没有按注入的上限生效"
        );
        // 已发首字节的连接照旧通过，而且之后的帧间隔按空闲上限（不是首帧上限）计时。
        client.write_all(&[DATA]).await.unwrap();
        assert!(read_frame_head(&mut server, &mut head, &mut first, waits)
            .await
            .is_ok());
        assert_eq!(head[0], DATA);
        assert!(!first, "读过首帧之后不应再按首帧上限计时");
    }

    /// H13/M14：订阅广播后连续没有客户端数据、超过空闲上限就断开；
    /// 即使前一帧刚过上限的一半也照旧能发下一帧，已发数据的连接不被误杀。
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[tokio::test]
    async fn idle_live_connection_is_closed_after_the_idle_timeout() {
        let waits = FrameWaits {
            first: Duration::from_secs(30),
            idle: Duration::from_millis(50),
        };
        let (mut client, mut server) = tokio::io::duplex(8);
        // 首帧已经过：这条连接已订阅广播，只是不再发言。
        let mut first = false;
        let mut head = [0u8; 1];
        let closed = read_frame_head(&mut server, &mut head, &mut first, waits).await;
        assert!(closed.is_err(), "空闲超过上限的连接没有被关掉");
        client.write_all(&[DATA]).await.unwrap();
        assert!(read_frame_head(&mut server, &mut head, &mut first, waits)
            .await
            .is_ok());
        assert_eq!(head[0], DATA);
    }

    /// kind 6（无时效的旧耐久群邀请码）要给出「重新生成」的具体提示，
    /// 不能被兜底成「邀请码无效，请粘贴完整内容」。
    #[test]
    fn old_durable_invite_tells_the_owner_to_regenerate_it() {
        let mut payload = vec![0u8; 64];
        payload.push(64);
        payload.extend_from_slice("41".repeat(32).as_bytes());
        payload.extend_from_slice(b"localhost:9000");
        let code = admission::wrap_invite(6, &payload).unwrap();
        assert_eq!(
            address_for_invite(&code).unwrap_err().to_string(),
            "这是旧版邀请码（没有时效），请让房主用新版重新生成"
        );
    }

    /// kind 5（room5 临时群的邀请码）维持原文案：它不是损坏，只是走错了入口。
    #[test]
    fn legacy_live_invite_keeps_its_own_message() {
        let mut payload = vec![64u8];
        payload.extend_from_slice("41".repeat(32).as_bytes());
        payload.extend_from_slice(&[2u8; 32]);
        payload.extend_from_slice(&[3u8; 32]);
        payload.extend_from_slice(b"localhost:9000");
        let code = admission::wrap_invite(5, &payload).unwrap();
        assert_eq!(
            address_for_invite(&code).unwrap_err().to_string(),
            "这是旧版临时群的邀请码，请群主创建新版房间并重新邀请。"
        );
    }
}

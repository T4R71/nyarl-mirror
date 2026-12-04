//! Persistent room protocol. The directory belongs to the owner. Each new roster gets
//! an independently shuffled eight-leaf MLS tree whose credentials are throwaway aliases.
#[cfg(test)]
mod capacity;
mod cipher;
mod client;
mod file;
mod incoming;
/// 增量落盘日志：文件头 + 记录流的编解码与截断扫描（第 3 步，尚未接进 client/server）。
#[allow(dead_code)]
mod journal;
mod local;
mod outgoing;
pub(super) mod pipe;
mod pull_client;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) mod server;
#[cfg(test)]
mod stats;

use super::{admission, group::fingerprint, Error, RelayEndpoint, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub use local::saved_rooms;
pub(super) fn forget_local(id: &str) -> Result<()> {
    local::Store::open(id)?.forget()
}
pub(super) use client::session;
#[cfg(target_os = "android")]
pub(crate) use local::configure;
pub(super) fn address_for_room(id: &str) -> Result<String> {
    client::saved_address(id)
}
pub(super) const MAGIC: &[u8; 4] = b"NYB3";
/// 拉取通道的控制面帧标记（与 pipe 的 NYB4 同域，不进用户可见文本）。
pub(super) const PULL_TAG: &[u8] = b"\xffNYB4/ctl\0";
/// 单个 NYB3 帧（JSON 长度前缀 + 正文）的上限。
///
/// 17 MiB 是 8 人时代的数字；32 人一次轮换的请求实测 15,176,061 B（32 份包，合计
/// 15,173,366 B，见 `durable/capacity.rs`），对 17 MiB 只剩 15% 余量——包体随成员凭据
/// 波动就能把轮换顶出上限，房主会卡在「成员变更发不出去」。取 32 MiB 留 2.1 倍余量；
/// 再往上要同时看 `INFLIGHT_BYTES`（64 MiB 的全局在途预算，32 MiB 的帧最多两路并发）。
const MAX_WIRE: usize = 32 * 1024 * 1024;
type Id = String;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn enc(data: impl AsRef<[u8]>) -> String {
    B64.encode(data)
}
fn dec(s: &str) -> Result<Vec<u8>> {
    Ok(B64.decode(s)?)
}
fn json<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(v)?)
}
fn parse<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    Ok(serde_json::from_slice(b)?)
}
fn id(data: &[u8]) -> Id {
    hex::encode(fingerprint(data))
}
fn valid_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn nonce() -> [u8; 32] {
    rand::random()
}
fn tagged(tag: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut b = tag.to_vec();
    for part in parts {
        b.extend_from_slice(&(part.len() as u64).to_be_bytes());
        b.extend_from_slice(part);
    }
    b
}
/// 邀请码版本（首字节 kind）：7 = room(32) | secret(32) | ttl_secs(4) | created_at(8)
/// | pin_len(1) | pin | address。前 64 字节与 kind 6 一致，`tag` 的推导因此不变。
const KIND: u8 = 7;
/// kind 6 是引入时效之前的同一份载荷：没有 ttl_secs / created_at，有效期由中继硬编码 600 秒。
const OLD_KIND: u8 = 6;
/// kind 7 载荷头长度：room(32) + secret(32) + ttl_secs(4) + created_at(8) + pin_len(1)。
const HEAD: usize = 77;
/// 时效区间（秒）：1 分钟到 7 天。编码前钳制，中继按同一区间复核，两边算出同一个到期时刻。
const MIN_TTL: u32 = 60;
const MAX_TTL: u32 = 604800;
/// 默认时效 24 小时：邀请码里写的、本地 `until` 记的都取这一个值。
const DEFAULT_TTL: u32 = 24 * 60 * 60;
/// 旧格式（kind 6）的时效（秒）：那一版没有时效字段，中继按当年硬编码的 10 分钟记。
const LEGACY_TTL: u32 = 600;
/// 旧格式（kind 6）的提示：房主侧清单仍按这句提示重新生成（粘贴入口的既有文案）。
pub(super) const OLD_INVITE: &str = "这是旧版邀请码（没有时效），请让房主用新版重新生成";
/// 票据时效与实际值：`ttl_secs == 0` 是旧客户端发的无时效票据（`Ticket{tag}` 不带这一项），
/// 按 [`LEGACY_TTL`] 记并标成旧票；其余钳到 `[MIN_TTL, MAX_TTL]`。第二项是「是否旧票」。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn ticket_ttl(ttl_secs: u32) -> (u32, bool) {
    if ttl_secs == 0 {
        (LEGACY_TTL, true)
    } else {
        (ttl_secs.clamp(MIN_TTL, MAX_TTL), false)
    }
}
/// 每房未使用邀请码的上限：满员一房要 31 张码才够一次发完，取成员上限（32）留一张余量。
/// 中继与房主本地各记一份名单，两边取同一个数才不会「房主这边签得出、中继那边收不下」。
pub(super) const MAX_TICKETS: usize = super::MAX_MEMBERS;

/// 群满的拒绝文案：数字取自 `MAX_MEMBERS`，中继、客户端与测试共用一句，不会和常量漂开。
pub(super) fn full_message() -> String {
    format!("群已满（{} 台设备）", super::MAX_MEMBERS)
}
#[derive(Clone, Serialize, Deserialize)]
struct Invitation {
    address: String,
    pin: String,
    room: Id,
    secret: [u8; 32],
    // 老 state 里的邀请码没有这两个字段：缺了按 0 读，房间照常打开（这张码的 until 另存在旁边）。
    #[serde(default)]
    ttl_secs: u32,
    /// 签发时刻（房主的 unix 秒）。加入者只用它算本地 deadline，不作放行依据。
    #[serde(default)]
    created_at: u64,
    /// 旧格式码（kind 6）：时效按 [`LEGACY_TTL`] 解释，界面上标「旧版」。不参与编码。
    #[serde(default)]
    old: bool,
}
/// 邀请码解码失败的两类：`Old` 自带给用户看的提示，其余交给调用方的兜底文案。
pub(super) enum InviteFault {
    Old,
    Broken(Error),
}
impl std::fmt::Display for InviteFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InviteFault::Old => f.write_str(OLD_INVITE),
            InviteFault::Broken(e) => e.fmt(f),
        }
    }
}
impl Invitation {
    /// 签发一张邀请码：默认 24 小时，签发时刻取本机时钟。
    fn issue(room: Id, address: String, pin: String, secret: [u8; 32]) -> Self {
        Self {
            address,
            pin,
            room,
            secret,
            ttl_secs: DEFAULT_TTL,
            created_at: now(),
            old: false,
        }
    }
    /// 码里实际生效的时效：编码与本地 `until` 都取这里，两边不会差一截。
    fn ttl(&self) -> u32 {
        self.ttl_secs.clamp(MIN_TTL, MAX_TTL)
    }
    fn encode(&self) -> Result<String> {
        let mut b = Vec::new();
        b.extend_from_slice(&hex::decode(&self.room)?);
        b.extend_from_slice(&self.secret);
        b.extend_from_slice(&self.ttl().to_be_bytes());
        b.extend_from_slice(&self.created_at.to_be_bytes());
        b.push(self.pin.len().try_into()?);
        b.extend_from_slice(self.pin.as_bytes());
        b.extend_from_slice(self.address.as_bytes());
        admission::wrap_invite(KIND, &b)
    }
    /// 加入者路径：新旧格式都收。kind 6 不硬拒（旧房主 + 新房客不至于互踢），
    /// 按 [`LEGACY_TTL`] 解释并标成旧码，由界面提示「旧版邀请码」。
    fn decode(s: &str) -> Result<Self> {
        let (kind, b) = admission::unwrap_invite(s)?;
        match kind {
            KIND => Self::from_payload(&b),
            OLD_KIND => Self::from_old_payload(&b),
            _ => Err("邀请码版本无效".into()),
        }
    }
    fn from_code(s: &str) -> std::result::Result<Self, InviteFault> {
        let (kind, b) = admission::unwrap_invite(s).map_err(InviteFault::Broken)?;
        if kind == OLD_KIND {
            return Err(InviteFault::Old);
        }
        if kind != KIND {
            return Err(InviteFault::Broken("邀请码版本无效".into()));
        }
        Self::from_payload(&b).map_err(InviteFault::Broken)
    }
    fn from_payload(b: &[u8]) -> Result<Self> {
        if b.len() < HEAD {
            return Err("邀请码损坏".into());
        }
        let ttl_secs = u32::from_be_bytes(b[64..68].try_into()?);
        let created_at = u64::from_be_bytes(b[68..76].try_into()?);
        let (pin, addr) = b[HEAD..]
            .split_at_checked(b[76] as usize)
            .ok_or("邀请码损坏")?;
        let address = std::str::from_utf8(addr)?.to_owned();
        let pin = std::str::from_utf8(pin)?.to_owned();
        RelayEndpoint::parse(&address)?;
        crate::network::tls::FingerprintSet::parse_hex(&pin)?;
        Ok(Self {
            room: hex::encode(&b[..32]),
            secret: b[32..64].try_into()?,
            pin,
            address,
            // 别人造的码可能申报任意时效：解出来也钳一次，本地 deadline 不会离谱。
            ttl_secs: ttl_secs.clamp(MIN_TTL, MAX_TTL),
            created_at,
            old: false,
        })
    }
    /// kind 6 载荷：room(32) | secret(32) | pin_len(1) | pin | address。没有时效字段，
    /// 按 [`LEGACY_TTL`] 解释；`created_at` 缺省 0（本地不再据此算倒计时）。
    fn from_old_payload(b: &[u8]) -> Result<Self> {
        if b.len() < 65 {
            return Err("邀请码损坏".into());
        }
        let (pin, addr) = b[65..]
            .split_at_checked(b[64] as usize)
            .ok_or("邀请码损坏")?;
        let address = std::str::from_utf8(addr)?.to_owned();
        let pin = std::str::from_utf8(pin)?.to_owned();
        RelayEndpoint::parse(&address)?;
        crate::network::tls::FingerprintSet::parse_hex(&pin)?;
        Ok(Self {
            room: hex::encode(&b[..32]),
            secret: b[32..64].try_into()?,
            pin,
            address,
            ttl_secs: LEGACY_TTL,
            created_at: 0,
            old: true,
        })
    }
    fn tag(&self) -> Id {
        id(&tagged(
            b"room6/ticket",
            &[self.room.as_bytes(), &self.secret],
        ))
    }
}
pub(super) fn invite_address(code: &str) -> std::result::Result<String, InviteFault> {
    Ok(Invitation::from_code(code)?.address)
}
#[derive(Clone, Serialize, Deserialize)]
enum Command {
    Create {
        owner: cipher::Public,
    },
    Ticket {
        tag: Id,
        /// 房主申报的时效（秒）。旧客户端不带这一项：缺省 0 按 [`LEGACY_TTL`] 记并标成旧票。
        #[serde(default)]
        ttl_secs: u32,
    },
    Dismiss {
        tag: Id,
    },
    Join {
        tag: Id,
        request: String,
    },
    Rotate {
        previous: u64,
        token: Id,
        add: Option<(Id, Id)>,
        remove: Option<Id>,
        packets: Vec<(Id, String)>,
    },
    Post {
        epoch: u64,
        blob: String,
    },
    Next,
    NextAfter {
        key: Id,
    },
    Depart,
    Ack {
        key: Id,
    },
    /// 待批申请列表（房主）：`have` 是已经看到的 `seq`，`None` 表示要一份全量，
    /// 与 `Next` 一样是长轮询——`have == seq` 就挂到房间变化上等。
    Pending {
        have: Option<u64>,
    },
    /// 批准一份申请：按 `who` 定位票据（中继自己找那张码），核销与轮换在同一次落盘里完成。
    Approve {
        who: Id,
        previous: u64,
        token: Id,
        packets: Vec<(Id, String)>,
    },
    /// 拒绝一份申请：作废它那张码（同一台设备名下的待批申请一并作废）。
    Reject {
        who: Id,
    },
}
#[derive(Serialize, Deserialize)]
struct Request {
    room: Id,
    who: Id,
    cmd: Command,
    sig: String,
}
/// `Reply::Dissolved` 的原因：房主连续 `dissolve_days` 天没有连上中继。客户端据此删掉本机
/// 副本（密钥、代次状态与未完成下载）。
pub(super) const OWNER_ABSENT: &str = "owner_absent";
/// `Reply::Dissolved` 的原因：空置满 1 小时被回收。客户端只提示，不删本机副本。
pub(super) const RECYCLED: &str = "recycled";
#[derive(Serialize, Deserialize)]
enum Reply {
    Ok,
    Error(String),
    Entry {
        key: Id,
        epoch: u64,
        control: bool,
        blob: String,
    },
    Join {
        tag: Id,
        who: Id,
        request: String,
        /// 这张票是不是旧格式（kind 6、按 600 秒记）。旧客户端忽略未知字段，照旧能读。
        #[serde(default)]
        old: bool,
    },
    /// 待批申请与未使用的邀请码；`seq` 是这份视图的版本号。
    Pending {
        seq: u64,
        items: Vec<Waiting>,
        invites: Vec<OpenInvite>,
    },
    Departure {
        who: Id,
    },
    /// 房间已被解散：房主连续 `dissolve_days` 天没连上中继（[`OWNER_ABSENT`]），或空置满
    /// 1 小时被回收（[`RECYCLED`]）。`reason` 决定客户端要不要删本机副本。
    Dissolved {
        reason: String,
    },
    Removed,
}
/// 待批列表的一行：申请设备、它那张码、申请与到期时刻。
#[derive(Clone, Serialize, Deserialize)]
struct Waiting {
    who: Id,
    tag: Id,
    /// 指纹短码（`who` 的前 8 位）：界面直接显示这个，不用自己截。
    short: String,
    claimed_at: u64,
    expires_at: u64,
    old: bool,
    /// 申请正文：房主批的时候要用它解出对方的入群公钥。
    request: String,
}
/// 未使用的邀请码（`Reply::Pending` 的 `invites`）。
#[derive(Clone, Serialize, Deserialize)]
struct OpenInvite {
    tag: Id,
    expires_at: u64,
    old: bool,
}
/// 单帧读取分块大小：只发首部不发明文时，占用内存随实际到达的字节增长，不按声明长度预分配。
const READ_CHUNK: usize = 64 * 1024;
/// 全局在途字节预算：并发读帧的声明长度合计不超过 64 MiB，防止 64 条连接各按 16 MiB 白占内存。
/// 128 MiB 大文件按 4 MiB 片进入，32 MiB 只够 8 路并发，放宽到 64 MiB。
const INFLIGHT_BYTES: usize = 64 * 1024 * 1024;
static INFLIGHT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(INFLIGHT_BYTES);
async fn read_json<T: DeserializeOwned>(s: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    let n = s.read_u32().await? as usize;
    if n == 0 || n > MAX_WIRE {
        return Err("房间数据过大".into());
    }
    // M24a：先按声明长度占全局在途预算，超预算的连接只等待、不分配。
    let _budget = INFLIGHT
        .acquire_many(n as u32)
        .await
        .map_err(|_| "房间读取过于频繁")?;
    let mut b = Vec::new();
    while b.len() < n {
        let take = (n - b.len()).min(READ_CHUNK);
        let at = b.len();
        b.resize(at + take, 0);
        s.read_exact(&mut b[at..]).await?;
    }
    parse(&b)
}
async fn write_json<T: Serialize>(s: &mut (impl AsyncWrite + Unpin), v: &T) -> Result<()> {
    let b = json(v)?;
    if b.len() > MAX_WIRE {
        return Err("房间数据过大".into());
    }
    s.write_u32(b.len().try_into()?).await?;
    s.write_all(&b).await?;
    s.flush().await?;
    Ok(())
}
fn proof(challenge: &[u8; 32], room: &str, cmd: &Command) -> Result<Vec<u8>> {
    Ok(tagged(
        b"room6/relay/request",
        &[challenge, room.as_bytes(), &fingerprint(&json(cmd)?)],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一张合法的邀请码：房间 id 与 pin 都是 64 位 hex，地址可解析。
    fn sample() -> Invitation {
        Invitation::issue(
            "11".repeat(32),
            "localhost:9000".into(),
            "41".repeat(32),
            [7; 32],
        )
    }

    #[test]
    fn invitation_round_trips_through_the_wire() {
        let sent = sample();
        let back = Invitation::decode(&sent.encode().unwrap()).unwrap();
        assert_eq!(back.room, sent.room);
        assert_eq!(back.pin, sent.pin);
        assert_eq!(back.address, sent.address);
        assert_eq!(back.secret, sent.secret);
        assert_eq!(back.created_at, sent.created_at);
        assert_eq!(back.ttl_secs, sent.ttl_secs);
        // 前 64 字节不变，票据 tag 必须跟着不变。
        assert_eq!(back.tag(), sent.tag());
    }

    #[test]
    fn new_invitations_default_to_one_day() {
        let before = now();
        let sent = sample();
        let back = Invitation::decode(&sent.encode().unwrap()).unwrap();
        assert_eq!(DEFAULT_TTL, 86_400);
        assert_eq!(back.ttl(), 86_400, "默认时效是 24 小时");
        assert!(
            (before..=now()).contains(&back.created_at),
            "签发时刻取本机时钟，实际 {} 不在 [{before}, {}]",
            back.created_at,
            now()
        );
    }

    #[test]
    fn out_of_range_ttl_is_clamped_to_seven_days() {
        let mut long = sample();
        long.ttl_secs = 30 * 24 * 60 * 60;
        let back = Invitation::decode(&long.encode().unwrap()).unwrap();
        assert_eq!(back.ttl(), MAX_TTL);
        let mut short = sample();
        short.ttl_secs = 1;
        let back = Invitation::decode(&short.encode().unwrap()).unwrap();
        assert_eq!(back.ttl(), MIN_TTL);
    }

    #[test]
    fn over_long_address_reports_invite_too_long() {
        let mut sent = sample();
        sent.address = "a".repeat(400);
        assert_eq!(sent.encode().unwrap_err().to_string(), "邀请信息过长");
    }

    /// kind 6 旧码：不硬拒，按 600 秒解释并标成旧码（旧房主 + 新房客不至于互踢）；
    /// 粘贴入口 `invite_address` 仍按旧文案提示重新生成（既有文案与测试不变）。
    #[test]
    fn old_invites_decode_as_ten_minutes_instead_of_being_refused() {
        let mut payload = vec![7u8; 32];
        payload.extend_from_slice(&[9u8; 32]);
        payload.push(64);
        payload.extend_from_slice("41".repeat(32).as_bytes());
        payload.extend_from_slice(b"localhost:9000");
        let code = admission::wrap_invite(OLD_KIND, &payload).unwrap();
        let back = Invitation::decode(&code).unwrap();
        assert!(back.old, "旧格式码要标成 old");
        assert_eq!(back.ttl(), LEGACY_TTL);
        assert_eq!(back.created_at, 0);
        assert_eq!(back.room, "07".repeat(32));
        assert_eq!(back.address, "localhost:9000");
        assert!(matches!(
            Invitation::from_code(&code),
            Err(InviteFault::Old)
        ));
    }

    /// kind 6 时代的落盘形状没有 ttl_secs / created_at：缺了也要能读回来，
    /// 否则升级后房主那张旧邀请码会把整个房间文件拖成解不开。
    #[test]
    fn invitation_from_an_older_state_file_still_loads() {
        let old = serde_json::json!({
            "address": "localhost:9000",
            "pin": "41".repeat(32),
            "room": "11".repeat(32),
            "secret": vec![7u8; 32],
        });
        let back: Invitation = serde_json::from_value(old).unwrap();
        assert_eq!(back.room, "11".repeat(32));
        assert_eq!(back.pin, "41".repeat(32));
        assert_eq!(back.address, "localhost:9000");
        assert_eq!((back.ttl_secs, back.created_at), (0, 0));
    }
}

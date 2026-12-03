//! Persistent room protocol. The directory belongs to the owner. Each new roster gets
//! an independently shuffled eight-leaf MLS tree whose credentials are throwaway aliases.
mod cipher;
mod client;
mod file;
mod incoming;
mod local;
mod outgoing;
pub(super) mod pipe;
mod pull_client;
#[cfg(not(target_os = "android"))]
pub(super) mod server;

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
const MAX_WIRE: usize = 17 * 1024 * 1024;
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
#[derive(Clone, Serialize, Deserialize)]
struct Invitation {
    address: String,
    pin: String,
    room: Id,
    secret: [u8; 32],
}
impl Invitation {
    fn encode(&self) -> Result<String> {
        let mut b = Vec::new();
        b.extend_from_slice(&hex::decode(&self.room)?);
        b.extend_from_slice(&self.secret);
        b.push(self.pin.len().try_into()?);
        b.extend_from_slice(self.pin.as_bytes());
        b.extend_from_slice(self.address.as_bytes());
        admission::wrap_invite(6, &b)
    }
    fn decode(s: &str) -> Result<Self> {
        let (kind, b) = admission::unwrap_invite(s)?;
        if kind != 6 || b.len() < 65 {
            return Err("邀请码版本无效".into());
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
        })
    }
    fn tag(&self) -> Id {
        id(&tagged(
            b"room6/ticket",
            &[self.room.as_bytes(), &self.secret],
        ))
    }
}
pub(super) fn invite_address(code: &str) -> Result<String> {
    Ok(Invitation::decode(code)?.address)
}
#[derive(Clone, Serialize, Deserialize)]
enum Command {
    Create {
        owner: cipher::Public,
    },
    Ticket {
        tag: Id,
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
}
#[derive(Serialize, Deserialize)]
struct Request {
    room: Id,
    who: Id,
    cmd: Command,
    sig: String,
}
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
    },
    Departure {
        who: Id,
    },
    Removed,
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

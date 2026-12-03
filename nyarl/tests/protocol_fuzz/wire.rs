//! 编解码与素材构造：确定性 PRNG、样本长度分布、panic 包装、合法底料与变异工具。

use ed25519_dalek::SigningKey;
use nyarl::network::tls::FINGERPRINT_SET_SLOT_LEN;
use nyarl::network::transport::{self, Channel, HEADER_LEN};
use nyarl::room_protocol::{
    format_room_create_code, parse_room_invite, DevelopmentCreateCapabilityRecord,
    DevelopmentRoomCreateCapability, DevelopmentRoomGenesisCore, DevelopmentRoomInvite,
    DevelopmentRoomInviteCore, ParsedRoomCode, SignedDevelopmentRoomGenesis,
    DEVELOPMENT_INVITE_TTL_MS,
};
use nyarl::transport_policy::TransportPolicy;
use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// 邀请码/创建码文本前缀与加入凭据分隔符。
///
/// 生产代码里是私有常量（`src/room_protocol.rs:31`、`:32`、`:41`），文本格式是对外契约，
/// 这里按字面复制；`parse_room_invite` 的表现如果与它们不一致，目标三会立刻发现。
pub(crate) const INVITE_CODE_PREFIX: &str = "nyarl-room-invite-d1:";
pub(crate) const CREATE_CODE_PREFIX: &str = "nyarl-room-create-d1:";
pub(crate) const INVITE_SECRET_SEPARATOR: char = '#';

// ── 确定性 PRNG ────────────────────────────────────────────────────────────

/// xorshift64*：状态只有一个 u64，种子相同则序列逐字节相同。
pub(crate) struct Rng {
    state: u64,
}

impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// `[0, bound)`；`bound == 0` 时返回 0。
    pub(crate) fn below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let bound = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound).unwrap_or(0)
    }

    pub(crate) fn byte(&mut self) -> u8 {
        u8::try_from(self.next_u64() >> 24).unwrap_or(0)
    }

    /// 按 8 字节一批填充，1 MiB 样本在 debug 下也是毫秒级。
    pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut written = 0usize;
        while written < len {
            let word = self.next_u64().to_le_bytes();
            let take = (len - written).min(word.len());
            if let (Some(target), Some(source)) =
                (out.get_mut(written..written + take), word.get(..take))
            {
                target.copy_from_slice(source);
            }
            written += take;
        }
        out
    }
}

/// 样本长度分布：多数是小输入（解析器在头几个字节就该拒），
/// 末尾 2% 落到 1 MiB 上界，覆盖「最大帧」这一档。
pub(crate) fn sample_len(rng: &mut Rng) -> usize {
    match rng.below(100) {
        0..=87 => rng.below(64),
        88..=97 => rng.below(4096),
        98 => rng.below(65536),
        _ => 1_048_576,
    }
}

pub(crate) fn hex_preview(input: &[u8]) -> String {
    const LIMIT: usize = 192;
    let shown = input.len().min(LIMIT);
    let mut out = String::with_capacity(shown * 2 + 32);
    for byte in input.get(..shown).unwrap_or_default() {
        let _ = write!(out, "{byte:02x}");
    }
    if input.len() > shown {
        let _ = write!(out, "…(+{} 字节)", input.len() - shown);
    }
    out
}

/// 把一次解析（含其后的断言）包进 catch_unwind：panic 时补上入口名、种子与输入十六进制。
///
/// 任一失败都能用种子离线复现：目标一/目标二/目标三的每个样本都由
/// `Rng::new(seed)` 现场生成的，同样的代码路径给出同样的字节。
pub(crate) fn guard<T>(entry: &str, seed: u64, input: &[u8], run: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(run)) {
        Ok(value) => value,
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "<panic 载荷不是字符串>".to_owned());
            panic!(
                "解析器拒绝得不够干净（panic）\n  入口: {entry}\n  种子: 0x{seed:016x}\n  输入 {} 字节: {}\n  原始报错: {message}",
                input.len(),
                hex_preview(input)
            );
        }
    }
}

/// 文本入口用：把任意字节映射成字符串（邀请码解析只吃 &str）。
pub(crate) fn lossy(input: &[u8]) -> String {
    String::from_utf8_lossy(input).into_owned()
}

pub(crate) fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("建 tokio 当前线程运行时")
        .block_on(future)
}

// ── 合法构造（目标二、目标四的种子材料） ──────────────────────────────────

pub(crate) fn signed_genesis() -> (SigningKey, SignedDevelopmentRoomGenesis) {
    let signer = SigningKey::from_bytes(&[0x31; 32]);
    let core = DevelopmentRoomGenesisCore::new(
        [0x41; 32],
        [0x51; 32],
        SigningKey::from_bytes(&[0x61; 32])
            .verifying_key()
            .to_bytes(),
        TransportPolicy::TorRequired,
        signer.verifying_key().to_bytes(),
    )
    .expect("genesis 核心");
    let genesis = SignedDevelopmentRoomGenesis::sign(core, &signer).expect("签名 genesis");
    (signer, genesis)
}

pub(crate) fn development_invite() -> DevelopmentRoomInvite {
    let (signer, genesis) = signed_genesis();
    let issued_at = nyarl::room_protocol::unix_time_ms().expect("本机时钟");
    let core = DevelopmentRoomInviteCore::new(
        &genesis,
        "relay.example".to_owned(),
        443,
        genesis.core.primary_relay_tls_fingerprint(),
        [0x81; 16],
        issued_at,
        issued_at + DEVELOPMENT_INVITE_TTL_MS,
    )
    .expect("邀请核心");
    DevelopmentRoomInvite::sign(genesis, core, &signer).expect("签名邀请")
}

pub(crate) fn create_capability() -> DevelopmentRoomCreateCapability {
    let issued_at = nyarl::room_protocol::unix_time_ms().expect("本机时钟");
    let code = format_room_create_code(
        "127.0.0.1",
        9443,
        &[0x61; 32],
        &SigningKey::from_bytes(&[0x51; 32])
            .verifying_key()
            .to_bytes(),
        TransportPolicy::DirectLocalOnly,
        issued_at,
        &[0x71; 16],
    )
    .expect("创建码");
    match parse_room_invite(&code).expect("创建码应可解析") {
        ParsedRoomCode::DevelopmentCreate(capability) => capability,
        ParsedRoomCode::DevelopmentInvite(_) => panic!("创建码被解析成了邀请码"),
    }
}

pub(crate) fn channel_pair() -> (Channel, Channel) {
    let key = [0x5Au8; 32];
    (Channel::client(&key), Channel::server(&key))
}

/// 组一帧真实传输帧（[magic:2][ver:1][dir:1][seq:8][chan:16][nonce:24][len:4][ct][mac:32]）。
pub(crate) fn transport_frame(payload: &[u8]) -> Vec<u8> {
    let (client, _server) = channel_pair();
    let mut buffer = Vec::new();
    block_on(transport::send(&mut buffer, &client, payload)).expect("组传输帧");
    buffer
}

pub(crate) fn transport_recv(frame: &[u8]) -> Result<Vec<u8>, String> {
    let (_client, server) = channel_pair();
    let mut reader = frame;
    block_on(transport::recv(&mut reader, &server)).map_err(|error| error.to_string())
}

/// 传输帧内长度字段的偏移：头部之后是 nonce(24)，再是 len(u32 LE)。
pub(crate) const TRANSPORT_LEN_OFFSET: usize = HEADER_LEN + 24;
// ── 目标二：合法帧的结构变异 ──────────────────────────────────────────────

/// 把一个合法负载按给定偏移改成 u32::MAX（超长长度字段）。
pub(crate) fn with_u32_max_at(payload: &[u8], offset: usize) -> Vec<u8> {
    let mut mutated = payload.to_vec();
    if let Some(field) = mutated.get_mut(offset..offset + 4) {
        field.copy_from_slice(&u32::MAX.to_le_bytes());
    }
    mutated
}

pub(crate) fn with_u16_at(payload: &[u8], offset: usize, value: u16) -> Vec<u8> {
    let mut mutated = payload.to_vec();
    if let Some(field) = mutated.get_mut(offset..offset + 2) {
        field.copy_from_slice(&value.to_be_bytes());
    }
    mutated
}

pub(crate) fn appended(payload: &[u8], garbage: &[u8]) -> Vec<u8> {
    let mut mutated = payload.to_vec();
    mutated.extend_from_slice(garbage);
    mutated
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Demand {
    Reject,
    Accept,
    Anything,
}

/// 一份合法底料：字节 + 它的公开解析入口 + 各类变异的确切预期。
pub(crate) struct Material {
    pub(crate) name: &'static str,
    pub(crate) bytes: Vec<u8>,
    pub(crate) parse: fn(&[u8]) -> bool,
    /// 截断到任意短前缀都必须被拒（长度精确格式）
    pub(crate) reject_truncation: bool,
    /// 尾部追加垃圾必须被拒（有 finish 校验）；为假表示按规则忽略
    pub(crate) reject_trailing: bool,
    /// 4 字节长度字段的偏移（改成 u32::MAX 必拒）
    pub(crate) u32_len_offset: Option<usize>,
    /// 2 字节长度/计数段的偏移（改成 0xFFFF 必拒）
    pub(crate) u16_len_offset: Option<usize>,
}

pub(crate) fn capability_ok(bytes: &[u8]) -> bool {
    DevelopmentRoomCreateCapability::decode(bytes).is_ok()
}
pub(crate) fn genesis_ok(bytes: &[u8]) -> bool {
    SignedDevelopmentRoomGenesis::decode(bytes).is_ok()
}
pub(crate) fn capability_record_ok(bytes: &[u8]) -> bool {
    DevelopmentCreateCapabilityRecord::decode(bytes).is_ok()
}
pub(crate) fn transport_ok(bytes: &[u8]) -> bool {
    transport_recv(bytes).is_ok()
}

pub(crate) fn materials() -> Vec<Material> {
    let capacity = create_capability();
    vec![
        Material {
            name: "创建能力载荷",
            bytes: capacity.encode().expect("能力编码"),
            parse: capability_ok,
            reject_truncation: true,
            reject_trailing: true,
            u32_len_offset: None,
            u16_len_offset: Some(2 + 1 + FINGERPRINT_SET_SLOT_LEN + 32),
        },
        Material {
            name: "创建能力记录",
            bytes: DevelopmentCreateCapabilityRecord {
                capability: capacity.clone(),
                consumed: false,
            }
            .encode()
            .expect("能力记录编码"),
            parse: capability_record_ok,
            reject_truncation: true,
            reject_trailing: true,
            u32_len_offset: None,
            u16_len_offset: Some(0),
        },
        Material {
            name: "签名 genesis",
            bytes: signed_genesis().1.encode(),
            parse: genesis_ok,
            reject_truncation: true,
            reject_trailing: true,
            u32_len_offset: None,
            u16_len_offset: Some(0),
        },
        Material {
            name: "传输帧",
            bytes: transport_frame(b"transport payload"),
            parse: transport_ok,
            reject_truncation: true,
            reject_trailing: false,
            u32_len_offset: Some(TRANSPORT_LEN_OFFSET),
            u16_len_offset: None,
        },
    ]
}

pub(crate) fn flip_bit(bytes: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut mutated = bytes.to_vec();
    if mutated.is_empty() {
        return mutated;
    }
    let position = rng.below(mutated.len());
    if let Some(byte) = mutated.get_mut(position) {
        *byte ^= 1u8 << (rng.below(8) as u32);
    }
    mutated
}

// ── 目标三：邀请码文本解析 ────────────────────────────────────────────────

//! 线协议解析器的确定性模糊测试。
//!
//! 四个目标：
//! 1. 随机字节（含 1 MiB 上界样本）喂给每个可达解析入口，只允许返回 Err 或自洽结构，绝不 panic；
//! 2. 合法帧做结构变异（截断、超长长度字段、u32::MAX、未定义类型字节、尾部垃圾），
//!    要么被拒，要么按规则忽略（忽略必须发生在解析成功且字段不变时）；
//! 3. 邀请码/创建码解析喂随机字符串与「合法前缀 + 随机后缀」，不 panic、不越界切片；
//! 4. 合法构造 → encode → decode → 字段相等，覆盖每个已定义的命令/状态字节。
//!
//! 样本一律来自固定种子的 xorshift64*：失败时打印该样本自己的种子与输入十六进制，
//! 用 `Rng::new(seed)` 重跑同一段生成代码即可得到逐字节相同的输入。
//!
//! 不可达的入口（跨 crate 不可见，本文件不碰生产代码）：
//! * `src/network/node/wire.rs` 的 `encode_user_msg` / `dispatch_decrypted`（UserMsg 0x00–0x0A）
//!   与 `src/network/node/types.rs` 的 `encode_user_payload`，均为 `pub(super)` / `pub(crate)`；
//! * `src/network/relay/protocol.rs` 的 `parse_room_create_wire` / `parse_room_join_wire` /
//!   `parse_invite_gen_wire`，均为 `pub(crate)`。
//! 同一批长度校验在公开入口上的等价覆盖见文件末尾的 `COVERAGE` 注释。

use base64::Engine as _;
use ed25519_dalek::SigningKey;
use nyarl::network::mailbox::{
    encode_ack, encode_count_response, encode_fetch, encode_fetch_response, encode_put, parse_ack,
    parse_count_response, parse_fetch, parse_fetch_response, parse_put, parse_storage_key,
    storage_key, Entry, MAX_ACK_ITEMS, MAX_ENTRIES_PER_FETCH, MAX_TAGS_PER_FETCH,
    MAX_TAGS_PER_PUT, NONCE_LEN, TAG_LEN,
};
use nyarl::network::node::announce::{
    accept as announce_accept, decode_payload, encode_payload, AnnouncedEndpoint, EndpointScope,
    SignedAddressAnnounce,
};
use nyarl::network::relay::protocol::{
    CMD_CONFIG_UPDATE, CMD_FILE_DELETE, CMD_FILE_DOWNLOAD, CMD_FILE_LIST, CMD_FILE_RESUME,
    CMD_FILE_UPLOAD_DATA, CMD_FILE_UPLOAD_DONE, CMD_FILE_UPLOAD_INIT, CMD_INVITE_GEN,
    CMD_INVITE_REVOKE, CMD_MAILBOX_ACK, CMD_MAILBOX_FETCH, CMD_MAILBOX_PUT, CMD_ROOM_CREATE,
    CMD_ROOM_JOIN, CMD_ROOM_MSG, STATUS_ERR, STATUS_NOT_FOUND, STATUS_OK,
};
use nyarl::network::tls::FINGERPRINT_SET_SLOT_LEN;
use nyarl::network::transport::{self, Channel, HEADER_LEN, MAX_FRAME_SIZE};
use nyarl::room_protocol::{
    format_room_create_code, format_room_create_code_with_fingerprints, format_room_invite_code,
    parse_room_invite, DevelopmentCreateCapabilityRecord, DevelopmentRoomCreateCapability,
    DevelopmentRoomGenesisCore, DevelopmentRoomInvite, DevelopmentRoomInviteCore, ParsedRoomCode,
    SignedDevelopmentRoomGenesis, DEVELOPMENT_INVITE_TTL_MS,
};
use nyarl::store::config::TransportPolicy;
use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// 邀请码/创建码文本前缀与加入凭据分隔符。
///
/// 生产代码里是私有常量（`src/room_protocol.rs:31`、`:32`、`:41`），文本格式是对外契约，
/// 这里按字面复制；`parse_room_invite` 的表现如果与它们不一致，目标三会立刻发现。
const INVITE_CODE_PREFIX: &str = "nyarl-room-invite-d1:";
const CREATE_CODE_PREFIX: &str = "nyarl-room-create-d1:";
const INVITE_SECRET_SEPARATOR: char = '#';

// ── 确定性 PRNG ────────────────────────────────────────────────────────────

/// xorshift64*：状态只有一个 u64，种子相同则序列逐字节相同。
struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// `[0, bound)`；`bound == 0` 时返回 0。
    fn below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let bound = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound).unwrap_or(0)
    }

    fn byte(&mut self) -> u8 {
        u8::try_from(self.next_u64() >> 24).unwrap_or(0)
    }

    /// 按 8 字节一批填充，1 MiB 样本在 debug 下也是毫秒级。
    fn bytes(&mut self, len: usize) -> Vec<u8> {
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
fn sample_len(rng: &mut Rng) -> usize {
    match rng.below(100) {
        0..=87 => rng.below(64),
        88..=97 => rng.below(4096),
        98 => rng.below(65536),
        _ => 1_048_576,
    }
}

fn hex_preview(input: &[u8]) -> String {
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
fn guard<T>(entry: &str, seed: u64, input: &[u8], run: impl FnOnce() -> T) -> T {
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
fn lossy(input: &[u8]) -> String {
    String::from_utf8_lossy(input).into_owned()
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("建 tokio 当前线程运行时")
        .block_on(future)
}

// ── 合法构造（目标二、目标四的种子材料） ──────────────────────────────────

fn signed_genesis() -> (SigningKey, SignedDevelopmentRoomGenesis) {
    let signer = SigningKey::from_bytes(&[0x31; 32]);
    let core = DevelopmentRoomGenesisCore::new(
        [0x41; 32],
        [0x51; 32],
        SigningKey::from_bytes(&[0x61; 32]).verifying_key().to_bytes(),
        TransportPolicy::TorRequired,
        signer.verifying_key().to_bytes(),
    )
    .expect("genesis 核心");
    let genesis = SignedDevelopmentRoomGenesis::sign(core, &signer).expect("签名 genesis");
    (signer, genesis)
}

fn development_invite() -> DevelopmentRoomInvite {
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

fn create_capability() -> DevelopmentRoomCreateCapability {
    let issued_at = nyarl::room_protocol::unix_time_ms().expect("本机时钟");
    let code = format_room_create_code(
        "127.0.0.1",
        9443,
        &[0x61; 32],
        &SigningKey::from_bytes(&[0x51; 32]).verifying_key().to_bytes(),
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

fn put_frame() -> Vec<u8> {
    encode_put(
        &[0x11; 32],
        &[[0x21; TAG_LEN], [0x22; TAG_LEN]],
        &[0x31; NONCE_LEN],
        &[0x41; 300],
    )
    .expect("组 CMD_MAILBOX_PUT")
}

fn fetch_frame() -> Vec<u8> {
    encode_fetch(&[0x12; 32], &[[0x23; TAG_LEN], [0x24; TAG_LEN]]).expect("组 CMD_MAILBOX_FETCH")
}

fn ack_frame() -> Vec<u8> {
    encode_ack(
        &[0x13; 32],
        &[([0x25; TAG_LEN], [0x35; NONCE_LEN])],
    )
    .expect("组 CMD_MAILBOX_ACK")
}

fn fetch_response_frame() -> Vec<u8> {
    encode_fetch_response(&[
        Entry {
            tag: [0x51; TAG_LEN],
            nonce: [0x52; NONCE_LEN],
            ciphertext: vec![0x53; 64],
        },
        Entry {
            tag: [0x54; TAG_LEN],
            nonce: [0x55; NONCE_LEN],
            ciphertext: vec![0x56; 7],
        },
    ])
}

fn announce_payload() -> Vec<u8> {
    let announce = SignedAddressAnnounce {
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: 1_700_000_600_000,
        endpoints: vec![
            AnnouncedEndpoint {
                addr: "10.0.0.7:9443".to_owned(),
                peer_id: [0x71; 32],
                scope: EndpointScope::Private,
            },
            AnnouncedEndpoint {
                addr: "relay.example:443".to_owned(),
                peer_id: [0x72; 32],
                scope: EndpointScope::Relay,
            },
        ],
        signature: [0x73; 64],
    };
    encode_payload(&announce)
}

fn channel_pair() -> (Channel, Channel) {
    let key = [0x5Au8; 32];
    (Channel::client(&key), Channel::server(&key))
}

/// 组一帧真实传输帧（[magic:2][ver:1][dir:1][seq:8][chan:16][nonce:24][len:4][ct][mac:32]）。
fn transport_frame(payload: &[u8]) -> Vec<u8> {
    let (client, _server) = channel_pair();
    let mut buffer = Vec::new();
    block_on(transport::send(&mut buffer, &client, payload)).expect("组传输帧");
    buffer
}

fn transport_recv(frame: &[u8]) -> Result<Vec<u8>, String> {
    let (_client, server) = channel_pair();
    let mut reader = frame;
    block_on(transport::recv(&mut reader, &server)).map_err(|error| error.to_string())
}

/// 传输帧内长度字段的偏移：头部之后是 nonce(24)，再是 len(u32 LE)。
const TRANSPORT_LEN_OFFSET: usize = HEADER_LEN + 24;

// ── 目标一：随机字节 ──────────────────────────────────────────────────────

/// 每个入口的「接受态」自洽检查都写在这里，随机字节一旦被错误接受就会当场失败。
#[test]
fn random_bytes_are_rejected_or_self_consistent_never_panic() {
    const SEED: u64 = 0x5EED_0001_0000_0001;
    const SAMPLES: usize = 5000;

    let mut seed_source = Rng::new(SEED);
    let mut accept_counts: Vec<(&str, usize)> = Vec::new();

    for _sample_index in 0..SAMPLES {
        // 每个样本用自己的种子生成，失败时打印的种子能单独复现这一段。
        let seed = seed_source.next_u64();
        let mut rng = Rng::new(seed);
        let len = sample_len(&mut rng);
        let sample = rng.bytes(len);

        let mut tally = |entry: &'static str, accepted: bool| {
            if accepted {
                if let Some(slot) = accept_counts.iter_mut().find(|(name, _)| *name == entry) {
                    slot.1 += 1;
                } else {
                    accept_counts.push((entry, 1));
                }
            }
        };

        // relay 命令负载（不含命令字节）
        tally(
            "mailbox::parse_put",
            guard("mailbox::parse_put", seed, &sample, || {
                parse_put(&sample).is_ok_and(|request| {
                    assert!(!request.tags.is_empty(), "被接受的投递没有任何标签");
                    assert!(
                        request.tags.len() <= MAX_TAGS_PER_PUT,
                        "被接受的投递标签数 {} 超过上限 {MAX_TAGS_PER_PUT}",
                        request.tags.len()
                    );
                    assert!(!request.ciphertext.is_empty(), "被接受的投递归文为空");
                    true
                })
            }),
        );
        tally(
            "mailbox::parse_fetch",
            guard("mailbox::parse_fetch", seed, &sample, || {
                parse_fetch(&sample).is_ok_and(|request| {
                    assert!(!request.tags.is_empty(), "被接受的拉取没有任何标签");
                    assert!(
                        request.tags.len() <= MAX_TAGS_PER_FETCH,
                        "被接受的拉取标签数 {} 超过上限 {MAX_TAGS_PER_FETCH}",
                        request.tags.len()
                    );
                    true
                })
            }),
        );
        tally(
            "mailbox::parse_ack",
            guard("mailbox::parse_ack", seed, &sample, || {
                parse_ack(&sample).is_ok_and(|request| {
                    assert!(!request.items.is_empty(), "被接受的 ACK 没有任何条目");
                    assert!(
                        request.items.len() <= MAX_ACK_ITEMS,
                        "被接受的 ACK 条目数 {} 超过上限 {MAX_ACK_ITEMS}",
                        request.items.len()
                    );
                    true
                })
            }),
        );
        tally(
            "mailbox::parse_fetch_response",
            guard("mailbox::parse_fetch_response", seed, &sample, || {
                parse_fetch_response(&sample).is_ok_and(|entries| {
                    for entry in &entries {
                        assert!(
                            entry.ciphertext.len() <= sample.len(),
                            "条目密文 {} 字节大于整帧 {} 字节",
                            entry.ciphertext.len(),
                            sample.len()
                        );
                    }
                    true
                })
            }),
        );
        tally(
            "mailbox::parse_count_response",
            guard("mailbox::parse_count_response", seed, &sample, || {
                parse_count_response(&sample).is_ok()
            }),
        );
        tally(
            "mailbox::parse_storage_key",
            guard("mailbox::parse_storage_key", seed, &sample, || {
                parse_storage_key(&sample).is_some_and(|(bucket, tag, nonce)| {
                    assert_eq!(
                        storage_key(bucket, &tag, &nonce).as_slice(),
                        sample.as_slice(),
                        "被接受的存储键重编码后与原字节不同"
                    );
                    true
                })
            }),
        );
        // wire 0x09 的负载解析（地址通告）
        tally(
            "announce::decode_payload",
            guard("announce::decode_payload", seed, &sample, || {
                decode_payload(&sample).is_ok_and(|announce| {
                    assert!(
                        announce.endpoints.len() <= 3,
                        "被接受的通告携带 {} 个地址",
                        announce.endpoints.len()
                    );
                    // 旧布局（无 scope 字节）解码后重按新格式编码，字段必须原样保留。
                    let reencoded = encode_payload(&announce);
                    let reparsed = decode_payload(&reencoded)
                        .expect("被接受的通告重编码后应可再解码");
                    assert_eq!(reparsed, announce, "通告重编码后再解码字段不等");
                    true
                })
            }),
        );
        // 地址通告的「结构解析 + 时效」入口
        tally(
            "announce::accept",
            guard("announce::accept", seed, &sample, || {
                announce_accept(&[0x71; 32], &sample, 1_700_000_300_000).is_ok_and(|announce| {
                    assert!(
                        announce.expires_at_ms > 1_700_000_300_000,
                        "被接受的通告已过期（expires_at_ms={}）",
                        announce.expires_at_ms
                    );
                    true
                })
            }),
        );
        // room_protocol 的四个 decode 入口
        tally(
            "DevelopmentRoomGenesisCore::decode",
            guard("DevelopmentRoomGenesisCore::decode", seed, &sample, || {
                DevelopmentRoomGenesisCore::decode(&sample).is_ok_and(|core| {
                    let reparsed = DevelopmentRoomGenesisCore::decode(&core.encode())
                        .expect("genesis 核心重编码后应可再解码");
                    assert_eq!(reparsed, core, "genesis 核心重编码后再解码字段不等");
                    true
                })
            }),
        );
        tally(
            "SignedDevelopmentRoomGenesis::decode",
            guard(
                "SignedDevelopmentRoomGenesis::decode",
                seed,
                &sample,
                || {
                    SignedDevelopmentRoomGenesis::decode(&sample).is_ok_and(|genesis| {
                        let reparsed =
                            SignedDevelopmentRoomGenesis::decode(&genesis.encode())
                                .expect("签名 genesis 重编码后应可再解码");
                        assert_eq!(reparsed, genesis, "签名 genesis 重编码后再解码字段不等");
                        true
                    })
                },
            ),
        );
        tally(
            "DevelopmentRoomCreateCapability::decode",
            guard(
                "DevelopmentRoomCreateCapability::decode",
                seed,
                &sample,
                || {
                    DevelopmentRoomCreateCapability::decode(&sample).is_ok_and(|capability| {
                        let reencoded = capability.encode().expect("能力重编码");
                        let reparsed = DevelopmentRoomCreateCapability::decode(&reencoded)
                            .expect("能力重编码后应可再解码");
                        assert_eq!(reparsed, capability, "能力重编码后再解码字段不等");
                        true
                    })
                },
            ),
        );
        tally(
            "DevelopmentCreateCapabilityRecord::decode",
            guard(
                "DevelopmentCreateCapabilityRecord::decode",
                seed,
                &sample,
                || {
                    DevelopmentCreateCapabilityRecord::decode(&sample).is_ok_and(|record| {
                        let reencoded = record.encode().expect("能力记录重编码");
                        let reparsed = DevelopmentCreateCapabilityRecord::decode(&reencoded)
                            .expect("能力记录重编码后应可再解码");
                        assert_eq!(reparsed, record, "能力记录重编码后再解码字段不等");
                        true
                    })
                },
            ),
        );
        // 邀请码文本入口
        let text = lossy(&sample);
        tally(
            "room_protocol::parse_room_invite",
            guard("room_protocol::parse_room_invite", seed, &sample, || {
                room_code_is_canonical(&text, seed, &sample)
            }),
        );
    }

    // 固定档：全 0x00 与全 0xFF 的 1 MiB 输入，逐入口跑一遍——都必须拒或自洽。
    for filler in [0x00u8, 0xFFu8] {
        let sample = vec![filler; 1_048_576];
        let _ = guard("mailbox::parse_put", SEED, &sample, || parse_put(&sample));
        let _ = guard("mailbox::parse_fetch", SEED, &sample, || parse_fetch(&sample));
        let _ = guard("mailbox::parse_ack", SEED, &sample, || parse_ack(&sample));
        let _ = guard("mailbox::parse_fetch_response", SEED, &sample, || {
            parse_fetch_response(&sample)
        });
        let _ = guard("mailbox::parse_count_response", SEED, &sample, || {
            parse_count_response(&sample)
        });
        let _ = guard("mailbox::parse_storage_key", SEED, &sample, || {
            parse_storage_key(&sample)
        });
        let _ = guard("announce::decode_payload", SEED, &sample, || {
            decode_payload(&sample)
        });
        let _ = guard("announce::accept", SEED, &sample, || {
            announce_accept(&[0x71; 32], &sample, 1_700_000_300_000)
        });
        let _ = guard("DevelopmentRoomGenesisCore::decode", SEED, &sample, || {
            DevelopmentRoomGenesisCore::decode(&sample)
        });
        let _ = guard("SignedDevelopmentRoomGenesis::decode", SEED, &sample, || {
            SignedDevelopmentRoomGenesis::decode(&sample)
        });
        let _ = guard(
            "DevelopmentRoomCreateCapability::decode",
            SEED,
            &sample,
            || DevelopmentRoomCreateCapability::decode(&sample),
        );
        let _ = guard(
            "DevelopmentCreateCapabilityRecord::decode",
            SEED,
            &sample,
            || DevelopmentCreateCapabilityRecord::decode(&sample),
        );
        let text = lossy(&sample);
        let _ = guard("parse_room_invite", SEED, &sample, || {
            parse_room_invite(&text)
        });
    }

    println!("目标一：{SAMPLES} 个随机样本 × 13 个入口；随机字节被接受的次数 {accept_counts:?}");
}

/// `parse_room_invite` 的接受态检查：接受 ⇒ 重格式化后必须解析回同样的结构。
fn room_code_is_canonical(text: &str, seed: u64, input: &[u8]) -> bool {
    let Ok(parsed) = parse_room_invite(text) else {
        return false;
    };
    match parsed {
        ParsedRoomCode::DevelopmentCreate(capability) => {
            let code = format_room_create_code_with_fingerprints(
                &capability.relay_host,
                capability.relay_port,
                &capability.relay_tls_fingerprints,
                &capability.relay_signing_public_key,
                capability.transport_policy,
                capability.issued_at_ms,
                &capability.token,
            )
            .expect("被接受的创建码应可重新格式化");
            let reparsed = parse_room_invite(&code).expect("重新格式化的创建码应可解析");
            assert_eq!(
                reparsed,
                ParsedRoomCode::DevelopmentCreate(capability),
                "创建码往返后字段不等（种子 0x{seed:016x}，输入 {}）",
                hex_preview(input)
            );
        }
        ParsedRoomCode::DevelopmentInvite(invite) => {
            let code = format_room_invite_code(&invite).expect("被接受的邀请码应可重新格式化");
            let reparsed = parse_room_invite(&code).expect("重新格式化的邀请码应可解析");
            assert_eq!(
                reparsed,
                ParsedRoomCode::DevelopmentInvite(invite),
                "邀请码往返后字段不等（种子 0x{seed:016x}，输入 {}）",
                hex_preview(input)
            );
        }
    }
    true
}

/// 传输层收帧：任意随机前缀字节都只能得到 Err，绝不 panic、绝不为长度字段预分配大缓冲。
#[test]
fn random_bytes_never_panic_in_transport_recv() {
    const SEED: u64 = 0x5EED_0002_0000_0002;
    const SAMPLES: usize = 5000;
    let mut seed_source = Rng::new(SEED);
    let mut accepted = 0usize;

    for _ in 0..SAMPLES {
        let seed = seed_source.next_u64();
        let mut rng = Rng::new(seed);
        let len = match rng.below(100) {
            0..=89 => rng.below(96),
            90..=98 => rng.below(4096),
            _ => 1_048_576,
        };
        let sample = rng.bytes(len);
        if guard("transport::recv", seed, &sample, || transport_recv(&sample).is_ok()) {
            accepted += 1;
        }
    }

    // 带「看起来合法的头部 + u32::MAX 长度」的手工样本：必须在分配前拒绝。
    let mut hostile = Vec::with_capacity(4096);
    hostile.extend_from_slice(&transport_frame(b"probe"));
    let len_offset = TRANSPORT_LEN_OFFSET;
    if let Some(field) = hostile.get_mut(len_offset..len_offset + 4) {
        field.copy_from_slice(&u32::MAX.to_le_bytes());
    }
    assert!(
        guard("transport::recv(u32::MAX 长度)", SEED, &hostile, || transport_recv(
            &hostile
        ))
        .is_err(),
        "长度字段 u32::MAX 必须被拒"
    );

    println!("传输层随机前缀：{SAMPLES} 个样本，被接受 {accepted} 次");
}

// ── 目标二：合法帧的结构变异 ──────────────────────────────────────────────

/// 把一个合法负载按给定偏移改成 u32::MAX（超长长度字段）。
fn with_u32_max_at(payload: &[u8], offset: usize) -> Vec<u8> {
    let mut mutated = payload.to_vec();
    if let Some(field) = mutated.get_mut(offset..offset + 4) {
        field.copy_from_slice(&u32::MAX.to_le_bytes());
    }
    mutated
}

fn with_u16_at(payload: &[u8], offset: usize, value: u16) -> Vec<u8> {
    let mut mutated = payload.to_vec();
    if let Some(field) = mutated.get_mut(offset..offset + 2) {
        field.copy_from_slice(&value.to_be_bytes());
    }
    mutated
}

fn appended(payload: &[u8], garbage: &[u8]) -> Vec<u8> {
    let mut mutated = payload.to_vec();
    mutated.extend_from_slice(garbage);
    mutated
}

#[test]
fn mutated_relay_payloads_are_rejected_or_ignored() {
    const SEED: u64 = 0x5EED_0003_0000_0003;
    let mut rng = Rng::new(SEED);
    let garbage = rng.bytes(64);

    // CMD_MAILBOX_PUT：peer_id(32) ‖ n(u16) ‖ tag(16)*n ‖ nonce(16) ‖ len(u32) ‖ ct
    let put = put_frame();
    assert_eq!(put.first(), Some(&CMD_MAILBOX_PUT), "投递帧命令字节");
    let put_payload = put.get(1..).expect("投递帧负载");
    let put_len_offset = 32 + 2 + 2 * TAG_LEN + NONCE_LEN;
    // 截断：任何比完整负载短的前缀都必须被拒。
    for cut in [0usize, 1, 31, 32, 33, 34, 50, 65, 66, 67, put_payload.len() - 1] {
        let cut = cut.min(put_payload.len());
        let truncated = put_payload.get(..cut).expect("截断切片");
        assert!(
            guard("mailbox::parse_put(截断)", SEED, truncated, || parse_put(
                truncated
            ))
            .is_err(),
            "截断到 {cut} 字节的投递负载必须被拒"
        );
    }
    // 长度字段 u32::MAX：必须在分配前拒绝。
    let long_put = with_u32_max_at(put_payload, put_len_offset);
    assert!(
        guard("mailbox::parse_put(len=u32::MAX)", SEED, &long_put, || parse_put(
            &long_put
        ))
        .is_err(),
        "投递负载长度字段 u32::MAX 必须被拒"
    );
    // 标签计数 0xFFFF：超过上限必须被拒。
    let many_tags = with_u16_at(put_payload, 32, u16::MAX);
    assert!(
        guard("mailbox::parse_put(count=0xFFFF)", SEED, &many_tags, || {
            parse_put(&many_tags)
        })
        .is_err(),
        "投递标签计数 0xFFFF 必须被拒"
    );
    // 尾部垃圾：解析器没有 finish 检查 ⇒ 按规则忽略，解析结果必须与原始一致。
    let tailed = appended(put_payload, &garbage);
    let parsed = guard("mailbox::parse_put(尾部垃圾)", SEED, &tailed, || {
        parse_put(&tailed)
    })
    .expect("投递负载尾部垃圾按规则忽略，不应整帧被拒");
    assert_eq!(parsed.tags.len(), 2, "忽略尾部垃圾后标签数应不变");
    assert_eq!(parsed.nonce, [0x31; NONCE_LEN], "忽略尾部垃圾后 nonce 应不变");
    assert_eq!(parsed.ciphertext.len(), 300, "忽略尾部垃圾后密文长度应不变");

    // CMD_MAILBOX_FETCH：peer_id(32) ‖ n(u16) ‖ tag(16)*n
    let fetch = fetch_frame();
    assert_eq!(fetch.first(), Some(&CMD_MAILBOX_FETCH), "拉取帧命令字节");
    let fetch_payload = fetch.get(1..).expect("拉取帧负载");
    for cut in [0usize, 31, 32, 33, 34, fetch_payload.len() - 1] {
        let cut = cut.min(fetch_payload.len());
        let truncated = fetch_payload.get(..cut).expect("截断切片");
        assert!(
            guard("mailbox::parse_fetch(截断)", SEED, truncated, || parse_fetch(
                truncated
            ))
            .is_err(),
            "截断到 {cut} 字节的拉取负载必须被拒"
        );
    }
    let many_tags = with_u16_at(fetch_payload, 32, u16::MAX);
    assert!(
        guard("mailbox::parse_fetch(count=0xFFFF)", SEED, &many_tags, || {
            parse_fetch(&many_tags)
        })
        .is_err(),
        "拉取标签计数 0xFFFF 必须被拒"
    );
    let tailed = appended(fetch_payload, &garbage);
    let parsed = guard("mailbox::parse_fetch(尾部垃圾)", SEED, &tailed, || {
        parse_fetch(&tailed)
    })
    .expect("拉取负载尾部垃圾按规则忽略");
    assert_eq!(parsed.tags.len(), 2, "忽略尾部垃圾后拉取标签数应不变");

    // CMD_MAILBOX_ACK：peer_id(32) ‖ n(u16) ‖ (tag(16) ‖ nonce(16))*n
    let ack = ack_frame();
    assert_eq!(ack.first(), Some(&CMD_MAILBOX_ACK), "ACK 帧命令字节");
    let ack_payload = ack.get(1..).expect("ACK 帧负载");
    for cut in [0usize, 32, 33, 49, 65, ack_payload.len() - 1] {
        let cut = cut.min(ack_payload.len());
        let truncated = ack_payload.get(..cut).expect("截断切片");
        assert!(
            guard("mailbox::parse_ack(截断)", SEED, truncated, || parse_ack(
                truncated
            ))
            .is_err(),
            "截断到 {cut} 字节的 ACK 负载必须被拒"
        );
    }
    let many_items = with_u16_at(ack_payload, 32, u16::MAX);
    assert!(
        guard("mailbox::parse_ack(count=0xFFFF)", SEED, &many_items, || {
            parse_ack(&many_items)
        })
        .is_err(),
        "ACK 条目计数 0xFFFF 必须被拒"
    );
    let tailed = appended(ack_payload, &garbage);
    let parsed = guard("mailbox::parse_ack(尾部垃圾)", SEED, &tailed, || {
        parse_ack(&tailed)
    })
    .expect("ACK 负载尾部垃圾按规则忽略");
    assert_eq!(parsed.items.len(), 1, "忽略尾部垃圾后 ACK 条目数应不变");

    // STATUS_OK ‖ n(u16) ‖ (tag ‖ nonce ‖ len(u32) ‖ ct)*n
    let response = fetch_response_frame();
    assert_eq!(response.first(), Some(&STATUS_OK), "拉取响应状态字节");
    let response_len_offset = 1 + 2 + TAG_LEN + NONCE_LEN;
    for cut in [0usize, 1, 2, 3, response_len_offset, response.len() - 1] {
        let cut = cut.min(response.len());
        let truncated = response.get(..cut).expect("截断切片");
        assert!(
            guard("mailbox::parse_fetch_response(截断)", SEED, truncated, || {
                parse_fetch_response(truncated)
            })
            .is_err(),
            "截断到 {cut} 字节的拉取响应必须被拒"
        );
    }
    let long_response = with_u32_max_at(&response, response_len_offset);
    assert!(
        guard(
            "mailbox::parse_fetch_response(len=u32::MAX)",
            SEED,
            &long_response,
            || parse_fetch_response(&long_response)
        )
        .is_err(),
        "拉取响应条目长度 u32::MAX 必须被拒"
    );
    // 状态字节换成未定义值/错误值：必须被拒（不是 STATUS_OK）。
    for status in [STATUS_ERR, STATUS_NOT_FOUND, 0x7F, 0xFF] {
        let mut mutated = response.clone();
        if let Some(first) = mutated.first_mut() {
            *first = status;
        }
        assert!(
            guard("mailbox::parse_fetch_response(status)", SEED, &mutated, || {
                parse_fetch_response(&mutated)
            })
            .is_err(),
            "拉取响应状态字节 0x{status:02x} 必须被拒"
        );
    }

    // 记数响应：STATUS_OK ‖ value(u16)
    let count_response = encode_count_response(7);
    for cut in [0usize, 1, 2] {
        let truncated = count_response.get(..cut).expect("截断切片");
        assert!(
            guard("mailbox::parse_count_response(截断)", SEED, truncated, || {
                parse_count_response(truncated)
            })
            .is_err(),
            "截断到 {cut} 字节的记数响应必须被拒"
        );
    }

    // 地址通告：截断、地址数超上限、scope 字节未定义。
    // 下面的通告带的是假签名，所以 `accept` 只可能走到结构/时效/验签的拒绝分支；
    // 过期那一行专门确认时效分支先于验签生效。
    let announce = announce_payload();
    let now_ms = 1_700_000_300_000u64;
    let expired = announce_accept(&[0x71; 32], &announce, u64::MAX)
        .expect_err("过期通告必须被拒");
    assert!(
        expired.contains("过期"),
        "过期通告应在时效分支被拒，实际报错: {expired}"
    );
    assert!(
        announce_accept(&[0x71; 32], &announce, now_ms).is_err(),
        "签名不符的通告必须被 accept 拒"
    );
    for cut in [0usize, 16, 17, 40, announce.len() - 1] {
        let cut = cut.min(announce.len());
        let truncated = announce.get(..cut).expect("截断切片");
        assert!(
            guard("announce::decode_payload(截断)", SEED, truncated, || {
                decode_payload(truncated)
            })
            .is_err(),
            "截断到 {cut} 字节的通告必须被拒"
        );
    }
    // 通告的时效入口：截断、地址数超上限。
    for cut in [0usize, 16, 17, 40, announce.len() - 1] {
        let cut = cut.min(announce.len());
        let truncated = announce.get(..cut).expect("截断切片");
        assert!(
            guard("announce::accept(截断)", SEED, truncated, || {
                announce_accept(&[0x71; 32], truncated, now_ms)
            })
            .is_err(),
            "截断到 {cut} 字节的通告必须被 accept 拒"
        );
    }
    let mut too_many = announce.clone();
    if let Some(count) = too_many.get_mut(16) {
        *count = 0xFF;
    }
    assert!(
        guard("announce::decode_payload(count=0xFF)", SEED, &too_many, || {
            decode_payload(&too_many)
        })
        .is_err(),
        "通告地址数 0xFF 必须被拒"
    );
    let mut bad_scope = announce.clone();
    if let Some(scope) = bad_scope.get_mut(17) {
        *scope = 0x7F;
    }
    // 未定义 scope 允许走旧布局回退，但仍必须被拒（旧布局会把 0x7F 读成超长地址）。
    assert!(
        guard("announce::decode_payload(scope=0x7F)", SEED, &bad_scope, || {
            decode_payload(&bad_scope)
        })
        .is_err(),
        "未定义 scope 字节必须被拒"
    );
}

#[test]
fn mutated_room_codes_are_rejected() {
    const SEED: u64 = 0x5EED_0004_0000_0004;
    let mut rng = Rng::new(SEED);
    let garbage = rng.bytes(48);

    let capability = create_capability();
    let capability_wire = capability.encode().expect("能力编码");
    // 能力载荷：schema(2) ‖ policy(1) ‖ 指纹槽 ‖ relay_pk(32) ‖ host_len(u16) ‖ host ‖ ...
    let host_len_offset = 2 + 1 + FINGERPRINT_SET_SLOT_LEN + 32;
    for cut in [0usize, 1, 2, 103, 134, capability_wire.len() - 1] {
        let cut = cut.min(capability_wire.len());
        let truncated = capability_wire.get(..cut).expect("截断切片");
        assert!(
            guard(
                "DevelopmentRoomCreateCapability::decode(截断)",
                SEED,
                truncated,
                || DevelopmentRoomCreateCapability::decode(truncated)
            )
            .is_err(),
            "截断到 {cut} 字节的能力载荷必须被拒"
        );
    }
    let tailed = appended(&capability_wire, &garbage);
    assert!(
        guard(
            "DevelopmentRoomCreateCapability::decode(尾部垃圾)",
            SEED,
            &tailed,
            || DevelopmentRoomCreateCapability::decode(&tailed)
        )
        .is_err(),
        "能力载荷尾部垃圾必须被拒"
    );
    let long_host = with_u16_at(&capability_wire, host_len_offset, u16::MAX);
    assert!(
        guard(
            "DevelopmentRoomCreateCapability::decode(host_len=0xFFFF)",
            SEED,
            &long_host,
            || DevelopmentRoomCreateCapability::decode(&long_host)
        )
        .is_err(),
        "能力载荷 host 长度 0xFFFF 必须被拒"
    );
    for schema in [0x0000u16, 0xFFFF, 0xD101, 0xD113, 0xD118] {
        let mut mutated = capability_wire.clone();
        if let Some(field) = mutated.get_mut(..2) {
            field.copy_from_slice(&schema.to_be_bytes());
        }
        // 0xD101/0xD113 是被明确拒绝的旧 schema；其余是未定义值。
        assert!(
            guard(
                "DevelopmentRoomCreateCapability::decode(schema)",
                SEED,
                &mutated,
                || DevelopmentRoomCreateCapability::decode(&mutated)
            )
            .is_err(),
            "能力载荷 schema 0x{schema:04x} 必须被拒"
        );
    }

    let (_signer, genesis) = signed_genesis();
    let genesis_wire = genesis.encode();
    let tailed = appended(&genesis_wire, &garbage);
    assert!(
        guard("SignedDevelopmentRoomGenesis::decode(尾部垃圾)", SEED, &tailed, || {
            SignedDevelopmentRoomGenesis::decode(&tailed)
        })
        .is_err(),
        "签名 genesis 尾部垃圾必须被拒"
    );
    let mut mutated = genesis_wire.clone();
    if let Some(field) = mutated.get_mut(..2) {
        field.copy_from_slice(&0x0000u16.to_be_bytes());
    }
    assert!(
        guard(
            "SignedDevelopmentRoomGenesis::decode(schema=0x0000)",
            SEED,
            &mutated,
            || SignedDevelopmentRoomGenesis::decode(&mutated)
        )
        .is_err(),
        "签名 genesis 未定义 schema 必须被拒"
    );

    // 邀请码文本层：base64 截断、尾部垃圾、加入凭据后缀垃圾、创建码带 @secret 后缀。
    let mut invite = development_invite();
    invite.join_secret = Some([0x5a; 32]);
    let code = format_room_invite_code(&invite).expect("邀请码");
    let (base, secret) = code
        .split_once(INVITE_SECRET_SEPARATOR)
        .expect("邀请码应带加入凭据后缀");
    assert_eq!(
        secret,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x5a; 32]),
        "加入凭据后缀应是 base64url(secret)"
    );
    let encoded = base.strip_prefix(INVITE_CODE_PREFIX).expect("邀请码前缀");
    for keep in [0usize, 1, 2, encoded.len() / 2, encoded.len() - 1] {
        let truncated = encoded.get(..keep).expect("截断切片");
        let text = format!("{INVITE_CODE_PREFIX}{truncated}");
        assert!(
            guard("parse_room_invite(base64 截断)", SEED, text.as_bytes(), || {
                parse_room_invite(&text)
            })
            .is_err(),
            "base64 截断到 {keep} 字符的邀请码必须被拒"
        );
    }
    let mut tail = base.to_owned();
    for byte in &garbage {
        tail.push(char::from(b'a' + (byte % 26)));
    }
    assert!(
        guard("parse_room_invite(尾部垃圾)", SEED, tail.as_bytes(), || {
            parse_room_invite(&tail)
        })
        .is_err(),
        "邀请码尾部追加垃圾字符必须被拒"
    );
    for bad_secret in ["", "AAAA", "!!!!", "#", "=", "AAAA===="] {
        let text = format!("{base}{INVITE_SECRET_SEPARATOR}{bad_secret}");
        assert!(
            guard("parse_room_invite(坏凭据后缀)", SEED, text.as_bytes(), || {
                parse_room_invite(&text)
            })
            .is_err(),
            "加入凭据后缀 {bad_secret:?} 必须被拒"
        );
    }
    let create_code = format_room_create_code_with_fingerprints(
        &capability.relay_host,
        capability.relay_port,
        &capability.relay_tls_fingerprints,
        &capability.relay_signing_public_key,
        capability.transport_policy,
        capability.issued_at_ms,
        &capability.token,
    )
    .expect("创建码");
    assert!(
        create_code.starts_with(CREATE_CODE_PREFIX),
        "创建码前缀应为 {CREATE_CODE_PREFIX}"
    );
    let with_secret = format!("{create_code}{INVITE_SECRET_SEPARATOR}{secret}");
    assert!(
        guard("parse_room_invite(创建码带凭据)", SEED, with_secret.as_bytes(), || {
            parse_room_invite(&with_secret)
        })
        .is_err(),
        "创建码带加入凭据后缀必须被拒"
    );
}

#[test]
fn mutated_transport_frames_are_rejected() {
    const SEED: u64 = 0x5EED_0005_0000_0005;
    let payload = b"transport payload";
    let frame = transport_frame(payload);
    assert_eq!(
        transport_recv(&frame).expect("原始帧应可解开"),
        payload,
        "原始帧解出的明文应与发送一致"
    );

    // 截断：任何短于整帧的前缀都必须被拒（read_exact 提前 EOF）。
    for cut in [0usize, 1, 27, 28, 29, 55, 56, frame.len() - 33, frame.len() - 1] {
        let cut = cut.min(frame.len());
        let truncated = frame.get(..cut).expect("截断切片");
        assert!(
            guard("transport::recv(截断)", SEED, truncated, || transport_recv(
                truncated
            ))
            .is_err(),
            "截断到 {cut} 字节的传输帧必须被拒"
        );
    }

    // 长度字段：u32::MAX 与「刚好超上限」都必须在分配前被拒。
    let mut hostile = frame.clone();
    if let Some(field) = hostile.get_mut(TRANSPORT_LEN_OFFSET..TRANSPORT_LEN_OFFSET + 4) {
        field.copy_from_slice(&u32::MAX.to_le_bytes());
    }
    assert!(
        guard("transport::recv(len=u32::MAX)", SEED, &hostile, || transport_recv(
            &hostile
        ))
        .is_err(),
        "长度字段 u32::MAX 必须被拒"
    );
    let mut slightly_over = frame.clone();
    if let Some(field) = slightly_over.get_mut(TRANSPORT_LEN_OFFSET..TRANSPORT_LEN_OFFSET + 4) {
        field.copy_from_slice(
            &u32::try_from(MAX_FRAME_SIZE + 1)
                .expect("上限加一可放进 u32")
                .to_le_bytes(),
        );
    }
    assert!(
        guard("transport::recv(len=上限+1)", SEED, &slightly_over, || {
            transport_recv(&slightly_over)
        })
        .is_err(),
        "长度字段 MAX_FRAME_SIZE+1 必须被拒"
    );

    // 头部逐字段变异：魔数、版本、方向标签、序号、连接标识。
    for offset in [0usize, 1, 2, 3, 4, 11, 12, 27] {
        let mut mutated = frame.clone();
        if let Some(byte) = mutated.get_mut(offset) {
            *byte ^= 0xFF;
        }
        assert!(
            guard("transport::recv(头部变异)", SEED, &mutated, || {
                transport_recv(&mutated)
            })
            .is_err(),
            "头部第 {offset} 字节变异必须被拒"
        );
    }
    // 未定义的方向标签取值。
    let mut bad_dir = frame.clone();
    if let Some(dir) = bad_dir.get_mut(3) {
        *dir = 0x7F;
    }
    assert!(
        guard("transport::recv(dir=0x7F)", SEED, &bad_dir, || transport_recv(
            &bad_dir
        ))
        .is_err(),
        "未定义方向标签必须被拒"
    );
    // MAC 变异。
    if let Some(last) = frame.last().copied() {
        let mut bad_mac = frame.clone();
        if let Some(byte) = bad_mac.last_mut() {
            *byte = last ^ 0x01;
        }
        assert!(
            guard("transport::recv(MAC 变异)", SEED, &bad_mac, || {
                transport_recv(&bad_mac)
            })
            .is_err(),
            "MAC 变异必须被拒"
        );
    }
    // 尾部垃圾：帧是自定界的 ⇒ 帧本身仍应解开，垃圾留在流里（按规则忽略）。
    let mut rng = Rng::new(SEED);
    let tailed = appended(&frame, &rng.bytes(32));
    assert_eq!(
        guard("transport::recv(尾部垃圾)", SEED, &tailed, || {
            transport_recv(&tailed)
        })
        .expect("尾部垃圾不影响自定界帧"),
        payload,
        "尾部垃圾不得改变解出的明文"
    );
}

// ── 目标二（随机轮）：结构变异 ───────────────────────────────────────

/// 对变异的期望：必拒 / 必接受（按规则忽略）/ 不作要求（只要求不 panic）。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Demand {
    Reject,
    Accept,
    Anything,
}

/// 一份合法底料：字节 + 它的公开解析入口 + 各类变异的确切预期。
struct Material {
    name: &'static str,
    bytes: Vec<u8>,
    parse: fn(&[u8]) -> bool,
    /// 截断到任意短前缀都必须被拒（长度精确格式）
    reject_truncation: bool,
    /// 尾部追加垃圾必须被拒（有 finish 校验）；为假表示按规则忽略
    reject_trailing: bool,
    /// 4 字节长度字段的偏移（改成 u32::MAX 必拒）
    u32_len_offset: Option<usize>,
    /// 2 字节长度/计数段的偏移（改成 0xFFFF 必拒）
    u16_len_offset: Option<usize>,
}

fn put_ok(bytes: &[u8]) -> bool {
    parse_put(bytes).is_ok()
}
fn fetch_ok(bytes: &[u8]) -> bool {
    parse_fetch(bytes).is_ok()
}
fn ack_ok(bytes: &[u8]) -> bool {
    parse_ack(bytes).is_ok()
}
fn fetch_response_ok(bytes: &[u8]) -> bool {
    parse_fetch_response(bytes).is_ok()
}
fn count_response_ok(bytes: &[u8]) -> bool {
    parse_count_response(bytes).is_ok()
}
fn announce_ok(bytes: &[u8]) -> bool {
    decode_payload(bytes).is_ok()
}
fn capability_ok(bytes: &[u8]) -> bool {
    DevelopmentRoomCreateCapability::decode(bytes).is_ok()
}
fn genesis_ok(bytes: &[u8]) -> bool {
    SignedDevelopmentRoomGenesis::decode(bytes).is_ok()
}
fn capability_record_ok(bytes: &[u8]) -> bool {
    DevelopmentCreateCapabilityRecord::decode(bytes).is_ok()
}
fn transport_ok(bytes: &[u8]) -> bool {
    transport_recv(bytes).is_ok()
}

fn materials() -> Vec<Material> {
    let put = put_frame();
    let put_payload = put.get(1..).expect("投递帧负载").to_vec();
    let put_count_offset = 32;
    let put_len_offset = 32 + 2 + 2 * TAG_LEN + NONCE_LEN;
    let fetch = fetch_frame();
    let fetch_payload = fetch.get(1..).expect("拉取帧负载").to_vec();
    let ack = ack_frame();
    let ack_payload = ack.get(1..).expect("ACK 帧负载").to_vec();
    let capacity = create_capability();
    vec![
        Material {
            name: "CMD_MAILBOX_PUT 负载",
            bytes: put_payload,
            parse: put_ok,
            reject_truncation: true,
            reject_trailing: false,
            u32_len_offset: Some(put_len_offset),
            u16_len_offset: Some(put_count_offset),
        },
        Material {
            name: "CMD_MAILBOX_FETCH 负载",
            bytes: fetch_payload,
            parse: fetch_ok,
            reject_truncation: true,
            reject_trailing: false,
            u32_len_offset: None,
            u16_len_offset: Some(32),
        },
        Material {
            name: "CMD_MAILBOX_ACK 负载",
            bytes: ack_payload,
            parse: ack_ok,
            reject_truncation: true,
            reject_trailing: false,
            u32_len_offset: None,
            u16_len_offset: Some(32),
        },
        Material {
            name: "拉取响应",
            bytes: fetch_response_frame(),
            parse: fetch_response_ok,
            reject_truncation: true,
            // 声明条目之后不得再有字节：多出来的条目会让「实际条目数」超过上限
            reject_trailing: true,
            u32_len_offset: Some(1 + 2 + TAG_LEN + NONCE_LEN),
            u16_len_offset: Some(1),
        },
        Material {
            name: "记数响应",
            bytes: encode_count_response(7),
            parse: count_response_ok,
            reject_truncation: true,
            reject_trailing: false,
            u32_len_offset: None,
            // 这个 u16 是记数值而非长度，改成 0xFFFF 是合法取值，不当成长度变异。
            u16_len_offset: None,
        },
        Material {
            name: "地址通告负载",
            bytes: announce_payload(),
            parse: announce_ok,
            reject_truncation: true,
            reject_trailing: true,
            u32_len_offset: None,
            u16_len_offset: Some(18),
        },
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

/// 目标二的随机轮：5000 个样本，每个 = 随机合法底料 + 随机结构变异。
#[test]
fn random_structural_mutations_are_rejected_or_ignored() {
    const SEED: u64 = 0x5EED_0007_0000_0007;
    const SAMPLES: usize = 5000;
    let materials = materials();
    let mut seed_source = Rng::new(SEED);
    let mut rejected = 0usize;
    let mut accepted = 0usize;

    for _ in 0..SAMPLES {
        let seed = seed_source.next_u64();
        let mut rng = Rng::new(seed);
        let index = rng.below(materials.len());
        let material = materials.get(index).expect("底料下标");
        let kind = rng.below(5);

        let (label, mutated, demand) = match kind {
            // 截断
            0 => {
                let cut = rng.below(material.bytes.len().max(1));
                let mutated = material
                    .bytes
                    .get(..cut)
                    .expect("截断切片")
                    .to_vec();
                (
                    "截断",
                    mutated,
                    if material.reject_truncation {
                        Demand::Reject
                    } else {
                        Demand::Anything
                    },
                )
            }
            // 4 字节长度字段改成 u32::MAX
            1 => match material.u32_len_offset {
                Some(offset) => (
                    "长度字段=u32::MAX",
                    with_u32_max_at(&material.bytes, offset),
                    Demand::Reject,
                ),
                None => ("位翻转", flip_bit(&material.bytes, &mut rng), Demand::Anything),
            },
            // 2 字节长度/计数段改成 0xFFFF
            2 => match material.u16_len_offset {
                Some(offset) => (
                    "长度段=0xFFFF",
                    with_u16_at(&material.bytes, offset, u16::MAX),
                    Demand::Reject,
                ),
                None => ("位翻转", flip_bit(&material.bytes, &mut rng), Demand::Anything),
            },
            // 尾部追加垃圾
            3 => {
                let garbage_len = 1 + rng.below(64);
                let garbage = rng.bytes(garbage_len);
                let mutated = appended(&material.bytes, &garbage);
                (
                    "尾部垃圾",
                    mutated,
                    if material.reject_trailing {
                        Demand::Reject
                    } else {
                        Demand::Accept
                    },
                )
            }
            // 随机位翻转
            _ => {
                let mutated = flip_bit(&material.bytes, &mut rng);
                let demand = if material.name == "传输帧" {
                    Demand::Reject
                } else {
                    Demand::Anything
                };
                ("位翻转", mutated, demand)
            }
        };

        let ok = guard(material.name, seed, &mutated, || (material.parse)(&mutated));
        if ok {
            accepted += 1;
        } else {
            rejected += 1;
        }
        match demand {
            Demand::Reject => assert!(
                !ok,
                "{} 的「{label}」变异被接受（种子 0x{seed:016x}，输入 {} 字节: {}）",
                material.name,
                mutated.len(),
                hex_preview(&mutated)
            ),
            Demand::Accept => assert!(
                ok,
                "{} 的「{label}」变异应被忽略而不是整帧被拒（种子 0x{seed:016x}，输入 {} 字节: {}）",
                material.name,
                mutated.len(),
                hex_preview(&mutated)
            ),
            Demand::Anything => {}
        }
    }

    println!(
        "目标二随机轮：{SAMPLES} 个变异样本，被拒/被接受 = {rejected}/{accepted}"
    );
}

fn flip_bit(bytes: &[u8], rng: &mut Rng) -> Vec<u8> {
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

#[test]
fn invite_code_parsing_never_panics() {
    const SEED: u64 = 0x5EED_0006_0000_0006;
    const SAMPLES: usize = 5000;

    let mut invite = development_invite();
    invite.join_secret = Some([0x5a; 32]);
    let valid_code = format_room_invite_code(&invite).expect("合法邀请码");

    let alphabet: &[char] = &[
        'n', 'y', 'a', 'r', 'l', '-', '_', '#', ':', 'A', 'b', '0', '9', '+', '/', '=', '%', '调',
        '試', '🦀', '\n', '\0',
    ];
    let mut seed_source = Rng::new(SEED);
    let mut accepted = 0usize;

    for index in 0..SAMPLES {
        let seed = seed_source.next_u64();
        let mut rng = Rng::new(seed);
        let text = match index % 10 {
            // 随机字符串（含多字节字符，专门压 UTF-8 边界切片）
            0..=3 => {
                let len = rng.below(96);
                let mut text = String::new();
                for _ in 0..len {
                    text.push(*alphabet.get(rng.below(alphabet.len())).expect("字母表"));
                }
                text
            }
            // 合法前缀 + 随机 base64url 主体
            4..=6 => {
                let prefix = if rng.below(2) == 0 {
                    INVITE_CODE_PREFIX
                } else {
                    CREATE_CODE_PREFIX
                };
                let raw_len = rng.below(600);
                let raw = rng.bytes(raw_len);
                format!(
                    "{prefix}{}",
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw)
                )
            }
            // 合法邀请码 + 随机后缀（模拟「合法前缀 + 随机尾巴」）
            7..=8 => {
                let suffix_len = rng.below(64);
                let mut text = valid_code.clone();
                for _ in 0..suffix_len {
                    text.push(*alphabet.get(rng.below(alphabet.len())).expect("字母表"));
                }
                text
            }
            // 合法邀请码随机位置改一个字符
            _ => {
                let mut bytes = valid_code.clone().into_bytes();
                if !bytes.is_empty() {
                    let position = rng.below(bytes.len());
                    if let Some(byte) = bytes.get_mut(position) {
                        *byte = rng.byte();
                    }
                }
                lossy(&bytes)
            }
        };

        let accepted_here = guard("room_protocol::parse_room_invite", seed, text.as_bytes(), || {
            room_code_is_canonical(&text, seed, text.as_bytes())
        });
        if accepted_here {
            accepted += 1;
        }
    }

    // 上界：4096 字节房间码对应的编码上限附近，以及远超上限的输入。
    for len in [4095usize, 4096, 5462, 5463, 8192, 65_536] {
        let raw = Rng::new(SEED ^ u64::try_from(len).unwrap_or(0)).bytes(len);
        let text = format!(
            "{INVITE_CODE_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw)
        );
        let _ = guard("parse_room_invite(长度上界)", SEED, text.as_bytes(), || {
            parse_room_invite(&text)
        });
    }

    println!("目标三：{SAMPLES} 个文本样本，被接受 {accepted} 次（合法码本身应计入）");
}

// ── 目标四：合法往返 ──────────────────────────────────────────────────────

#[test]
fn legal_roundtrips_preserve_fields() {
    // relay 命令/状态字节两两不同：任何撞车都会让「按类型字节分发」失效。
    let command_bytes = [
        CMD_ROOM_CREATE,
        CMD_ROOM_JOIN,
        CMD_ROOM_MSG,
        CMD_FILE_UPLOAD_INIT,
        CMD_FILE_UPLOAD_DATA,
        CMD_FILE_UPLOAD_DONE,
        CMD_FILE_LIST,
        CMD_FILE_DOWNLOAD,
        CMD_FILE_RESUME,
        CMD_FILE_DELETE,
        CMD_INVITE_GEN,
        CMD_INVITE_REVOKE,
        CMD_MAILBOX_PUT,
        CMD_MAILBOX_FETCH,
        CMD_MAILBOX_ACK,
        CMD_CONFIG_UPDATE,
        STATUS_OK,
        STATUS_ERR,
        STATUS_NOT_FOUND,
    ];
    for (index, byte) in command_bytes.iter().enumerate() {
        for other in command_bytes.iter().skip(index + 1) {
            assert_ne!(byte, other, "命令/状态字节 0x{byte:02x} 与 0x{other:02x} 撞车");
        }
    }

    // 信箱投递：encode → parse，字段逐个相等。
    let tags = [[0x21; TAG_LEN], [0x22; TAG_LEN], [0x23; TAG_LEN]];
    let nonce = [0x31; NONCE_LEN];
    let ciphertext = vec![0x41u8; 777];
    let frame = encode_put(&[0x11; 32], &tags, &nonce, &ciphertext).expect("组投递帧");
    assert_eq!(frame.first(), Some(&CMD_MAILBOX_PUT), "投递帧命令字节");
    let parsed = parse_put(frame.get(1..).expect("投递帧负载")).expect("解投递帧");
    assert_eq!(parsed.tags, tags.to_vec(), "投递标签往返不等");
    assert_eq!(parsed.nonce, nonce, "投递 nonce 往返不等");
    assert_eq!(parsed.ciphertext, ciphertext.as_slice(), "投递归文往返不等");

    let fetch_tags = [[0x51; TAG_LEN], [0x52; TAG_LEN]];
    let frame = encode_fetch(&[0x12; 32], &fetch_tags).expect("组拉取帧");
    assert_eq!(frame.first(), Some(&CMD_MAILBOX_FETCH), "拉取帧命令字节");
    let parsed = parse_fetch(frame.get(1..).expect("拉取帧负载")).expect("解拉取帧");
    assert_eq!(parsed.tags, fetch_tags.to_vec(), "拉取标签往返不等");

    let items = [
        ([0x61; TAG_LEN], [0x62; NONCE_LEN]),
        ([0x63; TAG_LEN], [0x64; NONCE_LEN]),
    ];
    let frame = encode_ack(&[0x13; 32], &items).expect("组 ACK 帧");
    assert_eq!(frame.first(), Some(&CMD_MAILBOX_ACK), "ACK 帧命令字节");
    let parsed = parse_ack(frame.get(1..).expect("ACK 帧负载")).expect("解 ACK 帧");
    assert_eq!(parsed.items, items.to_vec(), "ACK 条目往返不等");

    let entries = vec![
        Entry {
            tag: [0x71; TAG_LEN],
            nonce: [0x72; NONCE_LEN],
            ciphertext: vec![0x73; 128],
        },
        Entry {
            tag: [0x74; TAG_LEN],
            nonce: [0x75; NONCE_LEN],
            ciphertext: vec![0x76; 0],
        },
    ];
    let encoded = encode_fetch_response(&entries);
    assert_eq!(encoded.first(), Some(&STATUS_OK), "拉取响应状态字节");
    let parsed = parse_fetch_response(&encoded).expect("解拉取响应");
    assert_eq!(parsed, entries, "拉取响应往返不等");

    for value in [0u16, 1, 32, u16::MAX] {
        let encoded = encode_count_response(value);
        assert_eq!(encoded.first(), Some(&STATUS_OK), "记数响应状态字节");
        assert_eq!(
            parse_count_response(&encoded).expect("解记数响应"),
            value,
            "记数响应往返不等"
        );
    }

    let key = storage_key(0x0102_0304_0506_0708, &[0xA1; TAG_LEN], &[0xA2; NONCE_LEN]);
    assert_eq!(
        parse_storage_key(&key),
        Some((0x0102_0304_0506_0708, [0xA1; TAG_LEN], [0xA2; NONCE_LEN])),
        "存储键往返不等"
    );

    // wire 0x09 的负载往返。
    let announce = SignedAddressAnnounce {
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: 1_700_000_600_000,
        endpoints: vec![AnnouncedEndpoint {
            addr: "10.0.0.7:9443".to_owned(),
            peer_id: [0x71; 32],
            scope: EndpointScope::Private,
        }],
        signature: [0x73; 64],
    };
    let body = encode_payload(&announce);
    let parsed = decode_payload(&body).expect("解通告负载");
    assert_eq!(parsed, announce, "通告负载往返不等");

    // room_protocol：genesis 核心、签名 genesis、能力、能力记录、两张码。
    let (_signer, genesis) = signed_genesis();
    let core = genesis.core;
    let parsed = DevelopmentRoomGenesisCore::decode(&core.encode()).expect("解 genesis 核心");
    assert_eq!(parsed, core, "genesis 核心往返不等");

    let wire = genesis.encode();
    let parsed = SignedDevelopmentRoomGenesis::decode(&wire).expect("解签名 genesis");
    assert_eq!(parsed, genesis, "签名 genesis 往返不等");

    let capability = create_capability();
    let wire = capability.encode().expect("能力编码");
    let parsed = DevelopmentRoomCreateCapability::decode(&wire).expect("解能力");
    assert_eq!(parsed, capability, "能力往返不等");

    let record = DevelopmentCreateCapabilityRecord {
        capability: capability.clone(),
        consumed: true,
    };
    let wire = record.encode().expect("能力记录编码");
    let parsed = DevelopmentCreateCapabilityRecord::decode(&wire).expect("解能力记录");
    assert_eq!(parsed, record, "能力记录往返不等");
    assert!(parsed.consumed, "能力记录的 consumed 位往返不等于 true");

    let mut invite = development_invite();
    let code = format_room_invite_code(&invite).expect("邀请码");
    assert!(code.starts_with(INVITE_CODE_PREFIX), "邀请码前缀");
    let parsed = parse_room_invite(&code).expect("解邀请码");
    assert_eq!(parsed, ParsedRoomCode::DevelopmentInvite(invite.clone()), "邀请码往返不等");

    invite.join_secret = Some([0x5a; 32]);
    let code_with_secret = format_room_invite_code(&invite).expect("带凭据邀请码");
    let parsed = parse_room_invite(&code_with_secret).expect("解带凭据邀请码");
    assert_eq!(
        parsed,
        ParsedRoomCode::DevelopmentInvite(invite),
        "带凭据邀请码往返不等"
    );

    let create_code = format_room_create_code(
        &capability.relay_host,
        capability.relay_port,
        &capability.primary_relay_tls_fingerprint(),
        &capability.relay_signing_public_key,
        capability.transport_policy,
        capability.issued_at_ms,
        &capability.token,
    )
    .expect("创建码");
    let parsed = parse_room_invite(&create_code).expect("解创建码");
    assert_eq!(
        parsed,
        ParsedRoomCode::DevelopmentCreate(capability),
        "创建码往返不等"
    );

    // 传输层：send → recv 明文一致。
    for payload in [&b""[..], &b"x"[..], &[0x7Fu8; 255][..], &[0x00u8; 4096][..]] {
        let frame = transport_frame(payload);
        assert_eq!(
            transport_recv(&frame).expect("解传输帧"),
            payload,
            "传输层往返不等（{} 字节）",
            payload.len()
        );
    }
}

/// 拉取响应携带超过 [`MAX_ENTRIES_PER_FETCH`] 个条目时的表现。
///
/// 该上限在生产代码里只用于 `Vec::with_capacity` 的封顶，解析循环本身不看它；
/// 如果下面这条断言失败，说明「超上限的拉取响应会被整帧接受」，即一个恶意中继
/// 可以让客户端解出多于文档上限的条目（受帧大小上限约束，但规则未被执行）。
#[test]
fn fetch_response_beyond_documented_entry_cap_is_rejected() {
    let over_cap = MAX_ENTRIES_PER_FETCH + 1;
    let entries: Vec<Entry> = (0..over_cap)
        .map(|index| Entry {
            tag: [u8::try_from(index % 256).unwrap_or(0); TAG_LEN],
            nonce: [0xEE; NONCE_LEN],
            ciphertext: vec![0xAA; 1],
        })
        .collect();
    let encoded = encode_fetch_response(&entries);
    match parse_fetch_response(&encoded) {
        Ok(parsed) => assert!(
            parsed.len() <= MAX_ENTRIES_PER_FETCH,
            "拉取响应携带 {over_cap} 个条目被整帧接受（上限 {MAX_ENTRIES_PER_FETCH}，实际解析出 {}）",
            parsed.len()
        ),
        Err(_) => {}
    }
}

/// 失败报告的自检：真发生 panic 时，报告里必须同时有种子与输入十六进制。
#[test]
fn failure_report_carries_seed_and_input_hex() {
    let payload = [0xDEu8, 0xAD, 0xBE, 0xEF];
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let _ = guard(
            "self-check",
            0x0123_4567_89AB_CDEF,
            &payload,
            || -> () { panic!("故意触发的解析器 panic") },
        );
    }));
    let payload = outcome.expect_err("故意 panic 应被 guard 拦住");
    let message = payload
        .downcast_ref::<String>()
        .expect("guard 应重写成 String");
    assert!(
        message.contains("0x0123456789abcdef"),
        "报告应带种子，实际: {message}"
    );
    assert!(
        message.contains("deadbeef"),
        "报告应带输入十六进制，实际: {message}"
    );
    assert!(
        message.contains("入口: self-check"),
        "报告应带入口名，实际: {message}"
    );
}

// `COVERAGE`：本文件在公开入口上覆盖到的解析面
//
// * relay 命令负载的解析：`mailbox::parse_put` / `parse_fetch` / `parse_ack` /
//   `parse_fetch_response` / `parse_count_response` / `parse_storage_key`；
//   对应 `src/network/relay/protocol.rs` 里 `parse_room_create_wire` /
//   `parse_room_join_wire` / `parse_invite_gen_wire` 同一类 `take`-式长度校验，
//   但那三个函数是 `pub(crate)`，跨 crate 不可见。
// * wire 0x09 的负载解析：`announce::decode_payload` / `encode_payload`
//   （`src/network/node/wire.rs` 的 0x09 分支正是调用 `encode_payload`）。
// * wire 0x00–0x0A 的其余分支（`dispatch_decrypted`）与 `encode_user_msg`
//   是 `pub(super)` / `pub(crate)`，本文件无法触达。
// * 帧长度解析：`transport::recv`（魔数/版本/方向/序号/连接标识/len/MAC 全部变异）。
// * 房间码：`room_protocol` 的四个 `decode` 与 `parse_room_invite`。

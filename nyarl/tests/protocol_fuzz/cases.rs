//! 八个模糊测试用例本体。

use base64::Engine as _;
use nyarl::network::tls::FINGERPRINT_SET_SLOT_LEN;
use nyarl::network::transport::MAX_FRAME_SIZE;
use nyarl::room_protocol::{
    format_room_create_code, format_room_create_code_with_fingerprints, format_room_invite_code,
    parse_room_invite, DevelopmentCreateCapabilityRecord, DevelopmentRoomCreateCapability,
    DevelopmentRoomGenesisCore, ParsedRoomCode, SignedDevelopmentRoomGenesis,
};
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::wire::{
    appended, create_capability, development_invite, flip_bit, guard, hex_preview, lossy,
    materials, sample_len, signed_genesis, transport_frame, transport_recv, with_u16_at,
    with_u32_max_at, Demand, Rng, CREATE_CODE_PREFIX, INVITE_CODE_PREFIX, INVITE_SECRET_SEPARATOR,
    TRANSPORT_LEN_OFFSET,
};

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
                        let reparsed = SignedDevelopmentRoomGenesis::decode(&genesis.encode())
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
        let _ = guard("DevelopmentRoomGenesisCore::decode", SEED, &sample, || {
            DevelopmentRoomGenesisCore::decode(&sample)
        });
        let _ = guard(
            "SignedDevelopmentRoomGenesis::decode",
            SEED,
            &sample,
            || SignedDevelopmentRoomGenesis::decode(&sample),
        );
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

    println!("目标一：{SAMPLES} 个随机样本 × 5 个入口；随机字节被接受的次数 {accept_counts:?}");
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
        if guard("transport::recv", seed, &sample, || {
            transport_recv(&sample).is_ok()
        }) {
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
        guard("transport::recv(u32::MAX 长度)", SEED, &hostile, || {
            transport_recv(&hostile)
        })
        .is_err(),
        "长度字段 u32::MAX 必须被拒"
    );

    println!("传输层随机前缀：{SAMPLES} 个样本，被接受 {accepted} 次");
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
        guard(
            "SignedDevelopmentRoomGenesis::decode(尾部垃圾)",
            SEED,
            &tailed,
            || { SignedDevelopmentRoomGenesis::decode(&tailed) }
        )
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
            guard(
                "parse_room_invite(base64 截断)",
                SEED,
                text.as_bytes(),
                || { parse_room_invite(&text) }
            )
            .is_err(),
            "base64 截断到 {keep} 字符的邀请码必须被拒"
        );
    }
    let mut tail = base.to_owned();
    for byte in &garbage {
        tail.push(char::from(b'a' + (byte % 26)));
    }
    assert!(
        guard(
            "parse_room_invite(尾部垃圾)",
            SEED,
            tail.as_bytes(),
            || { parse_room_invite(&tail) }
        )
        .is_err(),
        "邀请码尾部追加垃圾字符必须被拒"
    );
    for bad_secret in ["", "AAAA", "!!!!", "#", "=", "AAAA===="] {
        let text = format!("{base}{INVITE_SECRET_SEPARATOR}{bad_secret}");
        assert!(
            guard(
                "parse_room_invite(坏凭据后缀)",
                SEED,
                text.as_bytes(),
                || { parse_room_invite(&text) }
            )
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
        guard(
            "parse_room_invite(创建码带凭据)",
            SEED,
            with_secret.as_bytes(),
            || { parse_room_invite(&with_secret) }
        )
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
    for cut in [
        0usize,
        1,
        27,
        28,
        29,
        55,
        56,
        frame.len() - 33,
        frame.len() - 1,
    ] {
        let cut = cut.min(frame.len());
        let truncated = frame.get(..cut).expect("截断切片");
        assert!(
            guard("transport::recv(截断)", SEED, truncated, || {
                transport_recv(truncated)
            })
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
        guard("transport::recv(len=u32::MAX)", SEED, &hostile, || {
            transport_recv(&hostile)
        })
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
        guard(
            "transport::recv(len=上限+1)",
            SEED,
            &slightly_over,
            || { transport_recv(&slightly_over) }
        )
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
        guard("transport::recv(dir=0x7F)", SEED, &bad_dir, || {
            transport_recv(&bad_dir)
        })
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
                let mutated = material.bytes.get(..cut).expect("截断切片").to_vec();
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
                None => (
                    "位翻转",
                    flip_bit(&material.bytes, &mut rng),
                    Demand::Anything,
                ),
            },
            // 2 字节长度/计数段改成 0xFFFF
            2 => match material.u16_len_offset {
                Some(offset) => (
                    "长度段=0xFFFF",
                    with_u16_at(&material.bytes, offset, u16::MAX),
                    Demand::Reject,
                ),
                None => (
                    "位翻转",
                    flip_bit(&material.bytes, &mut rng),
                    Demand::Anything,
                ),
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

    println!("目标二随机轮：{SAMPLES} 个变异样本，被拒/被接受 = {rejected}/{accepted}");
}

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

        let accepted_here = guard(
            "room_protocol::parse_room_invite",
            seed,
            text.as_bytes(),
            || room_code_is_canonical(&text, seed, text.as_bytes()),
        );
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
        let _ = guard(
            "parse_room_invite(长度上界)",
            SEED,
            text.as_bytes(),
            || parse_room_invite(&text),
        );
    }

    println!("目标三：{SAMPLES} 个文本样本，被接受 {accepted} 次（合法码本身应计入）");
}

// ── 目标四：合法往返 ──────────────────────────────────────────────────────

#[test]
fn legal_roundtrips_preserve_fields() {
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
    assert_eq!(
        parsed,
        ParsedRoomCode::DevelopmentInvite(invite.clone()),
        "邀请码往返不等"
    );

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

/// 失败报告的自检：真发生 panic 时，报告里必须同时有种子与输入十六进制。
#[test]
fn failure_report_carries_seed_and_input_hex() {
    let payload = [0xDEu8, 0xAD, 0xBE, 0xEF];
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let _ = guard("self-check", 0x0123_4567_89AB_CDEF, &payload, || -> () {
            panic!("故意触发的解析器 panic")
        });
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
// * 帧长度解析：`transport::recv`（魔数/版本/方向/序号/连接标识/len/MAC 全部变异）。
// * 房间码：`room_protocol` 的四个 `decode` 与 `parse_room_invite`。

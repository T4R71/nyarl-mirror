//! 群容量上限（8 → 32）的实测与边界：设计 `scratch/next/incremental-persist.md` 第 10 步。
//!
//! 全部在内存里跑：真 MLS 群、真轮换包、真房间密钥，不连任何端口，也不启真中继
//! （中继侧那一半在 `durable/server/tests/capacity.rs`）。
//!
//! 打印出来的数字是这台机器上 `cargo test --lib -- --nocapture capacity` 的实测值；
//! 每一条断言都写清它守的是哪个上限。

use super::cipher;
use super::*;
use crate::network::board::{LIVE_SLOTS, MAX_MEMBERS};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// 一张一次性的现场：房主 + (n - 1) 位成员，全部装好第 1 代。
struct Scene {
    owner: cipher::Keys,
    authority: cipher::Public,
    id: Id,
    /// 每位成员的设备密钥（按 ed 身份索引）：发消息要用它签名
    keys: BTreeMap<Id, cipher::Keys>,
    members: BTreeMap<Id, cipher::Member>,
    states: BTreeMap<Id, cipher::Epoch>,
    packets: Vec<(Id, String)>,
    rotate_time: Duration,
    install_time: Duration,
}

fn pin() -> String {
    "41".repeat(32)
}

/// 建一个 `n` 人房：一次轮换出 `n` 份包，逐人装回自己那一份。
///
/// `install` 为假时只建场不装（边界测试只需要名册与包）。
fn scene(n: usize, install: bool) -> Scene {
    let owner = cipher::Keys::new();
    let authority = owner.public();
    let id = authority.room().unwrap();
    let mut holders = vec![(authority.clone(), owner.clone())];
    for _ in 1..n {
        let keys = cipher::Keys::new();
        holders.push((keys.public(), keys));
    }
    let mut authors = vec![];
    let mut keys = BTreeMap::new();
    for (author, holder) in holders {
        authors.push(author.clone());
        keys.insert(author.ed.clone(), holder);
    }
    let mut members = BTreeMap::new();
    let mut chains = BTreeMap::new();
    for author in &authors {
        let chain = nonce();
        chains.insert(author.ed.clone(), chain);
        members.insert(
            author.ed.clone(),
            cipher::Member {
                author: author.clone(),
                chain,
            },
        );
    }
    let started = Instant::now();
    let packets = cipher::rotate(&owner, 1, &mut members, None).unwrap();
    let rotate_time = started.elapsed();
    let mut states = BTreeMap::new();
    let mut install_time = Duration::ZERO;
    if install {
        let started = Instant::now();
        for (who, packet) in &packets {
            let (state, _, _) = cipher::install(&id, who, 1, packet, chains[who], None).unwrap();
            states.insert(who.clone(), state);
        }
        install_time = started.elapsed();
    }
    Scene {
        owner,
        authority,
        id,
        keys,
        members,
        states,
        packets,
        rotate_time,
        install_time,
    }
}

/// 把一个 32 人房的一次轮换摊开打印：包数、包体、单帧请求、单条 Reply、本机快照、耗时。
fn measure(scene: &Scene, label: &str) {
    let bytes: Vec<usize> = scene.packets.iter().map(|(_, p)| p.len()).collect();
    let total: usize = bytes.iter().sum();
    // 中继收到的那一帧：`Request` 的 JSON（外加 4 字节长度前缀）。签名就按客户端那样现签。
    let cmd = Command::Rotate {
        previous: 0,
        token: hex::encode(nonce()),
        add: None,
        remove: None,
        packets: scene.packets.clone(),
    };
    let sig = scene
        .owner
        .ed_sign(&proof(&[0u8; 32], &scene.id, &cmd).unwrap());
    let request = json(&Request {
        room: scene.id.clone(),
        who: scene.authority.ed.clone(),
        cmd,
        sig,
    })
    .unwrap();
    // 中继回的每一条：最重的是 `Reply::Entry`（一名成员的那一份包）。
    let reply = json(&Reply::Entry {
        key: hex::encode(nonce()),
        epoch: 1,
        control: true,
        blob: scene.packets[0].1.clone(),
    })
    .unwrap();
    // 客户端本机快照：`epoch-<seq>.bin` 就是这份原始字节（不是 base64）。
    let (_, snapshot) = scene.states[&scene.authority.ed].split().unwrap();
    println!(
        "{label}: {} 人，{} 包，包体 {}–{} B（合计 {} B）\n\
         \t单帧请求 {} B / MAX_WIRE {} B（余量 {} B）\n\
         \t单条 Reply {} B（余量 {} B）\n\
         \t本机快照 {} B / MAX_STATE {} B\n\
         \t轮换 {:?}（{:.1} ms/人），装包 {:?}（{:.1} ms/人）",
        scene.packets.len(),
        scene.packets.len(),
        bytes.iter().min().copied().unwrap_or(0),
        bytes.iter().max().copied().unwrap_or(0),
        total,
        request.len() + 4,
        MAX_WIRE,
        MAX_WIRE - request.len() - 4,
        reply.len(),
        MAX_WIRE - reply.len(),
        snapshot.len(),
        super::local::MAX_STATE,
        scene.rotate_time,
        scene.rotate_time.as_secs_f64() * 1000.0 / scene.packets.len() as f64,
        scene.install_time,
        scene.install_time.as_secs_f64() * 1000.0 / scene.packets.len() as f64,
    );
}

#[test]
fn capacity_constants_match_the_product_decision() {
    // 产品口径 8–32 人（`scratch/next/product-decisions.md`）。改这个数就要重跑本文件的实测，
    // 并重新核对等待位图（u32）与单帧上限的余量。
    assert_eq!(MAX_MEMBERS, 32);
    // 旧版临时群单独一条上限：它的 cell 装不下 30 份 ML-KEM 封装，见 `board.rs` 的注释。
    assert_eq!(LIVE_SLOTS, 8);
    assert!(MAX_MEMBERS <= u32::BITS as usize, "等待位图是 u32");
}

#[test]
fn a_thirty_two_member_room_rotates_and_every_member_can_read() {
    let mut scene = scene(MAX_MEMBERS, true);
    assert_eq!(scene.packets.len(), MAX_MEMBERS, "一人一份轮换包");
    assert_eq!(scene.states.len(), MAX_MEMBERS, "每人都装上了本代");
    measure(&scene, "32 人轮换");
    // 单帧（中继读请求、回 Reply）都要留在 MAX_WIRE 之内，且至少留一半余量：
    // 帧里还有 4 字节长度前缀与房间号等字段，不能按「刚好装下」设计。
    let cmd = Command::Rotate {
        previous: 0,
        token: hex::encode(nonce()),
        add: None,
        remove: None,
        packets: scene.packets.clone(),
    };
    let sig = scene
        .owner
        .ed_sign(&proof(&[0u8; 32], &scene.id, &cmd).unwrap());
    let frame = json(&Request {
        room: scene.id.clone(),
        who: scene.authority.ed.clone(),
        cmd,
        sig,
    })
    .unwrap()
    .len()
        + 4;
    assert!(
        frame * 2 < MAX_WIRE,
        "32 人轮换请求 {frame} B 应至少留一半余量（MAX_WIRE {MAX_WIRE}）"
    );
    let snapshot = scene.states[&scene.authority.ed].split().unwrap().1;
    assert!(
        snapshot.len() * 4 < super::local::MAX_STATE as usize,
        "32 人本机快照 {} B 要有 4 倍余量（MAX_STATE {}）",
        snapshot.len(),
        super::local::MAX_STATE
    );
    // 收发：房主发一条，31 位成员各解一次；再让一位成员发，房主解一次。
    let blob = scene
        .states
        .get_mut(&scene.authority.ed)
        .unwrap()
        .post(&scene.owner, &scene.id, "", "满员也能收发".as_bytes())
        .unwrap();
    let authority = scene.authority.clone();
    for (who, state) in scene
        .states
        .iter_mut()
        .filter(|(who, _)| who.as_str() != authority.ed)
    {
        let payload = state.read(&scene.id, &authority, &blob).unwrap();
        assert_eq!(
            std::str::from_utf8(&payload.data).unwrap(),
            "满员也能收发",
            "{who} 没读出房主那条"
        );
    }
    // 反方向：一位普通成员发，房主解（成员签名 + 本代 MLS 身份都要对）。
    let member = scene
        .members
        .keys()
        .find(|who| who.as_str() != authority.ed)
        .cloned()
        .unwrap();
    let reply = scene
        .states
        .get_mut(&member)
        .unwrap()
        .post(&scene.keys[&member], &scene.id, "", b"member to owner")
        .unwrap();
    let payload = scene
        .states
        .get_mut(&authority.ed)
        .unwrap()
        .read(&scene.id, &authority, &reply)
        .unwrap();
    assert_eq!(&*payload.data, b"member to owner");
}

#[test]
fn the_thirty_second_seat_is_the_last_one_and_the_thirty_third_is_refused() {
    // 31 人：还有最后一个座位。第 32 位走真正的入群路径（真 KEM 请求 + boot 包）。
    let mut scene = scene(MAX_MEMBERS - 1, false);
    assert_eq!(scene.members.len(), MAX_MEMBERS - 1);
    let join_keys = cipher::JoinKeys::new().unwrap();
    let joiner_keys = cipher::Keys::new();
    let invite = Invitation::issue(scene.id.clone(), "localhost:9000".into(), pin(), [9u8; 32]);
    let request = join_keys.request(&joiner_keys, &invite).unwrap();
    let joiner = cipher::open_request(&request, &invite, &joiner_keys.public().ed).unwrap();
    assert_eq!(joiner.author.ed, joiner_keys.public().ed);
    scene.members.insert(
        joiner.author.ed.clone(),
        cipher::Member {
            author: joiner.author.clone(),
            chain: [0u8; 32],
        },
    );
    let packets = cipher::rotate(&scene.owner, 2, &mut scene.members, Some(&joiner)).unwrap();
    assert_eq!(packets.len(), MAX_MEMBERS, "第 32 位入群后一人一份包");
    let (_, packet) = packets
        .iter()
        .find(|(who, _)| *who == joiner.author.ed)
        .expect("第 32 位要有一份包");
    let (state, _, chain) = cipher::install(
        &scene.id,
        &joiner.author.ed,
        2,
        packet,
        [0u8; 32],
        Some(&join_keys),
    )
    .unwrap();
    assert!(state.has_room_key(), "新入群的那一代要带房间密钥");
    assert_ne!(chain, [0u8; 32], "boot 包会把链密钥换成混合密钥");
    // 第 33 个人：名册已经满了，再轮换必须被拒，且文案与中继同一句。
    let extra = cipher::Keys::new().public();
    scene.members.insert(
        extra.ed.clone(),
        cipher::Member {
            author: extra,
            chain: [7u8; 32],
        },
    );
    let refused = cipher::rotate(&scene.owner, 3, &mut scene.members, None).unwrap_err();
    assert_eq!(
        refused.to_string(),
        format!("群已满（{MAX_MEMBERS} 台设备）"),
        "第 33 人被拒的文案要与中继一致"
    );
}

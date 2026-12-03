use super::super::super::{cipher, dec};
use super::super::{
    abort_parse, hello_ok_parse, id32, paired_parse, pong, reject_parse, seal_chunk, Frame, REJECT,
    ROLE_PULLER,
};
use super::*;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::DuplexStream;

const ROOM: [u8; 32] = [7u8; 32];
const CID: [u8; 32] = [9u8; 32];
/// duplex 的管道容量：够一帧，配合「一次一帧」。
const BUF: usize = 256 * 1024;

/// 中继侧名册：房间 state 按 server.rs 的字段直接落盘，再由 Hub::open 读进内存。
fn hub(members: &[[u8; 32]]) -> (TempDir, Arc<Hub>) {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join(id_hex(&ROOM));
    std::fs::create_dir_all(&home).unwrap();
    let list: Vec<String> = members.iter().map(id_hex).collect();
    let state = format!(
        r#"{{"owner":"{}","epoch":1,"last":"","members":["{}"],"departed":[],"tickets":{{}},"queue":[],"seen":{{}}}}"#,
        list.first().cloned().unwrap_or_default(),
        list.join(r#"",""#)
    );
    std::fs::write(home.join("state"), state).unwrap();
    let hub = Hub::open(dir.path().to_path_buf()).unwrap();
    (dir, hub)
}

/// 一个假对端：自己的密钥、准备报的 role / cid / peer。
struct Peer {
    keys: cipher::Keys,
    role: u8,
    cid: [u8; 32],
    peer: [u8; 32],
}

impl Peer {
    fn new(role: u8) -> Self {
        Self {
            keys: cipher::Keys::new(),
            role,
            cid: CID,
            peer: [0u8; 32],
        }
    }

    fn id(&self) -> [u8; 32] {
        id32(&self.keys.public().ed).unwrap()
    }

    fn hello(&self, challenge: &[u8; 32]) -> Vec<u8> {
        self.hello_to(challenge, self.cid, self.peer)
    }

    /// 同一个身份报另一条传输：`cid` / `peer` 由调用方给。
    fn hello_to(&self, challenge: &[u8; 32], cid: [u8; 32], peer: [u8; 32]) -> Vec<u8> {
        let who = self.id();
        let body = hello_body(challenge, &ROOM, &who, self.role, &cid, &peer);
        let sig: [u8; 64] = dec(&self.keys.ed_sign(&body)).unwrap().try_into().unwrap();
        Hello {
            room: ROOM,
            who,
            role: self.role,
            cid,
            peer,
            sig,
        }
        .encode()
        .unwrap()
    }
}

/// 配好对的两侧：种子报拉取方，拉取方报种子。
fn couple() -> (Peer, Peer) {
    let seed = Peer::new(ROLE_SEED);
    let puller = Peer::new(ROLE_PULLER);
    let (seed_id, puller_id) = (seed.id(), puller.id());
    (
        Peer {
            peer: puller_id,
            ..seed
        },
        Peer {
            peer: seed_id,
            ..puller
        },
    )
}

/// 起一条连接：serve 在后台跑，句柄丢掉即分离。
fn run(io: DuplexStream, hub: &Arc<Hub>, registry: &Arc<Registry>, limits: Limits) {
    let (hub, registry) = (hub.clone(), registry.clone());
    tokio::spawn(async move {
        let _ = serve(io, &hub, &registry, limits).await;
    });
}

/// 读一帧中继发来的帧：这些测试用到的四种（HELLO_OK / PAIRED / REJECT / ABORT）。
async fn recv<R: AsyncRead + Unpin>(io: &mut R) -> Frame {
    let mut head = [0u8; HEADER];
    io.read_exact(&mut head).await.unwrap();
    let transfer = u32::from_be_bytes(head[1..].try_into().unwrap());
    let fix = match head[0] {
        HELLO_OK | ACK => 4,
        PAIRED | REJECT => 1,
        ABORT => 3,
        other => panic!("测试端收到意外帧 0x{other:02x}"),
    };
    let mut payload = vec![0u8; fix];
    io.read_exact(&mut payload).await.unwrap();
    if head[0] == ABORT {
        let len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
        let mut msg = vec![0u8; len];
        io.read_exact(&mut msg).await.unwrap();
        payload.extend_from_slice(&msg);
    }
    Frame::new(head[0], transfer, payload)
}

/// 握手：读 challenge、写 HELLO、返回中继的回帧。HELLO 由 `build` 给，反例用。
async fn hello_with(io: &mut DuplexStream, build: impl FnOnce(&[u8; 32]) -> Vec<u8>) -> Frame {
    let mut challenge = [0u8; 32];
    io.read_exact(&mut challenge).await.unwrap();
    io.write_all(&build(&challenge)).await.unwrap();
    recv(io).await
}

async fn hello_reply(io: &mut DuplexStream, peer: &Peer) -> Frame {
    hello_with(io, |challenge| peer.hello(challenge)).await
}

/// 在给定的 registry / 名册上起一对连接，走完握手与配对，返回两侧的对端流与 transfer。
/// 两侧的 Limits 分开传：超时类用例要把两侧的死线错开，否则对侧先收场会把连接直接关掉。
async fn wire_pair(
    registry: &Arc<Registry>,
    hub: &Arc<Hub>,
    seed: &Peer,
    puller: &Peer,
    seed_limits: Limits,
    puller_limits: Limits,
) -> (DuplexStream, DuplexStream, u32) {
    let (seed_io, mut seed_end) = tokio::io::duplex(BUF);
    run(seed_io, hub, registry, seed_limits);
    let first = hello_ok_parse(&hello_reply(&mut seed_end, seed).await).unwrap();
    let (puller_io, mut puller_end) = tokio::io::duplex(BUF);
    run(puller_io, hub, registry, puller_limits);
    let second = hello_ok_parse(&hello_reply(&mut puller_end, puller).await).unwrap();
    assert_eq!(first, second);
    assert_eq!(
        paired_parse(&recv(&mut seed_end).await).unwrap(),
        ROLE_PULLER
    );
    assert_eq!(
        paired_parse(&recv(&mut puller_end).await).unwrap(),
        ROLE_SEED
    );
    (seed_end, puller_end, first)
}

/// 自己一套 registry + 名册的一条已配对连接。
async fn wired(
    limits: Limits,
) -> (
    DuplexStream,
    DuplexStream,
    Arc<Registry>,
    Arc<Hub>,
    TempDir,
    u32,
) {
    wired_as(limits, limits).await
}

/// 两侧超时不同的 [`wired`]。
async fn wired_as(
    seed_limits: Limits,
    puller_limits: Limits,
) -> (
    DuplexStream,
    DuplexStream,
    Arc<Registry>,
    Arc<Hub>,
    TempDir,
    u32,
) {
    let registry = Arc::new(Registry::new(seed_limits));
    let (seed, puller) = couple();
    let (dir, hub) = hub(&[seed.id(), puller.id()]);
    let (seed_end, puller_end, transfer) =
        wire_pair(&registry, &hub, &seed, &puller, seed_limits, puller_limits).await;
    (seed_end, puller_end, registry, hub, dir, transfer)
}

/// 一帧 DATA：内容与索引都不重要，只要帧形状合法。
fn data_frame(transfer: u32, body: &[u8]) -> Vec<u8> {
    let payload = seal_chunk(&[3u8; 32], CHUNK_1M, 0, 0, body).unwrap();
    Frame::new(DATA, transfer, payload)
        .encode(CHUNK_1M)
        .unwrap()
}
/// N18：同键同角色的重复 HELLO 不让对端吃 BUSY 后干等 PAIR_TTL —— 旧的挂起项让位，新连接
/// 接替等待，transfer 照旧；对端到达时与接替的那一条配对。已经配对的键仍是 BUSY。
#[tokio::test]
async fn same_key_twice_joins_the_wait() {
    let limits = Limits {
        pair: Duration::from_secs(30),
        ..Limits::default()
    };
    let registry = Arc::new(Registry::new(limits));
    let (seed, puller) = couple();
    let (_dir, hub) = hub(&[seed.id(), puller.id()]);
    let (first_io, mut first) = tokio::io::duplex(BUF);
    run(first_io, &hub, &registry, limits);
    let transfer = hello_ok_parse(&hello_reply(&mut first, &seed).await).unwrap();
    // 同一个键、同一个角色再来一次：transfer 照旧，旧的那条让位。
    let (second_io, mut second) = tokio::io::duplex(BUF);
    run(second_io, &hub, &registry, limits);
    let again = hello_reply(&mut second, &seed).await;
    assert_eq!(
        hello_ok_parse(&again).unwrap(),
        transfer,
        "同一个键照旧报同一个 transfer"
    );
    let old = recv(&mut first).await;
    assert_eq!(
        reject_parse(&old).unwrap(),
        REJECT_NO_SEED,
        "旧连接要让位并明确收场"
    );
    assert_eq!(registry.slots(), 1, "接替不新增挂起槽");
    assert_eq!(registry.room_usage(&ROOM).waiting, 1);
    for _ in 0..100 {
        if registry.global().active == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(registry.global().active, 1, "旧连接收场之后只算一条");
    // 对端到达：与接替的那条配对。
    let (third_io, mut third) = tokio::io::duplex(BUF);
    run(third_io, &hub, &registry, limits);
    assert!(hello_ok_parse(&hello_reply(&mut third, &puller).await).is_ok());
    assert_eq!(paired_parse(&recv(&mut third).await).unwrap(), ROLE_SEED);
    assert_eq!(paired_parse(&recv(&mut second).await).unwrap(), ROLE_PULLER);
    // 已配对的键再来一次同角色 HELLO：一条连接只服务一次传输，仍是 BUSY。
    let (fourth_io, mut fourth) = tokio::io::duplex(BUF);
    run(fourth_io, &hub, &registry, limits);
    assert_eq!(
        hello_ok_parse(&hello_reply(&mut fourth, &seed).await).unwrap(),
        transfer
    );
    assert_eq!(reject_parse(&recv(&mut fourth).await).unwrap(), REJECT_BUSY);
}

#[tokio::test]
async fn paired_sides_see_each_other_and_frames_flow_both_ways() {
    let (mut seed, mut puller, _registry, _hub, _dir, transfer) = wired(Limits::default()).await;
    let data = data_frame(transfer, &vec![0x5au8; 4096]);
    seed.write_all(&data).await.unwrap();
    let mut got = vec![0u8; data.len()];
    puller.read_exact(&mut got).await.unwrap();
    assert_eq!(got, data);
    let ack = Frame::new(ACK, transfer, 32u32.to_be_bytes().to_vec())
        .encode(CHUNK_1M)
        .unwrap();
    puller.write_all(&ack).await.unwrap();
    let mut back = vec![0u8; ack.len()];
    seed.read_exact(&mut back).await.unwrap();
    assert_eq!(back, ack);
}

#[tokio::test]
async fn pending_side_times_out_with_no_seed() {
    let limits = Limits {
        pair: Duration::from_millis(80),
        ..Limits::default()
    };
    let registry = Arc::new(Registry::new(limits));
    let (seed, puller) = couple();
    let (_dir, hub) = hub(&[seed.id(), puller.id()]);
    let (io, mut end) = tokio::io::duplex(BUF);
    run(io, &hub, &registry, limits);
    assert!(hello_ok_parse(&hello_reply(&mut end, &seed).await).is_ok());
    let reject = recv(&mut end).await;
    assert_eq!(reject_parse(&reject).unwrap(), REJECT_NO_SEED);
    assert_eq!(registry.slots(), 0);
    assert_eq!(registry.room_usage(&ROOM).active, 0);
}

/// 握手的拒绝：签名不对、不在名册、cid 全零，各回对应的 REJECT 码。
#[tokio::test]
async fn handshake_rejections() {
    let registry = Arc::new(Registry::new(Limits::default()));
    let (seed, puller) = couple();
    // 名册里只有 seed 自己：另一个密钥持有者进不来。
    let (_dir, hub) = hub(&[seed.id()]);
    assert!(!hub.roster_contains(&id_hex(&ROOM), &id_hex(&puller.id())));
    let (io, mut end) = tokio::io::duplex(BUF);
    run(io, &hub, &registry, Limits::default());
    let forged = hello_with(&mut end, |challenge| {
        let mut bytes = seed.hello(challenge);
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        bytes
    });
    assert_eq!(reject_parse(&forged.await).unwrap(), REJECT_PERMISSION);
    let outsider = Peer {
        peer: seed.id(),
        ..Peer::new(ROLE_PULLER)
    };
    let (io, mut end) = tokio::io::duplex(BUF);
    run(io, &hub, &registry, Limits::default());
    assert_eq!(
        reject_parse(&hello_reply(&mut end, &outsider).await).unwrap(),
        REJECT_PERMISSION
    );
    let broken = Peer {
        cid: [0u8; 32],
        ..Peer::new(ROLE_SEED)
    };
    let (io, mut end) = tokio::io::duplex(BUF);
    run(io, &hub, &registry, Limits::default());
    assert_eq!(
        reject_parse(&hello_reply(&mut end, &broken).await).unwrap(),
        REJECT_NO_CID
    );
    assert_eq!(registry.slots(), 0);
}

#[tokio::test]
async fn unknown_kind_is_dropped_with_abort() {
    let (mut seed, _puller, _registry, _hub, _dir, transfer) = wired(Limits::default()).await;
    seed.write_all(&[0x77, 0, 0, 0, 0]).await.unwrap();
    let abort = recv(&mut seed).await;
    assert_eq!(abort_parse(&abort).unwrap().0, ABORT_FRAME);
    assert_eq!(abort.transfer, transfer);
}

#[tokio::test]
async fn oversized_frame_is_rejected() {
    let limits = Limits {
        chunk: 64 * 1024,
        ..Limits::default()
    };
    let (mut seed, _puller, _registry, _hub, _dir, transfer) = wired(limits).await;
    // 只发 21 字节头：声明 chunk + 4 KiB 的密文，中继必须在读正文之前拒绝。
    let mut frame = vec![DATA];
    frame.extend_from_slice(&transfer.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.extend_from_slice(&0u64.to_be_bytes());
    frame.extend_from_slice(&(64u32 * 1024 + 4096).to_be_bytes());
    seed.write_all(&frame).await.unwrap();
    let abort = recv(&mut seed).await;
    assert_eq!(abort_parse(&abort).unwrap().0, ABORT_FRAME);
}

#[tokio::test]
async fn accounting_counts_bytes_and_releases_rooms() {
    let (mut seed, mut puller, registry, _hub, _dir, transfer) = wired(Limits::default()).await;
    let data = data_frame(transfer, &vec![1u8; 1024]);
    let relayed = (data.len() - 21) as u64;
    seed.write_all(&data).await.unwrap();
    let mut got = vec![0u8; data.len()];
    puller.read_exact(&mut got).await.unwrap();
    drop((seed, puller));
    let mut usage = registry.room_usage(&ROOM);
    for _ in 0..100 {
        if usage.active == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        usage = registry.room_usage(&ROOM);
    }
    assert_eq!(usage.active, 0);
    assert_eq!(usage.transfers_24h, 1);
    assert_eq!(usage.bytes_24h, relayed);
    assert_eq!(registry.global().active, 0);
    assert_eq!(registry.global().bytes, relayed);
    assert_eq!(registry.slots(), 0);
}

#[tokio::test]
async fn sweep_drops_expired_pending() {
    let limits = Limits {
        pair: Duration::from_secs(60),
        ..Limits::default()
    };
    let registry = Arc::new(Registry::new(limits));
    let (seed, puller) = couple();
    let (_dir, hub) = hub(&[seed.id(), puller.id()]);
    let (io, mut end) = tokio::io::duplex(BUF);
    run(io, &hub, &registry, limits);
    assert!(hello_ok_parse(&hello_reply(&mut end, &seed).await).is_ok());
    assert_eq!(registry.slots(), 1);
    assert_eq!(registry.room_usage(&ROOM).waiting, 1);
    registry.sweep(now());
    assert_eq!(registry.slots(), 1);
    registry.sweep(now() + PAIR_TTL_SECS + 1);
    assert_eq!(registry.slots(), 0);
    assert_eq!(registry.room_usage(&ROOM).waiting, 0);
}

/// N12：房间收场后记账条目留到 24 h 才清；还在等配对的房间不清。
#[tokio::test]
async fn sweep_drops_idle_room_ledger_but_keeps_waiting_room() {
    let (mut seed, mut puller, registry, _hub, _dir, transfer) = wired(Limits::default()).await;
    let data = data_frame(transfer, &vec![1u8; 1024]);
    seed.write_all(&data).await.unwrap();
    let mut got = vec![0u8; data.len()];
    puller.read_exact(&mut got).await.unwrap();
    drop((seed, puller));
    for _ in 0..100 {
        if registry.slots() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(registry.slots(), 0);
    assert_eq!(
        registry.rooms(),
        1,
        "跑过数据的房间要留账，24 h 窗口内还算配额"
    );
    // 24 h 还没到：条目留着。
    registry.sweep(now() + ROOM_IDLE_SECS - 60);
    assert_eq!(registry.rooms(), 1, "24 h 之内不能清");
    // 过了 24 h：没有 slot、也不再有新记账，整条清掉。
    registry.sweep(now() + ROOM_IDLE_SECS + 60);
    assert_eq!(registry.rooms(), 0, "空房间的记账条目要清掉");
    // 还在等配对的房间：账目是空的，但 slot 还在，sweep 不能动它。
    let (seed_id, puller_id) = ([0xC0u8; 32], [0xC1u8; 32]);
    let key = PairKey {
        room: ROOM,
        cid: [0x21u8; 32],
        seed: seed_id,
        puller: puller_id,
    };
    assert!(matches!(
        registry.place(key, puller_id, ROLE_PULLER),
        Place::Wait { .. }
    ));
    assert_eq!(registry.rooms(), 1);
    registry.sweep(now());
    assert_eq!(registry.slots(), 1, "挂起项还在");
    assert_eq!(registry.rooms(), 1, "还在等配对的房间不能被清");
    // 挂起项自己过期之后（远没到 24 h）：空账目跟着它一起清。
    registry.sweep(now() + PAIR_TTL_SECS + 1);
    assert_eq!(registry.slots(), 0);
    assert_eq!(registry.rooms(), 0, "空账目随挂起项一起清");
}

/// H3：配额只数已配对的传输。五个拉取方先各挂一条等待（键互不相同），四个种子逐条到达后
/// 房间已经跑满 4 条；第五个种子到达仍然必须与自己的 puller 配对（它是已等待键的第二侧，
/// 不再按新传输拒绝），而真正的新传输才回 REJECT_BUSY。
#[tokio::test]
async fn quota_counts_paired_transfers_only() {
    let limits = Limits {
        pair: Duration::from_secs(5),
        ..Limits::default()
    };
    let registry = Arc::new(Registry::new(limits));
    let seeds: Vec<Peer> = (0..5).map(|_| Peer::new(ROLE_SEED)).collect();
    let pullers: Vec<Peer> = seeds
        .iter()
        .enumerate()
        .map(|(i, seed)| Peer {
            cid: [0x40 + i as u8; 32],
            peer: seed.id(),
            ..Peer::new(ROLE_PULLER)
        })
        .collect();
    let mut ids: Vec<[u8; 32]> = seeds.iter().map(|seed| seed.id()).collect();
    ids.extend(pullers.iter().map(|puller| puller.id()));
    let (_dir, hub) = hub(&ids);
    let mut ends = Vec::new();
    for puller in pullers.iter() {
        let (io, mut end) = tokio::io::duplex(BUF);
        run(io, &hub, &registry, limits);
        assert!(hello_ok_parse(&hello_reply(&mut end, puller).await).is_ok());
        ends.push(end);
    }
    let usage = registry.room_usage(&ROOM);
    assert_eq!(
        (usage.active, usage.waiting),
        (0, 5),
        "挂着等的不该占传输额度"
    );
    // 种子逐条到达。两侧的流要一直拿在手上：一侧掉线，中继会把这条传输的另一半也关掉。
    let mut seed_ends = Vec::new();
    for (i, seed) in seeds.iter().enumerate() {
        let (cid, peer) = (pullers[i].cid, pullers[i].id());
        let (io, mut end) = tokio::io::duplex(BUF);
        run(io, &hub, &registry, limits);
        let hello = hello_with(&mut end, |c| seed.hello_to(c, cid, peer)).await;
        assert!(
            hello_ok_parse(&hello).is_ok(),
            "第二侧到达必须配对，不能 REJECT_BUSY"
        );
        assert_eq!(paired_parse(&recv(&mut end).await).unwrap(), ROLE_PULLER);
        assert_eq!(paired_parse(&recv(&mut ends[i]).await).unwrap(), ROLE_SEED);
        seed_ends.push(end);
        let usage = registry.room_usage(&ROOM);
        assert_eq!(usage.active as usize, i + 1, "配对一条就多一条已配对传输");
    }
    let usage = registry.room_usage(&ROOM);
    assert_eq!((usage.active, usage.waiting), (5, 0), "五条都已配对在跑");
    assert_eq!(usage.transfers_24h, 5);
    assert_eq!(seed_ends.len(), 5);
    // 真正的新传输（房间已满）才 Busy。
    let (io, mut end) = tokio::io::duplex(BUF);
    run(io, &hub, &registry, limits);
    let hello = hello_with(&mut end, |c| {
        pullers[0].hello_to(c, [0x60u8; 32], seeds[0].id())
    })
    .await;
    assert_eq!(
        reject_parse(&hello).unwrap(),
        REJECT_BUSY,
        "新传输在房间满时必须 Busy"
    );
}

/// H3：单成员最多挂 MEMBER_WAITING 条等待，第 9 条直接 Busy（防单人刷表）。
#[test]
fn member_waiting_is_capped() {
    let registry = Registry::new(Limits::default());
    let (seed, puller) = ([0xA0u8; 32], [0xA1u8; 32]);
    for n in 1..=u8::try_from(MEMBER_WAITING).unwrap() {
        let key = PairKey {
            room: ROOM,
            cid: [n; 32],
            seed,
            puller,
        };
        assert!(matches!(
            registry.place(key, puller, ROLE_PULLER),
            Place::Wait { .. }
        ));
    }
    let key = PairKey {
        room: ROOM,
        cid: [0xFFu8; 32],
        seed,
        puller,
    };
    let denied = registry.place(key, puller, ROLE_PULLER);
    assert!(matches!(denied, Place::Denied { code: REJECT_BUSY }));
}

/// H4：一端只发 PONG、另一端不产出数据：进展死线一到就 ABORT_IDLE 关连接。
#[tokio::test]
async fn ping_only_peer_is_aborted_idle() {
    // 两侧的死线要错开：只让种子侧那条先到点。对侧先收场等于整条传输结束，本侧会直接
    // 关连接而不写 ABORT（那是正常收场），这条用例就变成看谁先到点。
    let seed_limits = Limits {
        progress: Duration::from_millis(80),
        ..Limits::default()
    };
    let puller_limits = Limits {
        progress: Duration::from_secs(30),
        ..Limits::default()
    };
    let (seed, _puller, _registry, _hub, _dir, transfer) =
        wired_as(seed_limits, puller_limits).await;
    let (mut rd, mut wr) = tokio::io::split(seed);
    let frame = pong(transfer).unwrap();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if wr.write_all(&frame).await.is_err() {
                break;
            }
        }
    });
    let abort = recv(&mut rd).await;
    assert_eq!(
        abort_parse(&abort).unwrap().0,
        ABORT_IDLE,
        "只有 PONG 的连接必须被关"
    );
}

/// M4：读帧被 select 取消之后，已读的半帧字节不能被吃掉：续读要解析出同一帧。
#[tokio::test]
async fn read_frame_survives_cancel() {
    let frame = data_frame(9, &vec![0x11u8; 4096]);
    let (mut far, mut near) = tokio::io::duplex(BUF);
    far.write_all(&frame[..3000]).await.unwrap();
    let (mut buf, mut filled, mut fresh) = (Vec::new(), 0usize, true);
    let limits = Limits::default();
    let cut = tokio::time::timeout(
        Duration::from_millis(60),
        read_frame(&mut near, &mut buf, &mut filled, &mut fresh, limits),
    )
    .await;
    assert!(cut.is_err(), "半帧必须挂住");
    assert_eq!(filled, 3000, "已读字节要留在 filled 上");
    far.write_all(&frame[3000..]).await.unwrap();
    let got = read_frame(&mut near, &mut buf, &mut filled, &mut fresh, limits)
        .await
        .unwrap();
    assert_eq!(got.unwrap(), frame);
}

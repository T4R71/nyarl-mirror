//! 中继侧的 32 人容量边界（设计 `incremental-persist.md` 第 10 步）。
//!
//! 不连端口：请求直接交给 `Hub::change`，走的是和线上同一套校验、落盘与队列代码。
//! 中间代次用占位包把名册填到 31（中继对轮换包只校验「包数与名册一致、单包 ≤ 2 MiB」，
//! 不校 MLS 内容，这是它本来就不该做的事）；最后一次 31 → 32 用真 MLS 轮换包，之后
//! 每位成员从队列里取回自己那一包、装好、读一条真消息。

use super::*;
use crate::network::board::durable::MAX_WIRE;
use crate::network::board::MAX_MEMBERS;
use std::time::Instant;

fn ticket(hub: &Hub, room: &str, owner: &str) -> Id {
    let tag = hex::encode(nonce());
    let reply = hub
        .change(&request(
            room,
            owner,
            Command::Ticket {
                tag: tag.clone(),
                ttl_secs: DEFAULT_TTL,
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok), "签票应当被接受");
    tag
}

fn join(hub: &Hub, room: &str, who: &str, tag: &Id, body: &str) {
    let reply = hub
        .change(&request(
            room,
            who,
            Command::Join {
                tag: tag.clone(),
                request: body.into(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok), "入群申请应当被接受");
}

fn rotate(
    hub: &Hub,
    room: &str,
    owner: &str,
    previous: u64,
    add: Option<(Id, Id)>,
    packets: Vec<(Id, String)>,
) {
    let reply = hub
        .change(&request(
            room,
            owner,
            Command::Rotate {
                previous,
                token: hex::encode(nonce()),
                add,
                remove: None,
                packets,
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok), "轮换应当被接受");
}

/// 把名册填到 `MAX_MEMBERS - 1` 人（含房主）：每次加一台设备，轮换包用占位字符串。
/// 返回当前的房间代次（= 已做的轮换次数）。
fn crowd(
    hub: &Hub,
    room: &str,
    owner: &cipher::Public,
    roster: &mut BTreeMap<Id, cipher::Public>,
) -> u64 {
    let mut epoch = 0u64;
    while roster.len() < MAX_MEMBERS - 1 {
        let keys = cipher::Keys::new();
        let new = keys.public();
        let tag = ticket(hub, room, &owner.ed);
        join(hub, room, &new.ed, &tag, "申请");
        roster.insert(new.ed.clone(), new.clone());
        let packets = roster
            .keys()
            .map(|who| (who.clone(), String::from("x")))
            .collect();
        rotate(hub, room, &owner.ed, epoch, Some((tag, new.ed)), packets);
        epoch += 1;
    }
    assert_eq!(roster.len(), MAX_MEMBERS - 1);
    epoch
}

/// 取回某成员队列里的下一条投递（`Next` 是长轮询命令，只有 `peek` 认它）。
fn fetch(hub: &Hub, room: &str, who: &str) -> Reply {
    let (reply, _) = hub.peek(&request(room, who, Command::Next)).unwrap();
    reply.unwrap_or_else(|| panic!("{who} 的队列里没有投递"))
}

/// 取回某成员队列里最后那一份（最终轮换的包）：沿途的占位包先确认掉。
/// 返回（确认掉的条数，最终那条的 key）——装好之后要把它也确认掉，否则它会一直排在队首。
fn drain_until(hub: &Hub, room: &str, who: &str, want: &str) -> (usize, Id) {
    let mut skipped = 0;
    loop {
        let Reply::Entry { key, blob, .. } = fetch(hub, room, who) else {
            panic!("队列里没有该成员的最终轮换包");
        };
        if blob == want {
            return (skipped, key);
        }
        hub.change(&request(room, who, Command::Ack { key }))
            .unwrap();
        skipped += 1;
    }
}

#[test]
fn a_thirty_two_member_room_fills_rotates_and_talks_and_the_thirty_third_is_refused() {
    let (_dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let mut roster: BTreeMap<Id, cipher::Public> = [(public.ed.clone(), public.clone())].into();
    let previous = crowd(&hub, &room, &public, &mut roster);
    assert_eq!(previous, (MAX_MEMBERS - 2) as u64, "31 人 = 30 次成员变更");

    // 第 32 位：真入群申请（真 KEM 请求），最后一代用真 MLS 轮换包。
    let joiner_keys = cipher::Keys::new();
    let join_keys = cipher::JoinKeys::new().unwrap();
    let invite = Invitation::issue(
        room.clone(),
        "localhost:9000".into(),
        "41".repeat(32),
        [9u8; 32],
    );
    let body = join_keys.request(&joiner_keys, &invite).unwrap();
    let joiner = cipher::open_request(&body, &invite, &joiner_keys.public().ed).unwrap();
    let tag = ticket(&hub, &room, &public.ed);
    join(&hub, &room, &joiner.author.ed, &tag, &body);

    let mut members: BTreeMap<Id, cipher::Member> = BTreeMap::new();
    let mut chains: BTreeMap<Id, [u8; 32]> = BTreeMap::new();
    for (who, author) in &roster {
        let chain = nonce();
        chains.insert(who.clone(), chain);
        members.insert(
            who.clone(),
            cipher::Member {
                author: author.clone(),
                chain,
            },
        );
    }
    members.insert(
        joiner.author.ed.clone(),
        cipher::Member {
            author: joiner.author.clone(),
            chain: [0u8; 32],
        },
    );
    let started = Instant::now();
    let next = previous + 1;
    let packets = cipher::rotate(&owner, next, &mut members, Some(&joiner)).unwrap();
    let rotate_time = started.elapsed();
    assert_eq!(packets.len(), MAX_MEMBERS, "32 人一人一份包");
    let bytes: usize = packets.iter().map(|(_, p)| p.len()).sum();
    let largest = packets.iter().map(|(_, p)| p.len()).max().unwrap();
    let cmd = Command::Rotate {
        previous,
        token: hex::encode(nonce()),
        add: Some((tag.clone(), joiner.author.ed.clone())),
        remove: None,
        packets: packets.clone(),
    };
    // 线上那一帧：房间 + 身份 + 命令 + 真签名 + 4 字节长度前缀。
    let sig = owner.ed_sign(&proof(&[0u8; 32], &room, &cmd).unwrap());
    let frame = json(&Request {
        room: room.clone(),
        who: public.ed.clone(),
        cmd,
        sig,
    })
    .unwrap()
    .len()
        + 4;
    // 31 → 32 的最后一步：中继接受 32 份包（这正是 `packets.len() > MAX_MEMBERS` 的边界）。
    rotate(
        &hub,
        &room,
        &public.ed,
        previous,
        Some((tag, joiner.author.ed.clone())),
        packets.clone(),
    );

    // 房主装好自己的那一代，发一条真消息（`Post` 的 blob 必须是真密文，客户端要能解）。
    let mut installed: BTreeMap<Id, cipher::Epoch> = BTreeMap::new();
    for (who, packet) in &packets {
        let join = (who == &joiner.author.ed).then_some(&join_keys);
        let (state, _, _) = cipher::install(
            &room,
            who,
            next,
            packet,
            chains.get(who).copied().unwrap_or([0u8; 32]),
            join,
        )
        .unwrap();
        installed.insert(who.clone(), state);
    }
    let blob = installed
        .get_mut(&public.ed)
        .unwrap()
        .post(&owner, &room, "", b"32 people")
        .unwrap();
    let posted = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Post {
                epoch: next,
                blob: blob.clone(),
            },
        ))
        .unwrap();
    assert!(matches!(posted, Reply::Ok), "32 人房应当还能投递");

    // 每位成员：先从队列里取回自己那份轮换包（顺带确认掉占位包），装好后读那条消息。
    let mut largest_reply = 0usize;
    let mut skipped = 0usize;
    let mut other = roster
        .iter()
        .filter(|(who, _)| who.as_str() != public.ed)
        .map(|(who, _)| who.clone())
        .collect::<Vec<_>>();
    other.push(joiner.author.ed.clone());
    for who in &other {
        let packet = packets
            .iter()
            .find(|(member, _)| member == who)
            .map(|(_, p)| p.clone())
            .expect("每人都有一份包");
        let (done, key) = drain_until(&hub, &room, who, &packet);
        skipped += done;
        // 装过这一代就确认掉这份 control 包（与客户端的顺序一致：装完后才 ack）。
        hub.change(&request(&room, who, Command::Ack { key }))
            .unwrap();
        // 取回的那一条 Reply 就是线上每帧的字节数：最重的是 32 人房里的一份轮换包。
        let reply = Reply::Entry {
            key: hex::encode(nonce()),
            epoch: next,
            control: true,
            blob: packet,
        };
        largest_reply = largest_reply.max(json(&reply).unwrap().len());
        // 消息本体：每位成员各取一次（同一条投递，31 个人各一份等待位）。
        let Reply::Entry { key, blob: got, .. } = fetch(&hub, &room, who) else {
            panic!("{who} 没取到那条消息");
        };
        assert!(
            got == blob,
            "{who} 取到的不是房主那条消息（{} B vs {} B）",
            got.len(),
            blob.len()
        );
        let payload = installed
            .get_mut(who)
            .unwrap()
            .read(&room, &public, &got)
            .unwrap();
        assert_eq!(&*payload.data, b"32 people", "{who} 没读出这条消息");
        hub.change(&request(&room, who, Command::Ack { key }))
            .unwrap();
    }
    println!(
        "中继 @32 人：轮换请求 {} B（{} 包，单包最大 {} B，合计 {} B），轮换 {:?}；\
         单条 Reply 最大 {} B / MAX_WIRE {} B；占位包 {:?} 条",
        frame,
        packets.len(),
        largest,
        bytes,
        rotate_time,
        largest_reply,
        MAX_WIRE,
        skipped
    );
    assert!(
        frame * 3 / 2 < MAX_WIRE,
        "32 人轮换请求 {frame} B 对 MAX_WIRE 要留 1/3 余量"
    );
    assert!(
        largest_reply < MAX_WIRE,
        "单条 Reply {largest_reply} B 必须在 MAX_WIRE 之内"
    );

    // 第 33 台设备：签票与申请都要被拒，文案与客户端同一句。
    let full = format!("群已满（{MAX_MEMBERS} 台设备）");
    let Err(refused) = hub.change(&request(
        &room,
        &public.ed,
        Command::Ticket {
            tag: hex::encode(nonce()),
            ttl_secs: DEFAULT_TTL,
        },
    )) else {
        panic!("满员后不该再签发邀请码");
    };
    assert_eq!(refused.to_string(), full, "满员后不该再签发邀请码");
    let stranger = cipher::Keys::new().public();
    let Err(refused) = hub.change(&request(
        &room,
        &stranger.ed,
        Command::Join {
            tag: hex::encode(nonce()),
            request: "申请".into(),
        },
    )) else {
        panic!("第 33 台设备必须被拒");
    };
    assert_eq!(refused.to_string(), full, "第 33 台设备必须被拒");
    // 轮换也不能绕过：33 份包超出名册上限。
    let too_many = (0..MAX_MEMBERS + 1)
        .map(|i| (format!("{i:064x}"), String::new()))
        .collect();
    let Err(refused) = hub.change(&request(
        &room,
        &public.ed,
        Command::Rotate {
            previous: next,
            token: hex::encode(nonce()),
            add: None,
            remove: None,
            packets: too_many,
        },
    )) else {
        panic!("33 份包的轮换必须被拒");
    };
    assert_eq!(refused.to_string(), "成员状态已变化");
    // 移出（remove）在 32 人下的边界：31 份包（不含被移出的那位）才是对的包数。
    let victim = roster
        .keys()
        .find(|who| who.as_str() != public.ed)
        .cloned()
        .unwrap();
    let left: Vec<(Id, String)> = packets
        .iter()
        .map(|(who, _)| who)
        .filter(|who| **who != victim)
        .map(|who| (who.clone(), String::from("y")))
        .collect();
    assert_eq!(left.len(), MAX_MEMBERS - 1);
    let reply = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Rotate {
                previous: next,
                token: hex::encode(nonce()),
                add: None,
                remove: Some(victim.clone()),
                packets: left,
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok), "移出成员应当被接受");
    assert_eq!(
        hub.rooms.lock().get(&room).unwrap().room.members.len(),
        MAX_MEMBERS - 1,
        "移出之后名册少一人"
    );
    assert!(
        matches!(fetch(&hub, &room, &victim), Reply::Removed),
        "被移出的设备下一次取投递要拿到 Removed"
    );
}

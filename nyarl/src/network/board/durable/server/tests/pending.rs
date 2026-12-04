//! 待批队列与批准/拒绝：时效、排队、满员、幂等与写盘原子性。
//!
//! 每个用例都从中继的真实入口（`Hub::change` / `Hub::peek`）进，断言的是可观察结果：
//! 列表内容、`Reply` 变体、内存里的票据与名册、磁盘上的文件。

use super::*;
use crate::network::board::durable::MAX_TICKETS;
use crate::network::board::MAX_MEMBERS;

/// 房主签一张票，`ttl_secs` 就是邀请码里申报的时效（0 = 旧客户端，不带这一项）。
fn ticket(hub: &Hub, room: &str, owner: &str, tag: &str, ttl_secs: u32) -> Result<Reply> {
    hub.change(&request(
        room,
        owner,
        Command::Ticket {
            tag: tag.to_owned(),
            ttl_secs,
        },
    ))
}

/// 一台设备提交入群申请。
fn join(hub: &Hub, room: &str, who: &str, tag: &str, body: &str) -> Result<Reply> {
    hub.change(&request(
        room,
        who,
        Command::Join {
            tag: tag.to_owned(),
            request: body.to_owned(),
        },
    ))
}

/// 房主看到的那份待批列表（一次全量）。
fn waiting(hub: &Hub, room: &str, owner: &str) -> Vec<Waiting> {
    let (reply, _changed) = hub
        .peek(&request(room, owner, Command::Pending { have: None }))
        .unwrap();
    match reply {
        Some(Reply::Pending { items, .. }) => items,
        _ => panic!("房主应当拿到一份待批列表"),
    }
}

/// 房主批准 `who`：把它的公钥并进名册产包，再发一次 `Approve`（用在只有 owner 一个人的房间）。
fn approve(
    hub: &Hub,
    room: &str,
    owner: &cipher::Keys,
    public: &cipher::Public,
    joiner: &cipher::Public,
    who: &str,
) -> Result<Reply> {
    let previous = hub.rooms.lock().get(room).unwrap().room.epoch;
    let mut members: BTreeMap<Id, cipher::Member> = [
        (
            public.ed.clone(),
            cipher::Member {
                author: public.clone(),
                chain: nonce(),
            },
        ),
        (
            joiner.ed.clone(),
            cipher::Member {
                author: joiner.clone(),
                chain: nonce(),
            },
        ),
    ]
    .into();
    let packets = cipher::rotate(owner, previous + 1, &mut members, None).unwrap();
    hub.change(&request(
        room,
        &public.ed,
        Command::Approve {
            who: who.to_owned(),
            previous,
            token: hex::encode(nonce()),
            packets,
        },
    ))
}

/// 前面那张还没人认领的票不许占位：它既不挡后面的申请，也不让房主看到空轮询。
#[test]
fn an_unclaimed_ticket_never_hides_a_later_application() {
    let (_dir, hub) = open();
    let (_owner, public, room) = create(&hub);
    let first = "11".repeat(32);
    let second = "22".repeat(32);
    for tag in [&first, &second] {
        let reply = ticket(&hub, &room, &public.ed, tag, DEFAULT_TTL).unwrap();
        assert!(matches!(reply, Reply::Ok));
    }
    let joiner = cipher::Keys::new().public();
    let reply = join(&hub, &room, &joiner.ed, &second, "申请").unwrap();
    assert!(matches!(reply, Reply::Ok));
    // 列表里就是这份申请：tag 排序在前的空票不占位。
    let items = waiting(&hub, &room, &public.ed);
    assert_eq!(items.len(), 1, "只有带 claim 的那张票进列表");
    assert_eq!(items[0].who, joiner.ed);
    assert_eq!(items[0].tag, second);
    assert_eq!(items[0].short, joiner.ed[..8].to_string());
    // 新票据不进 `Reply::Join`：房主的 `Next` 不会被空票挡成「有申请」，也不会自己批。
    let (reply, _changed) = hub
        .peek(&request(&room, &public.ed, Command::Next))
        .unwrap();
    assert!(reply.is_none(), "v7 票据的申请只从待批列表里看");
}

/// 过期码被拒；旧客户端签的票按 600 秒记，并在 `Reply::Join` 里标 `old = true`。
#[test]
fn an_expired_code_is_refused_and_a_legacy_ticket_lasts_six_hundred_seconds() {
    let (_dir, hub) = open();
    let (_owner, public, room) = create(&hub);
    let legacy = "33".repeat(32);
    let before = now();
    ticket(&hub, &room, &public.ed, &legacy, 0).unwrap();
    let (until, old) = {
        let all = hub.rooms.lock();
        let k = all.get(&room).unwrap().room.tickets.get(&legacy).unwrap();
        (k.until, k.old)
    };
    assert!(old, "旧客户端签的票要标成旧票");
    assert!(
        (before + 600..=now() + 600).contains(&until),
        "旧票按 600 秒记，实际到 {until}"
    );
    // 旧票上的申请仍走 `Reply::Join`：旧房主只认这条通道，硬拒等于让新旧版本互踢。
    let joiner = cipher::Keys::new().public();
    join(&hub, &room, &joiner.ed, &legacy, "申请").unwrap();
    let (reply, _changed) = hub
        .peek(&request(&room, &public.ed, Command::Next))
        .unwrap();
    match reply {
        Some(Reply::Join { tag, old, .. }) => {
            assert_eq!(tag, legacy);
            assert!(old, "旧票的申请要在 Reply 里标 old = true");
        }
        _ => panic!("旧票上的申请应当从 Reply::Join 交给旧客户端"),
    }
    // 过期：票被剪掉，申请当场被拒，文案说「已过期」而不是「无效」。
    let tag = "44".repeat(32);
    ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
    {
        let mut all = hub.rooms.lock();
        let k = all
            .get_mut(&room)
            .unwrap()
            .room
            .tickets
            .get_mut(&tag)
            .unwrap();
        k.until = now().saturating_sub(1);
    }
    let other = cipher::Keys::new().public();
    let err = join(&hub, &room, &other.ed, &tag, "申请")
        .err()
        .expect("过期码不该再收申请")
        .to_string();
    assert_eq!(err, "邀请码已过期，请向房主索取新邀请码");
    assert!(
        waiting(&hub, &room, &public.ed)
            .iter()
            .all(|i| i.tag != tag),
        "过期票不该留在待批列表里"
    );
    // v7 码按申报的时效记，越界钳到 7 天。
    let hour = "12".repeat(32);
    let before = now();
    ticket(&hub, &room, &public.ed, &hour, 3_600).unwrap();
    let until = hub
        .rooms
        .lock()
        .get(&room)
        .unwrap()
        .room
        .tickets
        .get(&hour)
        .unwrap()
        .until;
    assert!(
        (before + 3_600..=now() + 3_600).contains(&until),
        "v7 票按申报的 3600 秒记，实际到 {until}"
    );
    let long = "13".repeat(32);
    ticket(&hub, &room, &public.ed, &long, 30 * 24 * 60 * 60).unwrap();
    let until = hub
        .rooms
        .lock()
        .get(&room)
        .unwrap()
        .room
        .tickets
        .get(&long)
        .unwrap()
        .until;
    assert!(
        until <= now() + u64::from(MAX_TTL),
        "越界的时效要钳到 7 天，实际到 {until}"
    );
}

/// 满员时 `Join` 直接拒：不让第 MAX_MEMBERS + 1 台设备先占住一份 claim，再在房主批准时失败。
#[test]
fn a_full_room_refuses_join_before_it_takes_a_claim() {
    let (_dir, hub) = open();
    let (_owner, public, room) = create(&hub);
    let tag = "55".repeat(32);
    ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
    {
        let mut all = hub.rooms.lock();
        let members = &mut all.get_mut(&room).unwrap().room.members;
        for i in 0..MAX_MEMBERS - 1 {
            members.insert(format!("{:064x}", i + 1));
        }
        assert_eq!(members.len(), MAX_MEMBERS, "名册填到上限");
    }
    let joiner = cipher::Keys::new().public();
    let err = join(&hub, &room, &joiner.ed, &tag, "申请")
        .err()
        .expect("满员时不该收申请")
        .to_string();
    assert_eq!(err, format!("群已满（{MAX_MEMBERS} 台设备）"));
    let all = hub.rooms.lock();
    assert!(
        all.get(&room)
            .unwrap()
            .room
            .tickets
            .get(&tag)
            .unwrap()
            .claim
            .is_none(),
        "被拒的申请不许占位"
    );
}

/// 同一台设备换了密钥重发：报「已有申请，请稍后」，不刷新 claim、不动申请时刻、不核销。
#[test]
fn the_same_device_resending_other_keys_keeps_the_original_claim() {
    let (_dir, hub) = open();
    let (_owner, public, room) = create(&hub);
    let tag = "66".repeat(32);
    ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
    let joiner = cipher::Keys::new().public();
    join(&hub, &room, &joiner.ed, &tag, "第一份申请").unwrap();
    // 把申请时刻拨到 100 秒前：重发之后它必须还是这个值（不许刷新）。
    let claimed_at = now() - 100;
    {
        let mut all = hub.rooms.lock();
        all.get_mut(&room)
            .unwrap()
            .room
            .tickets
            .get_mut(&tag)
            .unwrap()
            .claimed_at = claimed_at;
    }
    let err = join(&hub, &room, &joiner.ed, &tag, "另一把密钥的申请")
        .err()
        .expect("换了密钥重发不该被当成同一份申请")
        .to_string();
    assert_eq!(err, "已有申请，请稍后");
    // 同一份正文重发是幂等的：Ok，同样不刷新。
    let reply = join(&hub, &room, &joiner.ed, &tag, "第一份申请").unwrap();
    assert!(matches!(reply, Reply::Ok));
    let all = hub.rooms.lock();
    let k = all.get(&room).unwrap().room.tickets.get(&tag).unwrap();
    assert_eq!(
        k.claim.as_ref().map(|c| c.1.as_str()),
        Some("第一份申请"),
        "claim 里仍是第一次那份申请"
    );
    assert_eq!(k.claimed_at, claimed_at, "申请时刻不许刷新");
    assert!(k.until > now(), "票也还在（没被核销）");
}

/// 写盘失败时批准返回错误、内存保持旧状态（没多成员、票没核销），恢复之后一次就能批成。
#[test]
fn a_failed_write_leaves_the_room_as_it_was_and_the_ticket_unused() {
    let (dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let tag = "77".repeat(32);
    ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
    let joiner = cipher::Keys::new().public();
    join(&hub, &room, &joiner.ed, &tag, "申请").unwrap();
    // 注入写盘失败：把房间目录换成同名普通文件，`atomic` 的第一步 create_dir_all 就失败。
    let at = dir.path().join(&room);
    let mut saved: Vec<(PathBuf, Vec<u8>)> = fs::read_dir(&at)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect();
    saved.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, _) in &saved {
        fs::remove_file(path).unwrap();
    }
    fs::remove_dir(&at).unwrap();
    fs::write(&at, b"not a directory").unwrap();
    let err = approve(&hub, &room, &owner, &public, &joiner, &joiner.ed)
        .err()
        .expect("写盘失败时批准必须返回错误")
        .to_string();
    assert!(!err.is_empty());
    {
        let all = hub.rooms.lock();
        let r = &all.get(&room).unwrap().room;
        assert!(!r.members.contains(&joiner.ed), "内存里不能多出成员");
        assert_eq!(r.epoch, 0, "代数不许推进");
        assert!(
            r.tickets.get(&tag).is_some_and(|k| k.claim.is_some()),
            "票不许被核销"
        );
        assert_eq!(r.last, "");
    }
    // 修好目录再批一次：成功，说明失败那一次没留下半套状态。
    fs::remove_file(&at).unwrap();
    fs::create_dir_all(&at).unwrap();
    for (path, bytes) in &saved {
        fs::write(path, bytes).unwrap();
    }
    let reply = approve(&hub, &room, &owner, &public, &joiner, &joiner.ed).unwrap();
    assert!(matches!(reply, Reply::Ok), "恢复之后的批准应当成功");
    let all = hub.rooms.lock();
    let r = &all.get(&room).unwrap().room;
    assert!(!r.tickets.contains_key(&tag), "批准即核销");
    assert!(r.members.contains(&joiner.ed), "成员在册");
    assert_eq!(r.epoch, 1);
}

/// 批准成功：票没了、成员在册、列表清空，新人能收到自己的成员更新包和随后的投递。
#[test]
fn a_successful_approval_admits_the_device_and_it_can_receive() {
    let (_dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let tag = "88".repeat(32);
    ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
    let joiner = cipher::Keys::new();
    let joined = joiner.public();
    join(&hub, &room, &joined.ed, &tag, "申请").unwrap();
    assert_eq!(
        waiting(&hub, &room, &public.ed).len(),
        1,
        "批之前有一份待批"
    );
    let reply = approve(&hub, &room, &owner, &public, &joined, &joined.ed).unwrap();
    assert!(matches!(reply, Reply::Ok));
    assert!(
        waiting(&hub, &room, &public.ed).is_empty(),
        "批之后列表清空"
    );
    // 新人先取回自己那条成员更新包，确认掉之后再取房主发的消息。
    let (reply, _changed) = hub
        .peek(&request(&room, &joined.ed, Command::Next))
        .unwrap();
    match reply {
        Some(Reply::Entry {
            control: true, key, ..
        }) => {
            let reply = hub
                .change(&request(&room, &joined.ed, Command::Ack { key }))
                .unwrap();
            assert!(matches!(reply, Reply::Ok));
        }
        _ => panic!("新成员应当先拿到自己那条成员更新包"),
    }
    let blob = enc(b"welcome");
    let reply = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Post {
                epoch: 1,
                blob: blob.clone(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    let want = id(blob.as_bytes());
    let (reply, _changed) = hub
        .peek(&request(&room, &joined.ed, Command::Next))
        .unwrap();
    match reply {
        Some(Reply::Entry {
            key,
            control: false,
            ..
        }) => assert_eq!(key, want, "新成员收到的就是房主刚发的那条"),
        _ => panic!("批准之后新成员应当能收到投递"),
    }
}

/// 列表按申请时间排序，不按 tag：tag 排序在后的先申请，就排在前面。
#[test]
fn the_pending_list_is_ordered_by_application_time_not_by_tag() {
    let (_dir, hub) = open();
    let (_owner, public, room) = create(&hub);
    let high = "99".repeat(32);
    let low = "00".repeat(32);
    let one = cipher::Keys::new().public();
    let two = cipher::Keys::new().public();
    ticket(&hub, &room, &public.ed, &high, DEFAULT_TTL).unwrap();
    ticket(&hub, &room, &public.ed, &low, DEFAULT_TTL).unwrap();
    join(&hub, &room, &one.ed, &high, "先申请").unwrap();
    join(&hub, &room, &two.ed, &low, "后申请").unwrap();
    // 同一秒内两条申请：把申请时刻错开，顺序才算得出来。
    {
        let mut all = hub.rooms.lock();
        let tickets = &mut all.get_mut(&room).unwrap().room.tickets;
        tickets.get_mut(&high).unwrap().claimed_at = 1_000;
        tickets.get_mut(&low).unwrap().claimed_at = 2_000;
    }
    let items = waiting(&hub, &room, &public.ed);
    let order: Vec<&str> = items.iter().map(|i| i.tag.as_str()).collect();
    assert_eq!(order, vec![high.as_str(), low.as_str()], "按申请时间排序");
    assert_eq!(items[0].claimed_at, 1_000);
    assert_eq!(items[1].claimed_at, 2_000);
}

/// `Pending{have}` 是长轮询：`have == seq` 时挂起，视图一变（或有新申请）就立刻回全量；
/// 非房主问列表得到「操作未获授权」。
#[test]
fn the_pending_long_poll_waits_until_the_view_changes() {
    let (_dir, hub) = open();
    let (_owner, public, room) = create(&hub);
    let seq = match &hub
        .peek(&request(&room, &public.ed, Command::Pending { have: None }))
        .unwrap()
        .0
    {
        Some(Reply::Pending { seq, .. }) => *seq,
        _ => panic!("房主应当拿到一份待批列表"),
    };
    let (reply, _changed) = hub
        .peek(&request(
            &room,
            &public.ed,
            Command::Pending { have: Some(seq) },
        ))
        .unwrap();
    assert!(reply.is_none(), "没有任何变化时不该立刻回列表");
    let tag = "ab".repeat(32);
    ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
    let joiner = cipher::Keys::new().public();
    join(&hub, &room, &joiner.ed, &tag, "申请").unwrap();
    match &hub
        .peek(&request(
            &room,
            &public.ed,
            Command::Pending { have: Some(seq) },
        ))
        .unwrap()
        .0
    {
        Some(Reply::Pending {
            seq: next, items, ..
        }) => {
            assert!(*next > seq, "视图一变 seq 就要前进：{seq} → {next}");
            assert_eq!(items.len(), 1);
        }
        _ => panic!("有新申请时应当立刻回列表"),
    }
    let stranger = cipher::Keys::new().public();
    match &hub
        .peek(&request(
            &room,
            &stranger.ed,
            Command::Pending { have: None },
        ))
        .unwrap()
        .0
    {
        Some(Reply::Error(msg)) => assert_eq!(msg, "操作未获授权"),
        _ => panic!("待批列表只有房主能看"),
    }
}

/// 拒绝 = 作废那张码：列表清空、再申请得到「无效或已被作废」、重复拒绝报错。
#[test]
fn rejecting_an_application_voids_its_code() {
    let (_dir, hub) = open();
    let (_owner, public, room) = create(&hub);
    let tag = "bc".repeat(32);
    ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
    let joiner = cipher::Keys::new().public();
    join(&hub, &room, &joiner.ed, &tag, "申请").unwrap();
    let reply = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Reject {
                who: joiner.ed.clone(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    assert!(
        waiting(&hub, &room, &public.ed).is_empty(),
        "拒之后列表清空"
    );
    let err = join(&hub, &room, &joiner.ed, &tag, "申请")
        .err()
        .expect("作废的码不该再用")
        .to_string();
    assert_eq!(err, "邀请码无效或已被作废");
    let err = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Reject {
                who: joiner.ed.clone(),
            },
        ))
        .err()
        .expect("没有待批申请时拒绝要报错")
        .to_string();
    assert_eq!(err, "没有待批的申请");
}

/// 待批的申请正文吃磁盘，要记进 `Hub::used`；作废之后用量退回去。
#[test]
fn claim_bytes_count_against_the_hub_quota() {
    let (_dir, hub) = open();
    let (_owner, public, room) = create(&hub);
    let tag = "cd".repeat(32);
    ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
    let before = hub.used.load(Ordering::Relaxed);
    let body = "x".repeat(20_000);
    let joiner = cipher::Keys::new().public();
    join(&hub, &room, &joiner.ed, &tag, &body).unwrap();
    let after = hub.used.load(Ordering::Relaxed);
    assert!(
        after >= before + 20_000,
        "claim 字节要记进 Hub 用量：{before} → {after}"
    );
    hub.change(&request(
        &room,
        &public.ed,
        Command::Reject {
            who: joiner.ed.clone(),
        },
    ))
    .unwrap();
    assert!(
        hub.used.load(Ordering::Relaxed) <= before,
        "作废之后用量要退回去"
    );
}

/// 每房待批上限 = 成员上限：第 MAX_MEMBERS + 1 条被拒（否则满员房凑不齐时会被自己的
/// 队列上限挡回去）；带 claim 的票不占“未用码”的名额，所以那时还能签新票。
#[test]
fn pending_claims_are_capped_at_the_room_capacity() {
    let (_dir, hub) = open();
    let (_owner, public, room) = create(&hub);
    let joiner = cipher::Keys::new().public();
    for i in 0..MAX_MEMBERS {
        let tag = format!("{:064x}", i + 1);
        ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
        join(&hub, &room, &joiner.ed, &tag, "申请").unwrap();
    }
    assert_eq!(
        waiting(&hub, &room, &public.ed).len(),
        MAX_MEMBERS,
        "待批条数 = 成员上限"
    );
    let extra = "ff".repeat(32);
    ticket(&hub, &room, &public.ed, &extra, DEFAULT_TTL).unwrap();
    let err = join(&hub, &room, &joiner.ed, &extra, "申请")
        .err()
        .expect("第 MAX_MEMBERS + 1 条待批要被拒")
        .to_string();
    assert_eq!(err, "待批申请过多，请等房主处理后重试");
    let all = hub.rooms.lock();
    assert!(
        all.get(&room)
            .unwrap()
            .room
            .tickets
            .get(&extra)
            .unwrap()
            .claim
            .is_none(),
        "被拒的申请不许占位"
    );
    drop(all);
    // 未用码的名额单独算 `MAX_TICKETS` 张：`extra` 还空着，再签 `MAX_TICKETS - 1` 张就满，
    // 之后报「待使用的邀请码过多」。
    for i in 0..MAX_TICKETS - 1 {
        let tag = format!("{:064x}", i + 0x100);
        ticket(&hub, &room, &public.ed, &tag, DEFAULT_TTL).unwrap();
    }
    let err = ticket(&hub, &room, &public.ed, &"ee".repeat(32), DEFAULT_TTL)
        .err()
        .expect("第 MAX_TICKETS + 1 张未用码要被拒")
        .to_string();
    assert_eq!(err, "待使用的邀请码过多");
}

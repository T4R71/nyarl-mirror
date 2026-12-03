//! 房间解散的中继侧：`owner_seen` 的刷新与节流、14 天边界、时钟回退、回收优先、墓碑与配置。
//!
//! 时间一律注入（直接改内存里的 `owner_seen` / 墓碑 `at`），不真等 14 天；每个用例都从中继的
//! 真实入口（`Hub::open` / `Hub::change` / `Hub::peek` / `Hub::sweep`）进，断言的是可观察结果：
//! 房间在不在、目录还在不在、墓碑写了什么、下一次 peek 拿到哪种回复。

use super::super::dissolve::{
    self, Tombstone, DEFAULT_DAYS, MAX_DAYS, MAX_TOMBSTONES, TOMBSTONE_TTL,
};
use super::*;

/// 房主的 `(owner_seen, owner_flush)`。
fn owner_seen(hub: &Hub, room: &str) -> (u64, u64) {
    let all = hub.rooms.lock();
    let room = &all.get(room).expect("房间不存在").room;
    (room.owner_seen, room.owner_flush)
}

/// 把房主的 `owner_seen` 与落盘水位直接拨到指定时刻（注入时间，不真等）。
fn age_owner(hub: &Hub, room: &str, seen: u64, flush: u64) {
    let mut all = hub.rooms.lock();
    let room = &mut all.get_mut(room).expect("房间不存在").room;
    room.owner_seen = seen;
    room.owner_flush = flush;
}

/// 磁盘上的墓碑。
fn read_tomb(dir: &Path, room: &str) -> Option<Tombstone> {
    let bytes = fs::read(dir.join(".tombstones").join(room)).ok()?;
    Some(parse(&bytes).expect("墓碑文件应当是合法 JSON"))
}

/// 房主的 `change`/`peek` 刷新 `owner_seen`，成员的活动不续命；落盘按 1 小时节流，
/// 满小时才写 `state`，重启后读回来一致。
#[test]
fn owner_seen_refreshes_for_the_owner_and_flushes_hourly() {
    let (dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let joined = admit(&hub, &owner, &public, &room);
    let at = dir.path().join(&room);
    // 建房时写的就是那一刻；拨回 1000 秒（< 1 小时），刷新与节流才都看得见。
    let old = now() - 1000;
    age_owner(&hub, &room, old, old);
    let before = fs::read(at.join(state::META)).unwrap();
    let (_reply, _changed) = hub
        .peek(&request(&room, &public.ed, Command::Next))
        .unwrap();
    let (seen, flush) = owner_seen(&hub, &room);
    assert!(seen > old, "房主的 peek 必须刷新 owner_seen");
    assert_eq!(flush, old, "1 小时内不推进落盘水位");
    hub.sweep().unwrap();
    assert_eq!(
        fs::read(at.join(state::META)).unwrap(),
        before,
        "离上次落盘不到 1 小时，sweep 不该写盘"
    );
    // 成员的一次被接受的投递不续命：产品口径是房主，成员活跃不能把 14 天这条线顶掉。
    hub.change(&request(
        &room,
        &joined.ed,
        Command::Post {
            epoch: 1,
            blob: enc(b"x"),
        },
    ))
    .unwrap();
    assert_eq!(owner_seen(&hub, &room).0, seen, "成员活动不刷新 owner_seen");
    // 满 1 小时：这一轮 sweep 写盘，写完把水位推到新值；重启后读回来一致。
    age_owner(&hub, &room, seen, seen - OWNER_SEEN_FLUSH);
    hub.sweep().unwrap();
    let (seen, flush) = owner_seen(&hub, &room);
    assert_eq!(flush, seen, "写盘后落盘水位跟上 owner_seen");
    let written: state::Meta = parse(&fs::read(at.join(state::META)).unwrap()).unwrap();
    assert_eq!(written.owner_seen, seen, "落盘的 owner_seen 必须是最新值");
    drop(hub);
    let hub = Hub::open(dir.path().to_path_buf()).unwrap();
    assert_eq!(owner_seen(&hub, &room).0, seen, "重启后 owner_seen 一致");
}

/// 严格大于阈值才超期：刚好 14 天不散、差 1 秒不散、多 1 秒散；`0` 关闭；时钟回拨不散。
#[test]
fn the_grace_edge_is_strictly_greater() {
    let grace = DEFAULT_DAYS * 86400;
    let t = 1_800_000_000;
    assert!(
        !dissolve::overdue(t - grace, t, grace),
        "刚好 14 天不该解散"
    );
    assert!(
        !dissolve::overdue(t - grace + 1, t, grace),
        "差 1 秒到期不该解散"
    );
    assert!(
        dissolve::overdue(t - grace - 1, t, grace),
        "超 1 秒必须解散"
    );
    assert!(
        !dissolve::overdue(t - 100 * grace, t, 0),
        "dissolve_days=0 时永不解散"
    );
    assert!(
        !dissolve::overdue(t + 100, t, grace),
        "owner_seen 在将来时不解散"
    );
}

/// 一轮 sweep 里：房主超期 1 秒的房间被解散（目录整份删、墓碑记 `owner_absent`），
/// 差 1 秒到期的房间留下；成员这期间一直在发消息也不续命。
#[test]
fn sweep_dissolves_past_the_grace_and_keeps_the_room_inside_it() {
    let (dir, hub) = open();
    let (oa, pa, gone) = create(&hub);
    let ma = admit(&hub, &oa, &pa, &gone);
    let (ob, pb, kept) = create(&hub);
    let _mb = admit(&hub, &ob, &pb, &kept);
    // 成员一直在发消息：`touched` 很新，但解散只看房主。
    post(&hub, &gone, &ma.ed, b"still here");
    let grace = DEFAULT_DAYS * 86400;
    let t = now();
    age_owner(&hub, &gone, t - grace - 1, t - grace - 1);
    age_owner(&hub, &kept, t - grace + 1, t - grace + 1);
    hub.sweep().unwrap();
    assert!(
        !hub.rooms.lock().contains_key(&gone),
        "超期 1 秒的房间必须被解散"
    );
    assert!(!dir.path().join(&gone).exists(), "房间目录整份删掉");
    let tomb = read_tomb(dir.path(), &gone).expect("必须留下墓碑");
    assert_eq!(tomb.reason, OWNER_ABSENT);
    assert_eq!(
        tomb.owner_seen,
        t - grace - 1,
        "墓碑记下解散时的 owner_seen"
    );
    assert!(
        hub.rooms.lock().contains_key(&kept),
        "差 1 秒到期的房间留下"
    );
    assert!(dir.path().join(&kept).is_dir(), "在期内的房间目录不动");
    assert!(
        read_tomb(dir.path(), &kept).is_none(),
        "在期内的房间没有墓碑"
    );
}

/// 中继时钟回退（本轮早于上一轮 sweep）时跳过本轮解散判定；水位只前进，房间不丢。
#[test]
fn a_clock_rollback_skips_the_dissolve_round() {
    let (_dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let _joined = admit(&hub, &owner, &public, &room);
    let grace = DEFAULT_DAYS * 86400;
    let old = now() - grace - 1;
    age_owner(&hub, &room, old, old);
    // 假装上一轮 sweep 发生在 1 小时后：本轮时间比它早，就是一次时钟回退。
    let ahead = now() + 3600;
    hub.swept.store(ahead, Ordering::Relaxed);
    assert!(dissolve::regressed(now(), ahead));
    let logged = dissolve::ROLLBACKS.load(Ordering::Relaxed);
    hub.sweep().unwrap();
    assert_eq!(
        dissolve::ROLLBACKS.load(Ordering::Relaxed),
        logged + 1,
        "回退的这一轮必须留一行日志"
    );
    assert!(
        hub.rooms.lock().contains_key(&room),
        "时钟回退的这一轮不许解散房间"
    );
    assert_eq!(
        hub.swept.load(Ordering::Relaxed),
        ahead,
        "水位只前进，不被回拨"
    );
    // 时钟追回来之后（本轮晚于上一轮记录），同一份状态照常解散：跳过的是「这一轮」，不是永久。
    let logged = dissolve::ROLLBACKS.load(Ordering::Relaxed);
    hub.swept.store(now() - 1, Ordering::Relaxed);
    hub.sweep().unwrap();
    assert!(!hub.rooms.lock().contains_key(&room), "时钟恢复后照常解散");
    assert_eq!(
        dissolve::ROLLBACKS.load(Ordering::Relaxed),
        logged,
        "时钟正常的一轮不记回退"
    );
}

/// 空壳（只有房主、静置 2 小时）同时命中「房主 20 天没连上」时，墓碑记的是 `recycled`：
/// 空壳没有第二个成员，没必要等满 14 天白占一个房号。
#[test]
fn recycling_wins_over_dissolving() {
    let (dir, hub) = open();
    let (_owner, _public, room) = create(&hub);
    let t = now();
    age_owner(&hub, &room, t - 20 * 86400, t - 20 * 86400);
    hub.rooms.lock().get_mut(&room).unwrap().room.touched = t - 2 * RECYCLE_IDLE;
    hub.sweep().unwrap();
    assert!(!dir.path().join(&room).exists());
    let tomb = read_tomb(dir.path(), &room).expect("回收也要留墓碑");
    assert_eq!(tomb.reason, RECYCLED, "同时命中时回收优先");
}

/// 墓碑写到 `<root>/.tombstones/<room>`（reason/at/owner_seen）；30 天后 sweep 把它从内存与
/// 磁盘一起清掉，房间号回到「房间不存在」。
#[test]
fn a_tombstone_is_written_and_expires_after_thirty_days() {
    let (dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let _joined = admit(&hub, &owner, &public, &room);
    let grace = DEFAULT_DAYS * 86400;
    let old = now() - grace - 1;
    age_owner(&hub, &room, old, old);
    hub.sweep().unwrap();
    let tomb = read_tomb(dir.path(), &room).expect("墓碑必须落盘");
    assert_eq!(tomb.room, room);
    assert_eq!(tomb.reason, OWNER_ABSENT);
    assert!(
        now().saturating_sub(tomb.at) < 5,
        "解散时刻就是这一轮的时间：{}",
        tomb.at
    );
    assert_eq!(tomb.owner_seen, old);
    // 过了 TTL：sweep 清内存与文件，房间号彻底变回「房间不存在」。
    hub.tombs.lock().get_mut(&room).unwrap().at = now() - TOMBSTONE_TTL - 1;
    hub.sweep().unwrap();
    assert!(
        !hub.tombs.lock().contains_key(&room),
        "过期墓碑从内存里清掉"
    );
    assert!(read_tomb(dir.path(), &room).is_none(), "过期墓碑文件也删掉");
    let err = hub
        .change(&request(&room, &public.ed, Command::Depart))
        .err()
        .expect("墓碑过期后回到「房间不存在」")
        .to_string();
    assert!(err.contains("房间不存在"), "{err}");
}

/// 墓碑超过上限时先丢最老的：内存里不超过 `MAX_TOMBSTONES`，最老的被丢掉、最新的都还在。
#[test]
fn tombstones_are_capped_and_the_oldest_are_dropped() {
    let (_dir, hub) = open();
    let base = now() - 3600;
    {
        let mut tombs = hub.tombs.lock();
        for i in 0..MAX_TOMBSTONES + 1 {
            let room = format!("{i:064x}");
            tombs.insert(
                room.clone(),
                Tombstone {
                    room,
                    reason: OWNER_ABSENT.into(),
                    at: base + i as u64,
                    owner_seen: base,
                },
            );
        }
    }
    hub.prune_tombs();
    let tombs = hub.tombs.lock();
    assert_eq!(tombs.len(), MAX_TOMBSTONES, "墓碑条数被压回上限");
    assert!(
        !tombs.contains_key(&format!("{:064x}", 0)),
        "最老的那条被丢掉"
    );
    assert!(
        tombs.contains_key(&format!("{:064x}", MAX_TOMBSTONES)),
        "最新的那条留下"
    );
}

/// 解散之后：房主与成员的 peek 都拿到 `Dissolved{owner_absent}`（而不是内部错或「房间不存在」），
/// 建房拒绝墓碑里的房间号；从未存在过的房间仍然是「房间不存在」。
#[test]
fn a_dissolved_room_answers_dissolved_and_cannot_be_created_again() {
    let (dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let joined = admit(&hub, &owner, &public, &room);
    let grace = DEFAULT_DAYS * 86400;
    let old = now() - grace - 1;
    age_owner(&hub, &room, old, old);
    hub.sweep().unwrap();
    assert!(read_tomb(dir.path(), &room).is_some());
    for who in [&public.ed, &joined.ed] {
        let (reply, changed) = hub.peek(&request(&room, who, Command::Next)).unwrap();
        match reply {
            Some(Reply::Dissolved { reason }) => assert_eq!(reason, OWNER_ABSENT),
            _ => panic!("解散后 peek 必须回 Dissolved"),
        }
        assert!(changed.is_none(), "房间不在了，不该给订阅");
    }
    let reply = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Create {
                owner: public.clone(),
            },
        ))
        .unwrap();
    assert!(
        matches!(reply, Reply::Dissolved { .. }),
        "墓碑里的房间号不能重建"
    );
    // 从未存在的房间：仍然是「房间不存在」——两种语义不能混。
    let stranger = cipher::Keys::new();
    let who = stranger.public();
    let other = who.room().unwrap();
    assert_ne!(other, room);
    let err = hub
        .peek(&request(&other, &who.ed, Command::Next))
        .err()
        .expect("从未存在的房间应当报错")
        .to_string();
    assert!(err.contains("房间不存在"), "{err}");
}

/// `dissolve_days`：缺省 14 天、`0` 关闭、`1..=3650` 生效、负数/字符串/超上界回落 14 天。
#[test]
fn dissolve_days_comes_from_the_quota_file_and_falls_back_when_invalid() {
    let open_with = |text: &str| {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("quota.json"), text).unwrap();
        let hub = Hub::open(dir.path().to_path_buf()).unwrap();
        (dir, hub.grace)
    };
    let (_d, grace) = open_with(r#"{"total_bytes": 4096, "dissolve_days": 3}"#);
    assert_eq!(grace, 3 * 86400);
    for (text, want) in [
        (r#"{"total_bytes": 4096}"#.to_owned(), DEFAULT_DAYS * 86400),
        (r#"{"total_bytes": 4096, "dissolve_days": 0}"#.to_owned(), 0),
        (
            format!(r#"{{"total_bytes": 4096, "dissolve_days": {MAX_DAYS}}}"#),
            MAX_DAYS * 86400,
        ),
        (
            r#"{"total_bytes": 4096, "dissolve_days": -1}"#.to_owned(),
            DEFAULT_DAYS * 86400,
        ),
        (
            r#"{"total_bytes": 4096, "dissolve_days": "14"}"#.to_owned(),
            DEFAULT_DAYS * 86400,
        ),
        (
            format!(
                r#"{{"total_bytes": 4096, "dissolve_days": {}}}"#,
                MAX_DAYS + 1
            ),
            DEFAULT_DAYS * 86400,
        ),
    ] {
        let (_d, grace) = open_with(&text);
        assert_eq!(grace, want, "{text}");
    }
}

/// 崩在「墓碑写了、目录没删」之间：再 `Hub::open` 时目录被清、房间不装载，墓碑进内存。
#[test]
fn open_clears_a_room_that_still_has_a_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let room = "ab".repeat(32);
    let blob = "cd".repeat(32);
    fs::create_dir_all(root.join(&room)).unwrap();
    let state = format!(
        r#"{{"owner":"{room}","epoch":0,"last":"","members":["{room}"],"departed":[],"tickets":{{}},"queue":[],"seen":{{}}}}"#
    );
    fs::write(root.join(&room).join("state"), state).unwrap();
    fs::write(root.join(&room).join(&blob), b"blob").unwrap();
    fs::create_dir_all(root.join(".tombstones")).unwrap();
    let tomb = format!(
        r#"{{"room":"{room}","reason":"owner_absent","at":{},"owner_seen":{}}}"#,
        now(),
        now() - DEFAULT_DAYS * 86400
    );
    fs::write(root.join(".tombstones").join(&room), tomb).unwrap();
    let hub = Hub::open(root.clone()).unwrap();
    assert!(
        !hub.rooms.lock().contains_key(&room),
        "有墓碑的房间不许装载"
    );
    assert!(!root.join(&room).exists(), "残留目录与文件一并清掉");
    assert!(hub.tombs.lock().contains_key(&room), "墓碑装载进内存");
}

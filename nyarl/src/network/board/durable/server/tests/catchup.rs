//! 24 小时补读的中继侧：control 包的寿命、按 (成员, 代次) 整组淘汰、控制面预算。
//!
//! 每个用例都从中继的真实入口（`Hub::open` / `Hub::change` / `Hub::sweep`）或 `Room::prune`
//! 进，断言的是可观察结果：队列里剩下什么、谁还在等哪一代、磁盘上的块留没留。
//! 真轮换太贵（一次 `cipher::rotate` 要建整棵 ML-DSA 树），代次一律按 §9.2 的办法手搓 `Item`。

use super::super::catchup::{catchup_ttl, B_CONTROL, CONTROL_GRACE, MAX_CATCHUP_GENERATIONS};
use super::*;

/// 手搓一个房间：owner 是 `a`，成员是 `others`，队列照给定顺序。
fn room(others: &[char], queue: Vec<Item>) -> Room {
    let owner = "a".repeat(64);
    let mut members: BTreeSet<Id> = [owner.clone()].into();
    members.extend(others.iter().map(|c| c.to_string().repeat(64)));
    Room {
        owner,
        epoch: 3,
        last: String::new(),
        members,
        departed: Default::default(),
        tickets: Default::default(),
        seq: 0,
        queue,
        seen: Default::default(),
        touched: 0,
        // 房主视为刚刚连过：这个 helper 造的是「在期」的房间，解散判定与本文件无关。
        owner_seen: now(),
        owner_flush: now(),
    }
}

/// 一条 control 包：`who` 在第 `epoch` 代，`born` 是投递时刻。
fn packet(who: char, epoch: u64, born: u64, bytes: usize) -> Item {
    Item {
        key: format!("{who}{epoch:063x}"),
        epoch,
        control: true,
        until: born.saturating_add(catchup_ttl(DEFAULT_RETENTION)),
        bytes,
        waiting: [who.to_string().repeat(64)].into(),
        created: Some(born),
    }
}

/// 一条普通消息：`seed` 只用来凑一个不重复的 key，按 `born + 保留期` 到期。
fn cell(seed: u64, epoch: u64, born: u64, waiting: &[char]) -> Item {
    Item {
        key: format!("{seed:064x}"),
        epoch,
        control: false,
        until: born.saturating_add(DEFAULT_RETENTION),
        bytes: 8,
        waiting: waiting.iter().map(|c| c.to_string().repeat(64)).collect(),
        created: Some(born),
    }
}

/// I1 的直接断言：任何一个 (成员, 代次) 只要 M 在该代有普通条目还在等，就必须有一条 M 的该代
/// control 包。反向（包在、消息被保留期收走）不算违反。
fn assert_i1(room: &Room) {
    let packets: BTreeSet<(Id, u64)> = room
        .queue
        .iter()
        .filter(|i| i.control)
        .flat_map(|i| i.waiting.iter().map(|who| (who.clone(), i.epoch)))
        .collect();
    for item in room.queue.iter().filter(|i| !i.control) {
        for who in &item.waiting {
            assert!(
                packets.contains(&(who.clone(), item.epoch)),
                "第 {} 代的条目还在等 {who}，但这一代的 control 包已经不在了",
                item.epoch
            );
        }
    }
}

/// T1：control 包按 `created + retention + CONTROL_GRACE` 活，普通消息仍按 `created +
/// retention`。所以保留期末尾包还在，宽限一到整组就走。
#[test]
fn control_frames_outlive_the_retention_until_the_catchup_deadline() {
    let t = 1_000_000;
    let deadline = catchup_ttl(DEFAULT_RETENTION);
    assert_eq!(
        deadline,
        DEFAULT_RETENTION + CONTROL_GRACE,
        "寿命 = 保留期 + 宽限"
    );
    let mut room = room(&['b'], vec![packet('b', 2, t, 1024), cell(1, 2, t, &['b'])]);
    room.prune(t + DEFAULT_RETENTION - 1, DEFAULT_RETENTION);
    assert_eq!(room.queue.len(), 2, "保留期里两条都在");
    assert_eq!(
        room.queue[0].until,
        t + deadline,
        "control 包按 created + CATCHUP_TTL 到期"
    );
    room.prune(t + DEFAULT_RETENTION, DEFAULT_RETENTION);
    assert_eq!(
        room.queue.len(),
        1,
        "保留期到点：普通消息走，control 包还在"
    );
    assert!(room.queue[0].control, "留下来的必须是那条包");
    room.prune(t + deadline - 1, DEFAULT_RETENTION);
    assert_eq!(room.queue.len(), 1, "宽限内包还在");
    room.prune(t + deadline, DEFAULT_RETENTION);
    assert!(room.queue.is_empty(), "宽限一到包就走");
}

/// I1 的另一半：淘汰 (M, e) 不误伤同一代的其它成员——只摘 M 的等待位，别人的包一条不动，
/// 别人照样能读到该代的消息。
#[test]
fn an_evicted_generation_spares_the_other_members_of_that_epoch() {
    let t = 1_000_000;
    let mut room = room(
        &['b', 'c'],
        vec![
            packet('b', 2, t - catchup_ttl(DEFAULT_RETENTION), 8),
            packet('c', 2, t - 60, 8),
            cell(1, 2, t - 60, &['b', 'c']),
            cell(2, 2, t - 60, &['c']),
        ],
    );
    room.prune(t, DEFAULT_RETENTION);
    assert!(
        !room
            .queue
            .iter()
            .any(|i| i.control && i.waiting.contains(&"b".repeat(64))),
        "b 的包必须走"
    );
    assert!(
        room.queue
            .iter()
            .any(|i| i.control && i.waiting.contains(&"c".repeat(64))),
        "同代 c 的包不该受牵连"
    );
    let shared = room
        .queue
        .iter()
        .find(|i| i.key == format!("{:064x}", 1))
        .expect("两人都等着的那条消息还在");
    assert_eq!(shared.waiting, ["c".repeat(64)].into(), "只摘 b 的等待位");
    assert!(
        room.queue.iter().any(|i| i.key == format!("{:064x}", 2)),
        "只等 c 的消息一条不动"
    );
    assert_i1(&room);
}

/// §9.4 的第二条：control 包按「每个成员最多 MAX_CATCHUP_GENERATIONS 代」整组淘汰，不再按条数丢最老的几条。
/// 夹具是每代一个 epoch；被丢的那一代，该成员在该代的普通条目一起消失，其余代一条不少，
/// 别的成员同代不受牵连。第二段把时刻推到 CATCHUP_TTL：剩下的整代一起走。
#[test]
fn control_frames_are_evicted_per_generation_and_never_crowd_out_other_members() {
    let t = 1_000_000;
    let mut queue = Vec::new();
    let total = MAX_CATCHUP_GENERATIONS as u64 + 6;
    for epoch in 1..=total {
        queue.push(packet('b', epoch, t, 8));
        queue.push(cell(epoch, epoch, t, &['b']));
    }
    queue.push(packet('c', total, t - 60, 8));
    let mut room = room(&['b', 'c'], queue);
    room.prune(t, DEFAULT_RETENTION);
    let kept: Vec<u64> = room
        .queue
        .iter()
        .filter(|i| i.control && i.waiting.contains(&"b".repeat(64)))
        .map(|i| i.epoch)
        .collect();
    assert_eq!(
        kept,
        (7..=total).collect::<Vec<_>>(),
        "每个成员只留最新 {MAX_CATCHUP_GENERATIONS} 代"
    );
    for epoch in 1..=total - MAX_CATCHUP_GENERATIONS as u64 {
        assert!(
            !room.queue.iter().any(|i| i.epoch == epoch),
            "第 {epoch} 代整组走干净"
        );
    }
    for epoch in total - MAX_CATCHUP_GENERATIONS as u64 + 1..=total {
        assert!(
            room.queue
                .iter()
                .any(|i| i.control && i.epoch == epoch && i.waiting.contains(&"b".repeat(64))),
            "第 {epoch} 代的包还在"
        );
        assert!(
            room.queue.iter().any(|i| !i.control && i.epoch == epoch),
            "第 {epoch} 代的消息还在"
        );
    }
    assert!(
        room.queue
            .iter()
            .any(|i| i.control && i.epoch == total && i.waiting.contains(&"c".repeat(64))),
        "c 只留了一代，不受代次上限牵连"
    );
    assert_i1(&room);
    // 第二段：TTL 到点，剩下的整代一起走（消息与包同时消失）。
    room.prune(t + catchup_ttl(DEFAULT_RETENTION), DEFAULT_RETENTION);
    assert!(room.queue.is_empty(), "control 与同代消息整代一起走");
}

/// 预算触发时也只按「(成员, 代次) 整组」降级：撞上限的是包，不是消息——不出现「消息在、包
/// 不在」。年龄超过 EVICT_MIN_AGE 的组先走；都不到 10 分钟时仍然要把预算守住。
#[test]
fn a_control_budget_evicts_whole_generations_and_leaves_no_message_behind() {
    let t = 1_000_000;
    let big = (B_CONTROL / 4) as usize;
    let over_budget = |ages: [u64; 5]| {
        let mut queue = Vec::new();
        for (i, epoch) in (10..=14).enumerate() {
            queue.push(packet('b', epoch, t - ages[i], big));
            queue.push(cell(epoch, epoch, t - 60, &['b']));
        }
        room(&['b', 'c'], queue)
    };
    for ages in [[700, 650, 610, 100, 5], [5, 4, 3, 2, 1]] {
        let mut room = over_budget(ages);
        room.prune(t, DEFAULT_RETENTION);
        let left: u64 = room
            .queue
            .iter()
            .filter(|i| i.control)
            .map(|i| i.bytes as u64)
            .sum();
        assert!(left <= B_CONTROL, "control 字节必须落回预算内（{left}）");
        assert!(left > 0, "预算里剩下的最老几代不该被清空");
        let kept: Vec<u64> = room
            .queue
            .iter()
            .filter(|i| i.control)
            .map(|i| i.epoch)
            .collect();
        assert!(kept.len() < 5, "预算必须逼走至少一代");
        let oldest = 10 + 5 - kept.len() as u64;
        assert_eq!(
            kept,
            (oldest..=14).collect::<Vec<_>>(),
            "只从最老的那端整代丢"
        );
        for epoch in 10..oldest {
            assert!(
                !room.queue.iter().any(|i| i.epoch == epoch),
                "第 {epoch} 代整组走干净"
            );
        }
        for epoch in &kept {
            assert!(
                room.queue.iter().any(|i| !i.control && i.epoch == *epoch),
                "第 {epoch} 代的消息还在"
            );
        }
        assert_i1(&room);
    }
}

/// 全局 control 占比 25%：跨房间按最老优先整组让步，普通消息一条不删，也不留给普通投递去撞
/// TOTAL_FULL。
#[test]
fn the_global_control_share_degrades_control_before_normal_delivery() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("quota.json"),
        br#"{"total_bytes": 16777216}"#,
    )
    .unwrap();
    let hub = Hub::open(dir.path().to_path_buf()).unwrap();
    let t = now();
    let share = 2 * 1024 * 1024;
    {
        let mut all = hub.rooms.lock();
        for (id, who, born) in [
            ("1".repeat(64), 'b', t - 300),
            ("2".repeat(64), 'c', t - 30),
        ] {
            let mut queue = Vec::new();
            for step in 0..3 {
                queue.push(packet(who, 2 + step, born + step, share));
                queue.push(cell(step, 2 + step, t - 60, &[who]));
            }
            all.insert(
                id,
                Stored {
                    room: room(&[who, 'd'], queue),
                    signal: watch::channel(0).0,
                    io: Arc::new(Mutex::new(())),
                    sink: Sink::Journal(Journal::memory()),
                },
            );
        }
        let mut bytes = 0;
        let mut control = 0;
        for stored in all.values() {
            let figures = super::super::catchup::figures(&stored.room);
            bytes += figures.0;
            control += figures.1;
        }
        hub.used.store(bytes, Ordering::Relaxed);
        hub.used_control.store(control, Ordering::Relaxed);
    }
    hub.sweep().unwrap();
    // 12 MiB 的 control 组，上限是 16 MiB / 4 = 4 MiB：只有最年轻的两组（第 2 个房间的
    // 第 3、4 代）能留下。
    assert!(
        hub.used_control.load(Ordering::Relaxed) <= hub.total / 4,
        "全局 control 必须落回 25% 以内"
    );
    let all = hub.rooms.lock();
    let first = &all[&"1".repeat(64)].room;
    assert!(first.queue.is_empty(), "最早的三代整组走干净");
    let second = &all[&"2".repeat(64)].room;
    let kept: Vec<u64> = second
        .queue
        .iter()
        .filter(|i| i.control)
        .map(|i| i.epoch)
        .collect();
    assert_eq!(kept, vec![3, 4], "最年轻的两代留着");
    assert_eq!(
        second.queue.iter().filter(|i| !i.control).count(),
        2,
        "留下那两代的消息一条不少"
    );
    assert_i1(first);
    assert_i1(second);
}

/// control 包不占 `MAX_QUEUE` 的普通名额：1024 个名额只数普通投递。control 塞满时普通投递
/// 照旧能进——「一条普通消息投不进去」比读不到历史更糟（设计 §4.3）。
#[test]
fn control_frames_do_not_take_the_normal_message_slots() {
    let (_dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let joined = admit(&hub, &owner, &public, &room);
    let t = now();
    {
        let mut all = hub.rooms.lock();
        let queue = &mut all.get_mut(&room).unwrap().room.queue;
        for seed in 0..1000u64 {
            let mut item = cell(seed, 1, t, &[]);
            item.waiting.insert(joined.ed.clone());
            queue.push(item);
        }
        for seed in 0..100u64 {
            queue.push(Item {
                key: format!("a{seed:063x}"),
                epoch: 1,
                control: true,
                until: t + catchup_ttl(hub.retention),
                bytes: 8,
                waiting: ["b".repeat(64)].into(),
                created: Some(t),
            });
        }
    }
    let reply = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Post {
                epoch: 1,
                blob: enc(b"one more"),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok), "control 不该挤掉普通投递的名额");
}

/// §9.4 的第一条：期限上限改成「现在 + CATCHUP_TTL」（比保留期多一个宽限）；到期时同代的
/// 普通条目随该成员一起走，其它代一条不少。
#[test]
fn control_frames_expire_with_their_generation_and_spare_the_rest() {
    let (dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let joined = admit(&hub, &owner, &public, &room);
    let first = post(&hub, &room, &public.ed, b"epoch one");
    // 第二代：真轮换要再建一棵树，直接把第 2 代的包与消息塞进队列（§9.2 的做法）。
    let t = now();
    let ttl = catchup_ttl(hub.retention);
    let packets = ["c", "d"].map(|c| format!("{c}{:063x}", 2));
    let second = format!("{:064x}", 1);
    {
        let mut all = hub.rooms.lock();
        let queue = &mut all.get_mut(&room).unwrap().room.queue;
        for (key, who) in packets.iter().zip([joined.ed.clone(), public.ed.clone()]) {
            queue.push(Item {
                key: key.clone(),
                epoch: 2,
                control: true,
                until: t + ttl,
                bytes: 1024,
                waiting: [who].into(),
                created: Some(t),
            });
        }
        queue.push(Item {
            key: second.clone(),
            epoch: 2,
            control: false,
            until: t + hub.retention,
            bytes: 8,
            waiting: [joined.ed.clone()].into(),
            created: Some(t),
        });
    }
    {
        let all = hub.rooms.lock();
        for item in all[&room].room.queue.iter().filter(|i| i.control) {
            assert!(
                item.until <= t + ttl,
                "上限应当是 created + CATCHUP_TTL：{}",
                item.until
            );
            assert!(item.until > t + hub.retention, "寿命长于保留期，宽限生效");
        }
    }
    // 只把第 2 代的包拨过期限：整组走。第 2 代那条消息还年轻——它只能因为「包不在」而走。
    {
        let mut all = hub.rooms.lock();
        for item in all.get_mut(&room).unwrap().room.queue.iter_mut() {
            if item.control && item.epoch == 2 {
                item.created = Some(t - ttl - 1);
            }
        }
    }
    hub.sweep().unwrap();
    let keys = queued_keys(&hub, &room);
    for key in &packets {
        assert!(!keys.contains(key), "第 2 代的包该走了");
    }
    assert!(!keys.contains(&second), "同代消息随该成员一起走");
    assert!(keys.contains(&first), "第 1 代的消息一条不少");
    assert!(
        dir.path().join(&room).join(&first).exists(),
        "第 1 代的消息块还在"
    );
    let all = hub.rooms.lock();
    assert_eq!(
        all[&room].room.queue.iter().filter(|i| i.control).count(),
        2,
        "第 1 代的两条包还在"
    );
    assert_i1(&all[&room].room);
}

/// §9.4 的第三条（前提整体反转）：100 小时前的代已经过了 `created + CATCHUP_TTL`，control
/// 必须走，同代普通条目对该成员一起走（它凭保留期本来也已过期）；新一代的包不但留着，老格式
/// 写下的 1 小时期限还被放宽成 `created + CATCHUP_TTL`（只放宽不收窄），文件块一起清。
#[test]
fn control_frames_expire_with_their_generation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let (old_packet, old_msg) = ("c".repeat(64), "d".repeat(64));
    let (new_packet, new_msg) = ("e".repeat(64), "f".repeat(64));
    let t = now();
    let (old, new) = (t - 100 * 3600, t - 3600);
    let queue = [
        format!(r#"{{"key":"{old_packet}","epoch":1,"control":true,"until":{},"bytes":8,"waiting":["{b}"],"created":{old}}}"#, old + 3600),
        format!(r#"{{"key":"{old_msg}","epoch":1,"control":false,"until":{},"bytes":4,"waiting":["{b}"],"created":{old}}}"#, old + DAY),
        format!(r#"{{"key":"{new_packet}","epoch":2,"control":true,"until":{},"bytes":8,"waiting":["{b}"],"created":{new}}}"#, new + 3600),
        format!(r#"{{"key":"{new_msg}","epoch":2,"control":false,"until":{},"bytes":4,"waiting":["{b}"],"created":{new}}}"#, new + DAY),
    ]
    .join(",");
    let state = format!(
        r#"{{"owner":"{a}","epoch":2,"last":"","members":["{a}","{b}"],"departed":[],"tickets":{{}},"queue":[{queue}],"seen":{{}},"touched":{t}}}"#
    );
    let at = root.join(&a);
    fs::create_dir_all(&at).unwrap();
    fs::write(at.join("state"), state).unwrap();
    for key in [&old_packet, &old_msg, &new_packet, &new_msg] {
        fs::write(at.join(key), b"blob").unwrap();
    }
    let hub = Hub::open(root).unwrap();
    assert_eq!(
        queued_keys(&hub, &a),
        vec![new_packet.clone(), new_msg.clone()],
        "整代一起走：老的包与老的消息都没了，新的两条都在"
    );
    assert!(!at.join(&old_packet).exists(), "老包的文件块一起清掉");
    assert!(!at.join(&old_msg).exists(), "同代消息的文件块一起清掉");
    assert!(at.join(&new_packet).exists() && at.join(&new_msg).exists());
    let all = hub.rooms.lock();
    let packet = &all[&a].room.queue[0];
    assert_eq!(
        packet.until,
        new + catchup_ttl(hub.retention),
        "老格式的 1 小时期限被放宽成 created + CATCHUP_TTL"
    );
    assert_eq!(
        all[&a].room.queue[1].until,
        new + hub.retention,
        "普通消息的期限仍按保留期算，不被这条规则改写"
    );
    assert_i1(&all[&a].room);
}

/// 撞上限时先整代汰汰 control，而不是让普通投递去撞 `TOTAL_FULL`（设计 §4.3、裁定 §3）：
/// 全局配额已经用满、且 control 占掉四分之三时，一条普通投递仍然能进。
#[test]
fn the_control_ledger_yields_before_the_total_quota_does() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("quota.json"),
        br#"{"total_bytes": 16777216}"#,
    )
    .unwrap();
    let hub = Hub::open(dir.path().to_path_buf()).unwrap();
    let id = "3".repeat(64);
    let t = now();
    {
        let mut all = hub.rooms.lock();
        let mut queue = Vec::new();
        for epoch in 1..=6u64 {
            queue.push(packet('b', epoch, t - 700 + epoch, 2 * 1024 * 1024));
        }
        // 最新一代的四条普通消息（每条 1 MiB）：不该被控制面的让步牽连。
        for step in 0..4u64 {
            let mut item = cell(300 + step, 6, t - 60, &['b']);
            item.bytes = 1024 * 1024;
            queue.push(item);
        }
        let mut room = room(&['b'], queue);
        room.epoch = 1;
        all.insert(
            id.clone(),
            Stored {
                room,
                signal: watch::channel(0).0,
                io: Arc::new(Mutex::new(())),
                sink: Sink::Journal(Journal::memory()),
            },
        );
        // 配额刚好用满：12 MiB control + 4 MiB 消息。
        hub.used.store(16 * 1024 * 1024, Ordering::Relaxed);
        hub.used_control.store(12 * 1024 * 1024, Ordering::Relaxed);
    }
    let reply = hub
        .change(&request(
            &id,
            &"b".repeat(64),
            Command::Post {
                epoch: 1,
                blob: enc(b"one more"),
            },
        ))
        .unwrap();
    assert!(
        matches!(reply, Reply::Ok),
        "撞上限时要先汰汰 control，而不是撞 TOTAL_FULL"
    );
    let all = hub.rooms.lock();
    let room = &all[&id].room;
    let kept: Vec<u64> = room
        .queue
        .iter()
        .filter(|i| i.control)
        .map(|i| i.epoch)
        .collect();
    assert_eq!(kept, vec![5, 6], "只留预算内的最新两代（4 MiB）");
    assert_eq!(
        room.queue.iter().filter(|i| !i.control).count(),
        5,
        "四条普通消息与刚投的那条都还在"
    );
    assert!(hub.used_control.load(Ordering::Relaxed) <= hub.total / 4);
}

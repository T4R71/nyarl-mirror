use super::*;

fn request(room: &str, who: &str, cmd: Command) -> Request {
    Request {
        room: room.to_owned(),
        who: who.to_owned(),
        cmd,
        sig: String::new(),
    }
}
fn open() -> (tempfile::TempDir, Arc<Hub>) {
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub::open(dir.path().to_path_buf()).unwrap();
    (dir, hub)
}
#[test]
fn quota_file_sets_the_global_budget() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("quota.json"), br#"{"total_bytes": 4096}"#).unwrap();
    let hub = Hub::open(dir.path().to_path_buf()).unwrap();
    assert_eq!(hub.total, 4096);
}
#[test]
fn broken_quota_file_falls_back_to_the_default() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("quota.json"), b"not json").unwrap();
    let hub = Hub::open(dir.path().to_path_buf()).unwrap();
    assert_eq!(hub.total, DEFAULT_TOTAL_BYTES);
}
fn try_create(hub: &Hub) -> Result<(cipher::Keys, cipher::Public, Id)> {
    let owner = cipher::Keys::new();
    let public = owner.public();
    let room = public.room()?;
    let reply = hub.change(&request(
        &room,
        &public.ed,
        Command::Create {
            owner: public.clone(),
        },
    ))?;
    assert!(matches!(reply, Reply::Ok));
    Ok((owner, public, room))
}
fn create(hub: &Hub) -> (cipher::Keys, cipher::Public, Id) {
    try_create(hub).unwrap()
}
/// 走完邀请→申请→成员变更，把房间推到 epoch 1 并多出一个成员（投递才会进队列）。
fn admit(hub: &Hub, owner: &cipher::Keys, public: &cipher::Public, room: &str) -> cipher::Public {
    let joiner = cipher::Keys::new();
    let joined = joiner.public();
    let tag = hex::encode(nonce());
    let reply = hub
        .change(&request(
            room,
            &public.ed,
            Command::Ticket { tag: tag.clone() },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    let reply = hub
        .change(&request(
            room,
            &joined.ed,
            Command::Join {
                tag: tag.clone(),
                request: "申请".into(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    let mut members: BTreeMap<Id, cipher::Member> = BTreeMap::new();
    members.insert(
        public.ed.clone(),
        cipher::Member {
            author: public.clone(),
            chain: nonce(),
        },
    );
    members.insert(
        joined.ed.clone(),
        cipher::Member {
            author: joined.clone(),
            chain: nonce(),
        },
    );
    let packets = cipher::rotate(owner, 1, &mut members, None).unwrap();
    let reply = hub
        .change(&request(
            room,
            &public.ed,
            Command::Rotate {
                previous: 0,
                token: hex::encode(nonce()),
                add: Some((tag, joined.ed.clone())),
                remove: None,
                packets,
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    joined
}

#[test]
fn global_quota_rejects_new_post_but_accepts_normal_write() {
    let (_dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let _joined = admit(&hub, &owner, &public, &room);
    // 配额余量充足时正常投递不受影响
    let reply = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Post {
                epoch: 1,
                blob: enc(b"hello"),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    assert!(hub.used.load(Ordering::Relaxed) > 0);
    // 把全局用量推到上限：新投递必须被拒，且不得落地
    hub.used.store(hub.total - 1, Ordering::Relaxed);
    let before = hub.rooms.lock().get(&room).unwrap().room.queue.len();
    let denied = match hub.change(&request(
        &room,
        &public.ed,
        Command::Post {
            epoch: 1,
            blob: enc(b"another payload"),
        },
    )) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("配额用满时仍然接受了投递"),
    };
    assert!(denied.contains("中继总容量已满"), "{denied}");
    assert_eq!(
        hub.rooms.lock().get(&room).unwrap().room.queue.len(),
        before
    );
}

#[test]
fn create_at_capacity_recycles_an_idle_room() {
    let (dir, hub) = open();
    let ids: Vec<Id> = (0..MAX_ROOMS).map(|_| create(&hub).2).collect();
    assert_eq!(hub.rooms.lock().len(), MAX_ROOMS);
    // 刚建的空壳都还没静置满 1 小时：第 129 个建房必须被拒，不能把刚建的群顶掉。
    let err = try_create(&hub)
        .err()
        .expect("满房时建房应被拒")
        .to_string();
    assert!(err.contains("已满"), "满房时的错误文案不符：{err}");
    assert_eq!(hub.rooms.lock().len(), MAX_ROOMS);
    // 把最老的空壳拨回 1 小时前：sweep 走同一条回收判定，回收它并在磁盘上清干净。
    {
        let mut all = hub.rooms.lock();
        all.get_mut(&ids[0]).unwrap().room.touched = now() - RECYCLE_IDLE - 1;
    }
    hub.sweep().unwrap();
    assert_eq!(hub.rooms.lock().len(), MAX_ROOMS - 1);
    assert!(!hub.rooms.lock().contains_key(&ids[0]));
    assert!(!dir.path().join(&ids[0]).exists(), "回收后房间目录应被删掉");
    // 腾出的空位可以再建房（Create 的 who 换成另一把密钥也一样能建）。
    let (_, _, room) = create(&hub);
    assert_eq!(hub.rooms.lock().len(), MAX_ROOMS);
    assert!(hub.rooms.lock().contains_key(&room));
}

/// H6a：同一创建者最多同时持有 8 个未回收房间，第 9 个建房被拒；换一个创建者仍可建。
/// 注：线上房间 id 由创建者身份密钥唯一确定（`cipher::Public::room`），一个 who 实际上
/// 只可能有一个房间；这里直接摆 8 个同 owner 的房间，单测缴费配额这道判定本身。
#[test]
fn create_quota_limits_one_creator_to_eight_rooms() {
    let (_dir, hub) = open();
    let owner = cipher::Keys::new();
    let public = owner.public();
    {
        let mut all = hub.rooms.lock();
        for i in 0..MAX_ROOMS_PER_CREATOR {
            let room = Room {
                owner: public.ed.clone(),
                epoch: 0,
                last: String::new(),
                members: [public.ed.clone()].into(),
                departed: Default::default(),
                tickets: Default::default(),
                queue: vec![],
                seen: Default::default(),
                touched: now(),
            };
            all.insert(
                format!("{:064x}", i + 1),
                Stored {
                    room,
                    signal: watch::channel(0).0,
                    io: Arc::new(Mutex::new(())),
                },
            );
        }
    }
    let room = public.room().unwrap();
    let err = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Create {
                owner: public.clone(),
            },
        ))
        .err()
        .expect("第 9 个房间应被拒")
        .to_string();
    assert!(err.contains("配额已满"), "配额错误文案不符：{err}");
    assert_eq!(hub.rooms.lock().len(), MAX_ROOMS_PER_CREATOR);
    // 换一个创建者（新建的密钥）仍然可以建房。
    let (_, _, fresh) = create(&hub);
    assert!(hub.rooms.lock().contains_key(&fresh));
}

#[test]
fn recyclable_only_when_no_confirmed_member_and_idle_an_hour() {
    let t = now();
    let owner = "a".repeat(64);
    let base = Room {
        owner: owner.clone(),
        epoch: 0,
        last: String::new(),
        members: [owner].into(),
        departed: Default::default(),
        tickets: Default::default(),
        queue: vec![],
        seen: Default::default(),
        touched: t,
    };
    // 刚建的壳：还没静置满 1 小时，不收。
    assert!(!recyclable(&base, t, DEFAULT_RETENTION));
    // 静置满 1 小时的壳：收。
    let mut idle = base.clone();
    idle.touched = t - RECYCLE_IDLE - 1;
    assert!(recyclable(&idle, t, DEFAULT_RETENTION));
    // 有未过期票据：不收。
    let mut live_ticket = idle.clone();
    live_ticket.tickets.insert(
        "b".repeat(64),
        Ticket {
            until: t + 600,
            claim: None,
        },
    );
    assert!(!recyclable(&live_ticket, t, DEFAULT_RETENTION));
    // 票据已过期：又算空壳，收。
    let mut expired = idle.clone();
    expired.tickets.insert(
        "b".repeat(64),
        Ticket {
            until: t.saturating_sub(1),
            claim: None,
        },
    );
    assert!(recyclable(&expired, t, DEFAULT_RETENTION));
    // 有已确认成员（入群、推进到 epoch 1）：不收。
    let mut joined = idle.clone();
    joined.epoch = 1;
    joined.members.insert("c".repeat(64));
    assert!(!recyclable(&joined, t, DEFAULT_RETENTION));
    // 队列里还有未确认的投递：不收。
    let mut queued = idle.clone();
    queued.queue.push(Item {
        key: "d".repeat(64),
        epoch: 1,
        control: false,
        until: t + 600,
        bytes: 8,
        waiting: ["c".repeat(64)].into(),
        created: Some(t),
    });
    assert!(!recyclable(&queued, t, DEFAULT_RETENTION));
    // epoch 仍是 0，但名册里多了人：照样不收（只认「没有已确认成员」，不认代数）。
    let mut other_member = idle.clone();
    other_member.members.insert("c".repeat(64));
    assert!(!recyclable(&other_member, t, DEFAULT_RETENTION));
}

/// H13：正常空闲（等待者少）不得被驱逐，正常用户不会看到任何连接关闭。
#[tokio::test]
async fn eviction_is_silent_below_the_soft_limit() {
    let (_dir, hub) = open();
    let mut waiting = vec![];
    for _ in 0..WAITERS_SOFT_MAX - 1 {
        waiting.push(hub.register_waiter().1);
    }
    assert_eq!(hub.evict_waiters(), 0);
    assert_eq!(hub.waiters.lock().len(), WAITERS_SOFT_MAX - 1);
    for wake in &waiting {
        let woke = tokio::time::timeout(std::time::Duration::from_millis(20), wake.notified())
            .await
            .is_ok();
        assert!(!woke, "未达阈值时不应驱逐任何等待者");
    }
}

/// H13：等待者压满许可时，按登记先后驱逐最老的若干个，只降到阈值以下，其余不动。
#[tokio::test]
async fn eviction_notifies_the_oldest_down_to_the_target() {
    let (_dir, hub) = open();
    let mut waiting = vec![];
    for _ in 0..WAITERS_SOFT_MAX {
        waiting.push(hub.register_waiter());
    }
    let kicked = hub.evict_waiters();
    assert_eq!(kicked, WAITERS_SOFT_MAX - WAITERS_EVICT_TO);
    assert_eq!(hub.waiters.lock().len(), WAITERS_EVICT_TO);
    let probe = std::time::Duration::from_millis(20);
    for (i, (id, wake)) in waiting.iter().enumerate() {
        let woke = tokio::time::timeout(probe, wake.notified()).await.is_ok();
        assert_eq!(woke, i < kicked, "第 {id} 个等待者的驱逐结果不符");
    }
    // 已降到目标值：再次调用不再驱逐
    assert_eq!(hub.evict_waiters(), 0);
}
/// L28：control 包有期限——到点由 sweep 从内存和磁盘上清掉，普通消息一条不少；
/// 过期之后连 peek 都不该再把它取出来。
#[test]
fn control_items_expire_on_sweep_and_normal_messages_survive() {
    let (dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let joined = admit(&hub, &owner, &public, &room);
    // 一次轮换给两位成员各留一条成员更新包，期限是 CONTROL_TTL 而不是保留期
    let control: Vec<Id> = {
        let all = hub.rooms.lock();
        let queue = &all.get(&room).unwrap().room.queue;
        assert_eq!(queue.len(), 2, "此时队列里只有两条成员更新包");
        let now = now();
        for item in queue.iter().filter(|i| i.control) {
            assert!(
                item.until <= now + CONTROL_TTL,
                "control 包的期限仍是 {} 秒，没有收成 CONTROL_TTL",
                item.until - now
            );
        }
        queue
            .iter()
            .filter(|i| i.control)
            .map(|i| i.key.clone())
            .collect()
    };
    // 房主再投一条普通消息：它按保留期保留
    hub.change(&request(
        &room,
        &public.ed,
        Command::Post {
            epoch: 1,
            blob: enc(b"hello"),
        },
    ))
    .unwrap();
    // 把成员更新包拨到过期（普通消息不动）：peek 不该再取出它们
    {
        let mut all = hub.rooms.lock();
        let stored = all.get_mut(&room).unwrap();
        for item in &mut stored.room.queue {
            if item.control {
                item.until = now() - 1;
            }
        }
    }
    let (reply, _changed) = hub
        .peek(&request(&room, &joined.ed, Command::Next))
        .unwrap();
    assert!(
        matches!(reply, Some(Reply::Entry { control: false, .. })),
        "过期的成员更新包不该再被取出来"
    );
    // sweep 之后内存里只剩普通消息，磁盘上的 control 包文件也一并清掉
    hub.sweep().unwrap();
    let normal: Vec<Id> = {
        let all = hub.rooms.lock();
        let queue = &all.get(&room).unwrap().room.queue;
        assert!(queue.iter().all(|i| !i.control), "到点必须扫干净");
        queue.iter().map(|i| i.key.clone()).collect()
    };
    assert_eq!(normal.len(), 1, "普通消息应当原样留着");
    assert!(dir.path().join(&room).join(&normal[0]).exists());
    for key in &control {
        assert!(
            !dir.path().join(&room).join(key).exists(),
            "过期的成员更新包文件应当被删掉"
        );
    }
}

/// L28：单房的 control 包有数量上限——只留最新的 MAX_CONTROL 条，正常消息一条不动。
#[test]
fn control_items_are_capped_and_never_crowd_out_normal_messages() {
    let t = now();
    let owner = "a".repeat(64);
    let member = "b".repeat(64);
    let normal = |key: String| Item {
        key,
        epoch: 1,
        control: false,
        until: t + DAY,
        bytes: 8,
        waiting: [member.clone()].into(),
        created: Some(t),
    };
    let mut room = Room {
        owner: owner.clone(),
        epoch: 1,
        last: String::new(),
        members: [owner.clone(), member.clone()].into(),
        departed: Default::default(),
        tickets: Default::default(),
        queue: vec![normal("f".repeat(64))],
        seen: Default::default(),
        touched: t,
    };
    for i in 0..MAX_CONTROL + 8 {
        room.queue.push(Item {
            key: format!("{i:064x}"),
            epoch: 1,
            control: true,
            until: t + CONTROL_TTL,
            bytes: 8,
            waiting: [member.clone()].into(),
            created: Some(t),
        });
    }
    room.queue.push(normal("0".repeat(64)));
    room.prune(t, DEFAULT_RETENTION);
    let kept: Vec<Id> = room
        .queue
        .iter()
        .filter(|i| i.control)
        .map(|i| i.key.clone())
        .collect();
    let expected: Vec<Id> = (8..MAX_CONTROL + 8).map(|i| format!("{i:064x}")).collect();
    assert_eq!(kept, expected, "留最新的一批，最老的 8 条先丢");
    assert!(
        room.queue.iter().any(|i| i.key == "f".repeat(64)),
        "上限只针对 control 包，普通消息不动"
    );
    assert!(room.queue.iter().any(|i| i.key == "0".repeat(64)));
    // 到点之后 control 包全清，普通消息（保留期）一条不少
    room.prune(t + CONTROL_TTL + 1, DEFAULT_RETENTION);
    assert!(room.queue.iter().all(|i| !i.control), "到点必须清干净");
    assert_eq!(room.queue.len(), 2, "两条普通消息都还在");
}

/// 投一条普通消息，返回它在中继上的 key（内容寻址 = 密文的摘要）。
fn post(hub: &Hub, room: &str, who: &str, data: &[u8]) -> Id {
    let blob = enc(data);
    let reply = hub
        .change(&request(
            room,
            who,
            Command::Post {
                epoch: 1,
                blob: blob.clone(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    id(blob.as_bytes())
}
/// 把一条投递的出生时刻往前拨 `secs` 秒。到期时间每轮按出生时刻现算，所以只动 `created`。
fn age(hub: &Hub, room: &str, key: &str, secs: u64) {
    let mut all = hub.rooms.lock();
    let item = all
        .get_mut(room)
        .expect("房间不存在")
        .room
        .queue
        .iter_mut()
        .find(|i| &i.key == key)
        .expect("投递不存在");
    let born = item.born().saturating_sub(secs);
    item.created = Some(born);
}
/// 队列里现有的 key，按队列顺序。
fn queued_keys(hub: &Hub, room: &str) -> Vec<Id> {
    let all = hub.rooms.lock();
    all.get(room)
        .expect("房间不存在")
        .room
        .queue
        .iter()
        .map(|i| i.key.clone())
        .collect()
}
/// 房间目录里的文件名（排序，含 `state`）。
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// 保留期来自 quota.json 的 `retention_hours`：缺省 24 小时；写了 0、负数、字符串、超过一年
/// 都回落缺省。两项互不牵连：retention_hours 写坏不带坏 total_bytes。
#[test]
fn retention_hours_comes_from_the_quota_file_and_falls_back_when_invalid() {
    let open_with = |text: &str| {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("quota.json"), text).unwrap();
        let hub = Hub::open(dir.path().to_path_buf()).unwrap();
        (dir, hub.total, hub.retention)
    };
    let (_d, total, retention) = open_with(r#"{"total_bytes": 4096, "retention_hours": 5}"#);
    assert_eq!((total, retention), (4096, 5 * 3600));
    // 只写了 total_bytes 的老文件：保留期取缺省，升级不要求改配置。
    for text in [
        r#"{"total_bytes": 4096}"#,
        r#"{"total_bytes": 4096, "retention_hours": 0}"#,
        r#"{"total_bytes": 4096, "retention_hours": -1}"#,
        r#"{"total_bytes": 4096, "retention_hours": "24"}"#,
        r#"{"total_bytes": 4096, "retention_hours": 8761}"#,
    ] {
        let (_d, total, retention) = open_with(text);
        assert_eq!(
            total, 4096,
            "{text}：total_bytes 不该被 retention_hours 带坏"
        );
        assert_eq!(retention, DEFAULT_RETENTION, "{text}：应当回落 24 小时");
    }
    // 整份解析不了：两项都按缺省。
    let (_d, total, retention) = open_with("not json");
    assert_eq!((total, retention), (DEFAULT_TOTAL_BYTES, DEFAULT_RETENTION));
}

/// 保留期边界：差一秒到期留着，刚好到期（`until == now`）就删。期限按「出生时刻 + 当前
/// 保留期」现算，所以保留期改长能把既有消息救回来、改短会提前删掉。
#[test]
fn a_message_cell_expires_exactly_at_the_retention_edge() {
    let t = 1_000_000;
    let owner = "a".repeat(64);
    let room = |created: u64| Room {
        owner: owner.clone(),
        epoch: 1,
        last: String::new(),
        members: [owner.clone(), "b".repeat(64)].into(),
        departed: Default::default(),
        tickets: Default::default(),
        queue: vec![Item {
            key: "c".repeat(64),
            epoch: 1,
            control: false,
            until: created + DAY,
            bytes: 8,
            waiting: ["b".repeat(64)].into(),
            created: Some(created),
        }],
        seen: Default::default(),
        touched: t,
    };
    let mut not_yet = room(t);
    not_yet.prune(t + DEFAULT_RETENTION - 1, DEFAULT_RETENTION);
    assert_eq!(not_yet.queue.len(), 1, "差一秒到期不该删");
    let mut edge = room(t);
    edge.prune(t + DEFAULT_RETENTION, DEFAULT_RETENTION);
    assert!(edge.queue.is_empty(), "刚好到期必须删掉");
    let mut longer = room(t);
    longer.prune(t + DEFAULT_RETENTION + 1, DEFAULT_RETENTION * 2);
    assert_eq!(longer.queue.len(), 1, "保留期改长之后既有消息还能读到");
    let mut shorter = room(t);
    shorter.prune(t + DEFAULT_RETENTION / 2, DEFAULT_RETENTION / 2);
    assert!(shorter.queue.is_empty(), "保留期改短之后按新的算");
}

/// 到期的 cell 连同自己的文件块一起删；没到期的 cell 的块一条不少。
#[test]
fn an_expired_cell_takes_only_its_own_file_block_with_it() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("quota.json"),
        br#"{"total_bytes": 1048576, "retention_hours": 2}"#,
    )
    .unwrap();
    let hub = Hub::open(dir.path().to_path_buf()).unwrap();
    assert_eq!(hub.retention, 2 * 3600);
    let (owner, public, room) = create(&hub);
    let _joined = admit(&hub, &owner, &public, &room);
    let old = post(&hub, &room, &public.ed, b"old");
    let fresh = post(&hub, &room, &public.ed, b"fresh");
    let at = dir.path().join(&room);
    assert!(at.join(&old).exists() && at.join(&fresh).exists());
    age(&hub, &room, &old, hub.retention - 60);
    hub.sweep().unwrap();
    assert!(at.join(&old).exists(), "还差 60 秒到期的 cell 不该被删");
    age(&hub, &room, &old, 60);
    hub.sweep().unwrap();
    assert!(!at.join(&old).exists(), "到期的 cell 的文件块应当一起删掉");
    assert!(at.join(&fresh).exists(), "另一条 cell 的文件块不该被牵连");
    let left = queued_keys(&hub, &room);
    assert!(!left.contains(&old), "到期的 cell 不该再留在队列里");
    assert!(left.contains(&fresh), "没到期的 cell 必须留着");
}

/// 同一个文件块被两条 cell 引用（内容寻址下同一条密文被重投）：一条到期时块必须留着，
/// 否则另一条 cell 永远读不到内容、队列会一直停在它上面；最后一条引用没了块才删。
#[test]
fn a_blob_still_referenced_by_a_live_cell_is_never_deleted() {
    let (dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let _joined = admit(&hub, &owner, &public, &room);
    let key = post(&hub, &room, &public.ed, b"same ciphertext");
    // 队列里再挂一条同 key 的引用（`Post` 会按内容去重，所以这里直接把第二条塞进去）。
    {
        let mut all = hub.rooms.lock();
        let stored = all.get_mut(&room).unwrap();
        let mut dup = stored.room.queue.last().unwrap().clone();
        dup.created = Some(now());
        stored.room.queue.push(dup);
    }
    let at = dir.path().join(&room);
    assert!(at.join(&key).exists());
    age(&hub, &room, &key, DEFAULT_RETENTION + 60);
    hub.sweep().unwrap();
    assert!(at.join(&key).exists(), "还被另一条 cell 引用的文件块不能删");
    assert_eq!(
        queued_keys(&hub, &room)
            .iter()
            .filter(|other| **other == key)
            .count(),
        1,
        "只该删掉到期的那一条引用"
    );
    age(&hub, &room, &key, DEFAULT_RETENTION + 60);
    hub.sweep().unwrap();
    assert!(!at.join(&key).exists(), "最后一条引用没了，块才跟着删");
    assert!(queued_keys(&hub, &room).iter().all(|other| *other != key));
}

/// 保留期不碰 control 帧：出生在 100 小时前、却还没到自己写入时定下的 CONTROL_TTL 的成员
/// 更新包照旧留着（文件和队列都在）；同样岁数的普通消息按保留期删掉。
#[test]
fn the_retention_window_never_expires_control_frames() {
    let (dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let _joined = admit(&hub, &owner, &public, &room);
    let normal = post(&hub, &room, &public.ed, b"normal");
    {
        let mut all = hub.rooms.lock();
        let old = now() - 100 * 3600;
        for item in &mut all.get_mut(&room).unwrap().room.queue {
            item.created = Some(old);
        }
    }
    hub.sweep().unwrap();
    let left = queued_keys(&hub, &room);
    assert!(!left.contains(&normal), "同样岁数的普通消息按保留期该删");
    assert_eq!(left.len(), 2, "两条成员更新包都得留着");
    let at = dir.path().join(&room);
    let all = hub.rooms.lock();
    for item in &all.get(&room).unwrap().room.queue {
        assert!(item.control, "剩下的必须都是 control 包");
        assert!(item.until > now(), "期限仍按 CONTROL_TTL 走，不叠加保留期");
        assert!(at.join(&item.key).exists(), "control 包的文件块也得留着");
    }
}

/// 升级路径：老状态文件里没有 `created`，按 `until - DAY` 反推出出生时刻。既有投递一件都不能
/// 在升级后的第一轮 sweep 里被清掉（老规则下它们都还不到 24 小时，反推出来的年龄必然小于
/// 24 小时，也就是还没到缺省保留期），保留期从它们的真实出生时刻开始算。
#[test]
fn a_state_file_without_created_is_read_as_until_minus_a_day() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let room = "a".repeat(64);
    let member = "b".repeat(64);
    let key = "c".repeat(64);
    let until = now() + 3600;
    // 老版本写下的 state：`Item` 里没有 `created` 这一项。
    let legacy = format!(
        r#"{{"owner":"{room}","epoch":1,"last":"","members":["{room}","{member}"],"departed":[],"tickets":{{}},"queue":[{{"key":"{key}","epoch":1,"control":false,"until":{until},"bytes":4,"waiting":["{member}"]}}],"seen":{{}},"touched":{}}}"#,
        now()
    );
    let at = root.join(&room);
    fs::create_dir_all(&at).unwrap();
    fs::write(at.join("state"), legacy).unwrap();
    fs::write(at.join(&key), b"blob").unwrap();
    let hub = Hub::open(root).unwrap();
    assert_eq!(
        queued_keys(&hub, &room),
        vec![key.clone()],
        "升级不该清掉既有投递"
    );
    assert!(at.join(&key).exists(), "对应的文件块也得留着");
    let all = hub.rooms.lock();
    let item = &all.get(&room).unwrap().room.queue[0];
    assert_eq!(item.born(), until - DAY, "出生时刻按 until - DAY 反推");
    assert_eq!(
        item.until,
        until - DAY + DEFAULT_RETENTION,
        "期限按当前保留期重算"
    );
}

/// 重启后 sweep 幂等：装载时那一轮 sweep 与之后的每一轮都不再改变磁盘；`state` 一个字都不变。
#[test]
fn the_retention_sweep_is_idempotent_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let hub = Hub::open(root.clone()).unwrap();
    let (owner, public, room) = create(&hub);
    let _joined = admit(&hub, &owner, &public, &room);
    let old = post(&hub, &room, &public.ed, b"old");
    let fresh = post(&hub, &room, &public.ed, b"fresh");
    age(&hub, &room, &old, DEFAULT_RETENTION + 60);
    hub.sweep().unwrap();
    let at = root.join(&room);
    let first = listing(&at);
    let state = fs::read(at.join("state")).unwrap();
    assert!(!at.join(&old).exists() && at.join(&fresh).exists());
    drop(hub);
    // 重启：装载末尾自带一轮 sweep，到期的那条不能复活，也不能多删。
    let hub = Hub::open(root.clone()).unwrap();
    assert_eq!(listing(&at), first, "重启后的 sweep 不该再删任何东西");
    assert_eq!(
        fs::read(at.join("state")).unwrap(),
        state,
        "状态文件也不该被改写"
    );
    hub.sweep().unwrap();
    assert_eq!(listing(&at), first, "再扫一轮仍然幂等");
    assert_eq!(queued_keys(&hub, &room).contains(&fresh), true);
}

/// 退群（departed）之后被重新邀请的设备：`add` 分支必须把退群标记清掉。不写的话它永远被判成
/// 不活跃——投递一条都轮不到它，每次长轮询只收到 `Reply::Removed`，重新入群等于没入。
#[test]
fn a_reinvited_device_stops_being_departed_and_receives_messages() {
    let (_dir, hub) = open();
    let (owner, public, room) = create(&hub);
    // 第一位成员：邀请 → 申请 → 轮换到 epoch 1。成员链留在手里，重新邀请时还要再轮换一次。
    let joiner = cipher::Keys::new();
    let joined = joiner.public();
    let mut members: BTreeMap<Id, cipher::Member> = [
        (
            public.ed.clone(),
            cipher::Member {
                author: public.clone(),
                chain: nonce(),
            },
        ),
        (
            joined.ed.clone(),
            cipher::Member {
                author: joined.clone(),
                chain: nonce(),
            },
        ),
    ]
    .into();
    let first = hex::encode(nonce());
    hub.change(&request(
        &room,
        &public.ed,
        Command::Ticket { tag: first.clone() },
    ))
    .unwrap();
    let reply = hub
        .change(&request(
            &room,
            &joined.ed,
            Command::Join {
                tag: first.clone(),
                request: "申请".into(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    let packets = cipher::rotate(&owner, 1, &mut members, None).unwrap();
    let reply = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Rotate {
                previous: 0,
                token: hex::encode(nonce()),
                add: Some((first, joined.ed.clone())),
                remove: None,
                packets,
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    // 退群：这台设备被标成不活跃
    let reply = hub
        .change(&request(&room, &joined.ed, Command::Depart))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    assert!(hub
        .rooms
        .lock()
        .get(&room)
        .unwrap()
        .room
        .departed
        .contains(&joined.ed));
    // 重新邀请同一台设备（who 不变）：房主开票、设备申请、房主放行
    let again = hex::encode(nonce());
    hub.change(&request(
        &room,
        &public.ed,
        Command::Ticket { tag: again.clone() },
    ))
    .unwrap();
    let reply = hub
        .change(&request(
            &room,
            &joined.ed,
            Command::Join {
                tag: again.clone(),
                request: "申请".into(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok), "退群之后重新申请应当被收下");
    let packets = cipher::rotate(&owner, 2, &mut members, None).unwrap();
    let reply = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Rotate {
                previous: 1,
                token: hex::encode(nonce()),
                add: Some((again, joined.ed.clone())),
                remove: None,
                packets,
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok), "退过群的设备重名加入应当放行");
    assert!(
        !hub.rooms
            .lock()
            .get(&room)
            .unwrap()
            .room
            .departed
            .contains(&joined.ed),
        "重新邀请之后退群标记必须清掉"
    );
    // 房主投一条消息：重新入群的设备照旧能收到，而不是 Removed
    let blob = enc(b"welcome back");
    hub.change(&request(
        &room,
        &public.ed,
        Command::Post {
            epoch: 2,
            blob: blob.clone(),
        },
    ))
    .unwrap();
    let want = id(blob.as_bytes());
    for _ in 0..8 {
        let (reply, _changed) = hub
            .peek(&request(&room, &joined.ed, Command::Next))
            .unwrap();
        match reply.expect("重新入群的设备应当还能收到投递") {
            // 两次轮换留下的成员更新包都在队列里：确认掉，接着往下取
            Reply::Entry {
                key, control: true, ..
            } => {
                let reply = hub
                    .change(&request(&room, &joined.ed, Command::Ack { key }))
                    .unwrap();
                assert!(matches!(reply, Reply::Ok));
            }
            Reply::Entry {
                key,
                control: false,
                ..
            } => {
                assert_eq!(key, want, "收到的应当是房主刚投的那条消息");
                return;
            }
            Reply::Removed => panic!("重新邀请之后不该再收到 Removed"),
            _ => panic!("重新入群之后不该收到这类回复"),
        }
    }
    panic!("成员更新包确认完之后应当能取到那条普通消息");
}

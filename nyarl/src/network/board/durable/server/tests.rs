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
    fn admit(
        hub: &Hub,
        owner: &cipher::Keys,
        public: &cipher::Public,
        room: &str,
    ) -> cipher::Public {
        let joiner = cipher::Keys::new();
        let joined = joiner.public();
        let tag = hex::encode(nonce());
        let reply = hub
            .change(&request(room, &public.ed, Command::Ticket { tag: tag.clone() }))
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
        assert_eq!(hub.rooms.lock().get(&room).unwrap().room.queue.len(), before);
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
        assert!(
            !dir.path().join(&ids[0]).exists(),
            "回收后房间目录应被删掉"
        );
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
        assert!(!recyclable(&base, t));
        // 静置满 1 小时的壳：收。
        let mut idle = base.clone();
        idle.touched = t - RECYCLE_IDLE - 1;
        assert!(recyclable(&idle, t));
        // 有未过期票据：不收。
        let mut live_ticket = idle.clone();
        live_ticket.tickets.insert(
            "b".repeat(64),
            Ticket {
                until: t + 600,
                claim: None,
            },
        );
        assert!(!recyclable(&live_ticket, t));
        // 票据已过期：又算空壳，收。
        let mut expired = idle.clone();
        expired.tickets.insert(
            "b".repeat(64),
            Ticket {
                until: t.saturating_sub(1),
                claim: None,
            },
        );
        assert!(recyclable(&expired, t));
        // 有已确认成员（入群、推进到 epoch 1）：不收。
        let mut joined = idle.clone();
        joined.epoch = 1;
        joined.members.insert("c".repeat(64));
        assert!(!recyclable(&joined, t));
        // 队列里还有未确认的投递：不收。
        let mut queued = idle.clone();
        queued.queue.push(Item {
            key: "d".repeat(64),
            epoch: 1,
            control: false,
            until: t + 600,
            bytes: 8,
            waiting: ["c".repeat(64)].into(),
        });
        assert!(!recyclable(&queued, t));
        // epoch 仍是 0，但名册里多了人：照样不收（只认「没有已确认成员」，不认代数）。
        let mut other_member = idle.clone();
        other_member.members.insert("c".repeat(64));
        assert!(!recyclable(&other_member, t));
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
        // 一次轮换给两位成员各留一条成员更新包，期限是 CONTROL_TTL 而不是 DAY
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
            queue.iter().filter(|i| i.control).map(|i| i.key.clone()).collect()
        };
        // 房主再投一条普通消息：它按 DAY 保留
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
        let (reply, _changed) = hub.peek(&request(&room, &joined.ed, Command::Next)).unwrap();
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
            });
        }
        room.queue.push(normal("0".repeat(64)));
        room.prune(t);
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
        // 到点之后 control 包全清，普通消息（DAY）一条不少
        room.prune(t + CONTROL_TTL + 1);
        assert!(room.queue.iter().all(|i| !i.control), "到点必须清干净");
        assert_eq!(room.queue.len(), 2, "两条普通消息都还在");
    }

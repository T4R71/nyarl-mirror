//! 第 8 步（中继侧）的验收：单条消息的写入字节与 fsync、`seen` 环灌满后的写入、重启逐字段等价、
//! v6 迁移与失败保留。
//!
//! 数字来自测试专用的 `IoStats`（`server/journal.rs` 的 `counters`，按线程记账），按「清零 →
//! 做一次动作 → 取数」量单个动作的成本；带 `--nocapture` 时打印实测值。

use super::*;
// 测试模块自己叫 `journal`，会和 `server::journal` 撞名，所以用全路径把 `IoStats` 引进来。
use crate::network::board::durable::server::journal::counters;

/// 把名册撑到 `extra + 1` 人：每次邀请 → 申请 → 轮换，与真实入群走同一条路径。
fn grow(
    hub: &Hub,
    owner: &cipher::Keys,
    public: &cipher::Public,
    room: &str,
    extra: usize,
) -> Vec<cipher::Public> {
    let mut members: BTreeMap<Id, cipher::Member> = [(
        public.ed.clone(),
        cipher::Member {
            author: public.clone(),
            chain: nonce(),
        },
    )]
    .into();
    let mut joined = vec![public.clone()];
    for _ in 0..extra {
        let joiner = cipher::Keys::new();
        let fresh = joiner.public();
        let tag = hex::encode(nonce());
        hub.change(&request(
            room,
            &public.ed,
            Command::Ticket {
                tag: tag.clone(),
                ttl_secs: DEFAULT_TTL,
            },
        ))
        .unwrap();
        let reply = hub
            .change(&request(
                room,
                &fresh.ed,
                Command::Join {
                    tag: tag.clone(),
                    request: "申请".into(),
                },
            ))
            .unwrap();
        assert!(matches!(reply, Reply::Ok));
        members.insert(
            fresh.ed.clone(),
            cipher::Member {
                author: fresh.clone(),
                chain: nonce(),
            },
        );
        let previous = epoch(hub, room);
        let packets = cipher::rotate(owner, previous + 1, &mut members, None).unwrap();
        let reply = hub
            .change(&request(
                room,
                &public.ed,
                Command::Rotate {
                    previous,
                    token: hex::encode(nonce()),
                    add: Some((tag, fresh.ed.clone())),
                    remove: None,
                    packets,
                },
            ))
            .unwrap();
        assert!(matches!(reply, Reply::Ok));
        joined.push(fresh);
    }
    joined
}

/// 按房间当前的代次投一条消息，返回它的 key。
fn post_now(hub: &Hub, room: &str, who: &str, data: &[u8]) -> Id {
    let blob = enc(data);
    let reply = hub
        .change(&request(
            room,
            who,
            Command::Post {
                epoch: epoch(hub, room),
                blob: blob.clone(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok), "投递应当被接受");
    id(blob.as_bytes())
}

/// 房间当前用着的那一卷日志的文件名。
fn current_journal(dir: &Path) -> String {
    let names = journals(dir);
    assert_eq!(names.len(), 1, "同一时刻只该有一卷日志：{names:?}");
    names.into_iter().next().unwrap()
}

fn epoch(hub: &Hub, room: &str) -> u64 {
    hub.rooms.lock().get(room).expect("房间不存在").room.epoch
}

/// 房间目录里现有几卷日志。
fn journals(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("journal-") && name.ends_with(".log"))
        .collect();
    names.sort();
    names
}

/// 8 人房一条消息：1 份 blob + 1 条 66 B 的 `Post` 记录 + 1 次 `sync`；7 条回执共 294 B、合计 1 次
/// `sync`。对照 §6.2（中继 ≤ 19 KB、≤ 3 次 fsync）与现树（8 人满员 9 次整房写、seen 满载时
/// 单次 5.24 MB）。
#[test]
fn a_post_in_an_eight_person_room_costs_one_blob_plus_66_bytes() {
    let (_dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let members = grow(&hub, &owner, &public, &room, 7);
    assert_eq!(members.len(), 8);
    let at = hub.root.join(&room);
    let blob = enc(b"hello 8p");
    let key = id(blob.as_bytes());
    let epoch = epoch(&hub, &room);

    counters::take();
    let reply = hub
        .change(&request(
            &room,
            &public.ed,
            Command::Post {
                epoch,
                blob: blob.clone(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    let post = counters::take();
    println!(
        "8 人房 Post：blob {} B + 日志 {} B（{} 次追加），文件写 {} 次共 {} B，sync {} 次，state 重写 {} 次",
        blob.len(),
        post.append_bytes,
        post.appends,
        post.files,
        post.file_bytes,
        post.syncs,
        post.snapshots
    );
    assert_eq!(post.appends, 1, "一条 Post 只追加一次");
    assert_eq!(post.append_bytes, 66, "Post 记录 66 B");
    assert_eq!(post.syncs, 1, "Post 必须同步落盘后才回 Ok");
    assert_eq!(post.snapshots, 0, "热路径不重写 state.json");
    assert_eq!(post.files, 1, "只有那份 blob 是整文件写");
    assert_eq!(post.file_bytes, blob.len());

    // 7 位成员各确认一次：每人 42 B、合计一次 sync，最后一条把内容块一起摘掉。
    counters::take();
    for member in &members[1..] {
        let reply = hub
            .change(&request(
                &room,
                &member.ed,
                Command::Ack { key: key.clone() },
            ))
            .unwrap();
        assert!(matches!(reply, Reply::Ok));
    }
    let acks = counters::take();
    println!(
        "8 人房 7 条 Ack：日志 {} B（{} 次追加），sync {} 次，state 重写 {} 次",
        acks.append_bytes, acks.appends, acks.syncs, acks.snapshots
    );
    assert_eq!(acks.appends, 7);
    assert_eq!(acks.append_bytes, 7 * 42, "Ack 记录 42 B，与人数无关");
    assert!(acks.syncs <= 1, "回执攒批：7 条最多一次 sync");
    assert_eq!(acks.snapshots, 0, "回执不重写 state.json");
    assert!(
        post.append_bytes + acks.append_bytes <= 128 + 7 * 42,
        "一整条消息的日志字节数不超过 §6.2 的 19 KB 量级"
    );
    assert!(post.syncs + acks.syncs <= 3, "一整条消息 ≤ 3 次 fsync");
    assert!(!at.join(&key).exists(), "全部确认后内容块应当删掉");
}

/// `seen` 环灌满 8192 条之后再发一条：写入字节与 fsync 一次不变，`state.json` 一个字节都不动。
///
/// 这一条就是现树「seen 满载时每条 Ack 重写 5.24 MB」的回归门禁。
#[test]
fn a_full_seen_ring_does_not_change_the_cost_of_a_post() {
    let (_dir, hub) = open();
    let (owner, public, room) = create(&hub);
    let members = grow(&hub, &owner, &public, &room, 1);
    let at = hub.root.join(&room);
    {
        let mut all = hub.rooms.lock();
        let stored = all.get_mut(&room).unwrap();
        for i in 0..state::SEEN_RING {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            stored.room.seen.push(key);
        }
        assert_eq!(stored.room.seen.len(), state::SEEN_RING, "环已灌满");
    }
    let before = fs::read(at.join(state::META)).unwrap();
    // 现树里这一份「带 8192 条 seen 的整房 JSON」有多大：环的十六进制就已经这么长。
    let full = serde_json::to_vec(&state::Meta::of(
        &hub.rooms.lock().get(&room).unwrap().room,
        1,
    ))
    .unwrap();
    let epoch = epoch(&hub, &room);

    counters::take();
    let blob = enc(b"after the ring is full");
    hub.change(&request(&room, &public.ed, Command::Post { epoch, blob }))
        .unwrap();
    let post = counters::take();
    println!(
        "环灌满后一条 Post：日志 {} B，sync {} 次，state 重写 {} 次；同状态的整份 JSON 是 {} B",
        post.append_bytes,
        post.syncs,
        post.snapshots,
        full.len()
    );
    assert_eq!(post.append_bytes, 66, "环满之后单条写入字节不变");
    assert_eq!(post.syncs, 1);
    assert_eq!(post.snapshots, 0, "环不进热路径");
    assert_eq!(
        fs::read(at.join(state::META)).unwrap(),
        before,
        "state.json 一个字节都不该动"
    );
    assert!(
        full.len() > 500 * 1024,
        "带满环的整份状态至少 500 KiB：这才是现树每条消息要重写的量级（实测 {} B）",
        full.len()
    );
    // 名册里的另一个人：确认掉它，队列才会回到空。
    let key = id(enc(b"after the ring is full").as_bytes());
    let reply = hub
        .change(&request(&room, &members[1].ed, Command::Ack { key }))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
}

/// 重启后 `queue`（含每条投递的 `waiting`）与名册、代次、票据逐字段等价。
#[test]
fn a_restart_rebuilds_the_queue_and_waiting_field_by_field() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let hub = Hub::open(root.clone()).unwrap();
    let (owner, public, room) = create(&hub);
    let members = grow(&hub, &owner, &public, &room, 2);
    let one = post_now(&hub, &room, &public.ed, b"first");
    let two = post_now(&hub, &room, &public.ed, b"second");
    // 只确认一位成员：两条投递都还留着等待位，重启后要逐字段对得上。
    hub.change(&request(
        &room,
        &members[1].ed,
        Command::Ack { key: one.clone() },
    ))
    .unwrap();
    let before = {
        let all = hub.rooms.lock();
        let stored = &all[&room].room;
        (
            stored.queue.clone(),
            stored.members.clone(),
            stored.departed.clone(),
            stored.epoch,
            stored.last.clone(),
            stored.tickets.clone(),
            stored.seq,
        )
    };
    assert_eq!(
        before.0.iter().filter(|i| !i.control).count(),
        2,
        "两条普通投递都还在队列里（其余是入群时留下的成员更新包）"
    );
    drop(hub);

    let hub = Hub::open(root.clone()).unwrap();
    let after = {
        let all = hub.rooms.lock();
        let stored = &all[&room].room;
        (
            stored.queue.clone(),
            stored.members.clone(),
            stored.departed.clone(),
            stored.epoch,
            stored.last.clone(),
            stored.tickets.clone(),
            stored.seq,
        )
    };
    assert_eq!(
        after.0, before.0,
        "queue（含 waiting/until/created/bytes）逐字段等价"
    );
    assert_eq!(after.1, before.1, "members");
    assert_eq!(after.2, before.2, "departed");
    assert_eq!(after.3, before.3, "epoch");
    assert_eq!(after.4, before.4, "last");
    assert_eq!(after.5.len(), before.5.len(), "tickets");
    assert_eq!(after.6, before.6, "seq");
    // 重启后每位收件人确认两条：队列只剩成员更新包（说明 waiting 真的还原了——发件人自己的
    // 等待位本来就不在里面，少还原一位就会留下一条永远清不掉的投递）。
    for member in members.iter().skip(1) {
        for key in [one.clone(), two.clone()] {
            let reply = hub
                .change(&request(&room, &member.ed, Command::Ack { key }))
                .unwrap();
            assert!(matches!(reply, Reply::Ok));
        }
    }
    assert!(
        hub.rooms.lock()[&room].room.queue.iter().all(|i| i.control),
        "两条普通投递确认完就只剩成员更新包了"
    );
}

/// v6 的整房 `state` 迁到 v7：`state.v6` 原样保留、`state.json` + `journal-1.log` 就位、队列与
/// 出生时刻一字不差；再重启一次走 v7 直读，读回来还是同一份。
#[test]
fn a_v6_state_is_migrated_and_the_original_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let room = "a".repeat(64);
    let member = "b".repeat(64);
    let key = "c".repeat(64);
    let until = now() + 3600;
    let legacy = format!(
        r#"{{"owner":"{room}","epoch":1,"last":"","members":["{room}","{member}"],"departed":[],"tickets":{{}},"queue":[{{"key":"{key}","epoch":1,"control":false,"until":{until},"bytes":4,"waiting":["{member}"]}}],"seen":{{}},"touched":{}}}"#,
        now()
    );
    let at = root.join(&room);
    fs::create_dir_all(&at).unwrap();
    fs::write(at.join(state::LEGACY), &legacy).unwrap();
    fs::write(at.join(&key), b"blob").unwrap();

    let hub = Hub::open(root.clone()).unwrap();
    assert_eq!(
        fs::read_to_string(at.join(state::LEGACY_KEPT)).unwrap(),
        legacy,
        "旧 state 只改名，内容一字不改"
    );
    assert!(!at.join(state::LEGACY).exists(), "旧名字不再留着");
    assert!(at.join(state::META).exists(), "v7 的 state.json 就位");
    assert_eq!(journals(&at).len(), 1, "迁移只写出一卷日志");
    assert!(
        journals(&at)[0].starts_with("journal-1.log"),
        "迁移写的是第 1 卷"
    );
    assert_eq!(queued_keys(&hub, &room), vec![key.clone()]);
    assert_eq!(
        hub.rooms.lock()[&room].room.queue[0].born(),
        until - DAY,
        "出生时刻按 until - DAY 反推并原样保留"
    );
    assert_eq!(hub.rooms.lock()[&room].room.queue[0].until, until);
    drop(hub);

    // 第二次装载走 v7 直读：不迁移、不再改任何文件。
    let meta = fs::read(at.join(state::META)).unwrap();
    let journal = fs::read(at.join(&journals(&at)[0])).unwrap();
    let hub = Hub::open(root).unwrap();
    assert_eq!(queued_keys(&hub, &room), vec![key]);
    assert_eq!(fs::read(at.join(state::META)).unwrap(), meta);
    assert_eq!(fs::read(at.join(&journals(&at)[0])).unwrap(), journal);
}

/// 迁移失败：旧 `state` 原样保留、不留半份 v7 文件、房间拒绝服务（而不是当它不存在）。
#[test]
fn a_failed_migration_keeps_the_original_state_and_reports() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let room = "a".repeat(64);
    let at = root.join(&room);
    fs::create_dir_all(&at).unwrap();
    let broken = b"{ not a room }";
    fs::write(at.join(state::LEGACY), broken).unwrap();
    let hub = Hub::open(root).unwrap();
    assert!(
        !hub.rooms.lock().contains_key(&room),
        "迁移失败的房间不装载"
    );
    assert_eq!(
        fs::read(at.join(state::LEGACY)).unwrap(),
        broken,
        "旧文件原样保留"
    );
    assert!(!at.join(state::META).exists(), "不留半份 state.json");
    assert!(journals(&at).is_empty(), "不留半卷日志");
    // 房间不是「不存在」而是「状态损坏」：建房也不能拿新状态盖掉它。
    let reply = hub.change(&request(&room, &"a".repeat(64), Command::Depart));
    let err = reply.err().expect("状态损坏的房间必须报错").to_string();
    assert!(err.contains("状态损坏"), "{err}");
    assert!(err.contains(&room), "错误里要指得出是哪个房间：{err}");
}

/// `state.json` 指向的日志不见了：不承认这份状态、拒绝装载、什么都不删（不静默清空队列）。
#[test]
fn a_state_without_its_journal_is_refused_instead_of_reset() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let hub = Hub::open(root.clone()).unwrap();
    let (owner, public, room) = create(&hub);
    let _joined = admit(&hub, &owner, &public, &room);
    let key = post_now(&hub, &room, &public.ed, b"kept");
    let at = root.join(&room);
    drop(hub);
    fs::remove_file(at.join(current_journal(&at))).unwrap();
    let meta = fs::read(at.join(state::META)).unwrap();

    let hub = Hub::open(root).unwrap();
    assert!(!hub.rooms.lock().contains_key(&room), "拒绝装载");
    assert_eq!(
        fs::read(at.join(state::META)).unwrap(),
        meta,
        "状态文件不动"
    );
    assert!(at.join(&key).exists(), "blob 一个都不删");
    let err = hub
        .change(&request(&room, &public.ed, Command::Depart))
        .err()
        .expect("状态损坏必须报错")
        .to_string();
    assert!(err.contains("状态损坏"), "{err}");
}

/// 日志尾巴上的半条记录（崩溃前正在写的那条）：装载时截掉，队列一条不少，之后的追加落在正确
/// 偏移上。
#[test]
fn a_half_written_tail_record_is_cut_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let hub = Hub::open(root.clone()).unwrap();
    let (owner, public, room) = create(&hub);
    let _joined = admit(&hub, &owner, &public, &room);
    let key = post_now(&hub, &room, &public.ed, b"whole");
    let at = root.join(&room);
    drop(hub);
    let path = at.join(current_journal(&at));
    let whole = fs::read(&path).unwrap();
    let mut torn = whole.clone();
    torn.extend_from_slice(&[0xAB; 20]);
    fs::write(&path, &torn).unwrap();

    let hub = Hub::open(root.clone()).unwrap();
    let keys = queued_keys(&hub, &room);
    assert!(keys.contains(&key), "完整记录都在：{keys:?}");
    assert_eq!(
        fs::read(&path).unwrap().len(),
        whole.len(),
        "尾巴上的半条被截掉"
    );
    // 截断之后再投一条：新记录接在最后一条完整记录之后，装载能读回来。
    let next = post_now(&hub, &room, &public.ed, b"after the tear");
    drop(hub);
    let hub = Hub::open(root.clone()).unwrap();
    let keys = queued_keys(&hub, &room);
    assert!(keys.contains(&key), "半条尾巴截掉之后旧的那条还在");
    assert!(keys.contains(&next), "截断之后追加的那条也读得回来");
}

/// 压缩换卷：`gen` 加一、只留一卷日志、队列与等待位不变，重启后照样读得回来。
#[test]
fn compaction_rewrites_the_generation_and_keeps_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let hub = Hub::open(root.clone()).unwrap();
    let (owner, public, room) = create(&hub);
    let members = grow(&hub, &owner, &public, &room, 1);
    let kept = post_now(&hub, &room, &public.ed, b"kept");
    let gone = post_now(&hub, &room, &members[1].ed, b"acked");
    hub.change(&request(&room, &members[1].ed, Command::Ack { key: gone }))
        .unwrap();
    let before = hub.rooms.lock()[&room].room.queue.clone();
    // 把这卷日志标成「该压缩了」：下一次落盘走换卷。
    {
        let all = hub.rooms.lock();
        match &all[&room].sink {
            Sink::Journal(journal) => journal.lock().force_compaction(),
            Sink::Legacy => panic!("v7 房间应当有日志"),
        }
    }
    hub.change(&request(
        &room,
        &public.ed,
        Command::Post {
            epoch: epoch(&hub, &room),
            blob: enc(b"triggers the rewrite"),
        },
    ))
    .unwrap();
    let at = root.join(&room);
    let meta: state::Meta = parse(&fs::read(at.join(state::META)).unwrap()).unwrap();
    assert!(
        meta.gen > 2,
        "换卷之后代数应当前进（入群的那两次轮换已经换过卷）：gen={}",
        meta.gen
    );
    assert_eq!(
        journals(&at),
        vec![format!("journal-{}.log", meta.gen)],
        "只留 state.json 指向的那一卷"
    );
    let after = hub.rooms.lock()[&room].room.queue.clone();
    assert_eq!(
        after.iter().filter(|i| i.key == kept).count(),
        1,
        "没被确认的那条还在"
    );
    assert_eq!(after.len(), before.len() + 1, "多出触发换卷的那一条");
    drop(hub);
    let hub = Hub::open(root).unwrap();
    assert_eq!(
        hub.rooms.lock()[&room].room.queue,
        after,
        "换卷后的队列重放出来一模一样"
    );
}

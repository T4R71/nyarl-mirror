//! 迁移失败的降级路径：v7 装载/迁移失败、旧 `state` 还在时，房间不拒绝服务，改为以 v6
//! 只读+可写模式继续（状态写回 v6，日志不启用）；修复条件后重启自动切回 v7，数据不丢。

use super::*;

/// 一份 v6 的整房 `state`：房主与一个成员（入群已完成，代次 1），空队列。
fn legacy_state(owner: &str, member: &str) -> String {
    let t = now();
    format!(
        r#"{{"owner":"{owner}","epoch":1,"last":"","members":["{owner}","{member}"],"departed":[],"tickets":{{}},"queue":[],"seen":{{}},"touched":{t},"owner_seen":{t}}}"#
    )
}

/// 一间正常的 v6 房间目录：(临时目录, 根, 房间号, 成员号)。
fn v6_root() -> (tempfile::TempDir, PathBuf, Id, Id) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let room = "a".repeat(64);
    let member = "b".repeat(64);
    let at = root.join(&room);
    fs::create_dir_all(&at).unwrap();
    fs::write(at.join(state::LEGACY), legacy_state(&room, &member)).unwrap();
    (dir, root, room, member)
}

/// 同上，但把 `state.json` 的位置占成目录——「目标已存在冲突」，迁移一定写不进去。
fn blocked_root() -> (tempfile::TempDir, PathBuf, Id, Id) {
    let (dir, root, room, member) = v6_root();
    fs::create_dir(root.join(&room).join(state::META)).unwrap();
    (dir, root, room, member)
}

fn epoch_of(hub: &Hub, room: &str) -> u64 {
    hub.rooms.lock().get(room).expect("房间不存在").room.epoch
}

/// 以 `who` 投递一条，返回它的 key；被拒就 panic。
fn post(hub: &Hub, room: &str, who: &str, data: &[u8]) -> Id {
    let blob = enc(data);
    let reply = hub
        .change(&request(
            room,
            who,
            Command::Post {
                epoch: epoch_of(hub, room),
                blob: blob.clone(),
            },
        ))
        .unwrap();
    assert!(matches!(reply, Reply::Ok), "投递应当被接受");
    id(blob.as_bytes())
}

/// 取回 `who` 队列里的下一条投递，返回 (key, blob)。
fn fetch(hub: &Hub, room: &str, who: &str) -> (Id, String) {
    let (reply, _) = hub.peek(&request(room, who, Command::Next)).unwrap();
    match reply {
        Some(Reply::Entry { key, blob, .. }) => (key, blob),
        Some(_) => panic!("队列里应当是一条投递"),
        None => panic!("{who} 的队列里没有投递"),
    }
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

/// 原子写留下的临时文件：降级期也不许留半成品。
fn temp_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".room-write-") || name.starts_with(".tmp"))
        .collect();
    names.sort();
    names
}

/// 迁移被「目标已存在冲突」挡住：房间仍然装载、仍能收发，然后以 v6 形状写回 `state`。
#[test]
fn a_blocked_migration_serves_from_v6_and_writes_back_v6() {
    let (_dir, root, room, member) = blocked_root();
    let at = root.join(&room);
    let hub = Hub::open(root.clone()).unwrap();
    assert!(hub.rooms.lock().contains_key(&room), "降级也要装载");
    assert!(hub.degraded.contains(&room), "Hub 里要标出「降级中」");
    assert!(!hub.broken.contains(&room), "降级不是「损坏」");
    // 迁移确实没成功：挡路的目标原样不动，也没有日志卷。
    assert!(at.join(state::META).is_dir(), "挡路的目标原样留着");
    assert!(journals(&at).is_empty(), "降级期日志不启用");
    assert!(at.join(state::LEGACY).is_file(), "旧 state 还在");

    // 收发照旧：房主投递 → 成员取回。
    let blob = enc(b"degraded but working");
    let key = post(&hub, &room, &room, b"degraded but working");
    assert_eq!(key, id(blob.as_bytes()));
    assert!(at.join(&key).exists(), "blob 照旧落盘");
    let (got, body) = fetch(&hub, &room, &member);
    assert_eq!(got, key);
    assert_eq!(body, blob);

    // 状态改动写回 v6：`state` 还在，形状是 v6 的（v=0、queue 有那条、seen 是 id → 到期时刻）。
    let written = fs::read(at.join(state::LEGACY)).unwrap();
    let value: serde_json::Value =
        serde_json::from_slice(&written).expect("写回的必须仍是合法 JSON");
    assert_eq!(value["v"], serde_json::json!(0), "写回的是 v6 的形状");
    assert_eq!(value["owner"], serde_json::json!(room));
    assert_eq!(value["epoch"], serde_json::json!(1));
    assert_eq!(
        value["members"],
        serde_json::json!([room, member]),
        "名册原样"
    );
    assert_eq!(value["queue"][0]["key"], serde_json::json!(key));
    assert!(
        value["queue"][0]["created"].is_number(),
        "出生时刻照写，重启后不必反推"
    );
    assert!(value["seen"].is_object(), "seen 写回 id → 到期时刻");
    assert!(temp_files(&at).is_empty(), "不留半成品临时文件");
}

/// 降级期重启：还是降级（条件没修），队列一条不少；修好条件再重启自动迁到 v7，数据不丢。
#[test]
fn a_degraded_room_survives_restart_then_switches_back_after_the_repair() {
    let (_dir, root, room, member) = blocked_root();
    let at = root.join(&room);
    let key = {
        let hub = Hub::open(root.clone()).unwrap();
        assert!(hub.degraded.contains(&room));
        let key = post(&hub, &room, &room, b"before restart");
        drop(hub);
        key
    };

    // 条件没修：重启后仍旧降级，队列与 blob 都在。
    let hub = Hub::open(root.clone()).unwrap();
    assert!(hub.degraded.contains(&room), "条件没修就继续降级");
    assert_eq!(queued_keys(&hub, &room), vec![key.clone()]);
    let (got, _) = fetch(&hub, &room, &member);
    assert_eq!(got, key);
    drop(hub);
    let last_v6 = fs::read(at.join(state::LEGACY)).unwrap();

    // 修复条件（拿掉挡路的目录）后重启：自动迁到 v7。
    fs::remove_dir(at.join(state::META)).unwrap();
    let hub = Hub::open(root).unwrap();
    assert!(hub.degraded.is_empty(), "迁移成功就不再降级");
    assert!(!hub.broken.contains(&room));
    assert!(at.join(state::META).is_file(), "v7 的 state.json 就位");
    assert!(!at.join(state::LEGACY).exists(), "旧名字不再留着");
    assert_eq!(
        fs::read(at.join(state::LEGACY_KEPT)).unwrap(),
        last_v6,
        "旧 state 只改名保留，内容一字不改"
    );
    assert_eq!(journals(&at).len(), 1, "迁移只写一卷日志");
    assert_eq!(
        queued_keys(&hub, &room),
        vec![key.clone()],
        "降级期写进 v6 的队列迁进来一条不丢"
    );

    // 切回 v7 之后照旧收发：先确认那条旧的，再投一条新的。
    assert_eq!(fetch(&hub, &room, &member).0, key);
    let reply = hub
        .change(&request(&room, &member, Command::Ack { key: key.clone() }))
        .unwrap();
    assert!(matches!(reply, Reply::Ok));
    let blob = enc(b"after the repair");
    let fresh = post(&hub, &room, &room, b"after the repair");
    let (got, body) = fetch(&hub, &room, &member);
    assert_eq!(got, fresh);
    assert_eq!(body, blob);
}

/// 迁移确实写出了 v7、但自检对不上（那条 key 不是 64 位十六进制，重放回来跟内存里不等价）：
/// 同样降级，且失败的那份 v7 文件被清掉、旧 `state` 一字不改。
#[test]
fn a_migration_that_fails_its_own_check_falls_back_to_v6() {
    let (_dir, root, room, member) = v6_root();
    let at = root.join(&room);
    let t = now();
    let weird = "not-a-hex-key";
    let legacy = format!(
        r#"{{"owner":"{room}","epoch":1,"last":"","members":["{room}","{member}"],"departed":[],"tickets":{{}},"queue":[{{"key":"{weird}","epoch":1,"control":false,"until":{},"bytes":4,"waiting":["{member}"]}}],"seen":{{}},"touched":{t},"owner_seen":{t}}}"#,
        t + 3600
    );
    fs::write(at.join(state::LEGACY), &legacy).unwrap();
    // v6 时代那条投递的 blob：降级期要照旧能取回来。
    fs::write(at.join(weird), b"legacy blob").unwrap();

    let hub = Hub::open(root.clone()).unwrap();
    assert!(hub.degraded.contains(&room), "自检不过也要降级装载");
    assert!(!hub.broken.contains(&room));
    assert_eq!(
        fs::read_to_string(at.join(state::LEGACY)).unwrap(),
        legacy,
        "旧 state 一字不改"
    );
    assert!(
        !at.join(state::META).exists(),
        "自检失败写出的 state.json 要清掉"
    );
    assert!(journals(&at).is_empty(), "自检失败写出的日志卷要清掉");
    assert_eq!(queued_keys(&hub, &room), vec![weird.to_string()]);

    // 降级期照旧收发：旧的那条取得到，新投的一条也进队列。
    assert_eq!(
        fetch(&hub, &room, &member),
        (weird.to_string(), "legacy blob".to_string())
    );
    let key = post(&hub, &room, &room, b"after a failed self check");
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(at.join(state::LEGACY)).unwrap()).unwrap();
    assert_eq!(value["queue"][0]["key"], serde_json::json!(weird));
    assert_eq!(value["queue"][1]["key"], serde_json::json!(key));
}

/// 迁移第一步（写日志卷）就失败：同样降级，`state.json` 不留半份。
#[test]
fn a_migration_that_cannot_write_the_journal_falls_back_to_v6() {
    let (_dir, root, room, member) = v6_root();
    let at = root.join(&room);
    // 日志卷的位置被目录占住：迁移写卷一失败就退出，还没轮到 state.json。
    fs::create_dir(at.join("journal-1.log")).unwrap();
    let hub = Hub::open(root.clone()).unwrap();
    assert!(hub.degraded.contains(&room));
    assert!(!at.join(state::META).exists(), "迁移失败不留 state.json");
    assert!(at.join(state::LEGACY).is_file(), "旧 state 原样留着");
    // 降级期照旧收发。
    let key = post(&hub, &room, &room, b"written back as v6");
    assert_eq!(fetch(&hub, &room, &member).0, key);
    drop(hub);

    // 修好条件后重启：迁移成功，队列带着降级期那条。
    fs::remove_dir(at.join("journal-1.log")).unwrap();
    let hub = Hub::open(root).unwrap();
    assert!(hub.degraded.is_empty());
    assert_eq!(queued_keys(&hub, &room), vec![key]);
}

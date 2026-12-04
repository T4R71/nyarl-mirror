//! 落盘成本基线：一条消息收 / 发各落几次盘、每次多少字节。
//!
//! 中继跑在本机回环上（`board::serve_on`），两个客户端各用一份临时目录里的房间状态
//! （`Store::at`），不碰真实数据根。快照拆成 `state.json`（元数据）与 `epoch-<seq>.bin`
//! （本代凭据的原始字节）之后，这里锁的是两件事：一次快照写了多少字节、以及推进过棘轮
//! 的那一次到底重写了多大的文件（对照 `perf-recheck.md` 的旧整份 80,806 B）。

#![cfg(not(any(target_os = "android", target_os = "ios")))]

use super::*;
use crate::network::board::durable::server::Hub;
use crate::network::board::serve_on;
use crate::network::tls::TlsCertIdentity;
use std::time::Duration;

/// 中继多静才算「这一边已经清空」：入群、装代次、op 1 这些前期落盘不能混进基线。
const QUIET: Duration = Duration::from_millis(400);

/// 把一边的待办推平：有确认位就确认，有待展示的投递就展示，中继静默就算清空。
async fn settle<F: FnMut(Ev)>(
    chat: &mut Chat<'_, F>,
    inbox: &mut mpsc::Receiver<Input>,
    quiet: Duration,
) -> Result<()> {
    loop {
        if chat.d.ack.is_some() {
            chat.ack().await?;
            continue;
        }
        if let Some(key) = chat.shown.clone() {
            chat.input(Input::Displayed(key), inbox).await?;
            continue;
        }
        // 长轮询没有空闲超时：只有静默到点才算这一边清空。
        match tokio::time::timeout(quiet, rpc(&chat.d, Command::Next)).await {
            Err(_) => return Ok(()),
            Ok(reply) => chat.incoming(reply?).await?,
        }
    }
}

// 全局统计锁须覆盖整个测试（含 await 点），缩短持有范围会让并发计数互相干扰
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_message_costs_one_send_record_and_one_recv_record() {
    let _guard = stats::exclusive();
    // 中继：本机回环 + 私有临时目录（Hub 会独占这个目录的锁）。
    let identity =
        Arc::new(TlsCertIdentity::generate_self_signed(vec!["localhost".into()]).unwrap());
    let pin = hex::encode(identity.fingerprint());
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let relay_dir = tempfile::tempdir().unwrap();
    let relay = tokio::spawn(serve_on(
        listener,
        identity,
        Hub::open(relay_dir.path().to_path_buf()).unwrap(),
    ));

    // 房主：建群 + 登记到中继（与 client::session 的 create 路径同一套调用）。
    let mut owner_disk = Disk::new(&address, &pin, None).unwrap();
    let owner_dir = tempfile::tempdir().unwrap();
    let owner_store = Store::at(owner_dir.path(), &owner_disk.room).unwrap();
    owner_disk.prepare(None, None).unwrap();
    owner_store.save(&owner_disk).unwrap();
    accept(
        &owner_disk,
        Command::Create {
            owner: owner_disk.keys.public(),
        },
    )
    .await
    .unwrap();
    owner_disk.admin.as_mut().unwrap().registered = true;
    owner_store.save(&owner_disk).unwrap();
    commit_admin(&mut owner_disk, &owner_store).await.unwrap();

    let (owner_pulls, owner_pulls_inbox) = Pulls::new([1u8; 32]);
    let (_owner_tx, mut owner_inbox) = mpsc::channel::<Input>(8);
    let mut owner_sink = |_ev: Ev| {};
    let mut owner = Chat {
        d: owner_disk,
        store: owner_store,
        emit: &mut owner_sink,
        shown: None,
        skip: None,
        deferred: VecDeque::new(),
        last_file: None,
        waiting: None,
        incoming: None,
        pulls: owner_pulls,
        pulls_inbox: owner_pulls_inbox,
        lost: Lost::default(),
        room_key_pending: false,
    };

    // 新成员：房主开一张邀请码（走 Input::Invite 这条路），成员拿它申请入群。
    owner.input(Input::Invite, &mut owner_inbox).await.unwrap();
    let (tag, invite) = owner
        .d
        .admin
        .as_ref()
        .unwrap()
        .tickets
        .iter()
        .next()
        .map(|(tag, (invite, _))| (tag.clone(), invite.clone()))
        .expect("房主应当留下一张待用的邀请码");
    let join_disk = Disk::new(&address, &pin, Some(invite)).unwrap();
    let join_dir = tempfile::tempdir().unwrap();
    let join_store = Store::at(join_dir.path(), &join_disk.room).unwrap();
    join_store.save(&join_disk).unwrap();
    let request = join_disk.joining.as_ref().unwrap().request.clone();
    accept(&join_disk, Command::Join { tag, request })
        .await
        .unwrap();

    // 房主先装到自己那一代的凭据（`Approve` 的 `previous` 要对上中继的 epoch），再手工批准。
    settle(&mut owner, &mut owner_inbox, QUIET).await.unwrap();
    // 房主手工批准：待批列表里取那位设备，产包并通过 `Approve` 一次落定（设计 §S4）。
    owner.decide(true, "1").await.unwrap();

    let (join_pulls, join_pulls_inbox) = Pulls::new([2u8; 32]);
    let (_join_tx, mut join_inbox) = mpsc::channel::<Input>(8);
    let mut join_sink = |_ev: Ev| {};
    let mut join = Chat {
        d: join_disk,
        store: join_store,
        emit: &mut join_sink,
        shown: None,
        skip: None,
        deferred: VecDeque::new(),
        last_file: None,
        waiting: None,
        incoming: None,
        pulls: join_pulls,
        pulls_inbox: join_pulls_inbox,
        lost: Lost::default(),
        room_key_pending: false,
    };

    // 两边各自取回自己的密钥包装上代次；多推一轮，确认都静下来了。
    settle(&mut owner, &mut owner_inbox, QUIET).await.unwrap();
    settle(&mut join, &mut join_inbox, QUIET).await.unwrap();
    settle(&mut owner, &mut owner_inbox, QUIET).await.unwrap();
    settle(&mut join, &mut join_inbox, QUIET).await.unwrap();
    assert!(owner.d.epoch.is_some(), "房主要装到本代凭据");
    assert!(join.d.epoch.is_some(), "新成员要装到本代凭据");
    assert!(
        join.d.epoch.as_ref().is_some_and(|e| e.has_room_key()),
        "新成员要拿到本代房间密钥"
    );
    assert!(
        join.shown.is_none() && owner.shown.is_none(),
        "前期投递都该推平了"
    );

    // ---- 计量：拆开之后的一份快照（第 2 步的字节门槛）----
    // 对照基线：旧布局把整份状态密封后写进一个 `.room`。
    let whole = join.store.whole_len(&join.d).unwrap();
    let room_dir = join.store.room_dir().to_path_buf();
    let epoch_file = epoch_file_len(&room_dir) as usize;
    stats::take();
    join.store.save(&join.d).unwrap();
    let snapshot = stats::take();
    println!(
        "一份快照：state.json {} B + 盘上本代凭据 {epoch_file} B = {} B；旧整份 .room {whole} B（本代凭据 {}%，元数据快照 {}%）",
        snapshot.state_bytes,
        snapshot.state_bytes + epoch_file,
        epoch_file * 100 / whole,
        snapshot.state_bytes * 100 / whole
    );
    assert_eq!(snapshot.snapshots, 1);
    assert_eq!(snapshot.epoch_writes, 0, "棘轮没动：本代凭据不该重写");
    assert!(
        snapshot.state_bytes + epoch_file <= whole,
        "state.json + epoch.bin（{} B）比旧整份 .room（{whole} B）还大",
        snapshot.state_bytes + epoch_file
    );
    assert!(
        epoch_file * 4 <= whole * 3,
        "本代凭据 {epoch_file} B 超过了旧整份 {whole} B 的四分之三：去 base64 只能省下四分之一，\
         再小就说明凭据里还多写了别的东西（容量口径 32 人时树按 32 叶建满，比例会逼近这条上限）"
    );
    assert!(
        snapshot.state_bytes * 4 <= whole,
        "元数据快照 {} B 没有降到旧整份 {whole} B 的四分之一以下",
        snapshot.state_bytes
    );

    // ---- 计量：发一条 1 KiB 文本（房主）----
    stats::take();
    let text = "a".repeat(1024);
    owner
        .input(Input::Say(text.clone()), &mut owner_inbox)
        .await
        .unwrap();
    let sent = stats::take();
    println!(
        "发一条 1 KiB 文本：日志追加 {} 次 / {} B；sync_data {} 次；快照 {} 次 / {} B；中继落盘 {} 次 / {} B",
        sent.appends,
        sent.append_bytes,
        sent.syncs,
        sent.snapshots,
        sent.snapshot_bytes,
        sent.relay_writes,
        sent.relay_bytes
    );
    assert_eq!(sent.appends, 1, "发一条只追加一条 Send 记录");
    assert_eq!(sent.append_bytes, 21, "Send 记录定长 21 B（设计 §6.2）");
    assert_eq!(sent.syncs, 1, "Send 记录必须先 sync_data 才允许密文入网");
    assert_eq!(sent.snapshots, 0, "发送路径不再整份落盘");
    assert!(sent.relay_writes >= 1, "中继要把这条投递写进房间状态");

    // ---- 计量：收一条消息（新成员）----
    stats::take();
    let reply = tokio::time::timeout(Duration::from_secs(10), rpc(&join.d, Command::Next))
        .await
        .expect("中继应当把这条投递交给新成员")
        .unwrap();
    join.incoming(reply).await.unwrap();
    let key = join
        .shown
        .clone()
        .expect("收下这条投递后应当有待展示的消息");
    join.input(Input::Displayed(key), &mut join_inbox)
        .await
        .unwrap();
    join.ack().await.unwrap();
    let received = stats::take();
    println!(
        "收一条消息：日志追加 {} 次 / {} B；sync_data {} 次；快照 {} 次 / {} B；中继落盘 {} 次 / {} B",
        received.appends,
        received.append_bytes,
        received.syncs,
        received.snapshots,
        received.snapshot_bytes,
        received.relay_writes,
        received.relay_bytes
    );
    assert_eq!(received.appends, 1, "收一条只追加一条 Recv 记录");
    assert_eq!(received.append_bytes, 61, "Recv 记录定长 61 B（设计 §6.2）");
    assert_eq!(
        received.syncs, 1,
        "先持久后确认：交付那条不即时 sync，ack 之前补一次（批内只有一个）"
    );
    assert_eq!(received.snapshots, 0, "收发路径都不再整份落盘");
    // 中继最终收到 ack：队列里再没有这一条（长轮询超时 = 已经没有投递）
    match tokio::time::timeout(QUIET, rpc(&join.d, Command::Next)).await {
        Err(_) => {}
        Ok(reply) => assert!(reply.is_err(), "确认之后中继不该再投递"),
    }

    relay.abort();
}

/// 相邻代的成员更新包装不上时，它是这一代消息的唯一副本：第一次装失败不许确认，按
/// 1 s / 4 s / 16 s 退避重试三次；三次都失败就停下来（C1）——不确认、不再往下取，只提示
/// 一次「从第 N 代起读不到，需要重新邀请」。
// 全局统计锁须覆盖整个测试（含 await 点），缩短持有范围会让并发计数互相干扰
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_control_frame_that_fails_to_install_stops_the_session_instead_of_acking() {
    let _guard = stats::exclusive();
    let identity =
        Arc::new(TlsCertIdentity::generate_self_signed(vec!["localhost".into()]).unwrap());
    let pin = hex::encode(identity.fingerprint());
    // 地址只要是个能解析的中继端点：这条测试不起网络，装代与重试都是本机的事
    let disk = Disk::new("127.0.0.1:9", &pin, None).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &disk.room).unwrap();
    store.save(&disk).unwrap();
    let (pulls, pulls_inbox) = Pulls::new([3u8; 32]);
    let (_tx, _inbox) = mpsc::channel::<Input>(8);
    let seen = std::cell::RefCell::new(Vec::<String>::new());
    let mut sink = |ev: Ev| {
        if let Ev::Problem(text) = ev {
            seen.borrow_mut().push(text);
        }
    };
    let mut chat = Chat {
        d: disk,
        store,
        emit: &mut sink,
        shown: None,
        skip: None,
        deferred: VecDeque::new(),
        last_file: None,
        waiting: None,
        incoming: None,
        pulls,
        pulls_inbox,
        lost: Lost::default(),
        room_key_pending: false,
    };
    // 退避间隔换成 0：产品值是 1 s / 4 s / 16 s，测试里不必真等 21 秒
    chat.lost.delays = [Duration::ZERO; 3];
    // 一条相邻代（本机还没入群，cur = 0）却解不开的成员更新包
    let blob = "!!!".to_owned();
    let key = id(blob.as_bytes());
    chat.incoming(Reply::Entry {
        key: key.clone(),
        epoch: 1,
        control: true,
        blob,
    })
    .await
    .unwrap();
    assert_eq!(
        chat.d.ack, None,
        "第一次装失败不许确认：这是这一代唯一的副本"
    );
    assert!(seen.borrow().is_empty(), "还欠着退避重试，先不必打扰用户");
    // 第一次重试仍装不上：照样不确认
    chat.retry_install().await.unwrap();
    assert_eq!(chat.d.ack, None);
    assert!(seen.borrow().is_empty());
    // 第二次重试仍装不上：照样不确认
    chat.retry_install().await.unwrap();
    assert_eq!(chat.d.ack, None);
    assert!(seen.borrow().is_empty());
    // 第三次重试也装不上：三次退避都用尽，停在这里——不确认，也不往下取
    chat.retry_install().await.unwrap();
    assert_eq!(
        chat.d.ack, None,
        "装不上不许确认：中继上这一份是这一代唯一的副本"
    );
    assert!(chat.blocked(), "停下来：主循环不再向中继要下一条");
    let notices = seen.borrow().clone();
    assert_eq!(notices.len(), 1, "读不到只提示一次：{notices:?}");
    assert!(
        notices[0].contains("从第 1 代起读不到") && notices[0].contains("需要重新邀请"),
        "{}",
        notices[0]
    );
    // 没有第四次：停下来之后不再重试、也不再刷一遍
    chat.retry_install().await.unwrap();
    assert_eq!(seen.borrow().len(), 1);
    assert_eq!(chat.d.ack, None);
}

/// 等批准时被中继回 `Removed`（房主拒绝，或那张码过期 / 作废）：会话带着「重新要码」的提示结束，
/// 本地状态既不装代也不留下已入群的假象。
// 全局统计锁须覆盖整个测试（含 await 点），缩短持有范围会让并发计数互相干扰
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_rejected_application_ends_the_wait_with_a_reason() {
    let _guard = stats::exclusive();
    let pin = "41".repeat(32);
    let invite = Invitation::issue("11".repeat(32), "127.0.0.1:9".into(), pin.clone(), [7; 32]);
    let disk = Disk::new("127.0.0.1:9", &pin, Some(invite)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &disk.room).unwrap();
    store.save(&disk).unwrap();
    let (pulls, pulls_inbox) = Pulls::new([4u8; 32]);
    let (_tx, _inbox) = mpsc::channel::<Input>(8);
    let mut sink = |_ev: Ev| {};
    let mut chat = Chat {
        d: disk,
        store,
        emit: &mut sink,
        shown: None,
        skip: None,
        deferred: VecDeque::new(),
        last_file: None,
        waiting: None,
        incoming: None,
        pulls,
        pulls_inbox,
        lost: Lost::default(),
        room_key_pending: false,
    };
    let err = chat.incoming(Reply::Removed).await.unwrap_err();
    assert!(
        err.to_string().contains("重新索取邀请码"),
        "被拒绝时要提示可以重新要码：{err}"
    );
    assert!(chat.d.epoch.is_none(), "被拒绝的申请不该装上任何代次");
    assert!(
        chat.d.joining.is_some(),
        "本地那份申请由下一次 join-code 决定去留"
    );
}

/// 房主拒绝之后重新要码：同一房间、另一张码要替换掉本地那份作废的申请；
/// 同一张码（重发）与已经入群的设备都不替换。
#[test]
fn a_new_code_replaces_a_dead_application() {
    let pin = "41".repeat(32);
    let room = "11".repeat(32);
    let first = Invitation::issue(room.clone(), "127.0.0.1:9".into(), pin.clone(), [7; 32]);
    let waiting = Disk::new("127.0.0.1:9", &pin, Some(first.clone())).unwrap();
    assert!(
        !replaced_application(&waiting, &first),
        "同一张码的重发（回复丢了再贴一次）不能重建申请"
    );
    let next = Invitation::issue(room, "127.0.0.1:9".into(), pin.clone(), [8; 32]);
    assert!(
        replaced_application(&waiting, &next),
        "换了一张新码就该用新码重建申请，否则旧废码会被一直重发"
    );
    let owner = Disk::new("127.0.0.1:9", &pin, None).unwrap();
    assert!(
        !replaced_application(&owner, &next),
        "房主自己的状态没有待批申请，不能被新码顶掉"
    );
}

/// 本机停在第 `n` 代的那份状态：C3 只看代次，其余字段按落盘形状凑一份。
fn epoch_at(n: u64) -> Epoch {
    serde_json::from_value(serde_json::json!({
        "n": n,
        "slot": "slot0",
        "route": vec![0u8; 32],
        "sk": vec![0u8; 32],
        "mls": "",
        "cert": { "ed": "", "pq": "" },
    }))
    .expect("落盘形状的 Epoch 应当解得开")
}

/// 投递摘要不符（C2）：跳过这一条、报一次，会话照常继续（不确认，也不结束）。
// 全局统计锁须覆盖整个测试（含 await 点），缩短持有范围会让并发计数互相干扰
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_mismatched_digest_is_skipped_instead_of_ending_the_session() {
    let _guard = stats::exclusive();
    let pin = "41".repeat(32);
    let disk = Disk::new("127.0.0.1:9", &pin, None).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &disk.room).unwrap();
    store.save(&disk).unwrap();
    let (pulls, pulls_inbox) = Pulls::new([5u8; 32]);
    let (_tx, _inbox) = mpsc::channel::<Input>(8);
    let seen = std::cell::RefCell::new(Vec::<String>::new());
    let mut sink = |ev: Ev| {
        if let Ev::Problem(text) = ev {
            seen.borrow_mut().push(text);
        }
    };
    let mut chat = Chat {
        d: disk,
        store,
        emit: &mut sink,
        shown: None,
        skip: None,
        deferred: VecDeque::new(),
        last_file: None,
        waiting: None,
        incoming: None,
        pulls,
        pulls_inbox,
        lost: Lost::default(),
        room_key_pending: false,
    };
    // 摘要与条目对不上：这一条既不能当消息读，也不该拖垮会话
    let key = "cafe".repeat(16);
    let blob = "blob".to_owned();
    chat.incoming(Reply::Entry {
        key: key.clone(),
        epoch: 1,
        control: false,
        blob: blob.clone(),
    })
    .await
    .unwrap();
    assert_eq!(
        chat.skip.as_deref(),
        Some(key.as_str()),
        "下一轮 NextAfter 要越过这一条"
    );
    assert_eq!(chat.d.ack, None, "摘要不符不确认");
    let notices = seen.borrow().clone();
    assert_eq!(notices.len(), 1, "只提示一次：{notices:?}");
    assert!(
        notices[0].contains("摘要不符") && notices[0].contains("已跳过"),
        "{}",
        notices[0]
    );
    // 再来一条坏条目：照样跳过，但不再刷第二次
    let other = "beef".repeat(16);
    chat.incoming(Reply::Entry {
        key: other.clone(),
        epoch: 1,
        control: false,
        blob,
    })
    .await
    .unwrap();
    assert_eq!(seen.borrow().len(), 1, "同一次会话只提示一次");
    assert_eq!(chat.skip.as_deref(), Some(other.as_str()));
}

/// 旧代消息（C3）：本机已推进到第 3 代，第 2 代投来的消息按「过期」跳过并单独计数，
/// 同一代只报一次；会话不结束、也不确认。
// 全局统计锁须覆盖整个测试（含 await 点），缩短持有范围会让并发计数互相干扰
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn messages_of_older_generations_are_counted_and_reported_once() {
    let _guard = stats::exclusive();
    let pin = "41".repeat(32);
    let mut disk = Disk::new("127.0.0.1:9", &pin, None).unwrap();
    disk.epoch = Some(epoch_at(3));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &disk.room).unwrap();
    store.save(&disk).unwrap();
    let (pulls, pulls_inbox) = Pulls::new([6u8; 32]);
    let (_tx, _inbox) = mpsc::channel::<Input>(8);
    let seen = std::cell::RefCell::new(Vec::<String>::new());
    let mut sink = |ev: Ev| {
        if let Ev::Problem(text) = ev {
            seen.borrow_mut().push(text);
        }
    };
    let mut chat = Chat {
        d: disk,
        store,
        emit: &mut sink,
        shown: None,
        skip: None,
        deferred: VecDeque::new(),
        last_file: None,
        waiting: None,
        incoming: None,
        pulls,
        pulls_inbox,
        lost: Lost::default(),
        room_key_pending: false,
    };
    for blob in ["first", "second"] {
        let key = id(blob.as_bytes());
        chat.incoming(Reply::Entry {
            key: key.clone(),
            epoch: 2,
            control: false,
            blob: blob.to_owned(),
        })
        .await
        .unwrap();
        assert_eq!(chat.d.ack, None, "旧代消息不确认");
        assert_eq!(
            chat.skip.as_deref(),
            Some(key.as_str()),
            "下一轮 NextAfter 要越过它"
        );
    }
    let notices = seen.borrow().clone();
    assert_eq!(notices.len(), 1, "同一代只报一次：{notices:?}");
    assert_eq!(notices[0], "第 3 代之前的消息已过期，不再保留。");
    assert_eq!(chat.lost.expired_count(2), 2, "两条旧代消息都单独计数");
}

/// 房间被解散：`owner_absent` 删掉本机副本（密钥、代次状态、未完成下载）并给出人话；
/// `recycled` 只提示，副本留在原地。两种都结束会话。
// 全局统计锁须覆盖整个测试（含 await 点），缩短持有范围会让并发计数互相干扰
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn a_dissolved_room_is_erased_and_a_recycled_one_only_reported() {
    let _guard = stats::exclusive();
    let pin = "41".repeat(32);
    let disk = Disk::new("127.0.0.1:9", &pin, None).unwrap();
    let room = disk.room.clone();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &disk.room).unwrap();
    store.save(&disk).unwrap();
    // 新布局：整个房间目录 `<根>/<id>/`（里面是 state.json 与 epoch-<seq>.bin）
    let state = dir.path().join(&room);
    let parts = dir.path().join(format!("{room}.parts"));
    std::fs::create_dir_all(&parts).unwrap();
    assert!(has_snapshot(&state), "房间状态应当已落盘");
    let (pulls, pulls_inbox) = Pulls::new([7u8; 32]);
    let (_tx, _inbox) = mpsc::channel::<Input>(8);
    let mut sink = |_ev: Ev| {};
    let mut chat = Chat {
        d: disk,
        store,
        emit: &mut sink,
        shown: None,
        skip: None,
        deferred: VecDeque::new(),
        last_file: None,
        waiting: None,
        incoming: None,
        pulls,
        pulls_inbox,
        lost: Lost::default(),
        room_key_pending: false,
    };
    // 回收：只提示，本机副本留着由用户自己决定
    let err = chat
        .incoming(Reply::Dissolved {
            reason: RECYCLED.into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "房间已被中继回收");
    assert!(state.exists(), "回收不删本机副本");
    // 解散：删掉房间目录与 `.parts/`，文案说清原因
    let err = chat
        .incoming(Reply::Dissolved {
            reason: OWNER_ABSENT.into(),
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string().starts_with("房间已解散：房主长期未上线"),
        "{err}"
    );
    assert!(!state.exists(), "解散要删本机副本");
    assert!(!parts.exists(), "未完成下载一起删掉");
    assert!(
        !dir.path().join(format!("{room}.wipe")).exists(),
        "删干净就不留标记"
    );
}

/// 带一段非空 mls 字节的一代：截断与摘要校验都要有一个真实的文件才谈得上。
///
/// 那 900 字节不是真的 MLS 树（`deserialize_encrypted` 解不开），所以这些用例只走
/// 「读文件 → 校验长度 / 摘要」那一段，不碰一致性检查里的解密。
fn epoch_bytes_at(n: u64) -> Epoch {
    serde_json::from_value(serde_json::json!({
        "n": n,
        "slot": "slot0",
        "route": vec![0u8; 32],
        "sk": vec![0u8; 32],
        "mls": "A".repeat(1200),
        "cert": { "ed": "", "pq": "" },
    }))
    .expect("落盘形状的 Epoch 应当解得开")
}

/// 一份带本代凭据的房间状态（不跑轮换：够用来量落盘形状与校验）。
fn fixture_disk() -> Disk {
    let pin = "41".repeat(32);
    let mut disk = Disk::new("127.0.0.1:9", &pin, None).unwrap();
    disk.epoch = Some(epoch_bytes_at(1));
    disk
}

/// 本代凭据被截断：载入直接拒绝，不拿半份凭据硬开房间。
#[test]
fn a_truncated_epoch_file_is_refused() {
    let disk = fixture_disk();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &disk.room).unwrap();
    store.save(&disk).unwrap();
    let epoch = store.epoch_path(1);
    let bytes = std::fs::read(&epoch).unwrap();
    std::fs::write(&epoch, &bytes[..bytes.len() - 1]).unwrap();
    let err = store.load().err().expect("截断的本代凭据必须被拒绝");
    assert!(err.to_string().contains("长度不符"), "{err}");
}

/// 本代凭据被改写（长度不变、摘要变了）：同样拒绝。
#[test]
fn an_epoch_file_whose_digest_does_not_match_is_refused() {
    let disk = fixture_disk();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &disk.room).unwrap();
    store.save(&disk).unwrap();
    let epoch = store.epoch_path(1);
    let mut bytes = std::fs::read(&epoch).unwrap();
    bytes[0] ^= 0x01;
    std::fs::write(&epoch, &bytes).unwrap();
    let err = store.load().err().expect("摘要不符必须被拒绝");
    assert!(err.to_string().contains("摘要不符"), "{err}");
}

/// 内容没变的那份快照不重写本代凭据：元数据照旧整份写，大文件省下来。
#[test]
fn a_snapshot_that_does_not_touch_the_epoch_reuses_its_file() {
    let _guard = stats::exclusive();
    let disk = fixture_disk();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &disk.room).unwrap();
    stats::take();
    store.save(&disk).unwrap();
    let first = stats::take();
    assert_eq!(first.snapshots, 1);
    assert_eq!(first.epoch_writes, 1, "第一次快照要把本代凭据写下来");
    let blob = first.epoch_bytes;
    store.save(&disk).unwrap();
    let second = stats::take();
    assert_eq!(second.snapshots, 1);
    assert_eq!(second.epoch_writes, 0, "内容没变：不重写本代凭据");
    assert_eq!(second.epoch_bytes, 0);
    assert!(second.state_bytes > 0, "元数据照旧整份写");
    assert_eq!(second.state_bytes, first.state_bytes, "两次元数据一样大");
    let files: Vec<_> = std::fs::read_dir(dir.path().join(&disk.room))
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("epoch-"))
        .collect();
    assert_eq!(
        files,
        vec!["epoch-1.bin".to_owned()],
        "只留一代凭据：{files:?}"
    );
    assert_eq!(
        std::fs::metadata(store.epoch_path(1)).unwrap().len() as usize,
        blob,
        "留下的就是那一份字节"
    );
}

/// 旧布局的房间：`Store::at` 打开时迁到新布局，旧文件改名保留（设计 §5.1）。
#[test]
fn an_old_room_file_is_migrated_and_kept() {
    let _guard = stats::exclusive();
    let pin = "41".repeat(32);
    let disk = Disk::new("127.0.0.1:9", &pin, None).unwrap();
    let room = disk.room.clone();
    let dir = tempfile::tempdir().unwrap();
    Store::at(dir.path(), &room)
        .unwrap()
        .plant_legacy(&disk)
        .unwrap();
    // 盘上有旧整份文件：重新打开就迁到新布局
    let store = Store::at(dir.path(), &room).unwrap();
    assert!(store.take_note().is_none(), "旧文件能解开就不该有提示");
    assert!(store.exists());
    assert_eq!(store.load().unwrap().room, room);
    assert!(
        dir.path().join(&room).join("state-1.json").is_file(),
        "新布局的三件套应当就位"
    );
    assert!(
        dir.path().join(format!("{room}.room.v6")).is_file(),
        "旧文件按决策 4 永久保留"
    );
    store.save(&disk).unwrap();
    assert!(
        !dir.path().join(format!("{room}.room")).exists(),
        "迁移之后不再往旧路径写"
    );
}

/// 房间目录里有快照吗（新布局的文件名带代数：`state-<seq>.json`）。
fn has_snapshot(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("state-") && name.ends_with(".json")
        })
    })
}

/// 房间目录里那一份本代凭据的字节数（文件名带代数，测试里不想猜代数）。
fn epoch_file_len(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .find(|entry| entry.file_name().to_string_lossy().starts_with("epoch-"))
        .map(|entry| entry.metadata().unwrap().len())
        .expect("新布局的房间目录里应当有一份 epoch-<seq>.bin")
}

/// 从源码里截出 `head` 那个函数（或分支）的块：从它的第一个 `{` 到配对的 `}`。
///
/// 这不是语义检查，是一条「这段代码里不该再出现某个调用」的门禁：比编译器弱一档，
/// 但挡得住「顺手又加回一次整份落盘」。
fn fn_body<'a>(src: &'a str, head: &str) -> &'a str {
    let at = src
        .find(head)
        .unwrap_or_else(|| panic!("源码里找不到 {head}"));
    let mut depth = 0usize;
    let mut started = false;
    for (index, ch) in src[at..].char_indices() {
        match ch {
            '{' => {
                depth += 1;
                started = true;
            }
            '}' => {
                depth -= 1;
                if started && depth == 0 {
                    return &src[at..at + index + 1];
                }
            }
            _ => {}
        }
    }
    panic!("{head} 的括号没有配平");
}

/// 发送与投递路径不许整份落盘（第 4、5 步的 grep 门禁）。
#[test]
fn the_send_and_deliver_paths_persist_no_whole_snapshot() {
    let publish = fn_body(include_str!("../client.rs"), "async fn publish(");
    assert!(
        publish.contains("reserve_send("),
        "发送前要预留代次：一条 Send 记录 + sync_data"
    );
    assert!(
        !publish.contains("store.save"),
        "发送路径不该整份落盘：{publish}"
    );
    let deliver = fn_body(include_str!("disk.rs"), "fn deliver(");
    assert!(
        deliver.contains("record_delivery("),
        "投递要追加一条 Recv 记录"
    );
    assert!(
        !deliver.contains("store.save"),
        "投递不该整份落盘：{deliver}"
    );
}

/// 展示确认与回执不许整份落盘（第 5 步的 grep 门禁）。
#[test]
fn displaying_and_acking_persist_no_whole_snapshot() {
    let src = include_str!("../client.rs");
    let ack = fn_body(src, "async fn ack(");
    assert!(ack.contains("persist_ack("), "回执之前要先持久：{ack}");
    assert!(!ack.contains("store.save"), "回执不该整份落盘：{ack}");
    let displayed = fn_body(src, "Input::Displayed(key) =>");
    assert!(
        displayed.contains("self.d.ack = Some(key)"),
        "待确认位只记在内存：{displayed}"
    );
    assert!(
        !displayed.contains("store.save"),
        "展示确认不该整份落盘：{displayed}"
    );
}

/// 把一份已装好的本代凭据接到房间状态上（其余字段按落盘形状凑）。
fn seated(
    keys: Keys,
    pin: &str,
    room: String,
    who: Id,
    admin: super::disk::Admin,
    state: (Epoch, Public, [u8; 32]),
) -> Disk {
    let (epoch, authority, chain) = state;
    let mut disk = Disk::new("127.0.0.1:9", pin, None).unwrap();
    disk.room = room;
    disk.who = who;
    disk.keys = keys;
    disk.owner = Some(authority);
    disk.chain = chain;
    disk.epoch = Some(epoch);
    disk.admin = Some(admin);
    disk
}

/// 这一份两人房的现场：真 MLS 群（`cipher::rotate` + `install`），不跑中继。
///
/// 收发两侧的重放与去重要推进真棘轮、要真房间密钥，所以这里不能用占位字节；
/// 这也是「不跑中继也能测崩溃恢复」的最小代价。写盘线程与迁移的用例也用它。
pub(super) fn boarded_pair() -> (Disk, Disk) {
    let pin = "41".repeat(32);
    let owner_keys = Keys::new();
    let member_keys = Keys::new();
    let owner = owner_keys.public();
    let member = member_keys.public();
    let room = owner.room().unwrap();
    let mut members = BTreeMap::new();
    let mut chains = BTreeMap::new();
    for author in [&owner, &member] {
        let chain = nonce();
        chains.insert(author.ed.clone(), chain);
        members.insert(
            author.ed.clone(),
            Member {
                author: author.clone(),
                chain,
            },
        );
    }
    let packets = cipher::rotate(&owner_keys, 1, &mut members, None).unwrap();
    let mut states = BTreeMap::new();
    for (who, packet) in packets {
        let chain = chains[&who];
        let installed = cipher::install(&room, &who, 1, &packet, chain, None).unwrap();
        states.insert(who, installed);
    }
    let admin = || super::disk::Admin {
        members: members.clone(),
        tickets: Default::default(),
        txn: None,
        registered: true,
    };
    let owner_disk = seated(
        owner_keys,
        &pin,
        room.clone(),
        owner.ed.clone(),
        admin(),
        states.remove(&owner.ed).unwrap(),
    );
    let member_disk = seated(
        member_keys,
        &pin,
        room,
        member.ed.clone(),
        admin(),
        states.remove(&member.ed).unwrap(),
    );
    (owner_disk, member_disk)
}

/// 第 4 步的崩溃注入：`Send` 记录写进日志并 `sync_data` 之后、密文入网之前崩掉。
///
/// 重启时按那条记录重放：真实发送路径把棘轮推进到崩溃前那一步，所以加密计数连续、
/// 下一次发送不会复用 generation + nonce（设计 §2.3）。
#[test]
fn a_send_record_left_by_a_crash_advances_the_ratchet_on_restart() {
    let _guard = stats::exclusive();
    let (mut disk, _) = boarded_pair();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &disk.room).unwrap();
    store.save(&disk).unwrap();
    let before = disk.epoch.as_ref().unwrap().encrypt_counter().unwrap();
    // 真实发送路径的顺序：算代内计数 → 打包 → 记日志并 sync（`publish` 走到这一步）→ [崩]
    let counter = disk.epoch.as_ref().unwrap().encrypt_counter().unwrap();
    let _blob = disk
        .epoch
        .as_mut()
        .unwrap()
        .post(&disk.keys, &disk.room, "", b"hi")
        .unwrap();
    store.reserve_send(&disk, disk.n(), counter).unwrap();
    assert_eq!(counter, before, "记录写的就是这次发送占用的代内计数");
    drop(store);
    // 重启：载入 → 按 Send 重放 → 压缩
    let reopened = Store::at(dir.path(), &disk.room).unwrap();
    let after = reopened.load().unwrap();
    let resumed = after.epoch.as_ref().unwrap().encrypt_counter().unwrap();
    assert_eq!(
        resumed,
        counter + 1,
        "重放把棘轮推进到崩溃前那一步：加密计数连续"
    );
    assert!(resumed > counter, "重启后不能复用崩溃前用过的代内计数");
}

/// 第 5 步的崩溃注入：`Recv` 记录写进日志之后、`ack` 之前崩掉。
///
/// 重启后同一条重投必须被 `seen` 吃掉（`Ok(None)`：界面不会再拿到一次），
/// 回执照旧发得出去——「先持久后确认」（设计 §3.4、§3.6）。
#[test]
fn a_recv_record_left_by_a_crash_is_swallowed_by_seen_after_restart() {
    let _guard = stats::exclusive();
    let (mut owner, member) = boarded_pair();
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path(), &member.room).unwrap();
    store.save(&member).unwrap();
    let blob = owner
        .epoch
        .as_mut()
        .unwrap()
        .post(&owner.keys, &owner.room, "", b"hello")
        .unwrap();
    let mut member = member;
    let first = member.deliver(&store, 1, &blob).unwrap();
    assert!(first.is_some(), "第一次投递要解出这条消息");
    drop(store);
    // 重启：载入 → 按 Recv 重放（只入 seen，不重解密文）→ 压缩
    let reopened = Store::at(dir.path(), &member.room).unwrap();
    let mut disk = reopened.load().unwrap();
    let key = id(blob.as_bytes());
    assert!(
        disk.epoch.as_ref().unwrap().seen(&key),
        "重放把这条消息记进了 seen"
    );
    let again = disk.deliver(&reopened, 1, &blob).unwrap();
    assert!(again.is_none(), "重投必须被 seen 吃掉：界面不再拿一次");
    // 先持久后确认：ack 之前先 sync（这里没有待落的追加，sync 是空操作）
    reopened.persist_ack(&disk).unwrap();
}

//! 落盘成本基线：一条消息收 / 发各落几次盘、每次多少字节。
//!
//! 中继跑在本机回环上（`board::serve_on`），两个客户端各用一份临时目录里的房间状态
//! （`Store::at`），不碰真实数据根。收一条消息依次落盘「交付 → 展示确认 → 确认」三次，
//! 发一条消息在密文入网前落一次；每次都是整份房间状态的密封副本。

#![cfg(not(target_os = "android"))]

use super::*;
use crate::network::board::durable::server::Hub;
use crate::network::board::serve_on;
use crate::network::tls::TlsCertIdentity;
use std::time::Duration;

/// 2 人房间里收一条 1 KiB 文本的单次整份保存量级：一次保存就是这一份状态的密封副本。
///
/// 状态里那段 MLS 树是随机密钥的加密副本，同机实测单次在 78.7k–92.3k B 之间波动（约
/// ±15%），所以不锁一个精确窗口，只锁两条：密封副本与明文状态同量级（见用例），以及
/// 不超过基线的 1.5 倍（一次保存写进了不该写的东西这类数量级回归仍会被抓住）。发文那一次
/// 的字节数同样不稳（实测 84.8k–97.3k），只锁次数。
const SAVE_BASELINE: usize = 80806;
/// 单次整份保存的绝对上限：基线（Windows + DPAPI 实测中位数）的 1.5 倍。
const SAVE_CEILING: usize = SAVE_BASELINE * 3 / 2;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_message_costs_three_saves_on_receive_and_one_on_send() {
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

    // ---- 计量：发一条 1 KiB 文本（房主）----
    stats::take();
    let text = "a".repeat(1024);
    owner
        .input(Input::Say(text.clone()), &mut owner_inbox)
        .await
        .unwrap();
    let sent = stats::take();
    println!(
        "发一条 1 KiB 文本：整份保存 {} 次 / {} B（单次 {} B）；底层原子写 {} 次 / {} B；中继落盘 {} 次 / {} B",
        sent.saves,
        sent.save_bytes,
        sent.save_avg(),
        sent.writes,
        sent.write_bytes,
        sent.relay_writes,
        sent.relay_bytes
    );
    assert_eq!(sent.saves, 1, "发一条消息只该在密文入网前落一次盘");
    assert_eq!(sent.send, 1, "这一次保存来自 publish");
    assert_eq!(sent.writes, 1, "底层原子写同样只有一次");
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
        "收一条消息：交付 {} / 展示确认 {} / 确认 {} 次整份保存，共 {} 次 / {} B；单次 {} B（最少 {} B，最多 {} B）；底层原子写 {} 次 / {} B；中继落盘 {} 次 / {} B",
        received.deliver,
        received.display,
        received.ack,
        received.saves,
        received.save_bytes,
        received.save_avg(),
        received.save_min,
        received.save_max,
        received.writes,
        received.write_bytes,
        received.relay_writes,
        received.relay_bytes
    );
    assert_eq!(
        (received.deliver, received.display, received.ack),
        (1, 1, 1),
        "收一条消息固定是交付、展示确认、确认三次落盘"
    );
    assert_eq!(received.saves, 3, "收一条消息只该落三次盘");
    assert_eq!(received.writes, 3, "每次整份保存只落一个文件");
    // 每次保存就是这一份状态的密封副本：密封后不会比明文小，也不该多出半页（DPAPI 头
    // 实测约 390 B）。这条与随机波动无关，比锁一个字节窗口更能说明落的是同一份状态。
    let state = json(&join.d).unwrap().len();
    for (name, bytes) in [("最少", received.save_min), ("最多", received.save_max)] {
        assert!(
            (state..=state + 4096).contains(&bytes),
            "{name}单次 {bytes} B 不是这份状态（明文 {state} B）的密封副本"
        );
    }
    assert!(
        received.save_max <= SAVE_CEILING,
        "单次整份保存 {} B 超过上限 {SAVE_CEILING} B",
        received.save_max
    );

    relay.abort();
}

/// 相邻代的成员更新包装不上时，它是这一代消息的唯一副本：第一次装失败不许确认，按
/// 1 s / 4 s / 16 s 退避重试三次；三次都失败才确认掉，并只提示一次「读不到」。
#[tokio::test]
async fn a_control_frame_that_fails_to_install_is_retried_before_it_is_acked() {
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
    // 第三次重试也装不上：三次退避都用尽了，才确认掉并提示一次
    chat.retry_install().await.unwrap();
    assert_eq!(
        chat.d.ack.as_deref(),
        Some(key.as_str()),
        "重试用尽之后必须确认，否则后面的消息一直堵在它身上"
    );
    let notices = seen.borrow().clone();
    assert_eq!(notices.len(), 1, "读不出来只提示一次：{notices:?}");
    assert!(notices[0].contains("读不出来"), "{}", notices[0]);
    // 没有第四次：这一条不再重试、也不再提示
    chat.retry_install().await.unwrap();
    assert_eq!(seen.borrow().len(), 1);
    assert_eq!(chat.d.ack.as_deref(), Some(key.as_str()));
}

/// 等批准时被中继回 `Removed`（房主拒绝，或那张码过期 / 作废）：会话带着「重新要码」的提示结束，
/// 本地状态既不装代也不留下已入群的假象。
#[tokio::test]
async fn a_rejected_application_ends_the_wait_with_a_reason() {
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

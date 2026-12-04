use super::*;

const CID: [u8; 32] = [3u8; 32];
const SEED: [u8; 32] = [5u8; 32];
const KEY: [u8; 32] = [7u8; 32];
/// 本机设备 id：与卡片里的种子区分开。
const ME: [u8; 32] = [2u8; 32];
/// 房间里的另一个成员：非作者身份用它。
const OTHER: [u8; 32] = [6u8; 32];

/// 造一张自洽的卡片：4096 字节落在 64 KiB 档，1 片；作者（卡片 seed）是 SEED。
fn card(seeds: &[[u8; 32]]) -> Card {
    Card {
        v: 1,
        k: K_CARD.to_string(),
        cid: id_hex(&CID),
        root: id_hex(&CID),
        name: "a.bin".into(),
        size: 4096,
        chunk: pipe::CHUNK_64K,
        chunks: 1,
        key: id_hex(&KEY),
        seed: id_hex(&SEED),
        seeds: seeds.iter().map(id_hex).collect(),
        mode: pipe::MODE_PIPE,
        created: 1_700_000_000,
        expires: 1_700_086_400,
    }
}

fn no_post() -> impl FnMut(&[u8]) -> Result<()> {
    |_: &[u8]| Ok(())
}

fn req() -> PullRequest {
    PullRequest {
        k: K_REQ.to_string(),
        cid: id_hex(&CID),
        seed: id_hex(&SEED),
        from: 0,
        nonce: id_hex(&[1u8; 32]),
    }
}

/// 同一个 req，但指向本机这颗种子：会走到回 acc 与起种子任务那一步。
fn toward_me() -> PullRequest {
    PullRequest {
        seed: id_hex(&ME),
        ..req()
    }
}

/// 会话参数：地址故意留空，`RelayEndpoint::parse` 立刻失败，不起任何网络动作。
fn fake_net() -> Net {
    Net {
        room: [1u8; 32],
        address: String::new(),
        pin: String::new(),
        device: SigningKey::from_bytes(&[3u8; 32]),
        root: std::env::temp_dir(),
    }
}

fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nyarl-pull-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn encode_decode_roundtrip_all_five() {
    let author = SigningKey::from_bytes(&[9u8; 32])
        .verifying_key()
        .to_bytes();
    let messages = [
        Msg::Card(card(&[SEED])),
        Msg::Req(req()),
        Msg::Acc(PullAccept {
            k: K_ACC.to_string(),
            cid: id_hex(&CID),
            puller: id_hex(&author),
            transfer: 0,
        }),
        Msg::Rej(PullReject {
            k: K_REJ.to_string(),
            cid: id_hex(&CID),
            puller: id_hex(&author),
            code: 2,
        }),
        Msg::Wd(CardWithdraw {
            k: K_WD.to_string(),
            cid: id_hex(&CID),
        }),
    ];
    for msg in messages {
        let bytes = encode(&msg).unwrap();
        assert!(is_pull(&bytes));
        assert_eq!(decode(&bytes), Some(msg));
    }
}

#[test]
fn decode_rejects_bad_json() {
    let mut bytes = PULL_TAG.to_vec();
    bytes.extend_from_slice(b"{\"k\":");
    assert!(is_pull(&bytes));
    assert_eq!(decode(&bytes), None);
}

#[test]
fn decode_rejects_unknown_prefix_and_kind() {
    assert_eq!(decode(b"hello"), None);
    let mut bytes = b"\xffNYB4/ctl\x01".to_vec();
    bytes.extend_from_slice(&encode(&Msg::Card(card(&[]))).unwrap()[PULL_TAG.len()..]);
    assert_eq!(decode(&bytes), None);
    let mut bytes = PULL_TAG.to_vec();
    bytes.extend_from_slice(br#"{"k":"zzz","cid":"00"}"#);
    assert_eq!(decode(&bytes), None);
    // 拒绝码越界：形状对但值不合法，一样拒。
    let mut bytes = PULL_TAG.to_vec();
    bytes.extend_from_slice(
        format!(
            r#"{{"k":"rej","cid":"{}","puller":"{}","code":9}}"#,
            id_hex(&CID),
            id_hex(&[1u8; 32])
        )
        .as_bytes(),
    );
    assert_eq!(decode(&bytes), None);
}

#[test]
fn card_table_dedupes_and_appends_seeds() {
    let (mut pulls, mut inbox) = Pulls::new(ME);
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    pulls.on_msg(SEED, Msg::Card(card(&[OTHER])), &mut no_post());
    assert_eq!(pulls.cards.len(), 1);
    let seeds = pulls.seeds.get(&CID).unwrap();
    assert_eq!(seeds.len(), 2);
    assert_eq!(seeds[0], SEED, "作者排在最前");
    assert_eq!(seeds[1], OTHER);
    assert_eq!(inbox.try_recv().unwrap(), PullEvent::Card(card(&[SEED])));
    match inbox.try_recv().unwrap() {
        PullEvent::Card(shown) => assert_eq!(shown.seeds.len(), 2),
        other => panic!("期望卡片事件，实际 {other:?}"),
    }
}

/// H2：卡片必须绑定作者（作者即 card.seed），别人冒用同一个 cid 一律丢弃。
#[test]
fn card_from_other_author_is_dropped() {
    let (mut pulls, _inbox) = Pulls::new(ME);
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    assert_eq!(pulls.list().len(), 1);
    let mut forged = card(&[]);
    forged.name = "evil.bin".into();
    pulls.on_msg(OTHER, Msg::Card(forged), &mut no_post());
    assert_eq!(pulls.list()[0].name, "a.bin", "他人的卡片进不了表");
    assert_eq!(pulls.seeds.get(&CID).unwrap(), &vec![SEED]);
}

/// H2：同一 cid 换了作者（seed 变了）不能覆盖已存的卡片。
#[test]
fn same_cid_different_seed_cannot_overwrite() {
    let (mut pulls, _inbox) = Pulls::new(ME);
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    let mut stolen = card(&[]);
    stolen.seed = id_hex(&OTHER);
    stolen.name = "stolen.bin".into();
    // 作者字段与 card.seed 一致（看上去自洽），但它不是这张卡片的原作者。
    pulls.on_msg(OTHER, Msg::Card(stolen), &mut no_post());
    let kept = &pulls.list()[0];
    assert_eq!(kept.name, "a.bin");
    assert_eq!(kept.seed, id_hex(&SEED));
    assert_eq!(pulls.seeds.get(&CID).unwrap(), &vec![SEED]);
}

/// H2：非作者一颗种子也塞不进种子表，更占不满 MAX_SEEDS。
#[test]
fn foreign_cards_cannot_fill_the_seed_table() {
    let (mut pulls, _inbox) = Pulls::new(ME);
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    for i in 0..MAX_SEEDS as u8 {
        let mut fake = card(&[SEED]);
        fake.seed = id_hex(&[0x80 | i; 32]);
        fake.name = format!("fake{i}.bin");
        fake.seeds = (0..MAX_SEEDS as u8).map(|j| id_hex(&[j; 32])).collect();
        pulls.on_msg([0x80 | i; 32], Msg::Card(fake), &mut no_post());
    }
    assert_eq!(
        pulls.seeds.get(&CID).unwrap(),
        &vec![SEED],
        "外人既进不了卡片表，也塞不进任何一颗种子"
    );
    // 真种子照样进得去
    pulls.on_msg(SEED, Msg::Card(card(&[[9u8; 32]])), &mut no_post());
    assert_eq!(pulls.seeds.get(&CID).unwrap().len(), 2);
}

#[test]
fn withdraw_clears_card_and_seeds() {
    let (mut pulls, _inbox) = Pulls::new(ME);
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    assert_eq!(pulls.list().len(), 1);
    let wd = CardWithdraw {
        k: K_WD.to_string(),
        cid: id_hex(&CID),
    };
    pulls.on_msg(SEED, Msg::Wd(wd), &mut no_post());
    assert!(pulls.list().is_empty());
    assert!(pulls.seeds.get(&CID).is_none());
}

/// H1：撤销绑定作者，他人发来的 wd 不生效，且同一 cid 只提示一次。
#[test]
fn withdraw_from_other_author_is_ignored_once() {
    let (mut pulls, mut inbox) = Pulls::new(ME);
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    let wd = CardWithdraw {
        k: K_WD.to_string(),
        cid: id_hex(&CID),
    };
    for _ in 0..3 {
        pulls.on_msg(OTHER, Msg::Wd(wd.clone()), &mut no_post());
    }
    assert_eq!(pulls.list().len(), 1, "他人的撤销删不掉卡片");
    assert_eq!(pulls.seeds.get(&CID).unwrap(), &vec![SEED]);
    let mut problems = 0;
    while let Ok(event) = inbox.try_recv() {
        if let PullEvent::Warned { cid, reason } = event {
            assert_eq!(cid, id_hex(&CID));
            assert_eq!(reason, "忽略了他人对卡片的撤销");
            problems += 1;
        }
    }
    assert_eq!(problems, 1, "同一 cid 只报一次");
}

#[test]
fn reject_maps_to_failed_event() {
    let (mut pulls, mut inbox) = Pulls::new(ME);
    let rej = PullReject {
        k: K_REJ.to_string(),
        cid: id_hex(&CID),
        puller: id_hex(&[1u8; 32]),
        code: 2,
    };
    pulls.on_msg([0u8; 32], Msg::Rej(rej), &mut no_post());
    assert_eq!(
        inbox.try_recv().unwrap(),
        PullEvent::Failed {
            cid: id_hex(&CID),
            direction: Direction::Download,
            reason: "种子拒绝：种子没有这张卡片".into(),
        }
    );
}

#[test]
fn resolve_needs_twelve_chars_and_unique_hit() {
    let (mut pulls, _inbox) = Pulls::new(ME);
    let mut second = card(&[]);
    second.cid = id_hex(&[4u8; 32]);
    second.root = second.cid.clone();
    pulls.on_msg(SEED, Msg::Card(card(&[])), &mut no_post());
    pulls.on_msg(SEED, Msg::Card(second), &mut no_post());
    assert!(pulls.resolve("0011").is_err());
    assert!(pulls.resolve("zzzzzzzzzzzz").is_err());
    assert!(pulls
        .resolve("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
        .is_err());
    let cid = id_hex(&CID);
    assert_eq!(pulls.resolve(&cid).unwrap(), cid);
    assert_eq!(pulls.resolve(&cid[..13]).unwrap(), cid);
}

#[tokio::test]
async fn request_posts_one_req_that_decodes_back() {
    let (mut pulls, _inbox) = Pulls::new(ME);
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    let mut posted: Vec<Vec<u8>> = Vec::new();
    let text = pulls
        .request(&id_hex(&CID)[..12], &mut |bytes| {
            posted.push(bytes.to_vec());
            Ok(())
        })
        .unwrap();
    assert!(text.contains("已请求"), "{text}");
    assert_eq!(posted.len(), 1, "一条请求只投一票");
    match decode(&posted[0]).unwrap() {
        Msg::Req(req) => {
            assert_eq!(req.cid, id_hex(&CID));
            assert_eq!(req.seed, id_hex(&SEED));
            assert_eq!(req.from, 0);
        }
        other => panic!("期望拉取请求，实际 {other:?}"),
    }
    assert!(pulls.reqs.lock().contains_key(&CID));
}

/// M2：请求发出后等不到 Acc，到期要报「种子未响应」并清掉请求。
#[tokio::test]
async fn request_times_out_when_no_seed_answers() {
    let (mut pulls, mut inbox) = Pulls::new(ME);
    pulls.req_wait = Duration::from_millis(10);
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    pulls.request(&id_hex(&CID)[..12], &mut no_post()).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!pulls.reqs.lock().contains_key(&CID), "超时要清掉请求");
    let mut failed = 0;
    while let Ok(event) = inbox.try_recv() {
        if let PullEvent::Failed {
            cid,
            direction,
            reason,
        } = event
        {
            assert_eq!(cid, id_hex(&CID));
            assert_eq!(direction, Direction::Download);
            assert_eq!(reason, "种子未响应");
            failed += 1;
        }
    }
    assert_eq!(failed, 1);
}

/// M2：期间收到 Acc 就取消超时任务，不再报「种子未响应」。
#[tokio::test]
async fn accepted_answer_cancels_the_timeout() {
    let (mut pulls, mut inbox) = Pulls::new(ME);
    pulls.req_wait = Duration::from_millis(10);
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    pulls.request(&id_hex(&CID)[..12], &mut no_post()).unwrap();
    let acc = PullAccept {
        k: K_ACC.to_string(),
        cid: id_hex(&CID),
        puller: id_hex(&ME),
        transfer: 0,
    };
    pulls.on_msg(SEED, Msg::Acc(acc), &mut no_post());
    assert!(!pulls.reqs.lock().contains_key(&CID), "Acc 收下即摘掉请求");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut expired = 0;
    while let Ok(event) = inbox.try_recv() {
        if let PullEvent::Failed { reason, .. } = event {
            if reason == "种子未响应" {
                expired += 1;
            }
        }
    }
    assert_eq!(expired, 0, "收到 Acc 后不该再报超时");
}

#[test]
fn request_refuses_own_card_and_unknown_cid() {
    let mut posted = 0usize;
    // 卡片里的唯一种子就是本机：没有别的设备可拉
    let (mut pulls, _inbox) = Pulls::new(SEED);
    pulls.on_msg(SEED, Msg::Card(card(&[])), &mut no_post());
    let result = pulls.request(&id_hex(&CID), &mut |_| {
        posted += 1;
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(posted, 0);
    // 卡片表里没有这个前缀：一条都不发
    let (mut pulls, _inbox) = Pulls::new(ME);
    assert!(pulls.request(&id_hex(&CID), &mut no_post()).is_err());
    assert!(pulls.request("0011", &mut no_post()).is_err());
}

#[test]
fn describe_marks_only_failures_as_errors() {
    let card = card(&[SEED]);
    let info = describe(&PullEvent::Card(card.clone())).unwrap();
    assert!(info.contains("a.bin"), "{info}");
    assert!(info.contains("1 个种子"), "{info}");
    assert_eq!(short_cid(&card.cid), &card.cid[..12]);
    assert_eq!(short_cid("0011"), "0011");
    let progress = describe(&PullEvent::Progress {
        cid: card.cid.clone(),
        name: "a.bin".into(),
        done: 1024,
        total: 4096,
    })
    .unwrap();
    assert_eq!(progress, "拉取 a.bin · 1024/4096 字节");
    let seed = describe(&PullEvent::Seed {
        cid: card.cid.clone(),
        name: "a.bin".into(),
        sent: 2048,
        total: 4096,
    })
    .unwrap();
    assert_eq!(seed, "分享 a.bin · 2048/4096 字节");
    let done = describe(&PullEvent::Done {
        cid: card.cid.clone(),
        name: "a.bin".into(),
        path: std::path::PathBuf::from("a.bin"),
        size: 4096,
    })
    .unwrap();
    assert_eq!(done, "已下载 a.bin · 4096 字节\n已存到 a.bin");
    let err = describe(&PullEvent::Failed {
        cid: card.cid.clone(),
        direction: Direction::Download,
        reason: "断了".into(),
    })
    .unwrap_err();
    assert_eq!(
        err,
        format!("下载失败：断了（卡片 cid {}…）", &card.cid[..12])
    );
    // 卡片表的警告不是传输失败：没有方向，也不算失败。
    let warned = describe(&PullEvent::Warned {
        cid: card.cid.clone(),
        reason: "忽略了他人对卡片的撤销".into(),
    })
    .unwrap();
    assert_eq!(
        warned,
        format!("卡片 {}…：忽略了他人对卡片的撤销", &card.cid[..12])
    );
}

/// 控制消息的明文不能撞上房间的 handoff 控制帧前缀：撞上就会被 Payload::control()
/// 截走，控制面整条静默失效（两者都以 0xFF 开头，只差第 5 个字节）。
#[test]
fn pull_tag_never_looks_like_a_room_control_frame() {
    use crate::network::board::group::handoff;
    assert!(!handoff::is_control(PULL_TAG));
    let bytes = encode(&Msg::Card(card(&[SEED]))).unwrap();
    assert!(!handoff::is_control(&bytes));
    assert!(is_pull(&bytes));
}

#[test]
fn offer_then_drop_round_trip() {
    let path = temp_file("a.bin", &[7u8; 4096]);
    let (mut pulls, mut inbox) = Pulls::new(ME);
    let mut posted: Vec<Vec<u8>> = Vec::new();
    let line = format!("/offer {}", path.display());
    let text = pulls
        .command(&line, &mut |bytes| {
            posted.push(bytes.to_vec());
            Ok(())
        })
        .unwrap()
        .unwrap();
    assert!(text.contains("已报卡片"), "{text}");
    assert_eq!(posted.len(), 1);
    let card = match decode(&posted[0]).unwrap() {
        Msg::Card(card) => card,
        other => panic!("期望卡片，实际 {other:?}"),
    };
    assert_eq!(card.seeds, vec![id_hex(&ME)]);
    assert_eq!(card.size, 4096);
    let key = id32(&card.cid).unwrap();
    assert!(pulls.mine.contains_key(&key));
    assert_eq!(inbox.try_recv().unwrap(), PullEvent::Card(card.clone()));
    // /cards 打印卡片行
    let listed = pulls.command("/cards", &mut no_post()).unwrap().unwrap();
    assert!(listed.contains("1 个种子"), "{listed}");
    // /drop 用前 12 位：投一条 wd，清 mine 与卡片表
    let line = format!("/drop {}", &card.cid[..12]);
    let mut posted: Vec<Vec<u8>> = Vec::new();
    let text = pulls
        .command(&line, &mut |bytes| {
            posted.push(bytes.to_vec());
            Ok(())
        })
        .unwrap()
        .unwrap();
    assert!(text.contains("已撤销"), "{text}");
    assert!(matches!(decode(&posted[0]).unwrap(), Msg::Wd(_)));
    assert!(!pulls.cards.contains_key(&key));
    assert!(pulls.mine.is_empty());
    std::fs::remove_file(&path).ok();
}

/// M6：单张卡片上限 64 GiB（协议天花板：65536 片 x 1 MiB，也是中继单次传输上限）。
#[test]
fn offer_size_gate_is_the_protocol_ceiling() {
    assert!(check_offer_size(MAX_OFFER).is_ok(), "正好 64 GiB 通过");
    assert!(check_offer_size(0).is_ok());
    let error = check_offer_size(MAX_OFFER + 1).unwrap_err().to_string();
    assert!(
        error.starts_with("单个文件最大 64 GiB") && error.contains("上限"),
        "{error}"
    );
    assert_eq!(MAX_OFFER, 64 * 1024 * 1024 * 1024);
}

/// 重启：本机的卡片表没了，但账上还有那张卡 —— 启动时据此撤回，而不是留一张点也拉不动的卡。
#[test]
fn a_restart_lists_the_cards_it_left_in_the_relay() {
    use ed25519_dalek::SigningKey;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("种子.bin");
    std::fs::write(&file, b"nyarl").unwrap();
    let root = dir.path().join("rooms");
    std::fs::create_dir_all(&root).unwrap();
    let open = || {
        Pulls::open(
            [8u8; 32],
            "127.0.0.1:1".into(),
            String::new(),
            SigningKey::from_bytes(&[9u8; 32]),
            root.clone(),
        )
        .unwrap()
    };
    let (mut first, _inbox) = open();
    let mut posted = Vec::new();
    first
        .offer(&file, &mut |bytes| {
            posted.push(bytes.to_vec());
            Ok(())
        })
        .unwrap();
    assert_eq!(posted.len(), 1, "报卡片就是一条 Post");
    assert!(matches!(decode(&posted[0]).unwrap(), Msg::Card(_)));
    let cid = first.mine.keys().next().copied().unwrap();

    // 重启之后：卡片表空，账还在
    let (mut restarted, _inbox) = open();
    assert!(restarted.cards.is_empty());
    let stale = restarted.stale_cards();
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].0, id_hex(&cid));
    assert_eq!(stale[0].1, "种子.bin");
    let wd = restarted.withdrawal(&stale[0].0).unwrap();
    assert!(matches!(decode(&wd).unwrap(), Msg::Wd(_)), "撤回是一条 Wd");
    // 撤回成功之后划账：下一次启动不再重复撤
    restarted.forgot(&stale[0].0);
    assert!(open().0.stale_cards().is_empty());
}

#[test]
fn command_ignores_unrelated_lines() {
    let (mut pulls, _inbox) = Pulls::new(ME);
    assert!(pulls.command("/say hi", &mut no_post()).is_none());
    assert!(pulls.command("/members", &mut no_post()).is_none());
    let empty = pulls.command("/cards", &mut no_post()).unwrap().unwrap();
    assert_eq!(empty, "还没有收到卡片");
    // /drop 别人的卡片：不投任何字节
    pulls.on_msg(SEED, Msg::Card(card(&[SEED])), &mut no_post());
    let mut posted = 0usize;
    assert!(pulls
        .drop_card(&id_hex(&CID)[..12], &mut |_| {
            posted += 1;
            Ok(())
        })
        .is_err());
    assert_eq!(posted, 0);
}

#[test]
fn accepted_needs_a_live_relay_and_a_real_file() {
    // 不是我的卡片：一条 acc 都不发，也不报错
    let (mut pulls, mut inbox) = Pulls::new(SEED);
    pulls.on_msg(OTHER, Msg::Req(req()), &mut no_post());
    assert!(inbox.try_recv().is_err());
    // 是我的卡片但源文件不在：报失败，不发 acc
    pulls.mine.insert(
        CID,
        Owned {
            path: PathBuf::from("no-such-file.bin"),
            name: "a.bin".into(),
            seed: SEED,
        },
    );
    let mut posted = 0usize;
    pulls.on_msg(OTHER, Msg::Req(req()), &mut |_| {
        posted += 1;
        Ok(())
    });
    assert_eq!(posted, 0);
    assert_eq!(
        inbox.try_recv().unwrap(),
        PullEvent::Failed {
            cid: id_hex(&CID),
            direction: Direction::Upload,
            reason: "源文件已不在，卡片作废".into()
        }
    );
}

/// M1：请求指向的种子不是本机就不抢答、不起种子任务。
#[tokio::test]
async fn accepted_ignores_req_for_another_seed() {
    let path = temp_file("a.bin", &[1u8; 16]);
    let (mut pulls, _inbox) = Pulls::new(ME);
    pulls.net = Some(fake_net());
    pulls.mine.insert(
        CID,
        Owned {
            path: path.clone(),
            name: "a.bin".into(),
            seed: ME,
        },
    );
    let mut posted = 0usize;
    // req.seed 指向 SEED，而本机是 ME：不抢答
    pulls.on_msg(OTHER, Msg::Req(req()), &mut |_| {
        posted += 1;
        Ok(())
    });
    assert_eq!(posted, 0);
    assert!(pulls.jobs.is_empty());
    // 指向本机才回 acc，并按拉取方各自起一条种子任务
    let mut mine_req = req();
    mine_req.seed = id_hex(&ME);
    pulls.on_msg(OTHER, Msg::Req(mine_req), &mut |_| {
        posted += 1;
        Ok(())
    });
    assert_eq!(posted, 1);
    assert_eq!(pulls.jobs.len(), 1);
    assert!(pulls.jobs.contains_key(&(CID, Role::Seed, OTHER)));
    pulls.close();
    std::fs::remove_file(&path).ok();
}

/// H5：同一个 cid 的种子任务按拉取方各存一条，停一条不影响另一条。
#[tokio::test]
async fn two_seed_jobs_for_one_cid_coexist() {
    let (mut pulls, _inbox) = Pulls::new(ME);
    pulls.net = Some(fake_net());
    pulls.mine.insert(
        CID,
        Owned {
            path: PathBuf::from("a.bin"),
            name: "a.bin".into(),
            seed: ME,
        },
    );
    let (first, second) = ([0xAAu8; 32], [0xBBu8; 32]);
    pulls.spawn_seed(CID, first);
    pulls.spawn_seed(CID, second);
    assert_eq!(pulls.jobs.len(), 2, "同 cid 两条种子连接并存");
    pulls.stop((CID, Role::Seed, first));
    assert_eq!(pulls.jobs.len(), 1);
    assert!(pulls.jobs.contains_key(&(CID, Role::Seed, second)));
    pulls.close();
    assert!(pulls.jobs.is_empty());
}

/// N21：同一拉取方的种子任务还没结束，重复的 req 既不回 acc、也不重起；结束了才替换。
#[tokio::test]
async fn duplicate_req_keeps_the_running_seed_job() {
    let path = temp_file("a.bin", &[1u8; 16]);
    let (mut pulls, _inbox) = Pulls::new(ME);
    pulls.net = Some(fake_net());
    pulls.mine.insert(
        CID,
        Owned {
            path: path.clone(),
            name: "a.bin".into(),
            seed: ME,
        },
    );
    // 一条不会自己结束的任务，代表「上一趟连接还在传」。
    pulls.jobs.insert(
        (CID, Role::Seed, OTHER),
        tokio::spawn(std::future::pending::<()>()),
    );
    let mut posted = 0usize;
    pulls.on_msg(OTHER, Msg::Req(toward_me()), &mut |_| {
        posted += 1;
        Ok(())
    });
    assert_eq!(posted, 0, "旧任务还活着就不能回 acc");
    assert!(!pulls
        .jobs
        .get(&(CID, Role::Seed, OTHER))
        .unwrap()
        .is_finished());
    // 旧任务已经结束：这时才允许替换，acc 也照发。
    pulls
        .jobs
        .insert((CID, Role::Seed, OTHER), tokio::spawn(async {}));
    tokio::task::yield_now().await;
    assert!(
        pulls
            .jobs
            .get(&(CID, Role::Seed, OTHER))
            .unwrap()
            .is_finished(),
        "替身任务应当已结束"
    );
    pulls.on_msg(OTHER, Msg::Req(toward_me()), &mut |_| {
        posted += 1;
        Ok(())
    });
    assert_eq!(posted, 1, "旧任务结束后要回 acc");
    assert_eq!(pulls.jobs.len(), 1, "同一个拉取方只留一条种子任务");
    pulls.close();
    std::fs::remove_file(&path).ok();
}

/// M3：重试按卡片 seeds 顺序换下一颗种子，不再死钉第一颗。
#[test]
fn retries_rotate_through_the_seed_list() {
    let second = [8u8; 32];
    let card = card(&[SEED, second]);
    let order = seed_order(&card, &ME);
    assert_eq!(order, vec![SEED, second], "主种子在前，其余按列表顺序");
    assert_eq!(seed_at(&order, SEED, 0), Some(SEED));
    assert_eq!(
        seed_at(&order, SEED, 1),
        Some(second),
        "第一颗失败后换下一颗"
    );
    assert_eq!(seed_at(&order, SEED, 2), Some(SEED), "用尽一轮再从头来");
    // 本机永远不进候选
    assert_eq!(seed_order(&card, &SEED), vec![second]);
    assert!(seed_at(&[], SEED, 0).is_none());
}

#[test]
fn arrived_ignores_foreign_acc() {
    let (mut pulls, mut inbox) = Pulls::new(ME);
    pulls.cards.insert(CID, card(&[SEED]));
    pulls.reqs.lock().insert(CID, req());
    // 不是本机的 acc（puller 字段对不上）：不起任务、不报错
    let acc = PullAccept {
        k: K_ACC.to_string(),
        cid: id_hex(&CID),
        puller: id_hex(&[9u8; 32]),
        transfer: 0,
    };
    pulls.on_msg(SEED, Msg::Acc(acc), &mut no_post());
    assert!(inbox.try_recv().is_err());
    assert!(
        pulls.reqs.lock().contains_key(&CID),
        "请求还在，等真正的 acc"
    );
}

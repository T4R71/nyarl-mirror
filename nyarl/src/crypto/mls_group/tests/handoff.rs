//! PQ 房间密钥的代次与交接（handoff）用例：负载形状、绑定、换代与旧格式拒收。

use super::*;

#[test]
fn handoff_payload_roundtrips_and_rejects_malformed_state() {
    let binding = HandoffBinding {
        group_id: [0x51; 32],
        epoch: HANDOFF_EPOCH,
    };
    let handoff = PqRoomKeyHandoff {
        binding: Some(binding),
        generation: 3,
        pq_gen: 2,
        encrypt_counter: 27,
        pq_key_history: vec![(0, [0x01; 32]), (1, [0x02; 32])],
        recv_counters: vec![([0x0A; 32], 5), ([0x0B; 32], 9)],
        key: [0x42; 32],
    };
    let encoded = handoff.encode();
    assert_eq!(encoded.first().copied(), Some(PQ_HANDOFF_BOUND_VERSION));
    let decoded = PqRoomKeyHandoff::decode(&encoded).expect("decode handoff");
    assert_eq!(decoded.binding, Some(binding));
    assert_eq!(decoded.generation, 3);
    assert_eq!(decoded.pq_gen, 2);
    assert_eq!(decoded.encrypt_counter, 27);
    // 历史只带最近 HANDOFF_HISTORY_GENERATIONS 代（H2/L7）
    assert_eq!(decoded.pq_key_history, vec![(1, [0x02; 32])]);
    assert_eq!(
        decoded.recv_counters,
        vec![([0x0A; 32], 5), ([0x0B; 32], 9)]
    );
    assert_eq!(decoded.key, [0x42; 32]);

    // 截断、版本不符、历史代次不早于当前代次都必须拒绝
    assert!(PqRoomKeyHandoff::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut wrong_version = encoded.clone();
    wrong_version[0] = 0x7F;
    assert!(PqRoomKeyHandoff::decode(&wrong_version).is_err());
    let mut forged = handoff.clone();
    forged.pq_key_history = vec![(5, [0x33; 32])];
    assert!(PqRoomKeyHandoff::decode(&forged.encode()).is_err());
}

#[test]
fn creator_handoff_keeps_new_member_in_sync_after_a_full_ratchet_interval() {
    let group_id = vec![0x77u8; 32];
    let mut creator = MlsGroupState::create(group_id, "creator", 0, false).unwrap();
    // 创建者在欢迎新人之前已经发满一个棘轮周期：内层 pq_gen 与发送计数器都已推进
    for i in 0..12 {
        let _ = creator
            .encrypt_message(format!("pre-join {i}").as_bytes())
            .expect("pre-join encrypt");
    }
    assert_eq!(
        creator.pq_gen, 1,
        "pre-join traffic must advance the ratchet"
    );
    assert_eq!(creator.encrypt_counter, 12);

    let mut joiner = MlsGroupState::prepare_joiner("joiner").unwrap();
    let joiner_kp = joiner.export_key_package().unwrap();
    // 交接负载走线格式（与 MlsWelcome 一致：encode → 线 → decode）
    let handoff_bytes = creator
        .pq_room_key_handoff(HANDOFF_EPOCH)
        .expect("handoff")
        .encode();
    let (welcome, tree) = creator.produce_welcome(&joiner_kp).unwrap();
    joiner.join_from_welcome(&welcome, &tree).unwrap();
    let handoff = PqRoomKeyHandoff::decode(&handoff_bytes).expect("decode handoff");
    joiner
        .install_pq_room_key_handoff(&handoff, HANDOFF_EPOCH)
        .expect("install handoff");
    assert_eq!(joiner.pq_gen, creator.pq_gen);
    assert_eq!(joiner.encrypt_counter, 12);
    assert_eq!(joiner.pq_room_key_gen(), creator.pq_room_key_gen());

    // 创建者 → 加入者：跨过两个棘轮周期仍能解开
    for i in 0..12 {
        let ct = creator
            .encrypt_message(format!("post-join {i}").as_bytes())
            .expect("post-join encrypt");
        assert_eq!(
            joiner.decrypt_message(&ct).expect("joiner decrypt"),
            format!("post-join {i}").into_bytes()
        );
    }
    // 加入者 → 创建者
    for i in 0..12 {
        let ct = joiner
            .encrypt_message(format!("reply {i}").as_bytes())
            .expect("joiner encrypt");
        assert_eq!(
            creator.decrypt_message(&ct).expect("creator decrypt"),
            format!("reply {i}").into_bytes()
        );
    }
}

#[test]
fn raw_key_only_install_desyncs_a_new_member() {
    // 回归反证：旧的「只交接 32 字节密钥」路径在创建者已推进代次后必然解不开，
    // 这正是 H1 要修的缺陷；本用例证明上面那条测试确实能抓到这个错误。
    let group_id = vec![0x7Au8; 32];
    let mut creator = MlsGroupState::create(group_id, "creator", 0, false).unwrap();
    for i in 0..12 {
        let _ = creator
            .encrypt_message(format!("pre-join {i}").as_bytes())
            .expect("pre-join encrypt");
    }
    assert_eq!(creator.pq_gen, 1);

    let mut joiner = MlsGroupState::prepare_joiner("joiner").unwrap();
    let joiner_kp = joiner.export_key_package().unwrap();
    let raw_key = creator.pq_room_key_bytes().expect("room key");
    let (welcome, tree) = creator.produce_welcome(&joiner_kp).unwrap();
    joiner.join_from_welcome(&welcome, &tree).unwrap();
    joiner.install_initial_pq_room_key(raw_key);
    assert_eq!(joiner.pq_gen, 0);

    let ct = creator.encrypt_message(b"after join").expect("encrypt");
    assert!(
        joiner.decrypt_message(&ct).is_err(),
        "只交接原始密钥时加入者必然解不开（H1）"
    );
}

#[test]
fn forged_large_pq_gen_is_rejected_and_leaves_pq_state_untouched() {
    // 三人房间：攻击者（成员，拿得到密钥链）、受害者（创建者）、
    // 无辜成员（代次仍为 0）。
    let (mut victim, mut attacker, mut innocent) = setup_three_member_group();
    let original_key = victim.pq_room_key_bytes();
    let original_gen = victim.pq_gen;
    let original_history = pq_history_snapshot(&victim);
    let original_counters = victim.recv_counters.clone();
    assert_eq!(original_gen, 0);

    // 攻击者自己把密钥链推到第 100 代（对成员来说只是 100 次哈希），
    // 然后用第 100 代的密钥封一条真正的消息，在密文头里自称 pq_gen=100。
    let mut key = Zeroizing::new(attacker.pq_room_key_bytes().expect("attacker key"));
    for _ in 0..100 {
        key = kdf::derive_room_ratchet_key(&*key).expect("derive ratchet key");
    }
    use openmls::prelude::tls_codec::Serialize as _;
    let epoch_id = attacker
        .group
        .as_ref()
        .expect("attacker group")
        .epoch()
        .tls_serialize_detached()
        .expect("epoch serialize");
    let counter = 0u32;
    let msg_key = kdf::derive_room_message_key(&*key, &epoch_id, counter).expect("msg key");
    let inner = sealed_box::seal(&msg_key, b"forged high generation payload");
    let mut malicious_plaintext = Vec::with_capacity(6 + inner.len());
    malicious_plaintext.extend_from_slice(&counter.to_le_bytes());
    malicious_plaintext.extend_from_slice(&100u16.to_le_bytes());
    malicious_plaintext.extend_from_slice(&inner);
    let malicious = encrypt_raw_application(&mut attacker, &malicious_plaintext);

    let err = victim
        .decrypt_message(&malicious)
        .expect_err("forged pq_gen must be rejected");
    assert!(err.to_string().contains("越界"), "unexpected: {err}");
    assert_eq!(victim.pq_gen_reject_count(), 1);
    // 状态完全不变：密钥、代次、历史、接收计数器
    assert_eq!(victim.pq_gen, original_gen);
    assert_eq!(victim.pq_room_key_bytes(), original_key);
    assert_eq!(pq_history_snapshot(&victim), original_history);
    assert_eq!(victim.recv_counters, original_counters);

    // 关键回归：被拒后，仍待在 0 代的无辜成员发来的消息必须还能解开。
    // 旧实现会在这里已经把本地代次推到 100（历史只留 5 代），两边永久错位。
    let innocent_ct = innocent
        .encrypt_message(b"innocent still at generation zero")
        .expect("innocent encrypt");
    assert_eq!(
        victim
            .decrypt_message(&innocent_ct)
            .expect("innocent decrypt"),
        b"innocent still at generation zero"
    );
    assert_eq!(victim.pq_gen_reject_count(), 1);
}

#[test]
fn missing_room_key_fails_closed_for_encrypt_and_decrypt() {
    let (mut sender, mut receiver) = setup_group_pair();
    receiver.pq_room_key = None;

    // 加密侧：无密钥直接报错，不产生任何输出
    let err = receiver
        .encrypt_message(b"must not leave in the clear")
        .expect_err("encrypt without room key must fail");
    assert!(err.to_string().contains("PqRoomKey"), "unexpected: {err}");
    assert!(!err.to_string().contains("must not leave"));

    // 解密侧：对端发来的裸明文（没有内层包裹）不得被当成用户消息交付
    let raw_plain = encrypt_raw_application(&mut sender, b"bare plaintext from peer");
    let err = receiver
        .decrypt_message(&raw_plain)
        .expect_err("decrypt without room key must fail");
    assert!(err.to_string().contains("PqRoomKey"), "unexpected: {err}");

    // 正常包裹的消息同样拒绝
    let wrapped = sender.encrypt_message(b"wrapped message").expect("encrypt");
    let err = receiver
        .decrypt_message(&wrapped)
        .expect_err("wrapped must fail too");
    assert!(err.to_string().contains("PqRoomKey"), "unexpected: {err}");
}

#[test]
fn receiver_catches_up_a_lagging_generation_within_the_retained_window() {
    // H12a: 发送方每 ROOM_RATCHET_INTERVAL 条消息自推进一代 pq_key。接收方在这期间一条
    // 都没收到（离线）。回来后的第一条消息已在第 3 代——旧实现只认当前/当前+1，会把这条
    // 消息判越界，而且之后没有任何补救路径，等于永久失联。
    let (mut sender, mut receiver) = setup_group_pair();
    receiver
        .configure_offline_delivery()
        .expect("configure offline delivery");
    for _ in 0..30 {
        let _dropped = sender.encrypt_message(b"lost in transit").unwrap();
    }
    assert_eq!(sender.pq_gen, 2, "第 11/21 条消息各推进一代");
    assert_eq!(receiver.pq_gen, 0);
    let ciphertext = sender
        .encrypt_message(b"first message after a long offline gap")
        .unwrap();
    assert_eq!(sender.pq_gen, 3, "第 31 条消息推进到第 3 代");

    assert_eq!(
        receiver
            .decrypt_message(&ciphertext)
            .expect("catch up within window"),
        b"first message after a long offline gap"
    );
    assert_eq!(receiver.pq_gen, 3, "接收方追上发送方代次");
    // 被跨过的代次仍在历史里，之后乱序到达的旧代消息还能解开。
    let kept: Vec<u16> = pq_history_snapshot(&receiver)
        .into_iter()
        .map(|(generation, _)| generation)
        .collect();
    assert_eq!(kept, vec![0, 1, 2]);
}

#[test]
fn duplicate_credential_key_packages_cannot_create_a_second_leaf() {
    // L8: 同一凭据只允许一个叶子。否则 leaf_index_for_peer 命中多个叶子，群主既无法
    // 定向移除，也可能把房间密钥交给冒充者。
    let mut owner = MlsGroupState::create(vec![0x5Au8; 32], "owner", 0, false).unwrap();
    let real = MlsGroupState::prepare_joiner("dup-credential").unwrap();
    let impostor = MlsGroupState::prepare_joiner("dup-credential").unwrap();
    let real_kp = real.export_key_package().unwrap();
    let impostor_kp = impostor.export_key_package().unwrap();

    let err = owner
        .add_board_packages(&[real_kp.clone(), impostor_kp.clone()])
        .expect_err("batch with duplicate credentials must be rejected");
    assert!(err.to_string().contains("重复"), "unexpected: {err}");
    assert_eq!(owner.member_count(), 1, "整批拒绝，不动群组状态");

    owner
        .add_member_commit(&real_kp)
        .expect("first add succeeds");
    assert_eq!(owner.member_count(), 2);
    let err = owner
        .add_member_commit(&impostor_kp)
        .expect_err("credential already present must be rejected");
    assert!(err.to_string().contains("重复"), "unexpected: {err}");
    assert_eq!(owner.member_count(), 2, "拒绝时不动群组状态");
    owner
        .leaf_index_for_peer("dup-credential")
        .expect("凭据仍然唯一定位到一个叶子");
}

/// 绑在本状态这一代上的最小交接负载：只带 gen 与 key
fn handoff_for(state: &MlsGroupState, generation: u32, key: [u8; 32]) -> PqRoomKeyHandoff {
    PqRoomKeyHandoff {
        binding: Some(state.handoff_binding(HANDOFF_EPOCH).expect("binding")),
        generation,
        pq_gen: 0,
        encrypt_counter: 0,
        pq_key_history: Vec::new(),
        recv_counters: Vec::new(),
        key,
    }
}

#[test]
fn adopt_pq_room_key_handoff_rejects_generation_rollback() {
    let (mut creator, _joiner) = setup_group_pair();
    creator.set_pq_room_key([0x11; 32], 4);
    let rollback = handoff_for(&creator, 3, [0x22; 32]);
    let err = creator
        .adopt_pq_room_key_handoff(&rollback, HANDOFF_EPOCH)
        .expect_err("回滚代次必须拒绝");
    assert!(err.to_string().contains("回滚"), "unexpected: {err}");
    assert_eq!(creator.pq_room_key_gen(), 4, "拒绝时不动本地代次");
    assert_eq!(creator.pq_room_key_bytes(), Some([0x11; 32]));
    assert!(creator.retired_pq_room_keys().is_empty());
}

#[test]
fn adopt_pq_room_key_handoff_is_idempotent_for_same_generation_and_key() {
    let (mut creator, mut joiner) = setup_group_pair();
    for i in 0..3 {
        let _ = creator
            .encrypt_message(format!("pre {i}").as_bytes())
            .expect("creator encrypt");
    }
    let handoff = creator.pq_room_key_handoff(HANDOFF_EPOCH).expect("handoff");
    // 加入者自己发过一条：本地计数器与交接负载不同，幂等采用不得把它改回去
    let ct = joiner.encrypt_message(b"local").expect("joiner encrypt");
    assert!(creator.decrypt_message(&ct).is_ok());
    let counter_before = joiner.encrypt_counter;
    joiner
        .adopt_pq_room_key_handoff(&handoff, HANDOFF_EPOCH)
        .expect("同代次同钥必须幂等");
    assert_eq!(
        joiner.encrypt_counter, counter_before,
        "重复投递不得回退计数器"
    );
    assert_eq!(joiner.pq_room_key_gen(), handoff.generation);
    assert_eq!(joiner.pq_room_key_bytes(), Some(handoff.key));
}

#[test]
fn adopt_pq_room_key_handoff_rejects_same_generation_with_different_key() {
    let (_creator, mut joiner) = setup_group_pair();
    let before = joiner.pq_room_key_bytes().expect("room key");
    let generation = joiner.pq_room_key_gen();
    let conflicting = handoff_for(&joiner, generation, [0xEE; 32]);
    let err = joiner
        .adopt_pq_room_key_handoff(&conflicting, HANDOFF_EPOCH)
        .expect_err("同代次异钥必须拒绝");
    assert!(err.to_string().contains("密钥不同"), "unexpected: {err}");
    assert_eq!(joiner.pq_room_key_bytes(), Some(before));
    assert_eq!(joiner.pq_room_key_gen(), generation);
}

#[test]
fn adopt_pq_room_key_handoff_installs_newer_generation_and_retires_previous_key() {
    let (_creator, mut joiner) = setup_group_pair();
    let previous = joiner.pq_room_key_bytes().expect("room key");
    let mut handoff = handoff_for(&joiner, 3, [0x44; 32]);
    handoff.pq_gen = 1;
    handoff.encrypt_counter = 7;
    handoff.pq_key_history = vec![(0, [0x55; 32])];
    handoff.recv_counters = vec![([0x66; 32], 9)];
    joiner
        .adopt_pq_room_key_handoff(&handoff, HANDOFF_EPOCH)
        .expect("adopt newer generation");
    assert_eq!(joiner.pq_room_key_gen(), 3);
    assert_eq!(joiner.pq_room_key_bytes(), Some([0x44; 32]));
    assert_eq!(joiner.pq_gen, 1);
    assert_eq!(joiner.encrypt_counter, 7);
    assert_eq!(joiner.recv_counters.get(&[0x66; 32]), Some(&9));
    assert_eq!(joiner.retired_pq_room_keys(), vec![(0, previous)]);
}

#[test]
fn handoff_binding_mismatch_is_rejected_and_counted() {
    let (creator, mut joiner) = setup_group_pair();
    let handoff = creator.pq_room_key_handoff(HANDOFF_EPOCH).expect("handoff");
    let bound = handoff.binding.expect("绑定版负载必须带绑定");
    let before = PqRoomKeyHandoff::reject_count();
    let mut foreign_room = handoff.clone();
    foreign_room.binding = Some(HandoffBinding {
        group_id: [0x99; 32],
        ..bound
    });
    let err = joiner
        .install_pq_room_key_handoff(&foreign_room, HANDOFF_EPOCH)
        .expect_err("跨房间的交接负载必须拒收");
    assert!(err.to_string().contains("群标识"), "unexpected: {err}");
    let mut foreign_epoch = handoff.clone();
    foreign_epoch.binding = Some(HandoffBinding {
        epoch: bound.epoch + 1,
        ..bound
    });
    let err = joiner
        .install_pq_room_key_handoff(&foreign_epoch, HANDOFF_EPOCH)
        .expect_err("跨代次的交接负载必须拒收");
    assert!(err.to_string().contains("代次"), "unexpected: {err}");
    assert_eq!(
        PqRoomKeyHandoff::reject_count(),
        before + 2,
        "两次拒收都要计数"
    );
    assert_eq!(
        (joiner.pq_gen, joiner.encrypt_counter),
        (0, 0),
        "拒收不改本地状态"
    );
    // 同一份负载绑对了就能装
    joiner
        .install_pq_room_key_handoff(&handoff, HANDOFF_EPOCH)
        .expect("同房间同代次的交接负载必须能装");
    assert_eq!(joiner.pq_room_key_bytes(), Some(handoff.key));
}

#[test]
fn handoff_carries_one_generation_so_new_members_cannot_read_older_traffic() {
    let (mut creator, mut joiner) = setup_group_pair();
    let early = creator.encrypt_message(b"gen0 traffic").expect("encrypt");
    let mut mid = Vec::new();
    for i in 0..21 {
        let ct = creator
            .encrypt_message(format!("pre {i}").as_bytes())
            .expect("send");
        if i == 9 {
            mid = ct;
        }
    }
    assert_eq!(creator.pq_gen, 2);
    assert_eq!(
        creator.pq_key_history.len(),
        2,
        "本地仍按 ROOM_RATCHET_HISTORY 留历史"
    );
    let handoff = creator.pq_room_key_handoff(HANDOFF_EPOCH).expect("handoff");
    assert_eq!(HANDOFF_HISTORY_GENERATIONS, 1);
    assert_eq!(handoff.pq_key_history.len(), 1, "交接默认只带当前代");
    assert_eq!(
        handoff.pq_key_history[0].0,
        creator.pq_gen - 1,
        "带的是紧邻的上一代"
    );
    // v2 解码守同一个上限：手工塞进第二条历史必须被拒
    let encoded = handoff.encode();
    let mut forged = encoded[..52].to_vec();
    forged.extend_from_slice(&7u16.to_le_bytes());
    forged.extend_from_slice(&[0x77; 32]);
    forged.extend_from_slice(&encoded[52 + 34..]);
    forged[51] = 2;
    assert!(
        PqRoomKeyHandoff::decode(&forged).is_err(),
        "v2 超过 1 代历史必须拒收"
    );
    joiner
        .install_pq_room_key_handoff(&handoff, HANDOFF_EPOCH)
        .expect("install handoff");
    assert_eq!(joiner.pq_gen, creator.pq_gen);
    assert!(
        joiner.decrypt_message(&early).is_err(),
        "加入前的 gen 0 流量必须解不开"
    );
    assert_eq!(
        joiner.decrypt_message(&mid).expect("gen 1 在途消息仍可解"),
        b"pre 9"
    );
}

#[test]
fn legacy_handoff_still_decodes_but_is_refused_on_install() {
    let legacy = PqRoomKeyHandoff {
        binding: None,
        generation: 3,
        pq_gen: 4,
        encrypt_counter: 9,
        pq_key_history: vec![(0, [1; 32]), (1, [2; 32]), (2, [3; 32]), (3, [4; 32])],
        recv_counters: vec![([0x0A; 32], 5)],
        key: [0x42; 32],
    };
    let encoded = legacy.encode();
    assert_eq!(encoded.first().copied(), Some(PQ_HANDOFF_LEGACY_VERSION));
    let decoded = PqRoomKeyHandoff::decode(&encoded).expect("旧格式仍可解码");
    assert_eq!(decoded.binding, None, "旧格式没有房间/代次绑定");
    assert_eq!(
        decoded.pq_key_history.len(),
        4,
        "旧格式按 ROOM_RATCHET_HISTORY 读历史"
    );
    assert_eq!((decoded.generation, decoded.encrypt_counter), (3, 9));
    let (creator, mut joiner) = setup_group_pair();
    let before = PqRoomKeyHandoff::reject_count();
    let err = joiner
        .install_pq_room_key_handoff(&decoded, HANDOFF_EPOCH)
        .expect_err("旧格式交接负载必须拒收");
    assert!(err.to_string().contains("旧版"), "unexpected: {err}");
    assert_eq!(PqRoomKeyHandoff::reject_count(), before + 1);
    // 同一个状态上，绑定正确的 v2 负载照常能装
    let bound = creator.pq_room_key_handoff(HANDOFF_EPOCH).expect("handoff");
    joiner
        .install_pq_room_key_handoff(&bound, HANDOFF_EPOCH)
        .expect("绑定版可以装");
}

//! crypto::mls_group 的单测（cfg(test) 子模块，可直接访问父模块私有字段）。

use super::message::{check_replay_counter, replay_sender_key};
use super::pq_inner::{
    HandoffBinding, HANDOFF_HISTORY_GENERATIONS, PQ_HANDOFF_BOUND_VERSION,
    PQ_HANDOFF_LEGACY_VERSION,
};
use super::*;

mod handoff;

/// 测试用的房间代次：同一代内交接，绑定的代次必须一致
const HANDOFF_EPOCH: u64 = 7;

fn setup_group_pair() -> (MlsGroupState, MlsGroupState) {
    let group_id = vec![0x55u8; 32];
    let mut creator = MlsGroupState::create(group_id, "creator", 0, false).unwrap();
    let mut joiner = MlsGroupState::prepare_joiner("joiner").unwrap();
    let joiner_kp = joiner.export_key_package().unwrap();
    let (welcome, tree) = creator.produce_welcome(&joiner_kp).unwrap();
    joiner.join_from_welcome(&welcome, &tree).unwrap();
    let pq_key = creator.pq_room_key_bytes().unwrap();
    joiner.install_initial_pq_room_key(pq_key);
    (creator, joiner)
}

fn merge_received_commit(state: &mut MlsGroupState, commit_bytes: &[u8]) {
    let message = MlsMessageIn::tls_deserialize(&mut &commit_bytes[..])
        .expect("deserialize MLS commit")
        .extract();
    let group = state.group.as_mut().expect("joined group");
    let processed = match message {
        MlsMessageBodyIn::PrivateMessage(message) => group
            .process_message(&state.backend, message)
            .expect("process private MLS commit"),
        MlsMessageBodyIn::PublicMessage(message) => group
            .process_message(&state.backend, message)
            .expect("process public MLS commit"),
        _ => panic!("expected MLS commit message"),
    };
    let ProcessedMessageContent::StagedCommitMessage(staged_commit) = processed.into_content()
    else {
        panic!("expected staged MLS commit");
    };
    group
        .merge_staged_commit(&state.backend, *staged_commit)
        .expect("merge staged MLS commit");
}

fn setup_three_member_group() -> (MlsGroupState, MlsGroupState, MlsGroupState) {
    let (mut creator, mut first_joiner) = setup_group_pair();
    let mut second_joiner = MlsGroupState::prepare_joiner("second-joiner").unwrap();
    let key_package_bytes = second_joiner.export_key_package().unwrap();
    let key_package = KeyPackageIn::tls_deserialize(&mut &key_package_bytes[..])
        .expect("deserialize second joiner key package")
        .validate(creator.backend.crypto(), ProtocolVersion::Mls10)
        .expect("validate second joiner key package");

    let (commit, welcome, _) = creator
        .group
        .as_mut()
        .expect("creator group")
        .add_members(&creator.backend, &creator.signer, &[key_package])
        .expect("add second joiner");
    let commit_bytes = commit
        .tls_serialize_detached()
        .expect("serialize add commit");
    creator
        .group
        .as_mut()
        .expect("creator group")
        .merge_pending_commit(&creator.backend)
        .expect("merge creator add commit");
    merge_received_commit(&mut first_joiner, &commit_bytes);

    let welcome_bytes = welcome
        .tls_serialize_detached()
        .expect("serialize second welcome");
    let tree_bytes = creator
        .group
        .as_ref()
        .expect("creator group")
        .export_ratchet_tree()
        .tls_serialize_detached()
        .expect("serialize ratchet tree");
    second_joiner
        .join_from_welcome(&welcome_bytes, &tree_bytes)
        .expect("second joiner joins");
    second_joiner.install_initial_pq_room_key(creator.pq_room_key_bytes().expect("room key"));

    (creator, first_joiner, second_joiner)
}

fn encrypt_raw_application(state: &mut MlsGroupState, plaintext: &[u8]) -> Vec<u8> {
    state
        .group
        .as_mut()
        .expect("joined group")
        .create_message(&state.backend, &state.signer, plaintext)
        .expect("encrypt raw MLS application message")
        .tls_serialize_detached()
        .expect("serialize raw MLS application message")
}

fn pq_history_snapshot(state: &MlsGroupState) -> Vec<(u16, [u8; 32])> {
    state
        .pq_key_history
        .iter()
        .map(|(generation, key)| (*generation, **key))
        .collect()
}

#[test]
fn test_create_and_encrypt() {
    let group_id = vec![0x10u8; 32];
    let mut state = MlsGroupState::create(group_id.clone(), "test-group", 0, false).unwrap();
    let plain = b"hello mls group";
    let ct = state.encrypt_message(plain).unwrap();
    assert!(!ct.is_empty());
}

#[test]
fn test_export_key_package() {
    let group_id = vec![0x20u8; 32];
    let state = MlsGroupState::create(group_id, "test-kp", 0, false).unwrap();
    let kp = state.export_key_package().unwrap();
    assert!(!kp.is_empty());
}

#[test]
fn test_prepare_joiner() {
    let state = MlsGroupState::prepare_joiner("test-joiner").unwrap();
    assert!(state.group.is_none());
    assert!(!state.export_key_package().unwrap().is_empty());
}

#[test]
fn test_encrypt_decrypt_roundtrip() {
    let (mut creator, mut joiner) = setup_group_pair();
    let plain = b"hello secure room";
    let ct = creator.encrypt_message(plain).unwrap();
    let dec = joiner.decrypt_message(&ct).unwrap();
    assert_eq!(dec, plain);
}

#[test]
fn test_decrypt_tampered_ciphertext_fails() {
    let (mut creator, mut joiner) = setup_group_pair();
    let plain = b"tamper me";
    let mut ct = creator.encrypt_message(plain).unwrap();
    let last = ct.len().saturating_sub(1);
    if let Some(byte) = ct.get_mut(last) {
        *byte ^= 0x01;
    }
    assert!(joiner.decrypt_message(&ct).is_err());
}

#[test]
fn invalid_high_generation_inner_ciphertext_does_not_commit_pq_state() {
    let (mut sender, mut receiver) = setup_group_pair();
    let original_key = receiver.pq_room_key_bytes();
    let original_generation = receiver.pq_gen;
    let original_history = pq_history_snapshot(&receiver);
    let original_counters = receiver.recv_counters.clone();

    let wrong_key = [0xA5; 32];
    let invalid_inner = sealed_box::seal(&wrong_key, b"invalid high generation payload");
    let mut malicious_plaintext = Vec::with_capacity(6 + invalid_inner.len());
    malicious_plaintext.extend_from_slice(&0u32.to_le_bytes());
    malicious_plaintext.extend_from_slice(&3u16.to_le_bytes());
    malicious_plaintext.extend_from_slice(&invalid_inner);
    let malicious_ciphertext = encrypt_raw_application(&mut sender, &malicious_plaintext);

    assert!(receiver.decrypt_message(&malicious_ciphertext).is_err());
    assert_eq!(receiver.pq_room_key_bytes(), original_key);
    assert_eq!(receiver.pq_gen, original_generation);
    assert_eq!(pq_history_snapshot(&receiver), original_history);
    assert_eq!(receiver.recv_counters, original_counters);

    let valid_ciphertext = sender
        .encrypt_message(b"valid message after rejected high generation")
        .expect("encrypt valid follow-up");
    assert_eq!(
        receiver
            .decrypt_message(&valid_ciphertext)
            .expect("decrypt valid follow-up"),
        b"valid message after rejected high generation"
    );
    assert_eq!(receiver.pq_gen, original_generation);
    assert_eq!(receiver.pq_room_key_bytes(), original_key);
}

#[test]
fn test_replay_same_message_fails() {
    let (mut creator, mut joiner) = setup_group_pair();
    let ct = creator.encrypt_message(b"replay test").unwrap();
    let first = joiner.decrypt_message(&ct).unwrap();
    assert_eq!(first, b"replay test");
    assert!(joiner.decrypt_message(&ct).is_err());
}

#[test]
fn replay_counter_keys_include_member_leaf_and_message_epoch() {
    let (creator, _joiner) = setup_group_pair();
    let group = creator.group.as_ref().expect("joined group");
    let epoch = group.epoch();
    let sender_keys: Vec<[u8; 32]> = group
        .members()
        .map(|member| replay_sender_key(&Sender::Member(member.index), epoch).unwrap())
        .collect();
    assert_eq!(sender_keys.len(), 2);
    assert_ne!(sender_keys[0], sender_keys[1]);
    assert_ne!(
        sender_keys[0],
        replay_sender_key(
            &Sender::Member(LeafNodeIndex::new(0)),
            (epoch.as_u64() + 1).into()
        )
        .expect("next epoch sender key")
    );
    assert!(replay_sender_key(&Sender::NewMemberProposal, epoch).is_err());

    let mut counters = HashMap::new();
    check_replay_counter(&counters, &sender_keys[0], 0).expect("first sender counter zero");
    counters.insert(sender_keys[0], 0);
    check_replay_counter(&counters, &sender_keys[1], 0)
        .expect("second sender counter zero is independent");
    assert!(check_replay_counter(&counters, &sender_keys[0], 0).is_err());
}

#[test]
fn two_members_can_each_send_counter_zero_and_each_replay_is_rejected() {
    let (mut receiver, mut first_sender, mut second_sender) = setup_three_member_group();
    assert_eq!(first_sender.encrypt_counter, 0);
    assert_eq!(second_sender.encrypt_counter, 0);

    let first_ciphertext = first_sender
        .encrypt_message(b"first sender counter zero")
        .unwrap();
    let second_ciphertext = second_sender
        .encrypt_message(b"second sender counter zero")
        .unwrap();
    assert_eq!(first_sender.encrypt_counter, 1);
    assert_eq!(second_sender.encrypt_counter, 1);

    assert_eq!(
        receiver.decrypt_message(&first_ciphertext).unwrap(),
        b"first sender counter zero"
    );
    assert_eq!(
        receiver.decrypt_message(&second_ciphertext).unwrap(),
        b"second sender counter zero"
    );
    assert_eq!(receiver.recv_counters.len(), 2);
    assert!(receiver.decrypt_message(&first_ciphertext).is_err());
    assert!(receiver.decrypt_message(&second_ciphertext).is_err());

    first_sender.encrypt_counter = 0;
    second_sender.encrypt_counter = 0;
    let first_counter_reuse = first_sender
        .encrypt_message(b"first counter replay")
        .unwrap();
    let second_counter_reuse = second_sender
        .encrypt_message(b"second counter replay")
        .unwrap();
    assert!(receiver.decrypt_message(&first_counter_reuse).is_err());
    assert!(receiver.decrypt_message(&second_counter_reuse).is_err());
}

fn peer_id_hex(seed: u8) -> String {
    hex::encode([seed; 32])
}

/// 凭据即 peer id 的两人房间（模拟 join_room 以自身 peer id 作 MLS 凭据）
fn setup_peer_identified_pair() -> (MlsGroupState, MlsGroupState, String, String) {
    let creator_peer = peer_id_hex(0xAA);
    let joiner_peer = peer_id_hex(0xBB);
    let group_id = vec![0x66u8; 32];
    let mut creator = MlsGroupState::create(group_id, &creator_peer, 0, false).unwrap();
    let mut joiner = MlsGroupState::prepare_joiner(&joiner_peer).unwrap();
    let joiner_kp = joiner.export_key_package().unwrap();
    let (welcome, tree) = creator.produce_welcome(&joiner_kp).unwrap();
    joiner.join_from_welcome(&welcome, &tree).unwrap();
    joiner.install_initial_pq_room_key(creator.pq_room_key_bytes().unwrap());
    (creator, joiner, creator_peer, joiner_peer)
}

#[test]
fn room_key_generation_is_strictly_monotonic() {
    let (mut creator, mut joiner) = setup_group_pair();
    let old_key = joiner.pq_room_key_bytes().expect("joiner key");
    assert_eq!(joiner.pq_room_key_gen(), 0);

    let rotated = creator.rotate_pq_room_key().expect("rotated key");
    assert_eq!(creator.pq_room_key_gen(), 1);
    assert_ne!(rotated, old_key);

    // 代号 0 不大于当前 0：丢弃，密钥与代号都不变
    assert!(!joiner.set_pq_room_key(rotated, 0));
    assert_eq!(joiner.pq_room_key_bytes().expect("joiner key"), old_key);
    assert_eq!(joiner.pq_room_key_gen(), 0);

    // 代号 1 更大：覆盖旧密钥并推进代号
    assert!(joiner.set_pq_room_key(rotated, 1));
    assert_eq!(joiner.pq_room_key_bytes().expect("joiner key"), rotated);
    assert_eq!(joiner.pq_room_key_gen(), 1);

    // 重放同一代号：丢弃
    assert!(!joiner.set_pq_room_key([0x42; 32], 1));
    assert_eq!(joiner.pq_room_key_bytes().expect("joiner key"), rotated);

    // 更高代号：生效
    assert!(joiner.set_pq_room_key([0x43; 32], 2));
    assert_eq!(joiner.pq_room_key_gen(), 2);
    assert_eq!(joiner.pq_room_key_bytes().expect("joiner key"), [0x43; 32]);
}

#[test]
fn rotated_room_key_starts_a_fresh_inner_ratchet() {
    let (mut creator, mut joiner) = setup_group_pair();
    for _ in 0..3 {
        let ciphertext = creator.encrypt_message(b"before rotation").unwrap();
        assert_eq!(
            joiner.decrypt_message(&ciphertext).unwrap(),
            b"before rotation"
        );
    }
    // 轮换前产生的一条密文：安装新密钥后必须解不开（旧内层密钥链已切断）
    let pre_rotation = creator.encrypt_message(b"stale").unwrap();

    let new_key = creator.rotate_pq_room_key().expect("rotated key");
    assert_eq!(creator.pq_gen, 0);
    assert_eq!(creator.pq_room_key_gen(), 1);
    assert!(joiner.set_pq_room_key(new_key, creator.pq_room_key_gen()));
    assert_eq!(joiner.pq_gen, 0);
    assert!(joiner.decrypt_message(&pre_rotation).is_err());

    let ciphertext = creator.encrypt_message(b"after rotation").unwrap();
    assert_eq!(
        joiner.decrypt_message(&ciphertext).unwrap(),
        b"after rotation"
    );
}

#[test]
fn removal_resolves_leaf_by_peer_credential_and_advances_key_generation() {
    let (mut creator, mut joiner, creator_peer, joiner_peer) = setup_peer_identified_pair();
    assert_eq!(creator.member_count(), 2);
    let mut actual = creator.member_peer_ids();
    actual.sort();
    let mut expected = vec![creator_peer.clone(), joiner_peer.clone()];
    expected.sort();
    assert_eq!(actual, expected);
    assert!(creator.leaf_index_for_peer(&peer_id_hex(0xCC)).is_err());

    let leaf = creator
        .leaf_index_for_peer(&joiner_peer)
        .expect("leaf by peer credential");
    let old_key = creator.pq_room_key_bytes().expect("creator key");
    let (new_key, commit_bytes) = creator.remove_member(leaf).expect("remove member");
    let new_key = new_key.expect("rotated key");
    assert_ne!(new_key, old_key);
    assert_eq!(creator.pq_room_key_gen(), 1);
    assert_eq!(creator.member_count(), 1);
    assert_eq!(creator.member_peer_ids(), vec![creator_peer]);
    assert!(!commit_bytes.is_empty());

    // 发起方已合并 commit，仍能加密
    let ciphertext = creator
        .encrypt_message(b"after kick")
        .expect("creator active");
    // 被移除方处理 commit 后丢弃房间层密钥，无法再解密
    assert_eq!(
        joiner.decrypt_message(&commit_bytes).expect("commit ack"),
        b"_COMMIT_ACK_"
    );
    assert!(!joiner.has_pq_room_key());
    assert!(joiner.decrypt_message(&ciphertext).is_err());
}

#[test]
fn key_package_credential_identity_is_the_declared_peer_id() {
    let peer = peer_id_hex(0xBB);
    let joiner = MlsGroupState::prepare_joiner(&peer).unwrap();
    let key_package = joiner.export_key_package().unwrap();
    assert_eq!(
        MlsGroupState::key_package_credential_identity(&key_package).unwrap(),
        peer.as_bytes()
    );
    assert!(MlsGroupState::key_package_credential_identity(b"not-a-key-package").is_err());
}

#[test]
fn room_key_generation_survives_state_serialization() {
    let (mut creator, _joiner, _creator_peer, _joiner_peer) = setup_peer_identified_pair();
    creator.rotate_pq_room_key().expect("rotate key");
    let enc_key = [0x5Au8; 32];
    let data = creator
        .serialize_encrypted(&enc_key)
        .expect("serialize state");
    let restored =
        MlsGroupState::deserialize_encrypted(&enc_key, &data).expect("deserialize state");
    assert_eq!(restored.pq_room_key_gen(), 1);
    assert_eq!(restored.pq_room_key_bytes(), creator.pq_room_key_bytes());
}

#[test]
fn retired_room_keys_survive_state_serialization() {
    let (mut creator, _joiner, _creator_peer, _joiner_peer) = setup_peer_identified_pair();
    let gen0 = creator.pq_room_key_bytes().expect("gen0 key");
    creator.rotate_pq_room_key().expect("rotate to 1");
    let gen1 = creator.pq_room_key_bytes().expect("gen1 key");
    creator.rotate_pq_room_key().expect("rotate to 2");
    let gen2 = creator.pq_room_key_bytes().expect("gen2 key");

    assert_eq!(creator.pq_room_key_at(0), Some(gen0));
    assert_eq!(creator.pq_room_key_at(1), Some(gen1));
    assert_eq!(creator.pq_room_key_at(2), Some(gen2));
    assert_eq!(creator.pq_room_key_at(9), None);

    let enc_key = [0x5Bu8; 32];
    let data = creator
        .serialize_encrypted(&enc_key)
        .expect("serialize state");
    let restored =
        MlsGroupState::deserialize_encrypted(&enc_key, &data).expect("deserialize state");
    // 重启后旧代次仍可用来读旧历史条目
    assert_eq!(restored.pq_room_key_at(0), Some(gen0));
    assert_eq!(restored.pq_room_key_at(1), Some(gen1));
    assert_eq!(restored.pq_room_key_at(2), Some(gen2));
    assert_eq!(restored.pq_room_key_gen(), 2);
    assert_eq!(restored.retired_pq_room_keys(), vec![(0, gen0), (1, gen1)]);
}

#[test]
fn retired_room_keys_are_capped_by_retention() {
    let (mut creator, _joiner, _creator_peer, _joiner_peer) = setup_peer_identified_pair();
    for _ in 0..(ROOM_KEY_RETENTION + 3) {
        creator.rotate_pq_room_key().expect("rotate");
    }
    let retired = creator.retired_pq_room_keys();
    assert_eq!(retired.len(), ROOM_KEY_RETENTION, "保留代数封顶");
    let current = creator.pq_room_key_gen();
    let oldest_kept = current - u32::try_from(ROOM_KEY_RETENTION).expect("fits");
    assert_eq!(
        retired.first().map(|(generation, _)| *generation),
        Some(oldest_kept)
    );
    assert_eq!(
        creator.pq_room_key_at(oldest_kept - 1),
        None,
        "更老的代次已丢"
    );
}

#[test]
fn cleared_room_key_does_not_come_back_after_reload() {
    let peer = peer_id_hex(0xCC);
    let pending = MlsGroupState::prepare_joiner(&peer).unwrap();
    assert!(pending.pq_room_key_bytes().is_none());
    let enc_key = [0x5Du8; 32];
    let blob = pending.serialize_encrypted(&enc_key).expect("serialize");
    let restored = MlsGroupState::deserialize_encrypted(&enc_key, &blob).expect("deserialize");
    assert!(
        restored.pq_room_key_bytes().is_none(),
        "重启不得凭空多出房间密钥"
    );
    assert_eq!(restored.pq_room_key_at(0), None);
    assert!(restored.retired_pq_room_keys().is_empty());
}

#[test]
fn legacy_v0x06_room_state_still_loads_without_retired_keys() {
    let (creator, _joiner, _creator_peer, _joiner_peer) = setup_peer_identified_pair();
    assert!(creator.retired_pq_room_keys().is_empty());
    let enc_key = [0x5Cu8; 32];
    let blob = creator.serialize_encrypted(&enc_key).expect("serialize");
    let mut plain = sealed_box::open(&enc_key, &blob).expect("open");
    assert_eq!(plain.first().copied(), Some(0x07));
    plain[0] = 0x06;
    plain.pop(); // 去掉 v0x07 退役段（0 条 = 1 字节）
    let downgraded = sealed_box::seal(&enc_key, &plain);
    let restored =
        MlsGroupState::deserialize_encrypted(&enc_key, &downgraded).expect("v0x06 状态应仍可读");
    assert!(restored.retired_pq_room_keys().is_empty());
    assert_eq!(restored.pq_room_key_bytes(), creator.pq_room_key_bytes());
}

#[test]
fn board_frame_roundtrips_through_seal_and_open() {
    let (mut creator, mut joiner) = setup_group_pair();
    let cell = creator
        .seal_board_message(b"hello board", BoardKind::User)
        .expect("seal board message");
    match joiner
        .open_board_message(&cell, "creator")
        .expect("open board message")
    {
        BoardPlain::Sealed(bytes) => assert_eq!(&bytes[..], b"hello board"),
        BoardPlain::Legacy(_) => panic!("新帧必须走 Sealed 分支"),
    }
}

#[test]
fn legacy_board_message_opens_as_legacy() {
    let (mut creator, mut joiner) = setup_group_pair();
    let cell = creator
        .encrypt_board_text(b"old format")
        .expect("encrypt legacy");
    match joiner
        .open_board_message(&cell, "creator")
        .expect("open legacy")
    {
        BoardPlain::Legacy(bytes) => assert_eq!(&bytes[..], b"old format"),
        BoardPlain::Sealed(_) => panic!("旧格式必须走 Legacy 分支"),
    }
}

#[test]
fn control_frame_without_room_key_stays_unsealed() {
    let mut creator = MlsGroupState::create(vec![0x66u8; 32], "creator", 0, false).unwrap();
    let mut joiner = MlsGroupState::prepare_joiner("joiner").unwrap();
    let key_package = joiner.export_key_package().unwrap();
    let (welcome, tree) = creator.produce_welcome(&key_package).unwrap();
    joiner.join_from_welcome(&welcome, &tree).unwrap();
    assert!(!joiner.has_pq_room_key(), "加入者尚未拿到房间密钥");
    let err = joiner
        .seal_board_message(b"user", BoardKind::User)
        .expect_err("没有房间密钥不得发用户内容");
    assert!(
        err.to_string().contains("未安装 PqRoomKey"),
        "unexpected: {err}"
    );
    let cell = joiner
        .seal_board_message(b"ctl", BoardKind::Control)
        .expect("控制帧放行");
    match creator
        .open_board_message(&cell, "joiner")
        .expect("open control frame")
    {
        BoardPlain::Legacy(bytes) => assert_eq!(&bytes[..], b"ctl"),
        BoardPlain::Sealed(_) => panic!("控制帧不带内层帧"),
    }
}

#[test]
fn unknown_board_frame_version_is_rejected() {
    let (mut creator, mut joiner) = setup_group_pair();
    let mut frame = Vec::from(*b"\xffNYBPQ");
    frame.push(0x02);
    frame.extend_from_slice(&[0x11u8; 64]);
    let cell = encrypt_raw_application(&mut creator, &frame);
    let err = joiner
        .open_board_message(&cell, "creator")
        .err()
        .expect("版本过新必须拒绝");
    assert!(
        err.to_string().contains("消息版本过新"),
        "unexpected: {err}"
    );
}

#[test]
fn truncated_board_frame_is_rejected_before_key_derivation() {
    let (mut creator, mut joiner) = setup_group_pair();
    let mut frame = Vec::from(*b"\xffNYBPQ");
    frame.push(BOARD_FRAME_VERSION);
    frame.extend_from_slice(&[0u8; 10]);
    assert!(frame.len() < BOARD_FRAME_MIN_LEN);
    let cell = encrypt_raw_application(&mut creator, &frame);
    let err = joiner
        .open_board_message(&cell, "creator")
        .err()
        .expect("短帧必须拒绝");
    assert!(err.to_string().contains("太短"), "unexpected: {err}");
    assert_eq!(joiner.pq_gen, 0, "短帧不得推进棘轮");
}

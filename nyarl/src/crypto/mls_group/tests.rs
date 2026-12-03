//! crypto::mls_group 的单测（cfg(test) 子模块，可直接访问父模块私有字段）。

    use super::*;
    use super::message::{check_replay_counter, replay_sender_key};
    use super::pq_inner::{
        HandoffBinding, HANDOFF_HISTORY_GENERATIONS, PQ_HANDOFF_BOUND_VERSION,
        PQ_HANDOFF_LEGACY_VERSION,
    };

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
            assert_eq!(joiner.decrypt_message(&ciphertext).unwrap(), b"before rotation");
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
        assert_eq!(joiner.decrypt_message(&ciphertext).unwrap(), b"after rotation");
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
        let ciphertext = creator.encrypt_message(b"after kick").expect("creator active");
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
        let data = creator.serialize_encrypted(&enc_key).expect("serialize state");
        let restored = MlsGroupState::deserialize_encrypted(&enc_key, &data)
            .expect("deserialize state");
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
        let data = creator.serialize_encrypted(&enc_key).expect("serialize state");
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
        assert_eq!(creator.pq_room_key_at(oldest_kept - 1), None, "更老的代次已丢");
    }

    #[test]
    fn cleared_room_key_does_not_come_back_after_reload() {
        let peer = peer_id_hex(0xCC);
        let pending = MlsGroupState::prepare_joiner(&peer).unwrap();
        assert!(pending.pq_room_key_bytes().is_none());
        let enc_key = [0x5Du8; 32];
        let blob = pending.serialize_encrypted(&enc_key).expect("serialize");
        let restored = MlsGroupState::deserialize_encrypted(&enc_key, &blob).expect("deserialize");
        assert!(restored.pq_room_key_bytes().is_none(), "重启不得凭空多出房间密钥");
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
        let restored = MlsGroupState::deserialize_encrypted(&enc_key, &downgraded)
            .expect("v0x06 状态应仍可读");
        assert!(restored.retired_pq_room_keys().is_empty());
        assert_eq!(restored.pq_room_key_bytes(), creator.pq_room_key_bytes());
    }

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
        assert_eq!(decoded.recv_counters, vec![([0x0A; 32], 5), ([0x0B; 32], 9)]);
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
        assert_eq!(creator.pq_gen, 1, "pre-join traffic must advance the ratchet");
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
            victim.decrypt_message(&innocent_ct).expect("innocent decrypt"),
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
        assert_eq!(joiner.encrypt_counter, counter_before, "重复投递不得回退计数器");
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
        foreign_room.binding = Some(HandoffBinding { group_id: [0x99; 32], ..bound });
        let err = joiner
            .install_pq_room_key_handoff(&foreign_room, HANDOFF_EPOCH)
            .expect_err("跨房间的交接负载必须拒收");
        assert!(err.to_string().contains("群标识"), "unexpected: {err}");
        let mut foreign_epoch = handoff.clone();
        foreign_epoch.binding = Some(HandoffBinding { epoch: bound.epoch + 1, ..bound });
        let err = joiner
            .install_pq_room_key_handoff(&foreign_epoch, HANDOFF_EPOCH)
            .expect_err("跨代次的交接负载必须拒收");
        assert!(err.to_string().contains("代次"), "unexpected: {err}");
        assert_eq!(PqRoomKeyHandoff::reject_count(), before + 2, "两次拒收都要计数");
        assert_eq!((joiner.pq_gen, joiner.encrypt_counter), (0, 0), "拒收不改本地状态");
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
            let ct = creator.encrypt_message(format!("pre {i}").as_bytes()).expect("send");
            if i == 9 {
                mid = ct;
            }
        }
        assert_eq!(creator.pq_gen, 2);
        assert_eq!(creator.pq_key_history.len(), 2, "本地仍按 ROOM_RATCHET_HISTORY 留历史");
        let handoff = creator.pq_room_key_handoff(HANDOFF_EPOCH).expect("handoff");
        assert_eq!(HANDOFF_HISTORY_GENERATIONS, 1);
        assert_eq!(handoff.pq_key_history.len(), 1, "交接默认只带当前代");
        assert_eq!(handoff.pq_key_history[0].0, creator.pq_gen - 1, "带的是紧邻的上一代");
        // v2 解码守同一个上限：手工塞进第二条历史必须被拒
        let encoded = handoff.encode();
        let mut forged = encoded[..52].to_vec();
        forged.extend_from_slice(&7u16.to_le_bytes());
        forged.extend_from_slice(&[0x77; 32]);
        forged.extend_from_slice(&encoded[52 + 34..]);
        forged[51] = 2;
        assert!(PqRoomKeyHandoff::decode(&forged).is_err(), "v2 超过 1 代历史必须拒收");
        joiner
            .install_pq_room_key_handoff(&handoff, HANDOFF_EPOCH)
            .expect("install handoff");
        assert_eq!(joiner.pq_gen, creator.pq_gen);
        assert!(joiner.decrypt_message(&early).is_err(), "加入前的 gen 0 流量必须解不开");
        assert_eq!(joiner.decrypt_message(&mid).expect("gen 1 在途消息仍可解"), b"pre 9");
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
        assert_eq!(decoded.pq_key_history.len(), 4, "旧格式按 ROOM_RATCHET_HISTORY 读历史");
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
        match joiner.open_board_message(&cell, "creator").expect("open legacy") {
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

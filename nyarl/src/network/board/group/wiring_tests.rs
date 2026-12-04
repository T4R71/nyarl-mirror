//! live 路径的内层信封接线测试：新格式、旧格式、控制帧与换钥自愈。
use super::*;

fn add(owner: &mut Group, member: &mut Group) -> Vec<u8> {
    let request = member.request().to_vec();
    let mut welcome = Vec::new();
    let commit = owner
        .approve(&request, &fingerprint(&request), |v| {
            welcome.extend_from_slice(v);
            Ok(())
        })
        .unwrap();
    member.join(&welcome).unwrap();
    commit
}

// 复刻「旧版房主」的 7 字段回执：欢迎里不带房间密钥（设计 §3.2 的兼容分支）。
fn add_without_room_key(owner: &mut Group, member: &mut Group) -> Vec<u8> {
    let request = member.request().to_vec();
    let expected = fingerprint(&request);
    let parts = fields(&request).unwrap();
    let proposal = fields(parts[0]).unwrap();
    let &[REQUEST, _, pk, _, kp] = proposal.as_slice() else {
        panic!("入群申请格式错误");
    };
    let mut next = owner.candidate().unwrap();
    let (commit, welcome, tree) = next.add_member_commit(kp).unwrap();
    let route: Zeroizing<[u8; 32]> = Zeroizing::new(rand::random());
    let room = (next.pq_room_key_gen(), next.pq_room_key_bytes());
    let (control, wrapping_key) = owner.rotation_control(&commit, &route, None, room).unwrap();
    let change = Zeroizing::new(sealed_box::open(&wrapping_key, &control).unwrap());
    let body = pack(&[
        WELCOME,
        &expected,
        &welcome,
        &tree,
        &*route,
        &*wrapping_key,
        &fingerprint(&change),
    ]);
    let response = owner
        .sign_control(Purpose::Welcome, &capsule(pk, &body).unwrap())
        .unwrap();
    member.join(&response).unwrap();
    let device = member.device.clone();
    owner.remember_transition(&control, wrapping_key, &next);
    owner.state = next;
    owner.route = route;
    owner.receiving = Default::default();
    owner.devices.insert(device, pk.to_vec());
    control
}

fn text(event: Option<BoardEvent>) -> String {
    event
        .expect("应当交付一条群消息")
        .cli_text()
        .expect("应有终端文案")
}

#[test]
fn wired_live_messages_use_the_inner_frame_in_both_directions() {
    let mut owner = Group::new(None).unwrap();
    let mut member = Group::new(Some(owner.owner)).unwrap();
    add(&mut owner, &mut member);
    assert!(
        member.state.has_pq_room_key(),
        "加入者必须从回执里拿到房间密钥"
    );
    let down = owner.send("房主发出的").unwrap();
    assert!(text(member.receive(&down).unwrap()).ends_with("房主发出的"));
    assert!(!member.take_legacy_notice(), "新格式必须走内层帧");
    let up = member.send("成员发出的").unwrap();
    assert!(text(owner.receive(&up).unwrap()).ends_with("成员发出的"));
    assert!(!owner.take_legacy_notice());
    let mut outsider = Group::new(None).unwrap();
    assert!(outsider.receive(&up).unwrap().is_none());
    // 成员变更后房主广播一次 op 1：已持有同一把密钥的成员重复收到是幂等的
    let op1 = owner.take_control().expect("每次成员变更后应广播 op 1");
    assert_eq!(op1.len(), CELL);
    let before = member.state.pq_room_key_bytes();
    assert!(member.receive(&op1).unwrap().is_none());
    assert_eq!(member.state.pq_room_key_bytes(), before);
    assert!(!owner.has_control());
}

#[test]
fn legacy_message_is_read_and_marked_unsealed() {
    let mut owner = Group::new(None).unwrap();
    let mut member = Group::new(Some(owner.owner)).unwrap();
    add(&mut owner, &mut member);
    // 旧版对端：直接用加密板明文发一条，不带内层帧
    let key = member.state.board_epoch_key(&member.route).unwrap();
    let epoch = member.epoch().unwrap();
    let data = member
        .state
        .encrypt_board_text("旧格式".as_bytes())
        .unwrap();
    let sig = member
        .member_signer
        .sign(&member_auth::application(
            &member.owner,
            epoch,
            &member.device,
            &data,
        ))
        .unwrap();
    let slot = cell(
        &key,
        &pack(&[APPLICATION, &member.member_signer.public_key(), &sig, &data]),
    )
    .unwrap();
    assert!(text(owner.receive(&slot).unwrap()).ends_with("旧格式"));
    assert!(owner.take_legacy_notice(), "旧格式必须标注未加内层");
    assert!(!owner.take_legacy_notice(), "标注只报一次");
}

#[test]
fn member_without_room_key_requests_and_receives_it_again() {
    let mut owner = Group::new(None).unwrap();
    let mut member = Group::new(Some(owner.owner)).unwrap();
    add_without_room_key(&mut owner, &mut member);
    assert!(!member.state.has_pq_room_key(), "旧版回执不带房间密钥");
    let refused = member.send("没有密钥").unwrap_err().to_string();
    assert!(
        refused.contains("PqRoomKey"),
        "用户消息必须 fail-closed：{refused}"
    );
    // op 2 放行：房主收到后排队重发 op 1
    let request = member.request_room_key().unwrap();
    assert!(owner.receive(&request).unwrap().is_none());
    let resend = owner.take_control().expect("房主应排队重发 op 1");
    member.receive(&resend).unwrap();
    assert!(member.state.has_pq_room_key(), "op 1 应当补上房间密钥");
    let slot = member.send("已拿到密钥").unwrap();
    assert!(text(owner.receive(&slot).unwrap()).ends_with("已拿到密钥"));
}

#[test]
fn room_key_delivery_with_older_generation_is_ignored() {
    let mut owner = Group::new(None).unwrap();
    let mut keeper = Group::new(Some(owner.owner)).unwrap();
    let mut leaver = Group::new(Some(owner.owner)).unwrap();
    add(&mut owner, &mut keeper);
    let join = add(&mut owner, &mut leaver);
    keeper.receive(&join).unwrap();
    let old_key = keeper
        .state
        .pq_room_key_bytes()
        .expect("加入后应有房间密钥");
    assert_eq!(keeper.state.pq_room_key_gen(), 0);
    let kick = owner.kick(&leaver.device).unwrap();
    keeper.receive(&kick).unwrap();
    assert_eq!(keeper.state.pq_room_key_gen(), 1, "退群必须强制换钥");
    assert_ne!(keeper.state.pq_room_key_bytes().unwrap(), old_key);
    // 把上一代的交付帧重放给已换钥的成员：代次回滚，必须拒绝
    let pk = owner.devices.get(&keeper.device).expect("房主记得成员公钥");
    let wrap = capsule(pk, &handoff::wrap_plain(0, &old_key)).unwrap();
    let frame = handoff::deliver(0, &[wrap]).unwrap();
    let signed = owner.sign_control(Purpose::Commit, &frame).unwrap();
    let repair = repair_key(&*keeper.state.board_epoch_key(&keeper.route).unwrap()).unwrap();
    let stale = cell(&repair, &pack(&[ROOMKEY, &signed])).unwrap();
    assert!(keeper.receive(&stale).unwrap().is_none());
    assert_eq!(keeper.state.pq_room_key_gen(), 1, "拒绝时不动本地代次");
}

#[test]
fn room_key_delivery_signed_by_a_non_owner_is_dropped() {
    let mut owner = Group::new(None).unwrap();
    let mut member = Group::new(Some(owner.owner)).unwrap();
    add(&mut owner, &mut member);
    let before = member.state.pq_room_key_bytes().unwrap();
    // 冒充者用别的房主身份签一条交付帧：身份指纹对不上，必须丢弃
    let impostor = Group::new(None).unwrap();
    let pk = owner.devices.get(&member.device).expect("房主记得成员公钥");
    let wrap = capsule(pk, &handoff::wrap_plain(4, &[0xAB; 32])).unwrap();
    let frame = handoff::deliver(4, &[wrap]).unwrap();
    let signed = impostor.sign_control(Purpose::Commit, &frame).unwrap();
    let repair = repair_key(&*member.state.board_epoch_key(&member.route).unwrap()).unwrap();
    let slot = cell(&repair, &pack(&[ROOMKEY, &signed])).unwrap();
    assert!(member.receive(&slot).unwrap().is_none());
    assert_eq!(member.state.pq_room_key_bytes(), Some(before));
    assert_eq!(member.state.pq_room_key_gen(), 0);
}

#[test]
fn removed_member_cannot_open_messages_under_the_rotated_room_key() {
    let mut owner = Group::new(None).unwrap();
    let mut keeper = Group::new(Some(owner.owner)).unwrap();
    let mut leaver = Group::new(Some(owner.owner)).unwrap();
    add(&mut owner, &mut keeper);
    let join = add(&mut owner, &mut leaver);
    keeper.receive(&join).unwrap();
    let kick = owner.kick(&leaver.device).unwrap();
    keeper.receive(&kick).unwrap();
    let after = owner.send("换钥后").unwrap();
    // 被踢的设备还没处理成员变更，仍停在旧代次：外框都打不开
    assert!(leaver.receive(&after).unwrap().is_none());
    assert!(text(keeper.receive(&after).unwrap()).ends_with("换钥后"));
    let stale = leaver.send("旧成员").unwrap();
    assert!(
        owner.receive(&stale).unwrap().is_none(),
        "旧代次的成员消息进不来"
    );
}

/// 旧版临时群的第 9 台设备要拿到容量文案，而不是「这份申请有问题」。
#[test]
fn the_ninth_device_gets_the_live_group_capacity_message() {
    let mut owner = Group::new(None).unwrap();
    for _ in 1..LIVE_SLOTS {
        let mut member = Group::new(Some(owner.owner)).unwrap();
        add(&mut owner, &mut member);
    }
    assert_eq!(
        owner.devices.len(),
        LIVE_SLOTS,
        "群主自己算一台，再加 7 台就满"
    );

    let extra = Group::new(Some(owner.owner)).unwrap();
    let request = extra.request().to_vec();
    let refused = owner
        .approve(&request, &fingerprint(&request), |_| {
            panic!("满员时不该写出回执")
        })
        .unwrap_err()
        .to_string();
    assert_eq!(
        refused, "临时群最多 8 台设备，更多请用持久群",
        "第 9 台设备要拿到容量文案"
    );
    assert_eq!(owner.devices.len(), LIVE_SLOTS, "被拒的申请不改成员表");
}

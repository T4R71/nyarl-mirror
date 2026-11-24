//! 成员移除与退群：轮换房间密钥并经 1v1 会话分发
//!
//! 安全边界：
//! - 踢人只有房间创建者能做（`room_creators` 记的 peer id 必须是自己）。
//! - 新密钥只经已认证 1v1 PQ 会话发给剩余成员，接收方校验发送者是创建者且代号严格递增。
//! - MLS commit 走房间通道，成员凭它推进 epoch。

use crate::app::{App, MsgDir};
use crate::crypto::mls_group::MlsGroupState;
use crate::network::node::{NetCmd, UserMsg};

/// 把已加密载荷发到 relay；本地默认房间不发送
fn dispatch_room_ciphertext(app: &mut App, rid: &[u8; 32], ciphertext: Vec<u8>) {
    if *rid == crate::app::helpers::default_room_id() {
        return;
    }
    let Some(relay) = app.room.room_relays.get(rid).cloned() else {
        app.add_msg(MsgDir::System, "", "房间 Relay 地址缺失，无法广播成员变更");
        return;
    };
    let Some(&tls_fingerprint) = app.room.room_relay_fingerprints.get(rid) else {
        app.add_msg(MsgDir::System, "", "房间 TLS 指纹缺失，无法广播成员变更");
        return;
    };
    let Some(transport_policy) = crate::service::room::required_room_transport_policy(app, rid) else {
        return;
    };
    app.send_cmd(NetCmd::RoomMsg {
        relay,
        tls_fingerprint,
        room_id: *rid,
        text: ciphertext,
        use_tor: transport_policy.requires_tor(),
    });
}

/// 把新代房间密钥经 1v1 会话发给该房间其余成员
///
/// 返回 (已发出数, 因没有会话而排队数)。配额与成员列表都取自 MLS 树，
/// 因此已经被移出的成员不会收到新密钥。
fn distribute_room_key(
    app: &mut App,
    rid: &[u8; 32],
    generation: u32,
    key: [u8; 32],
) -> (usize, usize) {
    let members = app
        .room
        .room_keys
        .get(rid)
        .map(MlsGroupState::member_peer_ids)
        .unwrap_or_default();
    let self_peer = app.net.peer_id_hex.clone();
    let mut sent = 0usize;
    let mut queued = 0usize;
    for peer in members {
        if peer == self_peer {
            continue;
        }
        let msg = UserMsg::RoomKeyUpdate {
            room_id: *rid,
            generation,
            key,
        };
        if crate::app::events::send_or_queue_peer_message(app, peer, msg) {
            sent += 1;
        } else {
            queued += 1;
        }
    }
    (sent, queued)
}

/// 解析房间：给了前缀就按 hex 前缀唯一匹配，没给就用当前选中的房间
fn resolve_room(app: &App, prefix: &str) -> Result<[u8; 32], String> {
    let prefix = prefix.trim();
    if prefix.is_empty() {
        return app
            .room
            .selected_room
            .and_then(|idx| app.room.rooms.get(idx))
            .map(|(rid, _)| *rid)
            .ok_or_else(|| "未选择房间，也未给出房间号前缀".to_owned());
    }
    let prefix = prefix.trim_start_matches("0x");
    let hits: Vec<[u8; 32]> = app
        .room
        .rooms
        .iter()
        .filter(|(rid, _)| hex::encode(rid).starts_with(prefix))
        .map(|(rid, _)| *rid)
        .collect();
    match hits.len() {
        1 => Ok(hits[0]),
        0 => Err(format!("没有房间号以 {prefix} 开头的房间")),
        n => Err(format!("房间号前缀 {prefix} 命中 {n} 个房间，请写长一点")),
    }
}

/// 持久化房间状态（密钥换代后必须落盘，否则重启会退回旧密钥）
fn persist_room_key_state(app: &App, rid: &[u8; 32]) -> Result<(), String> {
    let Some(storage) = app.storage.as_ref() else {
        return Ok(());
    };
    let Some(state) = app.room.room_keys.get(rid) else {
        return Ok(());
    };
    crate::crypto::mls_group::save_room_state(storage, rid, state).map_err(|e| format!("{e:?}"))
}

/// 踢出成员：`/kick <peer id 前缀> [房间号前缀]`
pub fn kick_member(app: &mut App, arg: &str) {
    let mut parts = arg.split_whitespace();
    let Some(peer_prefix) = parts.next() else {
        app.add_msg(MsgDir::System, "", "用法: /kick <成员 peer id 前缀> [房间号前缀]");
        return;
    };
    let rid = match resolve_room(app, parts.next().unwrap_or("")) {
        Ok(rid) => rid,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &e);
            return;
        }
    };
    let self_peer = app.net.peer_id_hex.clone();
    match app.room.room_creators.get(&rid) {
        Some(creator) if *creator == self_peer => {}
        Some(_) => {
            app.add_msg(MsgDir::System, "", "只有房间创建者可以移出成员");
            return;
        }
        None => {
            app.add_msg(MsgDir::System, "", "未记录该房间的创建者，无法确认踢人权限");
            return;
        }
    }
    let Some(state) = app.room.room_keys.get(&rid) else {
        app.add_msg(MsgDir::System, "", "本地没有该房间的加密状态");
        return;
    };
    let members = state.member_peer_ids();
    let hits: Vec<String> = members
        .iter()
        .filter(|p| p.starts_with(peer_prefix))
        .cloned()
        .collect();
    let target = match hits.len() {
        1 => hits[0].clone(),
        0 => {
            app.add_msg(
                MsgDir::System,
                "",
                &format!("MLS 树里没有 peer id 以 {peer_prefix} 开头的成员"),
            );
            return;
        }
        n => {
            app.add_msg(
                MsgDir::System,
                "",
                &format!("peer id 前缀 {peer_prefix} 命中 {n} 个成员，请写长一点"),
            );
            return;
        }
    };
    if target == self_peer {
        app.add_msg(MsgDir::System, "", "不能用 /kick 移出自己，用 /leave");
        return;
    }
    let short: String = target.chars().take(12).collect();
    let Some(state) = app.room.room_keys.get_mut(&rid) else {
        return;
    };
    let outcome = state
        .leaf_index_for_peer(&target)
        .and_then(|leaf| state.remove_member(leaf));
    let (new_key, commit, generation) = match outcome {
        Ok((key, commit)) => (key, commit, state.pq_room_key_gen()),
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("移出 {short} 失败: {e}"));
            return;
        }
    };
    dispatch_room_ciphertext(app, &rid, commit);
    let Some(new_key) = new_key else {
        app.add_msg(MsgDir::System, "", "成员已移出，但新房间密钥生成失败");
        return;
    };
    let (sent, queued) = distribute_room_key(app, &rid, generation, new_key);
    if let Err(e) = persist_room_key_state(app, &rid) {
        app.add_msg(MsgDir::System, "", &format!("房间密钥已轮换，但保存状态失败: {e}"));
    }
    app.add_msg(
        MsgDir::System,
        "",
        &format!("已移出 {short}，房间密钥轮换到第 {generation} 代，已发给 {sent} 人，{queued} 人排队"),
    );
}

/// 主动退群：`/leave [房间号前缀]`
pub fn leave_room(app: &mut App, arg: &str) {
    let rid = match resolve_room(app, arg) {
        Ok(rid) => rid,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &e);
            return;
        }
    };
    if rid == crate::app::helpers::default_room_id() {
        app.add_msg(MsgDir::System, "", "本地默认房间不能退出");
        return;
    }
    let Some(state) = app.room.room_keys.get_mut(&rid) else {
        app.add_msg(MsgDir::System, "", "本地没有该房间的加密状态");
        return;
    };
    let commit = match state.leave_group() {
        Ok((_new_key, commit)) => commit,
        Err(e) => {
            app.add_msg(MsgDir::System, "", &format!("退出房间失败: {e}"));
            return;
        }
    };
    // 先把 commit 发出去，再丢本地密钥：顺序反过来会导致 commit 用已丢弃的状态发送。
    dispatch_room_ciphertext(app, &rid, commit);
    app.room.room_keys.remove(&rid);
    app.room.room_creators.remove(&rid);
    app.room.rooms.retain(|(r, _)| *r != rid);
    app.room.selected_room = None;
    if let Some(storage) = app.storage.as_ref() {
        let db_key = format!("room:state:{}", hex::encode(rid));
        _ = crate::store::storage::AppStorage::ks_write(
            &storage.db,
            &storage.rooms_ks,
            |tx, ks| {
                tx.remove(ks, db_key.as_bytes());
                Ok(())
            },
        );
    }
    app.add_msg(
        MsgDir::System,
        "",
        &format!("已退出房间 {}，本地房间密钥已丢弃", hex::encode(rid)),
    );
}

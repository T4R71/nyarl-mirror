use crate::app::{App, MsgDir};
use crate::network::node::NetCmd;
use crate::ui::l10n;

/// 处理 /connect 命令：解析邀请码，加入房间或直连
pub fn handle_connect(app: &mut App, target: &str) {
    let use_tor = crate::store::config::AppConfig::load().use_tor;

    // 先尝试解析房间邀请码 (host:port/room_id/token 或 host:port/token)
    if let Ok(room_invite) = crate::format::parse_room_invite(target) {
        let relay_addr = format!("{}:{}", room_invite.host, room_invite.port);
        if room_invite.is_create_token {
            // 创建码 → 创建房间
            crate::service::room::create_room(app, &relay_addr, "InvitedRoom", 0, false, use_tor, &room_invite.token);
        } else if let Some(rid) = room_invite.room_id {
            // 邀请码 → 加入房间
            crate::service::room::join_room(app, &relay_addr, rid, use_tor, &room_invite.token);
        }
        return;
    }

    // 再尝试解析旧格式邀请码 (1v1 直连)
    if let Ok(info) = crate::format::decode_invite(target) {
        if let Some(addr) = crate::format::extract_direct_addr(&info) {
            app.send_cmd(NetCmd::Connect { addr: addr.clone(), use_tor });
            app.add_msg(MsgDir::System, "", &l10n::tr_fmt1("connecting_to", &addr));
        } else {
            app.add_msg(MsgDir::System, "", "Invite code has no address info");
        }
    } else {
        app.add_msg(MsgDir::System, "", "Invalid invite code");
    }
}

use crate::app::{App, MsgDir};
use crate::network::node::NetCmd;
use crate::ui::l10n;

/// 处理 /connect 命令：解析邀请码，加入房间或直连
pub fn handle_connect(app: &mut App, target: &str) {
    let use_tor = crate::store::config::AppConfig::load().use_tor;

    if let Ok(room_code) = crate::format::parse_room_invite(target) {
        match room_code {
            crate::format::ParsedRoomCode::DevelopmentCreate(capability) => {
            crate::service::room::create_room(
                app,
                &capability,
                "InvitedRoom",
                0,
                false,
            );
            }
            crate::format::ParsedRoomCode::DevelopmentInvite(invite) => {
                crate::service::room::join_room(app, invite);
            }
        }
        return;
    }

    if target.starts_with("nyarl-room-") {
        app.add_msg(MsgDir::System, "", "Invalid authenticated room code");
        return;
    }

    // 再尝试解析 1v1 直连邀请码
    if let Ok(info) = crate::format::decode_invite(target) {
        if let Some(addr) = crate::format::extract_direct_addr(&info) {
            app.send_cmd(NetCmd::Connect {
                addr: addr.clone(),
                use_tor,
                expected_peer_pk: Some(info.creator_pk),
            });
            app.add_msg(MsgDir::System, "", &l10n::tr_fmt1("connecting_to", &addr));
        } else {
            app.add_msg(MsgDir::System, "", "Invite code has no address info");
        }
    } else {
        app.add_msg(MsgDir::System, "", "Invalid invite code");
    }
}

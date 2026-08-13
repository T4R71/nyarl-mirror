use crate::app::{App, MsgDir};
use crate::ui::l10n;

/// 生成个人邀请码
pub fn generate_invite(app: &mut App) {
    let pk = app.net.identity_pk_bytes;
    let v4 = crate::store::config::my_ipv4().and_then(|s| parse_ipv4(&s));
    let v6s = crate::store::config::my_ipv6_all();
    let v6 = v6s.first().and_then(|s| parse_ipv6(s));
    let code = crate::format::encode_invite(&pk, v4, v6, app.net.port, None, "");
    app.ui.pending_clipboard = Some(code.clone());
    app.add_msg(MsgDir::System, "", &l10n::tr_fmt1("msg_invite_code", &code));
}

/// 解析 IPv4 字符串为 4 字节数组
fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        let v: u16 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        if let Some(o) = octets.get_mut(i) {
            *o = u8::try_from(v).unwrap_or(255);
        }
    }
    Some(octets)
}

/// 解析 IPv6 字符串为 16 字节数组
fn parse_ipv6(s: &str) -> Option<[u8; 16]> {
    let mut buf = [0u8; 16];
    let addr: std::net::Ipv6Addr = s.parse().ok()?;
    buf.copy_from_slice(&addr.octets());
    Some(buf)
}

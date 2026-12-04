//! A bearer invite authorizes one device. Only the owner retains unredeemed tickets.
use super::{
    group::{fingerprint, Group},
    live_full_text, RelayEndpoint, Result, CELL, LIVE_SLOTS,
};
use crate::{crypto::sealed_box, network::tls::FingerprintSet};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const LIFE: Duration = Duration::from_secs(600);
const PREFIX: &str = "room5.";
// This application-wide format key obscures routing metadata. Admission still requires
// the separately generated, single-use ticket issued by the room owner.
const FORMAT_KEY: [u8; 32] = [
    6, 141, 98, 184, 17, 164, 73, 155, 4, 138, 226, 109, 74, 29, 223, 32, 115, 32, 134, 246, 119,
    60, 22, 191, 16, 191, 138, 165, 184, 209, 119, 230,
];
const ENVELOPE_LEN: usize = 448;

pub(super) fn wrap_invite(kind: u8, data: &[u8]) -> Result<String> {
    if data.len() > ENVELOPE_LEN - 3 {
        return Err("邀请信息过长".into());
    }
    let mut plain = Zeroizing::new(vec![0; ENVELOPE_LEN]);
    plain[0] = kind;
    plain[1..3].copy_from_slice(&(data.len() as u16).to_be_bytes());
    plain[3..3 + data.len()].copy_from_slice(data);
    Ok(URL_SAFE_NO_PAD.encode(sealed_box::seal(&FORMAT_KEY, &plain)))
}

pub(super) fn unwrap_invite(code: &str) -> Result<(u8, Zeroizing<Vec<u8>>)> {
    let code = code.trim();
    if code.len() != ((ENVELOPE_LEN + 40) * 4).div_ceil(3) {
        return Err("邀请码长度无效".into());
    }
    let raw = URL_SAFE_NO_PAD.decode(code)?;
    let plain = Zeroizing::new(sealed_box::open(&FORMAT_KEY, &raw)?);
    if plain.len() != ENVELOPE_LEN {
        return Err("邀请码无效".into());
    }
    let n = u16::from_be_bytes(plain[1..3].try_into()?) as usize;
    Ok((
        plain[0],
        Zeroizing::new(plain.get(3..3 + n).ok_or("邀请码无效")?.to_vec()),
    ))
}
const HEADER: usize = 72; // secretbox carrying a fresh, random 32-byte packet key
type Secret = Zeroizing<[u8; 32]>;

pub(crate) struct Invite {
    pub address: String,
    pub pin: String,
    pub owner: String,
    secret: Secret,
}
impl Invite {
    fn encode(&self) -> Result<String> {
        let mut bytes = Zeroizing::new(vec![u8::try_from(self.pin.len())?]);
        bytes.extend_from_slice(self.pin.as_bytes());
        bytes.extend_from_slice(&hex::decode(&self.owner)?);
        bytes.extend_from_slice(&*self.secret);
        bytes.extend_from_slice(self.address.as_bytes());
        wrap_invite(5, &bytes)
    }
    pub fn decode(code: &str) -> Result<Self> {
        let code = code.trim();
        if ["room2.", "room3.", "room4."]
            .iter()
            .any(|old| code.starts_with(old))
        {
            return Err("这是旧版邀请码，请让群主用新版创建房间并重新邀请。".into());
        }
        let bytes = if let Some(s) = code.strip_prefix(PREFIX) {
            if s.len() > 1024 {
                return Err("邀请码过长".into());
            }
            Zeroizing::new(URL_SAFE_NO_PAD.decode(s)?)
        } else {
            let (kind, bytes) = unwrap_invite(code).map_err(|_| "邀请码无效，请粘贴完整内容")?;
            if kind != 5 {
                return Err("邀请码版本不匹配".into());
            }
            bytes
        };
        Self::decode_payload(&bytes)
    }
    fn decode_payload(bytes: &[u8]) -> Result<Self> {
        let (&n, rest) = bytes.split_first().ok_or("邀请码不完整")?;
        let (pin, rest) = rest.split_at_checked(n.into()).ok_or("邀请码不完整")?;
        let (owner, rest) = rest.split_at_checked(32).ok_or("邀请码不完整")?;
        let (secret, address) = rest.split_at_checked(32).ok_or("邀请码不完整")?;
        let address = std::str::from_utf8(address)?.to_owned();
        let pin = std::str::from_utf8(pin)?.to_owned();
        RelayEndpoint::parse(&address)?;
        FingerprintSet::parse_hex(&pin)?;
        Ok(Self {
            address,
            pin,
            owner: hex::encode(owner),
            secret: Zeroizing::new(secret.try_into()?),
        })
    }
}

fn envelope(secret: &Secret, kind: u8, data: &[u8]) -> Result<Vec<u8>> {
    let key: Secret = Zeroizing::new(rand::random());
    let mut plain = Zeroizing::new(vec![0; CELL - HEADER - 40]);
    if data.len() > plain.len() - 5 {
        return Err("邀请数据过大".into());
    }
    plain[0] = kind;
    plain[1..5].copy_from_slice(&(data.len() as u32).to_be_bytes());
    plain[5..5 + data.len()].copy_from_slice(data);
    let mut bytes = sealed_box::seal(secret, &*key);
    bytes.extend_from_slice(&sealed_box::seal(&key, &plain));
    Ok(bytes)
}
fn unpack(secret: &Secret, expected: u8, cell: &[u8]) -> Option<Vec<u8>> {
    if cell.len() != CELL {
        return None;
    }
    let key = Zeroizing::new(sealed_box::open(secret, &cell[..HEADER]).ok()?);
    let plain =
        Zeroizing::new(sealed_box::open(key.as_slice().try_into().ok()?, &cell[HEADER..]).ok()?);
    if plain.first() != Some(&expected) {
        return None;
    }
    let n = u32::from_be_bytes(plain.get(1..5)?.try_into().ok()?) as usize;
    Some(plain.get(5..5 + n)?.to_vec())
}

struct Ticket {
    secret: Secret,
    expires: Instant,
    // On redemption this becomes the epoch represented by the cached welcome.
    epoch: u64,
    // A retry can only recover the already sealed welcome for the identical request.
    reply: Option<([u8; 32], Vec<u8>, Instant)>,
}
#[derive(Default)]
pub(super) struct Admission {
    tickets: Vec<Ticket>,
    joining: Option<(Secret, Instant)>,
    pub outbound: VecDeque<Vec<u8>>,
}
impl Admission {
    pub fn new(invite: Option<Invite>) -> Self {
        Self {
            joining: invite.map(|i| (i.secret, Instant::now() + Duration::from_secs(90))),
            ..Self::default()
        }
    }
    pub fn issue(&mut self, group: &Group, address: &str, pin: &str) -> Result<String> {
        if !group.is_owner() {
            return Err("没有邀请权限".into());
        }
        if group.members().len() >= LIVE_SLOTS {
            return Err(live_full_text().into());
        }
        self.expire(group);
        if self.tickets.len() >= LIVE_SLOTS * 2 {
            return Err("待使用的邀请码过多，请稍后再试".into());
        }
        let secret: Secret = Zeroizing::new(rand::random());
        let code = Invite {
            address: address.into(),
            pin: pin.into(),
            owner: group.owner(),
            secret: secret.clone(),
        }
        .encode()?;
        self.tickets.push(Ticket {
            secret,
            expires: Instant::now() + LIFE,
            epoch: group.epoch().ok_or("群尚未就绪")?,
            reply: None,
        });
        Ok(code)
    }
    pub(super) fn joining(&self) -> bool {
        self.joining.is_some()
    }

    pub(super) fn expire(&mut self, group: &Group) {
        let now = Instant::now();
        let epoch = group.epoch();
        self.tickets.retain(|t| {
            t.expires > now
                && t.epoch >= group.last_removal_epoch
                && (t.reply.is_none() || Some(t.epoch) == epoch)
        });
    }
    pub fn request(&self, g: &Group) -> Result<Option<Vec<u8>>> {
        if let Some((key, deadline)) = &self.joining {
            if Instant::now() >= *deadline {
                return Err("未能加入。请让群主保持在线，并重新获取邀请码。".into());
            }
            return envelope(key, 1, g.request()).map(Some);
        }
        Ok(None)
    }
    pub fn receive(&mut self, g: &mut Group, slot: &[u8]) -> Result<bool> {
        if let Some((key, deadline)) = &self.joining {
            if Instant::now() >= *deadline {
                return Ok(false);
            }
            if let Some(w) = unpack(key, 2, slot) {
                g.join(&w)?;
                self.joining = None;
                return Ok(true);
            }
            return Ok(false);
        }
        // Complete the previous commit/welcome pair before admitting the next member.
        if !self.outbound.is_empty() {
            return Ok(false);
        }
        // Validate at consumption, including time spent waiting for the relay.
        self.expire(g);
        for ticket in &mut self.tickets {
            let Some(req) = unpack(&ticket.secret, 1, slot) else {
                continue;
            };
            let hash = fingerprint(&req);
            if let Some((bound, reply, last)) = &mut ticket.reply {
                if *bound == hash && last.elapsed() >= Duration::from_secs(8) {
                    self.outbound.push_back(reply.clone());
                    *last = Instant::now();
                }
                return Ok(false);
            }
            let mut sealed = None;
            let commit = g.approve(&req, &hash, |welcome| {
                sealed = Some(envelope(&ticket.secret, 2, welcome)?);
                Ok(())
            })?;
            let reply = sealed.ok_or("缺少入群确认")?;
            self.outbound.extend([commit, reply.clone()]);
            ticket.epoch = g.epoch().expect("approved MLS group has an epoch");
            ticket.reply = Some((hash, reply, Instant::now()));
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::board::BoardEvent;

    #[test]
    fn old_invites_are_rejected_before_joining() {
        let owner = Group::new(None).unwrap();
        let code = Admission::default()
            .issue(&owner, "localhost:9000", &"41".repeat(32))
            .unwrap();
        assert!(!code.contains('.'));
        assert!(crate::network::board::address_for_invite(&code).is_err());
        let bytes = URL_SAFE_NO_PAD.decode(&code).unwrap();
        assert!(!bytes.windows(9).any(|x| x == b"localhost"));
        let (kind, plain) = unwrap_invite(&code).unwrap();
        assert_ne!(wrap_invite(kind, &plain).unwrap(), code);
        let legacy = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(&*plain));
        assert_eq!(Invite::decode(&legacy).unwrap().address, "localhost:9000");
        let mut bad = bytes;
        bad[57] ^= 1;
        assert!(Invite::decode(&URL_SAFE_NO_PAD.encode(bad)).is_err());
        for old in ["room2.", "room3.", "room4."] {
            assert!(Invite::decode(&legacy.replacen(PREFIX, old, 1)).is_err());
        }
    }

    fn invited(owner: &Group, host: &mut Admission) -> (Group, Admission) {
        let code = host
            .issue(owner, "localhost:9000", &"41".repeat(32))
            .unwrap();
        let invite = Invite::decode(&code).unwrap();
        let key = hex::decode(&invite.owner).unwrap().try_into().unwrap();
        (Group::new(Some(key)).unwrap(), Admission::new(Some(invite)))
    }

    #[test]
    fn ticket_expiry_and_removal_apply_at_redemption() {
        let mut owner = Group::new(None).unwrap();
        let mut host = Admission::default();
        let (mut first, mut first_join) = invited(&owner, &mut host);
        let (pending, pending_join) = invited(&owner, &mut host);
        let (expired, expired_join) = invited(&owner, &mut host);
        host.tickets.last_mut().unwrap().expires = Instant::now();
        assert!(!host
            .receive(
                &mut owner,
                &expired_join.request(&expired).unwrap().unwrap()
            )
            .unwrap());
        let request = first_join.request(&first).unwrap().unwrap();
        assert!(host.receive(&mut owner, &request).unwrap());
        host.outbound.pop_front();
        assert!(first_join
            .receive(&mut first, &host.outbound.pop_front().unwrap())
            .unwrap());
        owner.kick(&first.device).unwrap();
        assert!(!host.receive(&mut owner, &request).unwrap());
        assert!(!host
            .receive(
                &mut owner,
                &pending_join.request(&pending).unwrap().unwrap()
            )
            .unwrap());
        assert!(host.tickets.is_empty() && host.outbound.is_empty());
        assert_eq!(owner.members().len(), 1);
    }

    #[test]
    fn full_group_can_join_rotate_and_remove_using_the_wire_cells() {
        let mut owner = Group::new(None).unwrap();
        let mut host = Admission::default();
        let mut peers: Vec<Group> = Vec::new();
        for _ in 1..LIVE_SLOTS {
            let (mut peer, mut join) = invited(&owner, &mut host);
            let request = join.request(&peer).unwrap().unwrap();
            assert!(host.receive(&mut owner, &request).unwrap());
            let control = host.outbound.pop_front().unwrap();
            let welcome = host.outbound.pop_front().unwrap();
            assert_eq!((control.len(), welcome.len()), (CELL, CELL));
            for p in &mut peers {
                assert!(matches!(
                    p.receive(&control).unwrap(),
                    Some(BoardEvent::Members(_))
                ));
            }
            assert!(join.receive(&mut peer, &welcome).unwrap());
            peers.push(peer);
        }
        let refused = host
            .issue(&owner, "localhost:9000", &"41".repeat(32))
            .unwrap_err()
            .to_string();
        assert_eq!(
            refused,
            live_full_text(),
            "满员时发邀请给的是容量文案，不是泛化的失败"
        );
        let mut removed = peers.pop().unwrap();
        let message = removed.send("满员").unwrap();
        for p in peers.iter_mut().chain(std::iter::once(&mut owner)) {
            assert!(
                matches!(p.receive(&message).unwrap(),Some(BoardEvent::Message { text, .. }) if text == "满员")
            );
        }
        let control = owner.kick(&removed.device).unwrap();
        let after = owner.send("已换钥").unwrap();
        assert_eq!(control.len(), CELL);
        assert!(removed.receive(&after).unwrap().is_none());
        assert!(matches!(
            removed.receive(&control).unwrap(),
            Some(BoardEvent::Removed)
        ));
        for p in &mut peers {
            p.receive(&control).unwrap();
            assert!(
                matches!(p.receive(&after).unwrap(),Some(BoardEvent::Message { text, .. }) if text == "已换钥")
            );
        }
    }
    #[test]
    fn one_invite_is_bound_to_its_first_device() {
        let mut owner = Group::new(None).unwrap();
        let mut host = Admission::default();
        let code = host
            .issue(&owner, "localhost:9000", &"41".repeat(32))
            .unwrap();
        let join = || Admission::new(Some(Invite::decode(&code).unwrap()));
        let mut alice = Group::new(Some(
            hex::decode(owner.owner()).unwrap().try_into().unwrap(),
        ))
        .unwrap();
        let bob = Group::new(Some(
            hex::decode(owner.owner()).unwrap().try_into().unwrap(),
        ))
        .unwrap();
        let mut a = join();
        assert!(host
            .receive(&mut owner, &a.request(&alice).unwrap().unwrap())
            .unwrap());
        host.outbound.pop_front();
        assert!(a
            .receive(&mut alice, &host.outbound.pop_front().unwrap())
            .unwrap());
        assert!(!host
            .receive(&mut owner, &join().request(&bob).unwrap().unwrap())
            .unwrap());
        assert_eq!(owner.members().len(), 2);
    }
}

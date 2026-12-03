use super::*;
use crate::crypto::{
    kdf,
    mls_group::{BoardKind, BoardPlain, MlsGroupState, PqRoomKeyHandoff},
    pq_kem, sealed_box,
};
use crate::network::board::group::handoff as ctl;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use ml_dsa::{KeyInit, MlDsa65, Signer as _, Verifier as _};
use rand::seq::SliceRandom;
use std::collections::{BTreeMap, VecDeque};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 记住多少条最近读过的消息 id：崩溃后重投时按它去重，不必留着全部历史。
const SEEN_KEEP: usize = 64;

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct Keys {
    ed: [u8; 32],
    pq: [u8; 32],
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Public {
    pub ed: Id,
    pq: String,
}
#[derive(Clone, Serialize, Deserialize)]
struct Signatures {
    ed: String,
    pq: String,
}
impl Keys {
    pub fn new() -> Self {
        Self {
            ed: nonce(),
            pq: nonce(),
        }
    }
    fn pq(&self) -> ml_dsa::SigningKey<MlDsa65> {
        ml_dsa::SigningKey::from_seed((&self.pq).into())
    }
    pub fn public(&self) -> Public {
        Public {
            ed: hex::encode(SigningKey::from_bytes(&self.ed).verifying_key().as_bytes()),
            pq: enc(self.pq().as_ref().encode()),
        }
    }
    pub fn ed_sign(&self, b: &[u8]) -> String {
        enc(SigningKey::from_bytes(&self.ed).sign(b).to_bytes())
    }
    /// NYB4 管道签名用：只读地取一份 ed25519 私钥（HELLO / PROOF）。
    pub(super) fn ed_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.ed)
    }
    fn sign(&self, b: &[u8]) -> Result<Signatures> {
        let sig: ml_dsa::Signature<MlDsa65> = self.pq().try_sign(b).map_err(|_| "签名失败")?;
        Ok(Signatures {
            ed: self.ed_sign(b),
            pq: enc(sig.encode()),
        })
    }
}
pub(super) fn verify_ed(who: &str, b: &[u8], sig: &str) -> Result<()> {
    let pk: [u8; 32] = hex::decode(who)?.as_slice().try_into()?;
    VerifyingKey::from_bytes(&pk)?.verify_strict(b, &Signature::from_slice(&dec(sig)?)?)?;
    Ok(())
}
impl Public {
    pub fn room(&self) -> Result<String> {
        Ok(id(&tagged(b"room6/admin", &[&json(self)?])))
    }
    fn verify(&self, b: &[u8], s: &Signatures) -> Result<()> {
        verify_ed(&self.ed, b, &s.ed)?;
        let pk = ml_dsa::VerifyingKey::<MlDsa65>::new_from_slice(&dec(&self.pq)?)
            .map_err(|_| "无效签名公钥")?;
        let sig = ml_dsa::Signature::<MlDsa65>::try_from(dec(&s.pq)?.as_slice())
            .map_err(|_| "无效设备签名")?;
        pk.verify(b, &sig).map_err(|_| "设备签名校验失败".into())
    }
}
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct JoinKeys {
    ml: Vec<u8>,
    dh: [u8; 32],
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Joiner {
    pub author: Public,
    ml: String,
    dh: [u8; 32],
}
impl JoinKeys {
    pub fn new() -> Result<Self> {
        Ok(Self {
            ml: pq_kem::pq_generate_keypair()?.0.to_vec(),
            dh: nonce(),
        })
    }
    pub fn request(&self, keys: &Keys, invite: &Invitation) -> Result<String> {
        let me = Joiner {
            author: keys.public(),
            ml: enc(pq_kem::pq_public_from_seed(&self.ml)?),
            dh: x25519_dalek::x25519(self.dh, x25519_dalek::X25519_BASEPOINT_BYTES),
        };
        let body = json(&(invite.tag(), &me))?;
        Ok(enc(sealed_box::seal(
            &invite.secret,
            &json(&(me, keys.sign(&body)?))?,
        )))
    }
}
pub(super) fn open_request(raw: &str, invite: &Invitation, who: &str) -> Result<Joiner> {
    let plain = Zeroizing::new(sealed_box::open(&invite.secret, &dec(raw)?)?);
    let (j, s): (Joiner, Signatures) = parse(&plain)?;
    if j.author.ed != who {
        return Err("入群设备不符".into());
    }
    j.author.verify(&json(&(invite.tag(), &j))?, &s)?;
    pq_kem::pq_validate_public_key(&dec(&j.ml)?)?;
    Ok(j)
}
fn derive(secret: &[u8], label: &[u8]) -> Result<[u8; 32]> {
    let mut k = [0; 32];
    kdf::hkdf_expand_into(secret, label, &mut k)?;
    Ok(k)
}
fn hybrid(ss: &[u8], dh: [u8; 32]) -> Result<[u8; 32]> {
    if dh == [0; 32] {
        return Err("无效的设备公钥".into());
    }
    derive(
        &Zeroizing::new(tagged(b"room6/join", &[ss, &dh])),
        b"hybrid",
    )
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Member {
    pub author: Public,
    pub chain: [u8; 32],
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Epoch {
    pub n: u64,
    slot: Id,
    route: [u8; 32],
    sk: [u8; 32],
    mls: String,
    cert: Signatures,
    /// 最近读出并推进过的消息 id：崩溃后重投时按它去重（与读取位置同一次落盘）
    #[serde(default)]
    seen: VecDeque<Id>,
}
/// 快照里的一代（state.json 的 epoch）：mls 挪到 epoch-<seq>.bin，seen 换成摘要环。
///
/// 这不是 Epoch 的线上形状（Update 包里那份一字不动）：只用于本机快照，所以敢把七万多
/// 字符的 base64 换成原始字节、把 64 条十六进制 id 换成 32 字节摘要。
#[derive(Serialize, Deserialize)]
pub(super) struct SavedEpoch {
    n: u64,
    slot: Id,
    route: [u8; 32],
    sk: [u8; 32],
    cert: Signatures,
    /// 最近读过的消息摘要：base64，每条 32 字节，旧的在前，最多 SEEN_KEEP 条
    seen: String,
}
/// 摘要环 → base64：n × 32 字节（n ≤ SEEN_KEEP）。空环是空串，满环 2048 字节。
fn ring_encode(ids: &VecDeque<Id>) -> Result<String> {
    let mut out = Vec::with_capacity(SEEN_KEEP * 32);
    for id in ids {
        let raw = hex::decode(id)?;
        if raw.len() != 32 {
            return Err("消息标识长度不符".into());
        }
        out.extend_from_slice(&raw);
    }
    Ok(enc(&out))
}
/// base64 → 摘要环；不是 32 的倍数、或条数超过 SEEN_KEEP，都算坏数据。
fn ring_decode(s: &str) -> Result<VecDeque<Id>> {
    let raw = dec(s)?;
    if !raw.len().is_multiple_of(32) || raw.len() / 32 > SEEN_KEEP {
        return Err("快照里的消息摘要环长度不符".into());
    }
    Ok(raw.chunks(32).map(hex::encode).collect())
}
#[derive(Serialize, Deserialize)]
struct Update {
    owner: Public,
    who: Id,
    epoch: Epoch,
}
#[derive(Serialize, Deserialize)]
struct Packet {
    boot: Option<(String, [u8; 32])>,
    payload: String,
}
fn certify(room: &str, n: u64, slot: &str, author: &Public) -> Result<Vec<u8>> {
    Ok(tagged(
        b"room6/author",
        &[
            room.as_bytes(),
            &n.to_be_bytes(),
            slot.as_bytes(),
            &json(author)?,
        ],
    ))
}
fn wrap_chain(chain: &mut [u8; 32], n: u64) -> Result<[u8; 32]> {
    let root = Zeroizing::new(*chain);
    *chain = derive(&*root, b"room6/next-member-wrap")?;
    derive(&*root, &tagged(b"room6/member-wrap", &[&n.to_be_bytes()]))
}
/// 不带继承的轮换：只有测试与首次建群用得上，故不进 lib 构建
#[cfg(test)]
pub(super) fn rotate(
    keys: &Keys,
    n: u64,
    members: &mut BTreeMap<Id, Member>,
    joining: Option<&Joiner>,
) -> Result<Vec<(Id, String)>> {
    rotate_inheriting(keys, n, members, joining, None)
}
/// 同 `rotate`，并把 `inherit` 这把房间密钥连同内层棘轮位置带进新代（设计 §3.1）
///
/// 交接负载带房间与代次绑定（H2/L7）：`inherit` 必须绑在上一代（`n - 1`）上，
/// 本代导出给成员的 `shared` 绑在本代（`n`）与本代 MLS 群的标识上，成员装不上别处来的负载。
pub(super) fn rotate_inheriting(
    keys: &Keys,
    n: u64,
    members: &mut BTreeMap<Id, Member>,
    joining: Option<&Joiner>,
    inherit: Option<&PqRoomKeyHandoff>,
) -> Result<Vec<(Id, String)>> {
    let owner = keys.public();
    let room = owner.room()?;
    let mut ids: Vec<Option<Id>> = members.keys().cloned().map(Some).collect();
    // 名册最多 `MAX_MEMBERS` 人；树按同一上限建满，叶子下标与真实人数无关。
    if ids.is_empty() || ids.len() > super::super::MAX_MEMBERS {
        return Err(full_message().into());
    }
    ids.resize(super::super::MAX_MEMBERS, None);
    ids.shuffle(&mut rand::rng());
    let slots: Vec<_> = ids.iter().map(|_| hex::encode(nonce())).collect();
    let mut creator = MlsGroupState::create(nonce().to_vec(), &slots[0], 0, true)?;
    // 轮换只换 MLS 树：房间密钥与内层棘轮位置沿用上一代（设计 §3.1）。全新房间没有
    // 可继承的密钥，用 create 现造的这把；下面统一装给每位成员，让新代一开始全房间同钥，
    // op 1 只留作修复与自愈（设计 §4.3）。
    if let Some(handoff) = inherit {
        creator.inherit_pq_room_key_handoff(handoff, n)?;
    }
    let shared = creator.pq_room_key_handoff(n)?;
    let mut joiners = slots[1..]
        .iter()
        .map(|slot| MlsGroupState::prepare_joiner(slot))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let kps = joiners
        .iter()
        .map(MlsGroupState::export_key_package)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let (_, welcome, tree) = creator.add_board_packages(&kps)?;
    for (i, m) in joiners.iter_mut().enumerate() {
        if ids[i + 1].is_some() {
            m.join_from_welcome(&welcome, &tree)?;
        }
    }
    let route = nonce();
    let mut packets = vec![];
    for ((mut state, who), slot) in std::iter::once(creator).chain(joiners).zip(ids).zip(slots) {
        let Some(who) = who else { continue };
        let member = members.get_mut(&who).ok_or("设备缺失")?;
        let boot = if let Some(j) = joining.filter(|x| x.author.ed == who) {
            let (ct, ss) = pq_kem::pq_encapsulate(&dec(&j.ml)?)?;
            let eph = Zeroizing::new(nonce());
            member.chain = hybrid(&*ss, x25519_dalek::x25519(*eph, j.dh))?;
            Some((
                enc(ct),
                x25519_dalek::x25519(*eph, x25519_dalek::X25519_BASEPOINT_BYTES),
            ))
        } else {
            None
        };
        state.install_pq_room_key_handoff(&shared, n)?;
        state.configure_offline_delivery()?;
        let sk = nonce();
        let epoch = Epoch {
            n,
            mls: enc(state.serialize_encrypted(&sk)?),
            sk,
            route,
            cert: keys.sign(&certify(&room, n, &slot, &member.author)?)?,
            slot,
            seen: VecDeque::new(),
        };
        let body = Zeroizing::new(json(&Update {
            owner: owner.clone(),
            who: who.clone(),
            epoch,
        })?);
        let signed = Zeroizing::new(json(&(
            enc(&*body),
            keys.sign(&tagged(b"room6/update", &[&body]))?,
        ))?);
        let wk = Zeroizing::new(wrap_chain(&mut member.chain, n)?);
        packets.push((
            who,
            enc(json(&Packet {
                boot,
                payload: enc(sealed_box::seal(&wk, &signed)),
            })?),
        ));
    }
    Ok(packets)
}
pub(super) fn install(
    room: &str,
    who: &str,
    n: u64,
    raw: &str,
    mut chain: [u8; 32],
    join: Option<&JoinKeys>,
) -> Result<(Epoch, Public, [u8; 32])> {
    let packet: Packet = parse(&dec(raw)?)?;
    match (packet.boot, join) {
        (Some((ct, dh)), Some(j)) => {
            let ss = pq_kem::pq_decapsulate(&j.ml, &dec(&ct)?)?;
            chain = hybrid(&*ss, x25519_dalek::x25519(j.dh, dh))?;
        }
        (None, None) => {}
        _ => return Err("入群密钥状态不符".into()),
    }
    let wk = Zeroizing::new(wrap_chain(&mut chain, n)?);
    let data = Zeroizing::new(sealed_box::open(&wk, &dec(&packet.payload)?)?);
    let (body, sig): (String, Signatures) = parse(&data)?;
    let body = Zeroizing::new(dec(&body)?);
    let state: Update = parse(&body)?;
    if state.who != who || state.epoch.n != n || state.owner.room()? != room {
        return Err("成员变更与房间不符".into());
    }
    state
        .owner
        .verify(&tagged(b"room6/update", &[&body]), &sig)?;
    Ok((state.epoch, state.owner, chain))
}
/// 控制帧准入：op 1 只认房主（`author` 已由 slot 证书绑定到本代成员表），op 2 任何成员
/// 可发；未知操作码与非房主的 op 1 一并丢弃（设计 §4.3）。
pub(super) fn admit_control(is_owner: bool, frame: &[u8]) -> Option<u8> {
    match ctl::opcode(frame)? {
        ctl::OP_DELIVER if !is_owner => None,
        op @ (ctl::OP_DELIVER | ctl::OP_REQUEST) => Some(op),
        _ => None,
    }
}
/// 房主构造 op 1 交付帧：每位成员一条封装，密封键取该成员在当代的 chain（设计 §4.3）
pub(super) fn control_delivery(
    members: &BTreeMap<Id, Member>,
    generation: u32,
    key: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut wraps = Vec::with_capacity(members.len());
    for member in members.values() {
        let wrap = sealed_box::seal(
            &transfer_key(&member.chain)?,
            &ctl::wrap_plain(generation, key),
        );
        wraps.push(wrap);
    }
    ctl::deliver(generation, &wraps)
}
/// 成员打开 op 1：逐个试开，取第一个打得开且代次相符的封装（设计 §4.3）
pub(super) fn open_delivery(delivery: &ctl::Delivery, chain: &[u8; 32]) -> Result<(u32, [u8; 32])> {
    let key = Zeroizing::new(transfer_key(chain)?);
    for wrap in &delivery.wraps {
        let Ok(plain) = sealed_box::open(&key, wrap) else {
            continue;
        };
        let plain = Zeroizing::new(plain);
        if let Ok((generation, room_key)) = ctl::open_wrap(&plain) {
            if generation == delivery.generation {
                return Ok((generation, room_key));
            }
        }
    }
    Err("交付帧里没有本机的房间密钥".into())
}
/// 成员链密钥 → 房间密钥封装键：与 live 的 ML-KEM 胶囊不同，durable 用该成员本代的 chain
fn transfer_key(chain: &[u8; 32]) -> Result<[u8; 32]> {
    derive(chain, b"room6/pq-room-transfer")
}
#[derive(Serialize, Deserialize)]
struct Header {
    author: Public,
    slot: Id,
    cert: Signatures,
    mls: String,
    signature: Signatures,
}
/// 一条通过外层校验的消息（内层是否带上另行标注）
pub(super) struct Payload {
    pub(super) author: Id,
    pub(super) name: String,
    pub(super) data: Zeroizing<Vec<u8>>,
    /// 载荷未加内层信封：控制帧或旧格式消息
    pub(super) legacy: bool,
}
impl Payload {
    /// 是否是房间密钥控制帧：不带内层、name 空、带 CTL_MAGIC（设计 §4.3）
    pub(super) fn control(&self) -> bool {
        self.legacy && self.name.is_empty() && ctl::is_control(&self.data)
    }
}
impl Epoch {
    fn state(&self) -> Result<MlsGroupState> {
        Ok(MlsGroupState::deserialize_encrypted(
            &self.sk,
            &dec(&self.mls)?,
        )?)
    }
    /// 拆成「元数据 + 原始字节」：字节就是 serialize_encrypted 的输出，不 base64、不 JSON。
    pub(super) fn split(&self) -> Result<(SavedEpoch, Vec<u8>)> {
        Ok((
            SavedEpoch {
                n: self.n,
                slot: self.slot.clone(),
                route: self.route,
                sk: self.sk,
                cert: self.cert.clone(),
                seen: ring_encode(&self.seen)?,
            },
            dec(&self.mls)?,
        ))
    }
    /// 从元数据与原始字节装回一代。只还原形状、不解密：载入时由 verify 统一验。
    pub(super) fn join(meta: SavedEpoch, blob: &[u8]) -> Result<Self> {
        Ok(Self {
            n: meta.n,
            slot: meta.slot,
            route: meta.route,
            sk: meta.sk,
            cert: meta.cert,
            mls: enc(blob),
            seen: ring_decode(&meta.seen)?,
        })
    }
    /// 本代能不能解开：sk 解不开这份字节（截断、换钥、写坏）就在这里报错。
    pub(super) fn verify(&self) -> Result<()> {
        self.state()?;
        Ok(())
    }
    /// 本次发送要占用的代内计数：Send 记录写它，崩溃后按它重放推进（设计 §2.3、§3.4）。
    pub(super) fn encrypt_counter(&self) -> Result<u32> {
        Ok(self.state()?.encrypt_counter)
    }
    /// 把一条消息 id 记进 seen（重放 Recv 记录用）：已经在环里就不重复记。
    pub(super) fn remember(&mut self, key: &str) {
        if self.seen(key) {
            return;
        }
        if self.seen.len() >= SEEN_KEEP {
            self.seen.pop_front();
        }
        self.seen.push_back(key.to_owned());
    }
    /// 发一条用户内容：内层 PQ 信封 + MLS 外层（设计 §2）
    pub fn post(&mut self, keys: &Keys, room: &str, name: &str, data: &[u8]) -> Result<String> {
        self.post_with(keys, room, name, data, BoardKind::User)
    }
    /// 发一条控制帧：name 为空、data 是控制帧字节。
    ///
    /// 固定走 `encrypt_board_text`（无内层）：`seal_board_message` 在本机已有房间密钥时
    /// 会加内层信封，而没有密钥的成员正是 op 1 要救的人（设计 §4.3 鸡生蛋）。
    pub fn post_control(&mut self, keys: &Keys, room: &str, frame: &[u8]) -> Result<String> {
        self.post_with(keys, room, "", frame, BoardKind::Control)
    }
    fn post_with(
        &mut self,
        keys: &Keys,
        room: &str,
        name: &str,
        data: &[u8],
        kind: BoardKind,
    ) -> Result<String> {
        let mut mls = self.state()?;
        let content_key = Zeroizing::new(nonce());
        let mut plain = Zeroizing::new(vec![name.len().try_into()?]);
        plain.extend_from_slice(name.as_bytes());
        plain.extend_from_slice(data);
        let body = sealed_box::seal(&content_key, &plain);
        let mut material = Zeroizing::new(content_key.to_vec());
        material.extend_from_slice(&fingerprint(&body));
        let private = if kind == BoardKind::Control {
            mls.encrypt_board_text(&material)?
        } else {
            mls.seal_board_message(&material, kind)?
        };
        let signature = keys.sign(&tagged(
            b"room6/message",
            &[room.as_bytes(), &self.n.to_be_bytes(), &private],
        ))?;
        let header = json(&Header {
            author: keys.public(),
            slot: self.slot.clone(),
            cert: self.cert.clone(),
            mls: enc(private),
            signature,
        })?;
        let mut wire = (header.len() as u32).to_be_bytes().to_vec();
        wire.extend(header);
        wire.extend(body);
        self.mls = enc(mls.serialize_encrypted(&self.sk)?);
        Ok(enc(sealed_box::seal(&self.route, &wire)))
    }
    /// 读一条投递，并在同一次调用里推进本代读取位置（内存）。
    ///
    /// 落盘由 `client::Disk::deliver` 在同一次整份保存里完成，单独调用只出现在测试里。
    /// 同一条消息不会读出第二次（`seen` 记着它的 id），重投由调用方确认掉。
    pub fn read(&mut self, room: &str, owner: &Public, blob: &str) -> Result<Payload> {
        let key = id(blob.as_bytes());
        if self.seen(&key) {
            return Err("这条消息已经读过".into());
        }
        let wire = Zeroizing::new(sealed_box::open(&self.route, &dec(blob)?)?);
        let (n, rest) = wire.split_at_checked(4).ok_or("消息损坏")?;
        let (header, body) = rest
            .split_at_checked(u32::from_be_bytes(n.try_into()?) as usize)
            .ok_or("消息损坏")?;
        if header.len() > 65536 {
            return Err("消息头过大".into());
        }
        let h: Header = parse(header)?;
        let private = dec(&h.mls)?;
        owner.verify(&certify(room, self.n, &h.slot, &h.author)?, &h.cert)?;
        h.author.verify(
            &tagged(
                b"room6/message",
                &[room.as_bytes(), &self.n.to_be_bytes(), &private],
            ),
            &h.signature,
        )?;
        let mut m = self.state()?;
        let (material, legacy) = match m.open_board_message(&private, &h.slot)? {
            BoardPlain::Sealed(bytes) => (bytes, false),
            BoardPlain::Legacy(bytes) => (bytes, true),
        };
        if material.len() != 64 || material[32..] != fingerprint(body) {
            return Err("消息内容不匹配".into());
        }
        let plain = Zeroizing::new(sealed_box::open(material[..32].try_into()?, body)?);
        let (&n, rest) = plain.split_first().ok_or("空消息")?;
        let (name, data) = rest.split_at_checked(n as usize).ok_or("消息损坏")?;
        let name = std::str::from_utf8(name)?;
        if name == super::file::SENTINEL {
            // 大文件分块帧：名字与长度由 file.rs 校验、由 incoming.rs 落盘，
            // 既不是用户文件名也不是 8 MiB 单帧路径，这里原样放行（设计 §2.2）。
            self.advance(&m, &key)?;
            return Ok(Payload {
                author: h.author.ed,
                name: name.to_owned(),
                data: Zeroizing::new(data.to_vec()),
                legacy,
            });
        }
        if name.is_empty() {
            if data.len() > super::super::MAX_TEXT {
                return Err("文字过长".into());
            }
            // 控制帧是二进制，且不带内层信封（设计 §4.3 鸡生蛋）。
            // 拉取通道的控制面帧（PULL_TAG + JSON）与 MLS 控制帧同属「二进制、非用户文本」，
            // 这里只按它那 10 字节的固定前缀放行，不是「见到 0xff 就放过」。
            if !ctl::is_control(data) && !data.starts_with(super::PULL_TAG) {
                std::str::from_utf8(data)?;
            }
        } else if crate::basename::sanitize_download_basename(name)? != name
            || data.len() > super::super::FILE_LIMIT
        {
            return Err("文件无效".into());
        }
        self.advance(&m, &key)?;
        Ok(Payload {
            author: h.author.ed,
            name: name.to_owned(),
            data: Zeroizing::new(data.to_vec()),
            legacy,
        })
    }
    /// 推进本代读取位置，并把这条消息的 id 记进 `seen`——两者随下一次整份落盘一起生效
    fn advance(&mut self, m: &MlsGroupState, key: &str) -> Result<()> {
        self.mls = enc(m.serialize_encrypted(&self.sk)?);
        self.remember(key);
        Ok(())
    }
    /// 这条消息 id 是否已经读过并推进过（重投时据此去重）
    pub fn seen(&self, key: &str) -> bool {
        self.seen.iter().any(|k| k == key)
    }
    /// 本代是否已装房间密钥
    pub fn has_room_key(&self) -> bool {
        self.state().is_ok_and(|m| m.has_pq_room_key())
    }
    /// 本代房间密钥的交接负载（轮换把它带进下一代）
    pub fn handoff(&self) -> Result<PqRoomKeyHandoff> {
        Ok(self.state()?.pq_room_key_handoff(self.n)?)
    }
    /// 按控制帧装房间密钥：代次严格单调、同代同钥幂等（设计 §5），返回本代是否真的变了。
    ///
    /// 控制帧只带 `gen` 与 `key`（设计 §4.3），内层棘轮的代次与计数器不在帧里，这里按
    /// 「新支线」起点装；跨代的内层位置随轮换的 `Update` 包一起下发。
    pub fn adopt_room_key(&mut self, generation: u32, key: [u8; 32]) -> Result<bool> {
        let mut mls = self.state()?;
        if mls.pq_room_key_at(generation) == Some(key) {
            return Ok(false);
        }
        // 控制帧只带 gen + key（设计 §4.3），没有可校验的绑定：这里的绑定是本机按本代
        // 群标识与代次自贴的，让这条路径与交接路径走同一套安装校验。
        let binding = mls.handoff_binding(self.n)?;
        mls.adopt_pq_room_key_handoff(
            &PqRoomKeyHandoff {
                binding: Some(binding),
                generation,
                pq_gen: 0,
                encrypt_counter: 0,
                pq_key_history: Vec::new(),
                recv_counters: Vec::new(),
                key,
            },
            self.n,
        )?;
        self.mls = enc(mls.serialize_encrypted(&self.sk)?);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_roster_and_sender_identity_survive_offline_delivery() {
        let owner = Keys::new();
        let reader = Keys::new();
        let silent = Keys::new();
        let keys = [&owner, &reader, &silent];
        let room = owner.public().room().unwrap();
        let mut members = BTreeMap::new();
        let mut initial = BTreeMap::new();
        for device in keys {
            let author = device.public();
            let chain = nonce();
            initial.insert(author.ed.clone(), chain);
            members.insert(author.ed.clone(), Member { author, chain });
        }
        let packets = rotate(&owner, 1, &mut members, None).unwrap();
        let mut states = BTreeMap::new();
        for (who, packet) in packets {
            let (state, authority, _) =
                install(&room, &who, 1, &packet, initial[&who], None).unwrap();
            assert_eq!(authority.ed, owner.public().ed);
            let aliases = state.state().unwrap().member_peer_ids();
            // 树按成员上限建满、叶子打乱：3 人房也有 `MAX_MEMBERS` 个叶子，旁观者推不出人数。
            assert_eq!(aliases.len(), super::super::super::MAX_MEMBERS);
            assert!(aliases.iter().all(|id| !members.contains_key(id)));
            states.insert(who, state);
        }
        let writer = states.get_mut(&owner.public().ed).unwrap();
        let real = writer.post(&owner, &room, "", b"text").unwrap();
        let wrong = writer.post(&silent, &room, "", b"text").unwrap();
        let state = states.get_mut(&reader.public().ed).unwrap();
        assert!(state.read(&room, &owner.public(), &wrong).is_err());
        let read = state.read(&room, &owner.public(), &real).unwrap();
        assert_eq!(read.author, owner.public().ed);
        assert_eq!(read.data.as_slice(), b"text");
        // 读过即推进：同一条再读不出第二次
        assert!(state.read(&room, &owner.public(), &real).is_err());
    }

    /// 一栋房间的测试夹具：成员表、各成员本代的 chain、本代群状态
    struct Room {
        name: String,
        members: BTreeMap<Id, Member>,
        chains: BTreeMap<Id, [u8; 32]>,
        states: BTreeMap<Id, Epoch>,
    }

    impl Room {
        fn build(n: u64, keys: &[&Keys], inherit: Option<&PqRoomKeyHandoff>) -> Self {
            let mut room = Self {
                name: keys[0].public().room().unwrap(),
                members: BTreeMap::new(),
                chains: BTreeMap::new(),
                states: BTreeMap::new(),
            };
            for device in keys {
                let author = device.public();
                let chain = nonce();
                room.chains.insert(author.ed.clone(), chain);
                room.members
                    .insert(author.ed.clone(), Member { author, chain });
            }
            room.rotate(keys[0], n, inherit);
            room
        }

        fn rotate(&mut self, owner: &Keys, n: u64, inherit: Option<&PqRoomKeyHandoff>) {
            let packets = rotate_inheriting(owner, n, &mut self.members, None, inherit).unwrap();
            for (who, packet) in packets {
                let (state, _, chain) =
                    install(&self.name, &who, n, &packet, self.chains[&who], None).unwrap();
                self.chains.insert(who.clone(), chain);
                self.states.insert(who, state);
            }
        }

        fn state(&mut self, device: &Keys) -> &mut Epoch {
            self.states.get_mut(&device.public().ed).unwrap()
        }
    }

    #[test]
    fn durable_members_exchange_sealed_user_content() {
        let owner = Keys::new();
        let reader = Keys::new();
        let keys = [&owner, &reader];
        let mut room = Room::build(1, &keys, None);
        let name = room.name.clone();
        let blob = room
            .state(&owner)
            .post(&owner, &name, "", b"hello")
            .unwrap();
        let read = room
            .state(&reader)
            .read(&name, &owner.public(), &blob)
            .unwrap();
        assert_eq!(read.author, owner.public().ed);
        assert_eq!(read.data.as_slice(), b"hello");
        assert!(!read.legacy, "新格式必须带内层信封");
        // 反向：成员发的房主也解得出
        let back = room
            .state(&reader)
            .post(&reader, &name, "", b"world")
            .unwrap();
        let read = room
            .state(&owner)
            .read(&name, &owner.public(), &back)
            .unwrap();
        assert_eq!(read.author, reader.public().ed);
        assert_eq!(read.data.as_slice(), b"world");
    }

    #[test]
    fn legacy_payload_still_reads_and_is_flagged() {
        let owner = Keys::new();
        let reader = Keys::new();
        let keys = [&owner, &reader];
        let mut room = Room::build(1, &keys, None);
        let name = room.name.clone();
        // 无内层信封的旧格式：入口换了，过渡期仍照读（设计 §7）
        let blob = room
            .state(&owner)
            .post_with(&owner, &name, "", b"legacy text", BoardKind::Control)
            .unwrap();
        let read = room
            .state(&reader)
            .read(&name, &owner.public(), &blob)
            .unwrap();
        assert!(read.legacy, "旧格式必须带未加内层标志");
        assert_eq!(read.data.as_slice(), b"legacy text");
        assert!(!read.control(), "普通文字不是控制帧");
    }

    #[test]
    fn control_frame_admission_and_per_member_wraps() {
        let owner = Keys::new();
        let reader = Keys::new();
        let keys = [&owner, &reader];
        let mut room = Room::build(1, &keys, None);
        let name = room.name.clone();
        let handoff = room.state(&owner).handoff().unwrap();
        let frame = control_delivery(&room.members, handoff.generation, &handoff.key).unwrap();
        assert_eq!(&frame[..ctl::CTL_MAGIC.len()], &ctl::CTL_MAGIC);
        assert_eq!(frame[ctl::CTL_MAGIC.len()], ctl::OP_DELIVER);
        assert_eq!(
            &frame[ctl::CTL_MAGIC.len() + 1..ctl::CTL_MAGIC.len() + 5],
            &handoff.generation.to_le_bytes()
        );
        let parsed = ctl::parse_delivery(&frame).unwrap();
        assert_eq!(parsed.wraps.len(), room.members.len(), "每位成员一条封装");
        // op 1 只认房主，op 2 任何成员可发（设计 §4.3）
        assert_eq!(admit_control(false, &frame), None, "非房主的 op 1 必须丢弃");
        assert_eq!(admit_control(true, &frame), Some(ctl::OP_DELIVER));
        assert_eq!(admit_control(false, &ctl::request()), Some(ctl::OP_REQUEST));
        // 封装只对本机当代的 chain 打得开
        let chain = room.chains[&reader.public().ed];
        assert_eq!(
            open_delivery(&parsed, &chain).unwrap(),
            (handoff.generation, handoff.key)
        );
        assert!(
            open_delivery(&parsed, &nonce()).is_err(),
            "外来 chain 打不开任何封装"
        );
        // 这条交付帧作为控制帧发出：没有房间密钥也读得懂
        let blob = room
            .state(&owner)
            .post_control(&owner, &name, &frame)
            .unwrap();
        let read = room
            .state(&reader)
            .read(&name, &owner.public(), &blob)
            .unwrap();
        assert!(read.control() && read.legacy);
        assert_eq!(read.data.as_slice(), frame.as_slice());
    }

    #[test]
    fn rotate_carries_the_room_key_into_the_new_epoch() {
        let owner = Keys::new();
        let reader = Keys::new();
        let keys = [&owner, &reader];
        let mut room = Room::build(1, &keys, None);
        let name = room.name.clone();
        let first = room.state(&owner).handoff().unwrap();
        let mut stale = room.state(&reader).clone();
        // 第 1 代发出、还没读的一条
        let late = room.state(&owner).post(&owner, &name, "", b"late").unwrap();
        room.rotate(&owner, 2, Some(&first));
        let second = room.state(&owner).handoff().unwrap();
        assert_eq!(second.key, first.key, "轮换不换房间密钥");
        assert_eq!(second.generation, first.generation);
        assert_eq!(
            room.state(&reader).handoff().unwrap().key,
            first.key,
            "新代全房间同钥"
        );
        // 旧代没读的那条仍能解（密钥没被轮换作废）
        let read = stale.read(&name, &owner.public(), &late).unwrap();
        assert_eq!(read.data.as_slice(), b"late");
        // 新代照常互解
        let fresh = room
            .state(&owner)
            .post(&owner, &name, "", b"after")
            .unwrap();
        let read = room
            .state(&reader)
            .read(&name, &owner.public(), &fresh)
            .unwrap();
        assert_eq!(read.data.as_slice(), b"after");
    }

    /// L6：读完一条消息、把读取位置落盘之后崩溃，重启不会把同一条消息当新消息再投一次。
    #[test]
    fn read_advances_the_durable_position_and_dedupes_after_a_restart() {
        let owner = Keys::new();
        let reader = Keys::new();
        let mut room = Room::build(1, &[&owner, &reader], None);
        let name = room.name.clone();
        let first = room.state(&owner).post(&owner, &name, "", b"once").unwrap();
        let second = room.state(&owner).post(&owner, &name, "", b"next").unwrap();
        let read = room
            .state(&reader)
            .read(&name, &owner.public(), &first)
            .unwrap();
        assert_eq!(read.data.as_slice(), b"once");
        // 模拟重启：房间文件里存的就是这份 Epoch 的 JSON，原样读回来
        let mut restarted = parse::<Epoch>(&json(&*room.state(&reader)).unwrap()).unwrap();
        assert!(
            restarted.seen(&id(first.as_bytes())),
            "读过的消息 id 必须随读取位置一起落盘"
        );
        // 重投：不再当成新消息读出来（客户端据此确认掉，不重复投递）
        assert!(
            restarted.read(&name, &owner.public(), &first).is_err(),
            "重投同一条消息不能再读一次"
        );
        // 推进读取位置不能把后面那条也挡掉
        let next = restarted.read(&name, &owner.public(), &second).unwrap();
        assert_eq!(next.data.as_slice(), b"next");
    }

    #[test]
    fn member_without_room_key_is_refused_user_content_and_can_request() {
        // 旧版本写下的成员状态：有群、没有房间密钥（设计 §4.3 鸡生蛋）
        let mut creator = MlsGroupState::create(nonce().to_vec(), "slot0", 0, true).unwrap();
        let mut joiner = MlsGroupState::prepare_joiner("slot1").unwrap();
        let kp = joiner.export_key_package().unwrap();
        let (_, welcome, tree) = creator.add_board_packages(&[kp]).unwrap();
        joiner.join_from_welcome(&welcome, &tree).unwrap();
        assert!(!joiner.has_pq_room_key(), "加入者装机时没有房间密钥");
        let sk = nonce();
        let mut epoch = Epoch {
            n: 1,
            slot: "slot1".into(),
            route: nonce(),
            sk,
            mls: enc(joiner.serialize_encrypted(&sk).unwrap()),
            cert: Signatures {
                ed: String::new(),
                pq: String::new(),
            },
            seen: VecDeque::new(),
        };
        let keys = Keys::new();
        assert!(
            epoch.post(&keys, "room", "", b"text").is_err(),
            "没有房间密钥时用户内容必须 fail-closed"
        );
        // 同一条通道上 op 2 仍可发：不带内层、不含秘密
        assert!(!epoch
            .post_control(&keys, "room", &ctl::request())
            .unwrap()
            .is_empty());
        assert!(epoch.handoff().is_err(), "无钥状态交不出交接负载");
    }
}

use super::{noise, BoardEvent, Result, CELL, LIVE_SLOTS};
use crate::crypto::{
    mls_group::{BoardKind, BoardPlain, MlsGroupState, RoomPayload},
    pq_kem, sealed_box,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use zeroize::Zeroizing;

pub(super) mod handoff;
mod member_auth;
mod owner_auth;
mod sync;
#[cfg(test)]
mod wiring_tests;
use owner_auth::{OwnerSigner, Purpose};
const REQUEST: &[u8] = b"room5/request";
const WELCOME: &[u8] = b"NYB1/welcome";
const COMMIT: &[u8] = b"NYB1/commit";
const APPLICATION: &[u8] = b"room5/application";
// 房主签名的房间密钥控制帧，只走 repair 控制通道（设计 §4.3）
const ROOMKEY: &[u8] = b"room5/roomkey";
pub(crate) const MAX_ARTIFACT: usize = 256 * 1024;
pub(crate) const MAX_TEXT: usize = 4096;

fn pack(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn fields(mut bytes: &[u8]) -> Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        if out.len() >= 16 || bytes.len() > MAX_ARTIFACT {
            return Err("载荷超限".into());
        }
        let (header, rest) = bytes.split_at_checked(4).ok_or("字段长度缺失")?;
        let n = u32::from_be_bytes(header.try_into()?) as usize;
        let (value, left) = rest.split_at_checked(n).ok_or("字段不完整")?;
        out.push(value);
        bytes = left;
    }
    Ok(out)
}

fn capsule(pk: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let (ct, secret) = pq_kem::pq_encapsulate(pk)?;
    Ok(pack(&[&ct, &sealed_box::seal(&secret, plain)]))
}
fn open_capsule(sk: &[u8], bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let parsed = fields(bytes)?;
    let &[ct, box_] = parsed.as_slice() else {
        return Err("设备密钥包格式错误".into());
    };
    let secret = pq_kem::pq_decapsulate(sk, ct)?;
    Ok(Zeroizing::new(sealed_box::open(&secret, box_)?))
}

fn cell(key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > CELL - 44 {
        return Err("群消息过长".into());
    }
    let mut plain = Zeroizing::new(vec![0; CELL - 40]);
    plain[..4].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    plain[4..4 + payload.len()].copy_from_slice(payload);
    Ok(sealed_box::seal(key, &plain))
}

fn repair_key(epoch_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    crate::crypto::kdf::hkdf_expand_into(epoch_key, b"room5/repair-only", &mut key[..])?;
    Ok(key)
}

pub(super) fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn receipt_id(wire: &[u8], content: &[u8]) -> [u8; 32] {
    fingerprint(&pack(&[
        b"room5/received",
        &fingerprint(wire),
        &fingerprint(content),
    ]))
}

/// 成员变更里每个留存设备的封装明文：route | gen_le | 房间密钥（旧格式只有 route）
fn rotation_plain(route: &[u8; 32], generation: u32, key: Option<&[u8; 32]>) -> Vec<u8> {
    match key {
        Some(key) => pack(&[route, &generation.to_le_bytes(), key]),
        None => pack(&[route]),
    }
}

pub(super) struct Group {
    state: MlsGroupState,
    receiving: super::attachment::Receiving,
    owner: [u8; 32],
    owner_signer: Option<OwnerSigner>,
    sync: sync::SyncState,
    member_signer: member_auth::PqSigner,
    route: Zeroizing<[u8; 32]>,
    device_secret: Zeroizing<Vec<u8>>,
    pub(super) device: String,
    request: Vec<u8>,
    // Only the owner distributes fresh route secrets at membership changes.
    devices: BTreeMap<String, Vec<u8>>,
    // 房主待发的房间密钥交付帧，由终端在空闲发送槽里取走（设计 §4.4 live）
    controls: VecDeque<Vec<u8>>,
    // 最近一次交付的消息没有内层信封，界面据此标注「未加内层」
    legacy_notice: bool,
    pub(super) last_removal_epoch: u64,
}
impl Group {
    pub(super) fn new(expected_owner: Option<[u8; 32]>) -> Result<Self> {
        let (device_secret, pk) = pq_kem::pq_generate_keypair()?;
        let member_signer = member_auth::PqSigner::generate()?;
        let public = member_signer.public_key();
        let device = member_auth::device_id(&public);
        let mut devices = BTreeMap::new();
        let state = if expected_owner.is_some() {
            MlsGroupState::prepare_joiner(&device)?
        } else {
            devices.insert(device.clone(), pk.clone());
            MlsGroupState::create(noise(32), &device, 0, true)?
        };
        let (owner, owner_signer) = match expected_owner {
            Some(pin) => (pin, None),
            None => {
                let signer = OwnerSigner::generate()?;
                (signer.fingerprint(&state), Some(signer))
            }
        };
        let proposal = pack(&[REQUEST, &owner, &pk, &public, &state.export_key_package()?]);
        let request = pack(&[&proposal, &member_signer.sign(&proposal)?]);
        Ok(Self {
            receiving: Default::default(),
            state,
            owner,
            owner_signer,
            sync: Default::default(),
            member_signer,
            route: Zeroizing::new(rand::random()),
            device_secret,
            device,
            request,
            devices,
            controls: VecDeque::new(),
            legacy_notice: false,
            last_removal_epoch: 0,
        })
    }
    pub(super) fn is_owner(&self) -> bool {
        self.state.is_creator()
    }
    pub(super) fn epoch(&self) -> Option<u64> {
        self.state.board_epoch()
    }
    pub(super) fn expire_transient(&mut self) {
        self.receiving.expire();
        self.sync.expire_bootstrap(std::time::Instant::now());
    }
    pub(super) fn evicted(&self) -> bool {
        !self.state.is_pending_join() && !self.state.is_active_member()
    }
    pub(super) fn owner(&self) -> String {
        hex::encode(self.owner)
    }

    fn sign_control(&self, purpose: Purpose, body: &[u8]) -> Result<Vec<u8>> {
        self.owner_signer.as_ref().ok_or("需要群主签名")?.sign(
            &self.state,
            &self.owner,
            purpose,
            body,
        )
    }
    pub(super) fn members(&self) -> Vec<String> {
        self.state.member_peer_ids()
    }
    pub(super) fn request(&self) -> &[u8] {
        &self.request
    }

    // Membership operations are built in a candidate. A failed parse, size check
    // or output-file write cannot leave a half-applied transition in live memory.
    fn candidate(&self) -> Result<MlsGroupState> {
        let key = Zeroizing::new(rand::random());
        let snapshot = self.state.serialize_encrypted(&key)?;
        Ok(MlsGroupState::deserialize_encrypted(&key, &snapshot)?)
    }

    pub(super) fn approve(
        &mut self,
        request: &[u8],
        expected: &[u8; 32],
        save: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        // 满员要单独说清：那是「这群装不下」，不是「这份申请有问题」。
        if self.devices.len() >= LIVE_SLOTS {
            return Err(super::live_full_text().into());
        }
        if !self.state.is_creator() || &fingerprint(request) != expected {
            return Err("无法批准该设备，请核对完整申请指纹".into());
        }
        let parsed = fields(request)?;
        let &[proposal, sig] = parsed.as_slice() else {
            return Err("入群申请格式错误".into());
        };
        let parts = fields(proposal)?;
        let &[REQUEST, owner, pk, public, kp] = parts.as_slice() else {
            return Err("入群申请格式错误".into());
        };
        let device = member_auth::device_id(public);
        if owner != self.owner
            || self.devices.contains_key(&device)
            || self.devices.values().any(|key| key == pk)
        {
            return Err("入群申请的设备或群主不匹配".into());
        }
        member_auth::verify(public, sig, proposal)?;
        if MlsGroupState::key_package_credential_identity(kp)? != device.as_bytes() {
            return Err("入群凭据与设备签名不一致".into());
        }
        pq_kem::pq_validate_public_key(pk)?;
        let mut next = self.candidate()?;
        let (commit, welcome, tree) = next.add_member_commit(kp)?;
        let route: Zeroizing<[u8; 32]> = Zeroizing::new(rand::random());
        let room = (next.pq_room_key_gen(), next.pq_room_key_bytes());
        let (control, wrapping_key) = self.rotation_control(&commit, &route, None, room)?;
        let change = Zeroizing::new(sealed_box::open(&wrapping_key, &control)?);
        // 同一条回执里带上 op 1（设计 §3.2：入群胶囊的第 8 字段），加入者解出即装。
        let delivery = Self::room_key_frame(
            &next,
            &self.devices,
            &self.device,
            Some((device.as_str(), pk)),
            None,
        )?;
        let slot = match delivery.as_deref() {
            Some(frame) => Some(self.room_key_cell(&next, &route, frame)?),
            None => None,
        };
        let body = Zeroizing::new(pack(&[
            WELCOME,
            expected,
            &welcome,
            &tree,
            &*route,
            &*wrapping_key,
            &fingerprint(&change),
            delivery.as_deref().unwrap_or(&[]),
        ]));
        let response = self.sign_control(Purpose::Welcome, &capsule(pk, &body)?)?;
        save(&response)?;
        self.remember_transition(&control, wrapping_key, &next);
        self.state = next;
        self.route = route;
        self.receiving = Default::default();
        self.devices.insert(device, pk.to_vec());
        self.queue_control(slot);
        Ok(control)
    }

    pub(super) fn join(&mut self, response: &[u8]) -> Result<()> {
        if !self.state.is_pending_join() {
            return Err("已经加入房间".into());
        }
        let verified = owner_auth::verify(&self.owner, Purpose::Welcome, response)?;
        let plain = open_capsule(&self.device_secret, verified)?;
        let parsed = fields(&plain)?;
        let (&[WELCOME, digest, welcome, tree, route, wrapping_key, change_id], tail) = parsed
            .as_slice()
            .split_at_checked(7)
            .ok_or("无效入群回执")?
        else {
            return Err("无效入群回执".into());
        };
        // 第 8 字段是房主的房间密钥交付帧；旧版回执没有这个字段，照读。
        let delivery = tail.first().copied().filter(|frame| !frame.is_empty());
        if digest != fingerprint(&self.request) {
            return Err("回执与本机申请不符".into());
        }
        let route = route.try_into()?;
        let wrapping_key = Zeroizing::new(wrapping_key.try_into()?);
        let change_id = change_id.try_into()?;
        let mut next = self.candidate()?;
        next.join_from_welcome(welcome, tree)?;
        self.sync.reset_epoch();
        self.state = next;
        *self.route = route;
        self.bootstrap_repair(wrapping_key, change_id);
        if let Some(frame) = delivery {
            let _ = self.install_delivery(frame);
        }
        Ok(())
    }

    pub(super) fn kick(&mut self, device: &str) -> Result<Vec<u8>> {
        if !self.state.is_creator() || device == self.device || !self.devices.contains_key(device) {
            return Err("需要群主指定其他在群设备的完整 ID".into());
        }
        let mut next = self.candidate()?;
        let (_, commit) = next.remove_member(next.leaf_index_for_peer(device)?)?;
        let route: Zeroizing<[u8; 32]> = Zeroizing::new(rand::random());
        let room = (next.pq_room_key_gen(), next.pq_room_key_bytes());
        let (out, wrapping_key) = self.rotation_control(&commit, &route, Some(device), room)?;
        // 退群强制换钥后广播新的 op 1（设计 §4.3 / §4.4）。
        let delivery =
            Self::room_key_frame(&next, &self.devices, &self.device, None, Some(device))?;
        let slot = match delivery.as_deref() {
            Some(frame) => Some(self.room_key_cell(&next, &route, frame)?),
            None => None,
        };
        self.last_removal_epoch = next.board_epoch().ok_or("缺少成员变更后的群状态")?;
        self.remember_transition(&out, wrapping_key, &next);
        self.devices.remove(device);
        self.state = next;
        self.route = route;
        self.receiving = Default::default();
        self.queue_control(slot);
        Ok(out)
    }

    fn rotation_control(
        &self,
        commit: &[u8],
        route: &[u8; 32],
        removed: Option<&str>,
        room: (u32, Option<[u8; 32]>),
    ) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let old = repair_key(&*self.state.board_epoch_key(&self.route)?)?;
        let (generation, key) = room;
        let mut wraps = Vec::new();
        for (id, pk) in &self.devices {
            if Some(id.as_str()) != removed && id != &self.device {
                wraps.push(capsule(
                    pk,
                    &rotation_plain(route, generation, key.as_ref()),
                )?);
            }
        }
        let refs: Vec<_> = wraps.iter().map(Vec::as_slice).collect();
        // NYB1's existing wrapped-key form has this historical wire label.
        // The authenticated MLS commit determines the actual membership change.
        let signed =
            self.sign_control(Purpose::Commit, &pack(&[commit, b"remove", &pack(&refs)]))?;
        Ok((cell(&old, &pack(&[COMMIT, &signed]))?, old))
    }

    pub(super) fn send(&mut self, text: &str) -> Result<Vec<u8>> {
        if text.len() > MAX_TEXT {
            return Err("每条消息上限为 4096 个 UTF-8 字节".into());
        }
        self.application(text.as_bytes())
    }
    pub(super) fn application(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        let key = self.state.board_epoch_key(&self.route)?;
        let epoch = self.epoch().ok_or("群尚未就绪")?;
        // 控制帧在没有房间密钥时也必须能发（设计 §10 决策 2），用户内容一律 fail-closed。
        let kind = if handoff::is_control(bytes) {
            BoardKind::Control
        } else {
            BoardKind::User
        };
        let data = self.state.seal_board_message(bytes, kind)?;
        let sig = self.member_signer.sign(&member_auth::application(
            &self.owner,
            epoch,
            &self.device,
            &data,
        ))?;
        cell(
            &key,
            &pack(&[APPLICATION, &self.member_signer.public_key(), &sig, &data]),
        )
    }

    /// op 2 请求帧：本机缺少房间内层密钥时向房主要一份（设计 §4.3）
    pub(super) fn request_room_key(&mut self) -> Result<Vec<u8>> {
        self.application(&handoff::request())
    }

    /// 待发的控制帧（终端在空闲发送槽里取走一个）
    pub(super) fn has_control(&self) -> bool {
        !self.controls.is_empty()
    }
    pub(super) fn take_control(&mut self) -> Option<Vec<u8>> {
        self.controls.pop_front()
    }
    /// 最近交付的消息是否未加内层；界面标注一次后清掉
    pub(super) fn take_legacy_notice(&mut self) -> bool {
        std::mem::take(&mut self.legacy_notice)
    }

    // 房间密钥交付（设计 §4.3）：op 1 走 repair 控制通道 + 房主双签名。普通群消息会被
    // 内层信封包住，没有房间密钥的成员永远解不开它；控制通道只用代次密钥封装。
    fn room_key_frame(
        state: &MlsGroupState,
        devices: &BTreeMap<String, Vec<u8>>,
        me: &str,
        extra: Option<(&str, &[u8])>,
        removed: Option<&str>,
    ) -> Result<Option<Vec<u8>>> {
        let Some(key) = state.pq_room_key_bytes() else {
            return Ok(None);
        };
        let generation = state.pq_room_key_gen();
        let mut targets: Vec<&[u8]> = devices
            .iter()
            .filter(|(id, _)| id.as_str() != me && Some(id.as_str()) != removed)
            .map(|(_, pk)| pk.as_slice())
            .collect();
        if let Some((id, pk)) = extra {
            if id != me && Some(id) != removed {
                targets.push(pk);
            }
        }
        targets.truncate(handoff::MAX_WRAPS);
        let mut wraps = Vec::new();
        for pk in targets {
            wraps.push(capsule(pk, &handoff::wrap_plain(generation, &key))?);
        }
        if wraps.is_empty() {
            return Ok(None);
        }
        Ok(Some(handoff::deliver(generation, &wraps)?))
    }

    fn room_key_cell(
        &self,
        state: &MlsGroupState,
        route: &[u8; 32],
        frame: &[u8],
    ) -> Result<Vec<u8>> {
        let signed = self.owner_signer.as_ref().ok_or("需要群主签名")?.sign(
            state,
            &self.owner,
            Purpose::Commit,
            frame,
        )?;
        let key = repair_key(&*state.board_epoch_key(route)?)?;
        cell(&key, &pack(&[ROOMKEY, &signed]))
    }

    fn queue_control(&mut self, slot: Option<Vec<u8>>) {
        if let Some(slot) = slot {
            if self.controls.len() < LIVE_SLOTS {
                self.controls.push_back(slot);
            }
        }
    }

    /// 按当前状态重发一次 op 1（房主专用；同一把密钥，安装侧幂等）
    pub(super) fn queue_room_key(&mut self) -> Result<()> {
        if !self.state.is_creator() {
            return Ok(());
        }
        let Some(frame) =
            Self::room_key_frame(&self.state, &self.devices, &self.device, None, None)?
        else {
            return Ok(());
        };
        let slot = self.room_key_cell(&self.state, &self.route, &frame)?;
        self.queue_control(Some(slot));
        Ok(())
    }

    fn install_room_key(&mut self, generation: u32, key: [u8; 32]) -> bool {
        if !self.state.has_pq_room_key() && generation == 0 {
            self.state.install_initial_pq_room_key(key);
            return true;
        }
        self.state.set_pq_room_key(key, generation)
    }

    // 交付帧只认自己的封装：逐个试开，取第一个打得开且代次不落后的。
    fn install_delivery(&mut self, frame: &[u8]) -> bool {
        let Ok(delivery) = handoff::parse_delivery(frame) else {
            return false;
        };
        if !handoff::is_newer(
            self.state.has_pq_room_key(),
            self.state.pq_room_key_gen(),
            delivery.generation,
        ) {
            return false;
        }
        for wrap in &delivery.wraps {
            let Ok(plain) = open_capsule(&self.device_secret, wrap) else {
                continue;
            };
            let Ok((generation, key)) = handoff::open_wrap(&plain) else {
                continue;
            };
            if generation != delivery.generation {
                continue;
            }
            return self.install_room_key(generation, key);
        }
        false
    }

    // 应用通道里的控制帧：只认 op 2（请求）。交付帧必须走房主签名的 repair 通道。
    fn control_frame(&mut self, bytes: &[u8]) -> Result<Option<BoardEvent>> {
        if handoff::opcode(bytes) == Some(handoff::OP_REQUEST) {
            self.queue_room_key()?;
        }
        Ok(None)
    }

    pub(super) fn receive(&mut self, slot: &[u8]) -> Result<Option<BoardEvent>> {
        if slot.len() != CELL {
            return Err("群数据长度无效".into());
        }
        if self.state.is_pending_join() {
            self.sync.observe_pending(slot);
            return Ok(None);
        }
        if !self.state.is_active_member() {
            return Ok(None);
        }
        if self.sync.capture_bootstrap(slot) {
            return Ok(None);
        }
        let key = self.state.board_epoch_key(&self.route)?;
        let (plaintext, wrapping_key) = match sealed_box::open(&key, slot) {
            Ok(plain) => (plain, None),
            Err(_) => {
                let wrapping_key = repair_key(&key)?;
                let Ok(plain) = sealed_box::open(&wrapping_key, slot) else {
                    return Ok(None);
                };
                (plain, Some(wrapping_key))
            }
        };
        let plain = Zeroizing::new(plaintext);
        let (length, rest) = plain.split_at_checked(4).ok_or("缺少密文长度")?;
        let n = u32::from_be_bytes(length.try_into()?) as usize;
        let parsed = fields(rest.get(..n).ok_or("密文长度不符")?)?;
        // COMMIT 与房间密钥交付帧只走 repair 控制通道，其余类型只走普通群消息通道。
        let control = parsed.first() == Some(&COMMIT) || parsed.first() == Some(&ROOMKEY);
        if control != wrapping_key.is_some() {
            return Err("群数据用途不符".into());
        }
        match parsed.as_slice() {
            &[sync::PRESENCE, public, body, ed, pq] => {
                self.accept_presence(&key, public, body, ed, pq, std::time::Instant::now())
            }
            &[APPLICATION, public, signature, data] => {
                let author = member_auth::device_id(public);
                self.state.leaf_index_for_peer(&author)?;
                let epoch = self.epoch().ok_or("群尚未就绪")?;
                member_auth::verify(
                    public,
                    signature,
                    &member_auth::application(&self.owner, epoch, &author, data),
                )?;
                // 内层帧：解开取明文；旧格式照读并标注「未加内层」（设计 §10 决策 1）。
                let (bytes, legacy) = match self.state.open_board_message(data, &author)? {
                    BoardPlain::Sealed(bytes) => (bytes, false),
                    BoardPlain::Legacy(bytes) => (bytes, true),
                };
                if handoff::is_control(&bytes) {
                    return self.control_frame(&bytes);
                }
                self.legacy_notice = legacy;
                if bytes.starts_with(super::attachment::TAG) {
                    let complete = self.receiving.push(&author, &bytes)?;
                    if let Some(file) = &complete {
                        self.sync.received(receipt_id(slot, &file.data));
                    }
                    return Ok(complete.map(|file| BoardEvent::File {
                        author: Some(author),
                        file,
                    }));
                }
                if bytes.len() > MAX_TEXT {
                    return Err("消息过长".into());
                }
                let message = std::str::from_utf8(&bytes)?;
                self.sync.received(receipt_id(slot, &bytes));
                let safe: String = message
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                Ok(Some(BoardEvent::Message {
                    author: Some(author),
                    text: safe,
                }))
            }
            &[COMMIT, signed] => {
                let parts = fields(owner_auth::verify(&self.owner, Purpose::Commit, signed)?)?;
                let &[commit, b"remove", capsules] = parts.as_slice() else {
                    return Err("成员变更缺少换钥信息".into());
                };
                let wraps = fields(capsules)?;
                let mut next = self.candidate()?;
                if !matches!(next.receive_payload(commit)?, RoomPayload::Commit) {
                    return Err("成员变更格式错误".into());
                }
                if !next.is_active_member() {
                    self.sync = Default::default();
                    self.state = next;
                    *self.route = [0; 32];
                    self.receiving = Default::default();
                    return Ok(Some(BoardEvent::Removed));
                }
                let secret = wraps
                    .iter()
                    .find_map(|w| open_capsule(&self.device_secret, w).ok())
                    .ok_or("缺少本机的换钥材料")?;
                let parts = fields(&secret)?;
                let (&route, room) = parts.split_first().ok_or("缺少本机的换钥材料")?;
                let route: [u8; 32] = route.try_into()?;
                self.remember_transition(slot, wrapping_key.ok_or("缺少变更密钥")?, &next);
                *self.route = route;
                self.state = next;
                self.receiving = Default::default();
                // 换钥随 COMMIT 一起到：代次更新才装（设计 §3.2 / §5 回滚防护）。
                if let &[generation, key] = room {
                    let generation = u32::from_le_bytes(generation.try_into()?);
                    self.install_room_key(generation, key.try_into()?);
                }
                Ok(Some(BoardEvent::Members(self.members())))
            }
            &[ROOMKEY, signed] => {
                // 必须房主双签名才处理；伪造或非房主的交付帧一律丢弃（设计 §4.3）。
                if let Ok(body) = owner_auth::verify(&self.owner, Purpose::Commit, signed) {
                    let _ = self.install_delivery(body);
                }
                Ok(None)
            }
            _ => Err("未知群消息类型".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_signatures_bind_both_keys_the_operation_and_the_body() {
        let owner = Group::new(None).unwrap();
        let other = Group::new(None).unwrap();
        let body = b"control";
        let envelope = owner.sign_control(Purpose::Welcome, body).unwrap();
        let verify = |v: &[u8]| owner_auth::verify(&owner.owner, Purpose::Welcome, v).is_ok();
        assert!(verify(&envelope));
        assert!(owner_auth::verify(&owner.owner, Purpose::Commit, &envelope).is_err());
        assert!(owner_auth::verify(&other.owner, Purpose::Welcome, &envelope).is_err());
        let parts = fields(&envelope).unwrap();
        assert!(!verify(&pack(&[parts[0], parts[3]])));
        for index in 0..5 {
            let mut changed = parts[index].to_vec();
            changed[0] ^= 1;
            let mut attempt = parts.clone();
            attempt[index] = &changed;
            assert!(
                !verify(&pack(&attempt)),
                "unexpectedly accepted field {index}"
            );
        }
    }

    #[test]
    fn rejected_welcome_and_commit_leave_members_at_the_previous_state() {
        let mut a = Group::new(None).unwrap();
        let mut b = Group::new(Some(a.owner)).unwrap();
        let request = b.request().to_vec();
        let mut welcome = Vec::new();
        a.approve(&request, &fingerprint(&request), |w| {
            welcome.extend_from_slice(w);
            Ok(())
        })
        .unwrap();
        let mut changed = welcome.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(b.join(&changed).is_err());
        assert!(b.epoch().is_none());
        b.join(&welcome).unwrap();

        let old_epoch = b.epoch();
        let key = repair_key(&b.state.board_epoch_key(&b.route).unwrap()).unwrap();
        let mut c = Group::new(Some(a.owner)).unwrap();
        let valid = add(&mut a, &mut c);
        let raw = sealed_box::open(&key, &valid).unwrap();
        let len = u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;
        let mut payload = raw[4..4 + len].to_vec();
        *payload.last_mut().unwrap() ^= 1;
        assert!(b.receive(&cell(&key, &payload).unwrap()).is_err());
        assert_eq!(b.epoch(), old_epoch);
        b.receive(&valid).unwrap();
        assert_eq!(b.epoch(), a.epoch());
    }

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

    #[test]
    fn member_proof_is_required_before_admission() {
        let mut owner = Group::new(None).unwrap();
        let mut member = Group::new(Some(owner.owner)).unwrap();
        let mut changed = member.request().to_vec();
        *changed.last_mut().unwrap() ^= 1;
        let epoch = owner.epoch();
        assert!(owner
            .approve(&changed, &fingerprint(&changed), |_| panic!())
            .is_err());
        assert_eq!(epoch, owner.epoch());
        add(&mut owner, &mut member);
        assert!(owner.members().contains(&member.device));
    }

    #[test]
    fn both_application_signers_must_match_before_advancing_the_ratchet() {
        let mut owner = Group::new(None).unwrap();
        let mut bob = Group::new(Some(owner.owner)).unwrap();
        let mut carol = Group::new(Some(owner.owner)).unwrap();
        add(&mut owner, &mut bob);
        let old = bob.state.encrypt_board_text(b"previous").unwrap();
        let commit = add(&mut owner, &mut carol);
        bob.receive(&commit).unwrap();
        assert!(owner.state.receive_board_text(&old, &bob.device).is_err());
        let epoch = owner.epoch().unwrap();
        let key = owner.state.board_epoch_key(&owner.route).unwrap();
        let data = bob.state.encrypt_board_text(b"ready").unwrap();
        let signed = |signer: &Group, pin: &[u8; 32], at: u64| {
            let sig = signer
                .member_signer
                .sign(&member_auth::application(pin, at, &signer.device, &data))
                .unwrap();
            cell(
                &key,
                &pack(&[APPLICATION, &signer.member_signer.public_key(), &sig, &data]),
            )
            .unwrap()
        };
        for rejected in [
            cell(&key, &pack(&[b"NYB1/text", &data])).unwrap(),
            signed(&carol, &bob.owner, epoch),
            signed(&bob, &[0; 32], epoch),
            signed(&bob, &bob.owner, epoch - 1),
        ] {
            assert!(owner.receive(&rejected).is_err());
        }
        let valid = signed(&bob, &bob.owner, epoch);
        assert!(matches!(owner.receive(&valid).unwrap(),
            Some(BoardEvent::Message { author: Some(id), text }) if id == bob.device && text == "ready"));
        assert!(owner.receive(&valid).is_err());
    }

    #[test]
    fn one_board_two_groups_add_remove_and_live_messages() {
        let mut a = Group::new(None).unwrap();
        let mut b = Group::new(Some(a.owner)).unwrap();
        let mut c = Group::new(Some(a.owner)).unwrap();
        let mut other = Group::new(None).unwrap();
        let req = b.request().to_vec();
        let initial_route = a.route.clone();
        assert!(a.approve(&req, &[1; 32], |_| panic!()).is_err());
        assert!(a
            .approve(&req, &fingerprint(&req), |_| Err("write failed".into()))
            .is_err());
        assert_eq!(a.members().len(), 1);
        assert!(a.route == initial_route);
        add(&mut a, &mut b);
        assert!(a.route != initial_route && a.route == b.route);
        let first = b.send("两人群").unwrap();
        assert!(a
            .receive(&first)
            .unwrap()
            .unwrap()
            .cli_text()
            .is_some_and(|s| s.ends_with("两人群")));
        assert!(other.receive(&first).unwrap().is_none());
        let commit = add(&mut a, &mut c);
        assert!(a.route != b.route && c.route == a.route);
        b.receive(&commit).unwrap();
        assert!(b.route == a.route);
        let data = c.send("三人群").unwrap();
        assert_eq!(first.len(), CELL);
        assert_eq!(commit.len(), CELL);
        assert!(a
            .receive(&data)
            .unwrap()
            .unwrap()
            .cli_text()
            .is_some_and(|s| s.ends_with("三人群")));
        assert!(b
            .receive(&data)
            .unwrap()
            .unwrap()
            .cli_text()
            .is_some_and(|s| s.ends_with("三人群")));
        assert!(b.receive(&data).is_err());
        let kick = a.kick(&c.device).unwrap();
        b.receive(&kick).unwrap();
        c.receive(&kick).unwrap();
        let after = a.send("已轮换").unwrap();
        assert!(b
            .receive(&after)
            .unwrap()
            .unwrap()
            .cli_text()
            .is_some_and(|s| s.ends_with("已轮换")));
        assert!(c.receive(&after).unwrap().is_none());
        assert!(c.send("closed").is_err());
    }

    #[test]
    fn new_joiner_repairs_a_missed_add_after_owner_exits() {
        let mut owner = Group::new(None).unwrap();
        let mut b = Group::new(Some(owner.owner)).unwrap();
        let mut c = Group::new(Some(owner.owner)).unwrap();
        add(&mut owner, &mut b);
        let request = c.request().to_vec();
        let mut welcome = Vec::new();
        let commit = owner
            .approve(&request, &fingerprint(&request), |v| {
                welcome.extend_from_slice(v);
                Ok(())
            })
            .unwrap();
        c.receive(&commit).unwrap();
        c.join(&welcome).unwrap();
        drop(owner);
        let retry = c.next_repair().unwrap().unwrap();
        assert_ne!(retry, commit);
        assert!(matches!(
            b.receive(&retry).unwrap(),
            Some(BoardEvent::Members(_))
        ));
        let msg = b.send("群主已离线").unwrap();
        b.track_sent(&msg, "群主已离线".as_bytes());
        assert!(matches!(
            c.receive(&msg).unwrap(),
            Some(BoardEvent::Message { .. })
        ));
        let now = std::time::Instant::now();
        c.receive(&b.presence(now).unwrap()).unwrap();
        let ack = c.presence(now).unwrap();
        assert!(
            matches!(b.receive(&ack).unwrap(), Some(BoardEvent::Delivered { author, digests })
            if author == c.device && digests == vec![receipt_id(&msg, "群主已离线".as_bytes())])
        );
        assert!(b.unconfirmed(now).iter().all(|id| id != &c.device));
        assert!(b.presence_needed());
        let echoed = b.presence(now).unwrap();
        c.receive(&echoed).unwrap();
        assert!(!c.presence_needed());
        assert!(!b.presence_needed());
        assert!(b.receive(&ack).unwrap().is_none());
        assert!(!b.presence_needed());
        assert!(c.next_repair().unwrap().is_none());
        let later = now + std::time::Duration::from_secs(31);
        assert!(b.unconfirmed(later).contains(&c.device));
        let reply = c.send("仍可发送").unwrap();
        assert!(matches!(
            b.receive(&reply).unwrap(),
            Some(BoardEvent::Message { .. })
        ));
    }

    #[test]
    fn remaining_member_repairs_removal_without_owner_or_removed_device() {
        let mut owner = Group::new(None).unwrap();
        let mut b = Group::new(Some(owner.owner)).unwrap();
        let mut c = Group::new(Some(owner.owner)).unwrap();
        let mut d = Group::new(Some(owner.owner)).unwrap();
        add(&mut owner, &mut b);
        let join_c = add(&mut owner, &mut c);
        b.receive(&join_c).unwrap();
        let join_d = add(&mut owner, &mut d);
        b.receive(&join_d).unwrap();
        c.receive(&join_d).unwrap();
        let now = std::time::Instant::now();
        c.receive(&b.presence(now).unwrap()).unwrap();
        let stale_ack = d.presence(now).unwrap();
        let kick = owner.kick(&d.device).unwrap();
        c.receive(&kick).unwrap();
        drop(owner);
        assert!(c.receive(&stale_ack).unwrap().is_none());
        for _ in 0..4 {
            let Some(repair) = c.next_repair().unwrap() else {
                break;
            };
            assert_ne!(repair, kick);
            b.receive(&repair).unwrap();
            if b.epoch() == c.epoch() {
                break;
            }
        }
        assert_eq!(b.epoch(), c.epoch());
        let app = b.send("换钥后").unwrap();
        assert!(matches!(
            c.receive(&app).unwrap(),
            Some(BoardEvent::Message { .. })
        ));
        assert!(d.receive(&app).unwrap().is_none());
    }
}

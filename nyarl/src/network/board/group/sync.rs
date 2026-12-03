//! Live peers report their own view and can repeat an authenticated transition.
//! Chat encryption and the send path never depend on these reports.
use super::{
    cell, fields, fingerprint, member_auth, pack, BoardEvent, Group, MlsGroupState, Result,
    LIVE_SLOTS,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

pub(super) const PRESENCE: &[u8] = b"room5/presence";
const HISTORY: usize = 16;
const RECEIPTS: usize = 128;
const ROTATE: Duration = Duration::from_secs(16);
const FRESH: Duration = Duration::from_secs(30);

struct Peer {
    sequence: u64,
    nonce: [u8; 32],
    confirmed: Option<Instant>,
}
struct Repair {
    sealed: Vec<u8>,
    wrapping_key: zeroize::Zeroizing<[u8; 32]>,
    awaiting: BTreeSet<String>,
}
struct Bootstrap {
    binding: [u8; 32],
    key: zeroize::Zeroizing<[u8; 32]>,
    awaiting: BTreeSet<String>,
    until: Instant,
}
struct Sent {
    digest: [u8; 32],
    awaiting: BTreeSet<String>,
}
#[derive(Default)]
pub(super) struct SyncState {
    presence_due: bool,
    sequence: u64,
    challenges: VecDeque<(Instant, [u8; 32])>,
    peers: BTreeMap<String, Peer>,
    repairs: VecDeque<Repair>,
    cursor: usize,
    received: VecDeque<[u8; 32]>,
    sent: VecDeque<Sent>,
    recent: VecDeque<Vec<u8>>,
    bootstrap: Option<Bootstrap>,
}
impl SyncState {
    pub(super) fn reset_epoch(&mut self) {
        self.presence_due = true;
        self.peers.clear();
        self.challenges.clear();
        self.sequence = 0;
        self.received.clear();
        self.sent.clear();
        self.bootstrap = None;
    }
    pub(super) fn expire_bootstrap(&mut self, now: Instant) {
        if self
            .bootstrap
            .as_ref()
            .is_some_and(|pending| now >= pending.until)
        {
            self.bootstrap = None;
        }
    }

    pub(super) fn received(&mut self, digest: [u8; 32]) {
        if self.received.len() == RECEIPTS {
            self.received.pop_front();
        }
        self.received.push_back(digest);
        self.presence_due = true;
    }
    fn forget_repaired(&mut self, author: &str) {
        if let Some(pending) = self.bootstrap.as_mut() {
            pending.awaiting.remove(author);
            if pending.awaiting.is_empty() {
                self.bootstrap = None;
            }
        }
        self.repairs.retain_mut(|repair| {
            repair.awaiting.remove(author);
            !repair.awaiting.is_empty()
        });
    }
    pub(super) fn observe_pending(&mut self, slot: &[u8]) {
        // A Welcome can arrive after the matching encrypted commit.
        if self.recent.len() == LIVE_SLOTS * 3 {
            self.recent.pop_front();
        }
        self.recent.push_back(slot.to_vec());
    }
    pub(super) fn capture_bootstrap(&mut self, slot: &[u8]) -> bool {
        let Some(pending) = &self.bootstrap else {
            return false;
        };
        if Instant::now() >= pending.until {
            self.bootstrap = None;
            return false;
        }
        let Ok(plain) = crate::crypto::sealed_box::open(&pending.key, slot) else {
            return false;
        };
        if fingerprint(&zeroize::Zeroizing::new(plain)) != pending.binding {
            return false;
        }
        if let Some(pending) = self.bootstrap.take() {
            self.repairs.push_back(Repair {
                sealed: slot.to_vec(),
                wrapping_key: pending.key,
                awaiting: pending.awaiting,
            });
        }
        true
    }
}

impl Group {
    pub(super) fn bootstrap_repair(
        &mut self,
        key: zeroize::Zeroizing<[u8; 32]>,
        binding: [u8; 32],
    ) {
        let recent = std::mem::take(&mut self.sync.recent);
        let awaiting: BTreeSet<_> = self
            .members()
            .into_iter()
            .skip(1)
            .filter(|id| id != &self.device)
            .collect();
        if !awaiting.is_empty() {
            self.sync.bootstrap = Some(Bootstrap {
                key,
                binding,
                awaiting,
                until: Instant::now() + FRESH,
            });
            for slot in recent.iter().rev() {
                if self.sync.capture_bootstrap(slot) {
                    break;
                }
            }
        }
    }
    pub(super) fn remember_transition(
        &mut self,
        sealed: &[u8],
        wrapping_key: zeroize::Zeroizing<[u8; 32]>,
        next: &MlsGroupState,
    ) {
        let remaining: BTreeSet<_> = next.member_peer_ids().into_iter().collect();
        // The founder signed this commit and already has it. New joiners receive a Welcome.
        let awaiting: BTreeSet<_> = self
            .members()
            .into_iter()
            .skip(1)
            .filter(|id| id != &self.device && remaining.contains(id))
            .collect();
        self.sync.reset_epoch();
        self.sync.repairs.retain_mut(|repair| {
            repair.awaiting.retain(|id| remaining.contains(id));
            !repair.awaiting.is_empty()
        });
        if !awaiting.is_empty() {
            if self.sync.repairs.len() == HISTORY {
                self.sync.repairs.pop_front();
            }
            self.sync.repairs.push_back(Repair {
                sealed: sealed.to_vec(),
                wrapping_key,
                awaiting,
            });
        }
    }

    pub(in crate::network::board) fn has_repairs(&self) -> bool {
        !self.sync.repairs.is_empty()
    }

    pub(in crate::network::board) fn presence_needed(&self) -> bool {
        self.sync.presence_due && self.epoch().is_some() && self.members().len() > 1
    }

    pub(in crate::network::board) fn next_repair(&mut self) -> Result<Option<Vec<u8>>> {
        let len = self.sync.repairs.len();
        if len == 0 {
            return Ok(None);
        }
        // Solicit a fresh status too: a peer may already have the change but its reply was lost.
        self.sync.presence_due = true;
        let index = self.sync.cursor % len;
        self.sync.cursor = (index + 1) % len;
        let repair = &self.sync.repairs[index];
        let plain = zeroize::Zeroizing::new(crate::crypto::sealed_box::open(
            &repair.wrapping_key,
            &repair.sealed,
        )?);
        Ok(Some(crate::crypto::sealed_box::seal(
            &repair.wrapping_key,
            &plain,
        )))
    }

    pub(in crate::network::board) fn unconfirmed(&self, now: Instant) -> Vec<String> {
        self.members()
            .into_iter()
            .filter(|id| {
                id != &self.device
                    && !self
                        .sync
                        .peers
                        .get(id)
                        .and_then(|p| p.confirmed)
                        .is_some_and(|issued| now.saturating_duration_since(issued) < FRESH)
            })
            .collect()
    }

    pub(in crate::network::board) fn track_sent(
        &mut self,
        wire: &[u8],
        content: &[u8],
    ) -> BoardEvent {
        let digest = super::receipt_id(wire, content);
        let awaiting: BTreeSet<_> = self
            .members()
            .into_iter()
            .filter(|id| id != &self.device)
            .collect();
        let total = awaiting.len();
        if self.sync.sent.len() == RECEIPTS {
            self.sync.sent.pop_front();
        }
        self.sync.presence_due |= total > 0;
        self.sync.sent.push_back(Sent { digest, awaiting });
        BoardEvent::Submitted { digest, total }
    }

    fn presence_input(&self, key: &[u8; 32], device: &str, body: &[u8]) -> Result<Vec<u8>> {
        let epoch = self.epoch().ok_or("尚未加入群聊")?.to_be_bytes();
        Ok(pack(&[
            PRESENCE,
            &self.owner,
            &epoch,
            &fingerprint(key),
            device.as_bytes(),
            body,
        ]))
    }

    pub(in crate::network::board) fn presence(&mut self, now: Instant) -> Result<Vec<u8>> {
        let key = self.state.board_epoch_key(&self.route)?;
        let challenges = &mut self.sync.challenges;
        challenges.retain(|(at, _)| now.saturating_duration_since(*at) < FRESH);
        if challenges
            .back()
            .is_none_or(|(at, _)| now.saturating_duration_since(*at) >= ROTATE)
        {
            challenges.push_back((now, rand::random()));
        }
        let nonce = challenges.back().ok_or("缺少本次确认")?.1;
        self.sync.sequence = self.sync.sequence.checked_add(1).ok_or("请重新入群")?;
        let mut echoes = Vec::new();
        for (id, peer) in &self.sync.peers {
            echoes.extend_from_slice(&hex::decode(id)?);
            echoes.extend_from_slice(&peer.nonce);
        }
        let mut receipts = Vec::with_capacity(self.sync.received.len() * 32);
        for digest in &self.sync.received {
            receipts.extend_from_slice(digest);
        }
        let body = pack(&[
            &self.sync.sequence.to_be_bytes(),
            &nonce,
            &echoes,
            &receipts,
        ]);
        let input = self.presence_input(&key, &self.device, &body)?;
        let packet = cell(
            &key,
            &pack(&[
                PRESENCE,
                &self.member_signer.public_key(),
                &body,
                &self.state.sign_board_query(&input)?,
                &self.member_signer.sign(&input)?,
            ]),
        )?;
        self.sync.presence_due = false;
        Ok(packet)
    }

    pub(super) fn accept_presence(
        &mut self,
        key: &[u8; 32],
        public: &[u8],
        body: &[u8],
        ed: &[u8],
        pq: &[u8],
        now: Instant,
    ) -> Result<Option<BoardEvent>> {
        let author = member_auth::device_id(public);
        let parts = fields(body)?;
        let &[seq, nonce, echoes, receipts] = parts.as_slice() else {
            return Err("成员确认格式无效".into());
        };
        let seq = u64::from_be_bytes(seq.try_into()?);
        let nonce: [u8; 32] = nonce.try_into()?;
        if echoes.len() > (LIVE_SLOTS - 1) * 64
            || echoes.len() % 64 != 0
            || receipts.len() > RECEIPTS * 32
            || receipts.len() % 32 != 0
        {
            return Err("成员确认超限".into());
        }
        if author == self.device
            || seq == 0
            || self
                .sync
                .peers
                .get(&author)
                .is_some_and(|p| p.sequence >= seq)
        {
            return Ok(None);
        }
        let input = self.presence_input(key, &author, body)?;
        self.state.verify_board_query(&author, &input, ed)?;
        member_auth::verify(public, pq, &input)?;
        let id = hex::decode(&self.device)?;
        let confirmed = self
            .sync
            .challenges
            .iter()
            .rev()
            .find(|(at, challenge)| {
                now.saturating_duration_since(*at) < FRESH
                    && echoes
                        .chunks_exact(64)
                        .any(|echo| echo[..32] == id && echo[32..] == challenge[..])
            })
            .map(|(at, _)| *at);
        let peer = self.sync.peers.entry(author.clone()).or_insert(Peer {
            sequence: 0,
            nonce,
            confirmed: None,
        });
        if peer.sequence == 0 || peer.nonce != nonce {
            self.sync.presence_due = true;
        }
        peer.nonce = nonce;
        peer.sequence = seq;
        peer.confirmed = peer.confirmed.max(confirmed);
        self.sync.forget_repaired(&author);
        let mut delivered = Vec::new();
        for digest in receipts.chunks_exact(32) {
            if let Some(s) = self
                .sync
                .sent
                .iter_mut()
                .find(|s| s.digest.as_slice() == digest)
            {
                if s.awaiting.remove(&author) {
                    delivered.push(s.digest);
                }
            }
        }
        Ok((!delivered.is_empty()).then_some(BoardEvent::Delivered {
            author,
            digests: delivered,
        }))
    }
}

use crate::crypto::kdf;
use crate::crypto::sealed_box;
use crate::error::PqcError;
use dryoc::dryocsecretbox::Nonce;
use zeroize::Zeroizing;

use std::collections::{HashSet, VecDeque};
use zeroize::Zeroize as _;

/// PQ 棘轮间隔（每 N 条消息做一次 ML-KEM 封装）
/// 较大值降低 CPU 开销，较小值获得更强后量子前向安全
/// Signal PQXDH 仅在握手时做一次 PQ，此处取折中
const PQ_INTERVAL: u32 = 10;

/// 对称棘轮：每次派生 `msg_key` 后自推进 `chain_key`
/// `HKDF(chain_key`, "nyarl-chain-sym-next-v3") → `new_chain_key`
/// 确保攻击者获得当前 `chain_key` 后无法推算之前的 `msg_key`
const SYM_RATCHET_INFO: &[u8] = b"nyarl-chain-sym-next-v3";

/// 随机重验证间隔范围（消息数）
const REHANDSHAKE_MIN: u32 = 50;
const REHANDSHAKE_MAX: u32 = 150;

/// `应用层重放保护：seen_ids` 滑动窗口最大容量
const MAX_SEEN_IDS: usize = 1000;

/// 每次重放保护清理时的裁剪数量（保留最近 500 个）
const TRIM_SEEN_IDS: usize = 500;

/// 头部承诺：把 AEAD 之外的 flags、新 DH 公钥、PQ 密文绑定进消息密钥派生。
///
/// 这些字段不能放进密文内部（接收方要先解密才知道链密钥是否推进），因此必须
/// 参与 KDF：否则链路上的主动攻击者只改尾部字段，就能让接收方混入攻击者已知
/// 的 DH/PQ 共享密钥，永久破坏会话同步。
fn header_commitment(flags: u8, new_dh_pk: Option<&[u8; 32]>, pq_ct: Option<&[u8]>) -> [u8; 32] {
    use blake2::Digest as _;
    let mut hasher = blake2::Blake2b512::new();
    hasher.update(b"nyarl-ratchet-header-v1");
    hasher.update([flags]);
    match new_dh_pk {
        Some(pk) => {
            hasher.update([1u8]);
            hasher.update(pk);
        }
        None => hasher.update([0u8]),
    }
    match pq_ct {
        Some(ct) => {
            hasher.update([1u8]);
            hasher.update((u16::try_from(ct.len()).unwrap_or(u16::MAX)).to_le_bytes());
            hasher.update(ct);
        }
        None => hasher.update([0u8]),
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.get(..32).unwrap_or(&[0u8; 32]));
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RatchetRole {
    Initiator,
    Responder,
}

#[derive(Clone)]
pub struct RatchetState {
    pub root_key: Zeroizing<[u8; 32]>,
    pub chain_key_send: Zeroizing<[u8; 32]>,
    pub chain_key_recv: Zeroizing<[u8; 32]>,
    pub dh_sk: Zeroizing<[u8; 32]>,
    pub dh_pk: [u8; 32],
    pub peer_dh_pk: [u8; 32],
    /// 是否已知道对端 DH 公钥（替代全零哨兵检查，防止伪造攻击）
    peer_dh_known: bool,
    pub send_counter: u32,
    pub recv_counter: u32,
    pub prev_send_counter: u32,
    pq_ss: Zeroizing<[u8; 32]>,
    pq_dk_seed: Zeroizing<[u8; 64]>,
    peer_pq_pk: Vec<u8>,
    pq_send_counter: u32,
    pq_recv_counter: u32,
    /// 应用层重放保护（P2-2）：发送方单调递增消息 ID
    send_msg_id: u64,
    /// 应用层重放保护（P2-2）：接收方滑动窗口，存已见消息 ID
    seen_msg_ids: VecDeque<u64>,
    seen_set: HashSet<u64>,
    /// 随机重验证：下次触发 PQ 棘轮的计数器阈值
    rehandshake_at: u32,
}

pub struct RatchetOutput {
    pub ciphertext: Vec<u8>,
    pub new_dh_pk: Option<[u8; 32]>,
    pub pq_ct: Option<Vec<u8>>,
}

impl RatchetState {
    /// Compatibility constructor for callers that only create a one-sided state.
    /// Production handshakes must use `new_with_role` so TX/RX chains are paired.
    pub fn new(
        root_key: Zeroizing<[u8; 32]>,
        chain_key: Zeroizing<[u8; 32]>,
        our_dh_sk: Zeroizing<[u8; 32]>,
        our_dh_pk: [u8; 32],
        peer_dh_pk: [u8; 32],
    ) -> Result<Self, PqcError> {
        Self::new_with_role(
            root_key,
            chain_key,
            our_dh_sk,
            our_dh_pk,
            peer_dh_pk,
            RatchetRole::Initiator,
        )
    }

    pub fn new_with_role(
        root_key: Zeroizing<[u8; 32]>,
        chain_key: Zeroizing<[u8; 32]>,
        our_dh_sk: Zeroizing<[u8; 32]>,
        our_dh_pk: [u8; 32],
        peer_dh_pk: [u8; 32],
        role: RatchetRole,
    ) -> Result<Self, PqcError> {
        let mut initiator_to_responder = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(
            &*chain_key,
            b"nyarl-chain-initiator-to-responder-v3",
            &mut *initiator_to_responder,
        )?;
        let mut responder_to_initiator = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(
            &*chain_key,
            b"nyarl-chain-responder-to-initiator-v3",
            &mut *responder_to_initiator,
        )?;
        let (chain_key_send, chain_key_recv) = match role {
            RatchetRole::Initiator => (initiator_to_responder, responder_to_initiator),
            RatchetRole::Responder => (responder_to_initiator, initiator_to_responder),
        };
        let peer_dh_known = peer_dh_pk.iter().any(|&b| b != 0);
        Ok(Self {
            root_key,
            chain_key_send,
            chain_key_recv,
            dh_sk: our_dh_sk,
            dh_pk: our_dh_pk,
            peer_dh_pk,
            peer_dh_known,
            send_counter: 0,
            recv_counter: 0,
            prev_send_counter: 0,
            pq_ss: Zeroizing::new([0u8; 32]),
            pq_dk_seed: Zeroizing::new([0u8; 64]),
            peer_pq_pk: Vec::new(),
            pq_send_counter: 0,
            pq_recv_counter: 0,
            // P2-2: 重放保护 —— send_msg_id 从随机值开始，防重放攻击者预判
            send_msg_id: rand::random::<u64>(),
            seen_msg_ids: VecDeque::with_capacity(MAX_SEEN_IDS),
            seen_set: HashSet::with_capacity(MAX_SEEN_IDS),
            rehandshake_at: rand::random_range(REHANDSHAKE_MIN..REHANDSHAKE_MAX),
        })
    }

    /// Install the per-session ML-KEM material authenticated by the handshake.
    pub fn initialize_pq(
        &mut self,
        our_dk_seed: &[u8],
        peer_public_key: &[u8],
    ) -> Result<(), PqcError> {
        if our_dk_seed.len() != self.pq_dk_seed.len() {
            return Err(PqcError::Crypto(
                "invalid ML-KEM decapsulation seed length".into(),
            ));
        }
        if peer_public_key.is_empty() {
            return Err(PqcError::Crypto("empty peer ML-KEM public key".into()));
        }
        self.pq_dk_seed.copy_from_slice(our_dk_seed);
        self.peer_pq_pk = peer_public_key.to_vec();
        Ok(())
    }

    pub fn is_pq_initialized(&self) -> bool {
        self.pq_dk_seed.iter().any(|&byte| byte != 0) && !self.peer_pq_pk.is_empty()
    }

    /// 记录已接收的消息 ID，查重 + 滑动窗口
    fn record_seen(&mut self, id: u64) -> Result<(), PqcError> {
        if !self.seen_set.insert(id) {
            return Err(PqcError::Crypto(
                "replay attack: message ID already seen".into(),
            ));
        }
        self.seen_msg_ids.push_back(id);
        if self.seen_msg_ids.len() > MAX_SEEN_IDS {
            // 丢弃最老的 TRIM_SEEN_IDS 个（滑动窗口）
            while self.seen_msg_ids.len() > TRIM_SEEN_IDS {
                if let Some(old) = self.seen_msg_ids.pop_front() {
                    self.seen_set.remove(&old);
                }
            }
        }
        Ok(())
    }

    /// # Errors
    /// 加密或密钥派生失败时返回 `PqcError`
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetOutput, PqcError> {
        // P2-2: 在 plaintext 头部嵌入 8 字节 message_id（小端序）
        let id = self.send_msg_id;
        self.send_msg_id = self.send_msg_id.wrapping_add(1);
        let cap = 8_usize
            .checked_add(plaintext.len())
            .ok_or_else(|| PqcError::Crypto("plaintext too large".into()))?;
        let mut msg_plain = Vec::with_capacity(cap);
        msg_plain.extend_from_slice(&id.to_le_bytes());
        msg_plain.extend_from_slice(plaintext);

        // 头部字段（flags/新 DH 公钥/PQ 密文）只能放在 AEAD 之外，先把它们算出来，
        // 绑定进消息密钥派生，再加密。接收方用自己解析到的相同字段重算。
        let send_counter_after = self.send_counter.wrapping_add(1);
        let pq_counter_after = self.pq_send_counter.wrapping_add(1);
        let rehandshake_due =
            send_counter_after >= self.rehandshake_at && !self.peer_pq_pk.is_empty();
        let pq_due = rehandshake_due
            || (pq_counter_after >= PQ_INTERVAL && !self.peer_pq_pk.is_empty());
        let (pq_ct, pq_ss) = if pq_due {
            let (ct, ss) = crate::crypto::pq_kem::pq_encapsulate(&self.peer_pq_pk)?;
            (Some(ct), Some(ss))
        } else {
            (None, None)
        };
        let new_dh = if self.peer_dh_known {
            let (new_sk, new_pk) = crate::crypto::random_x25519_keypair();
            Some((new_sk, new_pk))
        } else {
            None
        };
        let flags: u8 = u8::from(pq_ct.is_some()) | (if new_dh.is_some() { 0x02 } else { 0x00 });
        let commitment = header_commitment(
            flags,
            new_dh.as_ref().map(|(_, pk)| pk),
            pq_ct.as_deref(),
        );

        // 从 send_chain 派生 msg_key + nonce（带对称棘轮自推进）
        let (msg_key, nonce) = self.derive_message_key_send(&commitment)?;
        let ciphertext = sealed_box::seal_with_nonce(&msg_key, &nonce, &msg_plain);

        self.send_counter = send_counter_after;
        self.pq_send_counter = pq_counter_after;

        // 随机重验证：达到阈值时强制触发 PQ 棘轮，刷新 root_key
        if rehandshake_due {
            self.rehandshake_at = send_counter_after
                .saturating_add(rand::random_range(REHANDSHAKE_MIN..REHANDSHAKE_MAX));
        }

        let new_dh_pk = new_dh.as_ref().map(|(_, pk)| *pk);
        if let Some((new_sk, new_pk)) = new_dh {
            self.dh_ratchet(*new_sk, new_pk)?;
        }
        if let Some(ss) = pq_ss {
            self.pq_ratchet(ss.as_slice())?;
            self.pq_send_counter = 0;
        }

        Ok(RatchetOutput {
            ciphertext,
            new_dh_pk,
            pq_ct,
        })
    }

    /// # Errors
    /// 解密或密钥派生失败时返回 `PqcError`
    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, PqcError> {
        // Run every receive-side mutation on a candidate state. An invalid AEAD,
        // replay, malformed PQ payload, or failed DH/PQ update must not consume a
        // receive-chain key and desynchronize the next valid message.
        let mut candidate = self.clone();
        let plaintext = candidate.decrypt_inner(data)?;
        *self = candidate;
        Ok(plaintext)
    }

    fn decrypt_inner(&mut self, data: &[u8]) -> Result<Vec<u8>, PqcError> {
        if data.is_empty() {
            return Err(PqcError::Crypto("too short".into()));
        }
        let flags = *data.first().ok_or(PqcError::Crypto("too short".into()))?;
        if flags & !0x03 != 0 {
            return Err(PqcError::Crypto("unknown ratchet flags".into()));
        }
        let has_pq = (flags & 0x01) != 0;
        let has_new_dh = (flags & 0x02) != 0;
        let mut tail = data.len();

        let pq_ct = if has_pq {
            if data.len() < 1 + 2 {
                return Err(PqcError::Crypto("pq flag no data".into()));
            }
            tail = tail
                .checked_sub(2)
                .ok_or(PqcError::Crypto("pq flag no data".into()))?;
            let pq_len_raw = u16::from_le_bytes(
                data.get(
                    tail..tail
                        .checked_add(2)
                        .ok_or(PqcError::Crypto("overflow".into()))?,
                )
                .ok_or(PqcError::Crypto("truncated".into()))?
                .try_into()
                .map_err(|_e| PqcError::Crypto("pq len parse".into()))?,
            );
            let pq_len = usize::from(pq_len_raw);
            let total_prefix = 1_usize
                .checked_add(2)
                .and_then(|x| x.checked_add(pq_len))
                .ok_or(PqcError::Crypto("overflow".into()))?;
            if data.len() < total_prefix {
                return Err(PqcError::Crypto("pq ct truncated".into()));
            }
            let start = tail
                .checked_sub(pq_len)
                .ok_or(PqcError::Crypto("pq ct truncated".into()))?;
            let ct = data
                .get(start..tail)
                .ok_or(PqcError::Crypto("truncated".into()))?
                .to_vec();
            tail = start;
            Some(ct)
        } else {
            None
        };

        // FIX P0-6: 根据 flag 位判断是否有新 DH pk，而不是总是从尾部取 32 字节
        if has_new_dh {
            if data.len() < 1 + 32 {
                return Err(PqcError::Crypto("no dh pk".into()));
            }
            let pk_start = tail
                .checked_sub(32)
                .ok_or(PqcError::Crypto("no dh pk".into()))?;
            // 先读取 pk 但不立即棘轮——需要先用旧链密钥解密
            // Double Ratchet 协议：携带新 DH pk 的消息是用旧链密钥加密的
            let peer_pk_bytes: [u8; 32] = data
                .get(pk_start..tail)
                .ok_or(PqcError::Crypto("peer dh pk parse".into()))?
                .try_into()
                .map_err(|_e| PqcError::Crypto("peer dh pk parse".into()))?;
            let ciphertext = data
                .get(1..pk_start)
                .ok_or(PqcError::Crypto("ciphertext truncated".into()))?;

            // 用旧 chain_key_recv 派生 msg_key + nonce（带对称棘轮自推进），
            // 头部承诺必须与发送端一致
            let commitment = header_commitment(flags, Some(&peer_pk_bytes), pq_ct.as_deref());
            let (msg_key, nonce) = self.derive_message_key_recv(&commitment)?;

            // 用旧 chain_key_recv 解密
            let nonce_bytes: &[u8] = nonce.as_ref();
            let nonce_arr: [u8; 24] = nonce_bytes
                .try_into()
                .map_err(|_e| PqcError::Crypto("nonce 解析失败".into()))?;
            let ct_body = ciphertext
                .get(24..)
                .ok_or(PqcError::Crypto("ciphertext too short".into()))?;
            let mut plaintext = sealed_box::open_with_nonce(&msg_key, &nonce_arr, ct_body)?;
            self.recv_counter = self.recv_counter.wrapping_add(1);
            self.pq_recv_counter = self.pq_recv_counter.wrapping_add(1);

            // P2-2: 提取 message_id 并查重
            let msg_id = {
                let id_bytes: [u8; 8] = plaintext
                    .get(..8)
                    .ok_or(PqcError::Crypto("msg_id parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Crypto("msg_id parse".into()))?;
                u64::from_le_bytes(id_bytes)
            };
            self.record_seen(msg_id)?;
            plaintext.drain(..8);

            // 解密成功后再执行 DH 棘轮
            if peer_pk_bytes != self.peer_dh_pk {
                let dh_output = x25519_dalek::x25519(*self.dh_sk, peer_pk_bytes);
                self.dh_mix(dh_output, false)?;
                self.peer_dh_pk = peer_pk_bytes;
                self.recv_counter = 0;
                self.pq_recv_counter = 0;
                let (new_sk, new_pk) = crate::crypto::random_x25519_keypair();
                self.dh_sk = new_sk;
                self.dh_pk = new_pk;
            }

            if let Some(ct) = pq_ct {
                let ss = crate::crypto::pq_kem::pq_decapsulate(&*self.pq_dk_seed, &ct)?;
                self.pq_ratchet(ss.as_slice())?;
                self.pq_recv_counter = 0;
            }

            Ok(plaintext)
        } else {
            // 无新 DH pk：直接解密，对称棘轮在 derive_message_key_recv 中已自推进
            let commitment = header_commitment(flags, None, pq_ct.as_deref());
            let (msg_key, nonce) = self.derive_message_key_recv(&commitment)?;
            let ciphertext = data
                .get(1..tail)
                .ok_or(PqcError::Crypto("ciphertext truncated".into()))?;

            let nonce_bytes: &[u8] = nonce.as_ref();
            let nonce_arr: [u8; 24] = nonce_bytes
                .try_into()
                .map_err(|_e| PqcError::Crypto("nonce 解析失败".into()))?;
            let ct_body = ciphertext
                .get(24..)
                .ok_or(PqcError::Crypto("ciphertext too short".into()))?;
            let mut plaintext = sealed_box::open_with_nonce(&msg_key, &nonce_arr, ct_body)?;
            self.recv_counter = self.recv_counter.wrapping_add(1);
            self.pq_recv_counter = self.pq_recv_counter.wrapping_add(1);

            // P2-2: 提取 message_id 并查重
            let msg_id = {
                let id_bytes: [u8; 8] = plaintext
                    .get(..8)
                    .ok_or(PqcError::Crypto("msg_id parse".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Crypto("msg_id parse".into()))?;
                u64::from_le_bytes(id_bytes)
            };
            self.record_seen(msg_id)?;
            plaintext.drain(..8);

            if let Some(ct) = pq_ct {
                let ss = crate::crypto::pq_kem::pq_decapsulate(&*self.pq_dk_seed, &ct)?;
                self.pq_ratchet(ss.as_slice())?;
                self.pq_recv_counter = 0;
            }

            Ok(plaintext)
        }
    }

    pub fn serialize_output(out: &RatchetOutput) -> Vec<u8> {
        // FIX P0-6: 用 flag 位 0x02 标记是否有新 DH pk，不再用 [0u8; 32] 作为哨兵
        let flags: u8 =
            (u8::from(out.pq_ct.is_some())) | (if out.new_dh_pk.is_some() { 0x02 } else { 0x00 });
        let mut data = vec![flags];
        data.extend_from_slice(&out.ciphertext);
        if let Some(ref pk) = out.new_dh_pk {
            data.extend_from_slice(pk);
        }
        if let Some(ref pq) = out.pq_ct {
            data.extend_from_slice(pq);
            data.extend_from_slice(&(u16::try_from(pq.len()).unwrap_or(u16::MAX)).to_le_bytes());
        }
        data
    }

    /// 对称棘轮自推进：从 `send_chain` 派生 `msg_key` + nonce 后推进 `chain_key`
    fn derive_message_key_send(
        &mut self,
        commitment: &[u8; 32],
    ) -> Result<(Zeroizing<[u8; 32]>, Nonce), PqcError> {
        let (msg_key, nonce) =
            Self::derive_msg_key_impl(&self.chain_key_send, self.send_counter, commitment)?;
        // 对称棘轮自推进：HKDF(chain_key) → new_chain_key
        self.chain_key_send = Self::sym_ratchet(&self.chain_key_send)?;
        Ok((msg_key, nonce))
    }

    /// 对称棘轮自推进：从 `recv_chain` 派生 `msg_key` + nonce 后推进 `chain_key`
    fn derive_message_key_recv(
        &mut self,
        commitment: &[u8; 32],
    ) -> Result<(Zeroizing<[u8; 32]>, Nonce), PqcError> {
        let (msg_key, nonce) =
            Self::derive_msg_key_impl(&self.chain_key_recv, self.recv_counter, commitment)?;
        // 对称棘轮自推进：HKDF(chain_key) → new_chain_key
        self.chain_key_recv = Self::sym_ratchet(&self.chain_key_recv)?;
        Ok((msg_key, nonce))
    }

    /// 基础 `msg_key` + nonce 派生（纯函数，无副作用）
    /// salt = counter || 头部承诺，把 AEAD 之外的 flags/DH 公钥/PQ 密文绑进密钥
    fn derive_msg_key_impl(
        chain_key: &[u8; 32],
        counter: u32,
        commitment: &[u8; 32],
    ) -> Result<(Zeroizing<[u8; 32]>, Nonce), PqcError> {
        let mut salt = [0u8; 36];
        salt[..4].copy_from_slice(&counter.to_le_bytes());
        salt[4..].copy_from_slice(commitment);
        let mut msg_key = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_salted_into(chain_key, &salt, b"nyarl-msg-key-v3", &mut *msg_key)?;
        // FIX P0-3: 构造完整 24 字节 Nonce: [counter:4][HKDF 派生 20 字节]
        // 确保 Nonce 唯一性，防止 XChaCha20-Poly1305 复用
        let mut nonce_deriver = [0u8; 20];
        kdf::hkdf_expand_salted_into(chain_key, &salt, b"nyarl-nonce-v3", &mut nonce_deriver)?;
        let mut nonce_bytes = [0u8; 24];
        nonce_bytes[..4].copy_from_slice(&counter.to_le_bytes());
        nonce_bytes[4..].copy_from_slice(&nonce_deriver);
        Ok((msg_key, Nonce::from(nonce_bytes)))
    }

    /// `对称棘轮：HKDF(chain_key`, `SYM_RATCHET_INFO`) → `new_chain_key`
    fn sym_ratchet(chain_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, PqcError> {
        let mut new_key = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(chain_key, SYM_RATCHET_INFO, &mut *new_key)?;
        Ok(new_key)
    }

    fn dh_ratchet(&mut self, new_sk: [u8; 32], new_pk: [u8; 32]) -> Result<(), PqcError> {
        let dh_output = x25519_dalek::x25519(new_sk, self.peer_dh_pk);
        self.dh_mix(dh_output, true)?;
        self.dh_sk = Zeroizing::new(new_sk);
        self.dh_pk = new_pk;
        self.prev_send_counter = self.send_counter;
        self.send_counter = 0;
        Ok(())
    }

    fn pq_ratchet(&mut self, ss: &[u8]) -> Result<(), PqcError> {
        let mut combined = Vec::with_capacity(96);
        combined.extend_from_slice(&*self.root_key);
        combined.extend_from_slice(&*self.pq_ss);
        combined.extend_from_slice(ss);
        let mut new_root = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(&combined, b"nyarl-pq-ratchet-v3", &mut *new_root)?;
        let mut new_pq_ss = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(&combined, b"nyarl-pq-ss-v3", &mut *new_pq_ss)?;
        self.root_key = new_root;
        self.pq_ss = new_pq_ss;
        Ok(())
    }

    /// DH `混合密钥更新：HKDF(root_key` || `dh_output` || `pq_ss`) → `new_root` + `new_chain`
    ///
    /// `assign_send` = true 时赋值给 `chain_key_send，false` 时赋值给 `chain_key_recv`
    fn dh_mix(&mut self, dh_output: [u8; 32], assign_send: bool) -> Result<(), PqcError> {
        let mut combined = Vec::with_capacity(96);
        combined.extend_from_slice(&*self.root_key);
        combined.extend_from_slice(&dh_output);
        combined.extend_from_slice(&*self.pq_ss);
        let mut new_root = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(&combined, b"nyarl-ratchet-root-v3", &mut *new_root)?;
        let mut new_chain = Zeroizing::new([0u8; 32]);
        kdf::hkdf_expand_into(&combined, b"nyarl-ratchet-chain-v3", &mut *new_chain)?;
        self.root_key = new_root;
        if assign_send {
            self.chain_key_send = new_chain;
        } else {
            self.chain_key_recv = new_chain;
        }
        Ok(())
    }

    /// 安全序列化：用包装密钥加密整个棘轮状态（含私钥）后再导出
    ///
    /// # Errors
    /// 加密或序列化失败时返回 `PqcError`
    pub fn serialize_encrypted(&self, wrap_key: &[u8; 32]) -> Result<Vec<u8>, PqcError> {
        let mut data = Vec::new();
        data.extend_from_slice(&*self.root_key);
        data.extend_from_slice(&*self.chain_key_send);
        data.extend_from_slice(&*self.chain_key_recv);
        data.extend_from_slice(&*self.dh_sk);
        data.extend_from_slice(&self.dh_pk);
        data.extend_from_slice(&self.peer_dh_pk);
        data.extend_from_slice(&self.send_counter.to_le_bytes());
        data.extend_from_slice(&self.recv_counter.to_le_bytes());
        data.extend_from_slice(&self.prev_send_counter.to_le_bytes());
        data.extend_from_slice(&*self.pq_ss);
        data.extend_from_slice(&*self.pq_dk_seed);
        data.extend_from_slice(
            &(u16::try_from(self.peer_pq_pk.len()).unwrap_or(u16::MAX)).to_le_bytes(),
        );
        data.extend_from_slice(&self.peer_pq_pk);
        data.extend_from_slice(&self.pq_send_counter.to_le_bytes());
        data.extend_from_slice(&self.pq_recv_counter.to_le_bytes());
        // P2-2: 序列化重放保护字段
        data.extend_from_slice(&self.send_msg_id.to_le_bytes());
        data.extend_from_slice(
            &(u32::try_from(self.seen_msg_ids.len()).unwrap_or(u32::MAX)).to_le_bytes(),
        );
        for id in &self.seen_msg_ids {
            data.extend_from_slice(&id.to_le_bytes());
        }
        data.extend_from_slice(&self.rehandshake_at.to_le_bytes());

        // 加密完成后立即清零明文缓冲区，防止私钥材料残留在内存中
        let out = sealed_box::seal(wrap_key, &data);
        data.zeroize();
        Ok(out)
    }

    /// 安全反序列化：用包装密钥解密后还原棘轮状态
    ///
    /// # Errors
    /// 解密失败或数据损坏时返回 `PqcError`
    pub fn deserialize_encrypted(wrap_key: &[u8; 32], encrypted: &[u8]) -> Result<Self, PqcError> {
        fn read32(data: &[u8], p: &mut usize) -> Result<[u8; 32], PqcError> {
            let end = p
                .checked_add(32)
                .ok_or(PqcError::Format("棘轮状态解析: 溢出".into()))?;
            if end > data.len() {
                return Err(PqcError::Format("棘轮状态解析: 数据不足".into()));
            }
            let v: [u8; 32] = data
                .get(*p..end)
                .ok_or(PqcError::Format("棘轮状态解析: 切片越界".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("棘轮状态解析: 数组转换失败".into()))?;
            *p = end;
            Ok(v)
        }
        fn read_u32(data: &[u8], p: &mut usize) -> Result<u32, PqcError> {
            let end = p
                .checked_add(4)
                .ok_or(PqcError::Format("棘轮状态解析: 溢出".into()))?;
            if end > data.len() {
                return Err(PqcError::Format("棘轮状态解析: u32 数据不足".into()));
            }
            let v = u32::from_le_bytes(
                data.get(*p..end)
                    .ok_or(PqcError::Format("棘轮状态解析: 切片越界".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("棘轮状态解析: u32 失败".into()))?,
            );
            *p = end;
            Ok(v)
        }
        fn read_u16(data: &[u8], p: &mut usize) -> Result<u16, PqcError> {
            let end = p
                .checked_add(2)
                .ok_or(PqcError::Format("棘轮状态解析: 溢出".into()))?;
            if end > data.len() {
                return Err(PqcError::Format("棘轮状态解析: 数据不足".into()));
            }
            let v = u16::from_le_bytes(
                data.get(*p..end)
                    .ok_or(PqcError::Format("棘轮状态解析: 切片越界".into()))?
                    .try_into()
                    .map_err(|_e| PqcError::Format("棘轮状态解析: u16 失败".into()))?,
            );
            *p = end;
            Ok(v)
        }

        let data = sealed_box::open(wrap_key, encrypted)?;

        if data.len() < 32 * 7 + 64 + 4 * 5 + 2 + 8 + 4 + 4 {
            return Err(PqcError::Format("棘轮状态损坏".into()));
        }
        let mut pos = 0;
        let root_key = Zeroizing::new(read32(&data, &mut pos)?);
        let chain_key_send = Zeroizing::new(read32(&data, &mut pos)?);
        let chain_key_recv = Zeroizing::new(read32(&data, &mut pos)?);
        let dh_sk = Zeroizing::new(read32(&data, &mut pos)?);
        let dh_pk = read32(&data, &mut pos)?;
        let peer_dh_pk = read32(&data, &mut pos)?;

        let send_counter = read_u32(&data, &mut pos)?;
        let recv_counter = read_u32(&data, &mut pos)?;
        let prev_send_counter = read_u32(&data, &mut pos)?;
        if send_counter > 1_000_000 || recv_counter > 1_000_000 || prev_send_counter > 1_000_000 {
            return Err(PqcError::Format(
                "棘轮计数器异常（超过 1,000,000 上限，疑似状态损坏或攻击）".into(),
            ));
        }
        let pq_ss = Zeroizing::new(read32(&data, &mut pos)?);
        let mut pq_dk_seed = Zeroizing::new([0u8; 64]);
        let seed_end = pos
            .checked_add(64)
            .ok_or(PqcError::Format("棘轮状态解析: 溢出".into()))?;
        if seed_end > data.len() {
            return Err(PqcError::Format("棘轮状态解析: pq_dk_seed 不足".into()));
        }
        pq_dk_seed.copy_from_slice(
            data.get(pos..seed_end)
                .ok_or(PqcError::Format("棘轮状态解析: pq_dk_seed 切片越界".into()))?,
        );
        pos = seed_end;

        let ppk_len = usize::from(read_u16(&data, &mut pos)?);
        let ppk_end = pos
            .checked_add(ppk_len)
            .ok_or(PqcError::Format("棘轮状态解析: ppk 溢出".into()))?;
        let ppk_check = ppk_end
            .checked_add(8)
            .ok_or(PqcError::Format("棘轮状态解析: ppk_check 溢出".into()))?;
        if data.len() < ppk_check {
            return Err(PqcError::Format("PQ 状态损坏".into()));
        }
        let peer_pq_pk = data
            .get(pos..ppk_end)
            .ok_or(PqcError::Format("棘轮状态解析: ppk 切片越界".into()))?
            .to_vec();
        pos = ppk_end;
        let pq_send_counter = read_u32(&data, &mut pos)?;
        let pq_recv_counter = read_u32(&data, &mut pos)?;
        let peer_dh_known = peer_dh_pk.iter().any(|&b| b != 0);

        // P2-2: 反序列化重放保护字段（严格解析，拒绝不完整数据）
        let sid_end = pos
            .checked_add(8)
            .ok_or(PqcError::Format("棘轮状态解析: 溢出".into()))?;
        if sid_end > data.len() {
            return Err(PqcError::Format("棘轮状态解析: send_msg_id 不足".into()));
        }
        let send_msg_id = u64::from_le_bytes(
            data.get(pos..sid_end)
                .ok_or(PqcError::Format(
                    "棘轮状态解析: send_msg_id 切片越界".into(),
                ))?
                .try_into()
                .map_err(|_e| PqcError::Format("棘轮状态解析: send_msg_id 转换失败".into()))?,
        );
        pos = sid_end;

        let slen_end = pos
            .checked_add(4)
            .ok_or(PqcError::Format("棘轮状态解析: 溢出".into()))?;
        if slen_end > data.len() {
            return Err(PqcError::Format(
                "棘轮状态解析: seen_msg_ids 长度不足".into(),
            ));
        }
        let seen_len = usize::try_from(u32::from_le_bytes(
            data.get(pos..slen_end)
                .ok_or(PqcError::Format("棘轮状态解析: seen_len 切片越界".into()))?
                .try_into()
                .map_err(|_e| PqcError::Format("棘轮状态解析: seen_len 转换失败".into()))?,
        ))
        .unwrap_or(0);
        pos = slen_end;
        let mut seen_msg_ids = VecDeque::with_capacity(seen_len.min(MAX_SEEN_IDS));
        let mut seen_set = HashSet::with_capacity(seen_len.min(MAX_SEEN_IDS));
        for _ in 0..seen_len.min(MAX_SEEN_IDS) {
            let se_end = pos
                .checked_add(8)
                .ok_or(PqcError::Format("棘轮状态解析: 溢出".into()))?;
            if se_end > data.len() {
                return Err(PqcError::Format(
                    "棘轮状态解析: seen_msg_ids 元素数据不足".into(),
                ));
            }
            let id = u64::from_le_bytes(
                data.get(pos..se_end)
                    .ok_or(PqcError::Format(
                        "棘轮状态解析: seen_msg_id 元素切片越界".into(),
                    ))?
                    .try_into()
                    .map_err(|_e| {
                        PqcError::Format("棘轮状态解析: seen_msg_id 元素转换失败".into())
                    })?,
            );
            pos = se_end;
            seen_set.insert(id);
            seen_msg_ids.push_back(id);
        }

        // rehandshake_at
        let rehandshake_at = read_u32(&data, &mut pos)?;

        Ok(Self {
            root_key,
            chain_key_send,
            chain_key_recv,
            dh_sk,
            dh_pk,
            peer_dh_pk,
            peer_dh_known,
            send_counter,
            recv_counter,
            prev_send_counter,
            pq_ss,
            pq_dk_seed,
            peer_pq_pk,
            pq_send_counter,
            pq_recv_counter,
            send_msg_id,
            seen_msg_ids,
            seen_set,
            rehandshake_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    /// 测试棘轮初始化与 key 分离
    #[test]
    fn test_ratchet_new() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let our_sk = Zeroizing::new([0x01u8; 32]);
        let our_pk = [0x02u8; 32];
        let peer_pk = [0x03u8; 32];
        let r = RatchetState::new_with_role(
            root,
            chain,
            our_sk,
            our_pk,
            peer_pk,
            RatchetRole::Initiator,
        )
        .unwrap();
        assert_ne!(
            r.chain_key_send, r.chain_key_recv,
            "send/recv chain keys must differ"
        );
        assert!(r.peer_dh_known);
        assert_eq!(r.dh_pk, our_pk);
        assert_eq!(r.send_counter, 0);
        assert_eq!(r.recv_counter, 0);
        // P2-2: 初始 send_msg_id 应非零（随机起始）
        assert!(r.send_msg_id != 0, "send_msg_id should be random");
    }

    /// 测试 `encrypt` 不报错，输出含有效密文
    #[test]
    fn test_ratchet_encrypt_ok() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x00u8; 32]; // 全零=不触发 DH 棘轮
        let mut state =
            RatchetState::new_with_role(root, chain, sk, pk, peer_pk, RatchetRole::Initiator)
                .unwrap();

        let plain = b"Hello Nyarl!";
        let out = state.encrypt(plain).unwrap();
        assert!(!out.ciphertext.is_empty());
        assert!(
            out.new_dh_pk.is_none(),
            "peer_dh_known=false 时不应有新 DH pk"
        );

        // 验证序列化/反序列化不 panic
        let wire = RatchetState::serialize_output(&out);
        assert_ne!(wire.len(), 0);
    }

    /// 测试对称棘轮：连续两次加密生不同的 `msg_key` 和 `chain_key`
    #[test]
    fn test_sym_ratchet_advance() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x00u8; 32];
        let mut state =
            RatchetState::new_with_role(root, chain, sk, pk, peer_pk, RatchetRole::Initiator)
                .unwrap();

        let save = Zeroizing::new(*state.chain_key_send);
        _ = state.encrypt(b"msg1").unwrap();
        assert_ne!(*state.chain_key_send, *save, "对称棘轮应推进 send_chain");
        // P2-2: send_msg_id 也应递增
        assert!(state.send_msg_id != 0);
    }

    /// 测试对称棘轮加解密往返（无 `DH` 棘轮干扰）
    /// 使用全零 `peer_pk` 避免 `DH` 棘轮触发
    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x00u8; 32]; // 全零 = 不触发 DH 棘轮

        let mut alice = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new(*sk),
            pk,
            peer_pk,
            RatchetRole::Initiator,
        )
        .unwrap();

        let mut bob = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new(*sk),
            pk,
            peer_pk,
            RatchetRole::Responder,
        )
        .unwrap();
        assert_eq!(alice.chain_key_send, bob.chain_key_recv);
        assert_eq!(alice.chain_key_recv, bob.chain_key_send);

        let msg1 = b"Hello Bob!";
        let out1 = alice.encrypt(msg1).unwrap();
        let wire1 = RatchetState::serialize_output(&out1);
        let decrypted = bob.decrypt(&wire1).unwrap();
        assert_eq!(decrypted, msg1);

        let reply = bob.encrypt(b"Hello Alice!").unwrap();
        let reply_wire = RatchetState::serialize_output(&reply);
        assert_eq!(alice.decrypt(&reply_wire).unwrap(), b"Hello Alice!");
    }

    /// P2-2: 测试 `record_seen` 查重逻辑
    #[test]
    fn test_replay_rejection() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x00u8; 32];
        let mut bob = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new(*sk),
            pk,
            peer_pk,
            RatchetRole::Responder,
        )
        .unwrap();

        // 首次记录应成功
        assert!(bob.record_seen(42).is_ok());
        // 同一 ID 再次记录应拒绝（重放）
        assert!(bob.record_seen(42).is_err());
        // 不同 ID 应成功
        assert!(bob.record_seen(43).is_ok());
    }

    /// 测试序列化/反序列化往返（含 P2-2 字段）
    #[test]
    fn test_serialize_roundtrip() {
        let root = Zeroizing::new([0xABu8; 32]);
        let chain = Zeroizing::new([0xCDu8; 32]);
        let sk = Zeroizing::new([0x01u8; 32]);
        let pk = [0x02u8; 32];
        let peer_pk = [0x03u8; 32];
        let state =
            RatchetState::new_with_role(root, chain, sk, pk, peer_pk, RatchetRole::Initiator)
                .unwrap();

        let wrap_key = [0xDEu8; 32];
        let enc = state.serialize_encrypted(&wrap_key).unwrap();
        let restored = RatchetState::deserialize_encrypted(&wrap_key, &enc).unwrap();

        assert_eq!(restored.root_key, state.root_key);
        assert_eq!(restored.chain_key_send, state.chain_key_send);
        assert_eq!(restored.chain_key_recv, state.chain_key_recv);
        assert_eq!(restored.dh_sk, state.dh_sk);
        assert_eq!(restored.dh_pk, state.dh_pk);
        assert_eq!(restored.peer_dh_pk, state.peer_dh_pk);
        assert_eq!(restored.send_counter, state.send_counter);
        assert_eq!(restored.recv_counter, state.recv_counter);
        // P2-2: 验证重放保护字段序列化正确
        assert_eq!(restored.send_msg_id, state.send_msg_id);
        assert_eq!(restored.seen_msg_ids, state.seen_msg_ids);
    }

    #[test]
    fn failed_authentication_does_not_advance_receive_state() {
        let root = Zeroizing::new([0x11u8; 32]);
        let chain = Zeroizing::new([0x22u8; 32]);
        let sk = Zeroizing::new([0x33u8; 32]);
        let peer_pk = [0u8; 32];
        let mut alice = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new(*sk),
            [0x44u8; 32],
            peer_pk,
            RatchetRole::Initiator,
        )
        .unwrap();
        let mut bob = RatchetState::new_with_role(
            root,
            chain,
            sk,
            [0x55u8; 32],
            peer_pk,
            RatchetRole::Responder,
        )
        .unwrap();

        let wire = RatchetState::serialize_output(&alice.encrypt(b"valid").unwrap());
        let mut tampered = wire.clone();
        let byte = tampered.get_mut(30).expect("ciphertext byte");
        *byte ^= 0x80;

        let recv_chain_before = *bob.chain_key_recv;
        let recv_counter_before = bob.recv_counter;
        assert!(bob.decrypt(&tampered).is_err());
        assert_eq!(*bob.chain_key_recv, recv_chain_before);
        assert_eq!(bob.recv_counter, recv_counter_before);
        assert_eq!(bob.decrypt(&wire).unwrap(), b"valid");
    }

    #[test]
    fn pq_state_is_initialized_and_wire_layout_roundtrips() {
        let root = Zeroizing::new([0x61u8; 32]);
        let chain = Zeroizing::new([0x62u8; 32]);
        let (alice_pq_dk, alice_pq_pk) = crate::crypto::pq_kem::pq_generate_keypair().unwrap();
        let (bob_pq_dk, bob_pq_pk) = crate::crypto::pq_kem::pq_generate_keypair().unwrap();
        let mut alice = RatchetState::new_with_role(
            Zeroizing::new(*root),
            Zeroizing::new(*chain),
            Zeroizing::new([0x63u8; 32]),
            [0x64u8; 32],
            [0u8; 32],
            RatchetRole::Initiator,
        )
        .unwrap();
        let mut bob = RatchetState::new_with_role(
            root,
            chain,
            Zeroizing::new([0x65u8; 32]),
            [0x66u8; 32],
            [0u8; 32],
            RatchetRole::Responder,
        )
        .unwrap();
        alice.initialize_pq(&alice_pq_dk, &bob_pq_pk).unwrap();
        bob.initialize_pq(&bob_pq_dk, &alice_pq_pk).unwrap();
        assert!(alice.is_pq_initialized());
        assert!(bob.is_pq_initialized());

        for index in 0..PQ_INTERVAL {
            let payload = format!("pq-message-{index}");
            let out = alice.encrypt(payload.as_bytes()).unwrap();
            if index + 1 == PQ_INTERVAL {
                let pq_len = out.pq_ct.as_ref().expect("PQ ciphertext").len();
                let wire = RatchetState::serialize_output(&out);
                let encoded_len = u16::from_le_bytes(
                    wire[wire.len() - 2..]
                        .try_into()
                        .expect("trailing PQ length"),
                );
                assert_eq!(usize::from(encoded_len), pq_len);
                assert_eq!(bob.decrypt(&wire).unwrap(), payload.as_bytes());
            } else {
                assert!(out.pq_ct.is_none());
                let wire = RatchetState::serialize_output(&out);
                assert_eq!(bob.decrypt(&wire).unwrap(), payload.as_bytes());
            }
        }
        assert_eq!(alice.root_key, bob.root_key);
    }
}

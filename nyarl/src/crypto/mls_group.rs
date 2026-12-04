//! MLS（RFC 9420）群组加密 — 基于 openmls 0.8
//!
//! 群聊加密基于 MLS 协议 + `PqRoomKey` 双层包裹。
//! `PqRoomKey` 通过 1v1 PQ 三棘轮分发，即使 MLS 被量子破解也无法解密。
//!
//! 实现按职责拆进 mls_group/ 子目录：本文件只留公开类型定义、use、mod 声明与对外 re-export。

use crate::crypto::kdf;
use crate::crypto::mls_signer::SignatureKeyPair;
use crate::crypto::sealed_box;
use crate::error::PqcError;
use crate::room_protocol::SignedDevelopmentRoomGenesis;

use blake2::{Blake2s256, Digest as _};
use ed25519_dalek::SigningKey;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_rust_crypto::OpenMlsRustCrypto;
use rand::RngCore as _;
use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroizing;

use board_auth::generate_room_auth_signing_seed;
use state::get_group;

mod board_auth;
mod genesis;
mod membership;
mod message;
mod pq_inner;
mod snapshot;
mod state;
#[cfg(test)]
mod tests;
pub use pq_inner::PqRoomKeyHandoff;

/// 内层棘轮：每 N 条消息自推进 pq_key
const ROOM_RATCHET_INTERVAL: u32 = 10;
/// 保留最近 K 代 pq_key 用于解密延迟消息
const ROOM_RATCHET_HISTORY: usize = 5;

/// 接收侧允许单条消息前向追赶的 `pq_gen` 代数（H12a）
///
/// 上界与 [`ROOM_RATCHET_HISTORY`] 取同一个值：追赶跨过的每一代都要进 `pq_key_history`，
/// 窗口比历史更宽时会把更老的代次挤出去，正常乱序消息反而再也解不开。
const PQ_GEN_CATCHUP_LIMIT: u16 = ROOM_RATCHET_HISTORY as u16;

/// 房间密钥（`PqRoomKey`）轮换后保留的代次数。
///
/// 历史消息密钥由「代次对应的房间密钥」派生，所以读旧代条目需要旧代密钥。
/// 保留最近 `ROOM_KEY_RETENTION` 代，更早的密钥被丢弃，对应条目只报错不误读。
pub const ROOM_KEY_RETENTION: usize = 5;

/// 房间密钥交接负载的线格式版本
pub const PQ_HANDOFF_VERSION: u8 = 1;
/// 交接负载里最多携带的接收计数器条数（防止对端塞入超大负载）
pub const PQ_HANDOFF_MAX_RECV_COUNTERS: usize = 256;

pub struct MlsGroupState {
    group: Option<MlsGroup>,
    backend: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    key_package: KeyPackage,
    pq_room_key: Option<Zeroizing<[u8; 32]>>,
    pub is_creator: bool,
    pub invite_policy: u8, // 0 = owner only, 1 = all members
    pub approval_required: bool,
    pub key_rotation_interval_secs: u64, // 默认 86400
    pub max_file_size: u64,              // 默认 0 (无限制)
    /// 方案A：发送计数器（每消息递增，用于消息级密钥派生 + 重放保护）
    pub encrypt_counter: u32,
    /// 方案A：接收方记录每个 MLS epoch + member leaf 的上次 counter
    pub recv_counters: HashMap<[u8; 32], u32>,
    /// 房间密钥轮换代次：成员移除/主动退群后递增，接收方只接受严格更大的代号
    pq_room_key_gen: u32,
    /// 已退役的房间密钥（代次, 密钥），由旧到新，用来读旧代次的历史条目。
    ///
    /// 只在内存与本地房间状态里存在，不进任何线协议；离开/被移除时清空。
    pq_room_key_prev: VecDeque<(u32, Zeroizing<[u8; 32]>)>,
    /// 方案B：当前 pq_key 代次
    pub pq_gen: u16,
    /// 方案B：历史 pq_key（用于解密使用旧代次的延迟消息）
    pub pq_key_history: VecDeque<(u16, Zeroizing<[u8; 32]>)>,
    /// 被拒绝的越界 pq_gen 次数（H2：发送方自称代次不得越过本地代次+1）
    pub pq_gen_rejects: u64,
    room_auth_signing_seed: Zeroizing<[u8; 32]>,
    development_room_genesis: Option<SignedDevelopmentRoomGenesis>,
}

pub(crate) enum RoomPayload {
    /// 只服务测试里的 `decrypt_message`：生产接收走 `open_board_message`，
    /// 拿到的是 `BoardPlain`，不属于本枚举。
    #[cfg(test)]
    Text {
        bytes: Vec<u8>,
    },
    Commit,
    LeaveRequest,
}

/// 群聊内层帧魔数（写在 MLS 应用明文内部；见设计 §2.1）
pub(crate) const BOARD_FRAME_MAGIC: [u8; 6] = *b"\xffNYBPQ";
/// 群聊内层帧版本
pub(crate) const BOARD_FRAME_VERSION: u8 = 0x01;
/// 群聊内层帧最小长度：MAGIC(6) + VER(1) + counter(4) + pq_gen(2) + nonce(24) + tag(16)
pub(crate) const BOARD_FRAME_MIN_LEN: usize = BOARD_FRAME_MAGIC.len() + 1 + 6 + 24 + 16;

/// 打开一条群聊消息的结果
pub(crate) enum BoardPlain {
    /// 内层帧已解开
    Sealed(Zeroizing<Vec<u8>>),
    /// 旧格式（无内层帧），按过渡期策略由调用方处理
    Legacy(Zeroizing<Vec<u8>>),
}

/// 发送侧消息类别：没有房间密钥时只允许控制帧（设计 §10 决策 2）
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoardKind {
    /// 用户内容（附件也走这条）
    User,
    /// 控制帧：迁移与自愈必须先于房间密钥可用
    Control,
}

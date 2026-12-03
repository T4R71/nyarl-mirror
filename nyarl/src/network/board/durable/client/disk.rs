//! 磁盘上那份房间状态：`Disk` 的字段、成员变更（`prepare`）与原子读推（`deliver`）。
//!
//! 落盘本身在 local.rs 的 `Store`；这里只管状态怎么生长、怎么按代次解出一条投递。

use super::*;
use crate::network::board::durable::journal::Record;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Admin {
    pub(super) members: BTreeMap<Id, Member>,
    pub(super) tickets: BTreeMap<Id, (Invitation, u64)>,
    pub(super) txn: Option<Txn>,
    pub(super) registered: bool,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Txn {
    pub(super) cmd: Command,
    pub(super) next: BTreeMap<Id, Member>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Joining {
    pub(super) invite: Invitation,
    pub(super) keys: JoinKeys,
    pub(super) request: String,
}
#[derive(Serialize, Deserialize)]
pub(in crate::network::board::durable) struct Disk {
    pub(super) room: Id,
    pub(super) address: String,
    pub(super) pin: String,
    pub(super) keys: Keys,
    pub(super) who: Id,
    pub(super) owner: Option<Public>,
    pub(super) epoch: Option<Epoch>,
    pub(super) chain: [u8; 32],
    pub(super) joining: Option<Joining>,
    pub(super) admin: Option<Admin>,
    pub(super) ack: Option<Id>,
}
impl Disk {
    pub(super) fn new(address: &str, pin: &str, invite: Option<Invitation>) -> Result<Self> {
        RelayEndpoint::parse(address)?;
        FingerprintSet::parse_hex(pin)?;
        let keys = Keys::new();
        let public = keys.public();
        let who = public.ed.clone();
        let chain = nonce();
        let (room, owner, admin, joining) = if let Some(i) = invite {
            let jk = JoinKeys::new()?;
            let request = jk.request(&keys, &i)?;
            (
                i.room.clone(),
                None,
                None,
                Some(Joining {
                    keys: jk,
                    invite: i,
                    request,
                }),
            )
        } else {
            let ad = Admin {
                members: [(
                    who.clone(),
                    Member {
                        author: public.clone(),
                        chain,
                    },
                )]
                .into(),
                tickets: Default::default(),
                txn: None,
                registered: false,
            };
            (public.room()?, Some(public), Some(ad), None)
        };
        Ok(Self {
            room,
            address: address.into(),
            pin: pin.into(),
            keys,
            who,
            owner,
            epoch: None,
            chain,
            joining,
            admin,
            ack: None,
        })
    }
    pub(in crate::network::board::durable) fn n(&self) -> u64 {
        self.epoch.as_ref().map_or(0, |e| e.n)
    }
    pub(super) fn roster(&self) -> Option<Vec<String>> {
        self.admin.as_ref().map(|a| {
            std::iter::once(self.who.clone())
                .chain(a.members.keys().filter(|id| *id != &self.who).cloned())
                .collect()
        })
    }
    pub(super) fn ready(&self) -> Ev {
        Ev::RoomReady {
            room: self.room.clone(),
            device: self.who.clone(),
            address: self.address.clone(),
            pin: self.pin.clone(),
            members: self.roster(),
        }
    }
    pub(super) fn prepare(&mut self, join: Option<(Id, Joiner)>, remove: Option<Id>) -> Result<()> {
        let n = self.n();
        // 轮换不换房间密钥：把当代那把带进新代（设计 §3.1）
        let inherited = self.epoch.as_ref().and_then(|e| e.handoff().ok());
        let a = self.admin.as_mut().ok_or("只有群主可以更改成员")?;
        let mut next = a.members.clone();
        if let Some(old) = &remove {
            if old == &self.who || next.remove(old).is_none() {
                return Err("不能移出此设备".into());
            }
        }
        if let Some((_, j)) = &join {
            if next
                .insert(
                    j.author.ed.clone(),
                    Member {
                        author: j.author.clone(),
                        chain: [0; 32],
                    },
                )
                .is_some()
            {
                return Err("设备已加入".into());
            }
        }
        let packets = cipher::rotate_inheriting(
            &self.keys,
            n.checked_add(1).ok_or("群代数已满")?,
            &mut next,
            join.as_ref().map(|x| &x.1),
            inherited.as_ref(),
        )?;
        let cmd = Command::Rotate {
            previous: n,
            token: hex::encode(nonce()),
            add: join.map(|(tag, j)| (tag, j.author.ed)),
            remove,
            packets,
        };
        a.txn = Some(Txn { cmd, next });
        Ok(())
    }
    /// 原子「读并推进」（L6）：同一把锁内解出一条投递，并把这次投递记进日志。
    ///
    /// 崩溃只可能落在这两步之前或之后：之前位置没动，重投还能读出（at-least-once）；
    /// 之后日志里已有这条 `Recv`，同一条重投由 `seen` 认出来（`Ok(None)`），调用方确认掉即可，
    /// 不再当新消息投一次。落盘失败直接把会话打断（`StorageFailure`），不会留下盘上盘下不一致。
    pub(super) fn deliver(
        &mut self,
        store: &Store,
        epoch: u64,
        blob: &str,
    ) -> Result<Option<Payload>> {
        let key = id(blob.as_bytes());
        let state = self
            .epoch
            .as_mut()
            .filter(|e| e.n == epoch)
            .ok_or("缺少本代入群凭据")?;
        if state.seen(&key) {
            return Ok(None);
        }
        let owner = self.owner.as_ref().ok_or("缺少群主身份")?;
        let payload = state.read(&self.room, owner, blob)?;
        // 新布局：一条 `Recv` 记录（32 字节摘要，与人数无关）；旧布局：整份落盘。
        let digest: [u8; 32] = hex::decode(&key)?.as_slice().try_into()?;
        store.record_delivery(self, epoch, digest)?;
        Ok(Some(payload))
    }
}

/// state.json 的布局版本。高于本程序支持的只读不写（设计 §5.3）。
pub(in crate::network::board::durable) const STATE_VERSION: u8 = 7;

/// state.json 的形状：与 [`Disk`] 只差 `epoch`（大字段挪到 epoch-<seq>.bin）与代数/校验字段。
///
/// 逐字段镜像 `Disk` 而不是直接序列化它：落盘形状一变就得在这里显式写出来（漏字段编译不过）。
#[derive(Serialize, Deserialize)]
pub(in crate::network::board::durable) struct Saved {
    /// 布局版本
    v: u8,
    room: Id,
    address: String,
    pin: String,
    keys: Keys,
    who: Id,
    owner: Option<Public>,
    chain: [u8; 32],
    joining: Option<Joining>,
    admin: Option<Admin>,
    // 待确认位不落盘（设计 §3.6）：崩了只是多一轮重投，重投由 `seen` 吃掉。
    epoch: Option<cipher::SavedEpoch>,
    /// 快照代数：每次落盘 +1（日志文件按它命名）
    seq: u64,
    /// epoch-<n>.bin 的代数：只有那一代的字节变了才 +1
    epoch_seq: u64,
    /// epoch-<n>.bin 的字节数与 sha256（十六进制）：载入时校验，截断或改写都在这里拒绝
    epoch_len: u64,
    epoch_sha256: String,
}

impl Saved {
    /// 把 `Disk` 拆成「state.json 的内容 + epoch-<n>.bin 的原始字节」。
    ///
    /// 代数与摘要由落盘那一层盖（[`Saved::stamp`]）：它们描述的是文件，不是房间状态。
    pub(in crate::network::board::durable) fn of(d: &Disk) -> Result<(Self, Option<Vec<u8>>)> {
        let (epoch, blob) = match &d.epoch {
            Some(state) => {
                let (meta, blob) = state.split()?;
                (Some(meta), Some(blob))
            }
            None => (None, None),
        };
        let saved = Self {
            v: STATE_VERSION,
            room: d.room.clone(),
            address: d.address.clone(),
            pin: d.pin.clone(),
            keys: d.keys.clone(),
            who: d.who.clone(),
            owner: d.owner.clone(),
            chain: d.chain,
            joining: d.joining.clone(),
            admin: d.admin.clone(),
            epoch,
            seq: 0,
            epoch_seq: 0,
            epoch_len: 0,
            epoch_sha256: String::new(),
        };
        Ok((saved, blob))
    }
    /// 落盘前盖代数戳：快照代数、epoch 文件代数、那个文件自己的字节数与摘要。
    pub(in crate::network::board::durable) fn stamp(
        &mut self,
        seq: u64,
        epoch_seq: u64,
        epoch_len: u64,
        epoch_sha256: String,
    ) {
        self.seq = seq;
        self.epoch_seq = epoch_seq;
        self.epoch_len = epoch_len;
        self.epoch_sha256 = epoch_sha256;
    }
    /// 这份快照配的是哪一代 epoch 文件，以及它的字节数与摘要。
    pub(in crate::network::board::durable) fn epoch_ref(&self) -> (u64, u64, &str) {
        (self.epoch_seq, self.epoch_len, &self.epoch_sha256)
    }
    /// 这份快照带本代凭据吗。
    ///
    /// 不能拿 `epoch_len == 0` 判：空的一代（`mls` 还没写过）长度也是 0，
    /// 但它确实指向一份 `epoch-<e>.bin`（空文件），装回去要按 `Some(&[])` 处理。
    pub(in crate::network::board::durable) fn has_epoch(&self) -> bool {
        self.epoch.is_some()
    }
    /// 快照代数（日志按它命名）。
    pub(in crate::network::board::durable) fn seq(&self) -> u64 {
        self.seq
    }
    /// 版本比本程序新：只读不写，绝不降级覆盖（设计 §5.3）。
    pub(in crate::network::board::durable) fn check(&self) -> Result<()> {
        if self.v > STATE_VERSION {
            return Err(format!("房间状态是本机读不了的更新版本（v{}）", self.v).into());
        }
        Ok(())
    }
    /// 装回内存里的房间状态；epoch 的原始字节由调用方从 epoch-<n>.bin 读来。
    pub(in crate::network::board::durable) fn into_disk(self, blob: Option<&[u8]>) -> Result<Disk> {
        let epoch = match (self.epoch, blob) {
            (Some(meta), Some(blob)) => Some(Epoch::join(meta, blob)?),
            (None, None) => None,
            _ => return Err("epoch 元数据与 epoch 文件对不上".into()),
        };
        Ok(Disk {
            room: self.room,
            address: self.address,
            pin: self.pin,
            keys: self.keys,
            who: self.who,
            owner: self.owner,
            epoch,
            chain: self.chain,
            joining: self.joining,
            admin: self.admin,
            ack: None,
        })
    }
}

impl Disk {
    /// 载入后的一致性检查：`sk` 解得开本代那一份（截断、换钥、写坏都在这里被拒绝）。
    pub(in crate::network::board::durable) fn verify(&self) -> Result<()> {
        match &self.epoch {
            Some(state) => state.verify(),
            None => Ok(()),
        }
    }

    /// 按日志重放：`Send` 用真实发送路径推进棘轮（密文丢弃），`Recv` 只入 `seen`。
    ///
    /// `Send` 必须走真实发送路径：`create_message` 消耗一次 MLS 发送棘轮，有房间密钥时内层
    /// 计数也 +1——这两处「回退即复用 generation + nonce」（设计 §2.3）。没有房间密钥时只
    /// 走控制帧那条路：那时本来也没有可用的内容密钥，发送路径当时也只能走它。
    pub(in crate::network::board::durable) fn replay(&mut self, records: &[Record]) -> Result<()> {
        // 先把这两样借出来：循环里要对 `self.epoch` 取可变借用。
        let keys = self.keys.clone();
        let room = self.room.clone();
        for record in records {
            match record {
                Record::Send { epoch, .. } => {
                    let Some(state) = self.epoch.as_mut().filter(|state| state.n == *epoch) else {
                        continue;
                    };
                    if state.has_room_key() {
                        state.post(&keys, &room, "", b"")?;
                    } else {
                        state.post_control(&keys, &room, b"")?;
                    }
                }
                Record::Recv { epoch, id, .. } => {
                    if let Some(state) = self.epoch.as_mut().filter(|state| state.n == *epoch) {
                        state.remember(&hex::encode(id));
                    }
                }
                // 压缩交接标记：这一步还不做压缩，重放不做事（设计 §3.3 第 4 条）
                Record::Commit { .. } => {}
            }
        }
        Ok(())
    }
}

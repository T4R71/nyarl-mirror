//! 磁盘上那份房间状态：`Disk` 的字段、成员变更（`prepare`）与原子读推（`deliver`）。
//!
//! 落盘本身在 local.rs 的 `Store`；这里只管状态怎么生长、怎么按代次解出一条投递。

#[cfg(test)]
use super::super::stats::{self, Phase};
use super::*;

#[derive(Serialize, Deserialize)]
pub(super) struct Admin {
    pub(super) members: BTreeMap<Id, Member>,
    pub(super) tickets: BTreeMap<Id, (Invitation, u64)>,
    pub(super) txn: Option<Txn>,
    pub(super) registered: bool,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Txn {
    pub(super) cmd: Command,
    pub(super) next: BTreeMap<Id, Member>,
}
#[derive(Serialize, Deserialize)]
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
    pub(super) fn n(&self) -> u64 {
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
    /// 原子「读并推进」（L6）：同一把锁内解出一条投递，并把推进后的读取位置整份落盘。
    ///
    /// 崩溃只可能落在这两步之前或之后：之前位置没动，重投还能读出（at-least-once）；
    /// 之后位置已在盘上，同一条重投由 `Epoch::seen` 认出来（`Ok(None)`），调用方确认掉即可，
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
        store.save(self)?;
        #[cfg(test)]
        stats::bump(Phase::Deliver);
        Ok(Some(payload))
    }
}

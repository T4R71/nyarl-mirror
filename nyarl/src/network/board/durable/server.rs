use super::*;
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tokio::sync::{watch, Notify};

#[derive(Clone, Serialize, Deserialize)]
struct Ticket {
    until: u64,
    claim: Option<(Id, String)>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Item {
    key: Id,
    epoch: u64,
    control: bool,
    until: u64,
    bytes: usize,
    waiting: BTreeSet<Id>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Room {
    owner: Id,
    epoch: u64,
    last: Id,
    members: BTreeSet<Id>,
    departed: BTreeSet<Id>,
    tickets: BTreeMap<Id, Ticket>,
    queue: Vec<Item>,
    seen: BTreeMap<Id, u64>,
}
impl Room {
    fn prune(&mut self, t: u64) {
        self.tickets.retain(|_, v| v.until > t);
        self.queue
            .retain(|i| !i.waiting.is_empty() && (i.control || i.until > t));
        self.seen.retain(|_, v| *v > t);
    }
    fn active(&self, who: &str) -> bool {
        self.members.contains(who) && !self.departed.contains(who)
    }
}
const DAY: u64 = 86400;
const WRITE_PREFIX: &str = ".room-write-";
fn atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or("缺少目录")?;
    fs::create_dir_all(dir)?;
    let mut f = tempfile::Builder::new()
        .prefix(WRITE_PREFIX)
        .tempfile_in(dir)?;
    crate::file_permissions::restrict_to_owner(f.path())?;
    f.write_all(data)?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
fn clean_files(dir: &Path, keep: &BTreeSet<&str>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(WRITE_PREFIX)
            || name.starts_with(".tmp")
            || valid_id(&name) && !keep.contains(name.as_ref())
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}
struct Stored {
    room: Room,
    signal: watch::Sender<u64>,
    /// 同一房间的写入串行锁：内存变更与落盘都在它之内，全局锁不参与 IO（M25）。
    io: Arc<Mutex<()>>,
}
/// 全局磁盘配额缺省值；实际值从 <root>/quota.json 的 {"total_bytes": N} 读（设计 §5.2）。
const DEFAULT_TOTAL_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_ROOMS: usize = 128;
const MAX_QUEUE: usize = 1024;
/// 单房配额 512 MiB：两人各发一个 128 MiB 文件，在途约 342 MiB blob（333 MiB 数据 + 哨兵帧开销），
/// 留 170 MiB 给文字消息与收尾写入（设计 §2.5）。
const MAX_ROOM_BYTES: usize = 512 * 1024 * 1024;
/// quota.json 的形状
#[derive(Deserialize)]
struct Quota {
    total_bytes: u64,
}
/// 读全局配额：没有文件按缺省；写坏了也按缺省，只留一行 stderr（设计 §5.2）。
fn quota(root: &Path) -> u64 {
    let path = root.join("quota.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return DEFAULT_TOTAL_BYTES,
        Err(e) => {
            eprintln!("读取 {} 失败（{e}），全局配额按缺省值处理", path.display());
            return DEFAULT_TOTAL_BYTES;
        }
    };
    match parse::<Quota>(&bytes) {
        Ok(q) if q.total_bytes > 0 => q.total_bytes,
        Ok(_) => {
            eprintln!("{} 的 total_bytes 为 0，全局配额按缺省值处理", path.display());
            DEFAULT_TOTAL_BYTES
        }
        Err(e) => {
            eprintln!("{} 解析失败（{e}），全局配额按缺省值处理", path.display());
            DEFAULT_TOTAL_BYTES
        }
    }
}
/// H13：长轮询等待者达到该数才启动驱逐，给新连接留 4 个许可余量（全局许可 64，见 board.rs）。
const WAITERS_SOFT_MAX: usize = 60;
/// H13：一次驱逐降到该数，约留 8 个空闲许可。正常用户远达不到。
const WAITERS_EVICT_TO: usize = 56;
fn queue_bytes(r: &Room) -> u64 {
    r.queue.iter().map(|i| i.bytes as u64).sum()
}
/// H6a：只有「确定无用」的房间可回收——队列空、没有未过期票据、成员只剩从未成功加入的 owner。
/// epoch == 0 是「从未有成员成功入群」的判据：一次成功入群必须经 Rotate 把 epoch 推到 ≥1。
fn recyclable(r: &Room, t: u64) -> bool {
    let mut probe = r.clone();
    probe.prune(t);
    probe.epoch == 0
        && probe.queue.is_empty()
        && probe.tickets.is_empty()
        && probe.members.iter().all(|m| *m == probe.owner)
}
pub(in crate::network::board) struct Hub {
    root: PathBuf,
    /// 全局磁盘配额，启动时读 quota.json
    total: u64,
    rooms: Mutex<BTreeMap<Id, Stored>>,
    /// 所有房间队列字节数之和，只在持有 rooms 锁时更新（M26）。
    used: AtomicU64,
    _lock: fs::File,
    /// H13：长轮询等待者登记表（登记序号 → 唤醒器）；只在过载时按序号从小到大驱逐。
    waiters: Mutex<BTreeMap<u64, Arc<Notify>>>,
    next_waiter: AtomicU64,
}
/// H13：等待者登记的注销守卫；投递、出错、对端关闭、被驱逐四条退出路径都会摘掉自己。
struct WaiterGuard(Arc<Hub>, u64);
impl Drop for WaiterGuard {
    fn drop(&mut self) {
        self.0.waiters.lock().remove(&self.1);
    }
}
impl Hub {
    pub fn open(root: PathBuf) -> Result<Arc<Self>> {
        fs::create_dir_all(&root)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("service.lock"))?;
        lock.try_lock().map_err(|_| "已有中继在使用这个数据目录")?;
        let mut rooms = BTreeMap::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if !valid_id(&name) {
                continue;
            }
            let meta = entry.path().join("state");
            if !meta.exists() {
                clean_files(&entry.path(), &BTreeSet::new())?;
                continue;
            }
            let room: Room = parse(&fs::read(meta)?)?;
            rooms.insert(
                name,
                Stored {
                    room,
                    signal: watch::channel(0).0,
                    io: Arc::new(Mutex::new(())),
                },
            );
        }
        let used = rooms.values().map(|s: &Stored| queue_bytes(&s.room)).sum();
        let total = quota(&root);
        let hub = Arc::new(Self {
            root,
            total,
            rooms: Mutex::new(rooms),
            used: AtomicU64::new(used),
            _lock: lock,
            waiters: Mutex::new(BTreeMap::new()),
            next_waiter: AtomicU64::new(0),
        });
        hub.sweep()?;
        Ok(hub)
    }
    /// 全房间字节记账：只在持有 rooms 锁时调用。
    fn account(&self, before: u64, after: u64) {
        if after >= before {
            self.used.fetch_add(after - before, Ordering::Relaxed);
        } else {
            self.used.fetch_sub(before - after, Ordering::Relaxed);
        }
    }
    /// H13：登记一个长轮询等待者，返回其登记序号与唤醒器。
    fn register_waiter(&self) -> (u64, Arc<Notify>) {
        let id = self.next_waiter.fetch_add(1, Ordering::Relaxed);
        let wake = Arc::new(Notify::new());
        self.waiters.lock().insert(id, wake.clone());
        (id, wake)
    }
    /// H13：压力触发的驱逐——只在等待者压满连接许可（>= WAITERS_SOFT_MAX）时启动，
    /// 按登记序号从小到大通知最老的若干个，一次降到 WAITERS_EVICT_TO；正常空闲不触发。
    pub(in crate::network::board) fn evict_waiters(&self) -> usize {
        let mut all = self.waiters.lock();
        if all.len() < WAITERS_SOFT_MAX {
            return 0;
        }
        let mut kicked = 0;
        while all.len() > WAITERS_EVICT_TO {
            let Some((_, wake)) = all.pop_first() else {
                break;
            };
            wake.notify_one();
            kicked += 1;
        }
        kicked
    }
    /// 名册查询：房间存在且 `who` 仍在 active 名册里（语义同 [`Room::active`]）；房间不存在、
    /// 已离场都返回 false。NYB4 数据面管道的准入用它（设计 §2.1），不碰任何 NYB3 处理路径。
    pub(crate) fn roster_contains(&self, room: &Id, who: &str) -> bool {
        self.rooms.lock().get(room).is_some_and(|stored| stored.room.active(who))
    }
    pub fn sweep(&self) -> Result<()> {
        // 锁内只做过期剪除与记账，写盘与文件清理在锁外按房间串行进行（M25）。
        let mut jobs: Vec<(Id, watch::Sender<u64>, Arc<Mutex<()>>, bool)> = Vec::new();
        {
            let mut all = self.rooms.lock();
            for (id, stored) in all.iter_mut() {
                let mut next = stored.room.clone();
                next.prune(now());
                let dirty = next.queue.len() != stored.room.queue.len()
                    || next.tickets.len() != stored.room.tickets.len()
                    || next.seen.len() != stored.room.seen.len();
                if dirty {
                    self.account(queue_bytes(&stored.room), queue_bytes(&next));
                    stored.room = next;
                }
                jobs.push((id.clone(), stored.signal.clone(), stored.io.clone(), dirty));
            }
        }
        for (id, signal, io, dirty) in jobs {
            let dir = self.root.join(&id);
            let _io = io.lock();
            let (state, keep) = {
                let all = self.rooms.lock();
                let Some(stored) = all.get(&id) else { continue };
                let keep: BTreeSet<Id> = stored.room.queue.iter().map(|i| i.key.clone()).collect();
                (if dirty { Some(json(&stored.room)?) } else { None }, keep)
            };
            if let Some(state) = state {
                atomic(&dir.join("state"), &state)?;
            }
            if dir.is_dir() {
                let keep: BTreeSet<&str> = keep.iter().map(|k| k.as_str()).collect();
                clean_files(&dir, &keep)?;
            }
            if dirty {
                signal.send_modify(|x| *x = x.wrapping_add(1));
            }
        }
        Ok(())
    }
    fn peek(&self, q: &Request) -> Result<(Option<Reply>, watch::Receiver<u64>)> {
        enum Picked {
            Reply(Reply),
            Entry { key: Id, epoch: u64, control: bool },
            Empty,
        }
        // 锁内只做判定与订阅，投递内容在锁外读：慢盘不再拖住其它房间（M25）。
        let (picked, rx) = {
            let all = self.rooms.lock();
            let stored = all.get(&q.room).ok_or("房间不存在")?;
            let r = &stored.room;
            let who = &q.who;
            let start = match &q.cmd {
                Command::NextAfter { key } => r
                    .queue
                    .iter()
                    .position(|i| !i.control && i.key == *key && i.waiting.contains(who))
                    .map_or(0, |i| i + 1),
                _ => 0,
            };
            let picked = if !r.active(who) {
                if r.tickets
                    .values()
                    .any(|t| t.until > now() && t.claim.as_ref().is_some_and(|x| &x.0 == who))
                {
                    Picked::Empty
                } else {
                    Picked::Reply(Reply::Removed)
                }
            } else if let Some(i) = r.queue[start..]
                .iter()
                .find(|i| i.waiting.contains(who) && (i.control || i.until > now()))
            {
                Picked::Entry {
                    key: i.key.clone(),
                    epoch: i.epoch,
                    control: i.control,
                }
            } else if who == &r.owner {
                if let Some(x) = r.departed.iter().find(|x| *x != who) {
                    Picked::Reply(Reply::Departure { who: x.clone() })
                } else if let Some((tag, t)) = r.tickets.iter().find(|(_, t)| t.until > now()) {
                    match t.claim.as_ref() {
                        Some((member, request)) => Picked::Reply(Reply::Join {
                            tag: tag.clone(),
                            who: member.clone(),
                            request: request.clone(),
                        }),
                        None => Picked::Empty,
                    }
                } else {
                    Picked::Empty
                }
            } else {
                Picked::Empty
            };
            (picked, stored.signal.subscribe())
        };
        let reply = match picked {
            Picked::Reply(reply) => Some(reply),
            Picked::Empty => None,
            Picked::Entry {
                key,
                epoch,
                control,
            } => match fs::read_to_string(self.root.join(&q.room).join(&key)) {
                Ok(blob) => Some(Reply::Entry {
                    key,
                    epoch,
                    control,
                    blob,
                }),
                // 文件已被并发清理（这条投递刚被确认或已过期）：等下一次通知重试。
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            },
        };
        Ok((reply, rx))
    }
    fn change(&self, q: &Request) -> Result<Reply> {
        let dir = self.root.join(&q.room);
        if let Command::Create { owner } = &q.cmd {
            if owner.ed != q.who || owner.room()? != q.room {
                return Err("房间身份无效".into());
            }
            // 创建也走「先取本房串行锁、再登记」的顺序，避免空快照覆盖并发写入（M25）。
            let io = Arc::new(Mutex::new(()));
            let mut recycled = None;
            {
                let _io = io.lock();
                let r = {
                    let mut all = self.rooms.lock();
                    if all.contains_key(&q.room) {
                        return Ok(Reply::Ok);
                    }
                    if all.len() >= MAX_ROOMS {
                        // H6a：撞上限时只回收「确定无用」的房间，活跃房间一律不动。
                        let t = now();
                        let victim = all
                            .iter()
                            .find(|(_, s)| recyclable(&s.room, t))
                            .map(|(id, _)| id.clone());
                        let Some(victim) = victim else {
                            return Err("中继房间已满，且没有可回收的空置房间".into());
                        };
                        let old = all.remove(&victim).ok_or("房间不存在")?;
                        self.account(queue_bytes(&old.room), 0);
                        recycled = Some((victim, old.io));
                    }
                    let r = Room {
                        owner: q.who.clone(),
                        epoch: 0,
                        last: String::new(),
                        members: [q.who.clone()].into(),
                        departed: Default::default(),
                        tickets: Default::default(),
                        queue: vec![],
                        seen: Default::default(),
                    };
                    all.insert(
                        q.room.clone(),
                        Stored {
                            room: r.clone(),
                            signal: watch::channel(0).0,
                            io: io.clone(),
                        },
                    );
                    r
                };
                // 锁外落盘：全局锁内只做内存登记。
                atomic(&dir.join("state"), &json(&r)?)?;
            }
            if let Some((victim, victim_io)) = recycled {
                // 回收的空置房间在它自己的串行锁内删除，不阻塞其它房间。
                let _g = victim_io.lock();
                let victim_dir = self.root.join(&victim);
                let _ = fs::remove_file(victim_dir.join("state"));
                clean_files(&victim_dir, &BTreeSet::new())?;
                let _ = fs::remove_dir(&victim_dir);
                eprintln!("已回收一个空置房间：{victim}");
            }
            return Ok(Reply::Ok);
        }
        // 本房句柄：顺序恒为「本房串行锁 → 全局锁」，后续 IO 不再持有全局锁（M25）。
        let io = {
            let all = self.rooms.lock();
            all.get(&q.room).ok_or("房间不存在")?.io.clone()
        };
        let _io = io.lock();
        let mut all = self.rooms.lock();
        let stored = all.get_mut(&q.room).ok_or("房间不存在")?;
        let old_bytes = queue_bytes(&stored.room);
        let mut r = stored.room.clone();
        let t = now();
        r.prune(t);
        let who = &q.who;
        let is_owner = who == &r.owner && r.active(who);
        let mut added = Vec::new();
        match &q.cmd {
            Command::Ticket { tag } if is_owner && valid_id(tag) => {
                if r.tickets.len() >= 16 || r.members.len() >= 8 {
                    return Err("群或邀请名额已满".into());
                }
                r.tickets.entry(tag.clone()).or_insert(Ticket {
                    until: t + 600,
                    claim: None,
                });
            }
            Command::Dismiss { tag } if is_owner => {
                r.tickets.remove(tag);
            }
            Command::Join { tag, request } => {
                if r.active(who) {
                    return Ok(Reply::Ok);
                }
                let ticket = r.tickets.get_mut(tag).ok_or("邀请已经使用或过期")?;
                if request.len() > 20_000 {
                    return Err("申请过大".into());
                }
                if let Some((orig, _)) = &ticket.claim {
                    if orig != who {
                        return Err("邀请已被使用".into());
                    }
                } else {
                    ticket.claim = Some((who.clone(), request.clone()));
                }
            }
            Command::Rotate {
                previous,
                token,
                add,
                remove,
                packets,
            } if is_owner && valid_id(token) => {
                if &r.last == token {
                    return Ok(Reply::Ok);
                }
                if *previous != r.epoch || packets.len() > 8 || add.is_some() && remove.is_some() {
                    return Err("成员状态已变化".into());
                }
                if let Some((tag, new)) = add {
                    let ticket = r.tickets.remove(tag).ok_or("邀请码过期")?;
                    if ticket.claim.as_ref().map(|x| &x.0) != Some(new)
                        || !r.members.insert(new.clone())
                    {
                        return Err("入群申请不匹配".into());
                    }
                } else if let Some(old) = remove {
                    if old == who || !r.members.remove(old) {
                        return Err("移出目标无效".into());
                    }
                    r.departed.remove(old);
                    r.tickets.clear();
                    for item in &mut r.queue {
                        if item.control {
                            item.waiting.remove(old);
                        }
                    }
                } else if r.epoch != 0 {
                    return Err("缺少成员变更".into());
                }
                if packets.iter().map(|x| x.0.clone()).collect::<BTreeSet<_>>() != r.members
                    || packets.len() != r.members.len()
                {
                    return Err("成员更新不完整".into());
                }
                r.epoch = r.epoch.checked_add(1).ok_or("房间代数已满")?;
                r.last = token.clone();
                for (member, blob) in packets {
                    if blob.len() > 2 * 1024 * 1024 {
                        return Err("成员密钥包过大".into());
                    }
                    added.push((blob, [member.clone()].into(), true));
                }
            }
            Command::Post { epoch, blob } if r.active(who) => {
                if *epoch != r.epoch || *epoch == 0 {
                    return Err("群成员已变更，请重新发送".into());
                }
                let key = id(blob.as_bytes());
                if r.seen.contains_key(&key) {
                    return Ok(Reply::Ok);
                }
                if r.seen.len() >= 65536 {
                    return Err("房间投递过多，请稍后重试".into());
                }
                r.seen.insert(key, t + DAY);
                let waiting: BTreeSet<Id> = r
                    .members
                    .iter()
                    .filter(|x| *x != who && r.active(x))
                    .cloned()
                    .collect();
                added.push((blob, waiting, false));
            }
            Command::Ack { key } if r.active(who) => {
                if let Some(i) = r.queue.iter_mut().find(|i| &i.key == key) {
                    i.waiting.remove(who);
                }
            }
            Command::Depart if r.members.contains(who) => {
                r.departed.insert(who.clone());
            }
            Command::Depart => return Ok(Reply::Removed),
            _ => return Err("操作未获授权".into()),
        }
        r.prune(t);
        let pending: Vec<_> = added
            .into_iter()
            .filter(|(_, waiting, _)| !waiting.is_empty())
            .collect();
        let new_bytes = r.queue.iter().map(|i| i.bytes).sum::<usize>()
            + pending.iter().map(|(blob, _, _)| blob.len()).sum::<usize>();
        if r.queue.len() + pending.len() > MAX_QUEUE || new_bytes > MAX_ROOM_BYTES {
            return Err("离线队列已满".into());
        }
        // M26：全房间总字节超配额就拒绝写入，避免 128 个满房把磁盘吃光。
        if self
            .used
            .load(Ordering::Relaxed)
            .saturating_sub(old_bytes)
            .saturating_add(new_bytes as u64)
            > self.total
        {
            return Err("中继总容量已满，请稍后重试".into());
        }
        let mut blobs = Vec::new();
        for (blob, waiting, control) in pending {
            let key = id(blob.as_bytes());
            let bytes = blob.len();
            blobs.push((key.clone(), blob.as_bytes().to_vec()));
            r.queue.push(Item {
                key,
                epoch: r.epoch,
                control,
                until: t + DAY,
                bytes,
                waiting,
            });
        }
        r.prune(t);
        let state = json(&r)?;
        let removed: Vec<Id> = stored
            .room
            .queue
            .iter()
            .filter(|i| !r.queue.iter().any(|n| n.key == i.key))
            .map(|i| i.key.clone())
            .collect();
        self.account(old_bytes, queue_bytes(&r));
        let signal = stored.signal.clone();
        stored.room = r;
        drop(all);
        // 落盘在全局锁外：先写内容寻址的 blob，再写引用它们的 state。
        for (key, blob) in &blobs {
            atomic(&dir.join(key), blob)?;
        }
        atomic(&dir.join("state"), &state)?;
        for key in &removed {
            let _ = fs::remove_file(dir.join(key));
        }
        // 状态已落盘后再唤醒长轮询，被唤醒者读到的文件一定就绪。
        signal.send_modify(|v| *v = v.wrapping_add(1));
        Ok(Reply::Ok)
    }
}

pub(in crate::network::board) async fn serve(
    stream: &mut Box<dyn crate::network::endpoint::AsyncStream>,
    hub: Arc<Hub>,
) -> Result<()> {
    let challenge = nonce();
    let q: Request = tokio::time::timeout(super::super::LIMIT, async {
        stream.write_all(MAGIC).await?;
        stream.write_all(&challenge).await?;
        stream.flush().await?;
        read_json(stream).await
    })
    .await??;
    if !valid_id(&q.room) || !valid_id(&q.who) {
        return Err("身份无效".into());
    }
    cipher::verify_ed(&q.who, &proof(&challenge, &q.room, &q.cmd)?, &q.sig)?;
    let long_poll = matches!(q.cmd, Command::Next | Command::NextAfter { .. });
    let q = Arc::new(q);
    let work = async {
        if !long_poll {
            let h = hub.clone();
            let request = q.clone();
            let reply = tokio::task::spawn_blocking(move || h.change(&request)).await??;
            return Ok::<_, Error>(Some(reply));
        }
        // H13：登记为长轮询等待者；只有等待者压满连接许可时才被驱逐，正常空闲永不触发。
        let (wid, evict) = hub.register_waiter();
        let _guard = WaiterGuard(hub.clone(), wid);
        let mut evicted = false;
        loop {
            let h = hub.clone();
            let request = q.clone();
            let (reply, mut changed) =
                tokio::task::spawn_blocking(move || h.peek(&request)).await??;
            if let Some(reply) = reply {
                return Ok(Some(reply));
            }
            if evicted {
                // 被驱逐后确认确实无消息：关闭连接，把连接许可让给新连接。
                return Ok(None);
            }
            tokio::select! {
                r = changed.changed() => { r? }
                _ = evict.notified() => { evicted = true; }
                _ = stream.read_u8() => return Err("连接已关闭".into()),
            }
        }
    };
    // H13：None 表示「被驱逐、正常关闭」，客户端按既有语义重连；其余路径与回复字节不变。
    let reply = match work.await {
        Ok(Some(reply)) => reply,
        Ok(None) => return Ok(()),
        Err(e) => Reply::Error(e.to_string()),
    };
    tokio::time::timeout(super::super::LIMIT, write_json(stream, &reply)).await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(room: &str, who: &str, cmd: Command) -> Request {
        Request {
            room: room.to_owned(),
            who: who.to_owned(),
            cmd,
            sig: String::new(),
        }
    }
    fn open() -> (tempfile::TempDir, Arc<Hub>) {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::open(dir.path().to_path_buf()).unwrap();
        (dir, hub)
    }
    #[test]
    fn quota_file_sets_the_global_budget() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("quota.json"), br#"{"total_bytes": 4096}"#).unwrap();
        let hub = Hub::open(dir.path().to_path_buf()).unwrap();
        assert_eq!(hub.total, 4096);
    }
    #[test]
    fn broken_quota_file_falls_back_to_the_default() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("quota.json"), b"not json").unwrap();
        let hub = Hub::open(dir.path().to_path_buf()).unwrap();
        assert_eq!(hub.total, DEFAULT_TOTAL_BYTES);
    }
    fn create(hub: &Hub) -> (cipher::Keys, cipher::Public, Id) {
        let owner = cipher::Keys::new();
        let public = owner.public();
        let room = public.room().unwrap();
        let reply = hub
            .change(&request(
                &room,
                &public.ed,
                Command::Create {
                    owner: public.clone(),
                },
            ))
            .unwrap();
        assert!(matches!(reply, Reply::Ok));
        (owner, public, room)
    }
    /// 走完邀请→申请→成员变更，把房间推到 epoch 1 并多出一个成员（投递才会进队列）。
    fn admit(
        hub: &Hub,
        owner: &cipher::Keys,
        public: &cipher::Public,
        room: &str,
    ) -> cipher::Public {
        let joiner = cipher::Keys::new();
        let joined = joiner.public();
        let tag = hex::encode(nonce());
        let reply = hub
            .change(&request(room, &public.ed, Command::Ticket { tag: tag.clone() }))
            .unwrap();
        assert!(matches!(reply, Reply::Ok));
        let reply = hub
            .change(&request(
                room,
                &joined.ed,
                Command::Join {
                    tag: tag.clone(),
                    request: "申请".into(),
                },
            ))
            .unwrap();
        assert!(matches!(reply, Reply::Ok));
        let mut members: BTreeMap<Id, cipher::Member> = BTreeMap::new();
        members.insert(
            public.ed.clone(),
            cipher::Member {
                author: public.clone(),
                chain: nonce(),
            },
        );
        members.insert(
            joined.ed.clone(),
            cipher::Member {
                author: joined.clone(),
                chain: nonce(),
            },
        );
        let packets = cipher::rotate(owner, 1, &mut members, None).unwrap();
        let reply = hub
            .change(&request(
                room,
                &public.ed,
                Command::Rotate {
                    previous: 0,
                    token: hex::encode(nonce()),
                    add: Some((tag, joined.ed.clone())),
                    remove: None,
                    packets,
                },
            ))
            .unwrap();
        assert!(matches!(reply, Reply::Ok));
        joined
    }

    #[test]
    fn global_quota_rejects_new_post_but_accepts_normal_write() {
        let (_dir, hub) = open();
        let (owner, public, room) = create(&hub);
        let _joined = admit(&hub, &owner, &public, &room);
        // 配额余量充足时正常投递不受影响
        let reply = hub
            .change(&request(
                &room,
                &public.ed,
                Command::Post {
                    epoch: 1,
                    blob: enc(b"hello"),
                },
            ))
            .unwrap();
        assert!(matches!(reply, Reply::Ok));
        assert!(hub.used.load(Ordering::Relaxed) > 0);
        // 把全局用量推到上限：新投递必须被拒，且不得落地
        hub.used.store(hub.total - 1, Ordering::Relaxed);
        let before = hub.rooms.lock().get(&room).unwrap().room.queue.len();
        let denied = match hub.change(&request(
            &room,
            &public.ed,
            Command::Post {
                epoch: 1,
                blob: enc(b"another payload"),
            },
        )) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("配额用满时仍然接受了投递"),
        };
        assert!(denied.contains("中继总容量已满"), "{denied}");
        assert_eq!(hub.rooms.lock().get(&room).unwrap().room.queue.len(), before);
    }

    #[test]
    fn create_at_capacity_recycles_an_idle_room() {
        let (_dir, hub) = open();
        for _ in 0..MAX_ROOMS {
            create(&hub);
        }
        assert_eq!(hub.rooms.lock().len(), MAX_ROOMS);
        // 第 129 个：回收一个空置房间后正常创建
        let (_, _, room) = create(&hub);
        assert_eq!(hub.rooms.lock().len(), MAX_ROOMS);
        assert!(hub.rooms.lock().contains_key(&room));
    }

    #[test]
    fn recyclable_only_when_never_joined_and_idle() {
        let t = now();
        let owner = "a".repeat(64);
        let base = Room {
            owner: owner.clone(),
            epoch: 0,
            last: String::new(),
            members: [owner].into(),
            departed: Default::default(),
            tickets: Default::default(),
            queue: vec![],
            seen: Default::default(),
        };
        assert!(recyclable(&base, t));
        let mut live_ticket = base.clone();
        live_ticket.tickets.insert(
            "b".repeat(64),
            Ticket {
                until: t + 600,
                claim: None,
            },
        );
        assert!(!recyclable(&live_ticket, t));
        let mut expired = base.clone();
        expired.tickets.insert(
            "b".repeat(64),
            Ticket {
                until: t.saturating_sub(1),
                claim: None,
            },
        );
        assert!(recyclable(&expired, t));
        let mut joined = base.clone();
        joined.epoch = 1;
        joined.members.insert("c".repeat(64));
        assert!(!recyclable(&joined, t));
        let mut queued = base.clone();
        queued.queue.push(Item {
            key: "d".repeat(64),
            epoch: 1,
            control: false,
            until: t + 600,
            bytes: 8,
            waiting: ["c".repeat(64)].into(),
        });
        assert!(!recyclable(&queued, t));
        let mut other_member = base.clone();
        other_member.members.insert("c".repeat(64));
        assert!(!recyclable(&other_member, t));
    }

    /// H13：正常空闲（等待者少）不得被驱逐，正常用户不会看到任何连接关闭。
    #[tokio::test]
    async fn eviction_is_silent_below_the_soft_limit() {
        let (_dir, hub) = open();
        let mut waiting = vec![];
        for _ in 0..WAITERS_SOFT_MAX - 1 {
            waiting.push(hub.register_waiter().1);
        }
        assert_eq!(hub.evict_waiters(), 0);
        assert_eq!(hub.waiters.lock().len(), WAITERS_SOFT_MAX - 1);
        for wake in &waiting {
            let woke = tokio::time::timeout(std::time::Duration::from_millis(20), wake.notified())
                .await
                .is_ok();
            assert!(!woke, "未达阈值时不应驱逐任何等待者");
        }
    }

    /// H13：等待者压满许可时，按登记先后驱逐最老的若干个，只降到阈值以下，其余不动。
    #[tokio::test]
    async fn eviction_notifies_the_oldest_down_to_the_target() {
        let (_dir, hub) = open();
        let mut waiting = vec![];
        for _ in 0..WAITERS_SOFT_MAX {
            waiting.push(hub.register_waiter());
        }
        let kicked = hub.evict_waiters();
        assert_eq!(kicked, WAITERS_SOFT_MAX - WAITERS_EVICT_TO);
        assert_eq!(hub.waiters.lock().len(), WAITERS_EVICT_TO);
        let probe = std::time::Duration::from_millis(20);
        for (i, (id, wake)) in waiting.iter().enumerate() {
            let woke = tokio::time::timeout(probe, wake.notified()).await.is_ok();
            assert_eq!(woke, i < kicked, "第 {id} 个等待者的驱逐结果不符");
        }
        // 已降到目标值：再次调用不再驱逐
        assert_eq!(hub.evict_waiters(), 0);
    }
}

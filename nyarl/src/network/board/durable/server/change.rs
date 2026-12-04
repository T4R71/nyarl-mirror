//! `Hub::change`：已验签请求对房间的变更与落盘。

use super::*;

impl Hub {
    pub(super) fn change(&self, q: &Request) -> Result<Reply> {
        let dir = self.root.join(&q.room);
        if let Command::Create { owner } = &q.cmd {
            if owner.ed != q.who || owner.room()? != q.room {
                return Err("房间身份无效".into());
            }
            // 房间号不复用：墓碑还在就拒绝建房，客户端拿到 `Dissolved` 后换新密钥重建。
            if let Some(reply) = self.buried(&q.room) {
                return Ok(reply);
            }
            // 状态文件损坏的房间不重建：重建会拿空状态盖掉还能救的数据。
            if let Some(e) = self.damaged(&q.room) {
                return Err(e);
            }
            // 创建也走「先取本房串行锁、再登记」的顺序，避免空快照覆盖并发写入（M25）。
            let io = Arc::new(Mutex::new(()));
            let mut recycled = None;
            {
                let _io = io.lock();
                {
                    let mut all = self.rooms.lock();
                    if all.contains_key(&q.room) {
                        return Ok(Reply::Ok);
                    }
                    // H6a：按创建者计房，同一人最多同时持有 MAX_ROOMS_PER_CREATOR 个未回收房间。
                    if all.values().filter(|s| s.room.owner == q.who).count()
                        >= MAX_ROOMS_PER_CREATOR
                    {
                        return Err("建房配额已满：同一创建者最多同时持有 8 个未回收房间".into());
                    }
                    if all.len() >= MAX_ROOMS {
                        // H6a：撞上限时只回收「确定无用」的房间，活跃房间一律不动。
                        let t = now();
                        let victim = all
                            .iter()
                            .find(|(_, s)| recyclable(&s.room, t, self.retention))
                            .map(|(id, _)| id.clone());
                        let Some(victim) = victim else {
                            return Err("中继房间已满，且没有可回收的空置房间".into());
                        };
                        let old = all.remove(&victim).ok_or("房间不存在")?;
                        self.account(catchup::figures(&old.room), (0, 0));
                        dissolve::bury(&self.tombs, &victim, RECYCLED, t, old.room.owner_seen);
                        recycled = Some((victim, old.io));
                    }
                    let t = now();
                    let r = Room {
                        owner: q.who.clone(),
                        epoch: 0,
                        last: String::new(),
                        members: [q.who.clone()].into(),
                        departed: Default::default(),
                        tickets: Default::default(),
                        seq: 0,
                        queue: vec![],
                        seen: Default::default(),
                        touched: t,
                        owner_seen: t,
                        owner_flush: t,
                    };
                    // 日志卷与 `state.json` 在这里就地建好（建房是冷路径，且登记房间之前必须拿到
                    // 日志句柄）。失败时内存一行不改。
                    let journal = state::create(&dir, &r)?;
                    all.insert(
                        q.room.clone(),
                        Stored {
                            room: r,
                            signal: watch::channel(0).0,
                            io: io.clone(),
                            sink: Sink::Journal(Arc::new(Mutex::new(journal))),
                        },
                    );
                }
            }
            if let Some((victim, victim_io)) = recycled {
                // 回收的空置房间在它自己的串行锁内销毁，不阻塞其它房间。
                let _g = victim_io.lock();
                self.retire(&victim)?;
                eprintln!("已销毁房间（reason={RECYCLED}）：{victim}");
            }
            return Ok(Reply::Ok);
        }
        // 本房句柄：顺序恒为「本房串行锁 → 全局锁」，后续 IO 不再持有全局锁（M25）。
        let io = {
            let all = self.rooms.lock();
            let Some(stored) = all.get(&q.room) else {
                // 有墓碑就是「已解散/已回收」；状态坏掉报「损坏」；都没有才是真不存在。
                if let Some(e) = self.damaged(&q.room) {
                    return Err(e);
                }
                return match self.buried(&q.room) {
                    Some(reply) => Ok(reply),
                    None => Err("房间不存在".into()),
                };
            };
            stored.io.clone()
        };
        let _io = io.lock();
        let mut all = self.rooms.lock();
        let stored = all.get_mut(&q.room).ok_or("房间不存在")?;
        let old_bytes = room_bytes(&stored.room);
        // 房主身份在这里被验证过就算「连上了」：被拒的请求也续命，成员活动不刷新。
        dissolve::touch(&mut stored.room, &q.who);
        let mut r = stored.room.clone();
        let t = now();
        r.prune(t, self.retention);
        let who = &q.who;
        let is_owner = who == &r.owner && r.active(who);
        let mut added = Vec::new();
        match &q.cmd {
            Command::Ticket { tag, ttl_secs } if is_owner && valid_id(tag) => {
                pending::issue(&mut r, tag, *ttl_secs, t)?;
            }
            Command::Dismiss { tag } if is_owner => {
                if r.tickets.remove(tag).is_some() {
                    r.seq = r.seq.wrapping_add(1);
                }
            }
            Command::Join { tag, request } => {
                // 过期票据已经被上一行 `prune` 删掉了；用剪枝前那份记账区分「过期」与「无效」。
                let before = stored.room.tickets.get(tag);
                pending::join(&mut r, before, who, tag, request, t)?;
            }
            Command::Rotate {
                previous,
                token,
                add,
                remove,
                packets,
            } if is_owner && valid_id(token) => {
                if &r.last != token {
                    added = pending::rotate(
                        &mut r,
                        who,
                        *previous,
                        token,
                        add.clone(),
                        remove.clone(),
                        packets,
                    )?;
                }
            }
            Command::Approve {
                who: new,
                previous,
                token,
                packets,
            } if is_owner && valid_id(token) => {
                // 按 `who` 定位票据：房主看到的就是指纹，不必自己记 tag。重放的 token 直接回 Ok。
                if &r.last != token {
                    let tag = pending::claim_of(&r, new, t).ok_or("入群申请不匹配")?;
                    added = pending::rotate(
                        &mut r,
                        who,
                        *previous,
                        token,
                        Some((tag, new.clone())),
                        None,
                        packets,
                    )?;
                }
            }
            Command::Reject { who: new } if is_owner => {
                pending::reject(&mut r, new)?;
            }
            Command::Post { epoch, blob } if r.active(who) => {
                if *epoch != r.epoch || *epoch == 0 {
                    return Err("群成员已变更，请重新发送".into());
                }
                let key = id(blob.as_bytes());
                let digest = fingerprint(blob.as_bytes());
                // 三层去重（裁定 §3）：`seen` 环（8192 条定长环）、队列里还排着的、以及这两层
                // 都不覆盖但还在盘上的 blob——最后一种由内容寻址的文件名自已管，这里只看前两层。
                if r.seen.contains(&digest) || r.queue.iter().any(|i| i.key == key) {
                    return Ok(Reply::Ok);
                }
                r.seen.push(digest);
                let waiting: BTreeSet<Id> = r
                    .members
                    .iter()
                    .filter(|x| *x != who && r.active(x))
                    .cloned()
                    .collect();
                added.push((blob.clone(), waiting, false));
            }
            Command::Ack { key } if r.active(who) => {
                // 同一份内容可能被两条 cell 引用（保留期比内容去重窗口长时的重投）。确认要清掉
                // 所有同 key 的等待位：只清第一条的话，第二条会被反复投给同一个人，客户端只能
                // 一轮轮空确认到它过期。
                for i in r.queue.iter_mut().filter(|i| &i.key == key) {
                    i.waiting.remove(who);
                }
            }
            Command::Depart if r.members.contains(who) => {
                r.departed.insert(who.clone());
            }
            Command::Depart => return Ok(Reply::Removed),
            _ => return Err("操作未获授权".into()),
        }
        r.prune(t, self.retention);
        // H6b：任何被接受的变更都刷新最后活动时间，静置满 1 小时的房间才会被回收。
        r.touched = t;
        let pending: Vec<_> = added
            .into_iter()
            .filter(|(_, waiting, _)| !waiting.is_empty())
            .collect();
        // 控制面两本账（设计 §4.3）：本房额度 = min(单房预算, 全局 25% 里剩下的部分)；撞上就先
        // 按代淘汰 control，不让普通投递去撞 TOTAL_FULL。
        let incoming: u64 = pending
            .iter()
            .filter(|(_, _, control)| *control)
            .map(|(blob, _, _)| blob.len() as u64)
            .sum();
        let others = self
            .used_control
            .load(Ordering::Relaxed)
            .saturating_sub(catchup::figures(&stored.room).1);
        let budget = catchup::B_CONTROL.min((self.total / 4).saturating_sub(others));
        r.evict_control(t, self.retention, budget.saturating_sub(incoming));
        let normal = r.queue.iter().filter(|i| !i.control).count();
        let new_bytes = r.queue.iter().map(|i| i.bytes).sum::<usize>()
            + pending.iter().map(|(blob, _, _)| blob.len()).sum::<usize>();
        let new_room = new_bytes as u64 + claim_bytes(&r);
        // control 不占 MAX_QUEUE 的普通名额，只受控制面预算约束（设计 §4.3）。
        if normal + pending.iter().filter(|(_, _, control)| !*control).count() > MAX_QUEUE
            || new_room > MAX_ROOM_BYTES as u64
        {
            // 这两句话是客户端把分块上传降级成种子直传的判据（board::limits::quota_rejection）
            return Err(crate::network::board::limits::ROOM_FULL.into());
        }
        // M26：全房间总字节超配额就拒绝写入，避免 128 个满房把磁盘吃光。
        if self
            .used
            .load(Ordering::Relaxed)
            .saturating_sub(old_bytes)
            .saturating_add(new_room)
            > self.total
        {
            return Err(crate::network::board::limits::TOTAL_FULL.into());
        }
        let mut blobs = Vec::new();
        for (blob, waiting, control) in pending {
            let key = id(blob.as_bytes());
            let bytes = blob.len();
            blobs.push((key.clone(), blob.as_bytes().to_vec()));
            // control 包按 `created + retention + CONTROL_GRACE`，普通投递按保留期。
            let ttl = if control {
                catchup::catchup_ttl(self.retention)
            } else {
                self.retention
            };
            r.queue.push(Item {
                key,
                epoch: r.epoch,
                control,
                until: t.saturating_add(ttl),
                bytes,
                waiting,
                created: Some(t),
            });
        }
        r.prune(t, self.retention);
        let removed: Vec<Id> = stored
            .room
            .queue
            .iter()
            .filter(|i| !r.queue.iter().any(|n| n.key == i.key))
            .map(|i| i.key.clone())
            .collect();
        // 落盘计划在锁内算（纯 CPU），写盘在锁外：热路径（`Post`/`Ack`）只追加记录，元数据变化
        // （名册、票据、代次、`seen` 环）才换卷。
        let sink = stored.sink.clone();
        let plan = state::plan(&stored.room, &r, self.retention, false, &sink);
        // 内存先不动：落盘成功才换入（写盘失败时内存保持旧状态：人没进群、票也没核销）。
        drop(all);
        // 落盘在全局锁外：先写内容寻址的 blob，再落状态（v7 追加/换卷，降级期整房写回 v6 的
        // `state`）。
        if state::apply_plan(&dir, &sink, plan, &blobs, &removed)?.meta {
            r.owner_flush = r.owner_seen;
        }
        let mut all = self.rooms.lock();
        // `io` 是房间在本进程里的身份：写盘期间房间被回收或重建的，这份状态不属于它。
        let same = all.get_mut(&q.room).filter(|s| Arc::ptr_eq(&s.io, &io));
        let Some(stored) = same else {
            drop(all);
            // 降级期的 `state` 是房间唯一的状态文件，不能因为房间已被回收就当残留删掉。
            if !sink.is_legacy() {
                let _ = fs::remove_file(dir.join("state"));
            }
            return Err("房间不存在".into());
        };
        self.account(catchup::figures(&stored.room), catchup::figures(&r));
        let signal = stored.signal.clone();
        stored.room = r;
        drop(all);
        // 状态已落盘后再唤醒长轮询，被唤醒者读到的文件一定就绪。
        signal.send_modify(|v| *v = v.wrapping_add(1));
        Ok(Reply::Ok)
    }
}

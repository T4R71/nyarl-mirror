//! 连接层：握手验签、长轮询与回复写出。

use super::*;

/// 长轮询心跳（秒）：到点回到循环顶部再 `peek` 一次，不产出回复，只为刷新房主的 `owner_seen`。
const HEARTBEAT: u64 = 60;

/// H13：等待者登记的注销守卫；投递、出错、对端关闭、被驱逐四条退出路径都会摘掉自己。
struct WaiterGuard(Arc<Hub>, u64);
impl Drop for WaiterGuard {
    fn drop(&mut self) {
        self.0.waiters.lock().remove(&self.1);
    }
}

impl Hub {
    pub(super) fn peek(
        &self,
        q: &Request,
    ) -> Result<(Option<Reply>, Option<watch::Receiver<u64>>)> {
        enum Picked {
            Reply(Reply),
            Entry { key: Id, epoch: u64, control: bool },
            Empty,
        }
        // 锁内只做判定与订阅，投递内容在锁外读：慢盘不再拖住其它房间（M25）。
        let (picked, rx) = {
            let mut all = self.rooms.lock();
            let Some(stored) = all.get_mut(&q.room) else {
                // 房间不在：有墓碑回 `Dissolved`，状态坏掉就报「损坏」，都没有才是真不存在。
                if let Some(e) = self.damaged(&q.room) {
                    return Err(e);
                }
                return match self.buried(&q.room) {
                    Some(reply) => Ok((Some(reply), None)),
                    None => Err("房间不存在".into()),
                };
            };
            // 房主的每次 peek（含长轮询里 60 秒心跳回来的那次）都证明「它连上了」。
            dissolve::touch(&mut stored.room, &q.who);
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
            let picked = if let Command::Pending { have } = &q.cmd {
                // 房主的待批队列：`have` 与自己看到的一致就挂起，不一致（或首次）立刻给全量。
                if who != &r.owner {
                    Picked::Reply(Reply::Error("操作未获授权".into()))
                } else if matches!(have, Some(h) if *h == r.seq) {
                    Picked::Empty
                } else {
                    let (items, invites) = pending::view(r, now());
                    Picked::Reply(Reply::Pending {
                        seq: r.seq,
                        items,
                        invites,
                    })
                }
            } else if !r.active(who) {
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
                .find(|i| i.waiting.contains(who) && i.until > now())
            {
                Picked::Entry {
                    key: i.key.clone(),
                    epoch: i.epoch,
                    control: i.control,
                }
            } else if who == &r.owner {
                if let Some(x) = r.departed.iter().find(|x| *x != who) {
                    Picked::Reply(Reply::Departure { who: x.clone() })
                } else if let Some((tag, member, request)) = pending::legacy(r, now()) {
                    // 只给旧格式（600 秒）票据走这条通道：旧客户端只认 `Reply::Join`，硬拒等于
                    // 把「旧房主 + 新中继」锁死（不硬拒、不再互踢）。新票据一律走 `Pending`。
                    Picked::Reply(Reply::Join {
                        tag,
                        who: member,
                        request,
                        old: true,
                    })
                } else {
                    Picked::Empty
                }
            } else {
                Picked::Empty
            };
            (picked, Some(stored.signal.subscribe()))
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
}

pub(in crate::network::board) async fn serve(
    stream: &mut Box<dyn crate::network::endpoint::AsyncStream>,
    hub: Arc<Hub>,
) -> Result<()> {
    let challenge = nonce();
    let q: Request = tokio::time::timeout(super::super::super::LIMIT, async {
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
    let long_poll = matches!(
        q.cmd,
        Command::Next | Command::NextAfter { .. } | Command::Pending { .. }
    );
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
        let mut heartbeat = tokio::time::interval(Duration::from_secs(HEARTBEAT));
        loop {
            let h = hub.clone();
            let request = q.clone();
            let (reply, changed) = tokio::task::spawn_blocking(move || h.peek(&request)).await??;
            if let Some(reply) = reply {
                return Ok(Some(reply));
            }
            if evicted {
                // 被驱逐后确认确实无消息：关闭连接，把连接许可让给新连接。
                return Ok(None);
            }
            // 没有订阅说明房间已经不在了：干净关闭，客户端重连即拿到墓碑。
            let Some(mut changed) = changed else {
                return Ok(None);
            };
            tokio::select! {
                // 房间被摘掉时 sender 已 drop：不报内部错，回到循环顶部再 peek 一次（命中墓碑
                // 就是 `Dissolved`），仍无房间则下一轮干净关闭。
                r = changed.changed() => { if r.is_err() { continue; } }
                _ = heartbeat.tick() => {}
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
    tokio::time::timeout(super::super::super::LIMIT, write_json(stream, &reply)).await??;
    Ok(())
}

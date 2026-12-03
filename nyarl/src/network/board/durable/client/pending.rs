//! 房主侧的待批申请：`/pending` 列队、`/approve` 批准、`/reject` 拒绝。
//!
//! 中继是队列的权威，所以每次都现取一份（`Pending{have: None}`），本地不缓存、不落盘。
//! 批准与拒绝都按申请设备（1 起的序号或指纹前缀）定位；失败只报一行，不结束房主会话。

use super::*;

impl<F: FnMut(Ev)> Chat<'_, F> {
    /// 房主的待批列表：每行带申请设备 `who`、指纹短码 `short`、申请与到期时刻，
    /// 外加未使用的邀请码。界面想自己排版就调这个；`have: None` 每次都现取一份全量。
    pub(super) async fn waiting(&self) -> Result<Vec<Waiting>> {
        match rpc(&self.d, Command::Pending { have: None }).await? {
            Reply::Pending { items, .. } => Ok(items),
            _ => Err("中继回复无效".into()),
        }
    }

    /// `/pending`：序号、指纹短码、已等待多久、还剩多久。
    pub(super) async fn list_pending(&mut self) -> Result<()> {
        let items = self.waiting().await?;
        if items.is_empty() {
            (self.emit)(Ev::Info("没有待批的加入申请".into()));
            return Ok(());
        }
        let now = now();
        for (i, item) in items.iter().enumerate() {
            let waited = now.saturating_sub(item.claimed_at);
            let left = item.expires_at.saturating_sub(now);
            let old = if item.old {
                "（旧版邀请码）"
            } else {
                ""
            };
            (self.emit)(Ev::Info(format!(
                "{}) {} 已等待 {waited} 秒 · 剩 {left} 秒{old}",
                i + 1,
                item.short
            )));
        }
        (self.emit)(Ev::Info(
            "批准 /approve 序号 · 拒绝 /reject 序号（拒绝即作废那张邀请码）".into(),
        ));
        Ok(())
    }

    /// `/approve` / `/reject`：`arg` 是 1 起的序号，或申请设备的指纹前缀。
    pub(super) async fn decide(&mut self, approve: bool, arg: &str) -> Result<()> {
        let items = self.waiting().await?;
        let picked = match arg.parse::<usize>() {
            Ok(n) if (1..=items.len()).contains(&n) => Some(n - 1),
            Ok(_) => None,
            Err(_) => items.iter().position(|i| i.who.starts_with(arg)),
        };
        let Some(item) = picked.map(|i| items[i].clone()) else {
            return Err("没有匹配的待批申请（先 /pending 看列表）".into());
        };
        if !approve {
            return match rpc(
                &self.d,
                Command::Reject {
                    who: item.who.clone(),
                },
            )
            .await
            {
                Ok(Reply::Ok) => {
                    // 中继已经把这批票作废：本地也别再留着，免得它被当成还能用的码。
                    if let Some(a) = self.d.admin.as_mut() {
                        a.tickets.remove(&item.tag);
                        self.store.save(&self.d)?;
                    }
                    (self.emit)(Ev::Info(format!("已拒绝 {}，该邀请码作废", item.short)));
                    Ok(())
                }
                Ok(_) => Err("中继回复无效".into()),
                Err(e) => Err(format!("拒绝失败：{e}").into()),
            };
        }
        let d = &mut self.d;
        // 本地那张邀请码是唯一能解开申请正文的钥匙：解不开就只给「拒绝」，绝不悄悄放行。
        let opened = d
            .admin
            .as_ref()
            .and_then(|a| a.tickets.get(&item.tag))
            .and_then(|(invite, _)| cipher::open_request(&item.request, invite, &item.who).ok());
        let Some(j) = opened else {
            (self.emit)(Ev::Problem(format!(
                "无法核验 {} 的申请（可能伪造），只能拒绝",
                item.short
            )));
            return Ok(());
        };
        d.prepare(Some((item.tag.clone(), j)), None)?;
        self.store.save(d)?;
        let cmd = d
            .admin
            .as_ref()
            .and_then(|a| a.txn.as_ref())
            .map(|txn| txn.cmd.clone());
        let Some(Command::Rotate {
            previous,
            token,
            packets,
            ..
        }) = cmd
        else {
            return Err("缺少成员变更".into());
        };
        let sent = rpc(
            d,
            Command::Approve {
                who: item.who.clone(),
                previous,
                token,
                packets,
            },
        )
        .await;
        match sent {
            Ok(Reply::Ok) => {
                let a = d.admin.as_mut().unwrap();
                let txn = a.txn.take().unwrap();
                a.tickets.remove(&item.tag);
                a.members = txn.next;
                self.store.save(d)?;
                (self.emit)(Ev::Info(format!("已批准 {}，成员已更新", item.short)));
            }
            Ok(_) => (self.emit)(Ev::Problem("中继回复无效".into())),
            Err(e) => {
                // 批准失败不结束会话：清掉没落定的变更，报一行，刷新列表即可重试。
                d.admin.as_mut().unwrap().txn = None;
                self.store.save(d)?;
                (self.emit)(Ev::Problem(format!("批准失败：{e}")));
            }
        }
        Ok(())
    }
}

//! 本机报过的卡片：一张只记 cid 与展示名的小账，落在房间根目录的 `<room>.offers`。
//!
//! 卡片表（`pipe::seed::Cards`）与本机账（`Pulls::mine`）都只在内存里，进程一退就没了；中继上
//! 那张卡片却还能活 24 h。于是重启后的用户会看到一张自己报的卡，点下载却没人接 —— 本账就是
//! 为了在启动时把它们撤回（见 `Pulls::stale_cards`）。
//!
//! 为什么是「撤回」而不是「重新发布」：发布一张卡片要先扫完整份文件算清单（最多 64 GiB，
//! 启动时做等于几分钟的阻塞 IO），或者另存一份最多几 MiB 的清单并用 mtime/大小防它过期 ——
//! 后者一旦判断失误，用户拿到的就是「校验失败」，正是这次要消掉的症状。撤回是 O(1)，账上
//! 只有 cid 与名字，也没有可以过期的内容。

use super::*;
use std::fs;
use std::io::Write;

/// 一条旧卡片：cid 必填，名字只用来在提示里指认是哪份文件。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    cid: String,
    name: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Stored {
    offers: Vec<Record>,
}

/// 一张账：`path` 为 None 时只活在内存里（没有磁盘根目录的单测）。
pub(super) struct Ledger {
    path: Option<PathBuf>,
    entries: Vec<Record>,
}

impl Ledger {
    /// 没有磁盘落点时用：不读、不写，行为与旧版一致。
    pub(super) fn none() -> Self {
        Self {
            path: None,
            entries: Vec::new(),
        }
    }

    /// 读本房间的账。文件不在、读不了、写坏了都按空账处理：一条都撤不掉也不该挡住进房间。
    pub(super) fn load(root: &Path, room: [u8; 32]) -> Self {
        let path = root.join(format!("{}.offers", id_hex(&room)));
        let entries = fs::read(&path)
            .ok()
            .and_then(|bytes| parse::<Stored>(&bytes).ok())
            .map(|stored| stored.offers)
            .unwrap_or_default();
        Self {
            path: Some(path),
            entries,
        }
    }

    /// 记一张刚报出去的卡片。写盘失败照样返回错误，让调用方决定要不要继续报。
    pub(super) fn add(&mut self, cid: &str, name: &str) -> Result<()> {
        match self.entries.iter_mut().find(|each| each.cid == cid) {
            Some(record) => record.name = name.to_owned(),
            None => self.entries.push(Record {
                cid: cid.to_owned(),
                name: name.to_owned(),
            }),
        }
        self.flush()
    }

    /// 卡片已经撤掉了（用户撤、中继上撤、或本次启动撤回成功）：从账上划掉。
    pub(super) fn remove(&mut self, cid: &str) -> Result<()> {
        let before = self.entries.len();
        self.entries.retain(|each| each.cid != cid);
        if self.entries.len() == before {
            return Ok(());
        }
        self.flush()
    }

    /// 上次留下的卡片（cid, 展示名）：启动时要一条条撤回。
    pub(super) fn pending(&self) -> Vec<(String, String)> {
        self.entries
            .iter()
            .map(|each| (each.cid.clone(), each.name.clone()))
            .collect()
    }

    fn flush(&self) -> Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let dir = path.parent().ok_or("无效目录")?;
        let mut file = tempfile::Builder::new()
            .prefix(".offers.pending-")
            .tempfile_in(dir)?;
        crate::file_permissions::restrict_to_owner(file.path())?;
        file.write_all(&json(&Stored {
            offers: self.entries.clone(),
        })?)?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: [u8; 32] = [3; 32];

    #[test]
    fn a_restart_sees_what_the_last_session_offered() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::load(dir.path(), ROOM);
        assert!(ledger.pending().is_empty());
        ledger.add("aa", "大文件.iso").unwrap();
        ledger.add("bb", "另一个.bin").unwrap();
        // 重新打开：账还在，连展示名一起
        let ledger = Ledger::load(dir.path(), ROOM);
        assert_eq!(
            ledger.pending(),
            vec![
                ("aa".to_string(), "大文件.iso".to_string()),
                ("bb".to_string(), "另一个.bin".to_string())
            ]
        );
    }

    #[test]
    fn removing_a_card_rewrites_the_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = Ledger::load(dir.path(), ROOM);
        ledger.add("aa", "a").unwrap();
        ledger.add("bb", "b").unwrap();
        ledger.remove("aa").unwrap();
        let left = |dir: &Path| -> Vec<String> {
            Ledger::load(dir, ROOM)
                .pending()
                .into_iter()
                .map(|(cid, _)| cid)
                .collect()
        };
        assert_eq!(left(dir.path()), vec!["bb"]);
        // 撤一条不在账上的：不报错，也不改写
        ledger.remove("cc").unwrap();
        assert_eq!(left(dir.path()), vec!["bb"]);
    }

    #[test]
    fn each_room_keeps_its_own_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let mut one = Ledger::load(dir.path(), ROOM);
        one.add("aa", "a").unwrap();
        assert!(Ledger::load(dir.path(), [4; 32]).pending().is_empty());
    }

    #[test]
    fn a_broken_ledger_is_treated_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{}.offers", id_hex(&ROOM)));
        fs::write(&path, b"not json").unwrap();
        let mut ledger = Ledger::load(dir.path(), ROOM);
        assert!(ledger.pending().is_empty());
        // 还能接着写：坏文件被下一次 flush 覆盖
        ledger.add("aa", "a").unwrap();
        assert_eq!(Ledger::load(dir.path(), ROOM).pending().len(), 1);
    }

    #[test]
    fn no_disk_root_means_no_persistence() {
        let mut ledger = Ledger::none();
        ledger.add("aa", "a").unwrap();
        assert_eq!(ledger.pending(), vec![("aa".to_string(), "a".to_string())]);
        ledger.remove("aa").unwrap();
        assert!(ledger.pending().is_empty());
    }
}

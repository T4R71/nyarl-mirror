//! 房间被解散之后的本机副本清除（`scratch/next/room-dissolve.md` §2.5）。
//!
//! 顺序固定：先落 `<id>.wipe` 标记，再删 `.room` 与 `.parts/`，最后删标记。任何一步失败都
//! 留标记，下次 `session()` 启动时 [`retry_pending`] 接着删——重试不需要另外的队列。
//! 删除一律按「目标不存在即成功」实现，所以重复收到同一条解散通知只有第一次有副作用。
//!
//! 不动的东西：`<id>.lock`（进程正持有句柄，删也删不掉，`Store::open` 会复用同一个文件）、
//! `downloads/` 与用户另存出去的文件（那是用户的文件，不是房间数据）。

use super::*;
use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

/// 清除标记的后缀：`<房间根>/<id>.wipe`。
const MARKER: &str = ".wipe";
/// 续传目录的后缀：与 `pipe/state.rs · SUFFIX` 同一个值，那边建、这边删。
const PARTS: &str = ".parts";

/// 标记文件的位置。
fn marker(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}{MARKER}"))
}

/// 先落标记再删文件：删到一半崩溃（或被另一个进程占着）时，下次启动靠它接着删。
///
/// 标记写不下去也照样删（密钥优先于整洁），只留一行 stderr。
fn mark(path: &Path, reason: &str) -> bool {
    let note = format!("{} {reason}\n", now());
    let written = fs::File::create(path).and_then(|mut file| {
        file.write_all(note.as_bytes())?;
        file.sync_all()
    });
    match written {
        Ok(()) => true,
        Err(error) => {
            eprintln!("房间清除标记写不下去（{}）：{error}", path.display());
            false
        }
    }
}

/// 「目标本来就不在」也算删成功：重复清除因此是幂等的。
fn gone(result: std::io::Result<()>) -> bool {
    !matches!(result, Err(error) if error.kind() != std::io::ErrorKind::NotFound)
}

/// 删掉一个房间的本机副本（`<id>.room` / `<id>/` + `<id>.parts/`），返回是否删干净。
///
/// `false` 表示还有东西没删掉：标记留着，下次启动重跑一遍。
pub(super) fn purge(dir: &Path, id: &str, reason: &str) -> bool {
    let flag = marker(dir, id);
    mark(&flag, reason);
    // 三个目标各删各的：一个被占住也要把别的删掉，剩下的靠标记下次再来。
    // 旧布局是整份 `<id>.room`，新布局是整个房间目录 `<id>/`（设计 §3.1）。
    let room = gone(fs::remove_file(dir.join(format!("{id}.room"))));
    let split = gone(fs::remove_dir_all(dir.join(id)));
    let parts = gone(fs::remove_dir_all(dir.join(format!("{id}{PARTS}"))));
    if room && split && parts {
        // 标记本身删不掉不算残留：下次启动会重跑一遍，那时两个目标都已不存在
        let _ = fs::remove_file(&flag);
        return true;
    }
    false
}

/// 在给定目录上接着删上次没删完的房间：扫 `*.wipe`，逐个重跑 [`purge`]。
///
/// 返回仍然没删干净的那些（已经写成给人看的一句话），由调用方报出去。
pub(super) fn retry_in(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut left = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|n| n.strip_suffix(MARKER)) else {
            continue;
        };
        if !valid_id(id) {
            continue;
        }
        if !purge(dir, id, OWNER_ABSENT) {
            left.push(format!("房间 {id} 的本机副本还没删干净，下次启动继续清理"));
        }
    }
    left
}

/// 真实房间根上的 [`retry_in`]：`session()` 启动时调一次。
///
/// 两种布局各扫一遍（旧 `rooms-v6`、新 `rooms-v7`）：清除标记写在房间数据所在的根上。
pub(super) fn retry_pending() -> Vec<String> {
    [
        super::super::local::root(),
        super::super::local::split_root(),
    ]
    .into_iter()
    .flatten()
    .flat_map(|dir| retry_in(&dir))
    .collect()
}

/// 收到 `Reply::Dissolved{reason}` 的收尾：`owner_absent` 清掉本机副本，其余只提示。
///
/// 返回会话结束的文案。三端都已经把会话错误串显示给用户（GUI / Android 同一个通道），
/// 所以不需要为它新增 `BoardEvent` 变体。
pub(super) fn ending(dir: &Path, id: &str, reason: &str) -> String {
    match reason {
        OWNER_ABSENT => {
            if purge(dir, id, reason) {
                "房间已解散：房主长期未上线（本机副本已删除）".to_owned()
            } else {
                "房间已解散：房主长期未上线（本机副本可能残留，下次启动继续清理）".to_owned()
            }
        }
        // 1 小时空置回收比 14 天的承诺激进得多：只提示，本机副本留着由用户自己决定
        RECYCLED => "房间已被中继回收".to_owned(),
        other => format!("房间已失效：{other}"),
    }
}

impl<F: FnMut(Ev)> Chat<'_, F> {
    /// 房间被解散（或回收）：按 `reason` 决定要不要清掉本机副本，然后用一条人话结束会话。
    pub(super) fn dissolved(&self, reason: &str) -> Result<()> {
        Err(ending(self.store.dir(), &self.d.room, reason).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一个 `valid_id` 认的房间 id。
    fn room(seed: u8) -> String {
        format!("{seed:02x}").repeat(32)
    }

    /// 造一份「房间根」：`<id>.room` 与 `<id>.parts/<cid>.part`。
    fn planted(dir: &Path, id: &str) {
        fs::write(dir.join(format!("{id}.room")), b"state").unwrap();
        let parts = dir.join(format!("{id}{PARTS}"));
        fs::create_dir_all(&parts).unwrap();
        fs::write(parts.join("cid.part"), b"half").unwrap();
    }

    /// 解散之后本机副本全消失；同一件事再做一次没有副作用（幂等）。
    #[test]
    fn a_dissolved_room_loses_its_local_copy_and_stays_gone() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let id = room(0x11);
        planted(dir, &id);
        assert!(purge(dir, &id, OWNER_ABSENT), "第一次就该删干净");
        for name in [
            format!("{id}.room"),
            format!("{id}{PARTS}"),
            format!("{id}{MARKER}"),
        ] {
            assert!(!dir.join(&name).exists(), "{name} 删完之后不该还留着");
        }
        assert!(purge(dir, &id, OWNER_ABSENT), "重复清除同样算干净");
        assert!(
            !dir.join(format!("{id}{MARKER}")).exists(),
            "幂等，不留标记"
        );
    }

    /// 删不掉的房间留标记，下次启动接着删；删干净之后标记才消失。
    #[test]
    fn an_unfinishable_erase_keeps_the_marker_and_the_next_start_finishes_it() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let id = room(0x22);
        planted(dir, &id);
        // 占住 `<id>.room`：`remove_file` 对目录一律失败，模拟「另一个进程正开着这个房间」
        let state = dir.join(format!("{id}.room"));
        fs::remove_file(&state).unwrap();
        fs::create_dir_all(state.join("busy")).unwrap();
        assert!(!purge(dir, &id, OWNER_ABSENT), "删不掉的房间不能报干净");
        assert!(dir.join(format!("{id}{MARKER}")).exists(), "标记必须留着");
        assert!(!dir.join(format!("{id}{PARTS}")).exists(), "能删的照样删掉");
        let left = retry_in(dir);
        assert_eq!(left.len(), 1, "启动时还要报一句没删干净");
        assert!(left[0].contains("本机副本"), "{}", left[0]);
        // 占用解除之后，下一次启动把它删干净
        fs::remove_dir_all(&state).unwrap();
        assert!(retry_in(dir).is_empty(), "重跑一次就该干净");
        assert!(!state.exists(), "房间状态要删掉");
        assert!(!dir.join(format!("{id}{MARKER}")).exists(), "标记跟着清掉");
    }

    /// 两种原因的后果与文案分开：`owner_absent` 删本机副本，`recycled` 只提示。
    #[test]
    fn only_a_dissolved_owner_erases_the_local_copy() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let id = room(0x33);
        planted(dir, &id);
        assert_eq!(ending(dir, &id, RECYCLED), "房间已被中继回收");
        assert!(
            dir.join(format!("{id}.room")).exists(),
            "回收不删本机副本：1 小时的规则不该销毁用户密钥"
        );
        let text = ending(dir, &id, OWNER_ABSENT);
        assert!(text.starts_with("房间已解散：房主长期未上线"), "{text}");
        assert!(!dir.join(format!("{id}.room")).exists(), "解散要删本机副本");
    }
}

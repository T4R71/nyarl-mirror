//! v6 → v7 迁移：旧 `.room` 解成 新布局的三件套（设计 §5.1、§8）。
//!
//! 顺序固定，任何一步失败都只剩旧文件：
//!
//! 1. 把旧 `.room` 解出来（读不到 / 解不开就到此为止）；
//! 2. 在 `<v7>/.migrate-<id>/` 里摆出 `epoch-1.bin` + `state-1.json` + `journal-1.log`
//!    （暂存目录与最终目录同一个父目录，最后一步的改名不跨目录）；
//! 3. 自检：按载入路径把这份状态重新装一遍，与旧文件逐字节比 JSON；
//! 4. 改名成 `<v7>/<id>/`（这一刻起 v7 能开）；
//! 5. 旧文件改名成 `<id>.room.v6` 永久保留（决策 4，一个房间约 80 KB）。
//!
//! 失败：删掉暂存目录，旧文件原样不动，调用方退回旧路径读；返回的错误里带着旧文件路径。

use super::super::journal::{self, Expect, Record};
use super::super::local::{atomic, protect};
use super::super::{json, parse, Result};
use super::journal::Log;
use super::layout::read_epoch;
use super::{Disk, Saved};
use sha2::Digest as _;
use std::{fs, path::Path};
use zeroize::Zeroizing;

/// 把 `legacy` 迁成 `parent/<id>/`。`parent` 是新布局的房间根（`rooms-v7`）。
pub(in crate::network::board::durable) fn run(
    legacy: &Path,
    parent: &Path,
    id: &str,
) -> Result<()> {
    let fail = |reason: String| -> super::super::Error {
        format!(
            "房间资料迁移失败（旧文件仍在 {}）：{reason}",
            legacy.display()
        )
        .into()
    };
    let bytes = fs::read(legacy).map_err(|e| fail(format!("读不到旧文件：{e}")))?;
    let mut disk: Disk = parse(&protect(&Zeroizing::new(bytes), false)?)
        .map_err(|e| fail(format!("旧文件解不开：{e}")))?;
    // 待确认位不落盘（设计 §3.6）：迁移后它本来就不在，自检也不拿它比
    disk.ack = None;
    let staging = parent.join(format!(".migrate-{id}"));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|e| fail(format!("建不了暂存目录：{e}")))?;
    crate::file_permissions::restrict_to_owner(&staging)
        .map_err(|e| fail(format!("暂存目录权限收不紧：{e}")))?;
    let built = build(&staging, &disk).and_then(|()| check(&staging, &disk));
    if let Err(error) = built {
        let _ = fs::remove_dir_all(&staging);
        return Err(fail(error.to_string()));
    }
    // 落位：新目录先就位（任何时刻都有一份能开），再收拾旧文件
    let room = parent.join(id);
    if room.exists() {
        if has_state(&room) {
            // 上一次迁移只差改名：新的已经在，旧文件按决策 4 改名保留
            let _ = fs::remove_dir_all(&staging);
            return retire(legacy);
        }
        fs::remove_dir_all(&room).map_err(|e| fail(format!("清不掉半截房间目录：{e}")))?;
    }
    fs::rename(&staging, &room).map_err(|e| fail(format!("新目录就位失败：{e}")))?;
    retire(legacy)
}

/// 迁移完之后的收尾：`<id>.room` → `<id>.room.v6`，永不删除（决策 4）。
///
/// 改名失败只报错不删旧文件：旧文件是唯一还能开的那一份。
pub(in crate::network::board::durable) fn retire(legacy: &Path) -> Result<()> {
    if !legacy.exists() {
        return Ok(());
    }
    let kept = legacy.with_extension("room.v6");
    if kept.exists() {
        // 已经留过一份：旧文件留着不动（用户可能还要拿它回滚）
        return Ok(());
    }
    fs::rename(legacy, &kept)
        .map_err(|e| format!("旧文件 {} 改名失败：{e}", legacy.display()).into())
}

/// 新布局的房间目录里已经有快照了吗。
fn has_state(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .strip_prefix("state-")
                .is_some_and(|rest| rest.ends_with(".json"))
        })
    })
}

/// 摆出新布局的三件套（代数 1）。
fn build(dir: &Path, disk: &Disk) -> Result<()> {
    let (blob, meta) = match &disk.epoch {
        Some(epoch) => {
            let (meta, blob) = epoch.split()?;
            (Some(blob), Some(meta))
        }
        None => (None, None),
    };
    let epoch_seq = if meta.is_some() { 1 } else { 0 };
    let len = blob.as_ref().map_or(0, |bytes| bytes.len() as u64);
    let sha = blob.as_deref().map(sha256).unwrap_or_default();
    if let Some(bytes) = &blob {
        write(&dir.join("epoch-1.bin"), bytes)?;
    }
    let (mut saved, _) = Saved::of(disk)?;
    saved.stamp(1, epoch_seq, len, hex::encode(sha));
    let sealed = protect(&Zeroizing::new(json(&saved)?), true)?;
    write(&dir.join("state-1.json"), &sealed)?;
    let mut log = Log::create(
        &dir.join("journal-1.log"),
        super::super::journal::Header {
            base_seq: 1,
            epoch: disk.n(),
        },
    )?;
    log.append(&Record::Commit {
        upto_seq: 0,
        upto_len: 0,
    })?;
    log.sync()?;
    Ok(())
}

/// 自检：按载入路径重新装一遍，与旧文件逐字段比。
///
/// 比的是整份 `Disk` 的 JSON：`seen` 环、名册、票据、代次都在里面，装回来不一样就说明
/// 迁移丢了东西，宁可退回旧路径也不落位。
fn check(dir: &Path, want: &Disk) -> Result<()> {
    let saved: Saved = parse(&protect(&fs::read(dir.join("state-1.json"))?, false)?)?;
    saved.check()?;
    let (epoch_seq, len, sha) = saved.epoch_ref();
    let sha = sha.to_owned();
    let blob = if saved.has_epoch() {
        Some(read_epoch(
            &dir.join(format!("epoch-{epoch_seq}.bin")),
            len,
            &sha,
        )?)
    } else {
        None
    };
    let state = saved.into_disk(blob.as_deref())?;
    state.verify()?;
    let bytes = fs::read(dir.join("journal-1.log"))?;
    let (records, cut) = journal::scan(
        &bytes,
        Expect {
            base_seq: 1,
            epoch: state.n(),
        },
    )?;
    if cut.is_some()
        || !records
            .iter()
            .any(|record| matches!(record, Record::Commit { .. }))
    {
        return Err("新日志卷没写完".into());
    }
    if json(&state)? != json(want)? {
        return Err("自检不一致：装回来的状态与旧文件不同".into());
    }
    Ok(())
}

/// sha256：与 `state-1.json` 里记的那份一致才算完整。
fn sha256(bytes: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(bytes).into()
}

/// 测试钩子：让 `state-1.json` 的落盘假装撞上 EACCES。
#[cfg(test)]
static DENY_STATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(super) fn deny_state_write(deny: bool) {
    DENY_STATE.store(deny, std::sync::atomic::Ordering::Relaxed);
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(test)]
    if DENY_STATE.load(std::sync::atomic::Ordering::Relaxed)
        && path.to_string_lossy().ends_with(".json")
    {
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
    }
    atomic(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::board::durable::client::{tests::boarded_pair, Store};

    /// 暂存/落位/失败回落的用例改的都是同一批全局钩子（`DENY_STATE`）：一个个跑。
    fn guard() -> std::sync::MutexGuard<'static, ()> {
        static HOOKS: std::sync::Mutex<()> = std::sync::Mutex::new(());
        HOOKS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 一份两人房的现场存成旧 `.room`，迁移后照样能开、能发、能收。
    #[test]
    fn a_v6_file_becomes_a_v7_room_and_keeps_the_old_file() {
        let _guard = guard();
        let (owner, member) = boarded_pair();
        let room = member.room.clone();
        let dir = tempfile::tempdir().unwrap();
        Store::at(dir.path(), &room)
            .unwrap()
            .plant_legacy(&member)
            .unwrap();
        let legacy = dir.path().join(format!("{room}.room"));
        assert!(legacy.is_file());

        let store = Store::at(dir.path(), &room).unwrap();
        assert!(
            store.take_note().is_none(),
            "正常迁移不该留提示：{}",
            dir.path().display()
        );
        let back = store.load().unwrap();
        assert_eq!(back.room, room);
        assert_eq!(
            serde_json::to_vec(&back).unwrap(),
            serde_json::to_vec(&member).unwrap(),
            "迁移前后状态逐字段一致（seen 环也在里面）"
        );
        // 新布局落位，旧文件改名保留
        let room_dir = dir.path().join(&room);
        assert!(room_dir.join("state-1.json").is_file(), "新快照应当就位");
        assert!(room_dir.join("epoch-1.bin").is_file(), "本代凭据应当就位");
        assert!(room_dir.join("journal-1.log").is_file(), "配套日志应当就位");
        assert!(!legacy.exists(), "旧文件应当改名");
        assert!(
            dir.path().join(format!("{room}.room.v6")).is_file(),
            "旧文件按决策 4 永久保留"
        );
        // 能发：沿真实发送路径打一条，记进日志
        let mut disk = back;
        let counter = disk.epoch.as_ref().unwrap().encrypt_counter().unwrap();
        let blob = disk
            .epoch
            .as_mut()
            .unwrap()
            .post(&disk.keys, &disk.room, "", b"migrated")
            .unwrap();
        store.reserve_send(&disk, disk.n(), counter).unwrap();
        // 能收：对方解出同一条
        let other = owner;
        let mut other_disk = other;
        let got = other_disk
            .epoch
            .as_mut()
            .unwrap()
            .read(&other_disk.room, other_disk.owner.as_ref().unwrap(), &blob)
            .unwrap();
        assert_eq!(&got.data[..], b"migrated");
        // 幂等：再开一次不会又迁一遍
        drop(store);
        let again = Store::at(dir.path(), &room).unwrap();
        assert!(again.take_note().is_none());
        assert_eq!(again.load().unwrap().room, room);
    }

    /// 迁移失败（state 落盘 EACCES）：旧文件仍在、旧路径照样能开，错误信息带旧文件路径。
    #[test]
    fn a_failed_state_write_keeps_the_old_file_and_the_old_path() {
        let _guard = guard();
        let (_, member) = boarded_pair();
        let room = member.room.clone();
        let dir = tempfile::tempdir().unwrap();
        Store::at(dir.path(), &room)
            .unwrap()
            .plant_legacy(&member)
            .unwrap();
        let legacy = dir.path().join(format!("{room}.room"));

        deny_state_write(true);
        let store = Store::at(dir.path(), &room).unwrap();
        deny_state_write(false);
        let note = store.take_note().expect("迁移失败要留下提示");
        assert!(
            note.contains(&legacy.display().to_string()),
            "错误信息要带出旧文件路径：{note}"
        );
        assert!(note.contains("迁移失败"), "{note}");
        assert!(legacy.is_file(), "旧文件必须原样留着");
        assert!(
            !dir.path().join(&room).join("state-1.json").exists(),
            "失败的暂存目录要清掉，别留半截快照"
        );
        // 旧路径能开：读出来的还是那一份
        let back = store.load().unwrap();
        assert_eq!(
            serde_json::to_vec(&back).unwrap(),
            serde_json::to_vec(&member).unwrap()
        );
        // 旧路径还能写：迁移失败后照样整份落盘
        store.save(&back).unwrap();
        assert!(legacy.is_file(), "旧布局照旧写那个整份文件");
        drop(store);
        // 下一次启动接着迁：旧文件还在，迁完才改名
        let retry = Store::at(dir.path(), &room).unwrap();
        assert!(retry.take_note().is_none(), "第二次迁移应当成功");
        assert!(dir.path().join(&room).join("state-1.json").is_file());
        assert!(dir.path().join(format!("{room}.room.v6")).is_file());
    }

    /// 第 7 步的验收：拿 `target/room6-manual` 下的真样本迁一次。
    ///
    /// 真样本只在开发机上（`target/` 不入库）：没有就跳过，不把仓库里的测试变成环境依赖。
    #[test]
    fn the_real_v6_sample_migrates_and_still_works() {
        let _guard = guard();
        let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/room6-manual");
        let Some((owner_id, owner_src)) = first_room(&sample.join("owner/rooms-v6")) else {
            println!("跳过：{} 下没有真样本", sample.display());
            return;
        };
        let Some((member_id, member_src)) = first_room(&sample.join("member/rooms-v6")) else {
            println!("跳过：{} 下没有 member 样本", sample.display());
            return;
        };
        assert_eq!(owner_id, member_id, "两个样本应当是同一个房间");
        let id = owner_id;
        let owner_dir = tempfile::tempdir().unwrap();
        let member_dir = tempfile::tempdir().unwrap();
        for (dir, src) in [(&owner_dir, &owner_src), (&member_dir, &member_src)] {
            fs::copy(src, dir.path().join(format!("{id}.room"))).unwrap();
        }
        let owner_store = Store::at(owner_dir.path(), &id).unwrap();
        assert!(owner_store.take_note().is_none(), "房主样本迁移应当成功");
        let mut owner = owner_store.load().unwrap();
        let member_store = Store::at(member_dir.path(), &id).unwrap();
        assert!(member_store.take_note().is_none(), "成员样本迁移应当成功");
        let mut member = member_store.load().unwrap();
        assert!(owner.epoch.is_some() && member.epoch.is_some());
        assert_eq!(owner.n(), member.n(), "两个样本应当在同一代");
        // 旧文件都改名保留下来了
        for dir in [&owner_dir, &member_dir] {
            assert!(dir.path().join(format!("{id}.room.v6")).is_file());
        }
        // 能发：沿真实发送路径打一条，并写下 Send 记录
        //
        // 真样本停在装房间密钥（op 1）之前：那时内容消息会被 fail-closed 拦住，
        // 改走控制帧那条 MLS 路径——同样是一次真加解密，不伪造房间密钥。
        let keyed = owner
            .epoch
            .as_ref()
            .is_some_and(|epoch| epoch.has_room_key());
        println!(
            "真样本：代次 {}，房间密钥{}装",
            owner.n(),
            if keyed { "已" } else { "未" }
        );
        let counter = owner.epoch.as_ref().unwrap().encrypt_counter().unwrap();
        let blob = if keyed {
            owner
                .epoch
                .as_mut()
                .unwrap()
                .post(&owner.keys, &owner.room, "", b"migrated-sample")
                .unwrap()
        } else {
            owner
                .epoch
                .as_mut()
                .unwrap()
                .post_control(&owner.keys, &owner.room, b"migrated-sample")
                .unwrap()
        };
        owner_store
            .reserve_send(&owner, owner.n(), counter)
            .unwrap();
        // 能收：成员解出同一条，记进 seen 与日志
        let payload = member
            .deliver(&member_store, member.n(), &blob)
            .expect("迁移后的成员应当解得开房主这条消息")
            .expect("这是第一次读到它");
        assert_eq!(&payload.data[..], b"migrated-sample");
        member_store.persist_ack(&member).unwrap();
        // ack 语义：待确认位不落盘，重开就没有
        let reopened = Store::at(member_dir.path(), &id).unwrap();
        let again = reopened.load().unwrap();
        assert!(again.ack.is_none(), "待确认位不该跟着落盘");
        assert!(
            again
                .epoch
                .as_ref()
                .unwrap()
                .seen(&crate::network::board::durable::id(blob.as_bytes())),
            "seen 环要跟着快照走：重投会被吃掉"
        );
    }

    /// 旧布局房间目录里第一份 `.room` 的文件名（= 房间 id）与路径。
    fn first_room(dir: &Path) -> Option<(String, std::path::PathBuf)> {
        let entries = fs::read_dir(dir).ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(".room") {
                return Some((id.to_owned(), entry.path()));
            }
        }
        None
    }
}

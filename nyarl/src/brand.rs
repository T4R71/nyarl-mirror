//! 对外观名字的唯一来源。
//!
//! 会落到磁盘、日志、进程名或界面标题里、能被旁人看见的产品名都从这里取，
//! 改名只改这一处。
//!
//! 不在这里的东西：`b"nyarl-*"` 密码学域标签与 `default_room_id` 的域串。它们参与
//! 密钥派生与房间标识，改名会让已加密数据解不开、旧房间对不上。
//!
//! 文件系统路径不参与任何密钥派生（见 `crate::crypto::kdf`：输入是固定标签与
//! 主机名/机器码），所以数据目录与容器文件名可以整体改名，见 [`migrate_legacy_layout`]。
//!
//! ## 数据根
//!
//! 数据目录、容器、状态文件、日志、临时产物、设备锚密钥文件全部拼在**数据根**
//! 之下。数据根由 [`set_data_root`] 在进程启动时装一次：daemon 取命令行
//! `--data-root`，前端取环境变量 `NYARL_DATA_ROOT`，都没有就用当前工作目录。
//! 未设置时 [`data_root`] 返回 `.`（相对当前工作目录），保持既有布局不变。

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// 中性的对外显示名：界面标题、提示与日志里的产品名。
pub const DISPLAY_NAME: &str = "Archive";
/// 窗口标题。
pub const WINDOW_TITLE: &str = DISPLAY_NAME;

/// 首次引导标题（中/英），标题里的产品名同样只在这一处出现。
pub const ONBOARDING_TITLE_ZH: &str = "欢迎使用 Archive";
pub const ONBOARDING_TITLE_EN: &str = "Welcome to Archive";
/// 首次引导完成按钮（中/英）。
pub const ONBOARDING_FINISH_ZH: &str = "开始使用 Archive";
pub const ONBOARDING_FINISH_EN: &str = "Start Using Archive";

/// 前端二进制名（发布产物名，保留原值：自动拉起与自升级按此名查找同伴文件）。
pub const BINARY_NAME: &str = "nyarl";
/// daemon 二进制名（同上，保留）。
pub const DAEMON_BINARY_NAME: &str = "nyarl-daemon";

/// 数据目录名前缀，目录为 `./<前缀>-<端口>`。
pub const DATA_DIR_PREFIX: &str = "archive-data";
/// 迁移前的数据目录前缀。
pub const LEGACY_DATA_DIR_PREFIX: &str = "nyarl-data";

/// 数据目录里的单文件加密容器名。
pub const CONTAINER_FILE_NAME: &str = "archive.dat";
/// 迁移前的容器名。
pub const LEGACY_CONTAINER_FILE_NAME: &str = "vault.dat";

/// daemon 状态文件名（IPC 端口 + 一次性 auth token + pid）。
pub const STATE_FILE_NAME: &str = "session.json";
/// 迁移前的状态文件名。
pub const LEGACY_STATE_FILE_NAME: &str = "daemon.json";

/// 调试日志文件名（放在工作目录）。
pub const LOG_FILE_NAME: &str = "archive.log";
/// 迁移前的日志文件名。
pub const LEGACY_LOG_FILE_NAME: &str = "nyarl.log";

/// 临时文件名前缀。当前没有生产代码创建临时文件，留给后续需要落盘的临时产物。
pub const TEMP_PREFIX: &str = "archive-";

/// 软件设备锚的密钥文件名（放在数据目录里，仅当前用户可读）。
pub const SOFTWARE_ANCHOR_FILE_NAME: &str = "device-anchor.key";

/// 数据根的来源：命令行参数优先于环境变量，都没有就是当前工作目录。
pub const DATA_ROOT_ENV: &str = "NYARL_DATA_ROOT";

/// relay 的持久化目录名（拼在数据根下）：TLS 证书与私钥、长期签名密钥、
/// 「下一张证书指纹」、manager 数据库。
pub const RELAY_DATA_DIR_NAME: &str = "relay-manager-data";
/// relay 房间数据库目录名前缀（拼在数据根下，后接房间 id 的 hex）。
pub const RELAY_ROOM_DIR_PREFIX: &str = "relay-room-";
/// relay 房间文件目录名前缀（拼在数据根下，后接房间 id 的 hex）。
pub const RELAY_FILES_DIR_PREFIX: &str = "relay-files-";

static DATA_ROOT: OnceLock<PathBuf> = OnceLock::new();

/// 装一个进程级数据根（启动时调一次；重复调用保留第一次的值）。
pub fn set_data_root(root: &Path) {
    _ = DATA_ROOT.set(root.to_path_buf());
}

/// 当前数据根；没装过就是 `.`（相对当前工作目录）。
#[must_use]
pub fn data_root() -> PathBuf {
    DATA_ROOT
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 从命令行参数里取 `--data-root PATH` / `--data-root=PATH`（没有就 `None`）。
#[must_use]
pub fn data_root_from_args<I: IntoIterator<Item = String>>(args: I) -> Option<PathBuf> {
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if let Some(rest) = arg.strip_prefix("--data-root=") {
            if !rest.is_empty() {
                return Some(PathBuf::from(rest));
            }
        } else if arg == "--data-root" {
            if let Some(value) = iter.next() {
                return Some(PathBuf::from(value));
            }
        }
    }
    None
}

/// 解析本轮数据根：显式参数 → 环境变量 [`DATA_ROOT_ENV`] → 当前工作目录。
#[must_use]
pub fn resolve_data_root(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(root) = explicit {
        return root;
    }
    if let Some(root) = std::env::var_os(DATA_ROOT_ENV) {
        if !root.is_empty() {
            return PathBuf::from(root);
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// 指定端口的数据目录名（不含父目录）。
#[must_use]
pub fn data_dir_name_for_port(port: u16) -> String {
    format!("{DATA_DIR_PREFIX}-{port}")
}

/// 迁移前使用的数据目录名（不含父目录）。
#[must_use]
pub fn legacy_data_dir_name_for_port(port: u16) -> String {
    format!("{LEGACY_DATA_DIR_PREFIX}-{port}")
}

/// 指定端口的数据目录（拼在当前数据根下）。
#[must_use]
pub fn data_dir_for_port(port: u16) -> PathBuf {
    data_dir_for_port_at(&data_root(), port)
}

/// 指定数据根下、指定端口的数据目录。
#[must_use]
pub fn data_dir_for_port_at(root: &Path, port: u16) -> PathBuf {
    root.join(data_dir_name_for_port(port))
}

/// 数据根下的日志文件。
#[must_use]
pub fn log_path() -> PathBuf {
    log_path_at(&data_root())
}

/// 指定数据根下的日志文件。
#[must_use]
pub fn log_path_at(root: &Path) -> PathBuf {
    root.join(LOG_FILE_NAME)
}

/// 数据根下的一个唯一临时路径，文件名以 [`TEMP_PREFIX`] 开头。
#[must_use]
pub fn temp_path(kind: &str) -> PathBuf {
    temp_path_at(&data_root(), kind)
}

/// 指定数据根下的一个唯一临时路径。
#[must_use]
pub fn temp_path_at(root: &Path, kind: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    root.join(format!(
        "{TEMP_PREFIX}{kind}-{}-{nanos}",
        std::process::id()
    ))
}

/// 指定数据根下的 relay 持久化目录。
#[must_use]
pub fn relay_data_dir_at(root: &Path) -> PathBuf {
    root.join(RELAY_DATA_DIR_NAME)
}

/// 指定数据根下的 relay 房间数据库目录。
#[must_use]
pub fn relay_room_dir_at(root: &Path, room_id_hex: &str) -> PathBuf {
    root.join(format!("{RELAY_ROOM_DIR_PREFIX}{room_id_hex}"))
}

/// 指定数据根下的 relay 房间文件目录。
#[must_use]
pub fn relay_files_dir_at(root: &Path, room_id_hex: &str) -> PathBuf {
    root.join(format!("{RELAY_FILES_DIR_PREFIX}{room_id_hex}"))
}

/// 一次布局迁移的结果。
///
/// 只记数量，不记旧名：这个值会被直接写进日志。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MigrationReport {
    /// 实际重命名的项数。
    pub migrated: usize,
    /// 因为目标已存在而跳过的项数。
    pub skipped: usize,
}

/// 把 `root` 下的数据目录、容器名与状态文件名从旧布局迁到新布局。
///
/// 幂等：目标已存在就跳过，重复调用只在第一次真正落地。迁移只用重命名，
/// 不复制、不删除、不覆盖：任何一步失败都立刻返回错误，旧文件原地保留。
/// 唯一会失败并阻断启动的情形是目标路径被占成了非目录（旧数据不能就地改名）。
///
/// # Errors
///
/// 目标路径存在但不是目录，或重命名失败时返回错误描述（不含旧文件内容）。
pub fn migrate_legacy_layout(root: &Path, port: u16) -> Result<MigrationReport, String> {
    let mut report = MigrationReport::default();
    let legacy_dir = root.join(legacy_data_dir_name_for_port(port));
    let data_dir = root.join(data_dir_name_for_port(port));

    if legacy_dir.exists() {
        if data_dir.is_dir() {
            report.skipped += 1;
        } else if data_dir.exists() {
            return Err(format!(
                "legacy data dir is still in place but {} is not a directory",
                data_dir.display()
            ));
        } else {
            match std::fs::rename(&legacy_dir, &data_dir) {
                Ok(()) => report.migrated += 1,
                // 并发启动时另一个进程可能刚搬走，搬走就当跳过。
                Err(_vanished) if !legacy_dir.exists() => report.skipped += 1,
                Err(error) => {
                    return Err(format!(
                        "cannot migrate data dir {}: {error}",
                        legacy_dir.display()
                    ))
                }
            }
        }
    }

    if data_dir.is_dir() {
        rename_inside(
            &data_dir,
            LEGACY_CONTAINER_FILE_NAME,
            CONTAINER_FILE_NAME,
            &mut report,
        )?;
        rename_inside(
            &data_dir,
            LEGACY_STATE_FILE_NAME,
            STATE_FILE_NAME,
            &mut report,
        )?;
    }
    Ok(report)
}

/// 把工作目录里的旧日志文件名改成新名（内容不动）。
///
/// 失败不该阻断启动：调用方拿错误去写日志即可，旧文件原地保留。
///
/// # Errors
///
/// 重命名失败时返回错误描述。
pub fn migrate_legacy_log(root: &Path) -> Result<(), String> {
    let mut report = MigrationReport::default();
    rename_inside(root, LEGACY_LOG_FILE_NAME, LOG_FILE_NAME, &mut report)
}

fn rename_inside(
    dir: &Path,
    legacy_name: &str,
    new_name: &str,
    report: &mut MigrationReport,
) -> Result<(), String> {
    let legacy = dir.join(legacy_name);
    if !legacy.exists() {
        return Ok(());
    }
    let target = dir.join(new_name);
    if target.exists() {
        report.skipped += 1;
        return Ok(());
    }
    match std::fs::rename(&legacy, &target) {
        Ok(()) => {
            report.migrated += 1;
            Ok(())
        }
        Err(_vanished) if !legacy.exists() => {
            report.skipped += 1;
            Ok(())
        }
        Err(error) => Err(format!("cannot migrate {}: {error}", target.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, body: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, body).unwrap();
    }

    fn legacy_layout(root: &Path, port: u16) {
        write(
            &root
                .join(legacy_data_dir_name_for_port(port))
                .join(LEGACY_CONTAINER_FILE_NAME),
            b"container-body",
        );
        write(
            &root
                .join(legacy_data_dir_name_for_port(port))
                .join(LEGACY_STATE_FILE_NAME),
            b"state-body",
        );
    }

    #[test]
    fn migration_moves_legacy_layout_once() {
        let temp = tempfile::tempdir().unwrap();
        legacy_layout(temp.path(), 9000);

        let first = migrate_legacy_layout(temp.path(), 9000).unwrap();
        assert_eq!(first.migrated, 3, "目录 + 容器 + 状态文件各一次");
        assert_eq!(first.skipped, 0);

        let data_dir = temp.path().join(data_dir_name_for_port(9000));
        assert!(!temp
            .path()
            .join(legacy_data_dir_name_for_port(9000))
            .exists());
        assert_eq!(
            std::fs::read(data_dir.join(CONTAINER_FILE_NAME)).unwrap(),
            b"container-body"
        );
        assert_eq!(
            std::fs::read(data_dir.join(STATE_FILE_NAME)).unwrap(),
            b"state-body"
        );

        // 第二次启动：目标都在，什么都不搬。
        let second = migrate_legacy_layout(temp.path(), 9000).unwrap();
        assert_eq!(second.migrated, 0, "重复启动只迁移一次");
        assert_eq!(second.skipped, 0);
        assert_eq!(
            std::fs::read(data_dir.join(CONTAINER_FILE_NAME)).unwrap(),
            b"container-body"
        );
    }

    #[test]
    fn migration_skips_when_target_names_already_exist() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join(data_dir_name_for_port(9000));
        write(&data_dir.join(CONTAINER_FILE_NAME), b"already-migrated");
        write(&data_dir.join(STATE_FILE_NAME), b"already-state");
        write(&data_dir.join(LEGACY_CONTAINER_FILE_NAME), b"left-over");
        write(&data_dir.join(LEGACY_STATE_FILE_NAME), b"left-over-state");

        let report = migrate_legacy_layout(temp.path(), 9000).unwrap();
        assert_eq!(report.migrated, 0);
        assert_eq!(report.skipped, 2, "目标已存在就跳过，不覆盖");
        assert_eq!(
            std::fs::read(data_dir.join(CONTAINER_FILE_NAME)).unwrap(),
            b"already-migrated"
        );
        assert_eq!(
            std::fs::read(data_dir.join(LEGACY_CONTAINER_FILE_NAME)).unwrap(),
            b"left-over"
        );
    }

    #[test]
    fn failed_migration_keeps_legacy_data() {
        let temp = tempfile::tempdir().unwrap();
        legacy_layout(temp.path(), 9000);
        // 目标被占成普通文件：旧的整目录不能就地改名。
        write(&temp.path().join(data_dir_name_for_port(9000)), b"occupied");

        let error = migrate_legacy_layout(temp.path(), 9000).unwrap_err();
        assert!(error.contains("not a directory"), "报错说明目标不是目录");

        let legacy_dir = temp.path().join(legacy_data_dir_name_for_port(9000));
        assert_eq!(
            std::fs::read(legacy_dir.join(LEGACY_CONTAINER_FILE_NAME)).unwrap(),
            b"container-body",
            "失败时旧数据原地保留"
        );
        assert_eq!(
            std::fs::read(legacy_dir.join(LEGACY_STATE_FILE_NAME)).unwrap(),
            b"state-body"
        );
    }

    #[test]
    fn external_names_carry_no_legacy_name() {
        for name in [
            DATA_DIR_PREFIX,
            CONTAINER_FILE_NAME,
            STATE_FILE_NAME,
            LOG_FILE_NAME,
            TEMP_PREFIX,
            DISPLAY_NAME,
            WINDOW_TITLE,
        ] {
            assert!(
                !name.to_ascii_lowercase().contains(LEGACY_DATA_DIR_PREFIX),
                "{name} 不该带旧名"
            );
        }
        let data_dir = data_dir_for_port(9000);
        assert!(
            !data_dir.to_string_lossy().to_ascii_lowercase().contains("nyarl"),
            "数据目录路径不含旧名: {}",
            data_dir.display()
        );
        assert!(!temp_path("probe")
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains("nyarl"));
    }

    #[test]
    fn data_root_arg_accepts_both_spellings() {
        let split = vec![
            "--data-root".to_owned(),
            "/tmp/root-a".to_owned(),
        ];
        assert_eq!(
            data_root_from_args(split),
            Some(PathBuf::from("/tmp/root-a"))
        );

        let joined = vec!["--data-root=/tmp/root-b".to_owned()];
        assert_eq!(
            data_root_from_args(joined),
            Some(PathBuf::from("/tmp/root-b"))
        );

        assert_eq!(data_root_from_args(vec!["--port".to_owned()]), None);
        assert_eq!(data_root_from_args(vec!["--data-root".to_owned()]), None);
        assert_eq!(data_root_from_args(Vec::new()), None);
    }

    #[test]
    fn explicit_data_root_wins_over_everything() {
        let explicit = PathBuf::from("/tmp/explicit-root");
        assert_eq!(resolve_data_root(Some(explicit.clone())), explicit);
    }

    #[test]
    fn every_path_hangs_under_the_given_root() {
        let root = PathBuf::from("/tmp/root-probe");
        for path in [
            data_dir_for_port_at(&root, 9000),
            log_path_at(&root),
            temp_path_at(&root, "probe"),
            crate::auth::anchor::key_path(&root.join(data_dir_name_for_port(9000))),
        ] {
            assert!(
                path.starts_with(&root),
                "{} 应位于数据根 {} 下",
                path.display(),
                root.display()
            );
        }
        assert_eq!(
            log_path_at(&root),
            root.join(LOG_FILE_NAME),
            "日志文件名仍只在本文件定义"
        );
    }

    #[test]
    fn installed_data_root_drives_the_path_helpers() {
        // 全局数据根只在本进程装一次：测试用独立前缀，并确认它真的生效。
        let root = std::env::temp_dir().join(format!(
            "archive-root-probe-{}",
            std::process::id()
        ));
        set_data_root(&root);
        assert_eq!(data_root(), root);
        assert_eq!(data_dir_for_port(9000), root.join(data_dir_name_for_port(9000)));
        assert!(data_root_from_args(Vec::<String>::new()).is_none());
    }
}

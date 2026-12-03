//! 对外观名字的唯一来源。
//!
//! 会落到磁盘、日志、进程名或界面标题里、能被旁人看见的名字都从这里取，
//! 改名只改这一处。
//!
//! 对外不显示任何名字：窗口标题是空串，引导文案与磁盘上的目录名、文件名都是纯
//! 功能名。旧数据靠 `migrate_legacy_layout` / [`migrate_legacy_log`] 按名字链
//! 迁到当前名，因此旧名常量（`LEGACY_*` / `ORIGINAL_*`）必须保留。
//!
//! 不在这里的东西：`b"nyarl-*"` 密码学域标签与 `default_room_id` 的域串。它们参与
//! 密钥派生与房间标识，改名会让已加密数据解不开、旧房间对不上。
//!
//! 文件系统路径不参与任何密钥派生（见 `crate::crypto::kdf`：输入是固定标签与
//! 主机名/机器码），所以数据目录与容器文件名可以整体改名，见 `migrate_legacy_layout`。
//!
//! ## 数据根
//!
//! 数据目录、容器、状态文件、日志、临时产物、设备锚密钥文件全部拼在**数据根**
//! 之下。数据根由 [`set_data_root`] 在进程启动时装一次，取第一个可用的来源：命令行
//! `--data-root` → 环境变量 `NYARL_DATA_ROOT` → 平台默认目录
//! （[`platform_default_data_root`]：macOS `~/Library/Application Support/nyarl`，
//! Linux `$XDG_DATA_HOME/nyarl` 或 `~/.local/share/nyarl`）。Windows 与 Android 没有
//! 平台默认目录，仍退回当前工作目录（保持既有行为）。
//! 未设置时 [`data_root`] 返回 `.`（相对当前工作目录），保持既有布局不变。

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// 对外名称：空串，表示不显示任何名字。
///
/// 日志与提示都写成不含名字的整句，不再把本值拼进句子里：空串拼进
/// 「{} 守护进程」这类模板会留下双空格与空冒号。
#[cfg(test)]
const DISPLAY_NAME: &str = "";
/// 窗口标题：对外不显示任何名字。
pub const WINDOW_TITLE: &str = "";

/// 首次引导标题（中/英）。
#[cfg(test)]
const ONBOARDING_TITLE_ZH: &str = "欢迎";
#[cfg(test)]
const ONBOARDING_TITLE_EN: &str = "Welcome";
/// 首次引导完成按钮（中/英）。
#[cfg(test)]
const ONBOARDING_FINISH_ZH: &str = "开始";
#[cfg(test)]
const ONBOARDING_FINISH_EN: &str = "Start";

// 落盘名字只用功能名。每个名字有两代旧名：`LEGACY_*` 是上一代，`ORIGINAL_*` 是
// 最初那一代；`migrate_legacy_layout` / `migrate_legacy_log` 按这条链把旧数据搬到
// 当前名（见 [`migrate_name_chain`]）。

/// 数据目录名前缀，目录为 `./<前缀>-<端口>`。
#[cfg(test)]
const DATA_DIR_PREFIX: &str = "data";
/// 上一代数据目录名前缀（`archive-data-<端口>`）。
#[cfg(test)]
const LEGACY_DATA_DIR_PREFIX: &str = "archive-data";
/// 最初的数据目录名前缀（`nyarl-data-<端口>`）。
#[cfg(test)]
const ORIGINAL_DATA_DIR_PREFIX: &str = "nyarl-data";

/// 数据目录里的单文件加密容器名。
#[cfg(test)]
const CONTAINER_FILE_NAME: &str = "store.dat";
/// 上一代容器名。
#[cfg(test)]
const LEGACY_CONTAINER_FILE_NAME: &str = "archive.dat";
/// 最初的容器名。
#[cfg(test)]
const ORIGINAL_CONTAINER_FILE_NAME: &str = "vault.dat";

/// daemon 状态文件名（IPC 端口 + 一次性 auth token + pid）。
#[cfg(test)]
const STATE_FILE_NAME: &str = "state.json";
/// 上一代状态文件名。
#[cfg(test)]
const LEGACY_STATE_FILE_NAME: &str = "session.json";
/// 最初的状态文件名。
#[cfg(test)]
const ORIGINAL_STATE_FILE_NAME: &str = "daemon.json";

/// 调试日志文件名（放在工作目录）。
pub const LOG_FILE_NAME: &str = "app.log";
/// 上一代日志文件名。
pub const LEGACY_LOG_FILE_NAME: &str = "archive.log";
/// 最初的日志文件名。
pub const ORIGINAL_LOG_FILE_NAME: &str = "nyarl.log";

/// 临时文件名前缀：复制搬迁的中转文件与后续需要落盘的临时产物都用它。
pub const TEMP_PREFIX: &str = "tmp-";

/// 软件设备锚的密钥文件名（放在数据目录里，仅当前用户可读）。
#[cfg(test)]
const SOFTWARE_ANCHOR_FILE_NAME: &str = "device-anchor.key";

/// 数据根的来源：命令行参数优先于环境变量，环境变量优先于平台默认目录。
pub const DATA_ROOT_ENV: &str = "NYARL_DATA_ROOT";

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

/// 平台数据目录下的应用子目录名：macOS 的 `Application Support` 与 Linux 的
/// `$XDG_DATA_HOME` 都按宿主约定带应用名。
#[cfg(any(
    test,
    target_os = "macos",
    all(unix, not(any(target_os = "macos", target_os = "android")))
))]
const PLATFORM_DATA_DIR_NAME: &str = "nyarl";

/// macOS 的数据根：`~/Library/Application Support/nyarl`。
///
/// 从 Finder 或 `open` 启动的进程 cwd 是 `/`，所以不能拿当前目录当数据根。
#[cfg(any(test, target_os = "macos"))]
fn macos_data_root(home: Option<OsString>) -> Option<PathBuf> {
    let home = home.filter(|value| !value.is_empty())?;
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join(PLATFORM_DATA_DIR_NAME),
    )
}

/// Linux 的数据根：`$XDG_DATA_HOME/nyarl`；未设置或不是绝对路径时退回
/// `~/.local/share/nyarl`（XDG 规范要求忽略相对的 `XDG_DATA_HOME`）。
#[cfg(any(test, all(unix, not(any(target_os = "macos", target_os = "android")))))]
fn xdg_data_root(xdg: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let xdg = xdg
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute());
    if let Some(dir) = xdg {
        return Some(dir.join(PLATFORM_DATA_DIR_NAME));
    }
    let home = home.filter(|value| !value.is_empty())?;
    Some(
        PathBuf::from(home)
            .join(".local")
            .join("share")
            .join(PLATFORM_DATA_DIR_NAME),
    )
}

/// 平台默认数据根。
///
/// macOS 取 `~/Library/Application Support/nyarl`，Linux 取 `$XDG_DATA_HOME/nyarl`
/// 或 `~/.local/share/nyarl`。Windows 与 Android 维持现状：没有平台默认目录，返回
/// `None`，由 [`resolve_data_root`] 退回当前工作目录。
#[must_use]
pub fn platform_default_data_root() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        macos_data_root(std::env::var_os("HOME"))
    }
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android"))))]
    {
        xdg_data_root(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
    }
    #[cfg(any(not(unix), target_os = "android"))]
    {
        None
    }
}

/// 解析本轮数据根：显式参数 → 环境变量 [`DATA_ROOT_ENV`] → 平台默认目录 →
/// 当前工作目录。
#[must_use]
pub fn resolve_data_root(explicit: Option<PathBuf>) -> PathBuf {
    resolve_data_root_from(
        explicit,
        std::env::var_os(DATA_ROOT_ENV),
        platform_default_data_root(),
    )
}

/// 按优先级挑一个数据根：显式参数 → 环境变量 → 平台默认 → 当前工作目录。
fn resolve_data_root_from(
    explicit: Option<PathBuf>,
    env: Option<OsString>,
    platform: Option<PathBuf>,
) -> PathBuf {
    if let Some(root) = explicit {
        return root;
    }
    // 空的 `NYARL_DATA_ROOT` 当没设，和旧行为一致
    if let Some(root) = env.filter(|value| !value.is_empty()) {
        return PathBuf::from(root);
    }
    if let Some(root) = platform {
        return root;
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// 指定端口的数据目录名（不含父目录）。
#[cfg(test)]
#[must_use]
fn data_dir_name_for_port(port: u16) -> String {
    format!("{DATA_DIR_PREFIX}-{port}")
}

/// 上一代使用的数据目录名（不含父目录）。
#[cfg(test)]
#[must_use]
fn legacy_data_dir_name_for_port(port: u16) -> String {
    format!("{LEGACY_DATA_DIR_PREFIX}-{port}")
}

/// 最初那代使用的数据目录名（不含父目录）。
#[cfg(test)]
#[must_use]
fn original_data_dir_name_for_port(port: u16) -> String {
    format!("{ORIGINAL_DATA_DIR_PREFIX}-{port}")
}

/// 指定端口的数据目录（拼在当前数据根下）。
#[cfg(test)]
#[must_use]
fn data_dir_for_port(port: u16) -> PathBuf {
    data_dir_for_port_at(&data_root(), port)
}

/// 指定数据根下、指定端口的数据目录。
#[cfg(test)]
#[must_use]
fn data_dir_for_port_at(root: &Path, port: u16) -> PathBuf {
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
#[cfg(test)]
#[must_use]
fn temp_path(kind: &str) -> PathBuf {
    temp_path_at(&data_root(), kind)
}

/// 指定数据根下的一个唯一临时路径。
#[cfg(test)]
#[must_use]
fn temp_path_at(root: &Path, kind: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    root.join(format!(
        "{TEMP_PREFIX}{kind}-{}-{nanos}",
        std::process::id()
    ))
}

/// 一次布局迁移的结果。
///
/// 只记数量，不记旧名：这个值会被直接写进日志。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MigrationReport {
    /// 实际搬过去的项数。
    pub migrated: usize,
    /// 当前名已在位、旧名原样留下的项数。
    pub skipped: usize,
}

/// 把 `root` 下的数据目录、容器名与状态文件名从两代旧布局迁到当前布局。
///
/// 名字链（由当前名到最初名）：数据目录 `data-<端口>` ← `archive-data-<端口>` ←
/// `nyarl-data-<端口>`；容器 `store.dat` ← `archive.dat` ← `vault.dat`；状态文件
/// `state.json` ← `session.json` ← `daemon.json`。每一条链都从新到旧找第一个存在的
/// 旧名，一行搬到位，不落中间名。
///
/// 幂等：当前名已存在就跳过，重复调用只在第一次真正落地。新旧都在时以新为准，
/// 旧名原地留着（不合并、不覆盖）并记一条日志。搬迁先试原子 rename，失败再退回
/// 「复制 → 逐字节校验 → 删旧」；任何一步失败都保留原文件并返回错误。
/// 唯一会失败并阻断启动的情形是目标路径被占成了非目录（旧数据不能就地改名）。
///
/// # Errors
///
/// 目标路径存在但不是目录，或搬迁失败时返回错误描述（不含旧文件内容）。
#[cfg(test)]
fn migrate_legacy_layout(root: &Path, port: u16) -> Result<MigrationReport, String> {
    let mut report = MigrationReport::default();
    migrate_name_chain(root, &data_dir_names(port), &mut report)?;

    let data_dir = root.join(data_dir_name_for_port(port));
    if data_dir.is_dir() {
        migrate_name_chain(&data_dir, &CONTAINER_FILE_NAMES, &mut report)?;
        migrate_name_chain(&data_dir, &STATE_FILE_NAMES, &mut report)?;
    }
    Ok(report)
}

/// 把工作目录里的旧日志文件名改成新名（内容不动）。
///
/// `nyarl.log` → `archive.log` → `app.log`，与数据布局走同一条迁移链。
/// 失败不该阻断启动：调用方拿错误去写日志即可，旧文件原地保留。
///
/// # Errors
///
/// 搬迁失败时返回错误描述。
pub fn migrate_legacy_log(root: &Path) -> Result<(), String> {
    let mut report = MigrationReport::default();
    migrate_name_chain(root, &LOG_FILE_NAMES, &mut report)
}

/// 一条名字链：`[当前名, 上一代旧名, 最初旧名]`。
#[cfg(test)]
const CONTAINER_FILE_NAMES: [&str; 3] = [
    CONTAINER_FILE_NAME,
    LEGACY_CONTAINER_FILE_NAME,
    ORIGINAL_CONTAINER_FILE_NAME,
];
#[cfg(test)]
const STATE_FILE_NAMES: [&str; 3] = [
    STATE_FILE_NAME,
    LEGACY_STATE_FILE_NAME,
    ORIGINAL_STATE_FILE_NAME,
];
const LOG_FILE_NAMES: [&str; 3] = [LOG_FILE_NAME, LEGACY_LOG_FILE_NAME, ORIGINAL_LOG_FILE_NAME];

/// 指定端口的数据目录三代完整目录名：当前、上一代、最初。
#[cfg(test)]
fn data_dir_names(port: u16) -> [String; 3] {
    [
        data_dir_name_for_port(port),
        legacy_data_dir_name_for_port(port),
        original_data_dir_name_for_port(port),
    ]
}

/// 在 `dir` 里按 `chain` 把最先找到的旧名搬到当前名（`chain[0]`）。
///
/// 旧名按新到旧依次尝试：第一个存在的就直接搬到当前名；之后的旧名如果也在，
/// 计入 `skipped` 并记日志（以新为准，不合并）。
fn migrate_name_chain<S: AsRef<str>>(
    dir: &Path,
    chain: &[S],
    report: &mut MigrationReport,
) -> Result<(), String> {
    let Some((current, older)) = chain.split_first() else {
        return Ok(());
    };
    let target = dir.join(current.as_ref());
    for old_name in older {
        let old = dir.join(old_name.as_ref());
        if !old.exists() {
            continue;
        }
        if target.exists() {
            if old.is_dir() && !target.is_dir() {
                return Err(format!(
                    "legacy data dir is still in place but {} is not a directory",
                    target.display()
                ));
            }
            report.skipped += 1;
            crate::debug::debug_log(&format!(
                "[migrate] 旧名字 {} 原样保留：{} 已经在位",
                old.display(),
                target.display()
            ));
            continue;
        }
        match move_verified(&old, &target) {
            Ok(()) => report.migrated += 1,
            // 并发启动时另一个进程可能刚搬走，搬走就当跳过。
            Err(_vanished) if !old.exists() => report.skipped += 1,
            Err(error) => return Err(format!("cannot migrate {}: {error}", old.display())),
        }
    }
    Ok(())
}

/// 把 `source` 搬到 `target`：先试原子 rename，失败再退回复制后删旧。
fn move_verified(source: &Path, target: &Path) -> Result<(), String> {
    match std::fs::rename(source, target) {
        Ok(()) => Ok(()),
        Err(error) => {
            if source.is_dir() {
                // 目录不做复制搬迁：数据目录和它的目标总在同一个父目录里，rename 失败
                // 说明现场本身有问题（权限、被占用），报错比复制更安全。
                return Err(error.to_string());
            }
            move_file_by_copy(source, target)
                .map_err(|copy_error| format!("{error}; copy fallback failed: {copy_error}"))
        }
    }
}

/// 复制 → 逐字节校验 → 删旧。任何一步失败都清掉半成品并保留源文件。
fn move_file_by_copy(source: &Path, target: &Path) -> Result<(), String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let staging =
        target.with_file_name(format!("{TEMP_PREFIX}move-{}-{nanos}", std::process::id()));

    let copied = std::fs::copy(source, &staging).map_err(|e| e.to_string());
    if let Err(error) = copied.and_then(|_| same_bytes(source, &staging)) {
        _ = std::fs::remove_file(&staging);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&staging, target) {
        _ = std::fs::remove_file(&staging);
        return Err(error.to_string());
    }
    std::fs::remove_file(source).map_err(|e| e.to_string())
}

/// 两个文件逐字节相同才算搬迁成功。
fn same_bytes(left: &Path, right: &Path) -> Result<(), String> {
    let a = std::fs::read(left).map_err(|e| e.to_string())?;
    let b = std::fs::read(right).map_err(|e| e.to_string())?;
    if a == b {
        Ok(())
    } else {
        Err("copied bytes differ".to_owned())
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

    /// 最初一代布局：`nyarl-data-<端口>` 里放 `vault.dat` 与 `daemon.json`。
    fn first_generation_layout(root: &Path, port: u16) {
        let dir = root.join(original_data_dir_name_for_port(port));
        write(&dir.join(ORIGINAL_CONTAINER_FILE_NAME), b"container-body");
        write(&dir.join(ORIGINAL_STATE_FILE_NAME), b"state-body");
    }

    /// 上一代布局：`archive-data-<端口>` 里放 `archive.dat` 与 `session.json`。
    fn second_generation_layout(root: &Path, port: u16) {
        let dir = root.join(legacy_data_dir_name_for_port(port));
        write(&dir.join(LEGACY_CONTAINER_FILE_NAME), b"container-body");
        write(&dir.join(LEGACY_STATE_FILE_NAME), b"state-body");
    }

    fn read(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap()
    }

    #[test]
    fn external_names_are_functional() {
        assert_eq!(WINDOW_TITLE, "", "窗口标题不显示任何名字");
        assert_eq!(DATA_DIR_PREFIX, "data");
        assert_eq!(CONTAINER_FILE_NAME, "store.dat");
        assert_eq!(STATE_FILE_NAME, "state.json");
        assert_eq!(LOG_FILE_NAME, "app.log");
        assert_eq!(TEMP_PREFIX, "tmp-");
        assert_eq!(ONBOARDING_TITLE_ZH, "欢迎");
        assert_eq!(ONBOARDING_TITLE_EN, "Welcome");
        assert_eq!(ONBOARDING_FINISH_ZH, "开始");
        assert_eq!(ONBOARDING_FINISH_EN, "Start");
        assert_eq!(data_dir_name_for_port(9000), "data-9000");
        // 两代旧名各就各位：迁移链靠它们找回旧数据。
        assert_eq!(legacy_data_dir_name_for_port(9000), "archive-data-9000");
        assert_eq!(original_data_dir_name_for_port(9000), "nyarl-data-9000");
        assert_eq!(LEGACY_CONTAINER_FILE_NAME, "archive.dat");
        assert_eq!(ORIGINAL_CONTAINER_FILE_NAME, "vault.dat");
        assert_eq!(LEGACY_STATE_FILE_NAME, "session.json");
        assert_eq!(ORIGINAL_STATE_FILE_NAME, "daemon.json");
        assert_eq!(LEGACY_LOG_FILE_NAME, "archive.log");
        assert_eq!(ORIGINAL_LOG_FILE_NAME, "nyarl.log");
    }

    #[test]
    fn migration_from_first_generation_layout() {
        let temp = tempfile::tempdir().unwrap();
        first_generation_layout(temp.path(), 9000);

        let report = migrate_legacy_layout(temp.path(), 9000).unwrap();
        assert_eq!(report.migrated, 3, "目录 + 容器 + 状态文件各一次");
        assert_eq!(report.skipped, 0);

        let data_dir = temp.path().join(data_dir_name_for_port(9000));
        assert!(
            !temp
                .path()
                .join(original_data_dir_name_for_port(9000))
                .exists(),
            "最初一代的目录搬走后不该留下"
        );
        assert_eq!(read(&data_dir.join(CONTAINER_FILE_NAME)), b"container-body");
        assert_eq!(read(&data_dir.join(STATE_FILE_NAME)), b"state-body");

        // 第二次启动：当前名都在，什么都不搬。
        let again = migrate_legacy_layout(temp.path(), 9000).unwrap();
        assert_eq!(
            (again.migrated, again.skipped),
            (0, 0),
            "重复启动只迁移一次"
        );
        assert_eq!(read(&data_dir.join(CONTAINER_FILE_NAME)), b"container-body");
    }

    #[test]
    fn migration_from_second_generation_layout() {
        let temp = tempfile::tempdir().unwrap();
        second_generation_layout(temp.path(), 9000);

        let report = migrate_legacy_layout(temp.path(), 9000).unwrap();
        assert_eq!(report.migrated, 3, "目录 + 容器 + 状态文件各一次");
        assert_eq!(report.skipped, 0);

        let data_dir = temp.path().join(data_dir_name_for_port(9000));
        assert!(!temp
            .path()
            .join(legacy_data_dir_name_for_port(9000))
            .exists());
        assert_eq!(read(&data_dir.join(CONTAINER_FILE_NAME)), b"container-body");
        assert_eq!(read(&data_dir.join(STATE_FILE_NAME)), b"state-body");
    }

    #[test]
    fn migration_from_both_generations_prefers_the_newer() {
        let temp = tempfile::tempdir().unwrap();
        first_generation_layout(temp.path(), 9000);
        second_generation_layout(temp.path(), 9000);

        let report = migrate_legacy_layout(temp.path(), 9000).unwrap();
        assert_eq!(report.migrated, 3, "上一代目录连同里面两个文件各一次");
        assert_eq!(report.skipped, 1, "最初一代的目录原样留着");

        let data_dir = temp.path().join(data_dir_name_for_port(9000));
        assert_eq!(read(&data_dir.join(CONTAINER_FILE_NAME)), b"container-body");
        let oldest = temp.path().join(original_data_dir_name_for_port(9000));
        assert_eq!(
            read(&oldest.join(ORIGINAL_CONTAINER_FILE_NAME)),
            b"container-body",
            "两代都在时以较新的旧名为准，最初一代不覆盖"
        );
    }

    #[test]
    fn migration_skips_when_current_names_already_exist() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path().join(data_dir_name_for_port(9000));
        write(&data_dir.join(CONTAINER_FILE_NAME), b"already-migrated");
        write(&data_dir.join(STATE_FILE_NAME), b"already-state");
        write(&data_dir.join(LEGACY_CONTAINER_FILE_NAME), b"left-over");
        write(&data_dir.join(LEGACY_STATE_FILE_NAME), b"left-over-state");

        let report = migrate_legacy_layout(temp.path(), 9000).unwrap();
        assert_eq!(report.migrated, 0);
        assert_eq!(report.skipped, 2, "当前名已存在就跳过，不覆盖");
        assert_eq!(
            read(&data_dir.join(CONTAINER_FILE_NAME)),
            b"already-migrated"
        );
        assert_eq!(
            read(&data_dir.join(LEGACY_CONTAINER_FILE_NAME)),
            b"left-over",
            "旧名原样留着"
        );
    }

    #[test]
    fn failed_migration_keeps_legacy_data() {
        let temp = tempfile::tempdir().unwrap();
        first_generation_layout(temp.path(), 9000);
        // 目标被占成普通文件：旧的整目录不能就地改名。
        write(&temp.path().join(data_dir_name_for_port(9000)), b"occupied");

        let error = migrate_legacy_layout(temp.path(), 9000).unwrap_err();
        assert!(error.contains("not a directory"), "报错说明目标不是目录");

        let legacy_dir = temp.path().join(original_data_dir_name_for_port(9000));
        assert_eq!(
            read(&legacy_dir.join(ORIGINAL_CONTAINER_FILE_NAME)),
            b"container-body",
            "失败时旧数据原地保留"
        );
        assert_eq!(
            read(&legacy_dir.join(ORIGINAL_STATE_FILE_NAME)),
            b"state-body"
        );
    }

    #[test]
    fn log_migration_from_first_generation_name() {
        let temp = tempfile::tempdir().unwrap();
        write(&temp.path().join(ORIGINAL_LOG_FILE_NAME), b"log-body");

        migrate_legacy_log(temp.path()).unwrap();
        assert_eq!(read(&temp.path().join(LOG_FILE_NAME)), b"log-body");
        assert!(!temp.path().join(ORIGINAL_LOG_FILE_NAME).exists());
    }

    #[test]
    fn log_migration_from_second_generation_name() {
        let temp = tempfile::tempdir().unwrap();
        write(&temp.path().join(LEGACY_LOG_FILE_NAME), b"log-body");

        migrate_legacy_log(temp.path()).unwrap();
        assert_eq!(read(&temp.path().join(LOG_FILE_NAME)), b"log-body");
        assert!(!temp.path().join(LEGACY_LOG_FILE_NAME).exists());
    }

    #[test]
    fn log_migration_keeps_current_log_when_old_one_also_exists() {
        let temp = tempfile::tempdir().unwrap();
        write(&temp.path().join(LOG_FILE_NAME), b"current-log");
        write(&temp.path().join(LEGACY_LOG_FILE_NAME), b"old-log");

        migrate_legacy_log(temp.path()).unwrap();
        assert_eq!(
            read(&temp.path().join(LOG_FILE_NAME)),
            b"current-log",
            "新旧都在时以新为准"
        );
        assert_eq!(
            read(&temp.path().join(LEGACY_LOG_FILE_NAME)),
            b"old-log",
            "旧文件不删、不覆盖"
        );
    }

    #[test]
    fn copy_fallback_moves_file_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source-file");
        let target = temp.path().join("target-file");
        write(&source, b"copy-body");

        move_file_by_copy(&source, &target).unwrap();
        assert!(!source.exists(), "校验一致后才删旧");
        assert_eq!(read(&target), b"copy-body");

        let leftovers: Vec<String> = std::fs::read_dir(temp.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(TEMP_PREFIX))
            .collect();
        assert!(leftovers.is_empty(), "中转文件要清掉: {leftovers:?}");
    }

    #[test]
    fn external_names_carry_no_legacy_name() {
        // 「archive」「nyarl」只该出现在迁移用的旧名常量里。
        for name in [
            DATA_DIR_PREFIX,
            CONTAINER_FILE_NAME,
            STATE_FILE_NAME,
            LOG_FILE_NAME,
            TEMP_PREFIX,
            DISPLAY_NAME,
            WINDOW_TITLE,
            SOFTWARE_ANCHOR_FILE_NAME,
            ONBOARDING_TITLE_ZH,
            ONBOARDING_TITLE_EN,
            ONBOARDING_FINISH_ZH,
            ONBOARDING_FINISH_EN,
        ] {
            let lower = name.to_ascii_lowercase();
            for banned in ["archive", "nyarl"] {
                assert!(!lower.contains(banned), "{name} 不该带旧名 {banned}");
            }
        }
        // 用固定探针根，不跟进程级数据根走：这条断言要管的是目录名本身，而全局
        // 数据根可能被其他测试改成临时目录（临时目录也可能是别处带这个名字的路径）。
        let data_dir = data_dir_for_port_at(Path::new("/probe-root"), 9000);
        assert!(
            !data_dir
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("nyarl"),
            "数据目录路径不含旧名: {}",
            data_dir.display()
        );
        assert!(DISPLAY_NAME.is_empty(), "对外名称必须是空串，句子按整句写");
        assert!(!temp_path_at(Path::new("/probe-root"), "probe")
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains("nyarl"));
    }

    #[test]
    fn data_root_arg_accepts_both_spellings() {
        let split = vec!["--data-root".to_owned(), "/tmp/root-a".to_owned()];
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

    /// 优先级：显式参数 → 环境变量 → 平台默认 → 当前工作目录。
    #[test]
    fn data_root_priority_is_arg_then_env_then_platform() {
        let arg = PathBuf::from("/tmp/arg-root");
        let env = OsString::from("/tmp/env-root");
        let platform = PathBuf::from("/tmp/platform-root");
        assert_eq!(
            resolve_data_root_from(Some(arg.clone()), Some(env.clone()), Some(platform.clone())),
            arg,
            "--data-root 压过环境变量与平台默认"
        );
        assert_eq!(
            resolve_data_root_from(None, Some(env), Some(platform.clone())),
            PathBuf::from("/tmp/env-root"),
            "环境变量压过平台默认"
        );
        assert_eq!(
            resolve_data_root_from(None, Some(OsString::new()), Some(platform.clone())),
            platform,
            "空环境变量当没设"
        );
        assert_eq!(
            resolve_data_root_from(None, None, None),
            std::env::current_dir().unwrap(),
            "哪一级都没有时才用当前工作目录"
        );
    }

    /// Linux：`$XDG_DATA_HOME/nyarl`，未设置或不是绝对路径时退回
    /// `~/.local/share/nyarl`。
    #[test]
    fn linux_data_root_follows_xdg_data_home() {
        let home = OsString::from("/home/probe");
        // 绝对路径的判定跟着平台走（Windows 上没盘符的 `/srv/data` 不算绝对），
        // 所以探针取本平台自己的绝对路径。
        let xdg = if cfg!(windows) {
            PathBuf::from("C:/srv/data")
        } else {
            PathBuf::from("/srv/data")
        };
        assert_eq!(
            xdg_data_root(Some(xdg.clone().into_os_string()), Some(home.clone())),
            Some(xdg.join("nyarl"))
        );
        let fallback = PathBuf::from("/home/probe")
            .join(".local")
            .join("share")
            .join("nyarl");
        assert_eq!(
            xdg_data_root(None, Some(home.clone())),
            Some(fallback.clone())
        );
        assert_eq!(
            xdg_data_root(Some(OsString::from("relative/dir")), Some(home.clone())),
            Some(fallback.clone()),
            "相对路径的 XDG_DATA_HOME 按规范忽略"
        );
        assert_eq!(
            xdg_data_root(Some(OsString::new()), Some(home)),
            Some(fallback),
            "空的 XDG_DATA_HOME 当没设"
        );
        assert_eq!(xdg_data_root(None, None), None, "没有 HOME 就不猜路径");
    }

    /// macOS：`~/Library/Application Support/nyarl`。
    #[test]
    fn macos_data_root_lives_under_application_support() {
        let expected = PathBuf::from("/Users/probe")
            .join("Library")
            .join("Application Support")
            .join("nyarl");
        assert_eq!(
            macos_data_root(Some(OsString::from("/Users/probe"))),
            Some(expected)
        );
        assert_eq!(macos_data_root(Some(OsString::new())), None);
        assert_eq!(macos_data_root(None), None, "没有 HOME 就不猜路径");
    }

    /// Windows 与 Android 保持现状：没有平台默认目录，默认仍是当前工作目录。
    #[cfg(any(windows, target_os = "android"))]
    #[test]
    fn windows_and_android_keep_the_working_directory_default() {
        assert_eq!(platform_default_data_root(), None);
        assert_eq!(
            resolve_data_root_from(None, None, platform_default_data_root()),
            std::env::current_dir().unwrap()
        );
    }

    #[test]
    fn every_path_hangs_under_the_given_root() {
        let root = PathBuf::from("/tmp/root-probe");
        for path in [
            data_dir_for_port_at(&root, 9000),
            log_path_at(&root),
            temp_path_at(&root, "probe"),
            root.join(data_dir_name_for_port(9000))
                .join(SOFTWARE_ANCHOR_FILE_NAME),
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
        let root = std::env::temp_dir().join(format!("data-root-probe-{}", std::process::id()));
        set_data_root(&root);
        assert_eq!(data_root(), root);
        assert_eq!(
            data_dir_for_port(9000),
            root.join(data_dir_name_for_port(9000))
        );
        assert!(
            temp_path("probe").starts_with(&root),
            "临时产物也该落在数据根下"
        );
        assert!(data_root_from_args(Vec::<String>::new()).is_none());
    }
}

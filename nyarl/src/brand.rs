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
//!
//! 装好数据根之后由 [`migrate_on_startup`] 跑一次旧布局迁移（判定条件见该函数）。

use std::ffi::OsString;
use std::path::{Path, PathBuf};
#[cfg(not(test))]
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
const DATA_DIR_PREFIX: &str = "data";
/// 上一代数据目录名前缀（`archive-data-<端口>`）。
const LEGACY_DATA_DIR_PREFIX: &str = "archive-data";
/// 最初的数据目录名前缀（`nyarl-data-<端口>`）。
const ORIGINAL_DATA_DIR_PREFIX: &str = "nyarl-data";

/// 数据目录里的单文件加密容器名。
const CONTAINER_FILE_NAME: &str = "store.dat";
/// 上一代容器名。
const LEGACY_CONTAINER_FILE_NAME: &str = "archive.dat";
/// 最初的容器名。
const ORIGINAL_CONTAINER_FILE_NAME: &str = "vault.dat";

/// daemon 状态文件名（IPC 端口 + 一次性 auth token + pid）。
const STATE_FILE_NAME: &str = "state.json";
/// 上一代状态文件名。
const LEGACY_STATE_FILE_NAME: &str = "session.json";
/// 最初的状态文件名。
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

/// 生产里的数据根：进程内只装一次。
#[cfg(not(test))]
static DATA_ROOT: OnceLock<PathBuf> = OnceLock::new();

/// 测试里的数据根：可以复位，好让每条用例自己装根、结束后不留给别的用例。
#[cfg(test)]
static DATA_ROOT: parking_lot::Mutex<Option<PathBuf>> = parking_lot::Mutex::new(None);

/// 测试里换根的闸门：装根、断言、复位在一条用例里做完，不跟别的用例交错。
#[cfg(test)]
static DATA_ROOT_GATE: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// 装一个进程级数据根（启动时调一次；重复调用保留第一次的值）。
pub fn set_data_root(root: &Path) {
    install_data_root(root);
}

/// 生产里只装了第一次的那个根。
#[cfg(not(test))]
fn install_data_root(root: &Path) {
    _ = DATA_ROOT.set(root.to_path_buf());
}

/// 测试里同样保留第一份，直到测试用的复位入口把它清掉。
#[cfg(test)]
fn install_data_root(root: &Path) {
    DATA_ROOT.lock().get_or_insert_with(|| root.to_path_buf());
}

/// 当前数据根；没装过就是 `.`（相对当前工作目录）。
#[must_use]
pub fn data_root() -> PathBuf {
    installed_data_root().unwrap_or_else(|| PathBuf::from("."))
}

/// 已经装好的数据根；没装过就是 `None`。
#[cfg(not(test))]
fn installed_data_root() -> Option<PathBuf> {
    DATA_ROOT.get().cloned()
}

/// 已经装好的数据根；没装过就是 `None`。
#[cfg(test)]
fn installed_data_root() -> Option<PathBuf> {
    DATA_ROOT.lock().clone()
}

/// 测试专用：把数据根复位成「没装过」。
#[cfg(test)]
fn reset_data_root() {
    *DATA_ROOT.lock() = None;
}

/// 测试专用：拿换根的闸门，守卫活到用例结束。
#[cfg(test)]
fn data_root_gate() -> parking_lot::MutexGuard<'static, ()> {
    DATA_ROOT_GATE.lock()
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
#[must_use]
fn data_dir_name_for_port(port: u16) -> String {
    format!("{DATA_DIR_PREFIX}-{port}")
}

/// 上一代使用的数据目录名（不含父目录）。
#[must_use]
fn legacy_data_dir_name_for_port(port: u16) -> String {
    format!("{LEGACY_DATA_DIR_PREFIX}-{port}")
}

/// 最初那代使用的数据目录名（不含父目录）。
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
/// 只记数量与落地的新名，不记旧名：这个值会被直接写进日志。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// 实际搬过去的项数。
    pub migrated: usize,
    /// 当前名已在位、旧名原样留下的项数。
    pub skipped: usize,
    /// 搬过去的项（落地后的名字，按搬迁顺序）。
    pub moved: Vec<String>,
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
pub fn migrate_legacy_log(root: &Path) -> Result<MigrationReport, String> {
    let mut report = MigrationReport::default();
    migrate_name_chain(root, &LOG_FILE_NAMES, &mut report)?;
    Ok(report)
}

/// 启动迁移的结论：搬了什么、哪一步没搬动。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StartupMigration {
    /// 搬过去的东西（落地后的名字，按搬迁顺序）。
    pub moved: Vec<String>,
    /// 失败原因。非空时旧数据原地留着，调用方照常启动。
    pub failures: Vec<String>,
}

/// 启动时调一次（数据根已经装好之后）：把旧布局搬到当前名，并报告结果。
///
/// 判定条件，按顺序：
/// 1. 先搬旧日志名：这条链与数据目录无关，一条链上没有旧名不影响另一条；
/// 2. 数据根里没有 `archive-data-<端口>` / `nyarl-data-<端口>` 目录 → 不动；
/// 3. 数据根里已经有当前名的 `data-<端口>` 数据目录（新根已有数据）→ 整次不动，
///    旧目录原样留着；
/// 4. 否则逐个端口搬数据目录、容器名与状态文件名。
///
/// 失败只打一条警告（标准错误 + 调试日志）并继续用当前根，从不返回错误：旧数据搬
/// 不动不该让人打不开程序。成功时输出搬了哪些。
pub fn migrate_on_startup(root: &Path) -> StartupMigration {
    let mut outcome = StartupMigration::default();
    match migrate_legacy_log(root) {
        Ok(report) => outcome.moved.extend(report.moved),
        Err(error) => outcome.failures.push(error),
    }
    let legacy = match legacy_layout_ports(root) {
        Ok(ports) => ports,
        Err(error) => {
            outcome.failures.push(error);
            Vec::new()
        }
    };
    if !legacy.is_empty() && !has_current_data(root) {
        for port in legacy {
            match migrate_legacy_layout(root, port) {
                Ok(report) => outcome.moved.extend(report.moved),
                Err(error) => {
                    // 一条链失败就停下：后面几条的现场通常一样，逐条报只是刷屏。
                    outcome.failures.push(error);
                    break;
                }
            }
        }
    }
    report_startup_migration(&outcome);
    outcome
}

/// 把结论写进标准错误与调试日志（调试日志可能还没装，`debug_log` 自己会跳过）。
fn report_startup_migration(outcome: &StartupMigration) {
    for failure in &outcome.failures {
        let line = format!("旧布局迁移失败（继续使用当前数据根）：{failure}");
        crate::debug::debug_log(&format!("[migrate] {line}"));
        eprintln!("{line}");
    }
    if !outcome.moved.is_empty() {
        let line = format!("已迁移旧布局：{}", outcome.moved.join("、"));
        crate::debug::debug_log(&format!("[migrate] {line}"));
        eprintln!("{line}");
    }
}

/// 数据根下所有旧布局数据目录的端口，从小到大。
fn legacy_layout_ports(root: &Path) -> Result<Vec<u16>, String> {
    let mut ports = std::collections::BTreeSet::new();
    for entry in list_dir(root)? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !entry.path().is_dir() {
            continue;
        }
        let port = [LEGACY_DATA_DIR_PREFIX, ORIGINAL_DATA_DIR_PREFIX]
            .iter()
            .find_map(|prefix| name.strip_prefix(*prefix)?.strip_prefix('-'))
            .and_then(|digits| digits.parse::<u16>().ok());
        if let Some(port) = port {
            ports.insert(port);
        }
    }
    Ok(ports.into_iter().collect())
}

/// 数据根里是否已经有当前布局的数据目录（`data-<端口>`）。
fn has_current_data(root: &Path) -> bool {
    list_dir(root).is_ok_and(|entries| {
        entries.iter().any(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            entry.path().is_dir()
                && name
                    .strip_prefix(DATA_DIR_PREFIX)
                    .and_then(|rest| rest.strip_prefix('-'))
                    .is_some_and(|digits| digits.parse::<u16>().is_ok())
        })
    })
}

/// 列出数据根；根还不存在就等于空目录（首次启动：没有旧布局，也没有新数据）。
fn list_dir(root: &Path) -> Result<Vec<std::fs::DirEntry>, String> {
    match std::fs::read_dir(root) {
        Ok(entries) => Ok(entries.flatten().collect()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(format!("cannot list {}: {error}", root.display())),
    }
}

/// 一条名字链：`[当前名, 上一代旧名, 最初旧名]`。
const CONTAINER_FILE_NAMES: [&str; 3] = [
    CONTAINER_FILE_NAME,
    LEGACY_CONTAINER_FILE_NAME,
    ORIGINAL_CONTAINER_FILE_NAME,
];
const STATE_FILE_NAMES: [&str; 3] = [
    STATE_FILE_NAME,
    LEGACY_STATE_FILE_NAME,
    ORIGINAL_STATE_FILE_NAME,
];
const LOG_FILE_NAMES: [&str; 3] = [LOG_FILE_NAME, LEGACY_LOG_FILE_NAME, ORIGINAL_LOG_FILE_NAME];

/// 指定端口的数据目录三代完整目录名：当前、上一代、最初。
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
            Ok(()) => {
                report.migrated += 1;
                report.moved.push(current.as_ref().to_owned());
            }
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
mod tests;

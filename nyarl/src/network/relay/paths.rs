//! relay 持久化路径：全部拼在数据根下，并把旧位置（进程当前目录）的文件搬进来。
//!
//! 数据根由 [`crate::brand::data_root`] 给出（`--data-root` → 环境变量 → 当前目录），
//! 目录名在 [`crate::brand`] 里定，这里只负责拼路径与迁移。
//!
//! 迁移语义见 [`migrate_file_into`] 与 [`migrate_dir_into`]：新位置缺、旧位置有时
//! 复制 → 逐字节校验 → 删旧；两处都有时以新位置为准并告警；任一步失败都保留旧副本
//! 并返回错误。重复调用只在第一次真正落地。

use std::path::{Path, PathBuf};

use super::crypto::write_sensitive_file;
use crate::brand;

/// TLS 证书文件名（relay 数据目录下）。
const TLS_CERT_FILE_NAME: &str = "tls-cert.der";
/// TLS 私钥文件名（relay 数据目录下）。
const TLS_KEY_FILE_NAME: &str = "tls-key.der";
/// manager 的 fjall 数据库目录名（relay 数据目录下）。
const MANAGER_DB_DIR_NAME: &str = "fjall_db";
/// 「下一张 TLS 证书指纹」文件名（relay 数据目录下）。
const NEXT_TLS_FINGERPRINT_FILE_NAME: &str = "relay-next-tls-fingerprint.hex";
/// relay 通道种子密钥文件名（relay 数据目录下）。旧位置是当前目录直下的同名文件。
const KEY_SEED_FILE_NAME: &str = "relay-key.bin";

/// 旧位置：进程当前目录。
const LEGACY_ROOT: &str = ".";

const TLS_CERT_WHAT: &str = "relay TLS 证书";
const TLS_KEY_WHAT: &str = "relay TLS 私钥";
const NEXT_TLS_FINGERPRINT_WHAT: &str = "relay 下一张 TLS 证书指纹文件";
const MANAGER_DB_WHAT: &str = "relay manager 数据库目录";
const ROOM_DB_WHAT: &str = "relay 房间数据库目录";
const ROOM_FILES_WHAT: &str = "relay 房间文件目录";
const KEY_SEED_WHAT: &str = "relay 通道种子密钥文件";

/// 迁移时新副本的落盘方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileMode {
    /// 普通文件：沿用 `std::fs::write` 的默认权限。
    Plain,
    /// 敏感文件：仅当前用户可读写，写完落盘同步。
    Private,
}

// ── 数据根下的路径 ──

/// 数据根下的 TLS 证书。
#[must_use]
pub(crate) fn tls_cert_path_at(root: &Path) -> PathBuf {
    brand::relay_data_dir_at(root).join(TLS_CERT_FILE_NAME)
}

/// 数据根下的 TLS 私钥。
#[must_use]
pub(crate) fn tls_key_path_at(root: &Path) -> PathBuf {
    brand::relay_data_dir_at(root).join(TLS_KEY_FILE_NAME)
}

/// 数据根下的「下一张 TLS 证书指纹」文件。
#[must_use]
pub(crate) fn next_tls_fingerprint_path_at(root: &Path) -> PathBuf {
    brand::relay_data_dir_at(root).join(NEXT_TLS_FINGERPRINT_FILE_NAME)
}

/// 当前数据根下的「下一张 TLS 证书指纹」文件。
#[must_use]
pub(crate) fn next_tls_fingerprint_path() -> PathBuf {
    next_tls_fingerprint_path_at(&brand::data_root())
}

/// 数据根下的 relay 通道种子密钥文件。
#[must_use]
pub(crate) fn relay_key_seed_path_at(root: &Path) -> PathBuf {
    brand::relay_data_dir_at(root).join(KEY_SEED_FILE_NAME)
}

/// 当前数据根下的 relay 通道种子密钥文件；首次调用时把旧位置的文件搬过来（幂等，结果缓存）。
///
/// 种子丢了会被重新生成，派生出的 relay key 随之改变，既有房间的存储数据就解不开了，
/// 所以读种子前必须经过这里：迁移失败返回错误，由调用方失败关闭。
///
/// # Errors
///
/// 迁移失败（旧副本保留）时返回错误；同一进程内重试返回同一结果。
pub(crate) fn relay_key_seed_path() -> Result<PathBuf, String> {
    static PREPARED: std::sync::OnceLock<Result<PathBuf, String>> = std::sync::OnceLock::new();
    PREPARED
        .get_or_init(|| {
            prepare_relay_key_seed_path_at(&brand::data_root(), Path::new(LEGACY_ROOT))
        })
        .clone()
}

/// 指定数据根与旧位置的 [relay_key_seed_path]。
///
/// # Errors
///
/// 建 relay 数据目录失败，或文件迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_relay_key_seed_path_at(
    root: &Path,
    legacy_root: &Path,
) -> Result<PathBuf, String> {
    let target = relay_key_seed_path_at(root);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!("创建 relay 数据目录 {} 失败: {e}", parent.display())
        })?;
    }
    // 旧位置是进程当前目录直下的 relay-key.bin，不是 relay-manager-data 里的。
    if migrate_file_into(
        &legacy_root.join(KEY_SEED_FILE_NAME),
        &target,
        KEY_SEED_WHAT,
        FileMode::Private,
    )? {
        eprintln!(
            "[Relay] 已把旧位置的 relay 通道种子密钥搬到 {}",
            target.display()
        );
    }
    Ok(target)
}

/// 数据根下的 manager 数据库目录。
#[must_use]
pub(crate) fn manager_db_dir_at(root: &Path) -> PathBuf {
    brand::relay_data_dir_at(root).join(MANAGER_DB_DIR_NAME)
}

/// 数据根下的房间数据库目录。
#[must_use]
pub(crate) fn room_db_dir_at(root: &Path, room_id_hex: &str) -> PathBuf {
    brand::relay_room_dir_at(root, room_id_hex)
}

/// 数据根下的房间文件目录。
#[must_use]
pub(crate) fn files_dir_at(root: &Path, room_id_hex: &str) -> PathBuf {
    brand::relay_files_dir_at(root, room_id_hex)
}

// ── 就位（建目录 + 迁移旧位置） ──

/// TLS 证书与私钥的数据根路径，就位时把旧位置的两份文件搬过来（幂等）。
///
/// # Errors
///
/// 建 relay 数据目录失败，或任一文件迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_relay_tls_identity_paths() -> Result<(PathBuf, PathBuf), String> {
    prepare_relay_tls_identity_paths_at(&brand::data_root(), Path::new(LEGACY_ROOT))
}

/// 指定数据根与旧位置的 [`prepare_relay_tls_identity_paths`]。
///
/// # Errors
///
/// 建 relay 数据目录失败，或任一文件迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_relay_tls_identity_paths_at(
    root: &Path,
    legacy_root: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    let cert = tls_cert_path_at(root);
    let key = tls_key_path_at(root);
    if let Some(parent) = cert.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "创建 relay 数据目录 {} 失败: {e}",
                parent.display()
            )
        })?;
    }
    // 证书与私钥各搬各的：新位置已有一份就按「新位置为准」不动它，另一半仍从旧位置补上。
    if migrate_file_into(
        &tls_cert_path_at(legacy_root),
        &cert,
        TLS_CERT_WHAT,
        FileMode::Plain,
    )? {
        eprintln!("[Relay] 已把旧位置的 relay TLS 证书搬到 {}", cert.display());
    }
    if migrate_file_into(
        &tls_key_path_at(legacy_root),
        &key,
        TLS_KEY_WHAT,
        FileMode::Private,
    )? {
        eprintln!("[Relay] 已把旧位置的 relay TLS 私钥搬到 {}", key.display());
    }
    Ok((cert, key))
}

/// 「下一张 TLS 证书指纹」的数据根路径，就位时把旧位置的文件搬过来（幂等，不生成新文件）。
///
/// # Errors
///
/// 迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_relay_next_tls_fingerprint_path() -> Result<PathBuf, String> {
    prepare_relay_next_tls_fingerprint_path_at(&brand::data_root(), Path::new(LEGACY_ROOT))
}

/// 指定数据根与旧位置的 [`prepare_relay_next_tls_fingerprint_path`]。
///
/// # Errors
///
/// 迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_relay_next_tls_fingerprint_path_at(
    root: &Path,
    legacy_root: &Path,
) -> Result<PathBuf, String> {
    let target = next_tls_fingerprint_path_at(root);
    if migrate_file_into(
        &next_tls_fingerprint_path_at(legacy_root),
        &target,
        NEXT_TLS_FINGERPRINT_WHAT,
        FileMode::Plain,
    )? {
        eprintln!(
            "[Relay] 已把旧位置的 relay 下一张 TLS 证书指纹搬到 {}",
            target.display()
        );
    }
    Ok(target)
}

/// manager 数据库目录的数据根路径，就位时把旧位置的目录搬过来（幂等）。
///
/// # Errors
///
/// 建 relay 数据目录失败，或目录迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_manager_db_dir() -> Result<PathBuf, String> {
    prepare_manager_db_dir_at(&brand::data_root(), Path::new(LEGACY_ROOT))
}

/// 指定数据根与旧位置的 [`prepare_manager_db_dir`]。
///
/// # Errors
///
/// 建 relay 数据目录失败，或目录迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_manager_db_dir_at(
    root: &Path,
    legacy_root: &Path,
) -> Result<PathBuf, String> {
    let target = manager_db_dir_at(root);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "创建 relay 数据目录 {} 失败: {e}",
                parent.display()
            )
        })?;
    }
    if migrate_dir_into(&manager_db_dir_at(legacy_root), &target, MANAGER_DB_WHAT)? {
        eprintln!(
            "[Relay] 已把旧位置的 relay manager 数据库搬到 {}",
            target.display()
        );
    }
    Ok(target)
}

/// 房间数据库目录的数据根路径，就位时把旧位置的目录搬过来（幂等）。
///
/// 数据根下已有的短名目录（`relay-room-<8 位 hex>`，早期布局）原地继续用，不改名。
///
/// # Errors
///
/// 目录迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_room_db_dir(room_id_hex: &str) -> Result<PathBuf, String> {
    prepare_room_db_dir_at(&brand::data_root(), Path::new(LEGACY_ROOT), room_id_hex)
}

/// 指定数据根与旧位置的 [`prepare_room_db_dir`]。
///
/// # Errors
///
/// 目录迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_room_db_dir_at(
    root: &Path,
    legacy_root: &Path,
    room_id_hex: &str,
) -> Result<PathBuf, String> {
    let target = room_db_dir_at(root, room_id_hex);
    let short = short_room_id_hex(room_id_hex);
    let legacy_full = room_db_dir_at(legacy_root, room_id_hex);
    if target.exists() {
        warn_if_present_at_both(&legacy_full, &target, ROOM_DB_WHAT);
        if let Some(short) = short {
            warn_if_present_at_both(&room_db_dir_at(legacy_root, short), &target, ROOM_DB_WHAT);
        }
        return Ok(target);
    }
    // 数据根下的短名目录是数据根启用后长出来的旧布局，原地继续用。
    if let Some(short) = short {
        let short_target = room_db_dir_at(root, short);
        if short_target.exists() {
            return Ok(short_target);
        }
    }
    if migrate_dir_into(&legacy_full, &target, ROOM_DB_WHAT)? {
        eprintln!(
            "[Relay] 已把旧位置的 relay 房间数据库搬到 {}",
            target.display()
        );
        return Ok(target);
    }
    if let Some(short) = short {
        if migrate_dir_into(&room_db_dir_at(legacy_root, short), &target, ROOM_DB_WHAT)? {
            eprintln!(
                "[Relay] 已把旧位置的 relay 房间数据库搬到 {}",
                target.display()
            );
        }
    }
    Ok(target)
}

/// 房间文件目录的数据根路径，就位时把旧位置的目录搬过来（幂等）。
///
/// # Errors
///
/// 目录迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_files_dir(room_id_hex: &str) -> Result<PathBuf, String> {
    prepare_files_dir_at(&brand::data_root(), Path::new(LEGACY_ROOT), room_id_hex)
}

/// 指定数据根与旧位置的 [`prepare_files_dir`]。
///
/// # Errors
///
/// 目录迁移失败（旧副本保留）时返回错误。
pub(crate) fn prepare_files_dir_at(
    root: &Path,
    legacy_root: &Path,
    room_id_hex: &str,
) -> Result<PathBuf, String> {
    let target = files_dir_at(root, room_id_hex);
    if migrate_dir_into(
        &files_dir_at(legacy_root, room_id_hex),
        &target,
        ROOM_FILES_WHAT,
    )? {
        eprintln!(
            "[Relay] 已把旧位置的 relay 房间文件目录搬到 {}",
            target.display()
        );
    }
    Ok(target)
}

/// 早期布局的房间目录用的是房间 id 的前 8 位 hex。
fn short_room_id_hex(room_id_hex: &str) -> Option<&str> {
    (room_id_hex.len() > 8).then(|| room_id_hex.get(..8)).flatten()
}

// ── 迁移 ──

/// 把旧位置的文件搬到 `target`（幂等）。
///
/// - `target` 已有：以它为准；`legacy` 也还在且不是同一个文件时告警，旧文件一个字节不动
/// - `target` 没有、`legacy` 有：复制 → 读回逐字节比对 → 删旧；任一步失败返回错误，旧文件保留
/// - 都没有：什么都不做，交给调用方决定是否生成
///
/// 返回这次是否真的搬了。
///
/// # Errors
///
/// 读旧文件、建目录、写新文件、读回校验或删旧文件失败时返回错误描述。
pub(crate) fn migrate_file_into(
    legacy: &Path,
    target: &Path,
    what: &str,
    mode: FileMode,
) -> Result<bool, String> {
    if target.exists() {
        warn_if_present_at_both(legacy, target, what);
        return Ok(false);
    }
    let data = match std::fs::read(legacy) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(format!(
                "读取旧位置{what} {} 失败: {error}",
                legacy.display()
            ))
        }
    };
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "创建{what}目录 {} 失败: {e}",
                parent.display()
            )
        })?;
    }
    match mode {
        FileMode::Plain => std::fs::write(target, &data)
            .map_err(|e| format!("写入{what} {} 失败: {e}", target.display()))?,
        FileMode::Private => write_sensitive_file(target, &data)?,
    }
    let copied = std::fs::read(target)
        .map_err(|e| format!("读回{what} {} 失败: {e}", target.display()))?;
    if copied != data {
        // 校验不过时不要留下半份新副本把后续启动卡在「新位置已有」。
        let _ = std::fs::remove_file(target);
        return Err(format!(
            "{what}复制到 {} 后校验不一致",
            target.display()
        ));
    }
    match std::fs::remove_file(legacy) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "删除旧位置{what} {} 失败: {error}",
                legacy.display()
            ))
        }
    }
    Ok(true)
}

/// 把旧位置的目录树搬到 `target`（幂等），语义同 [`migrate_file_into`]。
///
/// 校验覆盖整棵树的相对路径集合与每个文件的字节；校验不过或复制中断时删掉半份新目录，
/// 旧目录一个字节不动。
///
/// # Errors
///
/// 读旧目录、建目录、复制、校验或删旧目录失败时返回错误描述。
pub(crate) fn migrate_dir_into(legacy: &Path, target: &Path, what: &str) -> Result<bool, String> {
    if target.exists() {
        warn_if_present_at_both(legacy, target, what);
        return Ok(false);
    }
    if !legacy.exists() {
        return Ok(false);
    }
    let copied = copy_dir_tree(legacy, target)
        .map_err(|error| format!("{what}迁移失败: {error}"))
        .and_then(|()| {
            if dir_trees_match(legacy, target)? {
                Ok(())
            } else {
                Err(format!(
                    "{what}复制到 {} 后校验不一致",
                    target.display()
                ))
            }
        });
    if let Err(error) = copied {
        // 半份新目录会让后续启动以为「新位置已有」，这里连同已复制的文件一起清掉。
        let _ = std::fs::remove_dir_all(target);
        return Err(error);
    }
    match std::fs::remove_dir_all(legacy) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "删除旧位置{what} {} 失败: {error}",
                legacy.display()
            ))
        }
    }
    Ok(true)
}

/// 两个路径是否指向同一个文件或目录（路径字面不同也不影响判定）。
fn same_entry(left: &Path, right: &Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

/// 两处都有时告警：以 `target` 为准，旧副本保持原样。
fn warn_if_present_at_both(legacy: &Path, target: &Path, what: &str) {
    if !target.exists() || !legacy.exists() || same_entry(legacy, target) {
        return;
    }
    eprintln!(
        "[Relay] 警告：{what}在旧位置 {} 与数据根 {} 两处都存在，以数据根为准，旧副本未改动",
        legacy.display(),
        target.display()
    );
}

/// 递归复制目录树（目录与文件权限随 `fs::copy` 一起带过去）。
fn copy_dir_tree(source: &Path, target: &Path) -> Result<(), String> {
    std::fs::create_dir_all(target)
        .map_err(|e| format!("创建目录 {} 失败: {e}", target.display()))?;
    let entries =
        std::fs::read_dir(source).map_err(|e| format!("读取目录 {} 失败: {e}", source.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取目录项 {} 失败: {e}", source.display()))?;
        let path = entry.path();
        let destination = target.join(entry.file_name());
        let metadata = entry
            .metadata()
            .map_err(|e| format!("读取 {} 的属性失败: {e}", path.display()))?;
        if metadata.is_dir() {
            copy_dir_tree(&path, &destination)?;
        } else {
            std::fs::copy(&path, &destination).map_err(|e| {
                format!(
                    "复制 {} 到 {} 失败: {e}",
                    path.display(),
                    destination.display()
                )
            })?;
        }
    }
    Ok(())
}

/// 两棵目录树的相对路径集合与每个文件的字节是否完全一致。
fn dir_trees_match(left: &Path, right: &Path) -> Result<bool, String> {
    let mut left_files = Vec::new();
    collect_files(left, left, &mut left_files)?;
    let mut right_files = Vec::new();
    collect_files(right, right, &mut right_files)?;
    if left_files != right_files {
        return Ok(false);
    }
    for relative in &left_files {
        let source = std::fs::read(left.join(relative))
            .map_err(|e| format!("读取 {} 失败: {e}", left.join(relative).display()))?;
        let target = std::fs::read(right.join(relative))
            .map_err(|e| format!("读取 {} 失败: {e}", right.join(relative).display()))?;
        if source != target {
            return Ok(false);
        }
    }
    Ok(true)
}

/// 收集目录树里所有文件的相对路径（按字典序，便于两棵树直接比较）。
fn collect_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("读取目录 {} 失败: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取目录项 {} 失败: {e}", dir.display()))?;
        let path = entry.path();
        let metadata = entry
            .metadata()
            .map_err(|e| format!("读取 {} 的属性失败: {e}", path.display()))?;
        if metadata.is_dir() {
            collect_files(root, &path, out)?;
        } else {
            let relative = path
                .strip_prefix(root)
                .map_err(|e| format!("{} 不在 {} 下: {e}", path.display(), root.display()))?;
            out.push(relative.to_path_buf());
        }
    }
    out.sort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        files_dir_at, manager_db_dir_at, next_tls_fingerprint_path, next_tls_fingerprint_path_at,
        prepare_files_dir_at, prepare_manager_db_dir_at, prepare_relay_key_seed_path_at,
        prepare_relay_next_tls_fingerprint_path_at, prepare_relay_tls_identity_paths_at,
        prepare_room_db_dir_at, relay_key_seed_path_at, room_db_dir_at, tls_cert_path_at,
        tls_key_path_at, FileMode, LEGACY_ROOT,
    };
    use std::path::Path;

    fn temp_root() -> tempfile::TempDir {
        tempfile::tempdir().expect("temp relay data root")
    }

    /// 旧位置：一个独立的「当前目录」替身，测试不会碰到仓库根目录。
    fn legacy_dir(root: &Path) -> std::path::PathBuf {
        root.join("old-cwd")
    }

    /// 在旧位置的 relay 数据目录里预置证书与私钥。
    fn seed_legacy_tls_identity(legacy_root: &Path, cert: [u8; 64], key: [u8; 32]) {
        let (cert_path, key_path) = (tls_cert_path_at(legacy_root), tls_key_path_at(legacy_root));
        std::fs::create_dir_all(cert_path.parent().expect("legacy cert parent"))
            .expect("mkdir legacy data dir");
        std::fs::write(cert_path, cert).expect("write legacy cert");
        std::fs::write(key_path, key).expect("write legacy key");
    }

    #[test]
    fn relay_paths_hang_under_the_given_root() {
        let root = Path::new("/probe/root");
        assert_eq!(
            tls_cert_path_at(root),
            root.join("relay-manager-data").join("tls-cert.der")
        );
        assert_eq!(
            tls_key_path_at(root),
            root.join("relay-manager-data").join("tls-key.der")
        );
        assert_eq!(
            next_tls_fingerprint_path_at(root),
            root.join("relay-manager-data")
                .join("relay-next-tls-fingerprint.hex")
        );
        assert_eq!(
            manager_db_dir_at(root),
            root.join("relay-manager-data").join("fjall_db")
        );
        assert_eq!(room_db_dir_at(root, "ab"), root.join("relay-room-ab"));
        assert_eq!(files_dir_at(root, "ab"), root.join("relay-files-ab"));
        // 旧位置就是「进程当前目录」这一个相对片段，不掺任何绝对前缀。
        let legacy_cert = tls_cert_path_at(Path::new(LEGACY_ROOT));
        assert!(!legacy_cert.is_absolute(), "{}", legacy_cert.display());
        assert_eq!(
            legacy_cert,
            Path::new(LEGACY_ROOT)
                .join("relay-manager-data")
                .join("tls-cert.der")
        );
        // 进程内路径一律由已装的数据根拼出来。
        let live = crate::brand::data_root();
        assert_eq!(next_tls_fingerprint_path(), next_tls_fingerprint_path_at(&live));
    }

    #[test]
    fn generating_the_tls_identity_writes_under_the_given_root() {
        let temp = temp_root();
        let root = temp.path();
        let (cert, key) =
            prepare_relay_tls_identity_paths_at(root, &legacy_dir(root)).expect("prepare tls paths");
        assert_eq!(cert, tls_cert_path_at(root));
        crate::network::tls::TlsCertIdentity::load_or_generate(
            cert.clone(),
            key.clone(),
            vec!["localhost".to_owned()],
            crate::network::tls::FingerprintAlgorithm::Sha256,
        )
        .expect("generate relay tls identity");
        assert!(cert.is_file() && key.is_file());
        assert!(cert.starts_with(root) && key.starts_with(root));
        assert!(
            !legacy_dir(root).exists(),
            "旧位置一个文件都不该出现"
        );
    }

    #[test]
    fn legacy_tls_identity_moves_into_the_data_root_once() {
        let temp = temp_root();
        let root = temp.path();
        let legacy = legacy_dir(root);
        seed_legacy_tls_identity(&legacy, [0x11u8; 64], [0x22u8; 32]);

        let (cert, key) =
            prepare_relay_tls_identity_paths_at(root, &legacy).expect("migrate tls identity");
        assert_eq!(std::fs::read(&cert).expect("read cert"), [0x11u8; 64]);
        assert_eq!(std::fs::read(&key).expect("read key"), [0x22u8; 32]);
        assert!(!tls_cert_path_at(&legacy).exists(), "校验后旧证书必须删掉");
        assert!(!tls_key_path_at(&legacy).exists(), "校验后旧私钥必须删掉");

        // 幂等：再跑一次什么都不做，内容不变。
        let (again_cert, again_key) =
            prepare_relay_tls_identity_paths_at(root, &legacy).expect("second prepare");
        assert_eq!(again_cert, cert);
        assert_eq!(again_key, key);
        assert_eq!(std::fs::read(&cert).expect("read cert again"), [0x11u8; 64]);
    }

    #[test]
    fn tls_identity_present_at_both_locations_keeps_the_data_root_copy() {
        let temp = temp_root();
        let root = temp.path();
        let legacy = legacy_dir(root);
        seed_legacy_tls_identity(&legacy, [0x11u8; 64], [0x22u8; 32]);
        let cert = tls_cert_path_at(root);
        let key = tls_key_path_at(root);
        std::fs::create_dir_all(cert.parent().expect("cert parent")).expect("mkdir data dir");
        std::fs::write(&cert, [0x33u8; 64]).expect("write data root cert");
        std::fs::write(&key, [0x44u8; 32]).expect("write data root key");

        prepare_relay_tls_identity_paths_at(root, &legacy).expect("both locations");
        assert_eq!(
            std::fs::read(&cert).expect("read cert"),
            [0x33u8; 64],
            "两处都有时以数据根为准"
        );
        assert!(
            tls_cert_path_at(&legacy).exists() && tls_key_path_at(&legacy).exists(),
            "两处都在时不删旧文件"
        );
    }

    #[test]
    fn next_tls_fingerprint_follows_the_data_root_and_moves_once() {
        let temp = temp_root();
        let root = temp.path();
        let legacy = legacy_dir(root);
        let legacy_fingerprint = next_tls_fingerprint_path_at(&legacy);
        std::fs::create_dir_all(legacy_fingerprint.parent().expect("legacy data dir"))
            .expect("mkdir legacy data dir");
        std::fs::write(&legacy_fingerprint, "ab".repeat(32)).expect("write legacy fingerprint");

        let target =
            prepare_relay_next_tls_fingerprint_path_at(root, &legacy).expect("migrate fingerprint");
        assert!(target.starts_with(root));
        assert_eq!(
            std::fs::read_to_string(&target).expect("read fingerprint"),
            "ab".repeat(32)
        );
        assert!(
            !legacy_fingerprint.exists(),
            "校验后旧文件必须删掉"
        );
        // 幂等，且旧位置与数据根都没有该文件时不凭空生成。
        prepare_relay_next_tls_fingerprint_path_at(root, &legacy).expect("second prepare");
        assert_eq!(std::fs::read_to_string(&target).expect("read again"), "ab".repeat(32));
        let empty = temp_root();
        let absent = prepare_relay_next_tls_fingerprint_path_at(empty.path(), &empty.path())
            .expect("nothing to migrate");
        assert!(!absent.exists());
    }

    #[test]
    fn legacy_manager_db_dir_moves_with_its_contents() {
        let temp = temp_root();
        let root = temp.path();
        let legacy = legacy_dir(root);
        let legacy_db = manager_db_dir_at(&legacy);
        std::fs::create_dir_all(legacy_db.join("nested")).expect("mkdir legacy db");
        std::fs::write(legacy_db.join("a.db"), b"alpha").expect("write a.db");
        std::fs::write(legacy_db.join("nested/b.db"), b"beta").expect("write b.db");

        let target = prepare_manager_db_dir_at(root, &legacy).expect("migrate manager db");
        assert_eq!(target, manager_db_dir_at(root));
        assert_eq!(std::fs::read(target.join("a.db")).expect("read a"), b"alpha");
        assert_eq!(
            std::fs::read(target.join("nested/b.db")).expect("read b"),
            b"beta"
        );
        assert!(!legacy_db.exists(), "校验后旧目录必须删掉");

        prepare_manager_db_dir_at(root, &legacy).expect("second prepare");
        assert_eq!(std::fs::read(target.join("a.db")).expect("read a again"), b"alpha");
    }

    #[test]
    fn legacy_room_db_and_file_dirs_move_into_the_data_root() {
        let temp = temp_root();
        let root = temp.path();
        let legacy = legacy_dir(root);
        let room_hex = "a".repeat(64);
        let db = room_db_dir_at(&legacy, &room_hex);
        std::fs::create_dir_all(&db).expect("mkdir legacy room db");
        std::fs::write(db.join("state.db"), b"room").expect("write room db");
        let files = files_dir_at(&legacy, &room_hex);
        std::fs::create_dir_all(files.join("chunk")).expect("mkdir legacy files");
        std::fs::write(files.join("chunk/chunk_0000"), b"payload").expect("write chunk");

        let db_target =
            prepare_room_db_dir_at(root, &legacy, &room_hex).expect("migrate room db dir");
        assert_eq!(db_target, room_db_dir_at(root, &room_hex));
        assert_eq!(
            std::fs::read(db_target.join("state.db")).expect("read room db"),
            b"room"
        );
        assert!(!db.exists(), "校验后旧目录必须删掉");

        let files_target = prepare_files_dir_at(root, &legacy, &room_hex).expect("migrate files");
        assert_eq!(files_target, files_dir_at(root, &room_hex));
        assert_eq!(
            std::fs::read(files_target.join("chunk/chunk_0000")).expect("read chunk"),
            b"payload"
        );
        assert!(!files.exists(), "校验后旧目录必须删掉");
    }

    #[test]
    fn early_short_room_dir_still_serves_from_the_data_root() {
        let temp = temp_root();
        let root = temp.path();
        let legacy = legacy_dir(root);
        let short_hex = "b".repeat(8);
        let short = room_db_dir_at(root, &short_hex);
        std::fs::create_dir_all(&short).expect("mkdir short room db");
        std::fs::write(short.join("state.db"), b"short").expect("write short db");

        let chosen = prepare_room_db_dir_at(root, &legacy, &(short_hex.clone() + &"c".repeat(56)))
            .expect("keep short dir");
        assert_eq!(chosen, short, "数据根下的短名目录原地继续用，不改名");
        assert!(short.join("state.db").is_file());
        assert!(!legacy.exists(), "旧位置没有东西可搬时不该建目录");
    }

    #[test]
    fn relay_seed_follows_the_data_root_and_moves_once() {
        let temp = temp_root();
        let root = temp.path();
        let legacy = legacy_dir(root);
        std::fs::create_dir_all(&legacy).expect("mkdir legacy dir");
        // 旧位置是当前目录直下的 relay-key.bin。
        std::fs::write(legacy.join("relay-key.bin"), [0x77u8; 48]).expect("write legacy seed");

        let target = prepare_relay_key_seed_path_at(root, &legacy).expect("migrate relay seed");
        assert_eq!(target, relay_key_seed_path_at(root));
        assert!(target.starts_with(root));
        assert_eq!(std::fs::read(&target).expect("read seed"), [0x77u8; 48]);
        assert!(
            !legacy.join("relay-key.bin").exists(),
            "校验后旧种子必须删掉"
        );
        // 幂等。
        prepare_relay_key_seed_path_at(root, &legacy).expect("second prepare");
        assert_eq!(std::fs::read(&target).expect("read seed again"), [0x77u8; 48]);
    }

    #[test]
    fn failed_migration_keeps_the_legacy_copy_and_reports_error() {
        let temp = temp_root();
        let root = temp.path();
        let legacy = legacy_dir(root);
        let db = room_db_dir_at(&legacy, &"d".repeat(64));
        std::fs::create_dir_all(&db).expect("mkdir legacy room db");
        std::fs::write(db.join("state.db"), b"room").expect("write room db");
        // 把 target 的父路径占成文件：建目录必然失败。
        std::fs::write(root.join("relay-room-probe"), b"blocker").expect("write blocker");
        let blocked = root.join("relay-room-probe").join("child");

        let error = super::migrate_dir_into(&db, &blocked, "探针目录")
            .expect_err("建目录失败必须返回错误");
        assert!(error.contains("探针目录"), "{error}");
        assert_eq!(
            std::fs::read(db.join("state.db")).expect("read legacy db"),
            b"room",
            "迁移失败时旧副本必须保留"
        );
        assert!(!blocked.exists(), "失败时不该留下半份新目录");
    }

    #[test]
    fn migration_skips_identical_legacy_and_target_paths() {
        let temp = temp_root();
        let root = temp.path();
        let legacy = root.join("same");
        std::fs::create_dir_all(&legacy).expect("mkdir legacy");
        std::fs::write(legacy.join("tls-cert.der"), [0x55u8; 16]).expect("write cert");

        assert!(
            !super::migrate_file_into(
                &legacy.join("tls-cert.der"),
                &legacy.join("tls-cert.der"),
                "探针文件",
                FileMode::Plain
            )
            .expect("same path is a no-op"),
            "同一个文件不该被当成「需要迁移」"
        );
        assert!(legacy.join("tls-cert.der").is_file(), "同一路径下文件不动");
    }
}

//! 本地存储入口：`AppStorage` 把 6 个键空间挂到单文件加密容器上
//! （[`crate::store::container`]），并负责旧 fjall 目录的一次性导入。
//!
//! 键空间编号：0 = auth（设备密钥区，登录前可读写），1..=5 = config / rooms /
//! history / notes / peers（口令密钥区，解锁后可读写）。
//!
//! 旧库迁移：首次启动发现 `fjall_db/` 且容器为空时，把 auth 区导入容器（并
//! 采用旧库的登录校验值作为容器头部），其余 5 个区标记为待导入、在登录成功
//! 解锁口令区后补完。原 `fjall_db/` 目录**不删除、不原地修改**：读取只在它的
//! 一份临时副本上进行，副本用完即删。

use crate::error::PqcError;
use crate::store::container::{
    OptimisticTxDatabase, OptimisticTxKeyspace, OptimisticWriteTx, PersistMode, Snapshot,
    CONTAINER_FILE_NAME, SLOT_REAL,
};
use std::path::{Path, PathBuf};

/// 旧 fjall 库目录名（相对数据目录）。
const LEGACY_DIR_NAME: &str = "fjall_db";
/// 旧库键空间名，顺序与容器键空间号一致。
const LEGACY_KEYSPACES: [&str; 6] = ["auth", "config", "rooms", "history", "notes", "peers"];
/// 迁移状态标记（写在设备区）。
const MIGRATION_MARKER: &[u8] = b"storage:legacy_import_v1";
const MIGRATION_PENDING: &[u8] = b"pending";
const MIGRATION_DONE: &[u8] = b"done";
/// 旧库口令校验值记录（`nyarl-login-argon2id-v3\0 || salt || verifier`）。
const LEGACY_LOGIN_VERIFIER_KEY: &[u8] = b"auth:default:login_verifier_v3";
/// 旧库设备因子记录（`nyarl-login-tpm-binding-v1\0 || sealed`）。
const LEGACY_DEVICE_BINDING_KEY: &[u8] = b"auth:default:login_tpm_binding_v1";
const LOGIN_VERIFIER_PREFIX: &[u8] = b"nyarl-login-argon2id-v3\0";
const LOGIN_DEVICE_BINDING_PREFIX: &[u8] = b"nyarl-login-tpm-binding-v1\0";
const LOGIN_SALT_LEN: usize = 16;
const LOGIN_HASH_LEN: usize = 32;

static MIGRATION_NOTICE: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

/// 取走一次性迁移提示（同一进程内只会返回一次）。
pub fn take_migration_notice() -> Option<String> {
    MIGRATION_NOTICE.lock().take()
}

#[derive(Clone)]
pub struct AppStorage {
    pub db: OptimisticTxDatabase,
    pub data_dir: String,
    pub auth_ks: OptimisticTxKeyspace,
    pub config_ks: OptimisticTxKeyspace,
    pub rooms_ks: OptimisticTxKeyspace,
    pub history_ks: OptimisticTxKeyspace,
    pub notes_ks: OptimisticTxKeyspace,
    pub peers_ks: OptimisticTxKeyspace,
}

impl AppStorage {
    /// 打开数据目录下的单文件容器；容器为空且存在旧 fjall 目录时先做一次导入。
    ///
    /// # Errors
    ///
    /// 容器打开、页日志认证或旧库导入失败时返回 `PqcError`。
    pub fn open(path: &str) -> Result<Self, PqcError> {
        let dir = Path::new(path);
        std::fs::create_dir_all(dir).map_err(PqcError::Io)?;
        let db = OptimisticTxDatabase::open(&dir.join(CONTAINER_FILE_NAME))?;
        let storage = Self {
            auth_ks: db.keyspace(0),
            config_ks: db.keyspace(1),
            rooms_ks: db.keyspace(2),
            history_ks: db.keyspace(3),
            notes_ks: db.keyspace(4),
            peers_ks: db.keyspace(5),
            db,
            data_dir: path.to_owned(),
        };
        storage.import_legacy_once()?;
        Ok(storage)
    }

    /// 基于快照的只读操作（通过键空间读）
    pub(crate) fn ks_read<T, F>(
        db: &OptimisticTxDatabase,
        ks: &OptimisticTxKeyspace,
        f: F,
    ) -> Result<T, PqcError>
    where
        F: FnOnce(&Snapshot, &OptimisticTxKeyspace) -> Result<T, PqcError>,
    {
        let snapshot = db.read_tx();
        f(&snapshot, ks)
    }

    /// 基于容器的写入事务（通过键空间写）
    pub(crate) fn ks_write<F>(
        db: &OptimisticTxDatabase,
        ks: &OptimisticTxKeyspace,
        f: F,
    ) -> Result<(), PqcError>
    where
        F: FnOnce(&mut OptimisticWriteTx, &OptimisticTxKeyspace) -> Result<(), PqcError>,
    {
        let mut tx = db
            .write_tx()
            .map_err(|e| PqcError::Storage(format!("ks write_tx: {e}")))?;
        f(&mut tx, ks)?;
        tx.commit()
            .map_err(|e| PqcError::Storage(format!("ks commit: {e}")))?;
        Ok(())
    }

    /// 通用写入事务
    pub(crate) fn write_tx<F, T>(&self, f: F) -> Result<T, PqcError>
    where
        F: FnOnce(&mut OptimisticWriteTx) -> Result<T, PqcError>,
    {
        let mut tx = self
            .db
            .write_tx()
            .map_err(|e| PqcError::Storage(format!("tx: {e}")))?;
        let result = f(&mut tx)?;
        tx.commit()
            .map_err(|e| PqcError::Storage(format!("commit: {e}")))?;
        Ok(result)
    }

    /// 焚毁所有数据：清空容器并删除数据目录
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn wipe_all_data(&self) -> Result<(), PqcError> {
        self.db.clear_all()?;
        // 先放掉容器文件句柄，Windows 上才能把目录整个删掉。
        self.db.close();
        let path = Path::new(&self.data_dir);
        if path.exists() {
            std::fs::remove_dir_all(path).map_err(PqcError::Io)?;
        }
        Ok(())
    }

    /// 建立口令档案时把设备因子与口令派生密钥装进容器头部。
    ///
    /// # Errors
    ///
    /// 头部写盘失败、或口令区已有别的密钥写入过的记录时返回 `PqcError`。
    pub(crate) fn initialize_container(
        &self,
        salt: &[u8; LOGIN_SALT_LEN],
        verifier: &[u8; LOGIN_HASH_LEN],
        base_key: &[u8; 32],
        device_secret: &[u8; 32],
        sealed_device: &[u8],
    ) -> Result<(), PqcError> {
        self.db.attach_device_factor(device_secret, sealed_device)?;
        self.db.attach_passphrase(salt, verifier, base_key)?;
        Ok(())
    }

    /// 登录成功后解锁当前口令命中的密钥槽，并补完可能待办的旧库导入。
    ///
    /// # Errors
    ///
    /// 容器头部缺档、重扫失败或旧库导入失败时返回 `PqcError`。
    pub(crate) fn unlock_container(
        &self,
        slot: usize,
        base_key: &[u8; 32],
    ) -> Result<bool, PqcError> {
        let unlocked = self.db.unlock(slot, base_key)?;
        // 待办的旧库导入只发生在真库：不能把真库的条目写进假库。
        if unlocked && slot == SLOT_REAL {
            self.finish_pending_legacy_import()?;
        }
        Ok(unlocked)
    }

    fn legacy_dir(&self) -> PathBuf {
        Path::new(&self.data_dir).join(LEGACY_DIR_NAME)
    }

    fn read_marker(&self) -> Option<Vec<u8>> {
        Self::ks_read(&self.db, &self.auth_ks, |snapshot, ks| {
            Ok(snapshot
                .get(ks, MIGRATION_MARKER)
                .map_err(|e| PqcError::Storage(format!("read migration marker: {e}")))?
                .map(|value| value.as_ref().to_vec()))
        })
        .ok()
        .flatten()
    }

    fn write_marker(&self, value: &[u8]) -> Result<(), PqcError> {
        Self::ks_write(&self.db, &self.auth_ks, |tx, ks| {
            tx.insert(ks, MIGRATION_MARKER, value);
            Ok(())
        })
        .map_err(|e| PqcError::Storage(format!("write migration marker: {e}")))
    }

    fn all_keyspaces(&self) -> [&OptimisticTxKeyspace; 6] {
        [
            &self.auth_ks,
            &self.config_ks,
            &self.rooms_ks,
            &self.history_ks,
            &self.notes_ks,
            &self.peers_ks,
        ]
    }

    fn container_is_empty(&self) -> bool {
        self.all_keyspaces()
            .iter()
            .all(|ks| self.db.read_tx().iter(ks).next().is_none())
    }

    /// 首次启动时把旧 fjall 库导入容器（每个容器只会走一次）。
    fn import_legacy_once(&self) -> Result<(), PqcError> {
        if self.read_marker().is_some() {
            return Ok(());
        }
        let legacy = self.legacy_dir();
        if !legacy.is_dir() {
            return Ok(());
        }
        if !self.container_is_empty() {
            // 容器已经有数据：旧目录只剩历史意义，标记为已处理，不再导入。
            return self.write_marker(MIGRATION_DONE);
        }

        let spaces = read_legacy_spaces(&legacy)?;
        let auth_entries = spaces.first().cloned().unwrap_or_default();
        let has_data_entries = spaces.iter().skip(1).any(|entries| !entries.is_empty());

        // 设备的登录因子与校验值先落到容器头部，设备区才可写。
        let sealed_device = auth_entries
            .iter()
            .find(|(key, _)| key.as_slice() == LEGACY_DEVICE_BINDING_KEY)
            .and_then(|(_, value)| value.strip_prefix(LOGIN_DEVICE_BINDING_PREFIX))
            .map(<[u8]>::to_vec);
        // 设备区只能由设备因子派生的密钥加解密：拿不到设备因子就导不进设备区，
        // 旧 auth 记录留在旧目录里（这种旧档案本身已是 UnsupportedLegacy，登录
        // 会被拒绝，不会静默换成新档案）。
        let mut device_attached = false;
        if let Some(sealed) = sealed_device {
            match crate::auth::passphrase::unseal_device_factor(&sealed) {
                Ok(secret) => {
                    self.db.attach_device_factor(&secret, &sealed)?;
                    device_attached = true;
                }
                Err(error) => crate::dlog!(
                    "[storage] 旧库设备因子无法解封，设备区不导入：{error}"
                ),
            }
        }
        if let Some((salt, verifier)) = auth_entries
            .iter()
            .find(|(key, _)| key.as_slice() == LEGACY_LOGIN_VERIFIER_KEY)
            .and_then(|(_, value)| parse_legacy_verifier(value))
        {
            self.db.adopt_passphrase_header(&salt, &verifier)?;
        }

        if device_attached && !auth_entries.is_empty() {
            self.db.import_entries(0, &auth_entries)?;
        }
        if has_data_entries {
            self.write_marker(MIGRATION_PENDING)?;
        } else {
            self.write_marker(MIGRATION_DONE)?;
        }
        self.db.persist(PersistMode::SyncAll)?;
        crate::dlog!(
            "[storage] 旧 fjall 库已导入加密容器（auth {} 条，设备因子已装填={device_attached}），原目录保留：{}",
            auth_entries.len(),
            legacy.display()
        );
        Ok(())
    }

    /// 口令区解锁后补完旧库剩余 5 个键空间的导入。
    fn finish_pending_legacy_import(&self) -> Result<(), PqcError> {
        if self.read_marker().as_deref() != Some(MIGRATION_PENDING) {
            return Ok(());
        }
        let legacy = self.legacy_dir();
        let mut imported = 0usize;
        if legacy.is_dir() {
            let spaces = read_legacy_spaces(&legacy)?;
            for (space, entries) in spaces.iter().enumerate().skip(1) {
                let space = u8::try_from(space)
                    .map_err(|_| PqcError::Storage("legacy keyspace index overflow".into()))?;
                if entries.is_empty() {
                    continue;
                }
                self.db.import_entries(space, entries)?;
                imported = imported.saturating_add(entries.len());
            }
        }
        self.write_marker(MIGRATION_DONE)?;
        self.db.persist(PersistMode::SyncAll)?;
        *MIGRATION_NOTICE.lock() = Some(format!(
            "旧版本存储已导入本机加密容器（{imported} 条记录）。原目录只读保留在 {}，可自行删除。",
            legacy.display()
        ));
        crate::dlog!(
            "[storage] 旧库数据区导入完成，{imported} 条记录；原目录保留：{}",
            legacy.display()
        );
        Ok(())
    }
}

fn parse_legacy_verifier(record: &[u8]) -> Option<([u8; LOGIN_SALT_LEN], [u8; LOGIN_HASH_LEN])> {
    let rest = record.strip_prefix(LOGIN_VERIFIER_PREFIX)?;
    let mut salt = [0u8; LOGIN_SALT_LEN];
    salt.copy_from_slice(rest.get(..LOGIN_SALT_LEN)?);
    let mut verifier = [0u8; LOGIN_HASH_LEN];
    verifier.copy_from_slice(rest.get(LOGIN_SALT_LEN..LOGIN_SALT_LEN + LOGIN_HASH_LEN)?);
    Some((salt, verifier))
}

/// 读旧库 6 个键空间的全部条目。
///
/// 只在旧目录的临时副本上打开 fjall：fjall 打开时会重放写前日志、可能改写
/// 文件，直接开原目录就不再是"只读保留"。
fn read_legacy_spaces(
    legacy: &Path,
) -> Result<Vec<Vec<(Vec<u8>, Vec<u8>)>>, PqcError> {
    use fjall::Readable as _;

    let stamp = format!(
        "fjall_import_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let scratch = legacy
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(stamp);
    copy_dir(legacy, &scratch)?;

    let result = (|| -> Result<Vec<Vec<(Vec<u8>, Vec<u8>)>>, PqcError> {
        let db = fjall::OptimisticTxDatabase::builder(&scratch)
            .open()
            .map_err(|e| PqcError::Storage(format!("open legacy fjall copy: {e}")))?;
        let mut all = Vec::with_capacity(LEGACY_KEYSPACES.len());
        for name in LEGACY_KEYSPACES {
            let ks = db
                .keyspace(name, || fjall::KeyspaceCreateOptions::default())
                .map_err(|e| PqcError::Storage(format!("legacy keyspace {name}: {e}")))?;
            let snapshot = db.read_tx();
            let entries: Vec<(Vec<u8>, Vec<u8>)> = snapshot
                .iter(&ks)
                .filter_map(|item| item.into_inner().ok())
                .map(|(key, value)| (key.to_vec(), value.to_vec()))
                .collect();
            all.push(entries);
        }
        drop(db);
        Ok(all)
    })();

    let _ = std::fs::remove_dir_all(&scratch);
    result
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), PqcError> {
    std::fs::create_dir_all(to).map_err(PqcError::Io)?;
    for entry in std::fs::read_dir(from).map_err(PqcError::Io)? {
        let entry = entry.map_err(PqcError::Io)?;
        let target = to.join(entry.file_name());
        let file_type = entry.file_type().map_err(PqcError::Io)?;
        if file_type.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &target).map_err(PqcError::Io)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fjall::{KeyspaceCreateOptions, OptimisticTxDatabase as FjallDatabase};
    use std::collections::BTreeMap;

    const ROOM_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn dir_snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    walk(root, &path, out);
                } else {
                    let name = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    out.insert(name, std::fs::read(&path).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    /// 按旧版 nyarl 的布局（6 个同名键空间）造一个 fjall 库。
    fn build_legacy_dir(dir: &Path, base_key: &[u8; 32]) {
        let legacy = dir.join(LEGACY_DIR_NAME);
        std::fs::create_dir_all(&legacy).unwrap();
        let db = FjallDatabase::builder(&legacy).open().unwrap();
        let (verifier, _factor) = crate::crypto::kdf::derive_login_subkeys(base_key).unwrap();
        let mut verifier_record = Vec::new();
        verifier_record.extend_from_slice(LOGIN_VERIFIER_PREFIX);
        verifier_record.extend_from_slice(&[0x3Cu8; LOGIN_SALT_LEN]);
        verifier_record.extend_from_slice(verifier.as_ref());

        // 旧档案带 TPM 绑定：容器靠它派生设备区密钥，设备区才导得进去。
        let mut device_binding_record = Vec::new();
        device_binding_record.extend_from_slice(LOGIN_DEVICE_BINDING_PREFIX);
        device_binding_record.extend_from_slice(
            &crate::auth::passphrase::seal_device_factor(&[0x2Bu8; 32]).unwrap(),
        );

        let rows: [(&str, Vec<u8>, Vec<u8>); 9] = [
            ("auth", LEGACY_LOGIN_VERIFIER_KEY.to_vec(), verifier_record),
            (
                "auth",
                LEGACY_DEVICE_BINDING_KEY.to_vec(),
                device_binding_record,
            ),
            ("auth", b"auth:default".to_vec(), b"1".to_vec()),
            (
                "config",
                b"config:main".to_vec(),
                b"{\"theme\":\"dark\"}".to_vec(),
            ),
            (
                "rooms",
                format!("room:state:{ROOM_HEX}").into_bytes(),
                b"room-blob".to_vec(),
            ),
            (
                "history",
                format!("history:msg:{ROOM_HEX}:1").into_bytes(),
                b"first-message".to_vec(),
            ),
            (
                "history",
                format!("history:next_seq:{ROOM_HEX}").into_bytes(),
                2u64.to_le_bytes().to_vec(),
            ),
            ("notes", b"note:msg:1".to_vec(), b"note-body".to_vec()),
            ("peers", b"peer:kp:abcd".to_vec(), b"key-package".to_vec()),
        ];
        for (name, key, value) in rows {
            let ks = db
                .keyspace(name, || KeyspaceCreateOptions::default())
                .unwrap();
            let mut tx = db.write_tx().unwrap();
            tx.insert(&ks, key.as_slice(), value.as_slice());
            tx.commit().unwrap().unwrap();
        }
        drop(db);
    }

    fn read_space(
        storage: &AppStorage,
        ks: &crate::store::container::OptimisticTxKeyspace,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        AppStorage::ks_read(&storage.db, ks, |snapshot, ks| {
            Ok(snapshot
                .iter(ks)
                .filter_map(|item| item.into_inner().ok())
                .map(|(key, value)| (key.to_vec(), value.to_vec()))
                .collect())
        })
        .unwrap()
    }

    fn find(entries: &[(Vec<u8>, Vec<u8>)], key: &[u8]) -> Option<Vec<u8>> {
        entries
            .iter()
            .find(|(stored, _)| stored.as_slice() == key)
            .map(|(_, value)| value.clone())
    }

    #[test]
    fn legacy_fjall_dir_is_imported_once_and_reads_match() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let base_key = [0x5Au8; 32];
        build_legacy_dir(root, &base_key);
        let legacy = root.join(LEGACY_DIR_NAME);
        let before = dir_snapshot(&legacy);

        let storage = AppStorage::open(&root.to_string_lossy()).unwrap();
        // 设备区在登录前就导入
        let auth = read_space(&storage, &storage.auth_ks);
        assert!(find(&auth, LEGACY_LOGIN_VERIFIER_KEY).is_some());
        assert_eq!(find(&auth, b"auth:default").as_deref(), Some(&b"1"[..]));
        // 口令区未解锁时不能出现任何数据
        assert!(read_space(&storage, &storage.history_ks).is_empty());

        assert!(storage.unlock_container(SLOT_REAL, &base_key).unwrap());
        assert_eq!(
            find(&read_space(&storage, &storage.config_ks), b"config:main").as_deref(),
            Some(&b"{\"theme\":\"dark\"}"[..])
        );
        assert_eq!(
            find(
                &read_space(&storage, &storage.rooms_ks),
                format!("room:state:{ROOM_HEX}").as_bytes()
            )
            .as_deref(),
            Some(&b"room-blob"[..])
        );
        let history = read_space(&storage, &storage.history_ks);
        assert_eq!(history.len(), 2);
        assert_eq!(
            find(&history, format!("history:msg:{ROOM_HEX}:1").as_bytes()).as_deref(),
            Some(&b"first-message"[..])
        );
        assert_eq!(
            find(&history, format!("history:next_seq:{ROOM_HEX}").as_bytes()).as_deref(),
            Some(&2u64.to_le_bytes()[..])
        );
        assert_eq!(
            find(&read_space(&storage, &storage.notes_ks), b"note:msg:1").as_deref(),
            Some(&b"note-body"[..])
        );
        assert_eq!(
            find(&read_space(&storage, &storage.peers_ks), b"peer:kp:abcd").as_deref(),
            Some(&b"key-package"[..])
        );

        // 一次性系统提示
        let notice = take_migration_notice().expect("导入后应给一次系统提示");
        assert!(notice.contains(LEGACY_DIR_NAME), "提示里要说明原目录位置: {notice}");
        assert!(take_migration_notice().is_none(), "提示只给一次");

        // 原目录保留且字节未被改动
        assert!(legacy.is_dir(), "旧目录不得删除");
        assert_eq!(dir_snapshot(&legacy), before, "旧目录不得被改动");

        // 再次启动：不重复导入，数据仍在
        drop(storage);
        let reopened = AppStorage::open(&root.to_string_lossy()).unwrap();
        assert!(reopened.unlock_container(SLOT_REAL, &base_key).unwrap());
        assert_eq!(read_space(&reopened, &reopened.history_ks).len(), 2);
        assert!(take_migration_notice().is_none(), "第二次启动不再提示");
    }

    #[test]
    fn container_without_legacy_dir_imports_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(&dir.path().to_string_lossy()).unwrap();
        assert!(read_space(&storage, &storage.auth_ks).is_empty());
        assert!(take_migration_notice().is_none());
    }
}


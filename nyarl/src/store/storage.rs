use crate::error::PqcError;
use fjall::{
    KeyspaceCreateOptions, OptimisticTxDatabase, OptimisticTxKeyspace, OptimisticWriteTx, Readable,
    Snapshot,
};
use std::path::Path;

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
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    #[allow(clippy::redundant_closure)]
    pub fn open(path: &str) -> Result<Self, PqcError> {
        let db_path = Path::new(path).join("fjall_db");
        std::fs::create_dir_all(&db_path).map_err(PqcError::Io)?;

        let tx_db = OptimisticTxDatabase::builder(&db_path)
            .open()
            .map_err(|e| PqcError::Storage(format!("Cannot open fjall: {e}")))?;

        let auth_ks = tx_db
            .keyspace("auth", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("auth ks: {e}")))?;
        let config_ks = tx_db
            .keyspace("config", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("config ks: {e}")))?;
        let rooms_ks = tx_db
            .keyspace("rooms", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("rooms ks: {e}")))?;
        let history_ks = tx_db
            .keyspace("history", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("history ks: {e}")))?;
        let notes_ks = tx_db
            .keyspace("notes", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("notes ks: {e}")))?;
        let peers_ks = tx_db
            .keyspace("peers", || KeyspaceCreateOptions::default())
            .map_err(|e| PqcError::Storage(format!("peers ks: {e}")))?;

        Ok(Self {
            db: tx_db,
            data_dir: path.to_owned(),
            auth_ks,
            config_ks,
            rooms_ks,
            history_ks,
            notes_ks,
            peers_ks,
        })
    }

    /// 基于 db 的快照只读操作（通过 keyspace 读）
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

    /// 基于 db 的写入事务（通过 keyspace 写）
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
            .map_err(|e| PqcError::Storage(format!("ks commit: {e}")))?
            .map_err(|e| PqcError::Storage(format!("ks commit conflict: {e}")))?;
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
            .map_err(|e| PqcError::Storage(format!("commit: {e}")))?
            .map_err(|e| PqcError::Storage(format!("commit conflict: {e}")))?;
        Ok(result)
    }

    /// 焚毁所有数据：清空所有 keyspace + 删除数据目录
    ///
    /// # Errors
    ///
    /// 存储操作失败时返回 `PqcError`。
    pub fn wipe_all_data(&self) -> Result<(), PqcError> {
        let all_ks = [
            &self.auth_ks,
            &self.config_ks,
            &self.rooms_ks,
            &self.history_ks,
            &self.notes_ks,
            &self.peers_ks,
        ];

        for ks in &all_ks {
            self.write_tx(|tx| {
                let items: Vec<Vec<u8>> = tx
                    .iter(ks)
                    .filter_map(|item| item.key().ok().map(|k| k.to_vec()))
                    .collect();
                for k in &items {
                    tx.remove(ks, k);
                }
                Ok(())
            })?;
        }

        // 删除数据目录（包括目录本身）
        let path = std::path::Path::new(&self.data_dir);
        if path.exists() {
            std::fs::remove_dir_all(path).map_err(PqcError::Io)?;
        }
        Ok(())
    }
}

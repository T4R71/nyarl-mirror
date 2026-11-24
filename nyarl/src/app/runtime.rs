use crate::app::helpers::*;
use crate::app::types::*;
use crate::network::node::NetCmd;
use crate::store::storage::AppStorage;
use parking_lot::Mutex as ParkingMutex;
use std::sync::Arc;
use zeroize::Zeroizing;

fn load_or_generate_pending_identity_seed(
    storage: &AppStorage,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let legacy_material_exists = AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
        for key in [
            b"identity:raw_entropy".as_slice(),
            b"tpm:binding",
            b"device:binding",
        ] {
            if snap
                .get(ks, key)
                .map_err(|e| crate::error::PqcError::Storage(format!("get: {e}")))?
                .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .map_err(|e| format!("inspect legacy identity material: {e:?}"))?;
    if legacy_material_exists {
        return Err(
            "unsupported legacy identity material exists; destroy this local profile before creating a new identity"
                .into(),
        );
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut()).map_err(|e| format!("seed rng: {e}"))?;
    Ok(seed)
}

impl App {
    /// Prepare an uninitialized profile without deriving identity state or
    /// starting any network listener. The seed remains memory-only until the
    /// passphrase and TPM-backed device factor are committed.
    pub fn prepare_first_use(&mut self) -> Result<(), String> {
        if self.setup_pending {
            return Err("setup is already in progress".into());
        }
        if self.pending_identity_seed.is_some() {
            return Ok(());
        }
        let storage = self.storage.as_ref().ok_or("Storage unavailable")?;
        match crate::auth::passphrase::login_mode(storage)
            .map_err(|e| format!("inspect login policy: {e:?}"))?
        {
            crate::auth::passphrase::LoginMode::Uninitialized => {}
            crate::auth::passphrase::LoginMode::Passphrase => {
                return Err("profile is already initialized".into());
            }
            crate::auth::passphrase::LoginMode::UnsupportedLegacy => {
                return Err("unsupported legacy authentication state".into());
            }
        }
        self.pending_identity_seed = Some(load_or_generate_pending_identity_seed(storage)?);
        Ok(())
    }

    /// Commit the first-use identity with both the mandatory application
    /// passphrase and the platform TPM factor.
    pub fn finalize_setup(&mut self, passphrase: &str) -> Result<(), String> {
        if self.setup_pending {
            return Err("setup is already in progress".into());
        }
        let storage = self.storage.as_ref().cloned().ok_or("Storage lost")?;
        let identity_seed = self
            .pending_identity_seed
            .take()
            .ok_or("no pending identity seed")?;
        if let Err(e) =
            crate::auth::passphrase::set_login_passphrase(&storage, passphrase, &identity_seed)
        {
            self.pending_identity_seed = Some(identity_seed);
            return Err(format!("protect identity with passphrase and TPM: {e:?}"));
        }

        crate::auth::passphrase::set_username("default");
        let runtime = self.runtime.clone().ok_or("Runtime unavailable")?;
        let port = self.net.port;
        let data_dir = self.data_dir.clone();
        let shared: Arc<ParkingMutex<Option<SetupPayload>>> = Arc::new(ParkingMutex::new(None));
        self.setup_shared = Some(shared.clone());
        self.setup_pending = true;

        let spawn_result = std::thread::Builder::new()
            .name("setup".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let result = setup_identity_and_network(
                    storage,
                    port,
                    data_dir,
                    Some(runtime),
                    Some(identity_seed),
                );
                *shared.lock() = Some(match result {
                    Ok(tuple) => SetupPayload::success(tuple),
                    Err(error) => SetupPayload::error_with(None, None, error),
                });
            });
        if let Err(e) = spawn_result {
            self.setup_pending = false;
            self.setup_shared = None;
            return Err(format!("start identity initialization: {e}"));
        }

        Ok(())
    }

    pub fn send_cmd(&self, cmd: NetCmd) {
        if let Some(ref tx) = self.net.cmd_tx {
            _ = tx.send(cmd);
        }
    }

    pub fn add_msg(&mut self, dir: MsgDir, sender: &str, text: &str) {
        let msg = Message::from_parts(dir, sender, text, now_time());
        self.ui.messages.push(msg);
    }

    /// 房间消息进内存视图：当前房间进 `ui.messages`，其余进 `message_cache`。
    /// 两边都守每房间上限（`MAX_MEMORY_MESSAGES_PER_ROOM`）。
    pub fn push_room_message(&mut self, room_id: &[u8; 32], msg: Message) {
        let is_current = self
            .room
            .selected_room
            .and_then(|idx| self.room.rooms.get(idx))
            .is_some_and(|(rid, _)| rid == room_id);
        if is_current {
            push_memory_message(&mut self.ui.messages, msg);
        } else {
            push_memory_message(self.room.message_cache.entry(*room_id).or_default(), msg);
        }
    }

    /// Switch to a specific room: save current messages to cache, load target room messages
    pub fn switch_to_room(&mut self, room_idx: usize) {
        // 1. Save current room messages to cache
        if let Some(old_idx) = self.room.selected_room {
            if let Some((old_rid, _)) = self.room.rooms.get(old_idx) {
                let old_rid = *old_rid;
                let mut moved = std::mem::take(&mut self.ui.messages);
                trim_memory_messages(&mut moved);
                self.room.message_cache.insert(old_rid, moved);
            }
        }
        // 2. Set new room
        self.room.selected_room = Some(room_idx);
        // 3. Load from cache or read from fjall
        if let Some((rid, _)) = self.room.rooms.get(room_idx) {
            let rid = *rid;
            if let Some(cached) = self.room.message_cache.remove(&rid) {
                self.ui.messages = cached;
            } else if let Some(ref storage) = self.storage {
                let keys = crate::app::helpers::room_history_keys(self, &rid);
                if let Ok(mut history) =
                    crate::store::history::load_room_messages(storage, &rid, &keys)
                {
                    trim_memory_messages(&mut history.messages);
                    let has_gaps = history.has_gaps();
                    let notice = has_gaps.then(|| {
                        format!(
                            "房间 {} 有 {} 条历史消息读不出（缺失代次 {:?}，校验失败 {} 条）",
                            hex::encode(rid),
                            history
                                .missing_generations
                                .len()
                                .saturating_add(history.rejected_entries),
                            history.missing_generations,
                            history.rejected_entries
                        )
                    });
                    self.ui.messages = history.messages;
                    if let Some(notice) = notice {
                        self.add_msg(MsgDir::System, "", &notice);
                    }
                }
            }
        }
        self.ui.auto_scroll = true;
    }

    /// Temporarily leave room view (without deleting the room), return to 1v1 mode
    pub fn leave_room_view(&mut self) {
        if let Some(old_idx) = self.room.selected_room {
            if let Some((old_rid, _)) = self.room.rooms.get(old_idx) {
                let old_rid = *old_rid;
                let mut moved = std::mem::take(&mut self.ui.messages);
                trim_memory_messages(&mut moved);
                self.room.message_cache.insert(old_rid, moved);
            }
        }
        self.room.selected_room = None;
        self.ui.auto_scroll = true;
    }
}

/// 把一组内存消息裁到每房间上限内（丢最旧），返回丢弃的条数。
pub(crate) fn trim_memory_messages(buf: &mut Vec<Message>) -> usize {
    let excess = buf.len().saturating_sub(MAX_MEMORY_MESSAGES_PER_ROOM);
    if excess > 0 {
        buf.drain(..excess);
    }
    excess
}

/// 追加一条内存消息并守住每房间上限：溢出时丢最旧，并留一条系统提示。
pub(crate) fn push_memory_message(buf: &mut Vec<Message>, msg: Message) {
    buf.push(msg);
    if buf.len() <= MAX_MEMORY_MESSAGES_PER_ROOM {
        return;
    }
    // 提示本身也占一格：多丢一条给它腾位置
    let dropped = buf.len() - MAX_MEMORY_MESSAGES_PER_ROOM + 1;
    buf.drain(..dropped);
    let notice = Message::from_parts(
        MsgDir::System,
        "",
        &crate::ui::l10n::tr_fmt1("msg_memory_trimmed", &dropped),
        now_time(),
    );
    buf.push(notice);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ops::Deref;
    use tempfile::TempDir;

    struct TestStorage {
        storage: AppStorage,
        _temp_dir: TempDir,
    }

    impl Deref for TestStorage {
        type Target = AppStorage;

        fn deref(&self) -> &Self::Target {
            &self.storage
        }
    }

    fn temp_storage() -> TestStorage {
        let temp_dir = tempfile::tempdir().unwrap();
        let storage = AppStorage::open(&temp_dir.path().to_string_lossy()).unwrap();
        TestStorage {
            storage,
            _temp_dir: temp_dir,
        }
    }

    fn auth_value(storage: &AppStorage, key: &[u8]) -> Option<Vec<u8>> {
        AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
            Ok(snap.get(ks, key)?.map(|value| value.as_ref().to_vec()))
        })
        .unwrap()
    }

    #[test]
    fn new_onboarding_seed_stays_out_of_storage() {
        let storage = temp_storage();
        let _pending_seed = load_or_generate_pending_identity_seed(&storage).unwrap();

        assert!(auth_value(&storage, b"identity:raw_entropy").is_none());
        assert!(auth_value(&storage, b"auth:default:wrapped_identity_seed_v2").is_none());
    }

    #[test]
    fn dropping_pending_seed_before_finalize_leaves_no_identity_copy() {
        let storage = temp_storage();
        {
            let _pending_seed = load_or_generate_pending_identity_seed(&storage).unwrap();
        }

        assert!(auth_value(&storage, b"identity:raw_entropy").is_none());
        assert!(auth_value(&storage, b"tpm:binding").is_none());
        assert!(auth_value(&storage, b"device:binding").is_none());
        assert!(auth_value(&storage, b"auth:default:wrapped_identity_seed_v2").is_none());
    }

    #[test]
    fn legacy_raw_seed_is_rejected_without_recovery_or_migration() {
        let storage = temp_storage();
        let legacy_seed = [0x6au8; 32];
        AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
            tx.insert(ks, b"identity:raw_entropy", legacy_seed);
            Ok(())
        })
        .unwrap();

        let error = load_or_generate_pending_identity_seed(&storage).unwrap_err();
        assert!(error.contains("unsupported legacy identity material"));
        assert_eq!(
            auth_value(&storage, b"identity:raw_entropy"),
            Some(legacy_seed.to_vec())
        );
    }
}

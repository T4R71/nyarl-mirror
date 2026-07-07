use crate::app::types::*;
use crate::app::helpers::*;
use crate::network::node::NetCmd;
use crate::store::storage::AppStorage;
use fjall::Readable;
use std::sync::Arc;
use parking_lot::Mutex as ParkingMutex;

impl App {

    /// TPM 自动解封启动（日常零输入路径）
    pub fn setup_auto_tpm(&mut self) {
        if self.setup_pending { return; }
        self.setup_pending = true;
        let port = self.net.port;
        let data_dir = self.data_dir.clone();
        let storage = match self.storage.take() {
            Some(s) => s, None => { self.auth.passphrase_error = "Storage lost".into(); self.setup_pending = false; return; }
        };
        let runtime = self.runtime.take();
        let shared: Arc<ParkingMutex<Option<SetupPayload>>> = Arc::new(ParkingMutex::new(None));
        self.setup_shared = Some(shared.clone());

        let storage_holder = Arc::new(ParkingMutex::new(Some(storage)));
        let runtime_holder = Arc::new(ParkingMutex::new(runtime));
        let s_ref = storage_holder.clone();
        let r_ref = runtime_holder.clone();

        _ = std::thread::Builder::new()
            .name("setup".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
            let result: Result<(), String> = (|| {
                let is_first = {
                    let s_guard = s_ref.lock();
                    let s = s_guard.as_ref().ok_or("Storage lost")?;
                    AppStorage::ks_read(&s.db, &s.auth_ks, |snap, ks| {
                        snap.get(ks, b"auth:default")
                            .map(|opt| opt.is_none())
                            .map_err(|e| crate::error::PqcError::Storage(format!("get: {e}")))
                    }).map_err(|e| format!("read auth:default: {e:?}"))?
                };

                if is_first {
                    // 首次：生成熵和助记词（暂不 TPM seal，等 passphrase 后再派生并 seal）
                    let seed = crate::crypto::identity::random_bytes(32);
                    let seed_arr: [u8; 32] = seed.as_slice().try_into().map_err(|_e| "seed convert")?;
                    let mnemonic = crate::auth::recovery::mnemonic_from_seed(&seed_arr)
                        .map_err(|e| format!("mnemonic: {e:?}"))?;

                    // 暂时保存原始熵（等用户完成 passphrase 后再 TPM seal）
                    {
                        let s_guard = s_ref.lock();
                        let s = s_guard.as_ref().ok_or("Storage lost")?;
                        AppStorage::ks_write(&s.db, &s.auth_ks, |tx, ks| {
                            tx.insert(ks, b"identity:raw_entropy", seed_arr.as_slice());
                            Ok(())
                        }).map_err(|e| format!("save raw entropy: {e:?}"))?;
                    }

                    // 存储助记词短语供 UI 展示
                    let phrase = mnemonic.to_string();
                    crate::auth::passphrase::set_username("default");

                    let s = s_ref.lock().take().ok_or("Storage lost".to_owned())?;
                    let r = r_ref.lock().take();
                    let (storage, runtime, cmd_tx, event_rx, peer_id_hex, safety_code, identity_pk_hex, identity_pk_bytes, messages) =
                        setup_identity_and_network(s, port, data_dir, r)?;
                    let mut payload = SetupPayload::success((storage, runtime.clone(), cmd_tx, event_rx, peer_id_hex, safety_code, identity_pk_hex, identity_pk_bytes, messages));
                    payload.mnemonic_phrase = Some(phrase);
                    payload.is_first = true;
                    payload.storage = storage_holder.lock().take().or(payload.storage);
                    payload.runtime = runtime_holder.lock().take().or(payload.runtime);
                    *shared.lock() = Some(payload);
                } else {
                    // 非首次：直接 TPM 自动解封
                    crate::auth::passphrase::set_username("default");
                    let s = s_ref.lock().take().ok_or("Storage lost".to_owned())?;
                    let r = r_ref.lock().take();
                    let (storage, runtime, cmd_tx, event_rx, peer_id_hex, safety_code, identity_pk_hex, identity_pk_bytes, messages) =
                        setup_identity_and_network(s, port, data_dir, r)?;
                    let mut payload = SetupPayload::success((storage, runtime.clone(), cmd_tx, event_rx, peer_id_hex, safety_code, identity_pk_hex, identity_pk_bytes, messages));
                    payload.is_first = false;
                    payload.storage = storage_holder.lock().take().or(payload.storage);
                    payload.runtime = runtime_holder.lock().take().or(payload.runtime);
                    *shared.lock() = Some(payload);
                }
                Ok(())
            })();
            if let Err(e) = result {
                crate::dlog!("[setup] ERROR: {}", e);
                let s = storage_holder.lock().take();
                let r = runtime_holder.lock().take();
                *shared.lock() = Some(SetupPayload::error_with(s, r, e));
            }
        });
    }

    /// 用户输入 passphrase 后调用：PBKDF2(原始熵, passphrase) → TPM seal
    pub fn finalize_setup(&mut self, passphrase: &str) -> Result<(), String> {
        let storage = self.storage.as_ref().ok_or("Storage lost")?;
        let raw = AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
            snap.get(ks, b"identity:raw_entropy")
                .map(|opt| opt.map(|v| v.as_ref().to_vec()))
                .map_err(|e| crate::error::PqcError::Storage(format!("get: {e}")))
        }).map_err(|e| format!("read raw: {e:?}"))?
            .ok_or("no raw entropy")?;
        if raw.len() != 32 { return Err("bad raw entropy".into()); }
        let entropy: [u8; 32] = raw.as_slice().try_into().map_err(|_e| "entropy convert")?;

        let derived = crate::auth::recovery::derive_seed_from_mnemonic_raw(&entropy, passphrase)
            .map_err(|e| format!("derive: {e:?}"))?;

        storage.save_identity_seed(&derived)
            .map_err(|e| format!("save seed: {e:?}"))?;

        // 清理临时熵 + 标记已初始化
        AppStorage::ks_write(&storage.db, &storage.auth_ks, |tx, ks| {
            tx.remove(ks, b"identity:raw_entropy");
            tx.insert(ks, b"auth:default", b"1");
            Ok(())
        }).map_err(|e| format!("write auth: {e:?}"))?;

        self.auth.recovery_passphrase_set = !passphrase.is_empty();
        Ok(())
    }

    pub fn send_cmd(&self, cmd: NetCmd) {
        if let Some(ref tx) = self.net.cmd_tx { _ = tx.send(cmd); }
    }

    pub fn add_msg(&mut self, dir: MsgDir, sender: &str, text: &str) {
        let msg = Message::from_parts(dir, sender, text, now_time());
        self.ui.messages.push(msg);
    }

    /// Switch to a specific room: save current messages to cache, load target room messages
    pub fn switch_to_room(&mut self, room_idx: usize) {
        // 1. Save current room messages to cache
        if let Some(old_idx) = self.room.selected_room {
            if let Some((old_rid, _)) = self.room.rooms.get(old_idx) {
                let old_rid = *old_rid;
                self.room.message_cache.insert(old_rid, std::mem::take(&mut self.ui.messages));
            }
        }
        // 2. Set new room
        self.room.selected_room = Some(room_idx);
        // 3. Load from cache or read from sled
        if let Some((rid, _)) = self.room.rooms.get(room_idx) {
            let rid = *rid;
            if let Some(cached) = self.room.message_cache.remove(&rid) {
                self.ui.messages = cached;
            } else if let Some(ref storage) = self.storage {
                if let Ok(msgs) = crate::store::history::load_room_messages(storage, &rid) {
                    self.ui.messages = msgs;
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
                self.room.message_cache.insert(old_rid, std::mem::take(&mut self.ui.messages));
            }
        }
        self.room.selected_room = None;
        self.ui.auto_scroll = true;
    }

}

use crate::app::types::*;
use crate::app::helpers::*;
use crate::network::node::NetCmd;
use std::sync::Arc;
use parking_lot::Mutex as ParkingMutex;

impl App {

    pub fn setup_after_seed(&mut self) {
        self.setup_after_seed_with_keyfile(None);
    }

    /// 密钥文件方式的首次设置：生成随机种子，写入密钥文件，存储 V2 认证记录，然后创建身份
    pub fn setup_after_seed_with_keyfile(&mut self, keyfile_path: Option<String>) {
        if self.setup_pending { return; }
        self.setup_pending = true;
        let port = self.net.port;
        let data_dir = self.data_dir.clone();
        let keyfile_path = keyfile_path.unwrap_or_default();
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
                // 检测是否为首次设置
                let (db, _data_dir_str) = {
                    let s_guard = s_ref.lock();
                    let s = s_guard.as_ref().ok_or("Storage lost")?;
                    (s.db.clone(), s.data_dir.clone())
                };
                let is_first = db.get(b"auth:default").ok().flatten().is_none();

                if is_first {
                    // 首次：生成密钥文件种子并写入 DB 认证记录
                    let mut seed = [0u8; 32];
                    rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
                    let auth_record = crate::auth::passphrase::set_seed_auth(&seed)
                        .map_err(|e| format!("set_seed_auth: {e:?}"))?;
                    db.insert(b"auth:default", &*auth_record)
                        .map_err(|e| format!("auth:default insert: {e:?}"))?;
                    db.flush().map_err(|e| format!("flush: {e:?}"))?;

                    // 写入密钥文件
                    let keyfile_name = if keyfile_path.is_empty() {
                        // 自动生成文件名：nyarl-key-<timestamp>-<hexprefix>.key
                        let ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                        let prefix = hex::encode(&seed[..4]);
                        format!("nyarl-key-{ts}-{prefix}.key")
                    } else {
                        keyfile_path.clone()
                    };
                    std::fs::write(&keyfile_name, seed)
                        .map_err(|e| format!("write keyfile: {e:?}"))?;
                    // 保存路径
                    crate::auth::passphrase::save_keyfile_path(&db, &keyfile_name)
                        .map_err(|e| format!("save keyfile path: {e:?}"))?;
                    crate::dlog!("[setup-keyfile] first time: created new seed and keyfile");
                } else {
                    // 第二次启动：CACHED_KEY 已由 unlock_with_seed 设置，直接继续
                    crate::dlog!("[setup-keyfile] existing user, skipping seed creation");
                }

                // 设置用户名
                crate::auth::passphrase::set_username("default");

                drop(db);
                let s = s_ref.lock().take()
                    .ok_or("Storage lost".to_owned())?;
                let r = r_ref.lock().take();
                let (storage, runtime, cmd_tx, event_rx, peer_id_hex, safety_code, identity_pk_hex, identity_pk_bytes, messages) =
                    setup_identity_and_network(s, port, data_dir, r)?;
                let mut payload = SetupPayload::success((storage, runtime.clone(), cmd_tx, event_rx, peer_id_hex, safety_code, identity_pk_hex, identity_pk_bytes, messages));
                payload.storage = storage_holder.lock().take().or(payload.storage);
                payload.runtime = runtime_holder.lock().take().or(payload.runtime);
                *shared.lock() = Some(payload);
                Ok(())
            })();
            if let Err(e) = result {
                crate::dlog!("[setup-keyfile] ERROR: {}", e);
                crate::dlog!("[setup-keyfile] ERROR: {}", e);
                let s = storage_holder.lock().take();
                let r = runtime_holder.lock().take();
                *shared.lock() = Some(SetupPayload::error_with(s, r, e));
            }
        });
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
                if let Ok(msgs) = crate::store::history::load_room_messages(&storage.db, &rid) {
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

use crate::app::types::*;
use crate::app::helpers::*;
use crate::ui::l10n;
use crate::store::config::AppConfig;
use crate::store::storage::AppStorage;
use crate::crypto::mls_group::MlsGroupState;
use crate::network::node::NetCmd;
use tokio::sync::mpsc;
use std::collections::HashMap;
use std::sync::Arc;
use std::path::PathBuf;
use parking_lot::Mutex as ParkingMutex;

impl App {
    pub fn new_minimal(port: u16, storage: AppStorage, data_dir: PathBuf, cmd_tx: mpsc::UnboundedSender<NetCmd>, runtime: tokio::runtime::Handle) -> Self {
        let cfg = AppConfig::load();
        let is_first = storage.db.get(b"auth:default").ok().flatten().is_none();
        let onboarding = is_first;
        Self {
            data_dir,
            storage: Some(storage),
            runtime: Some(runtime),
            setup_pending: false,
            setup_shared: None,
            net: AppNet {
                peer_id_hex: String::new(),
                safety_code: String::new(),
                identity_pk_hex: String::new(),
                identity_pk_bytes: [0u8; 32],
                identity_loaded: false,
                port,
                cmd_tx: Some(cmd_tx),
                event_rx: None,
                user_tx: None,
                status_text: String::new(),
                has_1v1: false,
            },
            ui: AppUI {
                messages: Vec::new(),
                input_text: String::new(),
                room_input_text: String::new(),
                auto_scroll: true,
                popup_msg: None,
                pending_clipboard: None,
                file_rx: None,
                file_progress: Arc::new(ParkingMutex::new(None)),
                username: String::new(),
                show_username_popup: false,
                room_file_list_json: String::new(),
            },
            auth: AppAuth {
                passphrase_is_first: is_first,
                passphrase_input: String::new(),
                passphrase_confirm: String::new(),
                passphrase_error: String::new(),
                onboarding_step: if onboarding { 1 } else { 0 },
                auth_mode: 0,
                ob_compression: cfg.compression,
                ob_compression_level: cfg.compression_level.to_string(),
                ob_self_destruct: false,
                ob_auth_password: String::new(),
                ob_auth_confirm: String::new(),
                ob_auth_error: String::new(),
                ob_keyfile_path: String::new(),
            },
            room: AppRoom {
                room_keys: HashMap::new(),
                rooms: Vec::new(),
                selected_room: None,
                peer_key_packages: HashMap::new(),
                message_cache: HashMap::new(),
                room_relays: HashMap::new(),
            },
            cfg: AppCfg {
                cfg_tor_bridge: cfg.tor_bridge.clone(),
                cfg_compression: cfg.compression,
                cfg_compression_level: cfg.compression_level.to_string(),
                cfg_port_str: cfg.port.to_string(),
                cfg_status: String::new(),
                cfg_lang: if cfg.lang == "en" { 1 } else { 0 },
                cfg_device_lock: cfg.device_lock,
                cfg_tpm_enabled: cfg.tpm_enabled,
                cfg_username: cfg.username.clone(),
                cfg_download_dir: cfg.download_dir.clone(),
                cfg_storage_dir: cfg.storage_dir.clone(),
            },
            ipc_server: None,
        }
    }

    pub fn try_setup(&mut self, password: &str) {
        if self.setup_pending { return; }
        self.auth.passphrase_error.clear();

        let db = match self.storage.as_ref() {
            Some(s) => s.db.clone(),
            None => { self.auth.passphrase_error = "Storage not initialized".into(); return; }
        };

        let is_first = db.get(b"auth:default").ok().flatten().is_none();
        self.auth.passphrase_is_first = is_first;

        if password.len() < 10 {
            self.auth.passphrase_error = if is_first { l10n::tr("passphrase_too_short").to_owned() } else { l10n::tr("passphrase_wrong").to_owned() };
            return;
        }

        if !is_first {
            if let Some(ref storage) = self.storage {
                match crate::auth::passphrase::check_lockout(&storage.db, "default") {
                    Ok(remaining) if remaining > 0 => {
                        let mins = remaining / 60;
                        let secs = remaining % 60;
                        self.auth.passphrase_error = format!("Locked. {mins}m{secs}s");
                        return;
                    }
                    _ => {}
                }
            }
        }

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
        let pwd = password.to_owned();

        crate::dlog!("[setup] spawning thread, is_first={}", is_first);

        _ = std::thread::Builder::new()
            .name("setup".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
            crate::dlog!("[setup] thread started");

            let result: Result<(), String> = (|| {
                if is_first {
                    let stored = crate::auth::passphrase::set_passphrase(&pwd)
                        .map_err(|e| format!("Set: {e:?}"))?;
                    db.insert(b"auth:default", stored)
                        .map_err(|e| format!("Store: {e:?}"))?;
                    db.flush().map_err(|e| format!("flush: {e:?}"))?;
                } else {
                    let s_guard = s_ref.lock();
                    let s = s_guard.as_ref().ok_or("Storage lost".to_owned())?;
                    let auth = s.db.get(b"auth:default")
                        .map_err(|e| format!("Read: {e:?}"))?
                        .ok_or("No record")?;
                    match crate::auth::passphrase::unlock(&pwd, &auth) {
                        Ok(()) => {
                            if let Err(e) = crate::auth::passphrase::clear_failed_attempts(&s.db, "default") {
                                eprintln!("[auth] 清除失败记录失败: {e}");
                            }
                        }
                        Err(_) => {
                            crate::auth::passphrase::record_failed_attempt(&s.db, "default", None)
                                .map_err(|e| format!("Lockout: {e:?}"))?;
                            return Err("Wrong word".to_owned());
                        }
                    }
                    drop(s_guard);
                }

                crate::auth::passphrase::set_username("default");
                let s = s_ref.lock().take()
                    .ok_or("Storage lost".to_owned())?;
                let r = r_ref.lock().take();
                {
                    let mut cfg = AppConfig::load();
                    cfg.username = "default".into();
                    cfg.save();
                }
                let (storage, runtime, cmd_tx, event_rx, peer_id_hex, safety_code, identity_pk_hex, identity_pk_bytes, messages) =
                    setup_identity_and_network(s, port, data_dir.clone(), r)?;
                // 清理上次崩溃残留的 .pending 文件
                let _ = crate::crypto::file_integrity::scan_orphans(&data_dir);
                let mut payload = SetupPayload::success((storage, runtime.clone(), cmd_tx, event_rx, peer_id_hex, safety_code, identity_pk_hex, identity_pk_bytes, messages));
                payload.storage = storage_holder.lock().take().or(payload.storage);
                payload.runtime = runtime_holder.lock().take().or(payload.runtime);
                *shared.lock() = Some(payload);
                crate::dlog!("[setup] SUCCESS");
                Ok(())
            })();
            if let Err(e) = result {
                crate::dlog!("[setup-thread] ERROR: {}", e);
                crate::dlog!("[setup] ERROR: {}", e);
                let s = storage_holder.lock().take();
                let r = runtime_holder.lock().take();
                *shared.lock() = Some(SetupPayload::error_with(s, r, e));
            }
        });
    }

    pub fn poll_setup_result(&mut self) {
        if !self.setup_pending { return; }
        let payload = if let Some(ref shared) = self.setup_shared {
            shared.lock().take()
        } else { return };
        if let Some(payload) = payload {
            crate::dlog!("[poll] got payload, error={}", payload.error.is_some());
            self.setup_pending = false;
            self.setup_shared = None;
            if let Some(err) = payload.error {
                crate::dlog!("[room-load] SETUP ERROR: {}", err);
                crate::auth::passphrase::lock();
                if let Some(s) = payload.storage { self.storage = Some(s); }
                if let Some(rt) = payload.runtime { self.runtime = Some(rt); }
                self.auth.passphrase_error = err;
                return;
            }
            self.storage = payload.storage;
            self.runtime = payload.runtime;
            self.net.cmd_tx = payload.cmd_tx;
            self.net.event_rx = payload.event_rx;
            self.net.peer_id_hex = payload.peer_id_hex;
            self.net.safety_code = payload.safety_code;
            self.net.identity_pk_hex = payload.identity_pk_hex;
            self.net.identity_pk_bytes = payload.identity_pk_bytes;
            self.ui.messages = payload.messages;
            self.net.status_text = format!("{} - {}", self.net.peer_id_hex, l10n::tr("status_ready"));

            self.net.identity_loaded = true;

            // 从磁盘恢复 MLS 房间状态和对端 KeyPackage
            let db_for_rooms = self.storage.as_ref().map(|s| s.db.clone());
            if let Some(ref db) = db_for_rooms {
                crate::dlog!("[room-load] loading rooms from disk...");
                let rooms = load_rooms_from_disk_raw(db);
                let peer_kps = load_peer_kps_from_disk(db);
                let room_count = rooms.len();
                crate::dlog!("[room-load] loaded {} rooms from disk (keys: {})", rooms.len(), self.room.room_keys.len());
                let kp_count = peer_kps.len();
                let default_rid = default_room_id();
                for (rid, state) in rooms {
                    let name = if rid == default_rid {
                        l10n::tr("room_local").to_owned()
                    } else {
                        l10n::tr_fmt1("room_default_name", &hex::encode(rid)[..8].to_string())
                    };
                    let rid_hex = hex::encode(rid);
                    crate::dlog!("[room-load] room: {} ({}), is_default={}", name, &rid_hex[..16], rid == default_rid);
                    self.room.rooms.push((rid, name));
                    self.room.room_keys.insert(rid, state);
                }
                self.room.peer_key_packages = peer_kps;

                // 确保默认群组存在
                let has_default = self.room.rooms.iter().any(|(rid, _)| *rid == default_rid);
                crate::dlog!("[room-load] has_default_room={}, room_count={}", has_default, self.room.rooms.len());
                if !has_default {
                    crate::dlog!("[room-load] creating default room...");
                    match MlsGroupState::create(default_rid.to_vec(), l10n::tr("room_local"), 0, false) {
                        Ok(state) => {
                            match crate::crypto::mls_group::save_room_state(db, &default_rid, &state) {
                                Ok(()) => crate::dlog!("[room-load] default room saved successfully"),
                                Err(e) => crate::dlog!("[room-load] FAILED to save default room: {:?}", e),
                            }
                            self.room.room_keys.insert(default_rid, state);
                            self.room.rooms.push((default_rid, l10n::tr("room_local").to_owned()));
                        }
                        Err(e) => {
                            self.add_msg(MsgDir::System, "", &l10n::tr_fmt1("msg_default_room_failed", &format!("{e:?}")));
                        }
                    }
                }

                // Load room messages into cache for all rooms
                for &(rid, _) in &self.room.rooms {
                    if let Ok(msgs) = crate::store::history::load_room_messages(db, &rid) {
                        if !msgs.is_empty() {
                            crate::dlog!("[room-load] loaded {} messages for room {}", msgs.len(), hex::encode(rid));
                            self.room.message_cache.insert(rid, msgs);
                        }
                    }
                }

                if room_count > 0 || has_default {
                    self.add_msg(MsgDir::System, "", &l10n::tr_fmt1("msg_restored_rooms", &self.room.rooms.len()));
                }
                if kp_count > 0 {
                    self.add_msg(MsgDir::System, "", &l10n::tr_fmt1("msg_restored_kp", &kp_count));
            }
        }

            // 加载自我便签（永久保存，无上限）
            if let Some(ref storage) = self.storage {
                match crate::store::history::load_notes(&storage.db) {
                    Ok(notes) if !notes.is_empty() => {
                        for note in notes {
                            self.ui.messages.push(note);
                        }
                    }
                    _ => {}
                }
            }

            if self.ui.messages.is_empty() {
                self.add_msg(MsgDir::System, "", "Welcome to Nyarl!");
            } else {
                self.add_msg(MsgDir::System, "", &l10n::tr_fmt1("msg_restored_msgs", &self.ui.messages.len()));
            }
        }
    }
}

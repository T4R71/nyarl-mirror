use crate::app::helpers::*;
use crate::app::types::*;
use crate::crypto::mls_group::MlsGroupState;
use crate::network::node::NetCmd;
use crate::store::config::AppConfig;
use crate::store::storage::AppStorage;
use crate::ui::l10n;
use parking_lot::Mutex as ParkingMutex;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::mpsc;

impl App {
    pub fn new_minimal(
        port: u16,
        storage: Arc<AppStorage>,
        data_dir: PathBuf,
        cmd_tx: mpsc::UnboundedSender<NetCmd>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        let cfg = AppConfig::load();
        let is_first = AppStorage::ks_read(&storage.db, &storage.auth_ks, |snap, ks| {
            snap.get(ks, b"auth:default")
                .map(|opt| opt.is_none())
                .map_err(|e| crate::error::PqcError::Storage(format!("get: {e}")))
        })
        .unwrap_or(true);
        let onboarding = is_first;
        Self {
            data_dir,
            storage: Some(storage),
            runtime: Some(runtime),
            setup_pending: false,
            setup_shared: None,
            pending_identity_seed: None,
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
                current_path: crate::network::node::PathKind::Unknown,
                peer_paths: std::collections::HashMap::new(),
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
                is_first,
                passphrase_error: String::new(),
                onboarding_step: if onboarding { 1 } else { 0 },
                ob_compression: cfg.compression,
                ob_compression_level: cfg.compression_level.to_string(),
                ob_self_destruct: false,
                ob_auth_error: String::new(),
                pin_enabled: false,
                pin_hash: [0u8; 32],
                pin_locked_permanent: false,
            },
            room: AppRoom {
                room_keys: HashMap::new(),
                rooms: Vec::new(),
                selected_room: None,
                peer_key_packages: HashMap::new(),
                message_cache: HashMap::new(),
                room_relays: HashMap::new(),
                room_relay_fingerprints: HashMap::new(),
                authorized_mls_peers: HashMap::new(),
                pending_peer_messages: Vec::new(),
                room_creators: HashMap::new(),
                invite_binding: InviteBinding::default(),
                pinned_rooms: HashSet::new(),
            },
            cfg: AppCfg {
                cfg_tor_bridge: cfg.tor_bridge.clone(),
                cfg_compression: cfg.compression,
                cfg_compression_level: cfg.compression_level.to_string(),
                cfg_port_str: cfg.port.to_string(),
                cfg_status: String::new(),
                cfg_lang: if cfg.lang == "en" { 1 } else { 0 },
                cfg_device_lock: cfg.device_lock,
                cfg_pin_enabled: false,
                cfg_username: cfg.username.clone(),
                cfg_download_dir: cfg.download_dir.clone(),
                cfg_storage_dir: cfg.storage_dir.clone(),
                cfg_device_anchor: String::new(),
            },
            mirror: AppMirror::default(),
        }
    }

    /// 前端侧状态：不持有网络与存储句柄，所有渲染字段由 daemon 快照覆盖
    pub fn new_remote(port: u16) -> Self {
        let cfg = AppConfig::load();
        Self {
            data_dir: PathBuf::new(),
            storage: None,
            runtime: None,
            setup_pending: false,
            setup_shared: None,
            pending_identity_seed: None,
            net: AppNet {
                peer_id_hex: String::new(),
                safety_code: String::new(),
                identity_pk_hex: String::new(),
                identity_pk_bytes: [0u8; 32],
                identity_loaded: false,
                port,
                cmd_tx: None,
                event_rx: None,
                user_tx: None,
                status_text: String::new(),
                has_1v1: false,
                current_path: crate::network::node::PathKind::Unknown,
                peer_paths: std::collections::HashMap::new(),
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
                is_first: false,
                passphrase_error: String::new(),
                onboarding_step: 0,
                ob_compression: cfg.compression,
                ob_compression_level: cfg.compression_level.to_string(),
                ob_self_destruct: false,
                ob_auth_error: String::new(),
                pin_enabled: false,
                pin_hash: [0u8; 32],
                pin_locked_permanent: false,
            },
            room: AppRoom {
                room_keys: HashMap::new(),
                rooms: Vec::new(),
                selected_room: None,
                peer_key_packages: HashMap::new(),
                message_cache: HashMap::new(),
                room_relays: HashMap::new(),
                room_relay_fingerprints: HashMap::new(),
                authorized_mls_peers: HashMap::new(),
                pending_peer_messages: Vec::new(),
                room_creators: HashMap::new(),
                invite_binding: InviteBinding::default(),
                pinned_rooms: HashSet::new(),
            },
            cfg: AppCfg {
                cfg_tor_bridge: cfg.tor_bridge.clone(),
                cfg_compression: cfg.compression,
                cfg_compression_level: cfg.compression_level.to_string(),
                cfg_port_str: cfg.port.to_string(),
                cfg_status: String::new(),
                cfg_lang: if cfg.lang == "en" { 1 } else { 0 },
                cfg_device_lock: cfg.device_lock,
                cfg_pin_enabled: false,
                cfg_username: cfg.username.clone(),
                cfg_download_dir: cfg.download_dir.clone(),
                cfg_storage_dir: cfg.storage_dir.clone(),
                cfg_device_anchor: String::new(),
            },
            mirror: AppMirror {
                remote: true,
                ..AppMirror::default()
            },
        }
    }

    pub fn try_setup(&mut self, password: &str) {
        if self.setup_pending {
            return;
        }
        self.auth.passphrase_error.clear();

        let is_first = match self.storage.as_ref() {
            Some(s) => AppStorage::ks_read(&s.db, &s.auth_ks, |snap, ks| {
                snap.get(ks, b"auth:default")
                    .map(|opt| opt.is_none())
                    .map_err(|e| crate::error::PqcError::Storage(format!("get: {e}")))
            })
            .unwrap_or(true),
            None => {
                self.auth.passphrase_error = "Storage not initialized".into();
                return;
            }
        };
        self.auth.is_first = is_first;

        if is_first {
            self.auth.passphrase_error = "Complete onboarding before login".into();
            return;
        }

        if !is_first {
            if let Some(ref storage) = self.storage {
                match crate::auth::passphrase::check_lockout(storage, "default") {
                    Ok(remaining) if remaining > 0 => {
                        let mins = remaining / 60;
                        let secs = remaining % 60;
                        self.auth.passphrase_error = format!("Locked. {mins}m{secs}s");
                        return;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        self.auth.passphrase_error =
                            format!("Authentication state unavailable: {e}");
                        return;
                    }
                }
            }
        }

        if let Err(error) = self.spawn_setup(
            is_first,
            None,
            Some(zeroize::Zeroizing::new(password.to_owned())),
        ) {
            self.auth.passphrase_error = error;
        }
    }

    /// 口令已经校验过的登录：跳过第二遍 Argon2 派生，直接跑 `try_setup` 的后半段。
    ///
    /// `unlock_login_identity_seed` 已经把身份种子取回来、容器也解锁了，这里只剩
    /// 「清失败计数 → 后台建身份与网络」。结果同样由 [`App::poll_setup_result`] 收，
    /// 与传口令那条路径没有区别。
    ///
    /// # Errors
    ///
    /// 已有初始化在跑、存储/运行时不在手上，或后台线程起不来时返回原因。
    pub fn resume_login_with_seed(
        &mut self,
        identity_seed: zeroize::Zeroizing<[u8; 32]>,
    ) -> Result<(), String> {
        self.auth.passphrase_error.clear();
        self.spawn_setup(false, Some(identity_seed), None)
    }

    /// 起后台初始化线程。口令还没校验过的路径（[`App::try_setup`]）传口令，已校验过的
    /// 路径（[`App::resume_login_with_seed`]）直接传种子；其余步骤两条路径完全一样。
    fn spawn_setup(
        &mut self,
        is_first: bool,
        identity_seed: Option<zeroize::Zeroizing<[u8; 32]>>,
        password: Option<zeroize::Zeroizing<String>>,
    ) -> Result<(), String> {
        if self.setup_pending {
            return Err("setup is already in progress".into());
        }
        self.setup_pending = true;
        let port = self.net.port;
        let data_dir = self.data_dir.clone();
        let storage = match self.storage.take() {
            Some(s) => s,
            None => {
                self.setup_pending = false;
                return Err("Storage lost".into());
            }
        };
        let runtime = self.runtime.take();
        let shared: Arc<ParkingMutex<Option<SetupPayload>>> = Arc::new(ParkingMutex::new(None));
        self.setup_shared = Some(shared.clone());

        let storage_holder = Arc::new(ParkingMutex::new(Some(storage)));
        let runtime_holder = Arc::new(ParkingMutex::new(runtime));
        let s_ref = storage_holder.clone();
        let r_ref = runtime_holder.clone();
        let s_back = storage_holder.clone();
        let r_back = runtime_holder.clone();
        crate::dlog!("[setup] spawning thread, is_first={}", is_first);

        let spawned = std::thread::Builder::new()
            .name("setup".into())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                crate::dlog!("[setup] thread started");

                let result: Result<(), String> = (|| {
                    let identity_seed = match identity_seed {
                        Some(seed) => seed,
                        None => {
                            let password = password
                                .as_ref()
                                .ok_or_else(|| "login passphrase missing".to_owned())?;
                            let s_guard = s_ref.lock();
                            let s = s_guard.as_ref().ok_or("Storage lost".to_owned())?;
                            match crate::auth::passphrase::login_mode(s)
                                .map_err(|e| format!("Login policy: {e:?}"))?
                            {
                                crate::auth::passphrase::LoginMode::Passphrase => {
                                    match crate::auth::passphrase::unlock_login_identity_seed(
                                        s,
                                        password.as_str(),
                                    )
                                    .map_err(|e| format!("Login verification: {e:?}"))?
                                    {
                                        Some(seed) => seed,
                                        None => {
                                            let lock_secs =
                                                crate::auth::passphrase::record_failed_attempt(
                                                    s, "default",
                                                )
                                                .map_err(|e| format!("Login failed: {e:?}"))?;
                                            if lock_secs > 0 {
                                                let mins = lock_secs / 60;
                                                let secs = lock_secs % 60;
                                                return Err(format!("Locked. {mins}m{secs}s"));
                                            }
                                            return Err(l10n::tr("passphrase_wrong").to_owned());
                                        }
                                    }
                                }
                                crate::auth::passphrase::LoginMode::UnsupportedLegacy => {
                                    return Err(
                                        "Legacy identity profiles cannot be recovered or migrated; destroy this local profile and create a new identity"
                                            .into(),
                                    );
                                }
                                crate::auth::passphrase::LoginMode::Uninitialized => {
                                    return Err("Profile is not initialized".into());
                                }
                            }
                        }
                    };

                    if is_first {
                        let s_guard = s_ref.lock();
                        let s = s_guard.as_ref().ok_or("Storage lost".to_owned())?;
                        AppStorage::ks_write(&s.db, &s.auth_ks, |tx, ks| {
                            tx.insert(ks, b"auth:default", b"1");
                            Ok(())
                        })
                        .map_err(|e| format!("Store: {e:?}"))?;
                        drop(s_guard);
                    } else {
                        let s_guard = s_ref.lock();
                        let s = s_guard.as_ref().ok_or("Storage lost".to_owned())?;
                        crate::auth::passphrase::clear_failed_attempts(s, "default")
                            .map_err(|e| format!("Clear authentication state: {e}"))?;
                        drop(s_guard);
                    }

                    crate::auth::passphrase::set_username("default");
                    let s = s_ref.lock().take().ok_or("Storage lost".to_owned())?;
                    let r = r_ref.lock().take();
                    {
                        let mut cfg = AppConfig::load();
                        cfg.username = "default".into();
                        cfg.save();
                    }
                    let (
                        storage,
                        runtime,
                        cmd_tx,
                        event_rx,
                        peer_id_hex,
                        safety_code,
                        identity_pk_hex,
                        identity_pk_bytes,
                        messages,
                    ) = setup_identity_and_network(
                        s,
                        port,
                        data_dir.clone(),
                        r,
                        Some(identity_seed),
                    )?;
                    // 清理上次崩溃残留的 .pending 文件
                    let _ = crate::crypto::file_integrity::scan_orphans(&data_dir);
                    let mut payload = SetupPayload::success((
                        storage,
                        runtime.clone(),
                        cmd_tx,
                        event_rx,
                        peer_id_hex,
                        safety_code,
                        identity_pk_hex,
                        identity_pk_bytes,
                        messages,
                    ));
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
        if let Err(error) = spawned {
            // 线程没起来：把存储/运行时拿回来，别让 App 停在没有句柄的状态
            self.setup_pending = false;
            self.setup_shared = None;
            self.storage = s_back.lock().take();
            self.runtime = r_back.lock().take();
            return Err(format!("start identity initialization: {error}"));
        }
        Ok(())
    }

    pub fn poll_setup_result(&mut self) {
        if !self.setup_pending {
            return;
        }
        let payload = if let Some(ref shared) = self.setup_shared {
            shared.lock().take()
        } else {
            return;
        };
        if let Some(payload) = payload {
            crate::dlog!("[poll] got payload, error={}", payload.error.is_some());
            self.setup_pending = false;
            self.setup_shared = None;
            self.pending_identity_seed = payload.pending_identity_seed;
            if let Some(err) = payload.error {
                crate::dlog!("[room-load] SETUP ERROR: {}", err);
                crate::auth::passphrase::lock();
                if let Some(s) = payload.storage {
                    self.storage = Some(s);
                }
                if let Some(rt) = payload.runtime {
                    self.runtime = Some(rt);
                }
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
            self.net.status_text =
                format!("{} - {}", self.net.peer_id_hex, l10n::tr("status_ready"));

            self.net.identity_loaded = true;
            self.auth.passphrase_error.clear();

            // 旧库导入完成后给一次系统提示（同一进程内只提示一次）。
            if let Some(notice) = crate::store::storage::take_migration_notice() {
                self.add_msg(MsgDir::System, "", &notice);
            }

            // 从磁盘恢复 MLS 房间状态和对端 KeyPackage
            let (room_count, kp_count, has_default, default_room_error) = if let Some(ref storage) =
                self.storage
            {
                crate::dlog!("[room-load] loading rooms from disk...");
                let rooms = load_rooms_from_disk_raw(storage);
                let peer_kps = load_peer_kps_from_disk(storage);
                let room_count = rooms.len();
                crate::dlog!(
                    "[room-load] loaded {} rooms from disk (keys: {})",
                    rooms.len(),
                    self.room.room_keys.len()
                );
                let kp_count = peer_kps.len();
                let default_rid = default_room_id();
                for (rid, state) in rooms {
                    let name = if rid == default_rid {
                        l10n::tr("room_local").to_owned()
                    } else {
                        l10n::tr_fmt1("room_default_name", &hex::encode(rid)[..8].to_string())
                    };
                    let rid_hex = hex::encode(rid);
                    crate::dlog!(
                        "[room-load] room: {} ({}), is_default={}",
                        name,
                        &rid_hex[..16],
                        rid == default_rid
                    );
                    // 指纹集合记录优先；老房间没有记录时退回 genesis 里的主指纹并补写记录。
                    let stored_fingerprints =
                        crate::store::config::room_relay_fingerprints(storage, &rid);
                    let fingerprints = match &stored_fingerprints {
                        Ok(Some(set)) => Some(*set),
                        Ok(None) => state
                            .development_room_genesis()
                            .map(|genesis| genesis.core.relay_tls_fingerprints),
                        Err(error) => {
                            crate::dlog!(
                                "[room-load] room {} fingerprint record unreadable: {}",
                                &rid_hex[..16],
                                error
                            );
                            None
                        }
                    };
                    if let Some(fingerprints) = fingerprints {
                        let needs_persist = matches!(stored_fingerprints, Ok(None));
                        self.room.room_relay_fingerprints.insert(rid, fingerprints);
                        if needs_persist {
                            if let Err(error) = crate::store::config::set_room_relay_fingerprints(
                                storage,
                                &rid,
                                &fingerprints,
                            ) {
                                crate::dlog!(
                                    "[room-load] FAILED to persist room fingerprints: {:?}",
                                    error
                                );
                            }
                        }
                    }
                    self.room.rooms.push((rid, name));
                    self.room.room_keys.insert(rid, state);
                }
                self.room.peer_key_packages = peer_kps;
                self.room.room_creators = load_room_creators(storage);
                // 固定标记：记录缺失的房间按未固定处理（聊天消息默认只进内存）
                self.room.pinned_rooms = load_pinned_rooms(storage);

                // 确保默认群组存在
                let has_default = self.room.rooms.iter().any(|(rid, _)| *rid == default_rid);
                crate::dlog!(
                    "[room-load] has_default_room={}, room_count={}",
                    has_default,
                    self.room.rooms.len()
                );
                let mut default_room_error = None;
                if !has_default {
                    crate::dlog!("[room-load] creating default room...");
                    let self_peer = self.net.peer_id_hex.clone();
                    match MlsGroupState::create(default_rid.to_vec(), &self_peer, 0, false) {
                        Ok(state) => {
                            let save_result = (|| -> Result<(), crate::error::PqcError> {
                                let enc_key =
                                    crate::crypto::mls_group::derive_room_key(&default_rid)?;
                                let data = state.serialize_encrypted(&enc_key)?;
                                let db_key = format!("room:state:{}", hex::encode(default_rid));
                                AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
                                    tx.insert(ks, db_key.as_bytes(), &data);
                                    Ok(())
                                })?;
                                Ok(())
                            })();
                            match save_result {
                                Ok(()) => {
                                    crate::dlog!("[room-load] default room saved successfully")
                                }
                                Err(e) => {
                                    crate::dlog!("[room-load] FAILED to save default room: {:?}", e)
                                }
                            }
                            self.room.room_keys.insert(default_rid, state);
                            // 本地默认房间由自己创建
                            self.room
                                .room_creators
                                .insert(default_rid, self.net.peer_id_hex.clone());
                            _ = persist_room_creator(self, &default_rid);
                            self.room
                                .rooms
                                .push((default_rid, l10n::tr("room_local").to_owned()));
                        }
                        Err(e) => {
                            default_room_error =
                                Some(l10n::tr_fmt1("msg_default_room_failed", &format!("{e:?}")));
                        }
                    }
                }

                // Load room messages into cache for all rooms
                let mut loaded_msgs: Vec<([u8; 32], Vec<Message>)> = Vec::new();
                let mut history_gaps: Vec<String> = Vec::new();
                for &(rid, _) in &self.room.rooms {
                    let keys = crate::app::helpers::room_history_keys(self, &rid);
                    if let Ok(mut history) =
                        crate::store::history::load_room_messages(storage, &rid, &keys)
                    {
                        if history.has_gaps() {
                            history_gaps.push(format!(
                                "房间 {} 有 {} 条历史消息读不出（缺失代次 {:?}，校验失败 {} 条）",
                                hex::encode(rid),
                                history
                                    .missing_generations
                                    .len()
                                    .saturating_add(history.rejected_entries),
                                history.missing_generations,
                                history.rejected_entries
                            ));
                        }
                        // 已写历史可能远超内存上限：只留最新的那一段
                        crate::app::runtime::trim_memory_messages(&mut history.messages);
                        if !history.messages.is_empty() {
                            crate::dlog!(
                                "[room-load] loaded {} messages for room {}",
                                history.messages.len(),
                                hex::encode(rid)
                            );
                            loaded_msgs.push((rid, history.messages));
                        }
                    }
                }
                for (rid, msgs) in loaded_msgs {
                    self.room.message_cache.insert(rid, msgs);
                }
                for notice in history_gaps {
                    self.add_msg(MsgDir::System, "", &notice);
                }

                (room_count, kp_count, has_default, default_room_error)
            } else {
                (0usize, 0usize, false, None)
            };

            if let Some(err_msg) = default_room_error {
                self.add_msg(MsgDir::System, "", &err_msg);
            }
            if room_count > 0 || has_default {
                self.add_msg(
                    MsgDir::System,
                    "",
                    &l10n::tr_fmt1("msg_restored_rooms", &room_count),
                );
            }
            if kp_count > 0 {
                self.add_msg(
                    MsgDir::System,
                    "",
                    &l10n::tr_fmt1("msg_restored_kp", &kp_count),
                );
            }

            // 加载自我便签（永久保存，无上限）
            if let Some(ref storage) = self.storage {
                match crate::store::history::load_notes(storage) {
                    Ok(notes) if !notes.is_empty() => {
                        for note in notes {
                            self.ui.messages.push(note);
                        }
                    }
                    _ => {}
                }
            }

            if self.ui.messages.is_empty() {
                let ready = l10n::tr("msg_ready");
                self.add_msg(MsgDir::System, "", ready);
            } else {
                self.add_msg(
                    MsgDir::System,
                    "",
                    &l10n::tr_fmt1("msg_restored_msgs", &self.ui.messages.len()),
                );
            }
        }
    }
}

//! Nyarl CLI — 后端调试客户端
//!
//! `nyarl cli` 启动交互式 REPL，直接调后端函数

#![allow(clippy::indexing_slicing, clippy::map_clone)]

use crate::store::storage::AppStorage;
use crate::crypto::identity::Identity;
use crate::crypto::mls_group::MlsGroupState;
use crate::auth::passphrase;
use crate::store::history;
use crate::app::Message;
use crate::app::types::MsgDir;
use blake2::Digest as _;
use std::sync::Arc;
use std::io::{self, Write, BufRead};

struct CliState {
    port: u16,
    storage: Arc<AppStorage>,
    #[allow(dead_code)]
    identity: Identity,
    identity_pk_hex: String,
    rooms: Vec<([u8; 32], String, MlsGroupState)>,
    selected_room: Option<usize>,
}

pub fn run(port: u16) -> Result<(), String> {
    println!("Nyarl CLI v3.0.0 — port {}", port);
    println!("Initializing...");

    // === 初始化 ===

    // 1. 打开存储
    let data_dir = format!("./nyarl-data-{port}");
    let storage = AppStorage::open(&data_dir)
        .map_err(|e| format!("Cannot open storage: {e:?}"))?;
    println!("  Storage: OK ({})", data_dir);

    // 2. TPM 解封 / 设备密钥
    match storage.load_identity_seed().map_err(|e| format!("{e:?}"))? {
        Some(seed) => {
            // 已有身份
            let identity = Identity::from_seed(&seed)
                .map_err(|e| format!("Identity from seed: {e:?}"))?;
            println!("  Identity: loaded (TPM/device)");

            // 将 seed 加载到 CACHED_KEY
            let key = crate::crypto::kdf::hkdf_expand_32(&seed, b"nyarl-data-key-v3")
                .map_err(|e| format!("data key: {e:?}"))?;
            passphrase::set_cached_key_for_test(key);
            println!("  DataKey: set (hash={})", hex::encode(&blake2::Blake2b512::digest(key)[..4]));

            let identity_pk_hex = hex::encode(identity.verifying_key.as_bytes());
            println!("  PeerID: {}", &identity_pk_hex[..16]);

            // 3. 加载房间
            let rooms_raw = crate::app::helpers::load_rooms_from_disk_raw(&storage);
            println!("  Rooms: {} loaded", rooms_raw.len());

            let mut rooms = Vec::new();
            for (rid, state) in rooms_raw {
                let name = if rid == crate::app::helpers::default_room_id() {
                    "本地群组".to_string()
                } else {
                    hex::encode(rid)[..8].to_string()
                };
                println!("    - {} (id={})", name, &hex::encode(rid)[..16]);
                rooms.push((rid, name, state));
            }

            let mut state = CliState {
                port,
                storage: Arc::new(storage),
                identity,
                identity_pk_hex,
                rooms,
                selected_room: None,
            };

            println!("  Identity:   loaded (PK: {})", &state.identity_pk_hex[..12]);

            if state.rooms.is_empty() {
                println!("  No rooms found. Creating default room...");
                create_default_room(&mut state)?;
            }

            state.selected_room = Some(0);
            println!("  Selected: {}", state.rooms[0].1);

            // 进入 REPL
            repl_loop(&mut state)
        }
        None => {
            // 首次使用 — 生成新身份
            println!("  No existing identity. Generating new one...");
            let identity = Identity::generate();
            let seed = identity.to_seed();
            storage.save_identity_seed(&seed)
                .map_err(|e| format!("Save seed: {e:?}"))?;
            println!("  Identity: generated");

            let key = crate::crypto::kdf::hkdf_expand_32(seed.as_ref(), b"nyarl-data-key-v3")
                .map_err(|e| format!("data key: {e:?}"))?;
            passphrase::set_cached_key_for_test(key);
            println!("  DataKey: set");

            let identity_pk_hex = hex::encode(identity.verifying_key.as_bytes());
            println!("  PeerID: {}", &identity_pk_hex[..16]);

            let mut state = CliState {
                port,
                storage: Arc::new(storage),
                identity,
                identity_pk_hex,
                rooms: Vec::new(),
                selected_room: None,
            };

            create_default_room(&mut state)?;
            state.selected_room = Some(0);
            println!("  Created default room");

            repl_loop(&mut state)
        }
    }
}

fn create_default_room(state: &mut CliState) -> Result<(), String> {
    let default_rid = crate::app::helpers::default_room_id();
    let mls_state = MlsGroupState::create(
        default_rid.to_vec(),
        "本地群组",
        0,
        false,
    ).map_err(|e| format!("Create room: {e:?}"))?;

    let enc_key = crate::crypto::mls_group::derive_room_key(&default_rid)
        .map_err(|e| format!("Room key: {e:?}"))?;
    let data = mls_state.serialize_encrypted(&enc_key)
        .map_err(|e| format!("Serialize: {e:?}"))?;
    let db_key = format!("room:state:{}", hex::encode(default_rid));
    AppStorage::ks_write(&state.storage.db, &state.storage.rooms_ks, |tx, ks| {
        tx.insert(ks, db_key.as_bytes(), &data);
        Ok(())
    }).map_err(|e| format!("Save room: {e:?}"))?;

    state.rooms.push((default_rid, "本地群组".to_string(), mls_state));
    Ok(())
}

fn repl_loop(state: &mut CliState) -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    println!("\nType 'help' for commands, 'quit' to exit.\n");

    loop {
        // 显示当前房间提示
        let room_hint = state.selected_room
            .and_then(|i| state.rooms.get(i))
            .map(|(_, name, _)| name.as_str())
            .unwrap_or("none");
        print!("nyarl[{}]> ", room_hint);
        stdout.flush().map_err(|e| format!("io: {e}"))?;

        let mut line = String::new();
        stdin.lock().read_line(&mut line).map_err(|e| format!("io: {e}"))?;
        let line = line.trim().to_string();
        if line.is_empty() { continue; }

        let parts: Vec<&str> = line.splitn(2, ' ').collect();
        let cmd = parts[0];
        let arg = parts.get(1).map(|s| *s).unwrap_or("");

        match cmd {
            "quit" | "exit" | "q" => {
                println!("Bye.");
                break;
            }
            "help" => {
                println!("Commands:");
                println!("  status              — Show identity, key, and connection status");
                println!("  send <text>         — Send message to selected room");
                println!("  history             — Show room message history");
                println!("  rooms               — List all rooms");
                println!("  switch <idx>        — Switch to room by index");
                println!("  room create <name>  — Create a new room");
                println!("  quit/exit/q         — Exit");
            }
            "status" => cmd_status(state),
            "send" => cmd_send(state, arg),
            "history" => cmd_history(state),
            "rooms" => cmd_rooms(state),
            "switch" => {
                let idx: usize = arg.parse().unwrap_or(usize::MAX);
                cmd_switch(state, idx);
            }
            "room" => {
                let sub: Vec<&str> = arg.splitn(2, ' ').collect();
                match sub[0] {
                    "create" => {
                        let name = sub.get(1).unwrap_or(&"未命名");
                        cmd_create_room(state, name);
                    }
                    _ => println!("room subcommands: create"),
                }
            }
            "" => {}
            _ => println!("Unknown: {cmd}. Type 'help'."),
        }
    }

    Ok(())
}

fn cmd_status(state: &CliState) {
    println!("=== Status ===");
    println!("  Port:       {}", state.port);
    println!("  PeerID:     {}", &state.identity_pk_hex[..16]);
    println!("  Identity:   loaded (PK: {})", &state.identity_pk_hex[..12]);
    println!("  Rooms:      {}", state.rooms.len());
    if let Some(i) = state.selected_room {
        println!("  Current:    {} (idx={})", state.rooms[i].1, i);
    } else {
        println!("  Current:    none");
    }
    println!("  Storage:    {}", state.storage.data_dir);
    match passphrase::get_data_key() {
        Ok(dk) => println!("  DataKey:    set (hash={})", hex::encode(&blake2::Blake2b512::digest(dk)[..4])),
        Err(_) => println!("  DataKey:    NOT SET"),
    }
}

fn cmd_send(state: &mut CliState, text: &str) {
    if text.is_empty() {
        println!("Usage: send <text>");
        return;
    }
    let Some(idx) = state.selected_room else {
        println!("No room selected.");
        return;
    };
    let (rid, name, ref mut mls) = &mut state.rooms[idx];
    let rid_hex = hex::encode(*rid);
    println!("Sending to '{}' ({})...", name, &rid_hex[..16]);

    match mls.encrypt_message(text.as_bytes()) {
        Ok(_ct) => {
            let mut msg = Message::from_parts(MsgDir::Sent, "Me", text, chrono_now());
            msg.room_id = Some(rid_hex);

            match history::append_message(&state.storage, &msg, rid) {
                Ok(()) => println!("  [OK] Message persisted."),
                Err(e) => println!("  [FAIL] Persist: {e:?}"),
            }
        }
        Err(e) => println!("  [FAIL] Encrypt: {e:?}"),
    }
}

fn cmd_history(state: &CliState) {
    let Some(idx) = state.selected_room else {
        println!("No room selected.");
        return;
    };
    let (rid, name, _) = &state.rooms[idx];
    println!("=== History: '{}' ===", name);

    match history::load_room_messages(&state.storage, rid) {
        Ok(msgs) => {
            if msgs.is_empty() {
                println!("  (empty)");
            } else {
                for m in &msgs {
                    let dir = if m.dir == "Sent" { "→" } else { "←" };
                    println!("  {} {} [{}]", dir, m.text, m.time);
                }
            }
        }
        Err(e) => println!("  [FAIL] Load history: {e:?}"),
    }
}

fn cmd_rooms(state: &CliState) {
    println!("=== Rooms ===");
    for (i, (rid, name, _)) in state.rooms.iter().enumerate() {
        let sel = if state.selected_room == Some(i) { " *" } else { "  " };
        println!("{sel}[{i}] {name}  (id={})", &hex::encode(rid)[..16]);
    }
}

fn cmd_switch(state: &mut CliState, idx: usize) {
    if idx < state.rooms.len() {
        state.selected_room = Some(idx);
        println!("Switched to: {}", state.rooms[idx].1);
    } else {
        println!("Invalid index: {idx} (max: {})", state.rooms.len().saturating_sub(1));
    }
}

fn cmd_create_room(state: &mut CliState, name: &str) {
    let rid = rand::random::<[u8; 32]>();
    let mls_state = match MlsGroupState::create(rid.to_vec(), name, 0, false) {
        Ok(s) => s,
        Err(e) => { println!("Create room failed: {e:?}"); return; }
    };
    let enc_key = match crate::crypto::mls_group::derive_room_key(&rid) {
        Ok(k) => k,
        Err(e) => { println!("Derive room key failed: {e:?}"); return; }
    };
    let data = match mls_state.serialize_encrypted(&enc_key) {
        Ok(d) => d,
        Err(e) => { println!("Serialize failed: {e:?}"); return; }
    };
    let db_key = format!("room:state:{}", hex::encode(rid));
    if let Err(e) = AppStorage::ks_write(&state.storage.db, &state.storage.rooms_ks, |tx, ks| {
        tx.insert(ks, db_key.as_bytes(), &data);
        Ok(())
    }) {
        println!("Save room failed: {e:?}");
        return;
    }
    state.rooms.push((rid, name.to_string(), mls_state));
    println!("Room created: {} (id={})", name, &hex::encode(rid)[..16]);
}

fn chrono_now() -> String {
    use std::time::SystemTime;
    let dur = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let hours = (secs / 3600) % 24;
    let mins = (secs / 60) % 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}", hours, mins, s)
}

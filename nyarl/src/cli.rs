//! Nyarl CLI — 后端调试客户端
//!
//! `nyarl cli` 启动交互式 REPL，直接调后端函数

use crate::app::types::MsgDir;
use crate::app::Message;
use crate::auth::passphrase;
use crate::crypto::identity::Identity;
use crate::crypto::mls_group::MlsGroupState;
use crate::store::history;
use crate::store::storage::AppStorage;
use blake2::Digest as _;
use std::io::{self, BufRead, Write};
use std::sync::Arc;

struct CliState {
    port: u16,
    storage: Arc<AppStorage>,
    #[allow(dead_code)]
    identity: Identity,
    identity_pk_hex: String,
    rooms: Vec<([u8; 32], String, MlsGroupState)>,
    selected_room: Option<usize>,
}

fn short(s: &str, max_bytes: usize) -> &str {
    s.get(..max_bytes).unwrap_or(s)
}

fn hex_prefix(bytes: impl AsRef<[u8]>, max_bytes: usize) -> String {
    let encoded = hex::encode(bytes);
    short(&encoded, max_bytes).to_owned()
}

pub fn run(port: u16) -> Result<(), String> {
    println!("Nyarl CLI v3.0.0 — port {}", port);
    println!("Initializing...");

    // === 初始化 ===

    // 1. 打开存储
    let data_dir = format!("./nyarl-data-{port}");
    let storage = AppStorage::open(&data_dir).map_err(|e| format!("Cannot open storage: {e:?}"))?;
    println!("  Storage: OK ({})", data_dir);

    // 2. TPM 解封 / 设备密钥
    match storage.load_identity_seed().map_err(|e| format!("{e:?}"))? {
        Some(seed) => {
            // 已有身份
            let identity =
                Identity::from_seed(&seed).map_err(|e| format!("Identity from seed: {e:?}"))?;
            println!("  Identity: loaded (TPM/device)");

            // 将 seed 加载到 CACHED_KEY
            let key = crate::crypto::kdf::hkdf_expand_32(&seed, b"nyarl-data-key-v3")
                .map_err(|e| format!("data key: {e:?}"))?;
            passphrase::set_cached_key_for_test(key);
            println!(
                "  DataKey: set (hash={})",
                hex_prefix(blake2::Blake2b512::digest(key), 8)
            );

            let identity_pk_hex = hex::encode(identity.verifying_key.as_bytes());
            println!("  PeerID: {}", short(&identity_pk_hex, 16));

            // 3. 加载房间
            let rooms_raw = crate::app::helpers::load_rooms_from_disk_raw(&storage);
            println!("  Rooms: {} loaded", rooms_raw.len());

            let mut rooms = Vec::new();
            for (rid, state) in rooms_raw {
                let name = if rid == crate::app::helpers::default_room_id() {
                    "本地群组".to_string()
                } else {
                    hex_prefix(rid, 8)
                };
                println!("    - {} (id={})", name, hex_prefix(rid, 16));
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

            println!(
                "  Identity:   loaded (PK: {})",
                short(&state.identity_pk_hex, 12)
            );

            if state.rooms.is_empty() {
                println!("  No rooms found. Creating default room...");
                create_default_room(&mut state)?;
            }

            state.selected_room = Some(0);
            if let Some((_, name, _)) = state.rooms.first() {
                println!("  Selected: {}", name);
            }

            // 进入 REPL
            repl_loop(&mut state)
        }
        None => {
            // 首次使用 — 生成新身份
            println!("  No existing identity. Generating new one...");
            let identity = Identity::generate();
            let seed = identity.to_seed();
            storage
                .save_identity_seed(&seed)
                .map_err(|e| format!("Save seed: {e:?}"))?;
            println!("  Identity: generated");

            let key = crate::crypto::kdf::hkdf_expand_32(seed.as_ref(), b"nyarl-data-key-v3")
                .map_err(|e| format!("data key: {e:?}"))?;
            passphrase::set_cached_key_for_test(key);
            println!("  DataKey: set");

            let identity_pk_hex = hex::encode(identity.verifying_key.as_bytes());
            println!("  PeerID: {}", short(&identity_pk_hex, 16));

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
    let mls_state = MlsGroupState::create(default_rid.to_vec(), "本地群组", 0, false)
        .map_err(|e| format!("Create room: {e:?}"))?;

    let enc_key = crate::crypto::mls_group::derive_room_key(&default_rid)
        .map_err(|e| format!("Room key: {e:?}"))?;
    let data = mls_state
        .serialize_encrypted(&enc_key)
        .map_err(|e| format!("Serialize: {e:?}"))?;
    let db_key = format!("room:state:{}", hex::encode(default_rid));
    AppStorage::ks_write(&state.storage.db, &state.storage.rooms_ks, |tx, ks| {
        tx.insert(ks, db_key.as_bytes(), &data);
        Ok(())
    })
    .map_err(|e| format!("Save room: {e:?}"))?;

    state
        .rooms
        .push((default_rid, "本地群组".to_string(), mls_state));
    Ok(())
}

fn repl_loop(state: &mut CliState) -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    println!("\nType 'help' for commands, 'quit' to exit.\n");

    loop {
        // 显示当前房间提示
        let room_hint = state
            .selected_room
            .and_then(|i| state.rooms.get(i))
            .map(|(_, name, _)| name.as_str())
            .unwrap_or("none");
        print!("nyarl[{}]> ", room_hint);
        stdout.flush().map_err(|e| format!("io: {e}"))?;

        let mut line = String::new();
        stdin
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("io: {e}"))?;
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }

        let parts: Vec<&str> = line.splitn(2, ' ').collect();
        let cmd = parts.first().copied().unwrap_or("");
        let arg = parts.get(1).copied().unwrap_or("");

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
                match sub.first().copied().unwrap_or("") {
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
    println!("  PeerID:     {}", short(&state.identity_pk_hex, 16));
    println!(
        "  Identity:   loaded (PK: {})",
        short(&state.identity_pk_hex, 12)
    );
    println!("  Rooms:      {}", state.rooms.len());
    if let Some(i) = state.selected_room {
        if let Some((_, name, _)) = state.rooms.get(i) {
            println!("  Current:    {} (idx={})", name, i);
        } else {
            println!("  Current:    none");
        }
    } else {
        println!("  Current:    none");
    }
    println!("  Storage:    {}", state.storage.data_dir);
    match passphrase::get_data_key() {
        Ok(dk) => println!(
            "  DataKey:    set (hash={})",
            hex_prefix(blake2::Blake2b512::digest(dk), 8)
        ),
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
    let Some((rid, name, mls)) = state.rooms.get_mut(idx) else {
        println!("Selected room is no longer available.");
        return;
    };
    let rid_value = *rid;
    let rid_hex = hex::encode(rid_value);
    println!("Sending to '{}' ({})...", name, short(&rid_hex, 16));

    match mls.encrypt_message(text.as_bytes()) {
        Ok(_ct) => {
            let mut msg = Message::from_parts(MsgDir::Sent, "Me", text, chrono_now());
            msg.room_id = Some(rid_hex);

            match history::append_message(&state.storage, &msg, &rid_value) {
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
    let Some((rid, name, _)) = state.rooms.get(idx) else {
        println!("Selected room is no longer available.");
        return;
    };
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
        let sel = if state.selected_room == Some(i) {
            " *"
        } else {
            "  "
        };
        println!("{sel}[{i}] {name}  (id={})", hex_prefix(rid, 16));
    }
}

fn cmd_switch(state: &mut CliState, idx: usize) {
    if idx < state.rooms.len() {
        state.selected_room = Some(idx);
        if let Some((_, name, _)) = state.rooms.get(idx) {
            println!("Switched to: {}", name);
        }
    } else {
        println!(
            "Invalid index: {idx} (max: {})",
            state.rooms.len().saturating_sub(1)
        );
    }
}

fn cmd_create_room(state: &mut CliState, name: &str) {
    let rid = rand::random::<[u8; 32]>();
    let mls_state = match MlsGroupState::create(rid.to_vec(), name, 0, false) {
        Ok(s) => s,
        Err(e) => {
            println!("Create room failed: {e:?}");
            return;
        }
    };
    let enc_key = match crate::crypto::mls_group::derive_room_key(&rid) {
        Ok(k) => k,
        Err(e) => {
            println!("Derive room key failed: {e:?}");
            return;
        }
    };
    let data = match mls_state.serialize_encrypted(&enc_key) {
        Ok(d) => d,
        Err(e) => {
            println!("Serialize failed: {e:?}");
            return;
        }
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
    println!("Room created: {} (id={})", name, hex_prefix(rid, 16));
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

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::app::types::MsgDir;
    use crate::app::Message;
    use crate::auth::passphrase;
    use crate::crypto::mls_group::MlsGroupState;
    use crate::store::history;
    use crate::store::storage::AppStorage;
    use std::io::Write;

    // ──── 测试共享辅助 ────

    type TransportKey = [u8; 32];

    use crate::network::relay::protocol::*;
    use crate::network::transport;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// ECDH 握手 → 返回 transport key
    async fn ecdh_handshake(stream: &mut TcpStream) -> Result<TransportKey, String> {
        let eph_sk = crate::crypto::random_x25519_scalar();
        let eph_pk = crate::crypto::x25519_pk_from_sk(&eph_sk);
        let mut peer = [0u8; 32];
        stream
            .read_exact(&mut peer)
            .await
            .map_err(|e| e.to_string())?;
        stream.write_all(&eph_pk).await.map_err(|e| e.to_string())?;
        let shared = x25519_dalek::x25519(*eph_sk, peer);
        drop(eph_sk);
        Ok(crate::crypto::kdf::derive_transport_key(&shared))
    }

    /// 连接 + ECDH → (stream, tk)
    async fn connect_ecdh(port: u16) -> Result<(TcpStream, TransportKey), String> {
        let mut s = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let tk = ecdh_handshake(&mut s).await?;
        Ok((s, tk))
    }

    /// 计算 peer_id = BLAKE2b512(identity_pk)[..32]
    fn peer_id_of(pk: &[u8; 32]) -> [u8; 32] {
        let hash = blake2::Blake2b512::digest(pk);
        let mut pid = [0u8; 32];
        pid.copy_from_slice(&hash[..32]);
        pid
    }

    /// 创建房间帧 payload
    fn frame_create_room(
        peer_id: &[u8; 32],
        room_id: &[u8; 32],
        pk: &[u8; 32],
        token: &[u8; 16],
        sk: &ed25519_dalek::SigningKey,
    ) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        let mut f = vec![CMD_ROOM_CREATE];
        f.extend_from_slice(peer_id);
        f.extend_from_slice(room_id);
        f.extend_from_slice(pk);
        f.extend_from_slice(token);
        let sig = sk.sign(&signature_message(
            CMD_ROOM_CREATE,
            &[peer_id, room_id, pk, token, &[]],
        ));
        f.extend_from_slice(&sig.to_bytes());
        f
    }

    /// 加入房间帧 payload
    fn frame_join_room(
        peer_id: &[u8; 32],
        room_id: &[u8; 32],
        pk: &[u8; 32],
        token: &[u8; 16],
        sk: &ed25519_dalek::SigningKey,
    ) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        let mut f = vec![CMD_ROOM_JOIN];
        f.extend_from_slice(peer_id);
        f.extend_from_slice(room_id);
        f.extend_from_slice(pk);
        f.extend_from_slice(token);
        let sig = sk.sign(&signature_message(
            CMD_ROOM_JOIN,
            &[peer_id, room_id, pk, token],
        ));
        f.extend_from_slice(&sig.to_bytes());
        f
    }

    /// 发送邀请生成两帧（CMD + sender/room/signature）
    async fn send_invite_gen(
        stream: &mut TcpStream,
        tk: &TransportKey,
        sender: &[u8; 32],
        room_id: &[u8; 32],
        sk: &ed25519_dalek::SigningKey,
    ) -> Result<[u8; 16], String> {
        use ed25519_dalek::Signer as _;
        transport::send(stream, tk, &[CMD_INVITE_GEN])
            .await
            .map_err(|e| format!("invite CMD: {e}"))?;
        let signed = signature_message(CMD_INVITE_GEN, &[sender, room_id]);
        let sig = sk.sign(&signed);
        let mut p = Vec::with_capacity(128);
        p.extend_from_slice(sender);
        p.extend_from_slice(room_id);
        p.extend_from_slice(&sig.to_bytes());
        transport::send(stream, tk, &p)
            .await
            .map_err(|e| format!("invite payload: {e}"))?;
        let resp = transport::recv(stream, tk)
            .await
            .map_err(|e| format!("invite resp: {e}"))?;
        if resp.len() < 17 {
            return Err("invite resp too short".into());
        }
        let mut token = [0u8; 16];
        token.copy_from_slice(&resp[1..17]);
        Ok(token)
    }

    /// 发送一条消息（CMD + 签名载荷），返回 ACK
    async fn send_msg(
        stream: &mut TcpStream,
        tk: &TransportKey,
        sender: &[u8; 32],
        room_id: &[u8; 32],
        text: &str,
        sk: &ed25519_dalek::SigningKey,
    ) -> Result<u8, String> {
        use ed25519_dalek::Signer;
        let mut sd = Vec::new();
        sd.extend_from_slice(sender);
        sd.extend_from_slice(room_id);
        sd.extend_from_slice(text.as_bytes());
        let sig = sk.sign(&sd);

        transport::send(stream, tk, &[CMD_ROOM_MSG])
            .await
            .map_err(|e| format!("msg CMD: {e}"))?;
        let mut p = Vec::new();
        p.extend_from_slice(sender);
        p.extend_from_slice(room_id);
        p.extend_from_slice(&sig.to_bytes());
        let dl = u32::try_from(text.len()).unwrap();
        p.extend_from_slice(&dl.to_le_bytes());
        p.extend_from_slice(text.as_bytes());
        transport::send(stream, tk, &p)
            .await
            .map_err(|e| format!("msg payload: {e}"))?;

        let ack = transport::recv(stream, tk)
            .await
            .map_err(|e| format!("msg ack: {e}"))?;
        Ok(ack[0])
    }

    /// 从 serve_room_member 的 raw 帧读取一条消息（len:4 + data）
    async fn recv_raw_msg(stream: &mut TcpStream) -> Result<String, String> {
        let mut lb = [0u8; 4];
        stream
            .read_exact(&mut lb)
            .await
            .map_err(|e| e.to_string())?;
        let len = usize::try_from(u32::from_le_bytes(lb)).unwrap_or(0);
        let mut data = vec![0u8; len];
        stream
            .read_exact(&mut data)
            .await
            .map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&data).to_string())
    }

    /// 预填充创建码到 RelayDb
    fn seed_create_token(db_dir: &str, token: &[u8; 16]) {
        let _ = std::fs::create_dir_all(db_dir);
        let db = crate::network::relay::crypto::RelayDb::open(db_dir).unwrap();
        db.insert(
            format!("relay:create_token:{}", hex::encode(token)).as_bytes(),
            &[0u8],
        )
        .unwrap();
    }

    /// 启动房间子进程（后台线程）
    fn spawn_room_process(
        port: u16,
        room_id_hex: &str,
        creator: [u8; 32],
        identity_pk: [u8; 32],
    ) -> std::thread::JoinHandle<()> {
        let rid = room_id_hex.to_string();
        let room_id: [u8; 32] = hex::decode(room_id_hex).unwrap().try_into().unwrap();
        let auth = crate::network::relay::room::RoomProcessAuthorization::for_test(
            room_id,
            creator,
            identity_pk,
        );
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                crate::network::relay::room::run_room_process_with_authorization(
                    port, &rid, "", auth, false,
                )
                .await;
            });
        })
    }

    /// 创建身份 + peer_id
    #[allow(dead_code)]
    struct TestUser {
        id: Identity,
        pk: [u8; 32],
        peer_id: [u8; 32],
        sk: ed25519_dalek::SigningKey,
    }

    fn make_user() -> TestUser {
        let id = Identity::generate();
        let pk = *id.verifying_key.as_bytes();
        let peer_id = peer_id_of(&pk);
        let sk = ed25519_dalek::SigningKey::from_bytes(&id.to_seed());
        TestUser {
            id,
            pk,
            peer_id,
            sk,
        }
    }

    /// 完整的 CLI 后端流程测试
    /// 模拟：初始化 → 创建房间 → 发消息 → 读历史 → 退出 → 重新打开 → 读历史
    #[test]
    fn test_full_cli_flow() {
        let _guard = passphrase::cached_key_test_lock();
        let mut log = std::fs::File::create("nyarl-e2e-test.txt").unwrap();

        // Phase 1: 初始化
        let dir = std::env::temp_dir().join(format!("nyarl_e2e_{}", rand::random::<u64>()));
        let path = dir.to_string_lossy().to_string();
        writeln!(log, "DATA_DIR={}", path).unwrap();

        let storage = AppStorage::open(&path).unwrap();
        writeln!(log, "Phase1: storage opened").unwrap();

        // 生成身份
        let identity = Identity::generate();
        let seed = identity.to_seed();
        storage.save_identity_seed(&seed).unwrap();
        writeln!(
            log,
            "Phase1: identity generated, peer_id={}",
            &hex::encode(identity.verifying_key.as_bytes())[..16]
        )
        .unwrap();

        // 设置 data_key
        let data_key =
            crate::crypto::kdf::hkdf_expand_32(seed.as_ref(), b"nyarl-data-key-v3").unwrap();
        passphrase::set_cached_key_for_test(data_key);
        writeln!(
            log,
            "Phase1: data_key set, hash={}",
            &hex::encode(&blake2::Blake2b512::digest(data_key)[..4])
        )
        .unwrap();

        // 创建默认房间
        let default_rid = crate::app::helpers::default_room_id();
        let mut mls_state =
            MlsGroupState::create(default_rid.to_vec(), "本地群组", 0, false).unwrap();
        writeln!(
            log,
            "Phase1: default room created, rid={}",
            &hex::encode(default_rid)[..16]
        )
        .unwrap();

        let room_key = crate::crypto::mls_group::derive_room_key(&default_rid).unwrap();
        let data = mls_state.serialize_encrypted(&room_key).unwrap();
        let db_key = format!("room:state:{}", hex::encode(default_rid));
        AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
            tx.insert(ks, db_key.as_bytes(), &data);
            Ok(())
        })
        .unwrap();
        writeln!(log, "Phase1: room persisted").unwrap();

        // Phase 2: 发消息
        for i in 0..3 {
            let text = format!("测试消息 {}", i + 1);
            let ct = mls_state.encrypt_message(text.as_bytes()).unwrap();
            writeln!(log, "Phase2: encrypted msg{} ({} bytes)", i, ct.len()).unwrap();

            let mut msg = Message::from_parts(MsgDir::Sent, "Me", &text, "now".to_string());
            msg.room_id = Some(hex::encode(default_rid));

            history::append_message(&storage, &msg, &default_rid).unwrap();
            writeln!(log, "Phase2: msg{} persisted", i).unwrap();
        }

        // Phase 3: 读历史（同一会话）
        let msgs = history::load_room_messages(&storage, &default_rid).unwrap();
        writeln!(log, "Phase3: loaded {} messages (same session)", msgs.len()).unwrap();
        for m in &msgs {
            writeln!(log, "  - {}", m.text).unwrap();
        }
        assert_eq!(msgs.len(), 3, "Phase3: should have 3 messages");
        assert_eq!(msgs[0].text, "测试消息 1");
        assert_eq!(msgs[1].text, "测试消息 2");
        assert_eq!(msgs[2].text, "测试消息 3");
        writeln!(log, "Phase3: PASS").unwrap();

        // 释放 storage（关闭数据库）
        drop(storage);
        drop(mls_state);
        writeln!(log, "Phase3: storage closed").unwrap();

        // Phase 4: 重新打开 + 读历史（跨会话）
        let storage2 = AppStorage::open(&path).unwrap();
        writeln!(log, "Phase4: storage reopened").unwrap();

        passphrase::set_cached_key_for_test(data_key);
        let msgs2 = history::load_room_messages(&storage2, &default_rid).unwrap();
        writeln!(log, "Phase4: loaded {} messages (new session)", msgs2.len()).unwrap();
        for m in &msgs2 {
            writeln!(log, "  - {}", m.text).unwrap();
        }
        assert_eq!(
            msgs2.len(),
            3,
            "Phase4: should still have 3 messages after reopen"
        );
        assert_eq!(msgs2[0].text, "测试消息 1");
        assert_eq!(msgs2[1].text, "测试消息 2");
        assert_eq!(msgs2[2].text, "测试消息 3");
        writeln!(log, "Phase4: PASS").unwrap();

        // 清理
        drop(storage2);
        let _ = std::fs::remove_dir_all(&dir);
        writeln!(log, "CLEANUP: done").unwrap();
        writeln!(log, "=== ALL TESTS PASSED ===").unwrap();
    }

    /// 多客户端本地测试：Alice + Bob 各自创建房间、发消息、读历史、跨会话验证
    #[test]
    fn test_multi_client_local() {
        let _guard = passphrase::cached_key_test_lock();
        let mut log = std::fs::File::create("nyarl-multi-test.txt").unwrap();

        // 场景：Alice 和 Bob 各有一个本地群组，各自发消息，各自读历史
        writeln!(log, "=== Multi-client Local Test ===").unwrap();

        // Alice
        let a_dir = std::env::temp_dir().join(format!("nyarl_a_{}", rand::random::<u64>()));
        let a_path = a_dir.to_string_lossy().to_string();
        let a_storage = AppStorage::open(&a_path).unwrap();
        let a_id = Identity::generate();
        a_storage.save_identity_seed(&a_id.to_seed()).unwrap();
        let a_key =
            crate::crypto::kdf::hkdf_expand_32(a_id.to_seed().as_ref(), b"nyarl-data-key-v3")
                .unwrap();
        passphrase::set_cached_key_for_test(a_key);

        let a_rid = crate::app::helpers::default_room_id();
        let mut a_mls = MlsGroupState::create(a_rid.to_vec(), "Alice本地", 0, false).unwrap();
        let a_rk = crate::crypto::mls_group::derive_room_key(&a_rid).unwrap();
        let a_data = a_mls.serialize_encrypted(&a_rk).unwrap();
        AppStorage::ks_write(&a_storage.db, &a_storage.rooms_ks, |tx, ks| {
            tx.insert(
                ks,
                format!("room:state:{}", hex::encode(a_rid)).as_bytes(),
                &a_data,
            );
            Ok(())
        })
        .unwrap();
        writeln!(
            log,
            "Alice: init OK, peer_id={}",
            &hex::encode(a_id.verifying_key.as_bytes())[..16]
        )
        .unwrap();

        // Alice 发消息
        for i in 1..=5 {
            let text = format!("Alice msg {}", i);
            let _ct = a_mls.encrypt_message(text.as_bytes()).unwrap();
            let mut msg = Message::from_parts(MsgDir::Sent, "Alice", &text, "now".to_string());
            msg.room_id = Some(hex::encode(a_rid));
            history::append_message(&a_storage, &msg, &a_rid).unwrap();
            writeln!(log, "Alice: sent msg{} (ct={}b)", i, _ct.len()).unwrap();
        }

        // Alice 读历史
        let a_msgs = history::load_room_messages(&a_storage, &a_rid).unwrap();
        writeln!(log, "Alice: loaded {} messages", a_msgs.len()).unwrap();
        assert_eq!(a_msgs.len(), 5);
        for (i, m) in a_msgs.iter().enumerate() {
            assert_eq!(m.text, format!("Alice msg {}", i + 1));
        }
        writeln!(log, "Alice: all 5 messages verified").unwrap();

        // Bob（独立身份和数据目录）
        let b_dir = std::env::temp_dir().join(format!("nyarl_b_{}", rand::random::<u64>()));
        let b_path = b_dir.to_string_lossy().to_string();
        let b_storage = AppStorage::open(&b_path).unwrap();
        let b_id = Identity::generate();
        b_storage.save_identity_seed(&b_id.to_seed()).unwrap();
        let b_key =
            crate::crypto::kdf::hkdf_expand_32(b_id.to_seed().as_ref(), b"nyarl-data-key-v3")
                .unwrap();
        passphrase::set_cached_key_for_test(b_key);

        let b_rid = crate::app::helpers::default_room_id();
        let mut b_mls = MlsGroupState::create(b_rid.to_vec(), "Bob本地", 0, false).unwrap();
        let b_rk = crate::crypto::mls_group::derive_room_key(&b_rid).unwrap();
        let b_data = b_mls.serialize_encrypted(&b_rk).unwrap();
        AppStorage::ks_write(&b_storage.db, &b_storage.rooms_ks, |tx, ks| {
            tx.insert(
                ks,
                format!("room:state:{}", hex::encode(b_rid)).as_bytes(),
                &b_data,
            );
            Ok(())
        })
        .unwrap();
        writeln!(
            log,
            "Bob: init OK, peer_id={}",
            &hex::encode(b_id.verifying_key.as_bytes())[..16]
        )
        .unwrap();

        // Bob 发消息
        for i in 1..=3 {
            let text = format!("Bob msg {}", i);
            let _ct = b_mls.encrypt_message(text.as_bytes()).unwrap();
            let mut msg = Message::from_parts(MsgDir::Sent, "Bob", &text, "now".to_string());
            msg.room_id = Some(hex::encode(b_rid));
            history::append_message(&b_storage, &msg, &b_rid).unwrap();
            writeln!(log, "Bob: sent msg{} (ct={}b)", i, _ct.len()).unwrap();
        }

        // Bob 读历史
        let b_msgs = history::load_room_messages(&b_storage, &b_rid).unwrap();
        writeln!(log, "Bob: loaded {} messages", b_msgs.len()).unwrap();
        assert_eq!(b_msgs.len(), 3);
        for (i, m) in b_msgs.iter().enumerate() {
            assert_eq!(m.text, format!("Bob msg {}", i + 1));
        }
        writeln!(log, "Bob: all 3 messages verified").unwrap();

        // Alice 再次读（确认未被 Bob 污染）
        passphrase::set_cached_key_for_test(a_key);
        let a_msgs2 = history::load_room_messages(&a_storage, &a_rid).unwrap();
        assert_eq!(a_msgs2.len(), 5, "Alice should still have 5 messages");
        writeln!(log, "Alice re-read: still 5 messages (isolation OK)").unwrap();

        // 跨会话：关闭再打开
        drop(a_mls);
        drop(a_storage);
        let a_storage2 = AppStorage::open(&a_path).unwrap();
        passphrase::set_cached_key_for_test(a_key);
        let a_msgs3 = history::load_room_messages(&a_storage2, &a_rid).unwrap();
        assert_eq!(a_msgs3.len(), 5, "Alice: cross-session should still have 5");
        writeln!(log, "Alice: cross-session verified (5 messages)").unwrap();

        // 清理
        drop(a_storage2);
        drop(b_storage);
        let _ = std::fs::remove_dir_all(&a_dir);
        let _ = std::fs::remove_dir_all(&b_dir);

        writeln!(log, "=== ALL MULTI-CLIENT TESTS PASSED ===").unwrap();
    }

    /// 加密层握手流程测试：Alice 生成预密钥 → Bob 发起握手 → 创建 RatchetState → 加密
    #[test]
    fn test_crypto_handshake_flow() {
        let mut log = std::fs::File::create("nyarl-crypto-test.txt").unwrap();

        writeln!(log, "=== Crypto Handshake Flow Test ===").unwrap();

        // Alice 生成身份和预密钥
        let alice = Identity::generate();
        let alice_pk_hex = hex::encode(alice.verifying_key.as_bytes());
        writeln!(log, "Alice: peer_id={}", &alice_pk_hex[..16]).unwrap();

        let mut alice_pool = crate::crypto::prekey::PreKeyPool::new(1).unwrap();
        let (bundle, _prekey) = alice_pool.take_bundle(&alice).unwrap();
        writeln!(
            log,
            "Alice: prekey bundle created (id={})",
            bundle.prekey_id
        )
        .unwrap();

        // Bob 发起握手
        let bob = Identity::generate();
        let bob_pk_hex = hex::encode(bob.verifying_key.as_bytes());
        writeln!(log, "Bob: peer_id={}", &bob_pk_hex[..16]).unwrap();

        let result =
            crate::crypto::handshake::initiate_handshake(&bob, &alice.verifying_key, &bundle)
                .unwrap();
        writeln!(log, "Bob: handshake initiated, root_key OK").unwrap();

        // 创建 RatchetState 并直接加密
        let mut ratchet = crate::crypto::ratchet::RatchetState::new(
            result.root_key,
            result.chain_key,
            result.our_ratchet_sk,
            result.our_ratchet_pk,
            result.peer_ratchet_pk,
        )
        .unwrap();
        writeln!(log, "Bob: RatchetState created").unwrap();
        let output = ratchet.encrypt(b"hello alice").unwrap();
        writeln!(
            log,
            "Bob: encrypt 'hello alice' -> {} bytes",
            output.ciphertext.len()
        )
        .unwrap();

        writeln!(log, "=== CRYPTO HANDSHAKE TEST PASSED ===").unwrap();
    }

    /// 旧测试曾在 TLS 端口直接执行明文 ECDH，不能覆盖生产两阶段路径。
    /// 真正的有界回归位于 driver K7，使用 `relay_create_room` 和 pinned TLS。
    #[test]
    #[ignore = "superseded by driver K7 production pinned-TLS regression"]
    fn test_relay_integration() {}

    /// 中继 + 双客户端交互测试
    ///
    /// 启动房间子进程，两个客户端通过 TCP 连接：
    /// 1. Alice 连接并创建房间（CMD_ROOM_CREATE）
    /// 2. Alice 在第二个连接上生成邀请码（CMD_INVITE_GEN）
    /// 3. Bob 连接并加入房间（CMD_ROOM_JOIN + 邀请码）
    /// 4. Alice 发消息（CMD_ROOM_MSG），Bob 接收
    /// 5. 验证消息内容
    #[test]
    fn test_two_clients_relay_chat() {
        use std::io::Write;
        let mut log = std::fs::File::create("nyarl-two-clients.txt").unwrap();
        macro_rules! tlog { ($($arg:tt)*) => { { let _ = writeln!(log, $($arg)*); } }; }

        tlog!("=== Two Clients Relay Chat Test ===");

        let alice = make_user();
        let bob = make_user();
        tlog!("Alice peer_id: {}", hex::encode(alice.peer_id));
        tlog!("Bob peer_id:   {}", hex::encode(bob.peer_id));

        let room_id = [0xA1u8; 32];
        let create_token = [0x42u8; 16];

        // ── 0. 预填充创建码 ──
        let room_db_dir = format!("relay-room-{}", &hex::encode(room_id)[..8]);
        seed_create_token(&room_db_dir, &create_token);
        tlog!(
            "Create token: {} (db={})",
            hex::encode(create_token),
            room_db_dir
        );

        // ── 1. 启动房间子进程 ──
        let room_port: u16 = 39998;
        let room_id_hex = hex::encode(room_id);
        let _room_handle = spawn_room_process(room_port, &room_id_hex, alice.peer_id, alice.pk);
        std::thread::sleep(std::time::Duration::from_millis(800));
        tlog!("Room process started on port {}", room_port);

        // ── 2. 执行测试 ──
        let rt = tokio::runtime::Runtime::new().unwrap();
        let test_result: Result<(), String> = rt.block_on(async {
            // Alice 连接 1：创建房间并进入 serve_room_member（收消息用）
            tlog!("--- Alice conn1: create room ---");
            let (mut alice_rx, alice_rx_tk) = connect_ecdh(room_port).await?;
            {
                let frame = frame_create_room(
                    &alice.peer_id,
                    &room_id,
                    &alice.pk,
                    &create_token,
                    &alice.sk,
                );
                transport::send(&mut alice_rx, &alice_rx_tk, &frame)
                    .await
                    .map_err(|e| format!("Alice send create: {e}"))?;
            }
            let create_resp = transport::recv(&mut alice_rx, &alice_rx_tk)
                .await
                .map_err(|e| format!("Alice recv create resp: {e}"))?;
            tlog!(
                "Alice: create resp first byte={:02x} len={}",
                create_resp.first().copied().unwrap_or(0xff),
                create_resp.len()
            );
            assert_eq!(
                create_resp.first(),
                Some(&STATUS_OK),
                "Room create must succeed"
            );
            let _pq_room_key = &create_resp[3..35];
            tlog!(
                "Alice: room created, pq_room_key hash={}",
                hex::encode(blake2::Blake2s256::digest(_pq_room_key))[..8].to_string()
            );

            // Alice 连接 2：用于发命令
            tlog!("--- Alice conn2: command connection ---");
            let (mut alice_tx, alice_tx_tk) = connect_ecdh(room_port).await?;

            // ── 生成邀请码 ──
            tlog!("--- Alice: generate invite code ---");
            let invite_token = send_invite_gen(
                &mut alice_tx,
                &alice_tx_tk,
                &alice.peer_id,
                &room_id,
                &alice.sk,
            )
            .await?;
            tlog!("Alice: invite token={}", hex::encode(invite_token));

            // ── Bob 连接并加入房间 ──
            tlog!("--- Bob: join room ---");
            let (mut bob_rx, bob_rx_tk) = connect_ecdh(room_port).await?;
            {
                let frame =
                    frame_join_room(&bob.peer_id, &room_id, &bob.pk, &invite_token, &bob.sk);
                transport::send(&mut bob_rx, &bob_rx_tk, &frame)
                    .await
                    .map_err(|e| format!("Bob send join: {e}"))?;
            }
            let join_resp = transport::recv(&mut bob_rx, &bob_rx_tk)
                .await
                .map_err(|e| format!("Bob recv join resp: {e}"))?;
            tlog!(
                "Bob: join resp first byte={:02x} len={}",
                join_resp.first().copied().unwrap_or(0xff),
                join_resp.len()
            );
            assert_eq!(join_resp.first(), Some(&STATUS_OK), "Bob join must succeed");
            tlog!("Bob: joined room successfully");

            // 读取历史消息（如果有）
            if join_resp.len() >= 3 {
                let history_count =
                    u16::from_le_bytes(join_resp[1..3].try_into().unwrap_or([0, 0]));
                tlog!("Bob: history_count={}", history_count);
                for _ in 0..history_count {
                    let _ = transport::recv(&mut bob_rx, &bob_rx_tk).await;
                }
            }

            // Bob 也建一个发消息连接
            tlog!("--- Bob: command connection ---");
            let (_bob_tx, _bob_tx_tk) = connect_ecdh(room_port).await?;

            // ── Alice 发 3 条消息 ──
            tlog!("--- Alice sends 3 messages ---");
            for i in 1..=3 {
                let msg_text = format!("Hello from Alice #{}", i);

                let (mut msg_conn, msg_tk) = connect_ecdh(room_port).await?;
                let ack = send_msg(
                    &mut msg_conn,
                    &msg_tk,
                    &alice.peer_id,
                    &room_id,
                    &msg_text,
                    &alice.sk,
                )
                .await?;
                tlog!("Alice: msg {} ack={:02x}", i, ack);
                assert_eq!(ack, STATUS_OK, "Alice msg {i} ack must be OK");
            }
            tlog!("Alice: all 3 messages sent");

            // ── Bob 收 3 条消息 ──
            tlog!("--- Bob receives 3 messages ---");
            for i in 1..=3 {
                let text = recv_raw_msg(&mut bob_rx).await?;
                tlog!("Bob: received msg {}: {}", i, text);
                assert_eq!(
                    text,
                    format!("Hello from Alice #{}", i),
                    "Bob msg {i} content mismatch"
                );
            }
            tlog!("Bob: all 3 messages received and verified");

            tlog!("=== Single room multi-client test PASSED ===");

            Ok(())
        });

        match test_result {
            Ok(()) => tlog!("Two-client relay chat: ALL PASSED"),
            Err(e) => {
                tlog!("Two-client relay chat ERROR: {e}");
                panic!("Two-client relay chat failed: {e}");
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(300));
        tlog!("=== TWO CLIENTS RELAY CHAT TEST COMPLETE ===");
    }

    /// 多房间双客户端交互测试
    ///
    /// 一个房间子进程 + 两种 create_token，创建 2 个独立房间：
    /// 1. Alice 创建房间 A + B
    /// 2. Alice 生成两个邀请码
    /// 3. Bob 加入房间 A + B
    /// 4. Alice 在房间 A 发 2 条 → Bob 在 A 收 2 条
    /// 5. Bob 在房间 B 发 2 条 → Alice 在 B 收 2 条
    /// 6. 验证消息隔离
    #[test]
    fn test_multi_room_two_clients() {
        use std::io::Write;
        let mut log = std::fs::File::create("nyarl-multi-test.txt").unwrap();
        macro_rules! tlog { ($($arg:tt)*) => { { let _ = writeln!(log, $($arg)*); } }; }

        tlog!("=== Multi Room Two Clients Test ===");

        let alice = make_user();
        let bob = make_user();
        tlog!("Alice peer_id: {}", hex::encode(alice.peer_id));
        tlog!("Bob peer_id:   {}", hex::encode(bob.peer_id));

        let room_a = [0xB1u8; 32];
        let room_b = [0xB2u8; 32];
        let room_a_hex = hex::encode(room_a);
        let _room_b_hex = hex::encode(room_b);

        // 0. 预填充创建码
        let room_db_dir = format!("relay-room-{}", &room_a_hex[..8]);
        let token_a = [0x42u8; 16];
        let token_b = [0x43u8; 16];
        seed_create_token(&room_db_dir, &token_a);
        seed_create_token(&room_db_dir, &token_b);
        tlog!(
            "Token A: {}  Token B: {}",
            hex::encode(token_a),
            hex::encode(token_b)
        );

        // 1. 启动房间子进程
        let room_port: u16 = 39997;
        let _room_handle = spawn_room_process(room_port, &room_a_hex, alice.peer_id, alice.pk);
        std::thread::sleep(std::time::Duration::from_millis(800));
        tlog!("Room process started on port {}", room_port);

        // 2. 执行测试
        let rt = tokio::runtime::Runtime::new().unwrap();
        let test_result: Result<(), String> = rt.block_on(async {
            // Alice 创建房间 A
            tlog!("--- Alice: create room A ---");
            let (mut alice_a_rx, alice_a_rx_tk) = connect_ecdh(room_port).await?;
            {
                let frame =
                    frame_create_room(&alice.peer_id, &room_a, &alice.pk, &token_a, &alice.sk);
                transport::send(&mut alice_a_rx, &alice_a_rx_tk, &frame)
                    .await
                    .map_err(|e| format!("Alice A send create: {e}"))?;
            }
            let create_a_resp = transport::recv(&mut alice_a_rx, &alice_a_rx_tk)
                .await
                .map_err(|e| format!("Alice A recv create resp: {e}"))?;
            tlog!(
                "Alice A: create resp first={:02x} len={}",
                create_a_resp.first().copied().unwrap_or(0xff),
                create_a_resp.len()
            );
            assert_eq!(
                create_a_resp.first(),
                Some(&STATUS_OK),
                "Room A create must succeed"
            );

            // Alice 创建房间 B
            tlog!("--- Alice: create room B ---");
            let (mut alice_b_rx, alice_b_rx_tk) = connect_ecdh(room_port).await?;
            {
                let frame =
                    frame_create_room(&alice.peer_id, &room_b, &alice.pk, &token_b, &alice.sk);
                transport::send(&mut alice_b_rx, &alice_b_rx_tk, &frame)
                    .await
                    .map_err(|e| format!("Alice B send create: {e}"))?;
            }
            let create_b_resp = transport::recv(&mut alice_b_rx, &alice_b_rx_tk)
                .await
                .map_err(|e| format!("Alice B recv create resp: {e}"))?;
            tlog!(
                "Alice B: create resp first={:02x} len={}",
                create_b_resp.first().copied().unwrap_or(0xff),
                create_b_resp.len()
            );
            assert_eq!(
                create_b_resp.first(),
                Some(&STATUS_OK),
                "Room B create must succeed"
            );

            // Alice 生成房间 A 邀请码
            tlog!("--- Alice: invite for room A ---");
            let (mut alice_a_tx, alice_a_tx_tk) = connect_ecdh(room_port).await?;
            let invite_a = send_invite_gen(
                &mut alice_a_tx,
                &alice_a_tx_tk,
                &alice.peer_id,
                &room_a,
                &alice.sk,
            )
            .await?;
            tlog!("Alice: invite A={}", hex::encode(invite_a));

            // Alice 生成房间 B 邀请码
            tlog!("--- Alice: invite for room B ---");
            let (mut alice_b_tx, alice_b_tx_tk) = connect_ecdh(room_port).await?;
            let invite_b = send_invite_gen(
                &mut alice_b_tx,
                &alice_b_tx_tk,
                &alice.peer_id,
                &room_b,
                &alice.sk,
            )
            .await?;
            tlog!("Alice: invite B={}", hex::encode(invite_b));

            // Bob 加入房间 A
            tlog!("--- Bob: join room A ---");
            let (mut bob_a_rx, bob_a_rx_tk) = connect_ecdh(room_port).await?;
            {
                let frame = frame_join_room(&bob.peer_id, &room_a, &bob.pk, &invite_a, &bob.sk);
                transport::send(&mut bob_a_rx, &bob_a_rx_tk, &frame)
                    .await
                    .map_err(|e| format!("Bob A send join: {e}"))?;
            }
            let join_a_resp = transport::recv(&mut bob_a_rx, &bob_a_rx_tk)
                .await
                .map_err(|e| format!("Bob A recv join resp: {e}"))?;
            assert_eq!(
                join_a_resp.first(),
                Some(&STATUS_OK),
                "Bob join A must succeed"
            );
            if join_a_resp.len() >= 3 {
                let hc = u16::from_le_bytes(join_a_resp[1..3].try_into().unwrap_or([0, 0]));
                for _ in 0..hc {
                    let _ = transport::recv(&mut bob_a_rx, &bob_a_rx_tk).await;
                }
            }
            tlog!("Bob: joined room A");

            // Bob 加入房间 B
            tlog!("--- Bob: join room B ---");
            let (mut bob_b_rx, bob_b_rx_tk) = connect_ecdh(room_port).await?;
            {
                let frame = frame_join_room(&bob.peer_id, &room_b, &bob.pk, &invite_b, &bob.sk);
                transport::send(&mut bob_b_rx, &bob_b_rx_tk, &frame)
                    .await
                    .map_err(|e| format!("Bob B send join: {e}"))?;
            }
            let join_b_resp = transport::recv(&mut bob_b_rx, &bob_b_rx_tk)
                .await
                .map_err(|e| format!("Bob B recv join resp: {e}"))?;
            assert_eq!(
                join_b_resp.first(),
                Some(&STATUS_OK),
                "Bob join B must succeed"
            );
            if join_b_resp.len() >= 3 {
                let hc = u16::from_le_bytes(join_b_resp[1..3].try_into().unwrap_or([0, 0]));
                for _ in 0..hc {
                    let _ = transport::recv(&mut bob_b_rx, &bob_b_rx_tk).await;
                }
            }
            tlog!("Bob: joined room B");

            // Bob 命令连接
            let (_bob_a_tx, _bob_a_tx_tk) = connect_ecdh(room_port).await?;
            let (_bob_b_tx, _bob_b_tx_tk) = connect_ecdh(room_port).await?;

            // Alice 在房间 A 发 2 条
            tlog!("--- Alice sends 2 messages in room A ---");
            for i in 1..=2 {
                let text = format!("Alice in A #{}", i);
                let (mut conn, tk) = connect_ecdh(room_port).await?;
                let ack =
                    send_msg(&mut conn, &tk, &alice.peer_id, &room_a, &text, &alice.sk).await?;
                assert_eq!(ack, STATUS_OK, "Alice msg A{} ack", i);
                tlog!("Alice: A #{} sent OK", i);
            }

            // Bob 在房间 B 发 2 条
            tlog!("--- Bob sends 2 messages in room B ---");
            for i in 1..=2 {
                let text = format!("Bob in B #{}", i);
                let (mut conn, tk) = connect_ecdh(room_port).await?;
                let ack = send_msg(&mut conn, &tk, &bob.peer_id, &room_b, &text, &bob.sk).await?;
                assert_eq!(ack, STATUS_OK, "Bob msg B{} ack", i);
                tlog!("Bob: B #{} sent OK", i);
            }

            // Bob 在房间 A 收 2 条
            tlog!("--- Bob receives 2 messages in room A ---");
            for i in 1..=2 {
                let text = recv_raw_msg(&mut bob_a_rx).await?;
                tlog!("Bob A recv #{}: {}", i, text);
                assert_eq!(
                    text,
                    format!("Alice in A #{}", i),
                    "Bob A msg {} mismatch",
                    i
                );
            }

            // Alice 在房间 B 收 2 条
            tlog!("--- Alice receives 2 messages in room B ---");
            for i in 1..=2 {
                let text = recv_raw_msg(&mut alice_b_rx).await?;
                tlog!("Alice B recv #{}: {}", i, text);
                assert_eq!(
                    text,
                    format!("Bob in B #{}", i),
                    "Alice B msg {} mismatch",
                    i
                );
            }

            // 验证消息隔离
            tlog!("--- Verify isolation ---");
            let mut dummy = [0u8; 4];
            match tokio::time::timeout(
                std::time::Duration::from_millis(200),
                alice_a_rx.read_exact(&mut dummy),
            )
            .await
            {
                Err(_elapsed) => tlog!("Isolation OK: Alice A RX has no stray data"),
                Ok(Ok(_)) => {
                    return Err("FAIL: Alice A RX got unexpected data (cross-room leak)".into())
                }
                Ok(Err(e)) => return Err(format!("FAIL: Alice A RX error: {e}")),
            }
            match tokio::time::timeout(
                std::time::Duration::from_millis(200),
                bob_b_rx.read_exact(&mut dummy),
            )
            .await
            {
                Err(_elapsed) => tlog!("Isolation OK: Bob B RX has no stray data"),
                Ok(Ok(_)) => {
                    return Err("FAIL: Bob B RX got unexpected data (cross-room leak)".into())
                }
                Ok(Err(e)) => return Err(format!("FAIL: Bob B RX error: {e}")),
            }

            tlog!("=== Multi-room multi-client test PASSED ===");
            Ok(())
        });

        match test_result {
            Ok(()) => tlog!("Multi-room two-client: ALL PASSED"),
            Err(e) => {
                tlog!("Multi-room two-client ERROR: {e}");
                panic!("Multi-room two-client failed: {e}");
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(300));
        tlog!("=== MULTI ROOM TWO CLIENTS TEST COMPLETE ===");
    }

    /// CLI REPL 级测试：验证 send → history 命令链路
    #[test]
    fn test_cli_repl_send_and_history() {
        let _guard = passphrase::cached_key_test_lock();
        let mut log = std::fs::File::create("nyarl-repl-test.txt").unwrap();

        // 初始化隔离存储
        let dir = std::env::temp_dir().join(format!("nyarl_repl_{}", rand::random::<u64>()));
        let path = dir.to_string_lossy().to_string();
        let port = 19998u16;

        let storage = AppStorage::open(&path).unwrap();
        let id = Identity::generate();
        storage.save_identity_seed(&id.to_seed()).unwrap();
        let dk = crate::crypto::kdf::hkdf_expand_32(id.to_seed().as_ref(), b"nyarl-data-key-v3")
            .unwrap();
        passphrase::set_cached_key_for_test(dk);

        let rid = crate::app::helpers::default_room_id();
        let mls = MlsGroupState::create(rid.to_vec(), "test", 0, false).unwrap();
        let rk = crate::crypto::mls_group::derive_room_key(&rid).unwrap();
        let data = mls.serialize_encrypted(&rk).unwrap();
        AppStorage::ks_write(&storage.db, &storage.rooms_ks, |tx, ks| {
            tx.insert(
                ks,
                format!("room:state:{}", hex::encode(rid)).as_bytes(),
                &data,
            );
            Ok(())
        })
        .unwrap();

        // 模拟 CLI 状态（跳过 REPL 交互，直接调命令函数）
        let mut state = CliState {
            port,
            storage: Arc::new(storage),
            identity: id,
            identity_pk_hex: "deadbeef12345678".to_string(), // 占位，不影响
            rooms: vec![(rid, "test".to_string(), mls)],
            selected_room: Some(0),
        };

        // 发消息
        cmd_send(&mut state, "hello from repl test");
        writeln!(log, "send: OK").unwrap();

        // 读历史
        let msgs = history::load_room_messages(&state.storage, &rid).unwrap();
        writeln!(log, "history: {} messages", msgs.len()).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].text, "hello from repl test");
        writeln!(log, "CLI REPL test: PASS").unwrap();

        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

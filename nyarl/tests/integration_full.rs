//! Nyarl 集成测试 — 启动复数服务端和客户端，模拟真实交互

use std::io::Write;

#[test]
fn integration_full() {
    let mut log = std::fs::File::create("../nyarl-full-integration.txt").unwrap();
    
    writeln!(log, "=== Nyarl Full Integration Test ===").unwrap();
    
    // ── 端口规划 ──
    let relay_port: u16 = 40100;
    let room_port_1: u16 = 40101;
    let room_port_2: u16 = 40102;
    let alice_port: u16 = 40103;
    let bob_port: u16 = 40104;
    let charlie_port: u16 = 40105;
    
    // Phase 1: 启动中继
    writeln!(log, "--- Phase 1: Start relay ---").unwrap();
    let _relay = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async { let _ = nyarl::network::relay::run_manager(relay_port).await; });
    });
    std::thread::sleep(std::time::Duration::from_millis(1000));
    writeln!(log, "Relay manager: port {}", relay_port).unwrap();
    
    // Phase 2: 启动 2 个房间子进程
    writeln!(log, "--- Phase 2: Start room processes ---").unwrap();
    let room1_id = hex::encode([0x11u8; 32]);
    let room2_id = hex::encode([0x22u8; 32]);
    
    // 预填充创建码
    {
        let db_dir_1 = format!("relay-room-{}", &room1_id[..8]);
        let db_dir_2 = format!("relay-room-{}", &room2_id[..8]);
        let _ = std::fs::create_dir_all(&db_dir_1);
        let _ = std::fs::create_dir_all(&db_dir_2);
        let db1 = nyarl::network::relay::crypto::RelayDb::open(&db_dir_1).unwrap();
        let db2 = nyarl::network::relay::crypto::RelayDb::open(&db_dir_2).unwrap();
        db1.insert(format!("relay:create_token:{}", hex::encode([0x42u8; 16])).as_bytes(), &[0u8]).unwrap();
        db2.insert(format!("relay:create_token:{}", hex::encode([0x42u8; 16])).as_bytes(), &[0u8]).unwrap();
    }
    
    let room1_id_clone = room1_id.clone();
    let room2_id_clone = room2_id.clone();
    let _room1 = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async { nyarl::network::relay::room::run_room_process(room_port_1, &room1_id_clone, "").await; });
    });
    let _room2 = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async { nyarl::network::relay::room::run_room_process(room_port_2, &room2_id_clone, "").await; });
    });
    std::thread::sleep(std::time::Duration::from_millis(1500));
    writeln!(log, "Room processes: port {} & {}", room_port_1, room_port_2).unwrap();
    
    // Phase 3: 创建 Alice、Bob、Charlie 三个客户端
    writeln!(log, "--- Phase 3: Create client identities ---").unwrap();
    
    let alice = nyarl::crypto::identity::Identity::generate();
    let bob = nyarl::crypto::identity::Identity::generate();
    let charlie = nyarl::crypto::identity::Identity::generate();
    
    writeln!(log, "Alice:   {}", &hex::encode(alice.verifying_key.as_bytes())[..16]).unwrap();
    writeln!(log, "Bob:     {}", &hex::encode(bob.verifying_key.as_bytes())[..16]).unwrap();
    writeln!(log, "Charlie: {}", &hex::encode(charlie.verifying_key.as_bytes())[..16]).unwrap();
    
    // Phase 4: 三人通过中继交互
    writeln!(log, "--- Phase 4: Relay interaction ---").unwrap();
    
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        use tokio::net::TcpStream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use nyarl::network::transport;
        use nyarl::network::relay::protocol::*;
        use ed25519_dalek::{Signer as _, SigningKey};
        use blake2::Digest;

        // ECDH 辅助
        async fn ecdh(s: &mut TcpStream) -> Result<[u8; 32], String> {
            let sk = nyarl::crypto::random_x25519_scalar();
            let pk = nyarl::crypto::x25519_pk_from_sk(&sk);
            let mut peer = [0u8; 32];
            s.read_exact(&mut peer).await.map_err(|e| e.to_string())?;
            s.write_all(&pk).await.map_err(|e| e.to_string())?;
            Ok(nyarl::crypto::kdf::derive_transport_key(&x25519_dalek::x25519(*sk, peer)))
        }

        fn peer_id(pk: &[u8; 32]) -> [u8; 32] {
            let h = blake2::Blake2b512::digest(pk);
            let mut p = [0u8; 32];
            p.copy_from_slice(&h[..32]);
            p
        }

        // ── 场景1：Alice 在房间1发消息，Bob 加入并接收 ──
        writeln!(log, "Scenario 1: Alice creates room1, Bob joins").unwrap();
        
        let alice_pk = *alice.verifying_key.as_bytes();
        let bob_pk = *bob.verifying_key.as_bytes();
        let alice_pid = peer_id(&alice_pk);
        let bob_pid = peer_id(&bob_pk);
        
        let mut s = TcpStream::connect(("127.0.0.1", room_port_1)).await.unwrap();
        let tk = ecdh(&mut s).await.unwrap();
        
        // Alice 创建房间
        let mut frame = vec![CMD_ROOM_CREATE];
        frame.extend_from_slice(&alice_pid);
        frame.extend_from_slice(&[0x11u8; 32]);
        frame.extend_from_slice(&alice_pk);
        frame.extend_from_slice(&[0x42u8; 16]);
        transport::send(&mut s, &tk, &frame).await.unwrap();
        let resp = transport::recv(&mut s, &tk).await.unwrap();
        assert_eq!(resp[0], STATUS_OK);
        writeln!(log, "  Alice: room1 created").unwrap();
        
        // Alice 生成邀请码
        let mut s2 = TcpStream::connect(("127.0.0.1", room_port_1)).await.unwrap();
        let tk2 = ecdh(&mut s2).await.unwrap();
        transport::send(&mut s2, &tk2, &[CMD_INVITE_GEN]).await.unwrap();
        let mut inv_payload = Vec::new();
        inv_payload.extend_from_slice(&alice_pid);
        inv_payload.extend_from_slice(&[0x11u8; 32]);
        transport::send(&mut s2, &tk2, &inv_payload).await.unwrap();
        let inv_resp = transport::recv(&mut s2, &tk2).await.unwrap();
        let invite = &inv_resp[1..17];
        writeln!(log, "  Alice: invite generated").unwrap();
        
        // Bob 加入
        let mut sb = TcpStream::connect(("127.0.0.1", room_port_1)).await.unwrap();
        let tkb = ecdh(&mut sb).await.unwrap();
        let mut jf = vec![CMD_ROOM_JOIN];
        jf.extend_from_slice(&bob_pid);
        jf.extend_from_slice(&[0x11u8; 32]);
        jf.extend_from_slice(&bob_pk);
        jf.extend_from_slice(invite);
        transport::send(&mut sb, &tkb, &jf).await.unwrap();
        let jr = transport::recv(&mut sb, &tkb).await.unwrap();
        assert_eq!(jr[0], STATUS_OK);
        writeln!(log, "  Bob: joined room1").unwrap();
        
        // Alice 发消息
        let alice_sk = SigningKey::from_bytes(&alice.to_seed());
        for i in 1..=2 {
            let text = format!("Alice msg {}", i);
            let mut sig_data = Vec::new();
            sig_data.extend_from_slice(&alice_pid);
            sig_data.extend_from_slice(&[0x11u8; 32]);
            sig_data.extend_from_slice(text.as_bytes());
            let sig = alice_sk.sign(&sig_data);

            let mut mc = TcpStream::connect(("127.0.0.1", room_port_1)).await.unwrap();
            let mtk = ecdh(&mut mc).await.unwrap();
            transport::send(&mut mc, &mtk, &[CMD_ROOM_MSG]).await.unwrap();
            let mut mp = Vec::new();
            mp.extend_from_slice(&alice_pid);
            mp.extend_from_slice(&[0x11u8; 32]);
            mp.extend_from_slice(&sig.to_bytes());
            mp.extend_from_slice(&(text.len() as u32).to_le_bytes());
            mp.extend_from_slice(text.as_bytes());
            transport::send(&mut mc, &mtk, &mp).await.unwrap();
            let ack = transport::recv(&mut mc, &mtk).await.unwrap();
            assert_eq!(ack[0], STATUS_OK);
            writeln!(log, "  Alice: sent msg{}", i).unwrap();
        }
        
        // Bob 接收
        for i in 1..=2 {
            let mut lb = [0u8; 4];
            sb.read_exact(&mut lb).await.unwrap();
            let len = u32::from_le_bytes(lb) as usize;
            let mut data = vec![0u8; len];
            sb.read_exact(&mut data).await.unwrap();
            let text = String::from_utf8_lossy(&data);
            writeln!(log, "  Bob: received '{}'", text).unwrap();
            assert_eq!(text, format!("Alice msg {}", i));
        }
        writeln!(log, "Scenario 1: PASS").unwrap();

        // ── 场景2：三人同房间广播 ──
        writeln!(log, "Scenario 2: Three users in same room broadcast").unwrap();
        
        let charlie_pk = *charlie.verifying_key.as_bytes();
        let charlie_pid = peer_id(&charlie_pk);
        
        let mut sc = TcpStream::connect(("127.0.0.1", room_port_2)).await.unwrap();
        let tkc = ecdh(&mut sc).await.unwrap();
        
        // Alice 创建
        let mut cf = vec![CMD_ROOM_CREATE];
        cf.extend_from_slice(&alice_pid);
        cf.extend_from_slice(&[0x22u8; 32]);
        cf.extend_from_slice(&alice_pk);
        cf.extend_from_slice(&[0x42u8; 16]);
        transport::send(&mut sc, &tkc, &cf).await.unwrap();
        assert_eq!(transport::recv(&mut sc, &tkc).await.unwrap()[0], STATUS_OK);
        writeln!(log, "  Alice: room2 created").unwrap();
        
        // Alice 生成两个邀请码
        let (mut si1, tki1) = {
            let mut s = TcpStream::connect(("127.0.0.1", room_port_2)).await.unwrap();
            let tk = ecdh(&mut s).await.unwrap();
            (s, tk)
        };
        transport::send(&mut si1, &tki1, &[CMD_INVITE_GEN]).await.unwrap();
        let mut ip1 = Vec::new();
        ip1.extend_from_slice(&alice_pid);
        ip1.extend_from_slice(&[0x22u8; 32]);
        transport::send(&mut si1, &tki1, &ip1).await.unwrap();
        let inv1 = transport::recv(&mut si1, &tki1).await.unwrap();
        
        let (mut si2, tki2) = {
            let mut s = TcpStream::connect(("127.0.0.1", room_port_2)).await.unwrap();
            let tk = ecdh(&mut s).await.unwrap();
            (s, tk)
        };
        transport::send(&mut si2, &tki2, &[CMD_INVITE_GEN]).await.unwrap();
        let mut ip2 = Vec::new();
        ip2.extend_from_slice(&alice_pid);
        ip2.extend_from_slice(&[0x22u8; 32]);
        transport::send(&mut si2, &tki2, &ip2).await.unwrap();
        let inv2 = transport::recv(&mut si2, &tki2).await.unwrap();
        writeln!(log, "  Alice: 2 invites generated").unwrap();
        
        // Bob 加入
        let mut sb2 = TcpStream::connect(("127.0.0.1", room_port_2)).await.unwrap();
        let tkb2 = ecdh(&mut sb2).await.unwrap();
        let mut jb = vec![CMD_ROOM_JOIN];
        jb.extend_from_slice(&bob_pid);
        jb.extend_from_slice(&[0x22u8; 32]);
        jb.extend_from_slice(&bob_pk);
        jb.extend_from_slice(&inv1[1..17]);
        transport::send(&mut sb2, &tkb2, &jb).await.unwrap();
        assert_eq!(transport::recv(&mut sb2, &tkb2).await.unwrap()[0], STATUS_OK);
        
        // Charlie 加入
        let mut sch = TcpStream::connect(("127.0.0.1", room_port_2)).await.unwrap();
        let tkch = ecdh(&mut sch).await.unwrap();
        let mut jc = vec![CMD_ROOM_JOIN];
        jc.extend_from_slice(&charlie_pid);
        jc.extend_from_slice(&[0x22u8; 32]);
        jc.extend_from_slice(&charlie_pk);
        jc.extend_from_slice(&inv2[1..17]);
        transport::send(&mut sch, &tkch, &jc).await.unwrap();
        assert_eq!(transport::recv(&mut sch, &tkch).await.unwrap()[0], STATUS_OK);
        writeln!(log, "  Bob + Charlie: joined room2").unwrap();
        
        // Alice 发消息，Bob 和 Charlie 都要收到
        for i in 1..=2 {
            let text = format!("Broadcast {}", i);
            let mut sd = Vec::new();
            sd.extend_from_slice(&alice_pid);
            sd.extend_from_slice(&[0x22u8; 32]);
            sd.extend_from_slice(text.as_bytes());
            let sig = alice_sk.sign(&sd);

            let mut mc = TcpStream::connect(("127.0.0.1", room_port_2)).await.unwrap();
            let mtk = ecdh(&mut mc).await.unwrap();
            transport::send(&mut mc, &mtk, &[CMD_ROOM_MSG]).await.unwrap();
            let mut mp = Vec::new();
            mp.extend_from_slice(&alice_pid);
            mp.extend_from_slice(&[0x22u8; 32]);
            mp.extend_from_slice(&sig.to_bytes());
            mp.extend_from_slice(&(text.len() as u32).to_le_bytes());
            mp.extend_from_slice(text.as_bytes());
            transport::send(&mut mc, &mtk, &mp).await.unwrap();
            transport::recv(&mut mc, &mtk).await.unwrap();
        }

        // Bob 和 Charlie 各自接收
        for i in 1..=2 {
            let mut lb = [0u8; 4];
            sb2.read_exact(&mut lb).await.unwrap();
            let mut data = vec![0u8; lb_to_len(&lb)];
            sb2.read_exact(&mut data).await.unwrap();
            writeln!(log, "  Bob: '{}'", String::from_utf8_lossy(&data)).unwrap();
        }
        for i in 1..=2 {
            let mut lb = [0u8; 4];
            sch.read_exact(&mut lb).await.unwrap();
            let mut data = vec![0u8; lb_to_len(&lb)];
            sch.read_exact(&mut data).await.unwrap();
            writeln!(log, "  Charlie: '{}'", String::from_utf8_lossy(&data)).unwrap();
        }
        writeln!(log, "Scenario 2: PASS").unwrap();
    });
    
    writeln!(log, "=== ALL SCENARIOS PASSED ===").unwrap();
}

fn lb_to_len(lb: &[u8; 4]) -> usize {
    u32::from_le_bytes(*lb) as usize
}

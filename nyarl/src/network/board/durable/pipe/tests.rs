use super::*;

const CH: u32 = CHUNK_256K;

fn raw(kind: u8, transfer: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&transfer.to_be_bytes());
    out.extend_from_slice(payload);
    out
}
fn parsed(kind: u8, transfer: u32, payload: &[u8]) -> Frame {
    parse_frame(&raw(kind, transfer, payload), CH).unwrap()
}
/// 用指定片号的密钥把任意片明文封成 DATA 载荷，供篡改用例复用。
fn seal_plain(key: &[u8; 32], chunk: u32, index: u32, offset: u64, plain: &[u8]) -> Vec<u8> {
    let cipher = sealed_box::seal(&chunk_key(key, index, chunk).unwrap(), plain);
    let mut payload = index.to_be_bytes().to_vec();
    payload.extend_from_slice(&offset.to_be_bytes());
    payload.extend_from_slice(&(cipher.len() as u32).to_be_bytes());
    payload.extend_from_slice(&cipher);
    payload
}
fn sample_card() -> Card {
    let cid = cid_hex("a.bin", 100, CHUNK_64K, 1, &[[7u8; 32]]);
    Card {
        v: 1,
        k: "card".into(),
        cid: cid.clone(),
        root: cid,
        name: "a.bin".into(),
        size: 100,
        chunk: CHUNK_64K,
        chunks: 1,
        key: id_hex(&[9u8; 32]),
        seed: id_hex(&[8u8; 32]),
        seeds: vec![id_hex(&[6u8; 32])],
        mode: MODE_PIPE,
        created: 1_700_000_000,
        expires: 1_700_086_400,
    }
}
/// 两段清单：chunks = 每段哈希数 + 5；1 MiB 一档要配 > 1 GiB 的 size 才自洽。
fn two_part_manifest() -> (Manifest, Vec<[u8; 32]>) {
    let chunks = HASHES_PER_PART as u32 + 5;
    let size = u64::from(chunks) * u64::from(CHUNK_1M);
    let hashes: Vec<[u8; 32]> = (0..chunks).map(|i| fingerprint(&i.to_be_bytes())).collect();
    let cid = id32(&cid_hex("大片.bin", size, CHUNK_1M, chunks, &hashes)).unwrap();
    (
        Manifest {
            cid,
            size,
            chunk: CHUNK_1M,
            chunks,
            hashes: hashes.clone(),
        },
        hashes,
    )
}
/// 按给定顺序收段，返回 builder 让调用方自己 finish。
fn gather(manifest: &Manifest, key: &[u8; 32], order: &[u32]) -> ManifestBuilder {
    let mut builder =
        ManifestBuilder::new(manifest.cid, manifest.size, manifest.chunk, manifest.chunks).unwrap();
    for part in order {
        let payload = manifest.part_payload(key, *part).unwrap();
        let frame = parse_frame(&raw(MANIFEST, 1, &payload), CH).unwrap();
        builder
            .accept(open_manifest_part(key, manifest.chunk, &frame).unwrap())
            .unwrap();
    }
    builder
}

#[test]
fn frame_roundtrip_all_kinds() {
    let hello = Hello {
        room: [1; 32],
        who: [2; 32],
        role: ROLE_SEED,
        cid: [3; 32],
        peer: [4; 32],
        sig: [5; 64],
    };
    let frame = parse_frame(&hello.encode().unwrap(), CH).unwrap();
    assert_eq!((frame.transfer, Hello::decode(&frame).unwrap()), (0, hello));
    let key = [0x21u8; 32];
    let (manifest, _) = two_part_manifest();
    let data = seal_chunk(&key, CH, 3, chunk_offset(3, CH), &[0x5au8; 400]).unwrap();
    for sample in [
        hello_ok(7).unwrap(),
        reject(7, 2).unwrap(),
        paired(7, ROLE_PULLER).unwrap(),
        proof_req(7, &[9u8; 32]).unwrap(),
        proof(7, &[8u8; 64]).unwrap(),
        Frame::new(MANIFEST, 7, manifest.part_payload(&key, 0).unwrap())
            .encode(CH)
            .unwrap(),
        Frame::new(DATA, 7, data).encode(CH).unwrap(),
        ack(7, 33).unwrap(),
        done(7, true, 0).unwrap(),
        abort(7, 4, "种子离线").unwrap(),
        ping(7).unwrap(),
        pong(7).unwrap(),
    ] {
        let frame = parse_frame(&sample, CH).unwrap();
        assert_eq!((frame.transfer, frame.encode(CH).unwrap()), (7, sample));
    }
    assert_eq!(
        hello_ok_parse(&parsed(HELLO_OK, 7, &7u32.to_be_bytes())).unwrap(),
        7
    );
    assert_eq!(reject_parse(&parsed(REJECT, 7, &[2])).unwrap(), 2);
    assert_eq!(
        ack_parse(&parsed(ACK, 7, &33u32.to_be_bytes())).unwrap(),
        33
    );
    assert_eq!(done_parse(&parsed(DONE, 7, &[1, 0])).unwrap(), (true, 0));
    // 类型互不串用
    assert!(ack_parse(&parsed(PING, 7, &[])).is_err());
    assert!(Hello::decode(&parsed(ACK, 7, &1u32.to_be_bytes())).is_err());
    assert!(abort_parse(&parsed(ABORT, 7, &[4])).is_err());
}

#[test]
fn unknown_kind_short_and_oversize_rejected() {
    for bad in [
        &[][..],
        &[ACK, 0, 0][..],
        &[0x42, 0, 0, 0, 0][..],
        &[0x00; 5][..],
        &[0x0e, 0, 0, 0, 0][..],
    ] {
        assert!(parse_frame(bad, CH).is_err());
    }
    for frame in [
        Frame::new(HELLO, 0, vec![0; 8 * 1024]),
        Frame::new(MANIFEST, 1, vec![0; MAX_MANIFEST]),
        Frame::new(ACK, 1, vec![0; 5]),
        Frame::new(PROOF, 1, vec![0; 65]),
        Frame::new(0x42, 1, vec![]),
    ] {
        assert!(frame.encode(CH).is_err());
    }
    // 已知 kind，载荷短了也不放行
    assert!(hello_ok_parse(&parsed(HELLO_OK, 1, &[])).is_err());
    assert!(abort(1, 0, &"长".repeat(600)).is_err());
    assert_eq!(abort(1, 0, &"a".repeat(504)).unwrap().len(), MAX_ABORT);
    assert!(abort(1, 0, &"a".repeat(505)).is_err());
    // DATA 的尺是 chunk + 120
    let roomy = DATA_FIXED + CH as usize;
    assert!(Frame::new(DATA, 1, vec![0; roomy + 1 - HEADER])
        .encode(CH)
        .is_err());
    let exact = Frame::new(DATA, 1, vec![0; roomy - HEADER])
        .encode(CH)
        .unwrap();
    assert_eq!(exact.len(), roomy);
    assert!(parse_frame(&exact, CH).is_ok());
    assert!(parse_frame(&exact, CHUNK_64K).is_err());
    // 解析侧同样拒（绕过编码直接造超长帧）
    for too_long in [
        raw(MANIFEST, 1, &vec![0; MAX_MANIFEST]),
        raw(HELLO, 0, &vec![0; 8 * 1024]),
    ] {
        assert!(parse_frame(&too_long, CH).is_err());
    }
    assert!(parse_frame(&raw(ABORT, 1, &vec![0; MAX_ABORT]), CH).is_err());
}

#[test]
fn truncated_prefixes_never_panic() {
    let key = [0x2bu8; 32];
    // 700 字节属 64 KiB 档，清单得按同一档封
    let small = Manifest {
        cid: [0u8; 32],
        size: 700,
        chunk: CHUNK_64K,
        chunks: 1,
        hashes: vec![[1u8; 32]],
    };
    let data = raw(
        DATA,
        1,
        &seal_chunk(&key, CH, 3, chunk_offset(3, CH), &[0x5a; 700]).unwrap(),
    );
    let manifest = raw(MANIFEST, 1, &small.part_payload(&key, 0).unwrap());
    for full in [data, manifest] {
        for cut in 0..=full.len() {
            let Ok(frame) = parse_frame(full.get(..cut).unwrap(), CH) else {
                continue;
            };
            // 每个前缀只要能解析成帧就走一遍全部解码路径；任何 panic 都算失败。
            let _ = open_chunk(&key, CH, 3, &frame);
            let _ = open_manifest_part(&key, CHUNK_64K, &frame);
            let _ = Hello::decode(&frame);
            let _ = (
                hello_ok_parse(&frame),
                reject_parse(&frame),
                paired_parse(&frame),
            );
            let _ = (
                proof_req_parse(&frame),
                proof_parse(&frame),
                ack_parse(&frame),
            );
            let _ = (done_parse(&frame), abort_parse(&frame), frame.encode(CH));
        }
    }
}

#[test]
fn chunk_key_deterministic_and_position_sensitive() {
    let key = [7u8; 32];
    assert_eq!(
        chunk_key(&key, 5, CH).unwrap(),
        chunk_key(&key, 5, CH).unwrap()
    );
    assert_ne!(
        chunk_key(&key, 5, CH).unwrap(),
        chunk_key(&key, 6, CH).unwrap()
    );
    assert_ne!(
        chunk_key(&key, 5, CH).unwrap(),
        chunk_key(&key, 5, CHUNK_64K).unwrap()
    );
    assert_ne!(
        chunk_key(&key, 5, CH).unwrap(),
        chunk_key(&[8u8; 32], 5, CH).unwrap()
    );
    // 清单段密钥与任何真片号派生出的密钥都不同
    assert_ne!(
        chunk_key(&key, MANIFEST_BASE, CH).unwrap(),
        chunk_key(&key, 0, CH).unwrap()
    );
    assert_ne!(
        chunk_key(&key, MANIFEST_BASE, CH).unwrap(),
        chunk_key(&key, MANIFEST_BASE + 1, CH).unwrap()
    );
}

#[test]
fn root_sensitive_to_name_size_and_hashes() {
    let hashes = [[1u8; 32], [2u8; 32]];
    let base = manifest_root("a.bin", 100, CHUNK_64K, 2, &hashes);
    assert_eq!(base, manifest_root("a.bin", 100, CHUNK_64K, 2, &hashes));
    assert_eq!(
        cid_hex("a.bin", 100, CHUNK_64K, 2, &hashes),
        hex::encode(base)
    );
    for variant in [
        manifest_root("b.bin", 100, CHUNK_64K, 2, &hashes),
        manifest_root("a.bin", 101, CHUNK_64K, 2, &hashes),
        manifest_root("a.bin", 100, CHUNK_256K, 2, &hashes),
        manifest_root("a.bin", 100, CHUNK_64K, 3, &hashes),
        // 片哈希换序、换内容、少一片都变
        manifest_root("a.bin", 100, CHUNK_64K, 2, &[[2u8; 32], [1u8; 32]]),
        manifest_root("a.bin", 100, CHUNK_64K, 2, &[[1u8; 32], [3u8; 32]]),
        manifest_root("a.bin", 100, CHUNK_64K, 2, &hashes[..1]),
    ] {
        assert_ne!(base, variant);
    }
}

#[test]
fn data_tampering_rejected() {
    const C: u32 = CHUNK_64K;
    let key = [0x11u8; 32];
    let body = vec![0x5au8; 300];
    let (index, offset) = (2u32, chunk_offset(2, CHUNK_64K));
    // 正常往返
    let payload = seal_chunk(&key, C, index, offset, &body).unwrap();
    let got = open_chunk(&key, C, index, &parsed(DATA, 9, &payload)).unwrap();
    assert_eq!(
        (got.body.clone(), got.offset, got.sha),
        (body.clone(), offset, fingerprint(&body))
    );
    // ① 密文里翻一个比特：MAC 过不去
    let mut tampered = payload.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(open_chunk(&key, C, index, &parsed(DATA, 9, &tampered)).is_err());
    // ② 用正确密钥重封，但 offset 挪一格：偏移断言拒绝
    let moved = seal_plain(
        &key,
        C,
        index,
        offset + 1,
        &chunk_plain(index, offset + 1, &body).unwrap(),
    );
    assert!(open_chunk(&key, C, index, &parsed(DATA, 9, &moved)).is_err());
    // ③ 片字节被换、sha 字段没跟着换：片哈希自校验拒绝
    let mut stale = chunk_plain(index, offset, &body).unwrap();
    *stale.last_mut().unwrap() ^= 1;
    assert!(open_chunk(
        &key,
        C,
        index,
        &parsed(DATA, 9, &seal_plain(&key, C, index, offset, &stale))
    )
    .is_err());
    // ④ 明文里的 index 被改：解密成功、片号断言失败；⑤ 跨片重放：密钥不符解密失败
    let wrong = seal_plain(
        &key,
        C,
        index,
        offset,
        &chunk_plain(index + 1, offset, &body).unwrap(),
    );
    assert!(open_chunk(&key, C, index, &parsed(DATA, 9, &wrong)).is_err());
    assert!(open_chunk(&key, C, index + 1, &parsed(DATA, 9, &payload)).is_err());
    // ⑥ len 字段与实际密文长度不符
    let mut lying = payload;
    lying[12..16].copy_from_slice(&9999u32.to_be_bytes());
    assert!(open_chunk(&key, C, index, &parsed(DATA, 9, &lying)).is_err());
}

#[test]
fn manifest_parts_join_to_cid() {
    let key = [0x33u8; 32];
    let (manifest, hashes) = two_part_manifest();
    assert_eq!(manifest.parts(), 2);
    for part in 0..2 {
        let encoded = Frame::new(MANIFEST, 1, manifest.part_payload(&key, part).unwrap())
            .encode(CH)
            .unwrap();
        assert!(encoded.len() <= MAX_MANIFEST);
        assert!(parse_frame(&encoded, CH).is_ok());
    }
    // 乱序到达也能拼齐，根哈希与 cid 一致
    let joined = gather(&manifest, &key, &[1, 0]).finish("大片.bin").unwrap();
    assert_eq!(joined.hashes, hashes);
    assert_eq!(
        manifest_root(
            "大片.bin",
            joined.size,
            joined.chunk,
            joined.chunks,
            &joined.hashes
        ),
        manifest.cid
    ); // 名字换了根哈希对不上 cid；缺一段也拒
    assert!(gather(&manifest, &key, &[1, 0]).finish("别的.bin").is_err());
    assert!(gather(&manifest, &key, &[0]).finish("大片.bin").is_err());
    // 段内改一个哈希：finish 拒绝
    let mut tampered = hashes.clone();
    tampered[0] = [0xffu8; 32];
    let forged = Manifest {
        hashes: tampered,
        ..manifest.clone()
    };
    assert!(gather(&forged, &key, &[1, 0]).finish("大片.bin").is_err());
    // 段数不符、段号越界、片大小不符、清单自检
    let frame = parse_frame(
        &raw(MANIFEST, 1, &manifest.part_payload(&key, 0).unwrap()),
        CH,
    )
    .unwrap();
    let mut part = open_manifest_part(&key, CHUNK_1M, &frame).unwrap();
    part.parts = 9;
    let mut builder =
        ManifestBuilder::new(manifest.cid, manifest.size, CHUNK_1M, manifest.chunks).unwrap();
    assert!(builder.accept(part).is_err());
    assert!(manifest.part_payload(&key, 2).is_err());
    assert!(open_manifest_part(&key, CHUNK_64K, &frame).is_err());
    assert!(Manifest {
        hashes: hashes[..3].to_vec(),
        ..manifest.clone()
    }
    .check()
    .is_err());
}

#[test]
fn card_size_limit_enforced() {
    let card = sample_card();
    let text = card.json().unwrap();
    assert!(text.len() <= MAX_CONTROL);
    assert_eq!(Card::parse(text.as_bytes()).unwrap(), card);
    // 名字灌到 6000 字节：先量尺寸，所以报的是 3072 上限
    let mut big = sample_card();
    big.name = "长".repeat(2000);
    let err = big.json().unwrap_err().to_string();
    assert!(err.contains("3072"), "{err}");
    // 解码侧同样先量长度
    let err = Card::parse(&vec![b'{'; MAX_CONTROL + 1])
        .unwrap_err()
        .to_string();
    assert!(err.contains("3072"), "{err}");
}

#[test]
fn card_fields_validated() {
    assert!(sample_card().check().is_ok());
    let breakers: [fn(&mut Card); 8] = [
        |c| c.root = id_hex(&[0u8; 32]),
        |c| c.name = "../etc/passwd".into(),
        |c| c.seeds = vec![id_hex(&[1u8; 32]); MAX_SEEDS + 1],
        |c| c.chunk = CHUNK_1M,
        |c| c.chunks = 2,
        |c| c.key = "zz".into(),
        |c| c.mode = 2,
        |c| c.v = 2,
    ];
    for breaker in breakers {
        let mut card = sample_card();
        breaker(&mut card);
        assert!(card.json().is_err(), "{card:?}");
    }
    // 反序列化路径同样校验：chunks 与分档不符、文件名带 .. 都能被 parse 直接识破
    let text = sample_card().json().unwrap();
    assert!(Card::parse(text.replace("\"chunks\":1", "\"chunks\":2").as_bytes()).is_err());
    assert!(Card::parse(text.replace("\"a.bin\"", "\"..\\a.bin\"").as_bytes()).is_err());
    assert!(Card::parse(text.replace(&id_hex(&[6u8; 32]), "\"not-hex\"").as_bytes()).is_err());
}

#[test]
fn chunk_grading_boundaries() {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    assert_eq!(chunk_for(0), CHUNK_64K);
    assert_eq!(chunk_for(64 * MIB), CHUNK_64K);
    assert_eq!(chunk_for(64 * MIB + 1), CHUNK_256K);
    assert_eq!(chunk_for(GIB), CHUNK_256K);
    assert_eq!(chunk_for(GIB + 1), CHUNK_1M);
    assert_eq!(chunk_count(64 * MIB, CHUNK_64K).unwrap(), 1024);
    assert_eq!(chunk_count(GIB, CHUNK_256K).unwrap(), 4096);
    assert_eq!(chunk_count(GIB + 1, CHUNK_1M).unwrap(), 1025);
    // size = 0：chunks = 0；64 GiB / 1 MiB 正好撞到 chunks 上限
    assert_eq!(chunk_count(0, CHUNK_64K).unwrap(), 0);
    assert!(check_grading(0, CHUNK_64K, 0).is_ok());
    assert_eq!(chunk_count(64 * GIB, CHUNK_1M).unwrap(), MAX_CHUNKS);
    assert_eq!(chunk_count(16 * GIB, CHUNK_1M).unwrap(), 16384);
    assert!(chunk_count(64 * GIB + 1, CHUNK_1M).is_err());
    assert!(chunk_count(8 * GIB, CHUNK_64K).is_err());
    assert!(chunk_count(100, 0).is_err());
    // 与分档不符的 chunk / chunks 一律拒
    for (size, chunk, chunks) in [
        (64 * MIB, CHUNK_256K, 256),
        (GIB + 1, CHUNK_1M, 1024),
        (100, CHUNK_64K, 0),
    ] {
        assert!(check_grading(size, chunk, chunks).is_err());
    }
    assert!(check_grading(100, CHUNK_64K, 1).is_ok());
    assert_eq!(chunk_offset(3, CHUNK_64K), 3 * 64 * 1024);
}

#[test]
fn control_messages_roundtrip() {
    let cid = sample_card().cid;
    let req = PullRequest {
        k: K_REQ.into(),
        cid: cid.clone(),
        seed: id_hex(&[2u8; 32]),
        from: 37,
        nonce: id_hex(&[3u8; 32]),
    };
    assert_eq!(
        PullRequest::parse(req.json().unwrap().as_bytes()).unwrap(),
        req
    );
    let mut wrong = req.clone();
    wrong.k = K_ACC.into();
    assert!(wrong.json().is_err());
    assert!(PullRequest::parse(b"{\"k\":\"req\"}").is_err());
    let acc = PullAccept {
        k: K_ACC.into(),
        cid: cid.clone(),
        puller: id_hex(&[4u8; 32]),
        transfer: 12,
    };
    assert_eq!(
        PullAccept::parse(acc.json().unwrap().as_bytes()).unwrap(),
        acc
    );
    let rej = PullReject {
        k: K_REJ.into(),
        cid: cid.clone(),
        puller: id_hex(&[4u8; 32]),
        code: 1,
    };
    assert_eq!(
        PullReject::parse(rej.json().unwrap().as_bytes()).unwrap(),
        rej
    );
    let mut bad = rej.clone();
    bad.code = 9;
    assert!(bad.json().is_err());
    let wd = CardWithdraw {
        k: K_WD.into(),
        cid: cid.clone(),
    };
    assert_eq!(
        CardWithdraw::parse(wd.json().unwrap().as_bytes()).unwrap(),
        wd
    );
    assert!(CardWithdraw::parse(format!("{{\"k\":\"wd\",\"cid\":\"{cid}\"}}").as_bytes()).is_ok());
    assert!(CardWithdraw::parse(b"{\"k\":\"wd\",\"cid\":\"abc\"}").is_err());
    // 控制消息也受 3072 字节上限
    assert!(PullRequest::parse(&vec![b' '; MAX_CONTROL + 1]).is_err());
}

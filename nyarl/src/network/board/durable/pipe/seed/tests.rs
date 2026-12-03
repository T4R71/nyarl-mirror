use super::super::{
    ack, done, expected_parts, manifest_root, open_chunk, open_manifest_part, proof,
    proof_req_parse, reject_parse, ManifestBuilder, CHUNK_1M, CHUNK_64K, HASHES_PER_PART,
    PROOF_REQ, REJECT,
};
use super::*;
use ed25519_dalek::{Signer as _, SigningKey};
use std::io::Write as _;
use tokio::{sync::mpsc, task::JoinHandle};

const FLOW: Duration = Duration::from_secs(10);

/// 造一个确定内容的临时文件：字节 i = (i * 31 + 7) % 251。
fn sample(dir: &Path, name: &str, size: usize) -> PathBuf {
    let path = dir.join(name);
    let bytes: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    std::fs::write(&path, &bytes).unwrap();
    path
}

fn seed_id() -> [u8; 32] {
    SigningKey::from_bytes(&[3u8; 32])
        .verifying_key()
        .to_bytes()
}

fn puller_key() -> SigningKey {
    SigningKey::from_bytes(&[5u8; 32])
}

/// 按设计 §2.4 手工重算清单：整份读进内存的做法只出现在测试里。
fn manual_hashes(path: &Path, chunk: u32) -> Vec<[u8; 32]> {
    let data = std::fs::read(path).unwrap();
    let step = chunk as usize;
    let mut hashes = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let end = (at + step).min(data.len());
        hashes.push(fingerprint(&data[at..end]));
        at = end;
    }
    hashes
}

/// 拉取方一侧：读种子发来的帧，按需回 PROOF 与请求。
struct Far {
    io: tokio::io::DuplexStream,
    transfer: u32,
    chunk: u32,
    room: [u8; 32],
    cid: [u8; 32],
    seed: [u8; 32],
    puller: [u8; 32],
    key: SigningKey,
}

impl Far {
    /// 读一整帧：MANIFEST / DATA 的密文长度、ABORT 的文案长度都在载荷头里。
    async fn frame(&mut self) -> Frame {
        let mut head = [0u8; HEADER];
        self.io.read_exact(&mut head).await.expect("种子应发来帧头");
        let kind = head[0];
        let transfer = u32::from_be_bytes(head[1..HEADER].try_into().unwrap());
        let fixed = match kind {
            PROOF_REQ => 32,
            MANIFEST => 12,
            DATA => 16,
            REJECT => 1,
            ABORT => 3,
            DONE => 2,
            PONG => 0,
            other => panic!("意外帧类型 0x{other:02x}"),
        };
        let mut payload = vec![0u8; fixed];
        self.io
            .read_exact(&mut payload)
            .await
            .expect("种子应发来整帧");
        let extra = match kind {
            MANIFEST => u32::from_be_bytes(payload[8..12].try_into().unwrap()) as usize,
            DATA => u32::from_be_bytes(payload[12..16].try_into().unwrap()) as usize,
            ABORT => u16::from_be_bytes(payload[1..3].try_into().unwrap()) as usize,
            _ => 0,
        };
        let mut rest = vec![0u8; extra];
        self.io.read_exact(&mut rest).await.expect("种子应发来帧尾");
        payload.extend_from_slice(&rest);
        Frame::new(kind, transfer, payload)
    }

    async fn send(&mut self, bytes: Vec<u8>) {
        self.io.write_all(&bytes).await.unwrap();
        self.io.flush().await.unwrap();
    }

    /// PROOF 段：收 PROOF_REQ，用自己的私钥签回 PROOF。
    async fn prove(&mut self) {
        let frame = self.frame().await;
        let challenge = proof_req_parse(&frame).unwrap();
        let body = proof_body(&challenge, &self.room, &self.cid, &self.seed, &self.puller);
        self.send(proof(self.transfer, &self.key.sign(&body).to_bytes()).unwrap())
            .await;
    }

    /// 请求帧：MANIFEST 带段号、DATA 带片号，都是 4 字节载荷。
    async fn request(&mut self, kind: u8, id: u32) {
        let mut payload = id.to_be_bytes().to_vec();
        match kind {
            DATA => {
                payload.extend_from_slice(&0u64.to_be_bytes());
                payload.extend_from_slice(&0u32.to_be_bytes());
            }
            MANIFEST => {
                payload.extend_from_slice(&0u32.to_be_bytes());
                payload.extend_from_slice(&0u32.to_be_bytes());
            }
            _ => {}
        }
        let frame = Frame::new(kind, self.transfer, payload);
        self.send(frame.encode(self.chunk).unwrap()).await;
    }
}

struct Case {
    /// 只为活着：临时目录一掉，case 里的路径全失效。
    _dir: tempfile::TempDir,
    cards: Cards,
    pairing: Pairing,
    far: Far,
    handle: JoinHandle<Result<()>>,
    path: PathBuf,
    chunk: u32,
    key: [u8; 32],
}

/// 起一条管道：种子跑在独立任务里，`Far` 拿拉取方一端。
fn spawn(
    cards: Cards,
    pairing: Pairing,
    chunk: u32,
    idle: Duration,
    events: Option<UnboundedSender<Event>>,
) -> (Far, JoinHandle<Result<()>>) {
    let (far_io, seed_io) = tokio::io::duplex(4 * 1024 * 1024);
    let task_cards = cards.clone();
    let handle =
        tokio::spawn(
            async move { serve(seed_io, &task_cards, pairing, idle, events.as_ref()).await },
        );
    let far = Far {
        io: far_io,
        transfer: pairing.transfer,
        chunk,
        room: pairing.room,
        cid: pairing.cid,
        seed: pairing.seed,
        puller: pairing.puller,
        key: puller_key(),
    };
    (far, handle)
}

/// 常规用例：报一张卡片并起一条管道。
fn start(size: usize, idle: Duration, events: Option<UnboundedSender<Event>>) -> Case {
    let dir = tempfile::tempdir().unwrap();
    let path = sample(dir.path(), "源文件.bin", size);
    let cards = Cards::new(seed_id());
    let key = [9u8; 32];
    let card = cards.offer(&path, &key, now() + 600).unwrap();
    let pairing = Pairing {
        room: [1u8; 32],
        cid: id32(&card.cid).unwrap(),
        seed: seed_id(),
        puller: puller_key().verifying_key().to_bytes(),
        transfer: 7,
    };
    let (far, handle) = spawn(cards.clone(), pairing, card.chunk, idle, events);
    Case {
        _dir: dir,
        cards,
        pairing,
        far,
        handle,
        path,
        chunk: card.chunk,
        key,
    }
}

#[test]
fn offer_card_matches_manual_root() {
    let dir = tempfile::tempdir().unwrap();
    let size = 1_200_000usize;
    let path = sample(dir.path(), "报告.bin", size);
    let cards = Cards::new(seed_id());
    let key = [9u8; 32];
    let card = cards.offer(&path, &key, now() + 600).unwrap();
    let chunk = chunk_for(size as u64);
    let chunks = chunk_count(size as u64, chunk).unwrap();
    assert!(chunks > 16, "1 MiB+ 的文件应当切出足够多片：{chunks}");
    assert_eq!((card.chunk, card.chunks), (chunk, chunks));
    let hashes = manual_hashes(&path, card.chunk);
    assert_eq!(hashes.len(), chunks as usize);
    assert_eq!(
        card.cid,
        id_hex(&manifest_root(
            "报告.bin",
            size as u64,
            chunk,
            chunks,
            &hashes
        ))
    );
    assert_eq!(card.root, card.cid);
    assert_eq!(card.seed, id_hex(&seed_id()));
    assert_eq!(card.key, id_hex(&key));
    assert_eq!(card.size, size as u64);
    assert_eq!((card.v, card.k.as_str(), card.mode), (1, K_CARD, MODE_PIPE));
    assert!(card.seeds.is_empty());
    card.json().unwrap();
}

#[tokio::test]
async fn serves_from_index_37_byte_exact() {
    let size = 4_300_000usize;
    let mut case = start(size, FLOW, None);
    let chunks = chunk_count(size as u64, case.chunk).unwrap();
    assert_eq!(case.chunk, CHUNK_64K);
    assert!(chunks >= 64, "要 >=64 片才能从 37 开始拉：{chunks}");
    let data = std::fs::read(&case.path).unwrap();
    let hashes = manual_hashes(&case.path, case.chunk);
    case.far.prove().await;
    for index in 37..chunks {
        case.far.request(DATA, index).await;
        let frame = case.far.frame().await;
        let got = open_chunk(&case.key, case.chunk, index, &frame).unwrap();
        let offset = chunk_offset(index, case.chunk) as usize;
        let end = (offset + case.chunk as usize).min(data.len());
        assert_eq!(got.body, data[offset..end], "第 {index} 片字节不符");
        assert_eq!(
            got.sha, hashes[index as usize],
            "第 {index} 片哈希与清单不符"
        );
    }
    case.far
        .send(done(case.far.transfer, true, 0).unwrap())
        .await;
    assert!(case.handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn manifest_parts_rebuild_root() {
    let size = 4_300_000usize;
    let mut case = start(size, FLOW, None);
    let chunks = chunk_count(size as u64, case.chunk).unwrap();
    let parts = expected_parts(chunks);
    let mut builder =
        ManifestBuilder::new(case.pairing.cid, size as u64, case.chunk, chunks).unwrap();
    case.far.prove().await;
    for part in 0..parts {
        case.far.request(MANIFEST, part).await;
        let frame = case.far.frame().await;
        builder
            .accept(open_manifest_part(&case.key, case.chunk, &frame).unwrap())
            .unwrap();
    }
    let manifest = builder.finish("源文件.bin").unwrap();
    assert_eq!(manifest.cid, case.pairing.cid);
    assert_eq!(manifest.hashes, manual_hashes(&case.path, case.chunk));
    case.far
        .send(done(case.far.transfer, true, 0).unwrap())
        .await;
    assert!(case.handle.await.unwrap().is_ok());
}

/// 两段清单 + 源文件比清单短：段能解开，片读不到就是 ABORT(source_unavailable)。
#[tokio::test]
async fn two_part_manifest_and_short_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample(dir.path(), "短源.bin", 200_000);
    let chunk = CHUNK_1M;
    let chunks = HASHES_PER_PART as u32 + 5;
    let size = u64::from(chunks) * u64::from(chunk);
    let hashes: Vec<[u8; 32]> = (0..chunks)
        .map(|index| fingerprint(&index.to_be_bytes()))
        .collect();
    let cid = id32(&cid_hex("短源.bin", size, chunk, chunks, &hashes)).unwrap();
    let cards = Cards::new(seed_id());
    let manifest = Manifest {
        cid,
        size,
        chunk,
        chunks,
        hashes: hashes.clone(),
    };
    let entry = Entry {
        path: path.clone(),
        size,
        chunk,
        seed: seed_id(),
        key: [9u8; 32],
        manifest,
        expires: now() + 600,
    };
    cards.inner.lock().insert(cid, Arc::new(entry));
    let pairing = Pairing {
        room: [1u8; 32],
        cid,
        seed: seed_id(),
        puller: puller_key().verifying_key().to_bytes(),
        transfer: 7,
    };
    let (mut far, handle) = spawn(cards, pairing, chunk, FLOW, None);
    far.prove().await;
    far.request(MANIFEST, 0).await;
    let first = open_manifest_part(&[9u8; 32], chunk, &far.frame().await).unwrap();
    assert_eq!((first.part, first.parts), (0, 2));
    assert_eq!(first.hashes.as_slice(), &hashes[..HASHES_PER_PART]);
    far.request(MANIFEST, 1).await;
    let second = open_manifest_part(&[9u8; 32], chunk, &far.frame().await).unwrap();
    assert_eq!(second.hashes.as_slice(), &hashes[HASHES_PER_PART..]);
    far.request(DATA, 0).await;
    let (code, _msg) = abort_parse(&far.frame().await).unwrap();
    assert_eq!(code, ABORT_SOURCE_UNAVAILABLE);
    assert!(handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn changed_source_aborts_source_changed() {
    let mut case = start(200_000, FLOW, None);
    case.far.prove().await;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&case.path)
        .unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&[0xEE]).unwrap();
    file.flush().unwrap();
    drop(file);
    case.far.request(DATA, 0).await;
    let (code, msg) = abort_parse(&case.far.frame().await).unwrap();
    assert_eq!(code, ABORT_SOURCE_CHANGED);
    assert!(msg.contains("改动"), "{msg}");
    // M5：卡片已经撤掉，再撤一次就没东西可撤了（之后的请求一律 REJECT(no_cid)）。
    assert!(!case.cards.withdraw(&id_hex(&case.pairing.cid)).unwrap());
    assert!(case.handle.await.unwrap().is_ok());
}

/// H4：完成 PROOF 之后只发 PONG：不续命，进展死线一到就发 ABORT_IDLE 收场（返回 Ok）。
#[tokio::test]
async fn pong_does_not_extend_seed_life() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample(dir.path(), "源文件.bin", 200_000);
    let cards = Cards::new(seed_id());
    let card = cards.offer(&path, &[9u8; 32], now() + 600).unwrap();
    let pairing = Pairing {
        room: [1u8; 32],
        cid: id32(&card.cid).unwrap(),
        seed: seed_id(),
        puller: puller_key().verifying_key().to_bytes(),
        transfer: 7,
    };
    let entry = cards.lookup(&pairing.cid).unwrap();
    let file = std::fs::File::open(&entry.path).unwrap();
    let (far_io, seed_io) = tokio::io::duplex(64 * 1024);
    let mut pipe = Pipe {
        stream: seed_io,
        pairing,
        entry,
        file,
        buf: vec![0u8; 1024],
        idle: Duration::from_secs(30),
        life: Duration::from_millis(120),
        moved: Instant::now(),
        cards: &cards,
        events: None,
        sent: 0,
        acked: 0,
    };
    let mut far = Far {
        io: far_io,
        transfer: 7,
        chunk: card.chunk,
        room: [1u8; 32],
        cid: id32(&card.cid).unwrap(),
        seed: seed_id(),
        puller: puller_key().verifying_key().to_bytes(),
        key: puller_key(),
    };
    // 同一个 task 里并排跑（Pipe 持着 &cards，不送 spawn）。
    let served = async move { pipe.run().await };
    let driven = async move {
        far.prove().await;
        // 之后只发 PONG：PING/PONG 不刷进展，所以死线一到种子侧就收场。
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let frame = Frame::new(PONG, 7, Vec::new()).encode(card.chunk).unwrap();
            far.send(frame).await;
            assert!(
                tokio::time::Instant::now() < deadline,
                "只发 PONG 的连接必须被种子侧关掉"
            );
            match tokio::time::timeout(Duration::from_millis(30), far.frame()).await {
                Ok(frame) => {
                    let (code, _msg) = abort_parse(&frame).unwrap();
                    assert_eq!(code, ABORT_IDLE);
                    return;
                }
                Err(_) => continue,
            }
        }
    };
    let (outcome, ()) = tokio::join!(served, driven);
    assert!(outcome.is_ok(), "无进展收场不算错误");
}

#[tokio::test]
async fn wrong_proof_key_is_rejected() {
    let mut case = start(200_000, FLOW, None);
    let frame = case.far.frame().await;
    let challenge = proof_req_parse(&frame).unwrap();
    let other = SigningKey::from_bytes(&[42u8; 32]);
    let body = proof_body(
        &challenge,
        &case.far.room,
        &case.far.cid,
        &case.far.seed,
        &case.far.puller,
    );
    case.far
        .send(proof(case.far.transfer, &other.sign(&body).to_bytes()).unwrap())
        .await;
    let code = reject_parse(&case.far.frame().await).unwrap();
    assert_eq!(code, REJECT_PERMISSION);
    assert!(case.handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn out_of_range_requests_abort() {
    let mut case = start(200_000, FLOW, None);
    let chunks = chunk_count(200_000, case.chunk).unwrap();
    case.far.prove().await;
    case.far.request(DATA, chunks).await;
    let (code, _msg) = abort_parse(&case.far.frame().await).unwrap();
    assert_eq!(code, ABORT_OUT_OF_RANGE);
    assert!(case.handle.await.unwrap().is_ok());
    let mut case = start(200_000, FLOW, None);
    let parts = expected_parts(chunk_count(200_000, case.chunk).unwrap());
    case.far.prove().await;
    case.far.request(MANIFEST, parts).await;
    let (code, _msg) = abort_parse(&case.far.frame().await).unwrap();
    assert_eq!(code, ABORT_OUT_OF_RANGE);
    assert!(case.handle.await.unwrap().is_ok());
}

/// N17：ACK 维护「已确认到第几片」的水位（种子按请求发片，没有发送队列可推进）。水位越过
/// 片数是协议错：这一侧没有东西能被确认到那里。
#[tokio::test]
async fn ack_watermark_is_bounded_by_chunks() {
    let mut case = start(200_000, FLOW, None);
    let chunks = chunk_count(200_000, case.chunk).unwrap();
    case.far.prove().await;
    // 合法水位：连接照常服务。
    case.far.send(ack(case.far.transfer, chunks).unwrap()).await;
    case.far.request(DATA, 0).await;
    let frame = case.far.frame().await;
    assert!(
        open_chunk(&case.key, case.chunk, 0, &frame).is_ok(),
        "ACK 之后仍要正常发片"
    );
    // 越过片数：ABORT(frame) 收场。
    case.far
        .send(ack(case.far.transfer, chunks + 1).unwrap())
        .await;
    let (code, msg) = abort_parse(&case.far.frame().await).unwrap();
    assert_eq!(code, ABORT_FRAME);
    assert!(msg.contains("ACK"), "{msg}");
    assert!(case.handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn withdrawn_card_is_rejected() {
    let mut case = start(200_000, FLOW, None);
    assert!(case.cards.withdraw(&id_hex(&case.pairing.cid)).unwrap());
    let code = reject_parse(&case.far.frame().await).unwrap();
    assert_eq!(code, REJECT_NO_CID);
    assert!(!case.cards.withdraw(&id_hex(&case.pairing.cid)).unwrap());
    assert!(case.handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn progress_and_done_events() {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut case = start(200_000, FLOW, Some(tx));
    case.far.prove().await;
    for index in 0..3 {
        case.far.request(DATA, index).await;
        case.far.frame().await;
    }
    case.far
        .send(done(case.far.transfer, true, 0).unwrap())
        .await;
    assert!(case.handle.await.unwrap().is_ok());
    let mut sent = 0u64;
    let mut done_seen = false;
    while let Some(event) = rx.recv().await {
        match event {
            Event::Progress {
                cid,
                sent_bytes,
                total,
            } => {
                assert_eq!(cid, id_hex(&case.pairing.cid));
                assert_eq!(total, 200_000);
                assert!(sent_bytes > sent);
                sent = sent_bytes;
            }
            Event::Done { cid } => {
                assert_eq!(cid, id_hex(&case.pairing.cid));
                done_seen = true;
            }
            Event::Failed { reason, .. } => panic!("不该失败：{reason}"),
        }
    }
    assert_eq!(sent, 3 * u64::from(case.chunk));
    assert!(done_seen);
}

#[tokio::test]
async fn idle_pipe_aborts() {
    let mut case = start(200_000, Duration::from_millis(80), None);
    case.far.prove().await;
    let (code, _msg) = abort_parse(&case.far.frame().await).unwrap();
    assert_eq!(code, ABORT_IDLE);
    assert!(case.handle.await.unwrap().is_ok());
}

#[tokio::test]
async fn card_of_another_seed_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample(dir.path(), "源文件.bin", 200_000);
    let cards = Cards::new(seed_id());
    let card = cards.offer(&path, &[9u8; 32], now() + 600).unwrap();
    let pairing = Pairing {
        room: [1u8; 32],
        cid: id32(&card.cid).unwrap(),
        seed: [77u8; 32],
        puller: puller_key().verifying_key().to_bytes(),
        transfer: 7,
    };
    let (mut far, handle) = spawn(cards, pairing, card.chunk, FLOW, None);
    let code = reject_parse(&far.frame().await).unwrap();
    assert_eq!(code, REJECT_PERMISSION);
    assert!(handle.await.unwrap().is_ok());
    drop(dir);
}

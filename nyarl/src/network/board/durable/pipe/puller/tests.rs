use super::super::super::now;
use super::super::seed::{self, Cards, Pairing};
use super::super::{
    chunk_count, chunk_offset, cid_hex, fingerprint, proof_req, reject, Chunk, CHUNK_256K,
    CHUNK_64K, PROOF,
};
use super::*;
use ed25519_dalek::SigningKey;
use std::{
    fs,
    io::{Seek as _, SeekFrom, Write as _},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{duplex, DuplexStream, ReadBuf},
    sync::mpsc,
    task::JoinHandle,
};

const FLOW: Duration = Duration::from_secs(20);
const SEED_BYTES: [u8; 32] = [3u8; 32];
const DEVICE_BYTES: [u8; 32] = [5u8; 32];

/// 造一个确定内容的临时文件：字节 i = (i * 31 + 7) % 251。
fn sample(dir: &std::path::Path, name: &str, size: usize) -> PathBuf {
    let path = dir.join(name);
    let bytes: Vec<u8> = (0..size)
        .map(|index| ((index * 31 + 7) % 251) as u8)
        .collect();
    fs::write(&path, &bytes).unwrap();
    path
}

fn seed_id() -> [u8; 32] {
    SigningKey::from_bytes(&SEED_BYTES)
        .verifying_key()
        .to_bytes()
}

/// 按设计 §2.4 手工算清单：整份读进内存的做法只出现在测试里。
fn hashes_of(data: &[u8], chunk: u32) -> Vec<[u8; 32]> {
    data.chunks(chunk as usize).map(fingerprint).collect()
}

struct Case {
    _temp: tempfile::TempDir,
    path: PathBuf,
    data: Vec<u8>,
    card: Card,
    cards: Cards,
    room: [u8; 32],
    device: SigningKey,
    root: PathBuf,
    target: PathBuf,
}

fn case(size: usize) -> Case {
    let temp = tempfile::tempdir().unwrap();
    let path = sample(temp.path(), "源文件.bin", size);
    let data = fs::read(&path).unwrap();
    let cards = Cards::new(seed_id());
    let card = cards.offer(&path, &[9u8; 32], now() + 600).unwrap();
    let root = temp.path().join("续传");
    let target = temp.path().join("下载");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&target).unwrap();
    Case {
        _temp: temp,
        path,
        data,
        card,
        cards,
        room: [1u8; 32],
        root,
        target,
        device: SigningKey::from_bytes(&DEVICE_BYTES),
    }
}

impl Case {
    fn pairing(&self) -> Pairing {
        Pairing {
            room: self.room,
            cid: id32(&self.card.cid).unwrap(),
            seed: seed_id(),
            puller: self.device.verifying_key().to_bytes(),
            transfer: 7,
        }
    }

    /// 从盘上重新打开续传点（与接线时的调用同一条路）。
    fn store(&self) -> state::Resumable {
        let (room, seed, device) = (
            id_hex(&self.room),
            id_hex(&seed_id()),
            self.device.to_bytes(),
        );
        state::Resumable::open(&self.root, &self.card, &room, &seed, &device).unwrap()
    }

    /// 起一条种子端，返回拉取方这一端的流与种子任务。
    fn pipe(
        &self,
        events: Option<mpsc::UnboundedSender<seed::Event>>,
    ) -> (DuplexStream, JoinHandle<Result<()>>) {
        let (far, seed_io) = duplex(1024 * 1024);
        let cards = self.cards.clone();
        let pairing = self.pairing();
        let handle = tokio::spawn(async move {
            seed::serve(seed_io, &cards, pairing, FLOW, events.as_ref()).await
        });
        (far, handle)
    }

    fn puller(&self) -> Puller {
        Puller::new(
            self.card.clone(),
            self.room,
            self.device.clone(),
            self.target.clone(),
        )
        .unwrap()
        .with_root(self.root.clone())
    }

    fn parts_dir(&self) -> PathBuf {
        self.root
            .join(format!("{}{}", id_hex(&self.room), state::SUFFIX))
    }

    fn files(&self) -> Vec<String> {
        fs::read_dir(self.parts_dir())
            .map(|dir| {
                dir.flatten()
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// 读到 left 字节就当断线（EOF）：模拟传输途中掉线，让续传点留在盘上。
struct Cut {
    io: DuplexStream,
    left: usize,
}

impl AsyncRead for Cut {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.left == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let ready = Pin::new(&mut this.io).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = ready {
            this.left = this.left.saturating_sub(buf.filled().len() - before);
        }
        ready
    }
}

impl AsyncWrite for Cut {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// 断线额度：约 40 片（含清单段与帧开销），落在 64 KiB 档的中间。
fn budget() -> usize {
    40 * usize::try_from(CHUNK_64K).unwrap() + 2048
}

fn drain(rx: &mut mpsc::UnboundedReceiver<seed::Event>) -> u64 {
    let mut last = 0;
    while let Ok(seed::Event::Progress { sent_bytes, .. }) = rx.try_recv() {
        last = sent_bytes;
    }
    last
}

/// 4.3 MB（66 片 x 64 KiB，累计跨过 64 KiB/256 KiB 两个量级）：字节逐块一致、cid 对上、落盘且不留续传点。
#[tokio::test]
async fn pulls_four_mib_byte_exact() {
    let case = case(4_300_000);
    let size = case.data.len() as u64;
    let chunks = chunk_count(size, case.card.chunk).unwrap();
    assert_eq!(case.card.chunk, CHUNK_64K);
    assert!(chunks >= 17, "片数应当足够多：{chunks}");
    assert_eq!(
        case.card.cid,
        cid_hex(
            &case.card.name,
            size,
            case.card.chunk,
            chunks,
            &hashes_of(&case.data, case.card.chunk)
        )
    );
    let (events, mut rx) = mpsc::unbounded_channel();
    let (far, handle) = case.pipe(Some(events));
    let outcome = case.puller().run(far).await.unwrap();
    let Outcome::Done {
        path,
        size: done_size,
    } = outcome
    else {
        panic!("应当落盘：{outcome:?}");
    };
    assert_eq!(done_size, size);
    assert_eq!(
        fs::read(&path).unwrap(),
        case.data,
        "落盘的字节必须与源文件一致"
    );
    assert_eq!(path.file_name().unwrap().to_str().unwrap(), case.card.name);
    assert!(case.files().is_empty(), "落盘后不该留下 .part 或 sidecar");
    assert!(handle.await.unwrap().is_ok());
    assert_eq!(drain(&mut rx), size, "种子应当把整份发完");
}

/// 64 MiB + 1：刚跨过 64 KiB/256 KiB 分档线，256 KiB 片（257 片）走完整传输。
#[tokio::test]
async fn pulls_at_256k_tier() {
    let case = case(64 * 1024 * 1024 + 1);
    assert_eq!((case.card.chunk, case.card.chunks), (CHUNK_256K, 257));
    let (far, handle) = case.pipe(None);
    let Outcome::Done { path, .. } = case.puller().run(far).await.unwrap() else {
        panic!("256 KiB 档也应当落盘");
    };
    assert_eq!(fs::read(&path).unwrap(), case.data);
    assert!(handle.await.unwrap().is_ok());
    assert!(case.files().is_empty());
}

/// 第 40 片附近断线：第一次 Paused、verified 留盘；第二次从 verified 续，种子只发剩下的片。
#[tokio::test]
async fn resume_continues_from_verified() {
    let case = case(4_300_000);
    let size = case.data.len() as u64;
    let (far, handle) = case.pipe(None);
    let first = case
        .puller()
        .run(Cut {
            io: far,
            left: budget(),
        })
        .await
        .unwrap();
    assert!(
        matches!(first, Outcome::Paused { retry: true, .. }),
        "断线应当暂停：{first:?}"
    );
    let _ = handle.await;
    let resume = case.store();
    let start = resume.verified();
    let wrote = resume.wrote();
    assert!(start >= 32, "断线前应当验过不少片：{start}");
    assert_eq!(
        wrote,
        chunk_offset(start, CHUNK_64K),
        "verified 与 wrote 必须同步"
    );
    let (events, mut rx) = mpsc::unbounded_channel();
    let (far, handle) = case.pipe(Some(events));
    let second = case.puller().run(far).await.unwrap();
    let Outcome::Done { path, .. } = second else {
        panic!("续传应当完成：{second:?}");
    };
    assert_eq!(fs::read(&path).unwrap(), case.data);
    assert!(handle.await.unwrap().is_ok());
    let resent = drain(&mut rx);
    assert_eq!(resent, size - wrote, "种子只该发续传点之后的片");
    assert!(resent < size, "续传必须比全量少：{resent}/{size}");
    assert!(case.files().is_empty());
}

/// 续传点被外部改坏一片（落在抽验窗口内）：退到该片重下，最终文件仍正确。
#[tokio::test]
async fn corrupt_part_rolls_back_and_recovers() {
    let case = case(4_300_000);
    let (far, handle) = case.pipe(None);
    let _ = case
        .puller()
        .run(Cut {
            io: far,
            left: budget(),
        })
        .await
        .unwrap();
    let _ = handle.await;
    let mut store = case.store();
    let verified = store.verified();
    assert!(verified >= 4, "要留出退验余量：{verified}");
    let at = chunk_offset(verified - 1, CHUNK_64K);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(store.part())
        .unwrap();
    file.seek(SeekFrom::Start(at)).unwrap();
    file.write_all(&[0u8; 64]).unwrap();
    drop(file);
    let manifest = store.manifest().unwrap();
    assert_eq!(
        store.recover(Some(&manifest)).unwrap(),
        verified - 1,
        "抽验应当退到坏片前一片"
    );
    let (far, handle) = case.pipe(None);
    let outcome = case.puller().run(far).await.unwrap();
    let Outcome::Done { path, .. } = outcome else {
        panic!("退验之后应当拉完：{outcome:?}");
    };
    assert_eq!(fs::read(&path).unwrap(), case.data);
    assert!(handle.await.unwrap().is_ok());
    assert!(case.files().is_empty());
}

/// 终检不过（.part 早被改坏一片、在抽验窗口外）：走 .bad 分支，不留 .part，sidecar 保留可重下。
#[tokio::test]
async fn terminal_check_failure_goes_bad() {
    let case = case(4_300_000);
    let size = case.data.len() as u64;
    let (far, handle) = case.pipe(None);
    let _ = case
        .puller()
        .run(Cut {
            io: far,
            left: budget(),
        })
        .await
        .unwrap();
    let _ = handle.await;
    let store = case.store();
    assert!(
        store.verified() >= 16,
        "要能盖住 .part 前段：{}",
        store.verified()
    );
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(store.part())
        .unwrap();
    file.seek(SeekFrom::Start(3 * u64::from(CHUNK_64K)))
        .unwrap();
    file.write_all(&[0u8; 128]).unwrap();
    drop(file);
    let (far, handle) = case.pipe(None);
    let outcome = case.puller().run(far).await.unwrap();
    let Outcome::Failed { reason } = outcome else {
        panic!("终检应当失败：{outcome:?}");
    };
    assert!(reason.contains("终检"), "{reason}");
    let names = case.files();
    assert!(
        !names.iter().any(|name| name.ends_with(".part")),
        "坏的 .part 不能留：{names:?}"
    );
    assert!(
        names.iter().any(|name| name == "源文件.bin.bad"),
        "{names:?}"
    );
    assert_eq!(
        fs::metadata(case.parts_dir().join("源文件.bin.bad"))
            .unwrap()
            .len(),
        size
    );
    let again = case.store();
    assert_eq!(again.phase(), state::Phase::FailedRoot);
    assert_eq!(again.verified(), 0, "留着 sidecar 是为了能重下");
    assert!(
        fs::read_dir(&case.target).unwrap().next().is_none(),
        "终检不过不能落盘"
    );
    assert!(handle.await.unwrap().is_ok());
}

/// ABORT(removed) -> Outcome::Removed（种子侧码表没有 removed，用最小对端造这一帧）。
#[tokio::test]
async fn abort_removed_maps_to_removed() {
    let case = case(200_000);
    let (far, mut seed_io) = duplex(64 * 1024);
    let handle = tokio::spawn(async move {
        seed_io
            .write_all(&proof_req(7, &[0u8; 32]).unwrap())
            .await
            .unwrap();
        let mut proof_frame = [0u8; HEADER + 64];
        seed_io.read_exact(&mut proof_frame).await.unwrap();
        assert_eq!(proof_frame[0], PROOF);
        let mut request = [0u8; HEADER + 4];
        seed_io.read_exact(&mut request).await.unwrap();
        seed_io
            .write_all(&abort(7, ABORT_REMOVED, "已被移出房间").unwrap())
            .await
            .unwrap();
        seed_io.flush().await.unwrap();
    });
    let outcome = case.puller().run(far).await.unwrap();
    assert_eq!(outcome, Outcome::Removed);
    assert!(
        case.store().sidecar().exists(),
        "removed 之后 sidecar 要留着"
    );
    handle.await.unwrap();
}

/// N19：REJECT(没有权限) 与 ABORT(removed) 同一条路 —— removed 结局、清 .part、sidecar 留成 removed。
#[tokio::test]
async fn reject_permission_maps_to_removed() {
    let case = case(4_300_000);
    // 先跑到断线，盘上留下真的 .part：不然后面「清 .part」验不出东西。
    let (far, handle) = case.pipe(None);
    let _ = case
        .puller()
        .run(Cut {
            io: far,
            left: budget(),
        })
        .await
        .unwrap();
    let _ = handle.await;
    let before = case.store();
    assert!(
        before.wrote() > 0 && before.part().exists(),
        "断线之后应当留了 .part"
    );
    // 对端在握手阶段就回 REJECT(没有权限)：按已被移出房间收场。
    let (far, mut seed_io) = duplex(64 * 1024);
    let peer = tokio::spawn(async move {
        seed_io
            .write_all(&reject(7, seed::REJECT_PERMISSION).unwrap())
            .await
            .unwrap();
        seed_io.flush().await.unwrap();
    });
    let outcome = case.puller().run(far).await.unwrap();
    assert_eq!(outcome, Outcome::Removed, "没有权限要按被移出房间收场");
    peer.await.unwrap();
    let after = case.store();
    assert_eq!(after.phase(), state::Phase::Removed);
    assert!(!after.part().exists(), "被移出房间之后 .part 不能留着");
    assert!(after.sidecar().exists(), "removed 之后 sidecar 要留着");
    assert!(
        fs::read_dir(&case.target).unwrap().next().is_none(),
        "没下完不能落盘"
    );
}

/// 源在 offer 之后被改：种子 ABORT(source_changed) -> Paused，sidecar 标成 paused_source。
#[tokio::test]
async fn abort_source_changed_maps_to_paused() {
    let case = case(300_000);
    fs::write(&case.path, vec![0u8; case.data.len()]).unwrap();
    let (far, handle) = case.pipe(None);
    let outcome = case.puller().run(far).await.unwrap();
    let Outcome::Paused {
        reason,
        retry: true,
    } = outcome
    else {
        panic!("源已变应当暂停：{outcome:?}");
    };
    assert!(reason.contains("源已变"), "{reason}");
    let store = case.store();
    assert_eq!(store.phase(), state::Phase::PausedSource);
    assert_eq!(store.wrote(), 0, "首片就没成，.part 不该有内容");
    let _ = handle.await;
}

/// H4：对端只发 PONG：PING/PONG 仍被回应，但不续命 —— 进展死线一到就转 Paused 重试。
#[tokio::test]
async fn pong_only_peer_hits_progress_deadline() {
    let (far, mut near) = duplex(64 * 1024);
    let mut pipe = Pipe {
        stream: far,
        transfer: 7,
        chunk: CHUNK_64K,
        idle: Duration::from_secs(30),
        life: Duration::from_millis(120),
        moved: Instant::now(),
    };
    tokio::spawn(async move {
        let frame = pong(7).unwrap();
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if near.write_all(&frame).await.is_err() {
                break;
            }
        }
    });
    let mut settled = None;
    for _ in 0..100 {
        match reply(&mut pipe).await.unwrap() {
            Reply::Frame(frame) => assert!(heartbeat(&mut pipe, &frame).await.unwrap()),
            Reply::Outcome(outcome) => {
                settled = Some(outcome);
                break;
            }
        }
    }
    let Some(Outcome::Paused {
        reason,
        retry: true,
    }) = settled
    else {
        panic!("只发 PONG 的对端必须转 Paused：{settled:?}");
    };
    assert!(reason.contains("进展"), "{reason}");
}

/// 用 state 层把 .part 填满，再按「落盘成功、但 sidecar 删不掉」收场：盘上留下 done 记录与成品。
fn parked(case: &Case) -> PathBuf {
    let mut store = case.store();
    let chunk = case.card.chunk;
    for index in 0..case.card.chunks {
        let offset = chunk_offset(index, chunk) as usize;
        let end = (offset + chunk as usize).min(case.data.len());
        let body = case.data[offset..end].to_vec();
        let sha = fingerprint(&body);
        store
            .write_chunk(&Chunk {
                index,
                offset: offset as u64,
                body,
                sha,
            })
            .unwrap();
    }
    store
        .finish_with(&case.target, |_| {
            Err(std::io::Error::other("sidecar 被占用"))
        })
        .unwrap()
}

/// N14：上一趟落盘成功、只是 sidecar 删不掉留下的 done 记录：重下同一个 cid 直接收场，
/// 不再向种子要清单或数据，也不并存出第二份。
#[tokio::test]
async fn done_record_short_circuits_repull() {
    let case = case(4_300_000);
    let size = case.data.len() as u64;
    let placed = parked(&case);
    assert_eq!(
        fs::read(&placed).unwrap(),
        case.data,
        "落盘的字节要与源一致"
    );
    let (far, mut seed_io) = duplex(64 * 1024);
    let peer = tokio::spawn(async move {
        seed_io
            .write_all(&proof_req(7, &[0u8; 32]).unwrap())
            .await
            .unwrap();
        let mut proof_frame = [0u8; HEADER + 64];
        seed_io.read_exact(&mut proof_frame).await.unwrap();
        assert_eq!(proof_frame[0], PROOF);
        // 只该收场：不该再要清单段或数据片（超时与对端关连接都算「没再要」）。
        let mut want = [0u8; 1];
        if let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(300), seed_io.read_exact(&mut want)).await
        {
            panic!("已经落盘过就不该再向种子要东西");
        }
    });
    let outcome = case.puller().run(far).await.unwrap();
    assert_eq!(
        outcome,
        Outcome::Done {
            path: placed.clone(),
            size
        }
    );
    peer.await.unwrap();
    assert_eq!(
        fs::read_dir(&case.target).unwrap().count(),
        1,
        "不能并存第二份"
    );
}

/// N16：中继看不到卡片的分档（chunk 在 MLS 密文里），DATA 只能按 CHUNK_1M 放行；64 KiB 档
/// 卡片收到 1 MiB 帧只能在拉取侧判成「可重试的暂停」，不能把整份文件判死。
#[tokio::test]
async fn oversized_data_frame_pauses_instead_of_failing() {
    let case = case(200_000);
    assert_eq!(case.card.chunk, CHUNK_64K);
    let key = id32(&case.card.key).unwrap();
    let hashes = hashes_of(&case.data, case.card.chunk);
    let manifest = Manifest {
        cid: id32(&case.card.cid).unwrap(),
        size: case.data.len() as u64,
        chunk: case.card.chunk,
        chunks: case.card.chunks,
        hashes,
    };
    let segment = manifest.part_payload(&key, 0).unwrap();
    let manifest_frame = Frame::new(MANIFEST, 7, segment)
        .encode(case.card.chunk)
        .unwrap();
    let (far, mut seed_io) = duplex(1024 * 1024);
    let peer = tokio::spawn(async move {
        seed_io
            .write_all(&proof_req(7, &[0u8; 32]).unwrap())
            .await
            .unwrap();
        let mut proof_frame = [0u8; HEADER + 64];
        seed_io.read_exact(&mut proof_frame).await.unwrap();
        assert_eq!(proof_frame[0], PROOF);
        let mut ask = [0u8; HEADER + 12];
        seed_io.read_exact(&mut ask).await.unwrap();
        assert_eq!(ask[0], MANIFEST, "第一位应当是清单请求");
        seed_io.write_all(&manifest_frame).await.unwrap();
        seed_io.flush().await.unwrap();
        let mut want = [0u8; HEADER + 16];
        seed_io.read_exact(&mut want).await.unwrap();
        assert_eq!(want[0], DATA, "清单之后应当来要数据片");
        // 1 MiB 档的 DATA 帧头：按 CHUNK_1M 档合法，中继也会放行。
        let mut huge = vec![DATA];
        huge.extend_from_slice(&7u32.to_be_bytes());
        huge.extend_from_slice(&0u32.to_be_bytes());
        huge.extend_from_slice(&0u64.to_be_bytes());
        huge.extend_from_slice(&(1024u32 * 1024).to_be_bytes());
        seed_io.write_all(&huge).await.unwrap();
        seed_io.flush().await.unwrap();
        let mut back = [0u8; HEADER + 3];
        seed_io.read_exact(&mut back).await.unwrap();
        assert_eq!(back[0], ABORT, "超大帧要用 ABORT 收场");
        assert_eq!(back[HEADER], ABORT_FRAME);
    });
    let outcome = case.puller().run(far).await.unwrap();
    let Outcome::Paused {
        reason,
        retry: true,
    } = outcome
    else {
        panic!("超大帧应当按可重试的暂停收场：{outcome:?}");
    };
    assert!(reason.contains("超过卡片"), "{reason}");
    peer.await.unwrap();
    assert!(
        fs::read_dir(&case.target).unwrap().next().is_none(),
        "没下完不能落盘"
    );
}

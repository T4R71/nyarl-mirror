//! 流传输加密 — [magic:2][ver:1][dir:1][seq:8][chan:16][nonce:24][len:4][ct][mac:32]
//!
//! 使用 XSalsa20-Poly1305（通过 DryocSecretBox）加密传输层数据。
//! 统一 node.rs 和 relay.rs 中重复的实现。
//!
//! 帧头（28 字节）作为 AAD 由独立的 keyed BLAKE2b-256 MAC 认证，绑定
//! 方向标签、帧序号与连接标识；任何一项与本地状态不符即整帧拒绝。
//! 方向标签取自连接角色（发起方 = `Role::Client`，接受方 = `Role::Server`），
//! 接收端只接受「对端方向」的帧，因此同一把密钥下的两个方向互不可反射。

use dryoc::types::NewByteArray as _;
use crate::error::PqcError;
use dryoc::dryocsecretbox::{DryocSecretBox, Key, Nonce};
use dryoc::generichash::{GenericHash, Key as HashKey};
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// 最大帧大小（1MB）
/// 为防止内存耗尽攻击，单帧上限为 1MB
pub const MAX_FRAME_SIZE: usize = 1_048_576;

/// 帧魔数
pub const FRAME_MAGIC: [u8; 2] = *b"NY";
/// 帧版本（v2 起带方向/序号/连接标识 AAD）
pub const FRAME_VERSION: u8 = 0x02;
/// 方向标签：client → server
pub const DIR_C2S: u8 = 0x00;
/// 方向标签：server → client
pub const DIR_S2C: u8 = 0x01;
/// 固定帧头长度 = magic(2) + ver(1) + dir(1) + seq(8) + chan_id(16)
pub const HEADER_LEN: usize = 28;
/// 帧头 MAC 长度
pub const MAC_LEN: usize = 32;

/// 连接角色：决定本端发送/接收帧的方向标签
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// 发起方（node 主动拨号）
    Client,
    /// 接受方（relay 监听端口）
    Server,
}

impl Role {
    /// 本端发送帧使用的方向标签
    #[must_use]
    pub const fn send_dir(self) -> u8 {
        match self {
            Self::Client => DIR_C2S,
            Self::Server => DIR_S2C,
        }
    }

    /// 本端只接受这个方向标签的帧（对端方向）
    #[must_use]
    pub const fn recv_dir(self) -> u8 {
        match self {
            Self::Client => DIR_S2C,
            Self::Server => DIR_C2S,
        }
    }
}

fn keyed_hash(key: &[u8; 32], data: &[u8]) -> Result<[u8; 32], PqcError> {
    let hk = HashKey::from(*key);
    GenericHash::<32, 32>::hash::<[u8; 32], _, _>(data, Some(&hk))
        .map_err(|e| PqcError::Crypto(format!("传输层 MAC 计算失败: {e:?}")))
}

/// 一条连接上的传输密钥 + 方向 + 单调序号 + 连接标识
///
/// 计数器用原子量，因此可以放进 `Arc` 在读写两个任务间共享，
/// 也允许 `&Channel` 直接透传（无需 `&mut`）。
pub struct Channel {
    key: [u8; 32],
    mac_key: [u8; 32],
    channel_id: [u8; 16],
    role: Role,
    send_seq: AtomicU64,
    recv_seq: AtomicU64,
    rejected_frames: AtomicU64,
}

impl Channel {
    /// 以发起方角色创建通道
    #[must_use]
    pub fn client(key: &[u8; 32]) -> Self {
        Self::with_role(key, Role::Client)
    }

    /// 以接受方角色创建通道
    #[must_use]
    pub fn server(key: &[u8; 32]) -> Self {
        Self::with_role(key, Role::Server)
    }

    /// 按指定角色创建通道
    ///
    /// # Panics
    ///
    /// 仅当 BLAKE2b 派生失败（密钥长度恒定合法，实际不会发生）时 panic。
    #[must_use]
    pub fn with_role(key: &[u8; 32], role: Role) -> Self {
        let mac_key = keyed_hash(key, b"nyarl-transport-aad-key-v2")
            .expect("keyed blake2b with 32-byte key cannot fail");
        let full_id = keyed_hash(key, b"nyarl-transport-chan-id-v2")
            .expect("keyed blake2b with 32-byte key cannot fail");
        let mut channel_id = [0u8; 16];
        channel_id.copy_from_slice(&full_id[..16]);
        Self {
            key: *key,
            mac_key,
            channel_id,
            role,
            send_seq: AtomicU64::new(0),
            recv_seq: AtomicU64::new(0),
            rejected_frames: AtomicU64::new(0),
        }
    }

    /// 本端角色
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// 连接标识（由传输密钥派生，两端一致；写进每一帧的 AAD）
    #[must_use]
    pub const fn channel_id(&self) -> [u8; 16] {
        self.channel_id
    }

    /// 下一个将要使用的发送序号
    #[must_use]
    pub fn next_send_seq(&self) -> u64 {
        self.send_seq.load(Ordering::SeqCst)
    }

    /// 期望收到的下一个序号
    #[must_use]
    pub fn expected_recv_seq(&self) -> u64 {
        self.recv_seq.load(Ordering::SeqCst)
    }

    /// 因方向/序号/连接标识/MAC 不符而被拒绝的帧数
    #[must_use]
    pub fn rejected_frames(&self) -> u64 {
        self.rejected_frames.load(Ordering::SeqCst)
    }

    fn reject(&self, detail: impl std::fmt::Display) -> PqcError {
        let count = self.rejected_frames.fetch_add(1, Ordering::SeqCst) + 1;
        PqcError::Crypto(format!("传输层拒绝帧（累计 {count}）: {detail}"))
    }

    fn header(&self, seq: u64) -> [u8; HEADER_LEN] {
        let mut hdr = [0u8; HEADER_LEN];
        hdr[0..2].copy_from_slice(&FRAME_MAGIC);
        hdr[2] = FRAME_VERSION;
        hdr[3] = self.role.send_dir();
        hdr[4..12].copy_from_slice(&seq.to_be_bytes());
        hdr[12..28].copy_from_slice(&self.channel_id);
        hdr
    }

    fn frame_mac(&self, header: &[u8], nonce: &[u8; 24], len: u32, ct: &[u8]) -> Result<[u8; 32], PqcError> {
        let mut mac_input =
            Vec::with_capacity(header.len() + 24 + 4 + ct.len());
        mac_input.extend_from_slice(header);
        mac_input.extend_from_slice(nonce);
        mac_input.extend_from_slice(&len.to_le_bytes());
        mac_input.extend_from_slice(ct);
        keyed_hash(&self.mac_key, &mac_input)
    }
}

/// 加密并发送整个帧
/// 帧格式: [magic:2][ver:1][dir:1][seq:8][chan:16][nonce:24][len:4][ct][mac:32]
///
/// # Errors
///
/// 加密或发送失败时返回错误。
pub async fn send<W: tokio::io::AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    chan: &Channel,
    data: &[u8],
) -> Result<(), PqcError> {
    let k = Key::from(chan.key);
    let nonce = Nonce::generate();
    let boxed = DryocSecretBox::encrypt_to_vecbox(data, &nonce, &k)?;
    let ct = boxed.to_vec();
    let frame_len =
        u32::try_from(ct.len()).map_err(|_e| PqcError::Crypto("frame too large".into()))?;
    let seq = chan.send_seq.load(Ordering::SeqCst);
    let header = chan.header(seq);
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(nonce.as_ref());
    let mac = chan.frame_mac(&header, &nonce_bytes, frame_len, &ct)?;

    // 整帧在本地拼好后一次写出：逐段 write_all 会让小帧被 Nagle/延迟确认切成多个
    // TCP 段，拼成一次写则一帧只产生一次 write 调用（512 KiB 文件分块也只分配一次）。
    // 字节顺序与逐段写完全相同：[header][nonce][len][ct][mac]。
    let mut frame = Vec::with_capacity(HEADER_LEN + 24 + 4 + ct.len() + MAC_LEN);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&nonce_bytes);
    frame.extend_from_slice(&frame_len.to_le_bytes());
    frame.extend_from_slice(&ct);
    frame.extend_from_slice(&mac);

    writer.write_all(&frame).await?;
    chan.send_seq.store(seq.wrapping_add(1), Ordering::SeqCst);
    Ok(())
}

/// 接收并解密一个完整帧
/// 帧格式: [magic:2][ver:1][dir:1][seq:8][chan:16][nonce:24][len:4][ct][mac:32]
///
/// # Errors
///
/// 接收或解密失败时返回错误；方向标签、连接标识、序号或帧头 MAC 不符时整帧拒绝。
pub async fn recv<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    chan: &Channel,
) -> Result<Vec<u8>, PqcError> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).await?;
    if header[0..2] != FRAME_MAGIC {
        return Err(chan.reject("帧魔数不符"));
    }
    if header[2] != FRAME_VERSION {
        return Err(chan.reject(format!("帧版本 {} 不受支持", header[2])));
    }
    let dir = header[3];
    if dir != chan.role.recv_dir() {
        return Err(chan.reject(format!(
            "方向标签 0x{dir:02x} 与本端 {:?} 期望的 0x{:02x} 不符",
            chan.role,
            chan.role.recv_dir()
        )));
    }
    let seq = u64::from_be_bytes(
        header[4..12]
            .try_into()
            .map_err(|_e| chan.reject("序号解析失败"))?,
    );
    let expected = chan.recv_seq.load(Ordering::SeqCst);
    if seq != expected {
        return Err(chan.reject(format!("序号 {seq} 与期望 {expected} 不符（重放或失序）")));
    }
    if header[12..28] != chan.channel_id {
        return Err(chan.reject("连接标识不符"));
    }

    let mut nonce_bytes = [0u8; 24];
    reader.read_exact(&mut nonce_bytes).await?;
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes).await?;
    let raw_len = u32::from_le_bytes(len_bytes);
    let ct_len = usize::try_from(raw_len)
        .map_err(|_e| PqcError::Crypto("length overflow".into()))?;
    if ct_len > MAX_FRAME_SIZE {
        return Err(PqcError::Network(format!(
            "帧大小 {ct_len} 超过上限 {MAX_FRAME_SIZE}"
        )));
    }
    let mut ct = vec![0u8; ct_len];
    reader.read_exact(&mut ct).await?;
    let mut mac = [0u8; MAC_LEN];
    reader.read_exact(&mut mac).await?;

    let expected_mac = chan.frame_mac(&header, &nonce_bytes, raw_len, &ct)?;
    if !bool::from(expected_mac.ct_eq(&mac)) {
        return Err(chan.reject("帧头 MAC 校验失败"));
    }

    let nonce = Nonce::from(nonce_bytes);
    let k = Key::from(chan.key);
    let boxed = DryocSecretBox::from_bytes(&ct)?;
    let plain = boxed
        .decrypt_to_vec(&nonce, &k)
        .map_err(|e| PqcError::Crypto(format!("传输层解密失败: {e:?}")))?;
    chan.recv_seq
        .store(seq.wrapping_add(1), Ordering::SeqCst);
    Ok(plain)
}

/// Create TCP listener (dual-stack IPv6/IPv4), auto-increment port on conflict
///
/// # Errors
///
/// 端口绑定失败时返回错误。
pub async fn bind_tcp(port: u16) -> Result<(tokio::net::TcpListener, u16), std::io::Error> {
    let mut p = port;
    for _ in 0..10 {
        match tokio::net::TcpListener::bind(format!("[::]:{p}")).await {
            Ok(l) => return Ok((l, p)),
            Err(_) => {
                p = p.checked_add(1).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::AddrInUse, "port exhaustion")
                })?;
            }
        }
    }
    // Fallback IPv4 (use incremented p from loop above)
    tokio::net::TcpListener::bind(format!("0.0.0.0:{p}"))
        .await
        .map(|l| (l, p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Channel, Channel) {
        let key = [0x5Au8; 32];
        (Channel::client(&key), Channel::server(&key))
    }

    async fn send_frame(chan: &Channel, data: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        send(&mut buf, chan, data).await.expect("send frame");
        buf
    }

    #[tokio::test]
    async fn roundtrip_both_directions() {
        let (client, server) = pair();
        let up = send_frame(&client, b"hello relay").await;
        let mut up_reader = up.as_slice();
        assert_eq!(
            recv(&mut up_reader, &server).await.expect("server recv"),
            b"hello relay"
        );
        let down = send_frame(&server, b"hello client").await;
        let mut down_reader = down.as_slice();
        assert_eq!(
            recv(&mut down_reader, &client).await.expect("client recv"),
            b"hello client"
        );
        assert_eq!(client.next_send_seq(), 1);
        assert_eq!(server.expected_recv_seq(), 1);
    }

    #[tokio::test]
    async fn c2s_frame_reflected_into_s2c_receiver_is_rejected() {
        let (client, _server) = pair();
        let key = [0x5Au8; 32];
        // 把客户端发出的 c2s 帧原样交给「同样自认为是客户端」的接收端：
        // 方向标签不符，必须在解密前拒绝。
        let reflected_sink = Channel::client(&key);
        let frame = send_frame(&client, b"secret").await;
        let mut reader = frame.as_slice();
        let err = recv(&mut reader, &reflected_sink)
            .await
            .expect_err("reflected c2s frame must be rejected");
        assert!(err.to_string().contains("方向标签"), "unexpected: {err}");
        assert_eq!(reflected_sink.rejected_frames(), 1);
        assert_eq!(reflected_sink.expected_recv_seq(), 0);
    }

    #[tokio::test]
    async fn server_frame_reflected_into_c2s_receiver_is_rejected() {
        let (client, server) = pair();
        let sink = Channel::server(&[0x5Au8; 32]);
        let frame = send_frame(&server, b"secret").await;
        let mut reader = frame.as_slice();
        let err = recv(&mut reader, &sink)
            .await
            .expect_err("reflected s2c frame must be rejected");
        assert!(err.to_string().contains("方向标签"), "unexpected: {err}");
        // 真正的对端方向仍可解开同一帧
        let mut client_reader = frame.as_slice();
        assert_eq!(
            recv(&mut client_reader, &client).await.expect("client recv"),
            b"secret"
        );
    }

    #[tokio::test]
    async fn replayed_sequence_number_is_rejected() {
        let (client, server) = pair();
        let frame = send_frame(&client, b"once").await;
        let mut reader = frame.as_slice();
        assert_eq!(recv(&mut reader, &server).await.expect("first recv"), b"once");

        let mut replay = frame.as_slice();
        let err = recv(&mut replay, &server)
            .await
            .expect_err("replayed frame must be rejected");
        assert!(err.to_string().contains("序号"), "unexpected: {err}");
        assert_eq!(server.rejected_frames(), 1);
        // 被拒绝的帧不推进接收序号
        assert_eq!(server.expected_recv_seq(), 1);
    }

    #[tokio::test]
    async fn out_of_order_sequence_number_is_rejected() {
        let (client, server) = pair();
        let _first = send_frame(&client, b"first").await;
        let second = send_frame(&client, b"second").await;
        // 丢掉 seq=0 的帧，直接把 seq=1 交给接收端：失序必须拒绝
        let mut reader = second.as_slice();
        let err = recv(&mut reader, &server)
            .await
            .expect_err("skipped sequence must be rejected");
        assert!(err.to_string().contains("序号"), "unexpected: {err}");
        assert_eq!(server.expected_recv_seq(), 0);
    }

    #[tokio::test]
    async fn tampered_ciphertext_is_rejected_by_header_mac() {
        let (client, server) = pair();
        let frame = send_frame(&client, b"payload").await;
        let mut tampered = frame.clone();
        // 帧头全部合法（方向/序号/连接标识都对），只改密文：帧头 MAC 必须先发现
        let ct_byte = HEADER_LEN + 24 + 4;
        tampered[ct_byte] ^= 0x01;
        let mut reader = tampered.as_slice();
        let err = recv(&mut reader, &server)
            .await
            .expect_err("tampered ciphertext must be rejected");
        assert!(err.to_string().contains("MAC"), "unexpected: {err}");
        assert_eq!(server.expected_recv_seq(), 0);
    }

    #[tokio::test]
    async fn frame_from_another_channel_is_rejected() {
        let (client, _server) = pair();
        let other = Channel::server(&[0x11u8; 32]);
        let frame = send_frame(&client, b"other room").await;
        let mut reader = frame.as_slice();
        let err = recv(&mut reader, &other)
            .await
            .expect_err("foreign channel frame must be rejected");
        assert!(err.to_string().contains("连接标识"), "unexpected: {err}");
        assert_eq!(other.rejected_frames(), 1);
    }

    #[tokio::test]
    async fn duplicate_frame_with_same_key_and_seq_cannot_replay_across_directions() {
        let (client, server) = pair();
        // 同一把密钥、同一个序号，但方向不同：两个方向的帧互不通用
        let up = send_frame(&client, b"up").await;
        let down = send_frame(&server, b"down").await;
        let mut r1 = up.as_slice();
        assert_eq!(recv(&mut r1, &server).await.expect("up"), b"up");
        let mut r2 = down.as_slice();
        assert_eq!(recv(&mut r2, &client).await.expect("down"), b"down");
    }

    #[tokio::test]
    async fn oversized_frame_length_is_rejected_before_allocating() {
        let (_client, server) = pair();
        let mut header = [0u8; HEADER_LEN];
        header[0..2].copy_from_slice(&FRAME_MAGIC);
        header[2] = FRAME_VERSION;
        header[3] = server.role().recv_dir();
        header[4..12].copy_from_slice(&0u64.to_be_bytes());
        header[12..28].copy_from_slice(&server.channel_id());
        let mut wire = header.to_vec();
        wire.extend_from_slice(&[0u8; 24]);
        wire.extend_from_slice(&u32::try_from(MAX_FRAME_SIZE + 1).unwrap().to_le_bytes());
        let mut reader = wire.as_slice();
        let err = recv(&mut reader, &server)
            .await
            .expect_err("oversized frame must be rejected");
        assert!(err.to_string().contains("超过上限"), "unexpected: {err}");
    }

    /// 记录每次 write 的写入器：用来断言「一帧只发一次」。
    #[derive(Default)]
    struct RecordingWriter {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }

    impl tokio::io::AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes.push(buf.to_vec());
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.flushes += 1;
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// 一帧必须只写一次，且字节布局与逐段写时逐字节相同：
    /// [magic:2][ver:1][dir:1][seq:8][chan:16][nonce:24][len:4][ct][mac:32]，
    /// MAC 覆盖 header|nonce|len(LE)|ct。
    #[tokio::test]
    async fn frame_is_written_once_and_bytes_match_the_wire_layout() {
        let (client, server) = pair();
        let payload = b"one segment per frame".to_vec();
        let mut sink = RecordingWriter::default();
        send(&mut sink, &client, &payload).await.expect("send frame");

        assert_eq!(sink.writes.len(), 1, "一帧必须只调用一次 write");
        assert_eq!(sink.flushes, 0, "send 不应额外 flush");

        let frame = &sink.writes[0];
        assert_eq!(&frame[0..2], &FRAME_MAGIC);
        assert_eq!(frame[2], FRAME_VERSION);
        assert_eq!(frame[3], DIR_C2S);
        assert_eq!(u64::from_be_bytes(frame[4..12].try_into().unwrap()), 0);
        assert_eq!(&frame[12..28], &client.channel_id());

        let nonce: [u8; 24] = frame[HEADER_LEN..HEADER_LEN + 24].try_into().unwrap();
        let len_off = HEADER_LEN + 24;
        let raw_len: [u8; 4] = frame[len_off..len_off + 4].try_into().unwrap();
        let ct_len = usize::try_from(u32::from_le_bytes(raw_len)).unwrap();
        let ct = &frame[len_off + 4..len_off + 4 + ct_len];
        let mac = &frame[len_off + 4 + ct_len..];
        assert_eq!(mac.len(), MAC_LEN, "帧尾必须是 32 字节 MAC");
        assert_eq!(frame.len(), HEADER_LEN + 24 + 4 + ct_len + MAC_LEN);

        // MAC 与旧实现同一算法、同一覆盖范围（header|nonce|len|ct）
        let expected_mac = client
            .frame_mac(&frame[..HEADER_LEN], &nonce, u32::from_le_bytes(raw_len), ct)
            .expect("mac");
        assert_eq!(mac, expected_mac.as_slice());

        // 接收端按同一格式逐段解析必须能解开同一份字节
        let mut reader = frame.as_slice();
        assert_eq!(
            recv(&mut reader, &server).await.expect("server recv"),
            payload
        );
        assert_eq!(client.next_send_seq(), 1);
    }

    /// 512 KiB 文件分块（真实 file-chunk 尺寸）同样一帧一次写出，recv 能完整读回。
    #[tokio::test]
    async fn large_chunk_frame_is_written_once() {
        let (client, server) = pair();
        let payload = vec![0xA5u8; 512 * 1024];
        let mut sink = RecordingWriter::default();
        send(&mut sink, &client, &payload)
            .await
            .expect("send large frame");
        assert_eq!(sink.writes.len(), 1, "512 KiB 分块也必须只写一次");
        assert!(sink.writes[0].len() >= payload.len());
        let mut reader = sink.writes[0].as_slice();
        assert_eq!(
            recv(&mut reader, &server).await.expect("recv large frame"),
            payload
        );
    }

    /// 真流上（tokio duplex）：一帧一次写，对端 recv 一次读完整帧。
    #[tokio::test]
    async fn frame_survives_a_real_stream_with_a_single_write() {
        let (client, server) = pair();
        let payload = vec![0x3Cu8; 4096];
        let (mut near, mut far) = tokio::io::duplex(128 * 1024);
        let to_send = payload.clone();
        let writer = tokio::spawn(async move {
            send(&mut near, &client, &to_send)
                .await
                .expect("send over duplex");
        });
        let got = recv(&mut far, &server).await.expect("recv over duplex");
        writer.await.expect("writer task");
        assert_eq!(got, payload);
    }
}

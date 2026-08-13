//! 流传输加密 — [nonce:24][len:4][ciphertext]
//!
//! 使用 XChaCha20-Poly1305（通过 DryocSecretBox）加密传输层数据。
//! 统一 node.rs 和 relay.rs 中重复的实现。

use crate::error::PqcError;
use dryoc::dryocbox::NewByteArray;
use dryoc::dryocsecretbox::{DryocSecretBox, Key, Nonce};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// 最大帧大小（1MB）
/// 为防止内存耗尽攻击，单帧上限为 1MB
pub const MAX_FRAME_SIZE: usize = 1_048_576;

/// 加密并发送整个帧
/// 帧格式: [nonce:24][len:4][ciphertext]
///
/// # Errors
///
/// 加密或发送失败时返回错误。
pub async fn send<W: tokio::io::AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    key: &[u8; 32],
    data: &[u8],
) -> Result<(), PqcError> {
    let k = Key::from(*key);
    let nonce = Nonce::generate();
    let boxed = DryocSecretBox::encrypt_to_vecbox(data, &nonce, &k);
    let ct = boxed.to_vec();
    writer.write_all(nonce.as_ref()).await?;
    let frame_len =
        u32::try_from(ct.len()).map_err(|_e| PqcError::Crypto("frame too large".into()))?;
    writer.write_all(&frame_len.to_le_bytes()).await?;
    writer.write_all(&ct).await?;
    Ok(())
}

/// 接收并解密一个完整帧
/// 帧格式: [nonce:24][len:4][ciphertext]
///
/// # Errors
///
/// 接收或解密失败时返回错误。
pub async fn recv<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    key: &[u8; 32],
) -> Result<Vec<u8>, PqcError> {
    let mut nonce_bytes = [0u8; 24];
    reader.read_exact(&mut nonce_bytes).await?;
    let nonce = Nonce::from(nonce_bytes);
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes).await?;
    let ct_len = usize::try_from(u32::from_le_bytes(len_bytes))
        .map_err(|_e| PqcError::Crypto("length overflow".into()))?;
    if ct_len > MAX_FRAME_SIZE {
        return Err(PqcError::Network(format!(
            "帧大小 {ct_len} 超过上限 {MAX_FRAME_SIZE}"
        )));
    }
    let mut ct = vec![0u8; ct_len];
    reader.read_exact(&mut ct).await?;
    let k = Key::from(*key);
    let boxed = DryocSecretBox::from_bytes(&ct)?;
    boxed
        .decrypt_to_vec(&nonce, &k)
        .map_err(|e| PqcError::Crypto(format!("传输层解密失败: {e:?}")))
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

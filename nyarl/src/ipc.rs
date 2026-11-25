//! IPC 模块：主进程与聊天子进程之间的 localhost TCP 通信
//!
//! 协议：4 字节 LE 长度前缀 + JSON 消息体

pub mod mirror;
pub mod proto;
pub mod semantic;
pub mod token;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// 子进程 → 主进程
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum IpcToParent {
    #[serde(rename = "hello")]
    Hello { target: String },
    #[serde(rename = "send")]
    Send { text: String },
    #[serde(rename = "toolbar")]
    Toolbar { action: String },
    #[serde(rename = "close")]
    Close,
}

/// 主进程 → 子进程
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum IpcToChild {
    #[serde(rename = "history")]
    History { msgs: Vec<crate::app::Message> },
    #[serde(rename = "msg")]
    Msg {
        sender: String,
        text: String,
        time: String,
    },
    #[serde(rename = "system")]
    System { text: String },
    #[serde(rename = "title")]
    Title { name: String },
    #[serde(rename = "shutdown")]
    Shutdown,
}

/// 读取一帧（4 字节 LE 长度 + 数据）
pub async fn read_frame(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("read len: {e}"))?;
    let len = usize::try_from(u32::from_le_bytes(len_buf)).unwrap_or(0);
    if len > 1_000_000 {
        return Err(format!("frame too large: {len}"));
    }
    let mut data = vec![0u8; len];
    stream
        .read_exact(&mut data)
        .await
        .map_err(|e| format!("read data: {e}"))?;
    Ok(data)
}

/// 写入一帧（4 字节 LE 长度 + 数据）
pub async fn write_frame(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    data: &[u8],
) -> Result<(), String> {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    stream
        .write_all(&len.to_le_bytes())
        .await
        .map_err(|e| format!("write len: {e}"))?;
    stream
        .write_all(data)
        .await
        .map_err(|e| format!("write data: {e}"))?;
    Ok(())
}

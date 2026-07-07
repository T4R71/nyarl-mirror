use thiserror::Error;

#[derive(Error, Debug)]
pub enum PqcError {
    #[error("加密错误: {0}")]
    Crypto(String),
    #[error("I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("格式错误: {0}")]
    Format(String),
    #[error("网络错误: {0}")]
    Network(String),
    #[error("存储错误: {0}")]
    Storage(String),
    #[error("握手错误: {0}")]
    Handshake(String),
    #[error("密码错误或密钥文件损坏")]
    BadPassphrase,
    #[error("口令未解锁")]
    Locked,
}

impl From<dryoc::Error> for PqcError {
    fn from(e: dryoc::Error) -> Self {
        Self::Crypto(e.to_string())
    }
}

impl From<sled::Error> for PqcError {
    fn from(e: sled::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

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
    #[error("口令未解锁")]
    Locked,
}

impl From<dryoc::Error> for PqcError {
    fn from(e: dryoc::Error) -> Self {
        Self::Crypto(e.to_string())
    }
}

impl From<fjall::Error> for PqcError {
    fn from(e: fjall::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::PqcError;

    #[test]
    fn network_display_preserves_prefix_and_message() {
        let error = PqcError::Network("连接超时".to_owned());

        assert_eq!(error.to_string(), "网络错误: 连接超时");
    }

    #[test]
    fn format_display_preserves_prefix_and_message() {
        let error = PqcError::Format("无效数据".to_owned());

        assert_eq!(error.to_string(), "格式错误: 无效数据");
    }
}

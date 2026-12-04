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

impl PqcError {
    /// 给用户看的原因类别。不带内部细节，只说哪一类失败。
    #[cfg(test)]
    #[must_use]
    const fn category(&self) -> &'static str {
        match self {
            Self::Crypto(_) => "加密校验失败",
            Self::Io(_) => "读写失败",
            Self::Format(_) => "格式不符",
            Self::Network(_) => "网络异常",
            Self::Storage(_) => "存储异常",
            Self::Handshake(_) => "握手失败",
            Self::Locked => "口令未解锁",
        }
    }
}

impl From<dryoc::Error> for PqcError {
    fn from(e: dryoc::Error) -> Self {
        Self::Crypto(e.to_string())
    }
}

// fjall 只是桌面端的本地库依赖；移动端（Android / iOS）没有它。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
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

    #[test]
    fn category_names_the_failure_class_without_internals() {
        assert_eq!(PqcError::Crypto("x".to_owned()).category(), "加密校验失败");
        assert_eq!(PqcError::Format("x".to_owned()).category(), "格式不符");
        assert_eq!(
            PqcError::Crypto("secret detail".to_owned()).category(),
            "加密校验失败"
        );
    }
}

//! Tor 网络支持 — 嵌入 Arti Tor 客户端（无需外部安装 Tor）
//! 启动: nyarl --tor
//! Bridge 配置在设置面板中填写，格式: obfs4 IP:PORT FINGERPRINT cert=... iat-mode=0

use arti_client::{TorClient, TorClientConfig, DataStream};
use tor_rtcompat::PreferredRuntime;
use std::sync::OnceLock;

/// Tor 模式文件大小上限 (1 MB)
pub const TOR_MAX_FILE_SIZE: u64 = 1_048_576;

static TOR_CLIENT: OnceLock<std::sync::Arc<TorClient<PreferredRuntime>>> = OnceLock::new();

/// 初始化 Tor 客户端
/// bridge: 可选的 obfs4 网桥行，如 "obfs4 1.2.3.4:1234 FINGERPRINT cert=... iat-mode=0"
///
/// # Errors
///
/// 连接或解析失败时返回错误。
pub async fn init_tor_client(bridge: Option<&str>) -> Result<(), String> {
    let mut builder = TorClientConfig::builder();

    if let Some(line) = bridge {
        if !line.is_empty() {
            let b: tor_guardmgr::bridge::BridgeConfigBuilder = line
                .parse()
                .map_err(|e| format!("网桥格式无效: {e}"))?;
            builder.bridges().bridges().push(b);
        }
    }

    let config = builder.build().map_err(|e| format!("Tor 配置错误: {e}"))?;
    let client = TorClient::builder()
        .config(config)
        .create_bootstrapped()
        .await
        .map_err(|e| format!("Tor 引导失败: {e}"))?;

    TOR_CLIENT.set(client).map_err(|_e| "Tor 已初始化".to_owned())?;
    Ok(())
}

/// 获取 Tor 客户端引用
pub fn get_tor_client() -> Option<&'static std::sync::Arc<TorClient<PreferredRuntime>>> {
    TOR_CLIENT.get()
}

/// 通过 Arti Tor 连接到目标地址
///
/// # Errors
///
/// 连接或解析失败时返回错误。
pub async fn arti_connect(host: &str, port: u16) -> Result<DataStream, String> {
    let client = TOR_CLIENT.get().ok_or("Tor 客户端未初始化")?;
    let stream = client
        .connect((host, port))
        .await
        .map_err(|e| format!("Tor 连接失败: {e}"))?;
    Ok(stream)
}

/// 解析目标地址为 (host, port)
///
/// # Errors
///
/// 连接或解析失败时返回错误。
pub fn parse_host_port(target: &str) -> Result<(&str, u16), String> {
    if let Some(bracket_end) = target.rfind("]:") {
        let host = &target[1..bracket_end];
        let after_bracket = bracket_end.checked_add(2).ok_or("地址格式无效")?;
        let port: u16 = target.get(after_bracket..).ok_or("地址截断")?.parse().map_err(|_e| "端口无效".to_owned())?;
        return Ok((host, port));
    }
    if let Some(colon) = target.rfind(':') {
        let host = &target[..colon];
        let after_colon = colon.checked_add(1).ok_or("地址格式无效")?;
        let port: u16 = target.get(after_colon..).ok_or("地址截断")?.parse().map_err(|_e| "端口无效".to_owned())?;
        return Ok((host, port));
    }
    Ok((target, 9000))
}

/// 检查 Tor 客户端是否已就绪
pub fn is_tor_ready() -> bool {
    get_tor_client().is_some()
}

/// 统一连接入口：根据 `use_tor` 决定走 Arti Tor 还是 TCP。
/// 返回 boxed stream。
///
/// # Errors
///
/// 连接或解析失败时返回错误。
pub async fn connect_with_tor(
    host: &str,
    port: u16,
    use_tor: bool,
) -> Result<Box<dyn crate::network::node::AsyncStream>, String> {
    if use_tor {
        let client = get_tor_client().ok_or("Tor 客户端未初始化，请先配置网桥")?;
        let stream = client
            .connect((host, port))
            .await
            .map_err(|e| format!("Tor 连接失败: {e}"))?;
        Ok(Box::new(stream))
    } else {
        let stream = tokio::net::TcpStream::connect(format!("{host}:{port}"))
            .await
            .map_err(|e| format!("TCP 连接失败: {e}"))?;
        Ok(Box::new(stream))
    }
}


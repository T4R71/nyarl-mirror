pub mod mailbox;
pub mod node;
pub mod relay;
pub mod secure;
pub mod tls;
pub mod tor;
pub mod transport;

/// 本机可被直连的地址列表（`ip:port`），只含本地网卡上的直接可路由地址。
///
/// 不做任何外网探测：只看本机网卡。拿不到地址时返回空列表，调用方就不带直连地址。
#[must_use]
pub fn local_direct_endpoints(listen_port: u16) -> Vec<String> {
    if listen_port == 0 {
        return Vec::new();
    }
    let mut endpoints = Vec::with_capacity(4);
    if let Some(v4) = crate::store::config::my_ipv4() {
        endpoints.push(format!("{v4}:{listen_port}"));
    }
    for v6 in crate::store::config::my_ipv6_all() {
        endpoints.push(format!("[{v6}]:{listen_port}"));
    }
    endpoints
}

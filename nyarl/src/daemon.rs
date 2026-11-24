//! 常驻进程（nyarl-daemon）与前端侧的连接封装。
//!
//! 拆分布局：网络、加密、存储与应用状态机都在 daemon 里；前端（TUI）只把输入事件
//! 送过去、把 daemon 回推的状态快照渲染出来。

pub mod client;
pub mod server;

/// 指定端口的 daemon 数据目录（与旧版 `main.rs` 的约定一致）
#[must_use]
pub fn data_dir_for_port(port: u16) -> String {
    format!("./nyarl-data-{port}")
}

#![allow(clippy::cargo_common_metadata)]
#![allow(clippy::multiple_crate_versions)]

// 桌面端整块模块：账号库、Tor 启动器、窗口工具包都只在这里。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod auth;
pub mod brand;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod crypto;
pub mod debug;
pub mod error;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod network;
pub mod room_protocol;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod ui;

mod basename;
mod file_permissions;
pub mod transport_policy;

// 移动端（Android / iOS）链接同一套 live-room 实现，没有桌面守护进程、账号数据库、
// Tor 启动器与窗口工具包，只用下面这组模块替身。
#[cfg(target_os = "android")]
mod android;
// iOS 骨架：同一套 live-room 实现，导出 C ABI（Swift 壳经静态库调用）。
#[cfg(target_os = "ios")]
mod ios;
#[cfg(any(target_os = "android", target_os = "ios"))]
mod auth {
    pub(crate) mod time;
}
#[cfg(any(target_os = "android", target_os = "ios"))]
mod crypto {
    #[path = "kdf/room.rs"]
    pub(crate) mod kdf;
    pub(crate) mod mls_group;
    pub(crate) mod mls_signer;
    pub(crate) mod pq_kem;
    pub(crate) mod sealed_box;
}
#[cfg(any(target_os = "android", target_os = "ios"))]
mod network {
    pub(crate) mod board;
    pub(crate) mod endpoint;
    pub(crate) mod secure;
    pub(crate) mod tls;
}

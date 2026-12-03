#![allow(clippy::cargo_common_metadata)]
#![allow(clippy::multiple_crate_versions)]

#[cfg(not(target_os = "android"))]
pub mod auth;
pub mod brand;
#[cfg(not(target_os = "android"))]
pub mod crypto;
pub mod debug;
pub mod error;
#[cfg(not(target_os = "android"))]
pub mod network;
pub mod room_protocol;
#[cfg(not(target_os = "android"))]
pub mod ui;

mod basename;
mod file_permissions;
pub mod transport_policy;

// The Android client links the same live-room implementation, without the desktop
// daemon, account database, Tor launcher, or windowing toolkit.
#[cfg(target_os = "android")]
mod android;
// iOS 骨架：同一套 live-room 实现，导出 C ABI（Swift 壳经静态库调用）。
#[cfg(target_os = "ios")]
mod ios;
#[cfg(target_os = "android")]
mod auth {
    pub(crate) mod time;
}
#[cfg(target_os = "android")]
mod crypto {
    #[path = "kdf/room.rs"]
    pub(crate) mod kdf;
    pub(crate) mod mls_group;
    pub(crate) mod mls_signer;
    pub(crate) mod pq_kem;
    pub(crate) mod sealed_box;
}
#[cfg(target_os = "android")]
mod network {
    pub(crate) mod board;
    pub(crate) mod endpoint;
    pub(crate) mod secure;
    pub(crate) mod tls;
}

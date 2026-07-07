# Nyarl v3.0.0 — 后量子加密 P2P 聊天应用

Rust Edition 2021 | ML-KEM-1024 + X25519 + MLS + Tor

## 模块结构

src/
├── main.rs        # 入口：模式选择、初始化、TUI
├── lib.rs         # 库根
├── error.rs       # PqcError 枚举
├── format.rs      # 邀请码/创建码解析
├── debug.rs       # 调试日志
├── crypto/        # 加密层（11文件）
├── network/       # 网络层（tor/transport/secure + node/子模块 + relay/子模块）
├── service/       # 服务层（connect/room/file/invite/storage_trait/transfer）
├── store/         # 存储层（config/storage/history）
├── auth/          # 认证层（passphrase/time/tpm）
├── ui/            # UI层（chat/rooms/dialogs/login/onboarding/chat_window/theme/l10n + term/子模块）
├── app/           # 应用层（types/runtime/events/helpers/commands）
└── ipc/           # IPC（mod/server）

## 中继架构

network/relay/
├── manager.rs   # 管理进程 port 9000 + CLI
├── room.rs      # 房间管理 handler
├── file.rs      # 文件存储 handler
├── crypto.rs    # 中继加密 + 持久化
└── protocol.rs  # 协议常量 0x10-0x1E

## 构建

cd nyarl && cargo check --bin nyarl
cargo build --release --bin nyarl
cargo test

## 约定

- 不考虑向后兼容
- crypto/ 修改需预审
- parking_lot::Mutex

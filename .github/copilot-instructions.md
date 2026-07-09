# Nyarl v3.0.0 — 后量子加密 P2P 聊天应用

Rust Edition 2021 | ML-KEM-1024 + X25519 + MLS + Tor

## 模块结构

src/
├── main.rs / cli.rs / lib.rs / error.rs / format.rs / debug.rs
├── crypto/        # 10 文件 + 根 crypto.rs
├── network/       # tor transport secure tls node relay
├── service/       # connect room file invite storage_trait transfer
├── store/         # config history storage 基于 Fjall keyspace
├── auth/          # passphrase recovery time tpm
├── ui/            # chat rooms dialogs login onboarding chat_window l10n term
├── app/           # commands events helpers lock runtime setup types
└── ipc/           # mod server

## 中继架构

network/relay/
├── manager.rs   # 管理进程 默认 9000
├── room.rs      # 房间 handler
├── file.rs      # 文件 handler
├── crypto.rs    # relay 密钥 派生 持久化 包装
└── protocol.rs  # 协议常量 0x10-0x1E

补充：

- `network/tls.rs` 提供 TLS pinned 校验
- relay 外层 TLS pinned 内层 `relay_ecd_h` + XChaCha20-Poly1305 帧
- 创建码/邀请码必须带 `tls-<64hex>`
- 应用存储使用 `fjall_db` `OptimisticTxDatabase`
- 应用 keyspace：`auth` `config` `rooms` `history` `notes` `peers`
- relay 独立 `RelayDb` keyspace：`relay`

## 构建

cd nyarl && cargo check --bin nyarl
cargo build --bin nyarl
cargo build --release --bin nyarl
cargo test

## Driver

- 默认非性能组 `A-M` 共 126 项
- 可选性能组 `P` 共 9 项
- 不要声称 `A-M` 已全量验证 除非实际跑过
- 当前仓库记忆中的最近验证：2026-07-09 `K 6/6` `L 2/2` `M 4/4`

## 约定

- 不考虑向后兼容
- `crypto/` 修改需预审
- `parking_lot::Mutex`
- 一切以当前源码实际状态为准 不确定写待确认

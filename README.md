     # Nyarl — 后量子加密 P2P 聊天应用 v3.0.0

Rust Edition 2021 | ML-KEM-1024 + X25519 + MLS + Tor

## 项目结构

```
i:\K\
├── README.md
├── opencode.json
├── .github/copilot-instructions.md
├── nyarl/                       # Rust 项目
│   ├── Cargo.toml
│   ├── auto-test.ps1            # 自动构建+测试脚本
│   └── src/
│       ├── main.rs              # 入口：4 种运行模式（TUI/chat-window/room-process/relay-server）
│       ├── lib.rs               # 库根（11 行：纯模块声明）
│       ├── error.rs             # PqcError 枚举（9 变体）
│       ├── format.rs            # 邀请码/创建码编解码
│       ├── debug.rs             # 调试日志（nyarl.log）
│       │
│       ├── crypto.rs            # 模块根：X25519 标量/密钥对生成
│       ├── crypto/              # 加密层（10 文件）
│       │   ├── identity.rs      # Ed25519 身份密钥 + peer_id + 安全码
│       │   ├── prekey.rs        # 预密钥池 ML-KEM-1024 + X25519（上限 1000）
│       │   ├── handshake.rs     # PQ KEM + ECDH 双密钥协商（initiate/complete）
│       │   ├── ratchet.rs       # DH+对称+PQ 三层棘轮 + 重放保护滑动窗口
│       │   ├── message.rs       # 有线消息序列化（MessageHeader/MessageBody）
│       │   ├── mls_group.rs     # MLS (RFC 9420) 群组加密 + 邀请策略
│       │   ├── sealed_box.rs    # 统一 [nonce:24][ct] XChaCha20-Poly1305 封装
│       │   ├── kdf.rs           # HKDF-SHA256 统一密钥派生 + peer_id
│       │   ├── pq_kem.rs        # ML-KEM-1024 封装/解封装
│       │   └── file_integrity.rs # Merkle 树 + 根哈希 + 逐块验证
│       │
│       ├── network.rs           # 模块根
│       ├── network/             # 网络层（12 文件）
│       │   ├── tor.rs           # Arti Tor 客户端（嵌入式，无需外部安装）
│       │   ├── transport.rs     # 流加密帧 [nonce:24][len:4][ct] + bind_tcp
│       │   ├── secure.rs        # SecureBuf: mlock + guard-page + zeroize
│       │   ├── node.rs          # P2PNode: spawn() + run() 主循环
│       │   ├── node/
│       │   │   ├── types.rs     # UserMsg / NetEvent / NetCmd / AsyncStream trait
│       │   │   ├── inbound.rs   # TCP accept → ECDH → handshake → session
│       │   │   ├── outbound.rs  # connect → ECDH → handshake → session
│       │   │   ├── session.rs   # 双向棘轮会话 spawn
│       │   │   ├── room_reader.rs # 房间长连接读取 + 自动重连
│       │   │   └── wire.rs      # PreKeyBundle 序列化
│       │   └── relay/           # 中继服务
│       │       ├── mod.rs       # 公共客户端 API + RelayCtx
│       │       ├── manager.rs   # 管理进程 (port 9000) + CLI
│       │       ├── room.rs      # 房间 CRUD + 消息 + 密钥轮换
│       │       ├── file.rs      # 文件上传/下载/列表/断点续传
│       │       ├── crypto.rs    # ECDH + 帧加密 + RoomConfig 持久化
│       │       └── protocol.rs  # 协议常量 0x10-0x1E + 状态字节
│       │
│       ├── service.rs           # 模块根
│       ├── service/             # 服务层（6 文件）
│       │   ├── connect.rs       # /connect 命令：邀请码/房间码解析
│       │   ├── room.rs          # MLS 群聊：创建/加入/消息/邀请
│       │   ├── file.rs          # 文件发送：分块 + Merkle 验证
│       │   ├── invite.rs        # 1v1 邀请码生成
│       │   ├── storage_trait.rs # FileStorage trait + LocalFileStorage
│       │   └── transfer.rs      # FileTransfer trait + LocalFileTransfer + RelayFileTransfer
│       │
│       ├── store.rs             # 模块根
│       ├── store/               # 存储层（3 文件）
│       │   ├── config.rs        # AppConfig + 全局原子变量 + sled 持久化
│       │   ├── storage.rs       # AppStorage: 身份种子加密存储（v2 含 MAC）
│       │   └── history.rs       # 聊天历史增量加密存储（每房间独立 HKDF 派生）
│       │
│       ├── auth.rs              # 模块根
│       ├── auth/                # 认证层（3 文件）
│       │   ├── passphrase.rs    # Argon2id 64MiB/6iter KDF + 阶梯锁定（6-12+次）
│       │   ├── time.rs          # HTTPS Date header 可信时间验证
│       │   └── tpm.rs           # Windows NCrypt TPM 硬件密钥（28 unsafe FFI）
│       │
│       ├── ui.rs                # 模块根
│       ├── ui/                  # 终端 UI / ratatui（11 文件）
│       │   ├── chat.rs          # 消息列表 + 工具栏渲染
│       │   ├── rooms.rs         # 房间列表渲染
│       │   ├── dialogs.rs       # 设置/弹窗/文件列表/安全码 渲染
│       │   ├── login.rs         # 登录界面（密码/密钥文件）
│       │   ├── onboarding.rs    # 首次引导（5 步：语言→昵称→认证→偏好→确认）
│       │   ├── chat_window.rs   # 独立聊天子进程 TUI（IPC 连接 + 工具栏）
│       │   ├── fake_log.rs      # 装饰性假日志（启动动画）
│       │   ├── clickable_list.rs # 可点击列表组件
│       │   ├── theme.rs         # 颜色常量
│       │   ├── l10n.rs          # 中/英国际化（巨型 match）
│       │   └── term/            # 主 TUI
│       │       ├── mod.rs       # run_tui 主循环（50ms tick + IPC poll）
│       │       ├── state.rs     # TuiState（40+ 字段）
│       │       ├── input.rs     # 键盘事件处理
│       │       ├── mouse.rs     # 鼠标事件处理
│       │       └── layout.rs    # 布局渲染调度
│       │
│       ├── app.rs               # 模块根 + re-exports
│       ├── app/                 # 应用运行时（5 文件）
│       │   ├── types.rs         # App + 5 子结构体 + Message + SetupPayload
│       │   ├── runtime.rs       # 生命周期（new_minimal / try_setup / poll_setup）
│       │   ├── events.rs        # handle_net_event：所有网络事件→UI 状态
│       │   ├── helpers.rs       # now_time / 时区 / load_rooms_from_disk
│       │   └── commands.rs      # /connect /invite /sendfile /roominfo 等
│       │
│       ├── ipc.rs               # IpcToParent / IpcToChild 枚举 + read/write_frame
│       └── ipc/                 # 进程间通信
│           └── server.rs        # IpcServer: TCP 监听 + 子进程 spawn + 消息队列
│
└── nyarl-test/                  # 测试脚本
    ├── test.bat                 # 构建 + 输出 exe
    └── nyarl-data-9000/         # 测试数据目录
```

## 架构分层

```
main.rs ──→ app/ ──→ service/ ──→ network/ ──→ crypto/
                │         │
                ├──→ store/      ├──→ ui/
                └──→ auth/      └──→ ipc/
```

| 层 | 职责 |
|----|------|
| `crypto/` | 所有密码学原语：KEM、签名、棘轮、MLS、密封盒 |
| `network/` | Tor/TCP 传输、P2P 节点、中继协议 |
| `service/` | 业务逻辑：连接、房间、文件、邀请 |
| `store/` | 持久化：配置、身份种子、聊天历史 |
| `auth/` | 认证：口令 KDF、时间验证、TPM |
| `ui/` | TUI 渲染 + 键盘/鼠标输入 |
| `app/` | 应用状态 + 事件路由 |
| `ipc/` | 主进程↔子进程 JSON 帧通信 |

## 运行模式

| 模式 | 触发方式 | 说明 |
|------|----------|------|
| TUI 主界面 | 默认 | 完整聊天客户端 |
| 聊天窗口 | `--chat-window --ipc-port P --auth-token T --target HEX` | 独立子进程窗口 |
| 房间进程 | `--room-process PORT ROOM_ID [CONFIG]` | 中继 spawn 的子进程 |
| 中继服务 | `nyarl.conf` 中 `mode = "relay-server"` | 群聊中继管理 |

## 中继协议

| 命令 | 字节 | 说明 |
|------|------|------|
| `CMD_ROOM_CREATE` | 0x10 | 创建房间 |
| `CMD_ROOM_JOIN` | 0x11 | 加入房间 |
| `CMD_ROOM_MSG` | 0x12 | 房间消息 |
| `CMD_FILE_UPLOAD_INIT` | 0x13 | 文件上传初始化 |
| `CMD_FILE_UPLOAD_DATA` | 0x14 | 文件数据块 |
| `CMD_FILE_UPLOAD_DONE` | 0x15 | 文件上传完成 |
| `CMD_FILE_LIST` | 0x16 | 文件列表 |
| `CMD_FILE_DOWNLOAD` | 0x17 | 文件下载 |
| `CMD_KEY_BROADCAST` | 0x18 | 密钥广播 |
| `CMD_GET_ROOM_KEY` | 0x19 | 获取房间密钥 |
| `CMD_CONFIG_UPDATE` | 0x1A | 更新房间配置 |
| `CMD_FILE_RESUME` | 0x1B | 断点续传 |
| `CMD_FILE_DELETE` | 0x1C | 删除文件 |
| `CMD_INVITE_GEN` | 0x1D | 生成邀请码 |
| `CMD_INVITE_REVOKE` | 0x1E | 撤销邀请码 |

## 构建

```powershell
cd nyarl

# 快速检查
cargo check --bin nyarl

# 调试构建
cargo build --bin nyarl

# 发布构建（opt-level=z + LTO + strip）
cargo build --release --bin nyarl

# 运行测试
cargo test

# 自动测试脚本
pwsh -File auto-test.ps1
```

## 代码风格

- **缩进**：4 空格，标准 rustfmt
- **命名**：`snake_case` 函数/变量，`CamelCase` 类型
- **文档**：`///` 注释，`# Errors` / `# Panics` 段落
- **错误**：统一 `Result<T, PqcError>`，用 `?` 传播
- **同步**：`parking_lot::Mutex`（不可中毒）
- **清零**：敏感数据用 `zeroize::Zeroizing`
- **不安全**：仅限 Windows/Unix FFI（TPM、mlock、时区）
- **压制**：仅 1 处 `#[allow(clippy::too_many_arguments)]`

## 已知改进项

| 优先级 | 问题 | 位置 |
|--------|------|------|
| 🔴 | `unwrap()` 在网络数据解析中裸用 | `relay.rs` `relay/room.rs` |
| 🔴 | `SecureBuf` 定义但未使用 | `network/secure.rs` |
| 🟡 | IPC 帧读写重复（两套实现） | `chat_window.rs` ↔ `ipc.rs` |
| 🟡 | `runtime.rs` ~616 行过大 | `app/runtime.rs` |
| 🟡 | `l10n.rs` 巨型 match | `ui/l10n.rs` |
| 🟡 | `TuiState` 40+ 字段 | `ui/term/state.rs` |
| 🟡 | 传输层三套实现待统一 | `transport.rs` / `inbound.rs` / `relay` |
| 🟡 | 时间验证用 raw TCP 非 TLS | `auth/time.rs` |
| 🟢 | `fake_log.rs` 装饰代码可条件编译 | `ui/fake_log.rs` |
| 🟢 | 文档中英混用待统一 | 全局 |

## 开发约定

- 不考虑向后兼容
- `crypto/` 修改需预审
- `parking_lot::Mutex`
- Git 在 `i:\K\` 根目录
- `rand 0.9` 用 `rand::rng()`
- `sled 0.34` insert 需 `&*vec` 解引用
    # Nyarl — 后量子加密 P2P 聊天应用 v3.0.0

    Rust Edition 2021 | ML-KEM-1024 + X25519 + MLS + Tor

    ## 项目结构

    ```text
    i:\K\
    ├── README.md
    ├── .github/
    │   ├── copilot-instructions.md
    │   └── skills/
    │       └── crypto-security/
    ├── nyarl/
    │   ├── Cargo.toml
    │   ├── src/
    │   │   ├── main.rs          # 入口
    │   │   ├── cli.rs           # CLI 与测试辅助入口
    │   │   ├── lib.rs
    │   │   ├── error.rs
    │   │   ├── format.rs        # 邀请码/创建码解析与格式化
    │   │   ├── debug.rs
    │   │   ├── crypto.rs
    │   │   ├── crypto/          # 10 文件 + 根 crypto.rs
    │   │   │   ├── file_integrity.rs
    │   │   │   ├── handshake.rs
    │   │   │   ├── identity.rs
    │   │   │   ├── kdf.rs
    │   │   │   ├── message.rs
    │   │   │   ├── mls_group.rs
    │   │   │   ├── pq_kem.rs
    │   │   │   ├── prekey.rs
    │   │   │   ├── ratchet.rs
    │   │   │   └── sealed_box.rs
    │   │   ├── network.rs
    │   │   ├── network/
    │   │   │   ├── tor.rs
    │   │   │   ├── transport.rs
    │   │   │   ├── secure.rs
    │   │   │   ├── tls.rs       # TLS pinned 指纹校验
    │   │   │   ├── node.rs
    │   │   │   ├── node/
    │   │   │   ├── relay.rs
    │   │   │   └── relay/
    │   │   ├── service/
    │   │   ├── store/
    │   │   │   ├── config.rs
    │   │   │   ├── history.rs
    │   │   │   └── storage.rs   # Fjall OptimisticTxDatabase + keyspaces
    │   │   ├── auth/
    │   │   │   ├── passphrase.rs
    │   │   │   ├── recovery.rs
    │   │   │   ├── time.rs
    │   │   │   └── tpm.rs
    │   │   ├── ui/
    │   │   ├── app/
    │   │   │   ├── commands.rs
    │   │   │   ├── events.rs
    │   │   │   ├── helpers.rs
    │   │   │   ├── lock.rs
    │   │   │   ├── runtime.rs
    │   │   │   ├── setup.rs
    │   │   │   └── types.rs
    │   │   └── ipc/
    │   └── tests/
    │       └── driver/
    └── nyarl-manual/             # 手工联调目录
    ```

    `src/bin/` 当前为空 不作为主要结构说明。

    ## 模块说明

    | 模块 | 当前实际职责 |
    |---|---|
    | `crypto/` | ML-KEM-1024 X25519 Ed25519 HKDF 棘轮 MLS 文件完整性 sealed_box |
    | `network/` | Tor 连接 传输帧 TLS pinned relay client/server P2P node |
    | `service/` | 连接 房间 文件 邀请 存储抽象 |
    | `store/` | 基于 Fjall keyspace 的配置 身份 历史 备注 对等节点存储 |
    | `auth/` | BIP39 恢复 口令/PIN 设备锁定 TPM 恢复路径 可信时间 |
    | `app/` | 运行时 状态 事件 命令 锁定与引导流程 |
    | `ui/` | TUI 登录 引导 聊天 房间 弹窗 多语言 |
    | `ipc/` | 主进程与子进程通信 |

    ## 中继安全模型

    - relay 外层连接使用 `network/tls.rs` 提供的 TLS pinned 校验
    - relay 客户端走 `connect_tls_pinned` 并要求期望指纹 生产路径不允许 `None`
    - relay 服务端走 `accept_tls_server` `TlsAcceptor`
    - relay 内层继续执行 `relay_ecd_h` 协商 并使用 XChaCha20-Poly1305 帧传输
    - 创建码与邀请码必须带 `tls-<64hex>` 指纹段
    - relay 敏感持久化数据通过 `sealed_box` 加密后写入 Fjall

    ## 存储

    应用侧存储使用 `fjall 3.1.6` 的 `OptimisticTxDatabase`。

    - 数据目录：`<data_dir>/fjall_db`
    - 应用 keyspace：`auth` `config` `rooms` `history` `notes` `peers`
    - relay 独立数据库包装：`RelayDb`
    - relay keyspace：`relay`

    当前文档未发现仍在使用 `sled` 的主路径说明。

    ## 登录与恢复

    - 首次引导会生成并展示 BIP39 24 词助记词
    - 恢复口令为可选恢复材料 具体流程见 `src/auth/recovery.rs`
    - 登录路径以口令数据密钥缓存 PIN 阶梯锁定 device lock TPM 优先为主
    - 身份种子优先使用 TPM 绑定 失败时回退 device key sealed 路径

    旧“密码/密钥文件登录”描述已过时 UI 中历史文案是否仍需统一 本次未改用户文本 待审查。

    ## 构建与验证

    ```powershell
    cd nyarl

    cargo check --bin nyarl
    cargo build --bin nyarl
    cargo build --release --bin nyarl
    cargo test
    ```

    Driver 独立 crate 说明见 `nyarl/tests/driver/README.md`。

    ## Driver 测试状态

    - 默认分组：`A` 到 `M` 共 126 项
    - 可选性能组：`P` 共 9 项 默认不运行
    - 本次文档同步未执行全量 `A-M`
    - 当前已核实的最近验证状态：2026-07-09 `K 6/6` `L 2/2` `M 4/4`

    ## 依赖状态

    当前锁定重点依赖：

    - `fjall 3.1.6`
    - `rustls 0.23.41`
    - `tokio-rustls 0.26.4`
    - `rcgen 0.14.8`
    - `ml-kem 0.3.2`
    - `openmls 0.8.1`
    - `openmls_rust_crypto 0.5.1`

    本次执行了只读检查：

    - `cargo tree -d --manifest-path i:\K\nyarl\Cargo.toml`
    - `cargo check --bin nyarl --manifest-path i:\K\nyarl\Cargo.toml`

    结果：

    - 未发现基于当前本地检查可直接判定的“必须升级”重点依赖
    - `cargo-audit` `cargo-outdated` 本机未安装 本次未安装也未修改依赖文件
    - 依赖重复版本在大型依赖图中存在 主要来自上游生态链 距离“必须升级”结论仍属待确认

    ## 已知改进项

    - `network/secure.rs` 已定义安全缓冲相关实现 其实际覆盖范围与使用深度待审查
    - `app/runtime.rs` 体量较大 适合继续拆分
    - `ui/l10n.rs` 历史文案较多 旧术语是否全部清理待审查
    - relay 与 driver 的全量回归状态 需在需要时重新执行验证

    ## 开发约定

    - 不考虑向后兼容
    - 修改 `crypto/` 或 `auth/` 前先核对 `.github/skills/crypto-security/SKILL.md`
    - 并发锁优先 `parking_lot::Mutex`
    - 一切以当前源码实际行为为准 不确定项标记“待确认”
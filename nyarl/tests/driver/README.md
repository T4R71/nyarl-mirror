# Nyarl 后端测试驱动

独立测试程序，启动真实的 `nyarl` 二进制，通过 CLI 管道和 TCP 中继协议验证核心后端链路。

## 运行

```powershell
cargo build --bin nyarl --manifest-path i:\K\nyarl\Cargo.toml
cargo run --manifest-path tests\driver\Cargo.toml
```

先重建 `nyarl` 二进制 再跑 driver 避免 `cargo check` 后复用陈旧 `target\debug\nyarl.exe`

默认运行完整非性能套件：A/B/C/D/E/F/G/H/I/J/K/L/M，共 126 项。失败时进程返回非 0。K/L/M 仅允许 TLS pinned + 内层 ECDH 的真实 relay 连接。

## 分组运行

```powershell
$env:NYARL_DRIVER_GROUPS = "D"
cargo run --manifest-path tests\driver\Cargo.toml
```

可选分组：`A,B,C,D,E,F,G,H,I,J,K,L,M,P`，也可用逗号组合。`P` 是性能基准组，共 9 项，默认不运行：

```powershell
$env:NYARL_DRIVER_GROUPS = "P"
cargo run --manifest-path tests\driver\Cargo.toml
```

调试时保留临时目录：

```powershell
$env:NYARL_KEEP_DRIVER_TMP = "1"
```

## 当前覆盖

- A 启动与初始化：2 项
- B CLI 本地操作：10 项
- C 中继管理进程：18 项
- D 房间子进程：17 项
- E 文件传输：11 项
- F 网络交互：9 项
- G 并发/压力：10 项
- H 消息持久化与离线：12 项
- I 模糊输入：18 项
- J 异常/鲁棒性：7 项
- K 房间码/TLS 钉扎安全：6 项
- L 旧 relay opcode 拒绝：2 项
- M 文件上传安全边界：4 项

总计：126 项。

## 可选性能组

- P 性能基准：9 项

覆盖 CLI 启动、relay-server 启动、房间创建/加入、消息发送、历史回放、大消息 ACK、并发握手和子进程清理。性能阈值是宽松告警线，用于发现明显退化，不作为精细 benchmark。

## 安全约束

- driver 所有 relay 连接必须使用 TLS pinned verifier + 内层 ECDH
- `tests/driver/src/scenarios.rs` 从 `dir/relay-manager-data/tls-cert.der` 计算 SHA256 指纹 并将 manager port 与 `room_port_base..room_port_base+15` 统一注册到 fingerprint registry
- 房间创建码格式：`host:port/tls-<64hex>/<token_hex>`
- 房间邀请码格式：`host:port/tls-<64hex>/<room_id_hex>/<token_hex>`
- 旧格式不兼容 不再接受无 `tls-` 前缀房间码
- relay 不再保留旧 `0x18` `0x19` opcode 常量 两个旧 opcode 仅验证显式 `STATUS_ERR` 拒绝路径 超时不算通过
- 文件上传在 `upload_done` 前保持 pending `file_list` 不可见

## 最新验证状态

- 先执行 `cargo build --bin nyarl --manifest-path i:\K\nyarl\Cargo.toml` 再运行 driver，避免复用陈旧 `target\debug\nyarl.exe`
- 2026-07-09 当前已验证通过：K 6/6、L 2/2、M 4/4，总计 12/12
- 未声明 `A-M` 已全量验证；如需该结论请重新实际执行
- TLS pinned 安全约束保持不变，不回退到明文链路，也不接受无指纹连接

## TUI 易用性回归

TUI 渲染和键盘路径测试不在 driver 内运行，使用主项目测试：

```powershell
cargo test --test tui_render
```

覆盖常见窗口、小窗口、PIN/恢复口令遮罩、长中文内容、焦点流转、创建群组表单和弹窗关闭。

## 输出

测试结果写入当前运行目录：

- 若从 `nyarl/tests/driver` 目录运行 则输出落在该目录
- 若从项目根运行 `cargo run --manifest-path tests\driver\Cargo.toml` 则输出落在项目根
- 当前项目根已存在 `test-results.log` `test-results.json` 历史结果文件 仅代表既有运行产物

测试驱动会为每个中继实例创建临时目录，正常情况下自动清理。

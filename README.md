# Nyarl —— 小圈子自用、端到端加密、可否认存储的通讯工具

不对外开放注册，不讲多租户：跑在自己和熟人的机器上，密钥在自己手里，落盘的东西放在一个
加密容器里，外部看到的是一个叫 `Archive` 的普通程序。

Rust 2021 · 后量子 KEM（ML-KEM）+ MLS 群 + 双棘轮 · 状态机与前端分离 · 中继自托管兜底

## 架构

```text
 nyarl（TUI 前端）            127.0.0.1 TCP + token              nyarl-daemon
 只渲染、只收输入  ─────────────────────────────────────→  状态机 · 网络 · 存储
                    JSON 行帧：输入事件 ↓ / 状态快照 ↑        （唯一持有容器与密钥）
                                                                    │
                                              直连（优先）：TLS + 双棘轮 / MLS
                                                                    │  打不通
                                              中继：TLS 固定指纹 + 标签化密文信箱
                                                                    ↓
                                                          nyarl-relay（可自托管）
```

四个产物：

| 产物 | 源文件 / 头文件 | 职责 |
|---|---|---|
| `nyarl-daemon` | `nyarl/src/bin/nyarl-daemon.rs` | 常驻进程：应用状态机、网络、加解密、容器存储 |
| `nyarl` | `nyarl/src/main.rs` | TUI 前端：登录、房间、聊天、设置；经 IPC 驱动 daemon |
| `nyarl-relay` | `nyarl/src/bin/nyarl-relay.rs` | 兜底中继：TLS 服务端、每房间子进程、24 小时密文信箱 |
| C ABI | `nyarl/include/nyarl_ffi.h`（cdylib） | 给移动端外壳用的导出接口；外壳本身尚未实现 |

容器、密钥与历史落盘只归 daemon 所有，前端拿不到这些。代价是消息文本与输入事件会以明文
经过本地回环 IPC —— 它靠 `127.0.0.1` 加 `session.json` 里的 token 兜底，只在同一用户下才算安全。

## 怎么跑

### 构建

```powershell
cd nyarl
cargo build --release      # 产出 nyarl / nyarl-daemon / nyarl-relay
cargo test                 # 测试目标见「测试」
```

需要 Rust 1.96（`Cargo.toml` 的 `rust-version`）。

### daemon

```powershell
target\release\nyarl-daemon [--data-root DIR]
```

- 只认 `--data-root` 一个开关，写给未知参数会退出。
- 数据根优先级：`--data-root` > `NYARL_DATA_ROOT` > 当前目录（`nyarl/src/brand.rs`）。
- 实例目录是 `<数据根>\archive-data-<port>`，端口取容器内配置，默认 9000。
- IPC 是 `127.0.0.1` 上的临时端口 + 一次性 token，把 `{port, token, pid}` 写进 `session.json`
  （Unix 用 0600，Windows 用只留给所有者与 SYSTEM 的受保护 DACL）。

### TUI

```powershell
target\release\nyarl [--data-root DIR]
```

- 连 `NYARL_PORT` 指定的端口（未设则用配置里的端口）；那个端口上没有 daemon 就用同一数据根
  拉起一个（`nyarl/src/daemon/client.rs` 的 `connect_or_spawn`）。
- 首次运行走引导：设口令、生成身份，之后每次启动用口令解容器。

### relay

```powershell
target\release\nyarl-relay [--data-root DIR] [--port PORT]          # manager，默认 9000
target\release\nyarl-relay [--data-root DIR] --room-process PORT ROOM_ID [CONFIG]   # 单房间进程，由 manager 拉起
```

- manager 与房间进程都 bind `0.0.0.0:<port>`（`src/network/relay/manager.rs:161`、
  `src/network/relay/room.rs:1130`）；二进制没有 `--host`，要限制来源请在防火墙或前置反代上做。
- 客户端与中继之间走 TLS，证书自签、指纹固定（当前证书 + 续期备用两枚，常量时间比对），
  指纹对不上直接断，不做 TOFU。
- 部署方案（机器、伪装、残余风险）见 `.plan/20261124-relay-deployment.md`；其中
  「`--host 127.0.0.1`」和 nginx 前置那两段与当前二进制不一致，见 `.plan/README.md` 的状态栏。

## 命令

TUI 聊天窗口输入框里以 `/` 开头，定义在 `nyarl/src/app/commands.rs`。

| 命令 | 作用 |
|---|---|
| `/connect <码>` | 三种码都收：创建码 → 建房间，房间邀请码 → 加入，1v1 邀请码 → 直连对端 |
| `/invite` | 有选中房间时生成房间邀请码，否则生成 1v1 邀请码 |
| `/createroom <创建码> [房间名]` | 用中继签发的创建码建房间，房间名缺省 `NewRoom` |
| `/joinroom <房间邀请码>` | 用房间邀请码加入房间 |
| `/roominfo` | 显示房间信息：成员、房间号前缀、中继地址 |
| `/roomconfig <json>` | 更新当前房间的中继配置 |
| `/kick [成员]` | 把成员移出房间（仅创建者） |
| `/leave [房间号前缀]` | 退出房间 |
| `/pin [房间号前缀]` | 固定房间：从现在起把这房间的消息写进加密历史；不给前缀就是当前房间 |
| `/unpin [房间号前缀]` | 取消固定：停写，已写的历史保留 |
| `/sendfile <路径>` | 发送文件：本地房间直接发给对端，群组房间经中继上传（两边都只传密文） |
| `/allowpublic [on\|off]` | 地址通告是否带上本机公网出口地址，默认关 |
| `/status` | 显示自己的 peer_id、与对端的安全码、`/allowpublic` 当前取值 |
| `/settings`（别名 `/set`） | 打开设置 |
| `/clear` | 清空当前会话的消息 |
| `/help`（别名 `/h`） | 列出命令 |
| `/duress set <口令>` / `/duress clear` | 设置/清除假口令（见「安全边界」）；故意不出现在 `/help` 里 |

## 安全边界

诚实版，能挡什么、挡不住什么分开写。

- **端到端加密**：1v1 走双棘轮，群聊走 MLS 组（房间密钥 `PqRoomKey` 单独分发）。中继和
  链路上任何中间节点只看得到密文。
- **中继只存密文**：信箱键是 `b"m1" ‖ bucket_le(8) ‖ tag(16) ‖ nonce(16)`，值就是客户端给的
  原始密文；不记来源地址、不写访问日志。桶由中继自己的时钟按小时切，条目存活 23–24 小时后
  随整桶清除，不逐条记时间戳。
- **TLS 固定指纹**：客户端连中继必须带期望指纹（当前 + 备用），不匹配就断；没有「第一次先信」。
- **默认不落盘**：消息只在 daemon 内存里（每房间有上限）。只有 `/pin` 固定过的房间才把消息
  追加进加密历史（`nyarl/src/service/room.rs:375`）。不固定 = 关掉进程就没了。
- **可否认容器**：`archive.dat` 是单文件加密容器，带两个口令槽。`/duress set` 设的假口令
  打开一个独立、空的库，和真库互相看不到（身份种子也不同）；假口令不许等于真口令；
  在两个库里 `/duress` 的行为一致，免得变成「这是假库」的预言机。
- **外观伪装**：进程与文件都叫 Archive —— 目录 `archive-data-<port>`，容器 `archive.dat`，
  日志 `archive.log`；旧布局（`nyarl-data-*`、`vault.dat`、`daemon.json`、`nyarl.log`）
  启动时会被迁移。这只挡随手翻看：二进制可被分析，流量存在本身也能被上游看到。
- **没有推送通道**：不接 APNs/FCM。daemon 不在跑就收不到消息，只能靠中继信箱替你留住
  23–24 小时内的密文，上线后再取。
- **打洞没做**：直连要求至少一方地址可达（公网、同网段、或已做端口映射），打不通就退回中继。
- **残余风险**：中继运营者（可能是你自己租的 VPS）看得到机器与账单；上游网络看得到
  「这台机器有 TLS 流量」；本机取证能看到容器与二进制。伪装不是否认，取证不是我们挡得住的。

## 数据与文件

| 路径 | 是什么 |
|---|---|
| `<数据根>\archive-data-<port>\` | 一个端口一个实例的数据目录，下面两个文件都在它里面 |
| `<数据根>\archive-data-<port>\archive.dat` | 单文件加密容器：身份种子、房间与成员状态、固定房间的历史、配置；口令不对就是一堆密文 |
| `<数据根>\archive-data-<port>\session.json` | daemon 与前端握手用：`{port, token, pid}`，仅当前用户可读 |
| `<数据根>\archive.log` | 运行日志（启动、连接失败一类），直接在数据根下，不在实例目录里 |
| `device-anchor.key` | 软件设备锚的密钥：默认策略 `Auto` 下有硬件锚（TPM）用硬件，没有就用它封存本地密钥材料 |

## 未实现

- **移动端外壳**：C ABI 已经导出（`include/nyarl_ffi.h`、`cdylib`），但没有 iOS/Android 外壳
  工程。要做得有 NDK（Android）和 macOS + Xcode（iOS）工具链，还要真机调试。
- **NAT 打洞**：两侧都不可达时直连不通，只能走中继；代码里没有打洞逻辑。
- **中继托管**：`nyarl-relay` 是可执行文件，要自己准备 VPS、证书与防火墙规则。
- **同人多设备同步**：没做，一个身份对应一个数据根。

## 测试

```powershell
cd nyarl
cargo test
```

目标：lib 单测 + 四个集成测试 —— `tests/tui_render.rs`（渲染）、`tests/daemon_ipc.rs`
（真起 daemon 走 IPC）、`tests/integration_full.rs`（起 relay 跑完整链路）、
`tests/ffi_smoke.rs`（C ABI 冒烟）。

本机用默认 `%TEMP%`（`~/AppData\Local\Temp`）跑 `cargo test`，cc-rs 编译 `ring` 时会失败：
`cl.exe` 退出码 2，最后 `error occurred in cc-rs`，整轮 EXIT=101。把临时目录指到工作区内，
同一条命令就通过（推断是沙箱落在 `%TEMP%` 上的 ACL 残留，没有单独验证 ACL）。绕法：

```powershell
$env:TEMP = 'I:\K\scratch\tmproot'; $env:TMP = $env:TEMP
cargo test
```

## 文档

- `.plan/README.md`：`.plan` 下各文档的一句话说明、日期与状态。
- 协议与威胁模型的目标态见 `.plan/20260728-private-secure-communication-*.md`；那是目标，
  不表示当前源码已全部实现。

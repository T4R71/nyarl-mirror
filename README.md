# Nyarl 群聊

Nyarl 是面向小群的端到端加密聊天软件。Windows 和 Android 用户可以用一次性邀请码加入同一个房间，收发文字和文件。两人也可以建群，成员使用出站连接，无需各自开放公网端口。

## 开始聊天

1. **启动中继。** Windows 中继包解压后双击 `start-relay.cmd`，记下窗口里的校验码。群主需要知道所有成员都能访问的中继地址。
2. **创建并邀请。** 打开桌面端 `nyarl-gui` 或安卓客户端，点「创建房间」，首次填写地址和校验码。为每位朋友单独复制一个邀请码，默认 24 小时有效、只能使用一次；对方粘贴提交后，你在「待批申请」里点批准才会入群。
3. **下次继续。** 关闭聊天后，从首页点「打开房间」恢复成员身份。上次聊天的内容会清空。对方离线时，中继暂存一份密文，等发送时的全部收件设备打开并确认，或满 24 小时后清理。已加入的成员在群主离线时也能互发消息。

单条消息的文字上限为 4096 字节。附件不超过 8 MiB 时跟消息一起发出；8 MiB 到 128 MiB 的附件改为分块经中继暂存，对方离线也能在下次打开房间时取到；超过 128 MiB 的一律走种子直传（单文件封顶 64 GiB），房间空间不够时分块发送会自动改走直传并提示。四档阈值与各自的前置条件见下一节。大文件传输中途取消目前只能在命令行用 `/cancel`，图形界面没有取消入口。

普通成员可以看到每条消息的发言人，完整成员名单由群主管理。中继仍能看到连接地址、设备间的群组关系和投递时间。协议使用 MLS、混合密钥交换与设备签名，当前组合尚未经过独立安全审计。[群聊操作、部署和安全边界](nyarl/BOARD.md)

## 大文件与文件拉取

文件按大小分四档：

| 大小 | 通道 | 前置条件 |
|---|---|---|
| ≤8 MiB | 随消息单帧发出（`src/network/board/attachment.rs` 的 `FILE_LIMIT`） | 无 |
| 8–128 MiB | 分块经中继暂存（`durable/file.rs` 的 `MAX_TOTAL`） | 需要中继；对方离线也能在下次打开房间时取到 |
| 128 MiB–64 GiB | 成员本机作为种子直传（`durable/pull_client.rs` 的 `MAX_OFFER`） | 需要中继配对；对方下载时提供方必须在线 |
| >64 GiB | 不支持（已到中继单次传输与卡片能表达的上限） | — |

拉取通道在房间里用命令操作。cid 是 64 位十六进制，`/pull` 与 `/drop` 可只给前 12 位（须唯一）：

```text
/offer 路径        把本机文件登记为种子，回显 cid
/cards             列出本房 7 天内有效的卡片
/pull CID          下载到本机，中断后重跑同一命令续传
/drop CID          撤销自己报的卡片
```

分块接收写在数据根的 `rooms-v6/incoming/<传输号>/`，收全后留 `done` 标记，一天内未完成的目录会被清理；拉取通道下载到 `rooms-v6/downloads`，传输中在 `rooms-v6/<房间>.parts/` 里维护 `<cid>.part` 与 sidecar，`/pull` 重跑即断点续传；终检不符时 `.part` 改名 `.bad`，卡片留着可重下。

图形界面在聊天窗口上方的「可下载文件」区块点「下载」等价于 `/pull`，点「撤销」等价于 `/drop`；选超过 128 MiB 的文件发送时走 `/offer`，即把本机文件作为种子提供。Android 侧只有 ≤8 MiB 的单帧直传与种子直传（单文件上限同样是 64 GiB），没有分块档。

## 构建 Android

前置：Rust 目标 `aarch64-linux-android`（`rustup target add aarch64-linux-android`）、Android SDK（`build-tools;35.0.0`、`platforms;android-35`、`platform-tools`）、NDK `28.2.13676358` 和 JDK。

在 `nyarl/` 目录执行：

```text
python android/build.py --sdk <SDK 路径> --ndk <NDK 路径>
```

产物是 `target/android/Nyarl-Room-arm64.apk`，4,436,514 字节（约 4.2 MiB），arm64-v8a，含 `libnyarl.so`。安装到设备：

```text
<SDK>/platform-tools/adb install -r target/android/Nyarl-Room-arm64.apk
```

Android 侧附件仍走 ≤8 MiB 的单帧路径；8–128 MiB 分块与 >128 MiB 的拉取通道只在桌面端可用。

## 从源码运行

在仓库根目录执行以下 PowerShell 命令。项目指定 Rust 1.96.0。

```powershell
cd nyarl
cargo build --locked --release --bins
.\target\release\nyarl-relay.exe --board 0.0.0.0:9000
```

保持中继运行，在另一个终端进入 `nyarl` 目录，运行 `.\target\release\nyarl-gui.exe`。群主填写中继电脑的局域网地址或公网域名和端口。局域网外的用户需要能连到该地址。命令行也可用 `nyarl group list` 查看已保存的房间，再用 `nyarl group open ROOM_ID` 打开。

| 入口 | 用途 |
|---|---|
| `nyarl-gui` | Windows 图形客户端。默认打开持久群首页 |
| `nyarl group` | 在终端创建、加入和重新打开持久群 |
| `nyarl-relay --board` | 为多个群提供连接、密文暂存和补投 |
| Android APK | Android 9 及以上 arm64。前台聊天，与桌面端共用 Rust 协议核心和 JNI 接口 |

## 中继入口（--board）

```powershell
target\release\nyarl-relay [--data-root DIR] --board [PORT|IP:PORT]
```

- 不给地址时 bind `127.0.0.1:9000`，`--board 0.0.0.0:9000` 对外监听；二进制没有 `--host`，要限制来源请在防火墙或前置反代上做。
- 旧中继入口 `--port`（房间 manager）与 `--room-process`（单房间进程）已整段移除，现在只剩 `--board`。
- 客户端与中继之间走 TLS，证书自签、指纹固定（当前证书 + 续期备用两枚，常量时间比对），
  指纹对不上直接断，不做 TOFU。
- 部署方案（机器、伪装、残余风险）见 `.plan/20261124-relay-deployment.md`；其中
  「`--host 127.0.0.1`」和 nginx 前置那两段与当前二进制不一致，见 `.plan/README.md` 的状态栏。

## 平台和部署范围

目前提供 Windows 和 Android 客户端，iOS 客户端尚未实现。每个数据目录持有独立设备身份。持久群的跨网络通信依赖成员可达的自托管中继，部署包和安装脚本位于 [中继部署目录](nyarl/deploy/relay)。本仓库不保存聊天历史，关闭房间后内容清空；房间状态以平台密钥加密落盘（Windows 用当前用户的 DPAPI，安卓用 Keystore 中的 AES 密钥）。

## 验证

以下命令在 `nyarl` 目录运行。三设备测试会临时启动独立中继和客户端，覆盖群主离线、中继重启、多人分别确认、附件内容校验及密文清理。

```powershell
cargo test --locked --all-targets
cargo build --locked --bin nyarl --bin nyarl-relay
python tests/room_offline.py --client target/debug/nyarl.exe --relay target/debug/nyarl-relay.exe
```

安卓真机建群与入群的互操作测试步骤见[群聊说明](nyarl/BOARD.md)。设计草案和各自的实现状态见[设计文档索引](.plan/README.md)。

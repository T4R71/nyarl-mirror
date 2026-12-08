# iOS

构建链路已经在 GitHub 的 macOS runner 上真跑通：Rust 静态库 → `Nyarl.xcframework` →
XcodeGen 生成工程 → `xcodebuild` 编模拟器 app → 产物断言（app 是 arm64、bundle id、
C 符号确实被链进可执行文件）→ **装进模拟器真启动一次**并留截图。工作流是独立文件
`.github/workflows/ios.yml`。

模拟器那一步抓出过一个真缺陷，值得记住：先前 CI 用 `CODE_SIGNING_ALLOWED=NO` 编包，
产物没有任何 entitlement，钥匙串调用一律返回 errSecMissingEntitlement（-34018），
设备密钥读不出来，应用能启动、能画首页，但进不了房间。现在三处配套：

- `NyarlApp/NyarlRoom.entitlements` 声明 `keychain-access-groups`，
  `project.yml` 用 `CODE_SIGN_ENTITLEMENTS` 挂上；
- CI 保留 Debug 的 ad-hoc 签名，不再整段跳过；
- 启动后读容器里的 `Documents/selftest.txt` 断言状态是 `configured`——
  只看「进程还活着」会把上面那种情况判成通过。

仍未验证的是三件事：真机安装与联网、Swift 运行期行为（回调线程、切后台挂起、重连）、
以及不同 iOS 版本上的表现。本机是 Windows，这几样只能在有 Mac 或真机时补。

不需要 macOS 就能跑的那部分检查在 `tools/ios_static_check.rs`（CI 的 quality 作业每次都跑）：
工程里声明的相对路径存在、每个 Swift 文件都在 sources 目录下、Rust 送出的事件标签与
Swift 分支一一对应、entitlement 与 bundle id 一致、`nyarl_send` 的 kind 与
`NyarlBridge.swift` 用的一致。用法：在 `nyarl/` 下
`rustc --edition 2021 -o target/tmp/ios_static_check.exe tools/ios_static_check.rs && ./target/tmp/ios_static_check.exe`。

下面「在 Windows 上跑 iOS 检查」那节仍然有效：它只用编译检查，不需要 macOS。

## 在 Windows 上跑 iOS 检查

`aarch64-apple-ios` 的 C 依赖只有 ring（rustls / tokio-rustls 的 provider，rcgen 也用同一份）。
没有 Xcode 时用 NDK 自带的 clang 编它，并补一个最小的 `TargetConditionals.h` 头文件桩——ring
的源码里只有这一个 Apple SDK 头文件；`-DRING_CORE_NOSTDLIBINC` 让它不依赖 `<string.h>` /
`<stdlib.h>`。`IPHONEOS_DEPLOYMENT_TARGET` 是为了不让 cc-rs 再去问 `xcrun` 要 SDK 版本：

```bash
mkdir -p target/tmp/ios-cc-stub/usr/include
printf '%s\n' '#define TARGET_OS_MAC 1' '#define TARGET_OS_IPHONE 1' \
  '#define TARGET_OS_IOS 1' '#define TARGET_OS_OSX 0' '#define TARGET_OS_SIMULATOR 0' \
  > target/tmp/ios-cc-stub/usr/include/TargetConditionals.h
export SDKROOT=$PWD/target/tmp/ios-cc-stub
export IPHONEOS_DEPLOYMENT_TARGET=17.0
export CC_aarch64_apple_ios=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe
export AR_aarch64_apple_ios=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-ar.exe
export CFLAGS_aarch64_apple_ios='--target=aarch64-apple-ios -DRING_CORE_NOSTDLIBINC'
cargo check --target aarch64-apple-ios --lib
```

这只覆盖编译检查：这样编出来的 ring 静态库是拿头文件桩编的，不能链接进 app。真正的 iOS 构建
仍然要 macOS + Xcode。

这个骨架解决的是「有没有这条链路」，不是「能不能上线」：C ABI、Swift 壳、
构建与链接步骤、以及 iOS 与现有设计的四处冲突都在这里写清楚，产品决定留空的地方标了
**【需产品决定】**。

## 目录

| 路径 | 作用 |
| --- | --- |
| `src/ios.rs` | C ABI 入口（Rust 侧），只在 `target_os = "ios"` 下编译（声明在 `src/lib.rs:25-27`） |
| `NyarlApp/NyarlBridge.h` | C 声明，同时当 Swift 的桥接头 |
| `NyarlApp/NyarlBridge.swift` | 调用 C 函数的桥：字节搬运、事件解码、错误码文案 |
| `NyarlApp/KeychainStore.swift` | 房间存储密钥（32 字节）的 Keychain 读写：`loadOrCreateKey()` |
| `NyarlApp/AppDelegate.swift` | 手工搭窗口（没有 storyboard / scene manifest），根视图用 `UIHostingController` 包 `RootView` |
| `NyarlApp/RootView.swift` | 按 `RoomState.Phase` 路由：首页 / 连接中 / 等待批准 / 聊天 / 被拒 / 解散 / 被移出 |
| `NyarlApp/HomeView.swift` | 首页：房间列表、创建房间（地址 + 校验码）、加入房间（粘贴邀请码 + 防伪造提示） |
| `NyarlApp/ChatView.swift` | 聊天页：标题栏（房间号 · 成员数）、消息三类、文件区、输入框、退群 |
| `NyarlApp/ApprovalView.swift` | 房主待批区：短码、申请时间、等待时长、批准 / 拒绝；空列表不占高度 |
| `NyarlApp/FileCardsView.swift` | 文件卡片：名字、进度、下载 / 撤销 |
| `NyarlApp/InviteSheet.swift` | 邀请码面板：显示、复制、报「已展示」（kind 4） |
| `NyarlApp/Components.swift` | 共用控件：`NyarlButton` / `NyarlField` / `NyarlCard` |
| `NyarlApp/Palette.swift` | 与 Android `RoomActivity` 同一套颜色 |
| `NyarlApp/RoomState.swift` | 一屏界面的全部状态（纯数据，无方法副作用） |
| `NyarlApp/BoardEventReducer.swift` | **纯函数**：事件 JSON → `EventBody` → 新 `RoomState`；三种状态文案常量也在这里 |
| `NyarlApp/RoomModel.swift` | `ObservableObject`：调 `NyarlBridge`（含 `pending` / `approve(index:)` / `reject(index:)` / `leave`），把回调切回主线程再归约 |
| `Info.plist` | 要合并进 app 的键（**不是**完整 plist；XcodeGen 生成时会补齐并重写） |
| `project.yml` | XcodeGen 规格：工程、目标 `NyarlRoom`、bundle id、部署目标、链接项 |
| `build-xcframework.sh` | 编两份 staticlib 并合成 `Nyarl.xcframework` |
| `release-ios.sh` | `xcodebuild archive` + `-exportArchive` 导出 IPA（真机 / 上架用，见「真机与上架」） |

没有提交 `.xcodeproj`：工程由 `ios/project.yml`（XcodeGen）生成，生成物由
`nyarl/.gitignore` 挡住。完整命令与产物路径见本文末尾的「构建链路」。

## 能力面（对齐 `src/android.rs`）

C 侧一个会话同一时刻只允许一个（`nyarl_open` 用 `NYARL_ERR_BUSY` 拒绝第二个），
和 Android 的「一个前台房间」一致。事件是推送，不是轮询：`nyarl_run` 阻塞在调用线程，
每来一个 `BoardEvent` 就回调一次 `nyarl_event_fn`。

| 工单里的名字 | C 函数 | 对应 Android | 说明 |
| --- | --- | --- | --- |
| create | `nyarl_run(mode="create", value=地址, pin=指纹)` | `run("create")` | 建房 |
| join | `nyarl_run(mode="join", value=邀请码)` | `run("join")` | 一次性邀请码入群 |
| send | `nyarl_send(kind=0..13)` | `send(kind)`（Android 到 5） | 文字、邀请、附件、移除、已展示、忘记；9–13 见下方 pending / approve / reject / leave / sendLargeFile |
| attach | `nyarl_send(kind=2, text=文件名, data=字节)` | `send(2)` | ≤ 8 MiB 直传 |
| pending | `nyarl_send(kind=9)` | 无（Android 没接） | 房主取一份待批列表（`/pending`） |
| approve | `nyarl_send(kind=10, text=序号)` | 无 | `/approve 序号`，1 起十进制 |
| reject | `nyarl_send(kind=11, text=序号)` | 无 | `/reject 序号`，校验同 approve |
| leave | `nyarl_send(kind=12)` | 无 | `/leave`：向中继确认离开并删本机凭据 |
| sendLargeFile | `nyarl_send(kind=13, text=路径)` | 无 | 分块大文件（≤128 MiB），路径须存在且是普通文件 |
| poll | `nyarl_run` 的 `sink` 回调 | `Sink.event` | 标签表见下节；Swift 侧在后台队列调用 `nyarl_run` |
| close | `nyarl_close` | `close` | 取消正在跑的会话（握手没完成也算） |
| configure | `nyarl_configure(dir, key)` | `configure(dir, key)` | 数据根 + 32 字节密钥注入（`key_len = 32`），见 §4.2 |
| rooms | `nyarl_rooms` | `rooms` | JSON 字符串数组 |
| forgetLocal | `nyarl_forget_local` | `forgetLocal` | 只删本机凭据 |

`nyarl_send` 的 kind：0–8 与 Android 是同一套编号；9–13 是本次 iOS 先接的（Android 侧还没有对应分支）。
表格的唯一出处是 `src/ios.rs` 的 `nyarl_send` 文档注释（`src/ios.rs:232` 起）：

| kind | 含义 | text | data |
| --- | --- | --- | --- |
| 0 | 发言 | 正文，非空且 ≤ 4096 字节 | 不用 |
| 1 | 生成邀请码 | 不用 | 不用 |
| 2 | 发附件 | 文件名 | 字节，≤ 8 MiB；空文件传 `nil + 0` |
| 3 | 移除成员 | 设备标识 | 不用 |
| 4 | 标记邀请码已展示 | 邀请码 | 不用 |
| 5 | 忘记本机凭据 | 不用 | 不用 |
| 6 | 种子直传 | 本机绝对路径 | 不用 |
| 7 | `/pull` | 完整或 ≥12 位前缀的 cid | 不用 |
| 8 | `/drop` | 同 7 | 不用 |
| 9 | 取房主待批列表（`/pending`） | 不用 | 不用 |
| 10 | 批准一份申请（`/approve`） | 1 起的十进制序号，≤ 32 | 不用 |
| 11 | 拒绝一份申请（`/reject`） | 同 10 | 不用 |
| 12 | 退出群组（`/leave`） | 不用 | 不用 |
| 13 | 大文件发送（`BoardInput::SendFile`） | 本机绝对路径 | 不用 |

9–13 与 6–8 走同一条路：翻成后端的 CLI 串（`BoardInput::Terminal`）或
`BoardInput::SendFile`，与桌面 GUI、终端在 `durable/client.rs` 同一处解析（`/pending` 654 行、
`/approve` `/reject` 660 行、`/leave` 597 行、`/send` 602 行）。本机只判能判死的那几样：

- **序号**（10/11）：只收 ASCII 数字、1 起、不超过待批队列上限（= 成员上限 32，见
  `durable/server/pending.rs` 的 `MAX_PENDING`）。空串、纯空白、`0`、`-1`、`+3`、`3.0`、
  `0x3`、`abc`、`3a` 以及超过上限的值都返回 `NYARL_ERR_INVALID`；`007` 照收并重拼成
  `/approve 7`。
- **路径**（13）：去掉首尾空白后非空、存在、且是普通文件。目录与断链都返回
  `NYARL_ERR_INVALID`。

两条校验都是纯函数（`src/ios.rs` 末尾的 `pending_index` / `sendfile_path`），单测覆盖空串、
非数字、0、越界、路径不存在。这些用例只在 `target_os = "ios"` 下编译，**在 Windows 上不参与
`cargo test`**（`src/lib.rs:27` 的 `#[cfg(target_os = "ios")] mod ios;`）；本机能做的是让这份
代码在 `cargo check --target aarch64-apple-ios --lib` 下编过、0 warning。
想真跑这 7 个断言，把两个函数与 `mod tests` 的原文抽进一个带 `tempfile` 的临时 crate 里跑就行
（本次就是这么验的：`target/tmp/ios-pure`，7 passed）。

`Pending` 在 iOS 侧已接线：`src/ios.rs` 的 `dispatch` 把 `BoardEvent::Pending` 发成
`["pending", [{"who", "short", "claimed_at", "expires_at", "old"}]]`，行序就是 kind 10/11 的序号
（`BoardEventReducer.swift` 按同一形状解码）。**Android 侧仍然是 `Pending(_) => return Ok(())`
收下不发**（`android.rs:116`，那边没有审批页面），所以 iOS 的标签表从此与 `android.rs::dispatch`
不再逐条同构——这一处分叉是给 `pending` 一项，别的标签照旧。

### 错误码与文案

错误码和文案只在 `src/ios.rs:39-62` 定义一处（`NYARL_*` 错误码与 `TEXT_*` 文案）；Swift 侧用 `nyarl_error_text(code)` 取文案，
不要在 Swift 里复制字符串。`NyarlBridge.h` 里的 `#define` 只是镜像。

| 码 | 常量 | 文案 | 何时 |
| --- | --- | --- | --- |
| 0 | `NYARL_OK` | ok | 成功 |
| -1 | `NYARL_ERR_INVALID` | 参数无效 | 空串、非 UTF-8、超长、kind/模式不认识 |
| -2 | `NYARL_ERR_NO_SESSION` | 会话已结束 | 没开会话或已经结束 |
| -3 | `NYARL_ERR_BUSY` | 上一次连接正在结束 | 已有会话、或输入队列满 |
| -4 | `NYARL_ERR_INTERNAL` | 内部错误 | 边界上的 panic 被 `guard` 收起 |
| -5 | `NYARL_ERR_UNSUPPORTED` | iOS 骨架尚未接线这项能力 | 现在没有调用点：留着给新能力（`nyarl_configure` 带密钥已经接线） |
| -6 | `NYARL_ERR_FAILED` | 操作未成功 | 后端拒绝（例如本机记录删不掉）；同一进程里重复注入另一把钥 |

`nyarl_run` 例外：失败返回 **文案本身**（动态分配），调用方用 `nyarl_string_free` 释放。
`nyarl_rooms` 同理。其余函数的返回值都是上面的码。

### 事件标签

`meta` 是 UTF-8 JSON 数组，第一个元素是标签。这张表原先与 `src/android.rs:101-160` 的 `dispatch`
逐条同构；现在唯一的分叉是 `pending`（iOS 发、Android 收下不发），其余仍要两处同时改：

| 标签 | 其余字段 |
| --- | --- |
| `ready` | 设备、成员列表或 null、房间号 |
| `display` | 邀请码（给房主自己看的那一份） |
| `connected` | 设备、成员列表 |
| `members` | 成员列表 |
| `pending` | 数组，每项 `{who, short, claimed_at, expires_at, old}`；行序即 `/approve`、`/reject` 的序号 |
| `sync` | 已同步的消息 id 列表 |
| `invite` | 邀请码 |
| `message` | 作者或 null、正文 |
| `file` | 作者或 null、文件名、字节数；**附件字节在 `data` 里**（只有收到的附件才有，发出的没有） |
| `submitted` | 摘要 hex、总数 |
| `delivered` | 作者、摘要 hex 列表 |
| `card` | 展示名、字节数、cid、种子数 |
| `pull` | 展示名、已完成、总数 |
| `pulldone` | 展示名、落盘路径、字节数 |
| `pullfail` | cid、方向（`上传`/`下载`）、原因 |
| `notice` | 一行提示（含「空间不足已改为直传」） |
| `problem` | 一行拒绝/失败原因，界面据此把「下载中…」复位成可重试 |
| `removed` | 无 |


## 需要的 Xcode / 工具链

- macOS 主机 + **Xcode 16 或更新**（Swift 6 编译器；`@main` + `UIApplicationDelegate` 的写法
  自 Xcode 12 起可用，这里按 16 写）
- iOS **15.0** 起（`IPHONEOS_DEPLOYMENT_TARGET = 15.0`，唯一出处是 `ios/project.yml`）；更低的版本没试过
- Swift **5 语言模式**（`SWIFT_VERSION = 5.0`，Xcode 16 新工程的默认）。Swift 6 的严格并发检查
  会对 `static let shared` 和跨队列的可变状态报错，需要额外标注，没验。
- 仓库指定的 Rust **1.96.0**（`rust-toolchain.toml`）
- 两个 Rust target：

```text
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
```

## 把 staticlib 链进 app

`Cargo.toml:9` 的 crate-type 现在是 `["lib", "cdylib", "staticlib"]`。加 `staticlib` 只多产出一个
`.a`，桌面与 Android 的构建产物不变。

```text
# 设备（arm64）与模拟器（arm64-sim）各一份
cargo build --lib --release --target aarch64-apple-ios
cargo build --lib --release --target aarch64-apple-ios-sim

# 打成 XCFramework 交给 Xcode（两个 .a 都是 arm64，lipo 合不了，必须用 xcframework）
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libnyarl.a \
  -library target/aarch64-apple-ios-sim/release/libnyarl.a \
  -output target/ios/Nyarl.xcframework
```

Xcode 里：

1. 新建 iOS App（Interface: Storyboard 或 None 都行；把生成的 `ViewController.swift` 换掉，
   `AppDelegate` 换成 `NyarlApp/AppDelegate.swift`）。
2. 把 `NyarlApp/*.swift`、`NyarlApp/NyarlBridge.h` 和 `Nyarl.xcframework` 拖进工程。
3. Build Settings → `SWIFT_OBJC_BRIDGING_HEADER = NyarlApp/NyarlBridge.h`
   （路径相对 `SRCROOT`，按实际放法调整）。
4. Frameworks, Libraries, and Embedded Content → 加 `Nyarl.xcframework`，Embed 选 **Do Not Embed**
   （静态库）。
5. 链接参数：静态库里的 `getrandom` 在 Apple 上走 `SecRandomCopyBytes`，
   大概率要加 `-framework Security`。**这一条没在真链接里验证过**——链接报未定义符号就补，
   报别的就按报错加。
6. `Info.plist` 片段合并进工程那份（至少 `NSLocalNetworkUsageDescription`）。

如果 `cdylib` 在 iOS 目标上链接失败（iOS 不允许动态库），用下面这条只产出 staticlib，
不必改 `Cargo.toml`：

```text
cargo rustc --lib --release --target aarch64-apple-ios --crate-type staticlib
```

注意：iOS 目标现在继承的是**桌面模块集**（`src/lib.rs:4-15` 的 `not(android)` 分支包含
`network::tor`、`network::transport`、`ui`），因此 `eframe`/`egui`/`fjall`/`fast-socks5`
这些桌面依赖（`Cargo.toml:63-77`）也会被拉进 iOS 构建。这是已知缺口，见 §4.1 与最后一节。

## 四条冲突：iOS 与现有设计

### 4.1 Tor 子进程（移动端统一拒绝，已接线）

现状：`.onion` 中继靠启动外部 Tor 进程（`src/network/tor.rs:318-382`，`Command::new(&executables.tor)`
再 `spawn`）。iOS 不允许 fork/exec 第三方二进制，App 里也没有可执行的 tor。

**现在的判定只有一处**：`RelayEndpoint::parse` 是中继地址的唯一校验入口（建房、邀请码、
房间记录、命令行都走它），它按 `TorExit::platform()` 判——iOS 与 Android 上是
`TorExit::Mobile`，有效 `.onion` 当场返回 `ONION_NEEDS_TOR`：

> iOS/Android 不能启动 Tor 进程，暂不支持 .onion 中继地址，请改用直连中继地址

于是移动端连「校验通过之后那一步」都到不了，更到不了 `spawn`。桌面上是
`TorExit::Process`，`.onion` 照旧交给 `network::tor`（行为不变）。`terminal.rs` 与
`board.rs::dial` 里各留一道兜底，文案同一句。

判定用参数化的 `RelayEndpoint::parse_on(address, TorExit)` 表达，所以「移动端拒、桌面不受影响」
这一组用例在 Windows 上就能跑，不必等 iOS 构建。

纯 Rust 的 Tor 实现（Arti）是长期方案，体积与许可证都要单独评估。

**【需产品决定】**：iOS V1 是否只支持直连中继；要不要为 .onion 单独排期。

### 4.2 device.key 与 Keychain（注入已接线，未编译验证）

原来 iOS 走 `not(android)` 分支，房间存储用落盘的 `device.key`（0600）：0600 只挡同机其他
用户；iOS 上这个文件在 app 容器里，会进 iTunes/iCloud 备份，越狱设备上等同明文。

**现在的链路**（每一步都只做一件事）：

1. `NyarlApp/KeychainStore.swift`：`kSecClassGenericPassword`，
   service = `org.nyarl.room.device-key`，account = `device`，
   `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`（不进 iCloud 钥匙串、不随备份迁到新设备）。
   `loadOrCreateKey()` 读到 32 字节就返回；没有就用 `SecRandomCopyBytes` 生成一把写进去；
   已有记录长度不是 32 就抛错，**不覆盖、不截断**（换钥会让已有房间全部打不开）。
2. `RoomModel.prepare()`（由 `RootView.onAppear` 触发）→ `KeychainStore.loadOrCreateKey()`
   → `NyarlBridge.configure(deviceKey:)` → `nyarl_configure(dir, key, key_len = 32)`。
   读不到密钥只提示一句，不崩。
3. `src/ios.rs`：收下的字节先拷进 `Zeroizing<[u8; 32]>` 再放进进程内的 `DEVICE_KEY`
   （`Mutex`，进程一把；重复注入同一把幂等，注另一把返回 `NYARL_ERR_FAILED`）。
   Drop 时清零；密钥字节不进日志、错误文案与 panic 信息。
4. `src/network/board/durable/local.rs`：iOS 的 `KeyPolicy::platform()` 是 `InjectedOnly`，
   `resolve_key` 优先用注入的那把，**不再创建也不读取 `keys/device.key`**；没有注入就返回可读错误
   「房间存储尚未解锁：缺少进程内注入的身份密钥（iOS 应从 Keychain 读出 32 字节后调 configure）」，
   不会静默生成新钥。桌面（Windows 的 DPAPI 与其余目标的 `device.key`）与 Android 行为不变。

**【需产品决定】**：Keychain 不可用时（设备没解锁过）是拒绝打开房间还是提示重试；
换机迁移时房间是否要跟着走（ThisDeviceOnly 意味着不走）。

### 4.3 cwd 数据根

现状：数据根按「显式参数 → `NYARL_DATA_ROOT` → 平台默认 → 当前工作目录」选
（`src/brand.rs:184-197`）。iOS 是 unix 但既不是 macOS 也不是 android，会落进 XDG 那一支：
`$XDG_DATA_HOME/nyarl` 或 `$HOME/.local/share/nyarl`；取不到就退回 **当前工作目录**。
iOS 的 cwd 是只读的 app bundle，写房间会在第一步就失败。

建议：Swift 侧启动时先调 `nyarl_configure(dir, key)`（`NyarlBridge.configure(deviceKey:)` 已经这么做），
传 app 容器里的 `Application Support/nyarl`；`brand::set_data_root` 进程内只生效一次，
所以必须在第一次读写房间之前调用。长期应把 iOS 显式加进 `platform_default_data_root`，
不再依赖调用顺序。

**【需产品决定】**：容器里的目录名与旧数据迁移策略（现在没有任何 iOS 旧数据，
但目录名一旦定下就是兼容性承诺）。

### 4.4 长连接

现状：durable 房间开一条 TLS TCP 一直挂着，断线后按 1s→2s→…→15s 退避重连
（`src/network/board/durable/client.rs:962` 附近的「连接中断，正在重连…」）。
iOS 切到后台会挂起进程，连接随即被系统掐断；网络切换（Wi-Fi ↔ 蜂窝）也会断。

建议：**前台在线、后台不假装在线**。`sceneWillEnterForeground` 时重建会话
（`nyarl_rooms` 取房间号 → `nyarl_open` → `nyarl_run(mode="open")`），
`didEnterBackground` 时主动 `nyarl_close`，别让界面显示一个已经死掉的「在线」。
不做后台保活，也不申请 `UIBackgroundModes`（理由见 `Info.plist` 注释）。

**【需产品决定】**：断线期间对方发来的消息怎么呈现（下次打开补投？通知？）；
是否接受「必须回到 app 才能收发」；要不要为推送单独排期。

## 无法验证的部分

以下都没有跑过，任何一条都不能当成已验证：

1. **iOS 目标编译**：`cargo build --target aarch64-apple-ios` 从未执行。`src/lib.rs` 的 iOS
   模块集只是按 cfg 推的；`board`/`local`/`secure` 里的 `target_os` 分支在 iOS 上走哪条也只按
   cfg 读过。
2. **链接**：staticlib 没被 `ld` 拉过；`Security.framework` 之外的系统库需求全部未验证；
   XCFramework 没生成过。
3. **Swift 编译**：本机没有 swiftc。`NyarlApp/*.swift`（含新增的 `KeychainStore.swift`）
   只做了逐行人工核对（见下节），不是编译。
4. **C ABI 互操作**：函数指针、`UnsafePointer` 可选性、字符串所有权（`nyarl_string_free`）
   都是按 Clang importer 的规则推的，没有 Xcode 验证。
5. **运行时**：没有模拟器也没有真机。握手、邀请、附件、断线重连、后台恢复、Keychain
   全部没跑过。**Keychain 的读写尤其没跑过**：设备没解锁、未签名/缺 entitlement（`SecItemAdd`
   可能回 `errSecMissingEntitlement` = -34018）这些情形都只在纸面上处理了。
6. **产品行为**：§4 的四条冲突都还没有实现，只有建议。

## 在 Windows 上实际验证了什么

- `cargo check --all-targets`：**0 warning**（`src/ios.rs` 被 `cfg(target_os = "ios")` 摘掉，
  Windows 构建完全不受影响）。
- 为了不只依赖 cfg，把 `src/lib.rs` 的 `#[cfg(target_os = "ios")]` **临时**去掉再跑
  `cargo check --all-targets`：通过、0 warning。这只说明这份代码在 **Windows 的那套模块**
  （`network`/`brand`/`basename` 同一份源码）上语法与类型成立，**不说明 iOS 目标能编过**
  ——iOS 会走平台分支、iOS SDK 与链接参数，这些都没验。检查完门控已恢复。
- `cargo check --target aarch64-apple-ios --lib`：**0 error 0 warning**（做法见本文第一节）。
  这一步顺带担保了 `local.rs` 里那条编译期断言
  `#[cfg(all(target_os = "ios", not(test)))] const _: () = assert!(matches!(KeyPolicy::platform(),
  KeyPolicy::InjectedOnly))`——iOS 上「只认注入」这一支被钉死，改错就编不过。
- `cargo check --target aarch64-linux-android --lib`：0 error 0 warning（Android 模块集，NDK clang）。
- `cargo test --lib`：**486 通过、0 失败**（需要把 `TMP`/`TEMP`/`TMPDIR` 指到工作区内：
  这台机器的 `%TEMP%` 下建临时目录被拒，是环境问题，与代码无关）。
- `cargo test --tests`：9 个测试目标全绿——lib 486、bins 3、`board_e2e` 1、`board_e2e_file` 1、
  `board_e2e_pull` 1、`module_size` 1、`perf_budget` 4、`protocol_fuzz` 8，0 失败。
- 这一轮新增的用例（都在 Windows 上跑）：
  - `durable::local::tests::injected_key_wins_and_leaves_no_device_key`：注入后不建 `keys/`、
    不落 `device.key`；
  - `durable::local::tests::injected_key_short_circuits_the_file_policy`：桌面策略下注入同样优先；
  - `durable::local::tests::injected_only_policy_fails_without_writing_a_key`：没注入就报可读错误，
    盘上不多出任何东西；
  - `durable::local::tests::desktop_policy_is_the_device_key_file`：桌面策略仍是落盘那一支；
  - `durable::local::tests::device_file_policy_still_creates_and_reuses_the_key`：桌面现状不变；
  - `board::tests::mobile_refuses_onion_while_desktop_still_routes_it_through_tor`：
    移动端拒 `.onion`、桌面照旧走 Tor，直连地址两端都能过。
- `cargo fmt --check`：整个 crate 0 差异（本步改的四个 `.rs` 都在内）。
- `ios/Info.plist` 用 Python `plistlib` 解析通过（Xcode 的 plutil 本机没有）。

## Swift 语法自检怎么做的

没有 swiftc，逐行核对，核对项：

- 每个 C 调用与 `NyarlBridge.h` 的声明逐个对参数个数、类型、可选性；
- C 函数指针 `nyarl_event_fn` 的形参是 `UnsafeMutableRawPointer?` / `UnsafePointer<UInt8>?` / `Int`，
  `nyarlEventCallback` 的签名与之一致，且是非捕获的顶层函数（能隐式转 `@convention(c)`）；
- 缓冲区生命周期：所有指针只在一个 `withUnsafeBufferPointer` / `withUnsafeBytes` 闭包内使用，
  `nyarl_run` 是同步阻塞调用，闭包在返回前不会退出；
- 所有权：`nyarl_run`/`nyarl_rooms` 的返回值都经 `nyarl_string_free` 释放一次；
  `nyarl_error_text` 的返回值是静态存储，不释放；
- 有两个 `forgetLocal` 重载（无参 / `room:`），Swift 按参数标签区分，合法；
- `KeychainStore.swift`（新增，**未编译**）：
  - `SecItemCopyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus`、
    `SecItemAdd(_ attributes: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus`
    的实参类型对齐（`[String: Any] as CFDictionary`、`&item`、`nil`）；
  - `SecRandomCopyBytes(_ rnd: SecRandomRef?, _ count: Int, _ bytes: UnsafeMutableRawPointer) -> Int32`，
    闭包显式返回 `OSStatus`（= `Int32`），`Data.withUnsafeMutableBytes` 的 buffer 指针先解包；
  - `kSecClass` / `kSecAttrService` / `kSecAttrAccount` / `kSecValueData` / `kSecAttrAccessible` /
    `kSecReturnData` / `kSecMatchLimit` 都是 `CFString`（`as String` 当字典键），
    `kSecClassGenericPassword` / `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` /
    `kSecMatchLimitOne` 是 `CFString` 值；
  - `errSecSuccess` / `errSecItemNotFound` / `errSecDuplicateItem` / `errSecParam` /
    `errSecDecode` 都是 `OSStatus`；`switch status` 用 `~=`（`Equatable`）匹配，合法；
  - `loadOrCreateKey()` 声明成 `throws -> Data`：正常路径返回 32 字节，失败走
    `KeychainStore.Failure`（`status(OSStatus)` / `wrongLength(Int)`），调用方打印
    `message`，不 `fatalError`；
  - `NyarlBridge.configure(deviceKey:)`：`[UInt8](Data)` 与两层 `withUnsafeBufferPointer`，
    四个实参（指针 + 长度成对）与 `nyarl_configure` 的声明逐个对齐；
  - `RoomModel.prepare`（原来在 `ViewController.startWithDeviceKey`）：
    `catch let Failure as KeychainStore.Failure` 加 catch-all 两段都在，
    `failure.message` 是嵌套枚举的计算属性。

SwiftUI 重写（新界面）这一轮的 11 个文件用的是**词法级机检 + 人工逐个核 API**：

- 机检脚本（Node，不依赖任何 iOS 工具链）：逐字符跑状态机，跳开 `//` 与可嵌套的
  `/* */` 注释，识别 `"…"` 与 `"""…"""` 两种字符串（字符串内的 `\\( … )` 插值先剥掉），
  检查 `() {} []` 是否成对、字符串是否在同一行闭合；
- 单独断言每个文件 ≤ 400 行（工单上限）：当前最长 `BoardEventReducer.swift` 329 行；
- 交叉引用：收集所有视图里的 `model.X` / `model.state.X`，逐个到 `RoomModel.swift` /
  `RoomState.swift` 找定义，缺一个就报；
- 回调面：把 `NyarlBridge` 每个方法的返回类型抽出来，核对 `RoomModel` 里每个
  `bridge.xxx(...)` 的用法——返回 `Bool` 的（`configure` / `forgetLocal(room:)` /
  `pending` / `approve` / `reject` / `leave`）必须被读或者显式 `_ =` 丢掉，返回 `Void` 的
  不能当值用；
- 全仓搜 `ViewController`，确认只剩 `AppDelegate` 里的 `window.rootViewController = host`
  （作为属性名的那个）与本节的历史说明；`ViewController.swift` 已删除。

结果：14 个 Swift 文件 0 个括号/字符串错误，所有引用都有定义，`bridge.` 的调用与返回类型全部对得上。

**机检挡不住、必须上 macOS 才能验的**：

- 类型对齐（`@ViewBuilder` 分支的 `some View`、`ObservedObject` 属性包装、
  `ProgressView(value:)` 要 `Double?`）；
- 视图 body 的复杂度是否超类型推断上限（真超了就把子视图再拆成独立 `private var`；
  这里已按屏幕拆过一轮）；
- iOS 15 可用性：用到的都是 iOS 14 及更早的 API（`Menu`、`onChange(of:perform:)`、
  `ProgressView(value:)`、`@StateObject` / `@ObservedObject`、`.ignoresSafeArea()`、
  `.alert(isPresented:)` / `.alert(item:)`、`.contextMenu`、`@Environment(\.dismiss)`）；
  没有用 iOS 16 的 `NavigationStack` / `Chart` / `.scrollContentBackground` /
  `presentationDetents` / `.toolbarBackground`，也没用已废弃的 `presentationMode`。

这些只能挡语法与类型层面的低级错误，挡不住语义（例如回调线程、后台生命周期）。

## CI 会编到哪一步

`.github/workflows/ios.yml` 在每次 push / PR 跑一条 `macos-latest` 作业，顺序是：

1. `cargo check --target aarch64-apple-ios --lib --locked` —— Rust 侧先过一遍；
2. `bash ios/build-xcframework.sh` —— 出 device 与模拟器两份 staticlib，合成 `Nyarl.xcframework`；
3. `xcodegen generate --spec ios/project.yml` —— **这一步才会碰到 `project.yml`**：sources 里
   任何一条路径写错（目录不存在、文件被漏掉）在这里就红；
4. `xcodebuild -scheme NyarlRoom -sdk iphonesimulator ... build` —— **本轮 14 个 Swift 文件的
   第一次真编译**：语法、类型、`@ViewBuilder` 推断、`iOS 15` 可用性都在这一步出结果；
5. 断言产物：app bundle、arm64 切片、bundle id `org.nyarl.room`、以及四个 C 符号
   （`_nyarl_open` / `_nyarl_configure` / `_nyarl_send` / `_nyarl_run`）真的链进了可执行文件。

所以**本机唯一验不了、CI 会替我们验的，就是第 4 步**。预期与已知风险：

- 预期：第 1–3 步必过（本轮没改 Rust 的 iOS 模块结构，project.yml 的 sources 仍是整目录
  `NyarlApp`，新文件是自动收进去的）；
- 风险最集中的是类型推断：`ChatView` 的 body 里嵌了 `ScrollViewReader` + 条件分支 + 三类消息行，
  超类型检查上限时会报 "unable to type-check this expression in reasonable time"，
  处置办法是把 `body` 里那段 `VStack` 再拆成一个独立的 `private var transcript: some View`；
- 其次 `NyarlCard` 的泛型初始化器与 `@ViewBuilder` 闭包（已显式写 `init(fill:@ViewBuilder content:)`，
  不依赖存储属性上的 result builder 行为）；
- `ApprovalView` 的 `body` 用 `if/else` 直接返回两个分支，靠的是 `View.body` 自带的
  `@ViewBuilder`；`if` 分支返回 `EmptyView` 与 `else` 分支返回 `some View` 在 iOS 15 上是合法的。

第 5 步的符号断言与 app 侧的 Swift 代码无关，但它能证明 `NyarlBridge.swift` 的 C 声明没被改坏。

## 上 macOS 后要按顺序验的事

1. `cargo build --lib --target aarch64-apple-ios` 能过（先不带 `--release`，报错少）。
2. 过不了时先看是不是 §4.1/§4.3 之外的东西在拦：桌面依赖（`eframe` 等）被拉进 iOS 是
   lib.rs 缺 iOS 模块子集，不是 `ios.rs` 的问题。
3. `xcodebuild -create-xcframework` + Xcode 链接，记下缺哪些 `-framework`。
4. 模拟器起 app：`configure(deviceKey:)` 返回 true（Keychain 里能看到一条
   `org.nyarl.room.device-key`）、`rooms()` 返回空数组，且数据根下**没有** `keys/device.key`。
5. 真机对中继建房、入群、发文字、发附件、切后台再回前台。
6. 全部通过后，把本节和上一节改成实际结果，再谈 §4 的实现。

## 构建链路（XcodeGen + XCFramework + CI）

三个文件 + 一个独立工作流构成现在的链路：

| 文件 | 作用 |
| --- | --- |
| `ios/project.yml` | XcodeGen 规格：app 目标 `NyarlRoom`、bundle id `org.nyarl.room`、部署目标 15.0、链接 xcframework 与 Security/Network/Foundation |
| `ios/build-xcframework.sh` | 为 device 与 Apple Silicon 模拟器各编一次 staticlib，合成为 `Nyarl.xcframework`；缺 target 时打印 `rustup target add` 并失败 |
| `ios/release-ios.sh` | 真机打包：`xcodebuild archive`（automatic signing，Team ID 由参数传入）→ 临时 ExportOptions.plist → `-exportArchive` 出 IPA → 打印路径/大小/SHA256。CI 不用它 |
| `.github/workflows/ios.yml` 的 `ios` 作业 | 独立工作流（push / PR / 手动）：装 xcodegen、补两个 Rust target、跑脚本、生成工程、`xcodebuild` 编模拟器 app、断言产物；断言失败时打印 Info.plist 与符号诊断 |

从 crate 根（`nyarl/`）依次执行：

```bash
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
ios/build-xcframework.sh
xcodegen generate --spec ios/project.yml
xcodebuild \
  -project ios/NyarlRoom.xcodeproj \
  -scheme NyarlRoom \
  -sdk iphonesimulator \
  -configuration Debug \
  -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath ios/build \
  CODE_SIGNING_ALLOWED=NO \
  build
```

预期产物：

| 路径 | 内容 |
| --- | --- |
| `target/aarch64-apple-ios/release/libnyarl.a` | device 静态库（arm64） |
| `target/aarch64-apple-ios-sim/release/libnyarl.a` | 模拟器静态库（arm64） |
| `target/ios/Nyarl.xcframework` | 上面两份打包；含 `Info.plist` 与两个 `libnyarl.a` 切片 |
| `ios/NyarlRoom.xcodeproj` | XcodeGen 生成的工程，不入库 |
| `ios/build/Build/Products/Debug-iphonesimulator/NyarlRoom.app` | 模拟器 app（路径由 `-derivedDataPath ios/build` 固定） |

工程里的关键设置（`project.yml` 是唯一出处）：

| 设置 | 值 | 备注 |
| --- | --- | --- |
| `PRODUCT_BUNDLE_IDENTIFIER` | `org.nyarl.room` | |
| `IPHONEOS_DEPLOYMENT_TARGET` | `15.0` | **覆盖本文档早前写的 17.0**：按工单统一到 15.0，两处冲突时以 `project.yml` 为准 |
| `ARCHS` | `arm64` | 静态库没有 x86_64 切片；Intel Mac 上跑模拟器不在范围内 |
| `SWIFT_OBJC_BRIDGING_HEADER` | `NyarlApp/NyarlBridge.h` | C 声明的唯一出处 |
| `ENABLE_BITCODE` | `NO` | Xcode 14 起位码已废弃 |
| `ENABLE_DEBUG_DYLIB` | `NO` | Xcode 16 起 Debug 默认把代码放进 `NyarlRoom.debug.dylib`，`NyarlRoom` 只是空壳；关掉后 CI 才能在可执行文件里断言 C ABI 符号 |
| Debug `CODE_SIGN_IDENTITY` | `-`（ad-hoc） | 模拟器与本机设备不需要账号；CI 用 `CODE_SIGNING_ALLOWED=NO` 整段跳过 |
| 链接 | `Nyarl.xcframework`（Do Not Embed）+ `Security` / `Network` / `Foundation` | 静态库不 embed |

三点行为要知道：

1. `xcodegen generate` **不读**现有 `ios/Info.plist`：它按 XcodeGen 自带的默认键（含
   `CFBundleIdentifier = $(PRODUCT_BUNDLE_IDENTIFIER)`）再加 `project.yml` 的
   `info.properties` 生成并覆盖这个文件（XML 注释会丢）。自定义键必须写进
   `info.properties`，只写在 `ios/Info.plist` 里的键会在下一次生成时消失。
2. 顺序不能反：`xcodegen generate` 时 `target/ios/Nyarl.xcframework` 必须已存在，否则
   XcodeGen 报依赖路径找不到。
3. `build-xcframework.sh` 在编 C 依赖前导出 `IPHONEOS_DEPLOYMENT_TARGET=15.0`（调用方
   已有值时不覆盖）。不设时 cc-rs 会按 runner 上最新 SDK 编 ring 的目标文件，与 15.0 链接
   会刷 `was built for newer 'iOS-simulator' version` 警告。

## 真机与上架

真机安装与上架都需要一个签过名的 app。Rust 侧不用改：`build-xcframework.sh` 已经产出了
device 切片（`aarch64-apple-ios`），缺的是签名与打包这两步。

### 需要的账号与值

- **Apple Developer Program**（付费年费账号）。免费 Apple ID 走不了导出与上架，只能侧载（见下）。
- **Team ID**：10 位字母数字。Xcode → Settings → Accounts 选中账号后能看到，或
  developer.apple.com → Membership 页。组织账号还需要 Agent/Admin 角色才能建证书与描述文件。
- 本脚本只收这一个值：`--team-id`。证书名、Apple ID、口令一概不进脚本、不进 plist——
  自动签名用的凭据由 Xcode 在钥匙串里管。

### 打包一条命令

在 crate 根（`nyarl/`）下：

```bash
ios/build-xcframework.sh                                   # device + 模拟器切片 → target/ios/Nyarl.xcframework
ios/release-ios.sh --team-id ABCDE12345 --output dist/ios  # 默认 --method development
ios/release-ios.sh --team-id ABCDE12345 --method app-store --output dist/ios
```

`--method` 四个取值（对应 `xcodebuild -exportArchive` 的导出方式）：

| method | 用途 | 前提 |
| --- | --- | --- |
| `development`（默认） | 装到本账号描述文件里登记的设备 | 设备 UDID 已在账号里登记 |
| `ad-hoc` | 分发给登记过 UDID 的测试机 | 同上，且设备清单要重建描述文件 |
| `app-store` | 上传 App Store Connect | 已在 App Store Connect 建好 app 记录（bundle id `org.nyarl.room`） |
| `enterprise` | 企业内部分发 | Apple Developer Enterprise Program 账号，普通账号导不出 |

脚本做的事，与失败时先看什么：

1. 查 `xcodebuild` 能跑、`target/ios/Nyarl.xcframework` 与它的 `ios-arm64/libnyarl.a` 都在；
   缺 xcframework 时直接提示先跑 `build-xcframework.sh`。
2. 有 `xcodegen` 就按 `ios/project.yml` 重新生成工程（会重写 `ios/Info.plist`）；没有就用
   已有工程走 `xcodebuild -project`，两样都没有就提示先生成工程。
3. `xcodebuild archive`（Release / `generic/platform=iOS` / `CODE_SIGN_STYLE=Automatic` /
   `DEVELOPMENT_TEAM=<--team-id>` / `-allowProvisioningUpdates`）。
4. 写一份临时 `ExportOptions.plist`（`method`、`teamID`、`signingStyle=automatic`、
   `stripSwiftSymbols`），跑 `xcodebuild -exportArchive`，退出时删掉临时文件。
5. 打印 IPA 路径、大小、SHA256。

产物都落在 `--output` 目录下：`NyarlRoom.xcarchive`、`ipa/NyarlRoom.ipa`、`archive.log`、
`export.log`。退出码：`2` = 参数不对（用法打到 stderr），`1` = 前置检查或 xcodebuild 失败
（失败时把对应日志的最后 40 行打到 stderr），`0` = 导出了 IPA。

常见失败：

- archive 报 `No signing certificate` / `No profiles`：Xcode → Settings → Accounts 里没登录
  该 Team 的账号，或该账号没有这个 bundle id 的权限。
- 导出报 `No profiles for 'org.nyarl.room' were found`：method 与账号类型/描述文件不匹配
  （`ad-hoc` 要求设备已登记，`enterprise` 要求企业账号）。
- `xcodebuild: error: Unable to find a destination`：接了设备却选错 destination；脚本固定用
  `generic/platform=iOS`，出这条说明 Xcode/SDK 装得不完整。

### 先用免费 Apple ID 侧载（不花钱的替代路径）

不想马上买账号时，可以先用免费 Apple ID 把 app 装到自己设备上验证真机行为：

1. Xcode → Settings → Accounts 加一个普通 Apple ID（会得到 Personal Team）。
2. Xcode 打开 `ios/NyarlRoom.xcodeproj`（没有就先 `xcodegen generate --spec ios/project.yml`），
   Target → Signing & Capabilities 勾 Automatically manage signing，Team 选 Personal Team，
   bundle id 改成你自己的（`org.nyarl.room` 可能被占）。
3. 选中真机，Run。第一次要在设备上「设置 → 通用 → VPN与设备管理」里信任这个开发者。

限制（这些是 Apple 的规则，不是本仓库的）：

- 签名 **7 天**过期，过期后 app 打不开，要重新 Run 一次续签。
- 同时最多 **3 个** 自签 app（每台设备、每个账号）。
- 不能导出 IPA、不能分发、不能上架；描述文件不覆盖他人设备。

所以免费路径只能回答「真机上能不能跑、能不能联网建房」，回答不了「能不能发出去」。

### 认证信息放哪

脚本与 plist 里没有任何凭据，需要认证的地方只有两处，都由外部工具管：

- **签名**：Xcode → Settings → Accounts 登录账号，自动签名从钥匙串取证书与描述文件。
- **公证 / 命令行上传**（要把东西传到 Apple 时）：先用
  `xcrun notarytool store-credentials <profile名>` 把 App Store Connect API key 或专用密码存进
  钥匙串，再把 profile 名传给对应工具。凭据在钥匙串里，不进仓库、不进命令行历史。

### 本仓库无法验证的部分

这台机器是 Windows，下面这些一条都没跑过，不能当成已验证：

1. `release-ios.sh` 只在 **桩 `xcodebuild`/`xcodegen`** 上试跑过（成功路径 + 缺参数、
   缺 xcframework、archive 失败、导出失败、无 xcodegen 等分支），真实 Xcode 一次没跑。
2. 真机签名、描述文件生成、`-exportArchive` 的真实行为，以及 IPA 能不能装、能不能联网建房，
   全部没验。
3. 上架链路（App Store Connect 记录、审核、隐私清单）没碰过。**app 没有 AppIcon**
   （`NyarlApp/` 里没有 `.xcassets`）：上传 App Store Connect 时会因缺图标被拒，得先补图标。
4. 免费账号侧载（7 天重签、3 个 app 上限）是按 Apple 的规则写的，没有实测。
5. `method=enterprise` 需要企业账号，本仓库没有，路径未验。

## 链路验证到哪（2026-12-05）

GitHub 上的独立 `iOS` 工作流（`.github/workflows/ios.yml`，`macos-latest`）已跑通，
9 个步骤全绿，单次约 2 分半。本机仍是 Windows，物理设备与运行时没验。

已由 CI 实际跑过：

1. `build-xcframework.sh` 全流程（真实 cargo / rustup / lipo / xcodebuild）：两个 Rust
   target 都产出 `libnyarl.a`、都是 arm64，`xcodebuild -create-xcframework` 合成成功。
2. `cargo build --lib --target aarch64-apple-ios(-sim)`：两目标都过，没走到 cdylib
   链接失败后只编 staticlib 的回退分支。
3. `xcodegen generate`（brew 最新版，本轮 2.49.0）：工程生成成功；`ios/Info.plist`
   由 XcodeGen 按默认键 + `info.properties` 重写。
4. `xcodebuild -scheme NyarlRoom -sdk iphonesimulator`：Swift 全量编译、桥接头与链接都过，
   模拟器切片被链进 app。
5. 产物断言：app 与两个 `.a` 都是 arm64，bundle id 是 `org.nyarl.room`，`nm -g` 能在
   `NyarlRoom` 可执行文件里找到 `_nyarl_open` / `_nyarl_configure`。

仍然没验证：

- 真机：device 切片只验了 `lipo` 架构，没装机、没联网建房；真机签名要开发者账号。
- 模拟器启动 app、点按钮跑通 configure / create / join / 发消息：CI 只编不跑。
- 运行时行为（回调线程、后台挂起、重连）与 Swift 6 严格并发，见「无法验证」一节。
- 版本漂移：CI 用 `macos-latest` 与 brew 最新 xcodegen，版本没固定。runner 升级后先看
  `xcodebuild -version`，以及 `ENABLE_DEBUG_DYLIB` 这类新默认值有没有变。

失败时先看：

- 报 `../target/ios/Nyarl.xcframework` 找不到 → `xcodegen generate` 跑在脚本之前了。
- 报缺 `-framework` / 未定义符号 → 把缺的库加进 `project.yml` 的 `dependencies`；
  只有 C ABI 符号找不到时，先确认 `ENABLE_DEBUG_DYLIB` 还是 `NO`。
- 报解析错 → 先查 `project.yml` 缩进（`info.properties` 与 `schemes` 两段最容易写坏）。
- 断言失败 → 工作流会打印 app 的 `Info.plist` 与 `nm` 里 `nyarl` 开头的符号。

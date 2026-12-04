# iOS 骨架（未编译验证）

本目录和 `src/ios.rs` **没有在 iOS 上链接或运行过**。构建机是 Windows，没有 macOS 与 Xcode。
Rust 侧的编译检查能在本机跑：`cargo check --target aarch64-apple-ios --lib` 目前 0 error 0 warning
（做法见下一节）。所以这里的每一句「iOS 上会怎样」都还是纸面结论，需要在 macOS 上复核
（清单见最后一节）。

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
| `NyarlApp/AppDelegate.swift` | 手工搭窗口（没有 storyboard / scene manifest） |
| `NyarlApp/ViewController.swift` | 最小界面：中继地址、TLS 指纹、创建按钮、事件日志 |
| `Info.plist` | 要合并进 app 的键（**不是**完整 plist） |

没有提交 `.xcodeproj`：工程文件是 Xcode 生成的二进制式 plist，在 Windows 上写不出来，
也不该由脚本拼。按下面「链接 staticlib」在 Xcode 里建一次工程即可。

## 能力面（对齐 `src/android.rs`）

C 侧一个会话同一时刻只允许一个（`nyarl_open` 用 `NYARL_ERR_BUSY` 拒绝第二个），
和 Android 的「一个前台房间」一致。事件是推送，不是轮询：`nyarl_run` 阻塞在调用线程，
每来一个 `BoardEvent` 就回调一次 `nyarl_event_fn`。

| 工单里的名字 | C 函数 | 对应 Android | 说明 |
| --- | --- | --- | --- |
| create | `nyarl_run(mode="create", value=地址, pin=指纹)` | `run("create")` | 建房 |
| join | `nyarl_run(mode="join", value=邀请码)` | `run("join")` | 一次性邀请码入群 |
| send | `nyarl_send(kind=0..5)` | `send(kind)` | 文字、邀请、附件、移除、已展示、忘记 |
| attach | `nyarl_send(kind=2, text=文件名, data=字节)` | `send(2)` | ≤ 8 MiB 直传 |
| poll | `nyarl_run` 的 `sink` 回调 | `Sink.event` | 标签表见下节；Swift 侧在后台队列调用 `nyarl_run` |
| close | `nyarl_close` | `close` | 取消正在跑的会话（握手没完成也算） |
| configure | `nyarl_configure(dir, key)` | `configure(dir, key)` | 只接线了数据根，密钥分支见 §4.2 |
| rooms | `nyarl_rooms` | `rooms` | JSON 字符串数组 |
| forgetLocal | `nyarl_forget_local` | `forgetLocal` | 只删本机凭据 |

`nyarl_send` 的 kind 与 Android 同一套编号（`src/ios.rs:235` 的表格）：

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

### 错误码与文案

错误码和文案只在 `src/ios.rs:32-56` 定义一处；Swift 侧用 `nyarl_error_text(code)` 取文案，
不要在 Swift 里复制字符串。`NyarlBridge.h` 里的 `#define` 只是镜像。

| 码 | 常量 | 文案 | 何时 |
| --- | --- | --- | --- |
| 0 | `NYARL_OK` | ok | 成功 |
| -1 | `NYARL_ERR_INVALID` | 参数无效 | 空串、非 UTF-8、超长、kind/模式不认识 |
| -2 | `NYARL_ERR_NO_SESSION` | 会话已结束 | 没开会话或已经结束 |
| -3 | `NYARL_ERR_BUSY` | 上一次连接正在结束 | 已有会话、或输入队列满 |
| -4 | `NYARL_ERR_INTERNAL` | 内部错误 | 边界上的 panic 被 `guard` 收起 |
| -5 | `NYARL_ERR_UNSUPPORTED` | iOS 骨架尚未接线这项能力 | `nyarl_configure` 带密钥 |
| -6 | `NYARL_ERR_FAILED` | 操作未成功 | 后端拒绝（例如本机记录删不掉） |

`nyarl_run` 例外：失败返回 **文案本身**（动态分配），调用方用 `nyarl_string_free` 释放。
`nyarl_rooms` 同理。其余函数的返回值都是上面的码。

### 事件标签

`meta` 是 UTF-8 JSON 数组，第一个元素是标签（与 `src/android.rs:101-160` 的 `dispatch` 同构，
两处要同时改）：

| 标签 | 其余字段 |
| --- | --- |
| `ready` | 设备、成员列表或 null、房间号 |
| `display` | 邀请码（给房主自己看的那一份） |
| `connected` | 设备、成员列表 |
| `members` | 成员列表 |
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

`Pending`（房主待批申请）和 Android 一样**收下不发**：iOS 骨架没有房主审批页面。

## 需要的 Xcode / 工具链

- macOS 主机 + **Xcode 16 或更新**（Swift 6 编译器；`@main` + `UIApplicationDelegate` 的写法
  自 Xcode 12 起可用，这里按 16 写）
- iOS **17.0** 起（`IPHONEOS_DEPLOYMENT_TARGET = 17.0`）；更低的版本没试过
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

1. 新建 iOS App（Interface: Storyboard 或 None 都行；把生成的 `ViewController.swift` 换掉）。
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

### 4.1 Tor 子进程

现状：`.onion` 中继靠启动外部 Tor 进程（`src/network/tor.rs:318-382`，`Command::new(&executables.tor)`
再 `spawn`）。iOS 不允许 fork/exec 第三方二进制，App 里也没有可执行的 tor。

建议：iOS 上直接拒绝 `.onion` 地址并给一句明确文案（`src/network/board/terminal.rs:705-706`
已有「安卓版目前支持直连中继」这类分支，扩成移动端统一判定即可），不要走到启动进程那一步。
纯 Rust 的 Tor 实现（Arti）是长期方案，体积与许可证都要单独评估。

**【需产品决定】**：iOS V1 是否只支持直连中继；要不要为 .onion 单独排期。

### 4.2 明文 device.key

现状：iOS 走 `not(android)` 分支，房间存储用落盘的 `device.key`
（`src/network/board/durable/local.rs:130`、`:140-143`，权限 0600）。0600 只挡同机其他用户；
iOS 上这个文件在 app 容器里，会进 iTunes/iCloud 备份，越狱设备上等同明文。

建议：device.key 放 **Keychain**，不落盘。做法：

- `kSecClass = kSecClassGenericPassword`，service 固定（例如 `org.nyarl.room.device-key`），
  account 固定；
- `kSecAttrAccessible = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
  （不进 iCloud 钥匙串、不随备份迁移到新设备）；
- 32 字节直接写进 Keychain，启动时读出来交给 Rust；`local.rs` 里 iOS 分支改用这个来源，
  不再创建/读取 `keys/device.key`；
- `nyarl_configure` 的 `key_len == 32` 分支现在是 `NYARL_ERR_UNSUPPORTED`（`src/ios.rs:306-328`），
  就是留给这个注入点的：现在收下密钥会让人以为它已经生效。

**【需产品决定】**：Keychain 不可用时（设备没解锁过）是拒绝打开房间还是提示重试；
换机迁移时房间是否要跟着走（ThisDeviceOnly 意味着不走）。

### 4.3 cwd 数据根

现状：数据根按「显式参数 → `NYARL_DATA_ROOT` → 平台默认 → 当前工作目录」选
（`src/brand.rs:184-197`）。iOS 是 unix 但既不是 macOS 也不是 android，会落进 XDG 那一支：
`$XDG_DATA_HOME/nyarl` 或 `$HOME/.local/share/nyarl`；取不到就退回 **当前工作目录**。
iOS 的 cwd 是只读的 app bundle，写房间会在第一步就失败。

建议：Swift 侧启动时先调 `nyarl_configure(dir)`（`NyarlBridge.configure()` 已经这么做），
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
3. **Swift 编译**：本机没有 swiftc。`NyarlApp/*.swift` 只做了逐行人工核对（见下节），
   不是编译。
4. **C ABI 互操作**：函数指针、`UnsafePointer` 可选性、字符串所有权（`nyarl_string_free`）
   都是按 Clang importer 的规则推的，没有 Xcode 验证。
5. **运行时**：没有模拟器也没有真机。握手、邀请、附件、断线重连、后台恢复、Keychain
   全部没跑过。
6. **产品行为**：§4 的四条冲突都还没有实现，只有建议。

## 在 Windows 上实际验证了什么

- `cargo check --all-targets`：**0 warning**（`src/ios.rs` 被 `cfg(target_os = "ios")` 摘掉，
  Windows 构建完全不受影响）。
- 为了不只依赖 cfg，把 `src/lib.rs` 的 `#[cfg(target_os = "ios")]` **临时**去掉再跑
  `cargo check --all-targets`：通过、0 warning。这只说明这份代码在 **Windows 的那套模块**
  （`network`/`brand`/`basename` 同一份源码）上语法与类型成立，**不说明 iOS 目标能编过**
  ——iOS 会走平台分支、iOS SDK 与链接参数，这些都没验。检查完门控已恢复。
- `cargo test --lib`：453 通过、0 失败（需要把 `TMP`/`TEMP`/`TMPDIR` 指到工作区内：
  这台机器的 `%TEMP%` 下建临时目录被拒，是环境问题，与代码无关）。
- `cargo fmt --check`：整个 crate 0 差异；`rustfmt --edition 2021 --check src/ios.rs` 单独检查也是 0。
  （开工时基线的 fmt 差异全在别人正在改的 `network/board/durable/server/*.rs`，本步没碰那些文件，
  收尾时那些差异已被并发改动自己抚平。）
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
- 有两个 `forgetLocal` 重载（无参 / `room:`），Swift 按参数标签区分，合法。

这些只能挡语法与类型层面的低级错误，挡不住语义（例如回调线程、后台生命周期）。

## 上 macOS 后要按顺序验的事

1. `cargo build --lib --target aarch64-apple-ios` 能过（先不带 `--release`，报错少）。
2. 过不了时先看是不是 §4.1/§4.3 之外的东西在拦：桌面依赖（`eframe` 等）被拉进 iOS 是
   lib.rs 缺 iOS 模块子集，不是 `ios.rs` 的问题。
3. `xcodebuild -create-xcframework` + Xcode 链接，记下缺哪些 `-framework`。
4. 模拟器起 app：`configure()` 返回 true、`rooms()` 返回空数组。
5. 真机对中继建房、入群、发文字、发附件、切后台再回前台。
6. 全部通过后，把本节和上一节改成实际结果，再谈 §4 的实现。

//! iOS 骨架：把同一个 live-room 实现（`network::board`）导出成 C ABI，能力面对齐
//! `src/android.rs`（open / run / close / send / configure / rooms / forgetLocal）。
//!
//! 本文件只在 `target_os = "ios"` 下编译（声明见 `lib.rs`），Windows 与 Android 构建不参与。
//!
//! 房间存储密钥由 Swift 侧从 Keychain 读出 32 字节、经 `nyarl_configure` 注入本进程，
//! 留在 [`DEVICE_KEY`] 里给 `network::board::durable::local` 取用；内存是 `Zeroizing`，
//! Drop 时清零，密钥字节不进日志、错误文案与 panic 信息。
//!
//! Rust 侧已能编译：`cargo check --target aarch64-apple-ios --lib` 在 Windows 构建机上 0 error
//! 0 warning（没有 Xcode 时用 NDK 的 clang 加一个最小的 `TargetConditionals.h` 头文件桩编
//! ring 的 C，步骤见 `ios/README.md`「在 Windows 上跑 iOS 检查」）。
//! **仍未在 iOS 上链接或运行过**：staticlib 没链进过真实 .app。ABI 兼容性、`getrandom` 对
//! Security.framework 的依赖、后台与 Keychain 行为都待有 macOS 的机器复核（见 `ios/README.md`）。
//!
//! 事件经 C 回调送出：`meta` 是 UTF-8 JSON 标签数组（标签表与 `android.rs::dispatch` 同构，
//! 两处要同时改），`data` 只在收到附件时带字节。回调在 `nyarl_run` 的调用线程上同步触发。
use crate::{
    basename::sanitize_download_basename,
    network::board::{self, Attachment, BoardEvent, BoardInput},
};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::{
    ffi::{c_char, c_void, CStr, CString},
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc,
    },
};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

// ---- 错误码与文案：对外只认这一处。Swift 侧用 `nyarl_error_text` 取文案，不要复制字符串。----

/// 成功。
pub const NYARL_OK: i32 = 0;
/// 参数无效：空串、非 UTF-8、超出长度上限，或 `kind` / `mode` 不认识。
pub const NYARL_ERR_INVALID: i32 = -1;
/// 会话不存在或已经结束（`nyarl_close` 之后，或 `nyarl_run` 已返回）。
pub const NYARL_ERR_NO_SESSION: i32 = -2;
/// 队列满或已有会话在跑：这一条没有受理，可以重试。
pub const NYARL_ERR_BUSY: i32 = -3;
/// 内部错误：边界上的 panic 被 `guard` 收起。
pub const NYARL_ERR_INTERNAL: i32 = -4;
/// 该能力在 iOS 骨架里尚未接线。为 ABI 兼容留着：`nyarl_configure` 不再返回它
/// （带密钥的配置已经接线），见 `ios/README.md` §4.2。
pub const NYARL_ERR_UNSUPPORTED: i32 = -5;
/// 调用本身合法，后端没有成功（例如本地记录删不掉）。
pub const NYARL_ERR_FAILED: i32 = -6;

const TEXT_OK: &CStr = c"ok";
const TEXT_INVALID: &CStr = c"参数无效";
const TEXT_NO_SESSION: &CStr = c"会话已结束";
const TEXT_BUSY: &CStr = c"上一次连接正在结束";
const TEXT_INTERNAL: &CStr = c"内部错误";
const TEXT_UNSUPPORTED: &CStr = c"iOS 骨架尚未接线这项能力";
const TEXT_FAILED: &CStr = c"操作未成功";
const TEXT_UNKNOWN: &CStr = c"未知错误码";
const TEXT_BAD_MODE: &CStr = c"无效的房间操作";

/// 错误码对应的文案（静态存储，**不要释放**）。未知码返回「未知错误码」。
#[no_mangle]
pub extern "C" fn nyarl_error_text(code: i32) -> *const c_char {
    let text = match code {
        NYARL_OK => TEXT_OK,
        NYARL_ERR_INVALID => TEXT_INVALID,
        NYARL_ERR_NO_SESSION => TEXT_NO_SESSION,
        NYARL_ERR_BUSY => TEXT_BUSY,
        NYARL_ERR_INTERNAL => TEXT_INTERNAL,
        NYARL_ERR_UNSUPPORTED => TEXT_UNSUPPORTED,
        NYARL_ERR_FAILED => TEXT_FAILED,
        _ => TEXT_UNKNOWN,
    };
    text.as_ptr()
}

/// CStr 常量转 Rust 字符串（只在错误路径上分配）。
fn ctext(text: &'static CStr) -> String {
    text.to_string_lossy().into_owned()
}

// ---- 会话状态：与 `android.rs` 同构，一个进程一个前台房间 ----

type Job = (mpsc::Receiver<BoardInput>, oneshot::Receiver<()>);

struct Active {
    id: i64,
    input: mpsc::Sender<BoardInput>,
    stop: oneshot::Sender<()>,
    job: Option<Job>,
}

static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);
static SERIAL: AtomicI64 = AtomicI64::new(1);

/// 进程内注入的房间存储密钥：`nyarl_configure` 收下 32 字节后放在这里，
/// `network::board::durable::local` 的 iOS 分支取它当 `sealed_box` 的钥，
/// 于是 iOS 上不再创建也不读取 `keys/device.key`。
static DEVICE_KEY: Mutex<Option<Zeroizing<[u8; 32]>>> = Mutex::new(None);

/// 事件回调。`meta`/`data` 只在本次调用内有效：回调返回后 Rust 侧立刻释放缓冲区，
/// Swift 必须当场拷贝（`Data(bytes:count:)` / `String(decoding:as:)`）。
/// `data` 只在「收到附件」时非空，其余事件传空指针。
pub type EventSink = extern "C" fn(
    ctx: *mut c_void,
    meta: *const u8,
    meta_len: usize,
    data: *const u8,
    data_len: usize,
);

/// 把 FFI 边界上的 panic 挡在这里：`extern "C"` 里的展开无处可落，会直接 abort 整个应用。
/// panic 一律换成各导出函数既有的失败返回值，让调用失败可见（与 `android.rs::guard` 同一做法）。
fn guard<T>(fail: T, body: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(_) => fail,
    }
}

// ---- 导出函数 ----

/// 建一个会话通道，返回正数会话号。对应 `Java_org_nyarl_room_Bridge_open`。
///
/// 已有未结束的会话返回 [`NYARL_ERR_BUSY`]；panic 兜底返回 [`NYARL_ERR_INTERNAL`]。
#[no_mangle]
pub extern "C" fn nyarl_open() -> i64 {
    guard(i64::from(NYARL_ERR_INTERNAL), || {
        let mut slot = ACTIVE.lock();
        if slot.is_some() {
            return i64::from(NYARL_ERR_BUSY);
        }
        let id = SERIAL.fetch_add(1, Ordering::Relaxed);
        let (input, rx) = mpsc::channel(8);
        let (stop, cancel) = oneshot::channel();
        *slot = Some(Active {
            id,
            input,
            stop,
            job: Some((rx, cancel)),
        });
        id
    })
}

/// 结束会话：取消正在跑的 `nyarl_run`（握手没完成也算）。对应 `..._close`。
///
/// 没有这个会话时返回 [`NYARL_ERR_NO_SESSION`]。关闭之后、`nyarl_run` 返回之前，
/// 可能还有一条事件到达；以 `nyarl_run` 返回为准。
#[no_mangle]
pub extern "C" fn nyarl_close(id: i64) -> i32 {
    guard(NYARL_ERR_INTERNAL, || {
        if close_session(id) {
            NYARL_OK
        } else {
            NYARL_ERR_NO_SESSION
        }
    })
}

fn close_session(id: i64) -> bool {
    let mut slot = ACTIVE.lock();
    if slot.as_ref().is_some_and(|s| s.id == id) {
        if let Some(s) = slot.take() {
            let _ = s.stop.send(());
        }
        return true;
    }
    false
}

/// 跑一次房间会话（阻塞到结束）。对应 `Java_..._run`。
///
/// `mode` 只认 `"create"` / `"open"` / `"join"`，映射到 `run_session` 的
/// `create <中继地址> <pin>` / `open <房间号>` / `join-code <邀请码>`。
/// 成功返回空串；失败返回错误文案（UTF-8）。返回值由 **调用方** 用
/// [`nyarl_string_free`] 释放；返回 NULL 表示文案都分配不出来（按失败处理）。
///
/// `sink` 为 NULL 时没有地方送事件：第一件事件就会结束会话，`nyarl_run` 随即返回。
#[no_mangle]
pub extern "C" fn nyarl_run(
    id: i64,
    mode: *const u8,
    mode_len: usize,
    value: *const u8,
    value_len: usize,
    pin: *const u8,
    pin_len: usize,
    ctx: *mut c_void,
    sink: Option<EventSink>,
) -> *mut c_char {
    let result = guard(Err(ctext(TEXT_INTERNAL)), || -> Result<(), String> {
        let (rx, cancel) = ACTIVE
            .lock()
            .as_mut()
            .filter(|s| s.id == id)
            .and_then(|s| s.job.take())
            .ok_or_else(|| ctext(TEXT_NO_SESSION))?;
        let mode = text_arg(mode, mode_len).ok_or_else(|| ctext(TEXT_INVALID))?;
        let value = text_arg(value, value_len).ok_or_else(|| ctext(TEXT_INVALID))?;
        let pin = text_arg(pin, pin_len).ok_or_else(|| ctext(TEXT_INVALID))?;
        let args = match mode.as_str() {
            "create" => vec!["create".to_string(), value, pin],
            "open" => vec!["open".to_string(), value],
            "join" => vec!["join-code".to_string(), value],
            _ => return Err(ctext(TEXT_BAD_MODE)),
        };
        crate::network::secure::secure_init();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(async {
            tokio::select! {
                result = board::run_session(args, rx, |e| {
                    if !dispatch(ctx, sink, e) {
                        // 事件送不出去就结束会话：与 android 侧「回调失败即 close」同一条路径。
                        close_session(id);
                    }
                }) => result,
                _ = cancel => Ok(()),
            }
        })
    });
    close_session(id);
    to_c_string(result.err().unwrap_or_default())
}

/// 投递一条输入。0–8 与 `android.rs::send` 是同一套编号；9–13 是 iOS 先补的（Android 尚未接）：
///
/// | kind | 含义 | `text` | `data` |
/// | --- | --- | --- | --- |
/// | 0 | 发言 | 正文（非空，≤ `MAX_TEXT`） | 不用 |
/// | 1 | 生成邀请码 | 不用 | 不用 |
/// | 2 | 发附件 | 文件名 | 字节（≤ 8 MiB） |
/// | 3 | 移除成员 | 设备标识 | 不用 |
/// | 4 | 标记邀请码已展示 | 邀请码 | 不用 |
/// | 5 | 忘记本机凭据 | 不用 | 不用 |
/// | 6 | 种子直传 | 本机绝对路径 | 不用 |
/// | 7 | `/pull` | 完整或 12 位以上前缀的 cid | 不用 |
/// | 8 | `/drop` | 同 7 | 不用 |
/// | 9 | `/pending`（房主看待批列表） | 不用 | 不用 |
/// | 10 | `/approve 序号` | 1 起的十进制序号，≤ 待批上限 | 不用 |
/// | 11 | `/reject 序号` | 同 10 | 不用 |
/// | 12 | `/leave`（退出群组） | 不用 | 不用 |
/// | 13 | 大文件发送（`BoardInput::SendFile`） | 本机绝对路径 | 不用 |
///
/// 9–13 与 6–8 同一条路：后端入口只有 CLI 串（`BoardInput::Terminal`）与
/// `BoardInput::SendFile`，与桌面 GUI 同一处解析。命令串语法归后端，这里只判死能判死的
/// 那几样——序号是不是十进制、是不是 1 起、有没有超出队列上限，路径在不在、是不是普通文件。
/// 待批队列的上限是成员上限（`board::MAX_MEMBERS`，见 `durable/server/pending.rs` 的
/// `MAX_PENDING`），所以序号超过它就是越界，本地直接判非法，不必等后端回一句「没有匹配」。
///
/// 返回 [`NYARL_OK`] 表示已受理，其余见错误码。对应 `Java_..._send`。
#[no_mangle]
pub extern "C" fn nyarl_send(
    id: i64,
    kind: i32,
    text: *const u8,
    text_len: usize,
    data: *const u8,
    data_len: usize,
) -> i32 {
    guard(NYARL_ERR_INTERNAL, || {
        let sender = ACTIVE
            .lock()
            .as_ref()
            .filter(|s| s.id == id)
            .map(|s| s.input.clone());
        let Some(sender) = sender else {
            return NYARL_ERR_NO_SESSION;
        };
        let Some(text) = text_arg(text, text_len) else {
            return NYARL_ERR_INVALID;
        };
        let action = match kind {
            0 if !text.trim().is_empty() && text.len() <= board::MAX_TEXT => BoardInput::Say(text),
            1 => BoardInput::Invite,
            2 => {
                let Ok(name) = sanitize_download_basename(&text) else {
                    return NYARL_ERR_INVALID;
                };
                // 空文件在 Swift 侧是 nil 指针 + 长度 0，和 Java 的空数组一样要能发出去。
                if name.len() > 255 || data_len > board::FILE_LIMIT {
                    return NYARL_ERR_INVALID;
                }
                let Some(bytes) = (unsafe { arg_bytes(data, data_len, board::FILE_LIMIT) }) else {
                    return NYARL_ERR_INVALID;
                };
                let mut copy = Zeroizing::new(Vec::with_capacity(bytes.len()));
                copy.extend_from_slice(bytes);
                BoardInput::File(Attachment {
                    name,
                    data: Arc::new(copy),
                })
            }
            3 => BoardInput::Remove(text),
            4 => BoardInput::Displayed(text),
            5 => BoardInput::Forget,
            // 6/7/8 走拉取通道：后端入口只有 CLI 串（BoardInput::Terminal），与桌面 GUI 同一条路。
            6 => {
                // 路径由 Swift 侧落在 app 容器里；不存在或不是普通文件就不派发。
                if !Path::new(&text).metadata().is_ok_and(|m| m.is_file()) {
                    return NYARL_ERR_INVALID;
                }
                BoardInput::Terminal(format!("/offer {text}"))
            }
            7 if is_cid_arg(&text) => BoardInput::Terminal(format!("/pull {text}")),
            8 if is_cid_arg(&text) => BoardInput::Terminal(format!("/drop {text}")),
            9 => BoardInput::Terminal("/pending".into()),
            // 序号按解析出来的十进制重新拼，`007` 与 `7` 发出去是同一条命令。
            10 => match pending_index(&text, board::MAX_MEMBERS) {
                Some(index) => BoardInput::Terminal(format!("/approve {index}")),
                None => return NYARL_ERR_INVALID,
            },
            11 => match pending_index(&text, board::MAX_MEMBERS) {
                Some(index) => BoardInput::Terminal(format!("/reject {index}")),
                None => return NYARL_ERR_INVALID,
            },
            12 => BoardInput::Terminal("/leave".into()),
            // 路径只查「存在且是普通文件」：符号链接指向普通文件也算（先例见 `--board` 的 `/offer`）。
            13 => match sendfile_path(&text) {
                Some(path) => BoardInput::SendFile { path },
                None => return NYARL_ERR_INVALID,
            },
            _ => return NYARL_ERR_INVALID,
        };
        match sender.try_send(action) {
            Ok(()) => NYARL_OK,
            Err(_) => NYARL_ERR_BUSY,
        }
    })
}

/// 设数据根与房间存储密钥。对应 `Java_..._configure`，语义与 Android 一致：
///
/// - `key_len == 0`：只设数据根（`brand::set_data_root`，进程内只生效一次），返回 [`NYARL_OK`]。
///   房间根随之变成 `<dir>/rooms-v6` 与 `<dir>/rooms-v7`。
/// - `key_len == 32`：先收下这 32 字节（拷进 `Zeroizing`，留在 [`DEVICE_KEY`]），再设数据根，
///   返回 [`NYARL_OK`]。之后 `local.rs` 的 iOS 分支用它加封房间资料，**不再**创建或读取
///   `keys/device.key`。同一进程里重复注**另一把**钥返回 [`NYARL_ERR_FAILED`]：换钥会让已有
///   房间全部打不开。
/// - 其它长度：返回 [`NYARL_ERR_INVALID`]。
///
/// 收下密钥不等于它一定用得成：没注入时打开房间会拿到「房间存储尚未解锁」这条可读错误，
/// 不会静默另造一把钥。
#[no_mangle]
pub extern "C" fn nyarl_configure(
    dir: *const u8,
    dir_len: usize,
    key: *const u8,
    key_len: usize,
) -> i32 {
    guard(NYARL_ERR_INTERNAL, || {
        let Some(dir) = text_arg(dir, dir_len) else {
            return NYARL_ERR_INVALID;
        };
        if dir.is_empty() || !matches!(key_len, 0 | 32) {
            return NYARL_ERR_INVALID;
        }
        if key_len == 32 {
            let Some(bytes) = (unsafe { arg_bytes(key, key_len, 32) }) else {
                return NYARL_ERR_INVALID;
            };
            // 先拷进 Zeroizing 再交出去：调用方缓冲区里的字节不跟着我们活过这一步。
            let mut owned = Zeroizing::new([0u8; 32]);
            owned.copy_from_slice(bytes);
            if install_device_key(owned).is_err() {
                return NYARL_ERR_FAILED;
            }
        }
        crate::brand::set_data_root(Path::new(&dir));
        NYARL_OK
    })
}

/// 装一把身份密钥。同一把重复装是幂等的；装另一把就是配置冲突（与 Android 侧走
/// `local::configure` 时的「房间存储已初始化」同一口径）。
///
/// 失败只回静态文案：这里不格式化任何密钥字节。
fn install_device_key(key: Zeroizing<[u8; 32]>) -> std::result::Result<(), &'static str> {
    let mut slot = DEVICE_KEY.lock();
    match slot.as_ref() {
        Some(existing) if **existing != *key => Err("房间存储已初始化"),
        Some(_) => Ok(()),
        None => {
            *slot = Some(key);
            Ok(())
        }
    }
}

/// 已经注入的密钥的一份拷贝（`Zeroizing` 的克隆同样在 Drop 时清零）。
///
/// 没有注入就是 `None`：`local.rs` 据此报「房间存储尚未解锁」，不另造一把钥。
pub(crate) fn injected_key() -> Option<Zeroizing<[u8; 32]>> {
    DEVICE_KEY.lock().as_ref().map(|key| Zeroizing::new(**key))
}

/// 这台机器上保存过的房间号（UTF-8 JSON 字符串数组）。对应 `..._rooms`。
/// 返回值由 **调用方** 用 [`nyarl_string_free`] 释放；失败（panic 兜底）返回 NULL。
#[no_mangle]
pub extern "C" fn nyarl_rooms() -> *mut c_char {
    guard(std::ptr::null_mut(), || {
        to_c_string(json!(board::saved_rooms()).to_string())
    })
}

/// 只删本机对这个房间的凭据（不动群里的其它设备）。对应 `..._forgetLocal`。
#[no_mangle]
pub extern "C" fn nyarl_forget_local(room: *const u8, room_len: usize) -> i32 {
    guard(NYARL_ERR_INTERNAL, || {
        let Some(room) = text_arg(room, room_len) else {
            return NYARL_ERR_INVALID;
        };
        match board::forget_local(&room) {
            Ok(()) => NYARL_OK,
            Err(_) => NYARL_ERR_FAILED,
        }
    })
}

/// 释放 `nyarl_run` / `nyarl_rooms` 交出的字符串。传 NULL 是空操作；同一个指针只能释放一次。
#[no_mangle]
pub extern "C" fn nyarl_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: 指针只来自本模块的 `CString::into_raw`，调用方按契约只释放一次。
    drop(unsafe { CString::from_raw(ptr) });
}

/// 事件 → (meta JSON, 附件字节)。标签表与 `android.rs::dispatch` 一一对应（两处同时改）。
/// 返回 false 表示事件送不出去（`sink` 为 NULL）。
fn dispatch(ctx: *mut c_void, sink: Option<EventSink>, event: BoardEvent) -> bool {
    use BoardEvent::*;
    let meta = match event {
        RoomReady {
            room,
            device,
            members,
            ..
        } => json!(["ready", device, members, room]),
        DisplayToken(key) => json!(["display", key]),
        Connected {
            device, members, ..
        } => json!(["connected", device, members]),
        Members(ids) => json!(["members", ids]),
        // 待批列表：行序就是「批准/拒绝」的序号，界面按这个顺序发 kind 10/11。
        // 没申请过的票不会出现在这里（服务端只发有 claim 且未过期的条目）。
        Pending(items) => json!([
            "pending",
            items
                .iter()
                .map(|item| json!({
                    "who": item.who,
                    "short": item.short,
                    "claimed_at": item.claimed_at,
                    "expires_at": item.expires_at,
                    "old": item.old,
                }))
                .collect::<Vec<_>>()
        ]),
        Sync(ids) => json!(["sync", ids]),
        Invite(code) => json!(["invite", code]),
        Message { author, text } => json!(["message", author, text]),
        File { author, file } => {
            let received = author.is_some();
            let meta = json!(["file", author, file.name, file.data.len()]);
            return notify(ctx, sink, meta, received.then_some(file.data.as_slice()));
        }
        Submitted { digest, total } => json!(["submitted", hex::encode(digest), total]),
        Delivered { author, digests } => json!([
            "delivered",
            author,
            digests.iter().map(hex::encode).collect::<Vec<_>>()
        ]),
        Card {
            name,
            size,
            cid,
            seeds,
        } => json!(["card", name, size, cid, seeds]),
        Pull {
            name, done, total, ..
        } => json!(["pull", name, done, total]),
        PullDone {
            name, path, size, ..
        } => json!(["pulldone", name, path, size]),
        // 失败带 cid 与方向：Swift 侧按 cid 定位卡片，文案按方向写成「上传/下载失败」。
        PullFailed {
            cid,
            direction,
            reason,
        } => json!(["pullfail", cid, direction.label(), reason]),
        // 分块上传被中继以空间不足拒掉后改走直传：接成一条提示，和 android 侧同一句话。
        SeedFallback { name, size } => json!([
            "notice",
            format!("{name} · {size} 字节：房间空间不足，已改为直传")
        ]),
        Info(line) => json!(["notice", line]),
        // 拒绝/失败走单独标签：界面靠它把「下载中…」复位成可重试；Info 只是提示。
        Problem(line) => json!(["problem", line]),
        Removed => json!(["removed"]),
    };
    notify(ctx, sink, meta, None)
}

fn notify(ctx: *mut c_void, sink: Option<EventSink>, meta: Value, data: Option<&[u8]>) -> bool {
    let Some(sink) = sink else {
        return false;
    };
    let json = meta.to_string();
    let (data_ptr, data_len) = match data {
        Some(bytes) => (bytes.as_ptr(), bytes.len()),
        None => (std::ptr::null(), 0),
    };
    sink(ctx, json.as_ptr(), json.len(), data_ptr, data_len);
    true
}

/// 文本参数上限：放得下 app 容器里的绝对路径、邀请码与 4096 字节正文。
const MAX_ARG: usize = 8 * 1024;

/// 待批申请的序号：十进制、1 起、不超过队列上限。
///
/// 只认 ASCII 数字（`+3`、`-3`、`3.0`、`0x3` 一律非法）：后端的 `/approve` 在解析失败时会
/// 回落到指纹前缀匹配，iOS 的 kind 10/11 只对外承诺序号，所以这里不接受别的形状。
/// 前导零照收（`007` 与 `7` 同一条命令）；解析出来的值再拼回命令串，不接受原文透传。
fn pending_index(arg: &str, limit: usize) -> Option<usize> {
    let arg = arg.trim();
    if arg.is_empty() || !arg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match arg.parse::<usize>() {
        Ok(index) if (1..=limit).contains(&index) => Some(index),
        _ => None,
    }
}

/// 大文件发送的路径：去掉首尾空白后非空、存在、且是普通文件。
///
/// 符号链接先被 `metadata` 解析，指向普通文件就算数（与 `--board` 的 `/offer` 同口径）；
/// 目录、设备文件、断链一律非法。返回的是要发给后端的路径，不再做别的改写。
fn sendfile_path(text: &str) -> Option<String> {
    let path = text.trim();
    if path.is_empty() {
        return None;
    }
    let meta = Path::new(path).metadata().ok()?;
    meta.is_file().then(|| path.to_owned())
}

/// 拉取通道的 cid 参数：完整 64 位或至少 12 位前缀，只收小写十六进制（与后端 resolve 一致）。
fn is_cid_arg(cid: &str) -> bool {
    (12..=64).contains(&cid.len())
        && cid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 读一段只读字节。
///
/// # Safety
/// `ptr` 必须指向至少 `len` 字节的可读内存，且在返回的切片使用期间保持有效。
unsafe fn arg_bytes<'a>(ptr: *const u8, len: usize, cap: usize) -> Option<&'a [u8]> {
    if len > cap {
        return None;
    }
    if ptr.is_null() {
        return if len == 0 { Some(&[]) } else { None };
    }
    Some(std::slice::from_raw_parts(ptr, len))
}

fn text_arg(ptr: *const u8, len: usize) -> Option<String> {
    let bytes = unsafe { arg_bytes(ptr, len, MAX_ARG)? };
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

fn to_c_string(text: String) -> *mut c_char {
    // C 字符串不能含 NUL：文案来自本进程，理论上没有；真撞上就交 NULL 让调用方按失败处理。
    CString::new(text).map_or(std::ptr::null_mut(), CString::into_raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 队列上限：与 `durable/server/pending.rs` 的 `MAX_PENDING` 同值，两边都取成员上限。
    const LIMIT: usize = board::MAX_MEMBERS;

    #[test]
    fn a_pending_index_is_one_based_decimal_within_the_queue_limit() {
        assert_eq!(pending_index("1", LIMIT), Some(1));
        assert_eq!(pending_index("7", LIMIT), Some(7));
        assert_eq!(pending_index("007", LIMIT), Some(7), "前导零照收");
        assert_eq!(pending_index(" 3 ", LIMIT), Some(3), "首尾空白去掉");
        assert_eq!(
            pending_index(&LIMIT.to_string(), LIMIT),
            Some(LIMIT),
            "队尾那一份能批"
        );
    }

    #[test]
    fn an_empty_pending_index_is_invalid() {
        assert_eq!(pending_index("", LIMIT), None);
        assert_eq!(pending_index("   ", LIMIT), None, "只有空白等于空串");
    }

    #[test]
    fn a_non_decimal_pending_index_is_invalid() {
        for arg in ["abc", "3a", "a3", "+3", "-1", "3.0", "0x3", "一", "3 4"] {
            assert_eq!(pending_index(arg, LIMIT), None, "{arg:?} 不是十进制序号");
        }
    }

    #[test]
    fn index_zero_is_invalid() {
        assert_eq!(pending_index("0", LIMIT), None, "序号 1 起");
        assert_eq!(pending_index("000", LIMIT), None);
    }

    #[test]
    fn an_index_past_the_queue_limit_is_invalid() {
        assert_eq!(pending_index(&(LIMIT + 1).to_string(), LIMIT), None);
        assert_eq!(pending_index("999", LIMIT), None);
        // 超出 usize 的数字解析失败，同样按非法处理，不能从别的分支漏过去。
        assert_eq!(pending_index("99999999999999999999999", LIMIT), None);
    }

    #[test]
    fn a_sendfile_path_must_exist_and_be_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("big.bin");
        std::fs::write(&file, b"x").unwrap();
        let text = file.to_str().unwrap();
        assert_eq!(sendfile_path(text).as_deref(), Some(text), "普通文件照收");
        assert_eq!(
            sendfile_path(&format!("  {text}  ")).as_deref(),
            Some(text),
            "首尾空白去掉后再查"
        );
        assert_eq!(
            sendfile_path(dir.path().to_str().unwrap()),
            None,
            "目录不是可发的大文件"
        );
    }

    #[test]
    fn a_missing_sendfile_path_is_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("never-written.bin");
        assert!(!missing.exists(), "用例前提：这个路径确实不在");
        assert_eq!(sendfile_path(missing.to_str().unwrap()), None);
        assert_eq!(sendfile_path(""), None, "空串先被挡掉，不必查盘");
        assert_eq!(sendfile_path("   "), None);
    }
}

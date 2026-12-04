//! One foreground room per process. The caller runs the event loop on a Java worker
//! thread; leaving a room cancels its socket even during a pending handshake.
use crate::{
    basename::sanitize_download_basename,
    network::board::{self, Attachment, BoardEvent, BoardInput},
};
use jni::{
    objects::{JByteArray, JClass, JObject, JString, JValue},
    sys::{jboolean, jint, jlong, jstring},
    JNIEnv,
};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{
    atomic::{AtomicI64, Ordering},
    Arc,
};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

type Job = (mpsc::Receiver<BoardInput>, oneshot::Receiver<()>);
struct Active {
    id: i64,
    input: mpsc::Sender<BoardInput>,
    stop: oneshot::Sender<()>,
    job: Option<Job>,
}
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);
static SERIAL: AtomicI64 = AtomicI64::new(1);

/// 把 JNI 边界上的 panic 挡在这里：`extern "system"` 函数里的展开无处可落，会直接 abort 整个
/// 应用（Java 侧只看到一次闪退）。panic 一律换成各导出函数既有的失败返回值，让调用失败可见。
fn guard<T>(fail: T, body: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(_) => fail,
    }
}

#[no_mangle]
pub extern "system" fn Java_org_nyarl_room_Bridge_open(_: JNIEnv, _: JClass) -> jlong {
    // 建通道/分配一旦 panic 就不是 abort 进程的理由：按本函数既有的失败返回值 0（没打开房间）收起，
    // Java 侧据此提示「上一次连接正在结束」，用户看到重试提示而不是闪退。
    guard(0, || {
        let mut slot = ACTIVE.lock();
        if slot.is_some() {
            return 0;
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

fn close(id: i64) {
    let mut slot = ACTIVE.lock();
    if slot.as_ref().is_some_and(|s| s.id == id) {
        if let Some(s) = slot.take() {
            let _ = s.stop.send(());
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_org_nyarl_room_Bridge_close(_: JNIEnv, _: JClass, id: jlong) {
    // 关闭路径 panic 也不许 abort 整个应用：本函数没有返回值，失败就是「这次没关成」，
    // 槽位仍留给后续 close/open 处理，调用方下次 open 会拿到 0 并提示重试。
    guard((), || close(id));
}

fn notify(
    env: &mut JNIEnv,
    sink: &JObject,
    meta: Value,
    data: Option<&[u8]>,
) -> jni::errors::Result<()> {
    env.with_local_frame(6, |env| {
        let json = env.new_string(meta.to_string())?;
        let bytes = match data {
            Some(data) => JObject::from(env.byte_array_from_slice(data)?),
            None => JObject::null(),
        };
        env.call_method(
            sink,
            "event",
            "(Ljava/lang/String;[B)V",
            &[JValue::Object(json.as_ref()), JValue::Object(&bytes)],
        )?;
        Ok(())
    })
}

fn dispatch(env: &mut JNIEnv, sink: &JObject, event: BoardEvent) -> jni::errors::Result<()> {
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
        // 待批列表只有桌面房主界面有入口；Android 侧没有这个页面，收下不发。
        Pending(_) => return Ok(()),
        Sync(ids) => json!(["sync", ids]),
        Invite(code) => json!(["invite", code]),
        Message { author, text } => json!(["message", author, text]),
        File { author, file } => {
            let received = author.is_some();
            return notify(
                env,
                sink,
                json!(["file", author, file.name, file.data.len()]),
                received.then_some(file.data.as_slice()),
            );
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
        // 失败带 cid 与方向：Java 侧按 cid 定位卡片，文案按方向写成「上传/下载失败」。
        PullFailed {
            cid,
            direction,
            reason,
        } => json!(["pullfail", cid, direction.label(), reason]),
        // 分块上传改成直传：Android 没有分块入口，理论上不会走到这里，接成一条提示不影响旧版本
        SeedFallback { name, size } => json!([
            "notice",
            format!("{name} · {size} 字节：房间空间不足，已改为直传")
        ]),
        Info(line) => json!(["notice", line]),
        // 拒绝/失败走单独的标签：`/pull` 被后端当场拒绝只会发一条 Problem，Android 靠这个标签
        // 把卡片的「下载中…」复位成可重试；Info 是提示，不算拒绝。
        Problem(line) => json!(["problem", line]),
        Removed => json!(["removed"]),
    };
    notify(env, sink, meta, None)
}

#[no_mangle]
pub extern "system" fn Java_org_nyarl_room_Bridge_run(
    mut env: JNIEnv,
    _: JClass,
    id: jlong,
    mode: JString,
    value: JString,
    pin: JString,
    sink: JObject,
) -> jstring {
    // 收发与解析里的 panic 若跨过 FFI 边界会 abort 进程；换成一条非空错误串，
    // Java 侧把非空 failure 当失败处理并 leave（RoomActivity.java:143 判空），用户看到提示而不是闪退。
    let result = guard(Err("内部错误".to_string()), || -> Result<(), String> {
        let (rx, cancel) = ACTIVE
            .lock()
            .as_mut()
            .filter(|s| s.id == id)
            .and_then(|s| s.job.take())
            .ok_or("会话已结束")?;
        let mut read = |s: &JString| {
            env.get_string(s)
                .map(String::from)
                .map_err(|e| e.to_string())
        };
        let args = match read(&mode)?.as_str() {
            "create" => vec!["create".into(), read(&value)?, read(&pin)?],
            "open" => vec!["open".into(), read(&value)?],
            "join" => vec!["join-code".into(), read(&value)?],
            _ => return Err("无效的房间操作".into()),
        };
        crate::network::secure::secure_init();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(async {
            tokio::select! {
                result = board::run_session(args, rx, |e| {
                    if dispatch(&mut env, &sink, e).is_err() { close(id); }
                }) => result,
                _ = cancel => Ok(()),
            }
        })
    });
    close(id);
    env.new_string(result.err().unwrap_or_default())
        .map_or(std::ptr::null_mut(), |s| s.into_raw())
}

#[no_mangle]
pub extern "system" fn Java_org_nyarl_room_Bridge_send(
    mut env: JNIEnv,
    _: JClass,
    id: jlong,
    kind: jint,
    text: JString,
    bytes: JByteArray,
) -> jboolean {
    // JNI 取参、文件名清洗都在数据边界上跑，panic 会 abort 进程；按本函数既有的失败返回值 0（发送未受理）收起。
    guard(0, || {
        let sender = ACTIVE
            .lock()
            .as_ref()
            .filter(|s| s.id == id)
            .map(|s| s.input.clone());
        let Some(sender) = sender else { return 0 };
        let Ok(s) = env.get_string(&text) else {
            return 0;
        };
        let text = String::from(s);
        let action = match kind {
            0 if !text.trim().is_empty() && text.len() <= board::MAX_TEXT => BoardInput::Say(text),
            1 => BoardInput::Invite,
            2 => {
                let Ok(name) = sanitize_download_basename(&text) else {
                    return 0;
                };
                if name.len() > 255
                    || bytes.is_null()
                    || !env
                        .get_array_length(&bytes)
                        .is_ok_and(|n| n as usize <= board::FILE_LIMIT)
                {
                    return 0;
                }
                let Ok(data) = env.convert_byte_array(bytes) else {
                    return 0;
                };
                BoardInput::File(Attachment {
                    name,
                    data: Arc::new(Zeroizing::new(data)),
                })
            }
            3 => BoardInput::Remove(text),
            4 => BoardInput::Displayed(text),
            5 => BoardInput::Forget,
            // 6/7/8 走拉取通道：后端入口只有 CLI 串（BoardInput::Terminal），与桌面 GUI 同一路径。
            6 => {
                // path 是 Java 刚复制进 cacheDir 的绝对路径；不存在或不是普通文件就不派发。
                if !std::path::Path::new(&text)
                    .metadata()
                    .is_ok_and(|m| m.is_file())
                {
                    return 0;
                }
                BoardInput::Terminal(format!("/offer {text}"))
            }
            7 if is_cid_arg(&text) => BoardInput::Terminal(format!("/pull {text}")),
            8 if is_cid_arg(&text) => BoardInput::Terminal(format!("/drop {text}")),
            _ => return 0,
        };
        sender.try_send(action).is_ok() as jboolean
    })
}

/// 拉取通道的 cid 参数：完整 64 位或至少 12 位前缀，且与后端 resolve 同样只收小写十六进制。
fn is_cid_arg(cid: &str) -> bool {
    (12..=64).contains(&cid.len())
        && cid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[no_mangle]
pub extern "system" fn Java_org_nyarl_room_Bridge_configure(
    mut env: JNIEnv,
    _: JClass,
    dir: JString,
    key: JByteArray,
) -> jboolean {
    // 目录字符串与密钥字节都来自 Java 侧，解析 panic 按既有的 0（配置未生效）收起，不新增错误码。
    guard(0, || {
        let Ok(dir) = env.get_string(&dir).map(String::from) else {
            return 0;
        };
        let Ok(bytes) = env.convert_byte_array(key).map(Zeroizing::new) else {
            return 0;
        };
        let Ok(key) = bytes.as_slice().try_into() else {
            return 0;
        };
        board::configure_rooms(dir.into(), key).is_ok() as jboolean
    })
}
#[no_mangle]
pub extern "system" fn Java_org_nyarl_room_Bridge_rooms(env: JNIEnv, _: JClass) -> jstring {
    // 序列化房间列表或 JNI 字符串分配 panic 时返回 null（本函数既有的失败返回值），不让进程 abort。
    guard(std::ptr::null_mut(), || {
        env.new_string(json!(board::saved_rooms()).to_string())
            .map_or(std::ptr::null_mut(), |s| s.into_raw())
    })
}
#[no_mangle]
pub extern "system" fn Java_org_nyarl_room_Bridge_forgetLocal(
    mut env: JNIEnv,
    _: JClass,
    room: JString,
) -> jboolean {
    // 房间名取参 panic 按既有的 0（本地记录未删除）收起：删不掉可重试，崩进程不可接受。
    guard(0, || {
        let Ok(room) = env.get_string(&room).map(String::from) else {
            return 0;
        };
        board::forget_local(&room).is_ok() as jboolean
    })
}

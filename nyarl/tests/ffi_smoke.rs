//! C ABI 冒烟：真调 `extern "C"` 入口，走完 start → feed → poll → stop → free。
//!
//! 断言的是外壳实际依赖的行为：启动就绪后能喂一帧、能拿到带该帧效果的响应帧、
//! 缓冲不足会明确报错且不丢帧、停止与释放可重复调用、停止后能再启动一次。

use nyarl::ffi::{
    nl_feed, nl_free, nl_poll, nl_start, nl_stop, nl_version, NL_E_ALREADY_STARTED,
    NL_E_BUFFER_TOO_SMALL, NL_E_NULL, NL_OK,
};
use std::ffi::{CStr, CString};
use std::time::{Duration, Instant};

/// 一帧状态查询：`clipboard` 帧在 daemon 侧无副作用，只会触发一次快照回推。
const QUERY_FRAME: &[u8] = br#"{"t":"paste","text":"ffi-smoke"}"#;
const FRAME_TIMEOUT: Duration = Duration::from_secs(20);

/// 数据根下的 daemon 状态文件（daemon 就绪后写下、优雅停止时删掉）。
fn session_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| {
            entry
                .path()
                .join(nyarl::ipc::token::STATE_FILE)
        })
        .filter(|path| path.is_file())
        .collect()
}

/// 取一帧；缓冲不够时按 `out_len` 重新取回同一帧（外壳就是这么用的）。
fn poll_frame(deadline: Instant) -> Vec<u8> {
    loop {
        let mut probe = [0u8; 1];
        let mut needed = 0usize;
        match unsafe { nl_poll(probe.as_mut_ptr(), probe.len(), &mut needed) } {
            NL_OK => return probe[..needed].to_vec(),
            NL_E_BUFFER_TOO_SMALL => {
                let mut buf = vec![0u8; needed];
                let mut written = 0usize;
                let code = unsafe { nl_poll(buf.as_mut_ptr(), buf.len(), &mut written) };
                assert_eq!(code, NL_OK, "按 out_len={needed} 重新取同一帧");
                assert_eq!(written, needed, "同一帧长度不变");
                buf.truncate(written);
                return buf;
            }
            code => {
                assert!(Instant::now() < deadline, "等 daemon 帧超时，最后一次返回 {code}");
            }
        }
    }
}

#[test]
fn ffi_start_feed_poll_stop_free_round_trip() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = CString::new(temp.path().to_string_lossy().as_bytes()).expect("c string root");

    // 版本串是静态 C 字符串。
    let version = unsafe { CStr::from_ptr(nl_version()) };
    assert_eq!(
        version.to_str().expect("utf-8 version"),
        env!("CARGO_PKG_VERSION")
    );

    // 没启动时：喂帧与取帧都明确报 NOT_STARTED 之前的错误，不 panic。
    assert_eq!(unsafe { nl_feed(std::ptr::null(), 8) }, NL_E_NULL);

    // ① 启动
    // SAFETY: root 由 CString 持有且调用期间有效；其余指针同。
    assert_eq!(unsafe { nl_start(root.as_ptr()) }, NL_OK, "宿主内 daemon 应就绪");
    // 就绪的证据：daemon 自己写了状态文件（端口 + token + 本进程 pid）
    let sessions = session_files(temp.path());
    assert_eq!(sessions.len(), 1, "daemon 就绪后应写下一份状态文件");
    let state = nyarl::ipc::token::read_state(sessions[0].parent().expect("data dir"))
        .expect("读回状态文件");
    assert_eq!(state.pid, std::process::id(), "daemon 跑在本进程里");
    assert!(state.port > 0 && state.token.len() >= 32);
    // 重复启动明确报错，且不影响已经在跑的那个
    assert_eq!(unsafe { nl_start(root.as_ptr()) }, NL_E_ALREADY_STARTED);
    assert_eq!(unsafe { nl_start(std::ptr::null()) }, NL_E_NULL);

    // ② 喂一帧
    assert_eq!(
        unsafe { nl_feed(QUERY_FRAME.as_ptr(), QUERY_FRAME.len()) },
        NL_OK,
        "合法帧应被写进 daemon 的 IPC"
    );

    // ③ 取帧：先故意用小缓冲，确认「明确报错 + 不截断 + 帧还在」
    let mut tiny = [0u8; 8];
    let mut needed = 0usize;
    assert_eq!(
        unsafe { nl_poll(tiny.as_mut_ptr(), tiny.len(), &mut needed) },
        NL_E_BUFFER_TOO_SMALL,
        "缓冲不足必须返回明确错误码"
    );
    assert!(needed > tiny.len(), "out_len 应给出一帧所需的字节数");
    let mut buf = vec![0u8; needed];
    let mut written = 0usize;
    assert_eq!(unsafe { nl_poll(buf.as_mut_ptr(), buf.len(), &mut written) }, NL_OK);
    assert_eq!(written, needed, "装不下的帧没被截断，也没有丢");
    let first = String::from_utf8(buf[..written].to_vec()).expect("utf-8 frame");
    assert!(
        first.contains("\"t\":\"snapshot\""),
        "daemon 回的第一帧应是状态快照，实际: {first}"
    );

    // 再取直到看见刚才那帧的效果：daemon 状态机把粘贴文本写进输入框并回推。
    let deadline = Instant::now() + FRAME_TIMEOUT;
    let mut seen = String::new();
    while Instant::now() < deadline {
        let frame = String::from_utf8(poll_frame(deadline)).expect("utf-8 frame");
        if frame.contains("ffi-smoke") {
            seen = frame;
            break;
        }
    }
    assert!(
        seen.contains("ffi-smoke"),
        "喂进去的帧必须真的进了 daemon 状态机并回推（等待 {FRAME_TIMEOUT:?}）"
    );

    // ④ 停止：幂等，并且真的走完了优雅收尾（状态文件被删、容器已关闭）
    assert_eq!(nl_stop(), NL_OK);
    assert!(session_files(temp.path()).is_empty(), "优雅停止后状态文件应已删除");
    assert_eq!(nl_stop(), NL_OK, "重复停止是空操作");
    // 停止之后取帧明确报没在跑
    assert_eq!(
        unsafe { nl_poll(tiny.as_mut_ptr(), tiny.len(), &mut needed) },
        nyarl::ffi::NL_E_NOT_STARTED
    );

    // ⑤ 释放：可重复调用
    nl_free();
    nl_free();

    // 同一进程内再来一轮：停止位与全局状态都复位了，能重新拉起并正常收尾。
    assert_eq!(unsafe { nl_start(root.as_ptr()) }, NL_OK, "nl_free 之后应能重新启动");
    assert_eq!(nl_stop(), NL_OK);
    nl_free();
}

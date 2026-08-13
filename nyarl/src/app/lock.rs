//! OS 锁屏检测 — Windows 会话锁定/解锁时自动清零/恢复内存中的密钥

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// 锁屏状态标记（true = 已锁定/已清内存）
static SCREEN_LOCKED: AtomicBool = AtomicBool::new(false);

/// 检查当前是否处于锁屏状态
pub fn is_locked() -> bool {
    SCREEN_LOCKED.load(Ordering::Relaxed)
}

// --- Windows API 辅助定义（避免引入 Win32_Graphics_Gdi） ---
#[cfg(target_os = "windows")]
const WTS_SESSION_LOCK: windows_sys::Win32::Foundation::WPARAM = 7;
#[cfg(target_os = "windows")]
const WTS_SESSION_UNLOCK: windows_sys::Win32::Foundation::WPARAM = 8;

#[cfg(target_os = "windows")]
#[allow(non_snake_case, clippy::upper_case_acronyms)]
#[repr(C)]
struct WNDCLASSA {
    style: u32,
    lpfnWndProc: Option<
        unsafe extern "system" fn(
            windows_sys::Win32::Foundation::HWND,
            u32,
            windows_sys::Win32::Foundation::WPARAM,
            windows_sys::Win32::Foundation::LPARAM,
        ) -> windows_sys::Win32::Foundation::LRESULT,
    >,
    cbClsExtra: i32,
    cbWndExtra: i32,
    hInstance: isize,
    hIcon: isize,
    hCursor: isize,
    hbrBackground: isize,
    lpszMenuName: *const u8,
    lpszClassName: *const u8,
}

#[cfg(target_os = "windows")]
extern "system" {
    fn RegisterClassA(lpWndClass: *const WNDCLASSA) -> u16;
}

/// 启动锁屏监听（Windows 后台线程）
///
/// on_lock: 锁屏时的回调（用于清零 CACHED_KEY）
/// on_unlock: 解锁时的回调（用于 TPM 恢复 CACHED_KEY）
#[cfg(target_os = "windows")]
pub fn start_lock_monitor(
    on_lock: Arc<dyn Fn() + Send + Sync>,
    on_unlock: Arc<dyn Fn() + Send + Sync>,
) {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExA, DestroyWindow, DispatchMessageA, GetMessageA, HWND_MESSAGE,
    };

    std::thread::Builder::new()
        .name("screen-lock-monitor".into())
        .spawn(move || {
            unsafe {
                // 注册窗口类
                let class_name = b"NyarlLockMonitor\0";
                let wc = WNDCLASSA {
                    style: 0,
                    lpfnWndProc: Some(lock_monitor_wndproc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: std::mem::zeroed(),
                    hIcon: std::mem::zeroed(),
                    hCursor: std::mem::zeroed(),
                    hbrBackground: std::mem::zeroed(),
                    lpszMenuName: std::ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                };
                RegisterClassA(&wc);

                // 创建消息隐藏窗口
                let hwnd = CreateWindowExA(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    std::mem::zeroed(),
                    std::mem::zeroed(),
                    std::ptr::null(),
                );
                if hwnd.is_null() {
                    return;
                }

                // 注册会话通知
                let ret = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
                if ret == 0 {
                    DestroyWindow(hwnd);
                    return;
                }

                // 消息循环
                let mut msg = std::mem::zeroed();
                let mut was_locked = false;
                while GetMessageA(&mut msg, hwnd, 0, 0) > 0 {
                    DispatchMessageA(&msg);
                    let now_locked = SCREEN_LOCKED.load(Ordering::Relaxed);
                    if now_locked != was_locked {
                        if now_locked {
                            on_lock();
                        } else {
                            on_unlock();
                        }
                        was_locked = now_locked;
                    }
                }
                WTSUnRegisterSessionNotification(hwnd);
                DestroyWindow(hwnd);
            }
        })
        .expect("spawn lock monitor thread");
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case)]
unsafe extern "system" fn lock_monitor_wndproc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    _lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DefWindowProcA, PostQuitMessage, WM_DESTROY, WM_WTSSESSION_CHANGE,
    };

    match msg {
        WM_WTSSESSION_CHANGE => match wparam {
            WTS_SESSION_LOCK => {
                SCREEN_LOCKED.store(true, Ordering::Relaxed);
            }
            WTS_SESSION_UNLOCK => {
                SCREEN_LOCKED.store(false, Ordering::Relaxed);
            }
            _ => {}
        },
        WM_DESTROY => {
            PostQuitMessage(0);
        }
        _ => return DefWindowProcA(hwnd, msg, wparam, _lparam),
    }
    0
}

// 非 Windows 平台：空实现
#[cfg(not(target_os = "windows"))]
pub fn start_lock_monitor(
    _on_lock: Arc<dyn Fn() + Send + Sync>,
    _on_unlock: Arc<dyn Fn() + Send + Sync>,
) {
    // 非 Windows 平台暂不支持锁屏检测
}

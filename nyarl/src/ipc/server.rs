//! IPC 服务端（主进程）
//!
//! 监听 localhost 随机端口，接受子进程连接。
//! 每个子进程连接由独立 tokio task 处理。

use crate::ipc::{IpcToChild, IpcToParent, read_frame, write_frame};
use rand::RngCore as _;
use std::collections::HashMap;
use std::sync::Arc;
use parking_lot::Mutex as ParkingMutex;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// 回调类型：接收 `peer_id`，返回 (标题, 历史消息)
pub type OnHelloCallback = Arc<dyn Fn(&str) -> (String, Vec<crate::app::Message>) + Send + Sync>;

pub struct ChildHandle {
    pub child: std::process::Child,
    pub tx: mpsc::UnboundedSender<IpcToChild>,
}

pub struct IpcServer {
    pub port: u16,
    pub auth_token: String,
    pub children: Arc<ParkingMutex<HashMap<String, ChildHandle>>>,
    pub pending_children: Arc<ParkingMutex<HashMap<String, std::process::Child>>>,
    pub message_queue: Arc<ParkingMutex<Vec<(String, String)>>>,
    shutdown_tx: Option<mpsc::UnboundedSender<()>>,
}

impl IpcServer {
    /// 启动 IPC 服务端，返回 (server, port, `auth_token`)
    /// 接收一个回调，在子进程发送 hello 后调用以获取初始数据（标题 + 历史消息）
    ///
    /// # Errors
    ///
    /// 当 TCP 绑定失败时返回错误。
    pub async fn start_with_handler<F>(on_hello: F) -> Result<Self, String>
    where
        F: Fn(&str) -> (String, Vec<crate::app::Message>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await
            .map_err(|e| format!("IPC bind: {e}"))?;
        let port = listener.local_addr().map_err(|e| format!("IPC addr: {e}"))?.port();

        let mut token_bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut token_bytes);
        let auth_token = hex::encode(token_bytes);

        let children = Arc::new(ParkingMutex::new(HashMap::new()));
        let pending_children: Arc<ParkingMutex<HashMap<String, std::process::Child>>> = Arc::new(ParkingMutex::new(HashMap::new()));
        let children_clone = children.clone();
        let pending_clone = pending_children.clone();
        let message_queue: Arc<ParkingMutex<Vec<(String, String)>>> = Arc::new(ParkingMutex::new(Vec::new()));
        let message_q_clone = message_queue.clone();
        let token_clone = auth_token.clone();
        let (shutdown_tx, mut shutdown_rx) = mpsc::unbounded_channel::<()>();
        let on_hello = Arc::new(on_hello);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        match result {
                            Ok((stream, addr)) => {
                                let token = token_clone.clone();
                                let children = children_clone.clone();
                                let pending = pending_clone.clone();
                                let on_hello: OnHelloCallback = on_hello.clone();
                                let mq = message_q_clone.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = handle_connection(stream, &token, children, pending, mq, &on_hello).await {
                                        eprintln!("[IPC] connection {addr} error: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                eprintln!("[IPC] accept error: {e}");
                                break;
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => {
                        break;
                    }
                }
            }
        });

        Ok(Self {
            port,
            auth_token,
            children,
            pending_children,
            message_queue,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    /// 获取 children map 的引用
    pub const fn children_map(&self) -> &Arc<ParkingMutex<HashMap<String, ChildHandle>>> {
        &self.children
    }

    /// 通知指定子进程关闭
    pub fn notify_shutdown(&self, target: &str) {
        let mut children = self.children.lock();
        if let Some(handle) = children.remove(target) {
            _ = handle.tx.send(IpcToChild::Shutdown);
            drop(handle);
        }
    }

    /// 向指定子进程发送消息
    pub fn send_to_child(&self, target: &str, msg: IpcToChild) -> bool {
        let children = self.children.lock();
        children.get(target).is_some_and(|handle| {
            _ = handle.tx.send(msg);
            true
        })
    }

    pub fn spawn_child(&self, target: &str) -> bool {
        crate::dlog!("[IPC] spawn_child called target={} port={}", target, self.port);
        if self.children.lock().contains_key(target) || self.pending_children.lock().contains_key(target) {
            crate::dlog!("[IPC] spawn_child blocked: already exists for {}", target);
            return false;
        }
        let exe = std::env::current_exe().unwrap_or_default();
        crate::dlog!("[IPC] spawn_child exe={:?}", exe);
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("--chat-window")
            .arg("--ipc-port").arg(self.port.to_string())
            .arg("--auth-token").arg(&self.auth_token)
            .arg("--target").arg(target);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            cmd.creation_flags(0x0000_0010);
        }
        match cmd.spawn() {
            Ok(child) => {
                crate::dlog!("[IPC] spawn_child OK: pid={}", child.id());
                self.pending_children.lock().insert(target.to_owned(), child);
                true
            }
            Err(e) => {
                crate::dlog!("[IPC] spawn_child FAILED: {}", e);
                false
            }
        }
    }

    pub fn kill_child(&self, target: &str) {
        self.notify_shutdown(target);
        let mut guard = self.pending_children.lock();
        if let Some(mut child) = guard.remove(target) {
            _ = child.kill();
        }
    }

    pub fn has_child(&self, target: &str) -> bool {
        self.children.lock().contains_key(target) || self.pending_children.lock().contains_key(target)
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            _ = tx.send(());
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    auth_token: &str,
    children: Arc<ParkingMutex<HashMap<String, ChildHandle>>>,
    pending: Arc<ParkingMutex<HashMap<String, std::process::Child>>>,
    message_queue: Arc<ParkingMutex<Vec<(String, String)>>>,
    on_hello: &OnHelloCallback,
) -> Result<(), String> {
    // 1. 认证：等待子进程发送 auth token
    let frame = read_frame(&mut stream).await?;
    let received_token = String::from_utf8_lossy(&frame);
    if received_token.trim() != auth_token {
        _ = write_frame(&mut stream, b"{\"type\":\"error\",\"msg\":\"auth failed\"}").await;
        return Err("auth failed".into());
    }

    // 2. 发送 ack
    let ack = b"{\"type\":\"ack\"}";
    write_frame(&mut stream, ack).await?;

    // 3. 等待 hello 消息获取 target
    let hello_frame = read_frame(&mut stream).await?;
    let hello: IpcToParent = serde_json::from_slice(&hello_frame)
        .map_err(|e| format!("parse hello: {e}"))?;

    let target = match &hello {
        IpcToParent::Hello { target } => target.clone(),
        _ => return Err("expected hello".into()),
    };

    // 4. 调用 on_hello 获取初始数据并发送给子进程
    let (title, history_msgs) = on_hello(&target);
    let title_msg = serde_json::to_vec(&IpcToChild::Title { name: title })
        .map_err(|e| format!("serialize title: {e}"))?;
    write_frame(&mut stream, &title_msg).await?;
    let history_msg = serde_json::to_vec(&IpcToChild::History { msgs: history_msgs })
        .map_err(|e| format!("serialize history: {e}"))?;
    write_frame(&mut stream, &history_msg).await?;

    // 5. 建立双向通道
    let (child_tx, mut child_rx) = mpsc::unbounded_channel::<IpcToChild>();

    // 6. 从 pending 取出真实 child process，或使用占位
    let child = pending.lock().remove(&target).unwrap_or_else(|| {
        std::process::Command::new("echo").spawn().unwrap()
    });
    {
        let mut map = children.lock();
        map.insert(target.clone(), ChildHandle {
            child,
            tx: child_tx.clone(),
        });
    }

    // 7. 双向消息循环
    let _read_buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            // 从子进程读取
            read_result = read_frame(&mut stream) => {
                match read_result {
                    Ok(data) => {
                        match serde_json::from_slice::<IpcToParent>(&data) {
                            Ok(IpcToParent::Send { text }) => {
                                message_queue.lock().push((target.clone(), text));
                            }
                            Ok(IpcToParent::Toolbar { action }) => {
                                crate::dlog!("[IPC] child {} toolbar action: {} — forward to main", target, action);
                                message_queue.lock().push((target.clone(), format!("__toolbar__{action}")));
                            }
                            Ok(IpcToParent::Close) => {
                                break;
                            }
                            Err(e) => {
                                eprintln!("[IPC] parse error: {e}");
                            }
                            _ => {}
                        }
                    }
                    Err(e) => {
                        eprintln!("[IPC] read error: {e}");
                        break;
                    }
                }
            }
            // 向子进程写入
            msg = child_rx.recv() => {
                match msg {
                    Some(msg) => {
                        let json = serde_json::to_vec(&msg).unwrap_or_default();
                        if let Err(e) = write_frame(&mut stream, &json).await {
                            eprintln!("[IPC] write error: {e}");
                            break;
                        }
                        if matches!(msg, IpcToChild::Shutdown) {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }

    // 清理
    children.lock().remove(&target);
    Ok(())
}

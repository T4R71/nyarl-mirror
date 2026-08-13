//! IPC 服务端（主进程）
//!
//! 监听 localhost 随机端口，接受子进程连接。
//! 每个子进程连接由独立 tokio task 处理。

use crate::ipc::{read_frame, write_frame, IpcToChild, IpcToParent};
use parking_lot::Mutex as ParkingMutex;
use rand::RngCore as _;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};

const IPC_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_IPC_CONNECTIONS: usize = 64;

/// 回调类型：接收 `peer_id`，返回 (标题, 历史消息)
pub type OnHelloCallback = Arc<dyn Fn(&str) -> (String, Vec<crate::app::Message>) + Send + Sync>;

pub struct ChildHandle {
    pub child: std::process::Child,
    pub tx: mpsc::UnboundedSender<IpcToChild>,
}

pub struct PendingChild {
    pub child: std::process::Child,
    pub auth_token: String,
}

pub struct IpcServer {
    pub port: u16,
    pub children: Arc<ParkingMutex<HashMap<String, ChildHandle>>>,
    pub pending_children: Arc<ParkingMutex<HashMap<String, PendingChild>>>,
    pub message_queue: Arc<ParkingMutex<Vec<(String, String)>>>,
    shutdown_tx: Option<mpsc::UnboundedSender<()>>,
}

impl IpcServer {
    /// 启动 IPC 服务端。
    /// 接收一个回调，在子进程发送 hello 后调用以获取初始数据（标题 + 历史消息）
    ///
    /// # Errors
    ///
    /// 当 TCP 绑定失败时返回错误。
    pub async fn start_with_handler<F>(on_hello: F) -> Result<Self, String>
    where
        F: Fn(&str) -> (String, Vec<crate::app::Message>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("IPC bind: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("IPC addr: {e}"))?
            .port();

        let children = Arc::new(ParkingMutex::new(HashMap::new()));
        let pending_children: Arc<ParkingMutex<HashMap<String, PendingChild>>> =
            Arc::new(ParkingMutex::new(HashMap::new()));
        let children_clone = children.clone();
        let pending_clone = pending_children.clone();
        let connection_limiter = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));
        let message_queue: Arc<ParkingMutex<Vec<(String, String)>>> =
            Arc::new(ParkingMutex::new(Vec::new()));
        let message_q_clone = message_queue.clone();
        let (shutdown_tx, mut shutdown_rx) = mpsc::unbounded_channel::<()>();
        let on_hello = Arc::new(on_hello);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        match result {
                            Ok((stream, addr)) => {
                                let permit = match Arc::clone(&connection_limiter).try_acquire_owned() {
                                    Ok(permit) => permit,
                                    Err(_) => {
                                        eprintln!("[IPC] connection limit reached; rejecting {addr}");
                                        drop(stream);
                                        continue;
                                    }
                                };
                                let children = children_clone.clone();
                                let pending = pending_clone.clone();
                                let on_hello: OnHelloCallback = on_hello.clone();
                                let mq = message_q_clone.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_connection(stream, children, pending, mq, &on_hello).await {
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
        crate::dlog!(
            "[IPC] spawn_child called target={} port={}",
            target,
            self.port
        );
        if self.children.lock().contains_key(target)
            || self.pending_children.lock().contains_key(target)
        {
            crate::dlog!("[IPC] spawn_child blocked: already exists for {}", target);
            return false;
        }
        let exe = std::env::current_exe().unwrap_or_default();
        crate::dlog!("[IPC] spawn_child exe={:?}", exe);
        let mut token_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut token_bytes);
        let auth_token = hex::encode(token_bytes);
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("--chat-window")
            .arg("--ipc-port")
            .arg(self.port.to_string())
            .arg("--target")
            .arg(target)
            .env("NYARL_IPC_TOKEN", &auth_token);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            cmd.creation_flags(0x0000_0010);
        }
        match cmd.spawn() {
            Ok(child) => {
                crate::dlog!("[IPC] spawn_child OK: pid={}", child.id());
                self.pending_children
                    .lock()
                    .insert(target.to_owned(), PendingChild { child, auth_token });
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
        if let Some(mut pending) = guard.remove(target) {
            _ = pending.child.kill();
        }
    }

    pub fn has_child(&self, target: &str) -> bool {
        self.children.lock().contains_key(target)
            || self.pending_children.lock().contains_key(target)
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
    children: Arc<ParkingMutex<HashMap<String, ChildHandle>>>,
    pending: Arc<ParkingMutex<HashMap<String, PendingChild>>>,
    message_queue: Arc<ParkingMutex<Vec<(String, String)>>>,
    on_hello: &OnHelloCallback,
) -> Result<(), String> {
    // 1. 子进程先声明 target；只有已由主进程 spawn 的 pending target 才允许继续。
    let hello_frame = tokio::time::timeout(IPC_AUTH_TIMEOUT, read_frame(&mut stream))
        .await
        .map_err(|_| "ipc hello timeout".to_owned())??;
    let hello: IpcToParent =
        serde_json::from_slice(&hello_frame).map_err(|e| format!("parse hello: {e}"))?;
    let target = match &hello {
        IpcToParent::Hello { target } => target.clone(),
        _ => return Err("expected hello".into()),
    };

    // 2. 认证：验证该 target 的一次性 token。
    let token_frame = tokio::time::timeout(IPC_AUTH_TIMEOUT, read_frame(&mut stream))
        .await
        .map_err(|_| "ipc token timeout".to_owned())??;
    let received_token = String::from_utf8_lossy(&token_frame);
    let received_token = received_token.trim();
    if received_token.is_empty() {
        _ = write_frame(&mut stream, b"{\"type\":\"error\",\"msg\":\"auth failed\"}").await;
        return Err("auth failed".into());
    }
    let child = {
        let mut pending = pending.lock();
        let pending_child = pending
            .get(&target)
            .ok_or_else(|| "unexpected ipc target".to_owned())?;
        if !bool::from(
            received_token
                .as_bytes()
                .ct_eq(pending_child.auth_token.as_bytes()),
        ) {
            return Err("auth failed".into());
        }
        pending
            .remove(&target)
            .ok_or_else(|| "pending ipc target disappeared".to_owned())?
            .child
    };

    // 3. 发送 ack
    let ack = b"{\"type\":\"ack\"}";
    write_frame(&mut stream, ack).await?;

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

    // 6. 注册真实 child process。没有 pending 的连接已经在认证阶段被拒绝。
    {
        let mut map = children.lock();
        map.insert(
            target.clone(),
            ChildHandle {
                child,
                tx: child_tx.clone(),
            },
        );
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

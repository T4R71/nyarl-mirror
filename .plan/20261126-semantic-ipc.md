# 语义 IPC 与 egui 前端（2026-11-26）

状态：接口契约草案，实施中以此为准。两支实现（daemon 侧、egui 前端）都读这份文档。

## 一、目标与边界

- 现在的 IPC 是「键鼠转发 + 整屏字符快照」，只有终端前端能用。
- 新增一条语义通道：前端发命令、收事件，不再关心字符格。
- TUI 与 FFI 保持原样走镜像通道，不改行为。
- 不改密码学、不改线协议、不改 relay。

## 二、协议

### 2.1 帧与握手（沿用）

行分隔 JSON、单帧上限 8 MiB、首帧 Hello 5 秒超时、token 常量时间比较、127.0.0.1 上随机端口、token 与端口写状态文件。

### 2.2 能力协商

`ClientMsg::Hello` 增加可选字段 `kind`：

```rust
Hello { token: String, #[serde(default)] kind: Option<String> }
```

- `kind` 缺省（旧 TUI、旧 FFI）→ 镜像客户端，服务端只给它发 `Snapshot`。
- `kind = Some("semantic")` → 语义客户端，服务端只给它发 `Evt`。
- 分流必须在服务端做：旧客户端解析到未知变体会直接结束会话（`client.rs` 解析失败即 Err），不能靠客户端容忍。

### 2.3 新增变体

```rust
// ClientMsg
Cmd { id: u64, cmd: SemanticCmd },

// DaemonMsg
Evt(Box<SemanticEvt>),
```

`id` 由前端自增，服务端在 `Done` 里原样回传，用于把结果对上是哪条命令。

### 2.4 类型（放 `src/ipc/semantic.rs`）

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticCmd {
    SendText { room: Option<String>, text: String },
    CreateRoom { name: String },
    JoinRoom { invite: String },
    GenerateInvite { room: String },
    Kick { room: String, peer: String },
    Leave { room: String },
    Pin { room: String, pinned: bool },
    SetConfig { key: String, value: String },
    Connect { target: String },
    Disconnect,
    Refresh,
    Quit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticEvt {
    Ready { state: SemanticState },
    State { state: SemanticState },
    Message { room: String, sender: String, text: String, ts: u64, mine: bool },
    System { text: String },
    Error { code: String, message: String },
    Done { id: u64, ok: bool, detail: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SemanticState {
    pub peer_id: String,
    pub port: u16,
    pub anchor: String,          // "hardware" | "software" | "unknown"
    pub connected: bool,
    pub current_path: String,    // "direct" | "relay" | "none"
    pub rooms: Vec<RoomInfo>,
    pub peers: Vec<PeerInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomInfo {
    pub id: String,              // 房间 id 的 hex
    pub name: String,
    pub members: u32,
    pub pinned: bool,
    pub path: String,            // "direct" | "relay" | "none"
    pub unread: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: String,              // peer id 的 hex
    pub path: String,            // "direct" | "relay" | "none"
    pub online: bool,
}
```

### 2.5 命令落点

| 命令 | 现有实现 |
|---|---|
| SendText | `service::room::send_room_msg`（房间）/ `commands` 里的 1v1 发送路径 |
| CreateRoom | `service::room::create_room` |
| JoinRoom | `service::room::join_room` |
| GenerateInvite | 房间邀请生成（`RoomInviteGen` 链路） |
| Kick | `service::membership::kick` |
| Leave | `service::membership::leave` |
| Pin | `service::room::pin_room` / 取消固定 |
| SetConfig | `store::config` 的保存入口（含 `allow_public_endpoint`、Tor 开关） |
| Connect | 现有直连连接路径 |
| Disconnect | 新增：断开当前连接（现在没有此能力） |
| Refresh | 回一条 `State`，不改状态 |
| Quit | 前端断开；是否停 daemon 由前端决定（沿用 `Bye`） |

### 2.6 事件来源

| 来源 | 事件 |
|---|---|
| 连接建立 | `Ready { state }` |
| App 状态变化（房间、成员、路径、固定状态） | `State { state }`（变化时才推，字符串比较去重，与现有快照同法） |
| 收到消息 | `Message`（含房间、发送者、正文、时间、是否自己发） |
| 系统提示 | `System { text }` |
| 命令结果 | `Done { id, ok, detail }` |
| 失败 | `Error { code, message }`；`code` 取稳定短串：`not_connected` / `no_room` / `not_member` / `io` / `unsupported` |

## 三、daemon 侧实现

1. `src/ipc/semantic.rs`：上述类型 + `impl SemanticState` 的构造与去重比较。
2. `src/ipc/proto.rs`：加 `Cmd`、`Evt`、`Hello.kind`；`Mouse` 族的服务端分支可留但先不删。
3. `src/daemon/server.rs`：
   - 握手时记录 `kind`，`clients` 里带 `kind`。
   - 广播快照时跳过语义客户端；推送 `Evt` 时跳过镜像客户端。
   - 收到 `Cmd` → 转成 `LoopMsg::Semantic { client_id, id, cmd }`。
4. `src/daemon/server.rs::event_loop`：处理 `Semantic` 消息，直接调用上表函数（与 TUI 的按键路径共用同一套 `service` 调用），成功后回 `Done { ok: true }` 并推一次 `State`。
5. 事件桥接：`handle_net_event` 之后，把 `NetEvent::Message / RoomMemberJoined / PathChanged / RoomKeyUpdateRx / Error` 映射成 `SemanticEvt` 推给语义客户端。`Error` 必须带 `code`，不再只有字符串。
6. 状态快照：`SemanticState` 从 `App` 现有字段取；`unread` 与 `online` 现在没有，先按 0 / 由 `peer_paths` 是否非空判定，并在交付说明里标注。

## 四、egui 前端

- 新二进制 `nyarl-gui`：`src/bin/nyarl-gui.rs` + `src/ui/gui/`（`mod.rs`、`app.rs`、`client.rs`、`views.rs`）。
- 依赖：`eframe = "0.37"`、`egui = "0.37"`（`Cargo.toml` 加，`[[bin]]` 加一条）。
- 线程：`std::thread` 跑阻塞 `TcpStream`，读到的 `SemanticEvt` 经 `mpsc` 给 UI；UI 每帧 `try_recv` 排空后重绘。
- 连接：先读状态文件拿端口与 token（复用 `daemon::client` 的路径逻辑或直接读 `brand` 拼的状态文件），连不上则拉起 daemon（复用现有 `connect_or_spawn` 思路）。
- 界面（第一版）：
  - 左侧：房间列表（名、成员数、路径标记、未读点），底部「创建」「邀请码」「设置」。
  - 中间：消息列表 + 输入框（回车发送）。
  - 底部：peer id、端口、路径、锚类型、固定状态。
  - 弹窗：创建房间、加入房间（粘贴邀请码）、设置（关键项）、错误提示。
- 字体：先按顺序尝试系统 CJK 字体（msyh.ttc / simhei.ttf / simsun.ttc），都没有才回退默认；内嵌子集化字体留到打包阶段，文档里注明。

## 五、验收

1. `cargo check --lib --bins` 通过，仅既有 `is_first` 警告。
2. `cargo test --lib` 不低于 343 通过；`tests/daemon_ipc.rs` 增加语义往返用例（Hello semantic → Cmd Refresh → 收到 State 与 Done）。
3. 两个前端都能连同一个 daemon：TUI 收到快照、GUI 收到事件，互不干扰。
4. 手动跑通：启动 → 设口令 → 建房 → 生成邀请码 → 发消息 → 看到状态栏路径与锚。

## 六、兼容与回退

- 旧 TUI 不改一行也能继续用（走镜像）。
- FFI 的 `nl_feed` / `nl_poll` 原样转发镜像帧，不受影响。
- 语义通道出问题时，TUI 仍是可用退路。

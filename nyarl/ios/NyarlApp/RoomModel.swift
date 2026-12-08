import Combine
import UIKit

/// 屏幕状态与 C ABI 之间唯一的一层。
///
/// **线程**：`NyarlBridge` 的回调目前在主队列上（见 `NyarlBridge.receive` 与 `start` 里的
/// `DispatchQueue.main.async`），但这里不依赖这个巧合——每个回调入口都再显式
/// `DispatchQueue.main.async` 一次，`nyarl_run` 怎么换线程都不会把 UI 状态改到后台去。
///
/// 本文件没有在 Xcode 里编译过（见 `ios/README.md` 的「Swift 语法自检怎么做的」）。
final class RoomModel: ObservableObject {
    /// 整个界面的状态。View 只读这一个属性。
    @Published private(set) var state = RoomState()
    /// `nyarl_rooms()` 的结果：本机保存过的房间号。
    @Published private(set) var rooms: [String] = []
    /// 一行提示（建房/入群/忘记房间的失败原因）。
    @Published private(set) var notice = ""
    /// 邀请码 sheet 是否打开。
    @Published var showingInvite = false

    private let bridge = NyarlBridge.shared
    private var prepared = false
    /// 房主每 10 秒重取一份待批列表（与桌面 `REFRESH` 同一节奏）。
    private var pendingTimer: Timer?

    // MARK: - 启动

    /// 注入数据根与 Keychain 里的 32 字节房间存储密钥，然后读房间列表。
    ///
    /// 放到第一次进入界面时做（而不是 `init`）：Keychain 的第一次访问可能要等设备解锁。
    func prepare() {
        guard !prepared else { return }
        prepared = true
        bridge.onEvent = { [weak self] event in
            // 事件可能来自任何线程：只在这里跳主队列，其余方法一律假定自己在主线程。
            DispatchQueue.main.async {
                self?.receive(event)
            }
        }
        bridge.onEnd = { [weak self] message in
            DispatchQueue.main.async {
                self?.finish(message)
            }
        }
        do {
            let key = try KeychainStore.loadOrCreateKey()
            if bridge.configure(deviceKey: key) {
                SelfCheck.record("configured")
            } else {
                notice = "数据根或设备密钥没设上，见 ios/README.md §4.2 / §4.3"
                SelfCheck.record("configure-failed")
            }
        } catch let failure as KeychainStore.Failure {
            notice = "读不到设备密钥：\(failure.message)"
            // 只写状态码，不写密钥字节，也不写底层错误里可能带的路径。
            if case let .status(code) = failure {
                SelfCheck.record("keychain-\(code)")
            } else {
                SelfCheck.record("keychain-error")
            }
        } catch {
            notice = "读不到设备密钥：\(error)"
            SelfCheck.record("keychain-error")
        }
        refreshRooms()
    }

    /// 重新读一遍本机房间号。
    func refreshRooms() {
        rooms = bridge.rooms()
    }

    // MARK: - 首页动作

    /// 建房：`address` 形如 "relay.example:9000"，`pin` 是中继打印的校验码。
    func create(address: String, pin: String) {
        let host = address.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = pin.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !key.isEmpty else {
            notice = "先填服务地址和校验码"
            return
        }
        start { self.bridge.create(address: host, pin: key) }
    }

    /// 入群：粘贴一次性邀请码。
    func join(code: String) {
        let invite = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !invite.isEmpty else {
            notice = "请粘贴完整的邀请码"
            return
        }
        start { self.bridge.join(code: invite) }
    }

    /// 重新打开本机保存过的房间。
    func reopen(room: String) {
        start { self.bridge.reopen(room: room) }
    }

    /// 只删本机对这个房间的凭据，不动群里的其它设备。
    func forgetLocal(room: String) {
        if bridge.forgetLocal(room: room) {
            notice = "已忘记房间"
        } else {
            notice = "无法删除房间"
        }
        refreshRooms()
    }

    // MARK: - 房间动作

    /// 发言。空白不提交；发送失败由 `notice` 或会话结束体现。
    ///
    /// 返回是否**过了本地那几道检查**（非空、可以发）。真正的 C 侧受理结果拿不到：
    /// `NyarlBridge.say(_:)` 的签名是 `-> Void`，它内部把 `send(kind: 0)` 的结果丢了，
    /// 而 `send` 是那个文件里的 private。所以这个 `Bool` 只用来决定要不要清空输入框，
    /// 不能当成「已经送出去了」。
    @discardableResult
    func say(_ text: String) -> Bool {
        let body = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !body.isEmpty else { return false }
        guard state.canSend else {
            notice = "暂时无法发送，请稍后再试"
            return false
        }
        bridge.say(body)
        return true
    }

    /// 请房主给自己一份邀请码。
    func requestInvite() {
        guard state.canSend else { return }
        bridge.invite()
        showingInvite = true
    }

    /// 邀请码真的画到屏幕上了：告诉后端「已展示」（kind 4）。
    func inviteShown(_ code: String) {
        guard !code.isEmpty else { return }
        bridge.markInviteShown(code)
    }

    /// 下载一张卡片。
    func pull(cid: String) {
        guard state.canSend else { return }
        bridge.pull(cid: cid)
        state.cards.requestPull(cid: cid)
    }

    /// 撤销自己报的一张卡片。
    func drop(cid: String) {
        guard state.canSend else { return }
        bridge.drop(cid: cid)
        state.cards.remove(cid: cid)
    }

    /// 房主审批：`who` 是申请设备的完整标识，序号按它在待批列表里的位置算（1 起）。
    ///
    /// `NyarlBridge.approve(index:)` / `reject(index:)` 收的是**序号**而不是设备标识，
    /// 所以这里必须先定位再发，否则会把一个十六进制串当成序号打成参数无效。
    /// 发不出去（序号越界、会话已断）就保留这一行，不假装批准成功。
    func decide(approve: Bool, who: String) {
        guard !who.isEmpty else { return }
        guard let position = state.waiting.firstIndex(where: { $0.who == who }) else { return }
        let index = position + 1
        let accepted = approve ? bridge.approve(index: index) : bridge.reject(index: index)
        guard accepted else {
            state.status = approve ? "批准没有发出去，请重试" : "拒绝没有发出去，请重试"
            return
        }
        // 先收起这一行；失败时下一次全量会把它带回来（与桌面 `decide` 同一做法）。
        state.waiting.removeAll { $0.who == who }
    }

    /// 房主每 10 秒重取一份待批列表；空列表也要收，用来及时收起区块。
    func refreshPending() {
        guard state.owner, state.canSend, state.dissolved == nil else { return }
        _ = bridge.pending()
    }

    /// 房主进房间后开始/停止定时重取。
    private func schedulePendingRefresh(_ active: Bool) {
        pendingTimer?.invalidate()
        pendingTimer = nil
        guard active else { return }
        _ = bridge.pending()
        let timer = Timer.scheduledTimer(withTimeInterval: 10, repeats: true) { [weak self] _ in
            DispatchQueue.main.async {
                self?.refreshPending()
            }
        }
        pendingTimer = timer
    }

    /// 退出群组（kind 12 `/leave`）：离开这个房间，本机凭据一起删掉，再进要新邀请。
    ///
    /// 与 `forgetLocal`（kind 5，只删本机凭据）不是一回事；这条会先向中继确认离开。
    func leaveRoom() {
        guard state.phase == .joined || state.phase == .awaiting else { return }
        _ = bridge.leave()
    }

    /// 只关掉这次聊天，房间仍然保存着。
    func closeChat() {
        bridge.close()
    }

    /// 从终局页（被拒 / 已解散 / 被移出）回首页。
    func backHome() {
        bridge.close()
        schedulePendingRefresh(false)
        state = RoomState()
        notice = ""
        refreshRooms()
    }

    /// 把收到的附件写到 app 的 Documents 目录。
    func save(_ row: FileRow) {
        guard let data = row.data else { return }
        let manager = FileManager.default
        guard let base = manager.urls(for: .documentDirectory, in: .userDomainMask).first else {
            notice = "找不到可写的目录"
            return
        }
        let target = base.appendingPathComponent(row.name.isEmpty ? "文件" : row.name)
        do {
            try data.write(to: target, options: .atomic)
            notice = "已保存：\(target.path)"
        } catch {
            notice = "保存失败：\(error.localizedDescription)"
        }
    }

    // MARK: - 事件（一律在主线程上）

    /// 一条事件。解码与状态迁移都交给 `BoardEventReducer` 的纯函数。
    private func receive(_ event: NyarlBridge.Event) {
        let body = BoardEventReducer.decode(tag: event.tag, fields: event.fields, file: event.file)
        if case .ignored = body { return }
        let wasJoined = state.phase == .joined
        state = BoardEventReducer.reduce(state, body, now: RoomModel.now())
        if case .removed = body {
            // 被移出房间：后端不会自己结束会话，这里主动收掉。
            schedulePendingRefresh(false)
            bridge.close()
        }
        if case let .invite(code) = body, !code.isEmpty {
            UIPasteboard.general.string = code
            notice = "邀请码已复制，可发给一位朋友"
        }
        // 房主刚进房间：开定时重取待批列表（非房主/已退出时停掉）。
        if !wasJoined && state.phase == .joined {
            schedulePendingRefresh(state.owner)
        }
    }

    /// 会话结束。终局页保留，普通结束回首页并留一行原因。
    private func finish(_ message: String) {
        schedulePendingRefresh(false)
        let ended = BoardEventReducer.end(state, failure: message)
        switch ended.phase {
        case .dissolved, .rejected, .removed:
            // 终局页自己会说明，不覆盖。房间解散时聊天页保留横幅与历史（桌面同款）。
            state = ended
        case .idle, .connecting, .awaiting, .joined:
            // 与 Android 的 reset() 一致：本次聊天清空，房间仍然保存着。
            state = RoomState()
            state.closedReason = ended.closedReason
            notice = ended.closedReason
        }
        refreshRooms()
    }

    // MARK: - 内部

    /// 起一个会话：先切到「连接中」，再交给 C 侧阻塞跑。
    private func start(_ launch: () -> Void) {
        guard state.phase == .idle else {
            notice = "上一次连接正在结束，请稍后再试"
            return
        }
        schedulePendingRefresh(false)
        state = RoomState()
        state.phase = .connecting
        notice = ""
        launch()
    }

    /// 当前 Unix 秒。等待时长按它算。
    static func now() -> UInt64 {
        let seconds = Date().timeIntervalSince1970
        return seconds > 0 ? UInt64(seconds) : 0
    }
}

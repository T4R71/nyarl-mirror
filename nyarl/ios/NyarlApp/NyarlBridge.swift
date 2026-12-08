import Foundation

/// 一次前台房间会话的 Swift 包装。C 入口在 src/ios.rs，这里只做三件事：
/// UTF-8 字节与 Data 的搬运、C 回调到主队列事件、错误码到文案。
///
/// 线程：start 在后台串行队列上调用阻塞的 nyarl_run；onEvent / onEnd 都在主队列。
/// 会话同一时刻只有一个（C 侧 nyarl_open 用 NYARL_ERR_BUSY 拒绝第二个）。
/// 注意：本文件没有在 Xcode 里编译过（见 ios/README.md 的「无法验证」）。
/// 按 Swift 5 语言模式写；Swift 6 的严格并发检查（static let shared、跨队列可变状态）没验。
final class NyarlBridge {
    /// 解出来的事件：tag 是标签表第一个元素，fields 是其余字段，file 只在收到附件时非空。
    struct Event {
        let tag: String
        let fields: [Any]
        let file: Data?
    }

    static let shared = NyarlBridge()

    /// 事件回调（主队列）。
    var onEvent: ((Event) -> Void)?
    /// 会话结束（主队列）：空串表示正常结束，否则是失败文案。
    var onEnd: ((String) -> Void)?

    private var session: Int64 = 0
    private let queue = DispatchQueue(label: "org.nyarl.room.session", qos: .userInitiated)

    private init() {}

    /// 把数据根设到 app 容器里的 Application Support，并把 32 字节房间存储密钥注入 Rust
    /// （`nyarl_configure` 的 `key_len == 32` 分支）。密钥由 `KeychainStore.loadOrCreateKey()`
    /// 给；注入之后 iOS 上不再创建也不读取 `keys/device.key`（见 ios/README.md §4.2）。
    ///
    /// 返回 false 表示数据根或密钥没设上：界面给一句提示即可，别继续假定后面能开房间。
    @discardableResult
    func configure(deviceKey: Data) -> Bool {
        let manager = FileManager.default
        guard let base = manager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        else { return false }
        let dir = base.appendingPathComponent("nyarl", isDirectory: true)
        do {
            try manager.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            return false
        }
        let path = Array(dir.path.utf8)
        let key = [UInt8](deviceKey)
        let code = path.withUnsafeBufferPointer { pathBuffer in
            key.withUnsafeBufferPointer { keyBuffer in
                nyarl_configure(pathBuffer.baseAddress, pathBuffer.count,
                                keyBuffer.baseAddress, keyBuffer.count)
            }
        }
        return code == NYARL_OK
    }

    /// 建房：address 形如 "relay.example:9000"，pin 是中继打印的 TLS 指纹。
    func create(address: String, pin: String) {
        start(mode: "create", value: address, pin: pin)
    }

    /// 用房间号重新打开（房间号来自 rooms()）。
    func reopen(room: String) {
        start(mode: "open", value: room, pin: "")
    }

    /// 用一次性邀请码入群。
    func join(code: String) {
        start(mode: "join", value: code, pin: "")
    }

    /// 结束当前会话，阻塞中的 nyarl_run 随即返回。
    func close() {
        let current = session
        guard current > 0 else { return }
        session = 0
        _ = nyarl_close(current)
    }

    func say(_ text: String) {
        _ = send(kind: 0, text: text)
    }

    func invite() {
        _ = send(kind: 1, text: "")
    }

    /// 发附件：文件名 + 字节；超过 8 MiB 由后端拒绝（C 侧先挡一道长度）。
    func sendFile(name: String, data: Data) {
        _ = send(kind: 2, text: name, data: data)
    }

    func removeDevice(_ device: String) {
        _ = send(kind: 3, text: device)
    }

    func markInviteShown(_ code: String) {
        _ = send(kind: 4, text: code)
    }

    func forgetLocal() {
        _ = send(kind: 5, text: "")
    }

    /// 种子直传：path 是本机绝对路径（app 容器里的文件）。
    func offer(path: String) {
        _ = send(kind: 6, text: path)
    }

    func pull(cid: String) {
        _ = send(kind: 7, text: cid)
    }

    func drop(cid: String) {
        _ = send(kind: 8, text: cid)
    }

    /// 本机保存过的房间号。
    func rooms() -> [String] {
        guard let raw = nyarl_rooms() else { return [] }
        defer { nyarl_string_free(raw) }
        let text = String(cString: raw)
        guard let data = text.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data),
              let list = object as? [String]
        else { return [] }
        return list
    }

    /// 只删本机对这个房间的凭据。
    @discardableResult
    func forgetLocal(room: String) -> Bool {
        let bytes = Array(room.utf8)
        let code = bytes.withUnsafeBufferPointer { buffer in
            nyarl_forget_local(buffer.baseAddress, buffer.count)
        }
        return code == NYARL_OK
    }

    // MARK: - 内部

    private func start(mode: String, value: String, pin: String) {
        guard session <= 0 else {
            onEnd?("上一次连接正在结束")
            return
        }
        let id = nyarl_open()
        guard id > 0 else {
            onEnd?(String(cString: nyarl_error_text(Int32(truncatingIfNeeded: id))))
            return
        }
        session = id
        let modeBytes = Array(mode.utf8)
        let valueBytes = Array(value.utf8)
        let pinBytes = Array(pin.utf8)
        // self 是单例：进程活着它就一直在，指针不会悬空。
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        queue.async { [weak self] in
            let failure = modeBytes.withUnsafeBufferPointer { modeBuffer in
                valueBytes.withUnsafeBufferPointer { valueBuffer in
                    pinBytes.withUnsafeBufferPointer { pinBuffer in
                        nyarl_run(id,
                                  modeBuffer.baseAddress, modeBuffer.count,
                                  valueBuffer.baseAddress, valueBuffer.count,
                                  pinBuffer.baseAddress, pinBuffer.count,
                                  ctx, nyarlEventCallback)
                    }
                }
            }
            let message = failure.map { String(cString: $0) } ?? "内存不足"
            if failure != nil {
                nyarl_string_free(failure)
            }
            DispatchQueue.main.async {
                self?.session = 0
                self?.onEnd?(message)
            }
        }
    }

    /// 取一份房主待批列表（kind 9 → 后端 `/pending`）。结果以 `["pending", …]` 事件回来。
    /// 不是房主时后端回一行 `problem`，会话照旧。
    @discardableResult
    func pending() -> Bool {
        return send(kind: 9, text: "")
    }

    /// 批准第 `index` 份待批申请（kind 10 → `/approve index`）。`index` 是 **1 起**的序号，
    /// 与 `pending()` 回来那份列表的行序一致。
    ///
    /// 序号在本机先挡一道（`index < 1`）：那种输入不该占用一次 C 调用，也不该让
    /// `send` 把它报成「会话结束」。C 侧还会再按「十进制、1 起、≤ 32」查一遍。
    @discardableResult
    func approve(index: Int) -> Bool {
        return decide(kind: 10, index: index)
    }

    /// 拒绝第 `index` 份待批申请（kind 11 → `/reject index`）。校验同 `approve(index:)`。
    @discardableResult
    func reject(index: Int) -> Bool {
        return decide(kind: 11, index: index)
    }

    /// 退出群组（kind 12 → `/leave`）：后端向中继确认离开并删掉本机凭据，会话随后结束。
    /// 与 `forgetLocal()`（kind 5，只删本机凭据）不是一回事。
    @discardableResult
    func leave() -> Bool {
        return send(kind: 12, text: "")
    }

    /// 发大文件（kind 13 → `BoardInput::SendFile`）：`path` 是本机绝对路径，后端按块 Post
    /// （≤128 MiB，更大的用 `offer(path:)` 走种子直传）。路径不存在或不是普通文件时
    /// C 侧返回 `NYARL_ERR_INVALID`，不会派发。
    @discardableResult
    func sendLargeFile(path: String) -> Bool {
        return send(kind: 13, text: path)
    }

    /// kind 10/11 共用：序号 1 起；不合法就当场返回 false，不进 C 边界。
    private func decide(kind: Int32, index: Int) -> Bool {
        guard index >= 1 else { return false }
        return send(kind: kind, text: String(index))
    }

    @discardableResult
    private func send(kind: Int32, text: String, data: Data? = nil) -> Bool {
        guard session > 0 else {
            report(NYARL_ERR_NO_SESSION)
            return false
        }
        let textBytes = Array(text.utf8)
        let code: Int32 = textBytes.withUnsafeBufferPointer { textBuffer in
            guard let data = data else {
                return nyarl_send(session, kind, textBuffer.baseAddress, textBuffer.count, nil, 0)
            }
            return data.withUnsafeBytes { raw in
                let base = raw.bindMemory(to: UInt8.self).baseAddress
                return nyarl_send(session, kind, textBuffer.baseAddress, textBuffer.count,
                                  base, raw.count)
            }
        }
        guard code == NYARL_OK else {
            report(code)
            return false
        }
        return true
    }

    private func report(_ code: Int32) {
        onEnd?(String(cString: nyarl_error_text(code)))
    }

    /// C 回调（在 nyarl_run 的线程上）：只做解码，然后跳主队列。
    fileprivate func receive(meta: UnsafePointer<UInt8>?, metaLength: Int,
                             data: UnsafePointer<UInt8>?, dataLength: Int) {
        guard let meta = meta, metaLength > 0 else { return }
        let json = Data(bytes: meta, count: metaLength)
        let file: Data? = data.map { Data(bytes: $0, count: dataLength) }
        guard let object = try? JSONSerialization.jsonObject(with: json),
              let fields = object as? [Any],
              let tag = fields.first as? String
        else { return }
        let event = Event(tag: tag, fields: Array(fields.dropFirst()), file: file)
        DispatchQueue.main.async { [weak self] in
            self?.onEvent?(event)
        }
    }
}

/// C 函数指针不能捕获上下文：从 ctx 取回单例，再交给它处理。
private func nyarlEventCallback(_ ctx: UnsafeMutableRawPointer?,
                                _ meta: UnsafePointer<UInt8>?, _ metaLength: Int,
                                _ data: UnsafePointer<UInt8>?, _ dataLength: Int) {
    guard let ctx = ctx else { return }
    let bridge = Unmanaged<NyarlBridge>.fromOpaque(ctx).takeUnretainedValue()
    bridge.receive(meta: meta, metaLength: metaLength, data: data, dataLength: dataLength)
}

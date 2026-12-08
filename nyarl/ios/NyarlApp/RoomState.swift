import Foundation

/// 一屏房间界面的全部状态。`BoardEventReducer` 只产出它，View 只读它；
/// 只有 `BoardEventReducer` 与 `RoomModel` 会改这些字段。
struct RoomState {
    /// 会话阶段。首页 / 连接中 / 等待批准等都在这一层区分。
    enum Phase: Equatable {
        /// 还没有会话：显示房间列表与建房/入群入口。
        case idle
        /// 已发出 create / join / open，等第一条事件回来。
        case connecting
        /// 已提交入群申请，等房主批准（`ready` 之前只有这一条 Info）。
        case awaiting
        /// 已经在房间里。
        case joined
        /// 房主没批，或邀请码过期。终局页，只能重新索取。
        case rejected
        /// 房间被解散/回收。终局页。
        case dissolved
        /// 自己被移出房间。
        case removed
    }

    var phase: Phase = .idle
    /// 本机设备标识（`ready` / `connected` 给）。
    var device = ""
    /// 房间号（只有 `ready` 给；入群路径要等会话结束才有）。
    var room = ""
    /// 是否房主：`ready` 的成员字段非 null 就是房主。
    var owner = false
    /// 自己已经在这个房间里（成员表里有 `device`）。
    var joined = false
    /// 当前成员。
    var roster: [String] = []
    /// 设备 → 显示名（群主 / 成员 N）。
    var names: [String: String] = [:]
    /// 已经分配过几个「成员 N」。
    var nameCounter = 0
    /// 聊天记录，按到达顺序。
    var entries: [ChatEntry] = []
    /// 可下载文件卡片。
    var cards = CardShelf()
    /// 房主待批申请。空数组时界面不占高度。
    var waiting: [BoardEventReducer.PendingEntry] = []
    /// 上一次收到待批列表的时刻（Unix 秒），用来算「等待时长」。
    var waitingStamp: UInt64 = 0
    /// 自己那份邀请码（`display` / `invite`）。
    var displayCode = ""
    var inviteCode = ""
    /// 一行状态文字（`notice` / `problem`）。
    var status = ""
    /// 最近一条自己消息的摘要，用来配 `delivered`。
    var pendingDigest: String?
    /// 直属回执：自己最后一条消息的送达状态（Android 的 `receipt`）。
    var receipt = ""
    /// 解散/回收的标题与详情。
    var dissolved: Dissolved?
    /// 普通结束的原因（不是解散也不是被拒）。
    var closedReason = ""

    /// 房间是否还能发东西：进群了、房间还在、没被移出。
    var canSend: Bool {
        phase == .joined && joined && dissolved == nil
    }

    /// 标题栏上的「房间 · N 人」。
    var memberCount: Int { roster.count }

    /// 解散提示拆两段：标题是需求指定的整句，详情放后端附带的本机清除结果。
    struct Dissolved: Equatable {
        let title: String
        let detail: String
    }
}

extension RoomState: Equatable {
    static func == (lhs: RoomState, rhs: RoomState) -> Bool {
        lhs.phase == rhs.phase
            && lhs.device == rhs.device
            && lhs.room == rhs.room
            && lhs.owner == rhs.owner
            && lhs.joined == rhs.joined
            && lhs.roster == rhs.roster
            && lhs.names == rhs.names
            && lhs.nameCounter == rhs.nameCounter
            && lhs.entries == rhs.entries
            && lhs.cards == rhs.cards
            && lhs.waiting == rhs.waiting
            && lhs.waitingStamp == rhs.waitingStamp
            && lhs.displayCode == rhs.displayCode
            && lhs.inviteCode == rhs.inviteCode
            && lhs.status == rhs.status
            && lhs.pendingDigest == rhs.pendingDigest
            && lhs.receipt == rhs.receipt
            && lhs.dissolved == rhs.dissolved
            && lhs.closedReason == rhs.closedReason
    }
}

/// 聊天列表里的一行：自己 / 他人 / 系统提示三类。
enum ChatEntry: Equatable {
    case message(MessageRow)
    case file(FileRow)
    /// 系统提示：弱化样式，不带头像与气泡。
    case system(SystemRow)

    /// 是不是自己发的（自己发的靠右）。
    var mine: Bool {
        switch self {
        case let .message(row): return row.mine
        case let .file(row): return row.mine
        case .system: return false
        }
    }
}

extension ChatEntry: Identifiable {
    var id: String {
        switch self {
        case let .message(row): return "m-\(row.id.uuidString)"
        case let .file(row): return "f-\(row.id.uuidString)"
        case let .system(row): return "s-\(row.id.uuidString)"
        }
    }
}

/// 一条系统提示。单独一个类型是为了拿到稳定的 `Identifiable` id。
struct SystemRow: Equatable {
    let id = UUID()
    let text: String
}

/// 一条文字消息。`author` 为 nil 表示自己发的（后端用 null 表示本机）。
struct MessageRow: Equatable {
    let id = UUID()
    let author: String?
    let text: String
    var mine: Bool { author == nil }
}

/// 一条收到的附件。
struct FileRow: Equatable {
    let id = UUID()
    let author: String?
    let name: String
    let size: Int
    /// 只有收到的附件才有字节；自己发的那条后端不回字节。
    let data: Data?
    var mine: Bool { author == nil }
}

/// 可下载文件卡片：名字、进度、「下载 / 撤销」。
struct CardRow: Equatable, Identifiable {
    enum State: Equatable {
        /// 还没点下载。
        case idle
        /// 已请求，等对方接受。
        case waiting
        /// 正在拉：`done` / `total` 字节。
        case pulling(done: Int64, total: Int64)
        /// 下载完了：一行「已下载：路径」。
        case done(line: String)
        /// 失败：一行原因；`retry` 为 false 时（上传方向失败）不给再点的机会。
        case failed(line: String, retry: Bool)
    }

    let name: String
    let size: Int64
    let cid: String
    let seeds: Int
    var state: State = .idle

    var id: String { cid }

    /// 卡片副标题。
    var detail: String {
        "\(BoardEventReducer.human(size)) · \(seeds) 个种子"
    }
}

/// 卡片表：按 cid 索引，同时记住「还在等的那张同名卡」，让进度只落到正确的卡上。
///
/// 这一层的规则全部抄自 Android 的 `RoomActivity`（`pending` / `source` / `target` /
/// `rearm`），只是换成值类型，便于 `BoardEventReducer` 保持纯函数。
struct CardShelf: Equatable {
    private(set) var rows: [CardRow] = []

    var isEmpty: Bool { rows.isEmpty }

    func contains(cid: String) -> Bool { rows.contains { $0.cid == cid } }

    /// 收到一张卡片（可能是更新）。同名同 cid 再来一次时保留下载进度，只更新元数据。
    mutating func upsert(_ row: CardRow) {
        if let index = rows.firstIndex(where: { $0.cid == row.cid }) {
            rows[index] = CardRow(name: row.name, size: row.size, cid: row.cid,
                                  seeds: row.seeds, state: rows[index].state)
        } else {
            rows.append(row)
        }
    }

    /// 撤销自己报的卡（`/drop`）：本地立刻收掉，不等后端。
    mutating func remove(cid: String) {
        rows.removeAll { $0.cid == cid }
    }

    /// 点了下载：等对方接受。
    mutating func requestPull(cid: String) {
        guard let index = rows.firstIndex(where: { $0.cid == cid }) else { return }
        rows[index].state = .waiting
    }

    /// 收到进度：只认还在等的那张同名卡，免得把「给别人做种」的进度画到下载卡上。
    mutating func startPull(name: String, done: Int64, total: Int64) {
        guard let index = pendingIndex(name: name) else { return }
        rows[index].state = .pulling(done: done, total: total)
    }

    /// 下载完成：先认还在等的那张，没有再退到任意同名卡（落盘的一定是下载）。
    mutating func finishPull(name: String, line: String) {
        let index = pendingIndex(name: name) ?? rows.firstIndex { $0.name == name }
        guard let found = index else { return }
        rows[found].state = .done(line: line)
    }

    /// 失败带 cid 与方向：只复位事件里那张卡，同一时刻在拉的另一张照旧。
    mutating func markFailure(cid: String, direction: String, reason: String) {
        guard let index = rows.firstIndex(where: { $0.cid == cid }) else { return }
        let line = BoardEventReducer.failureText(direction: direction, reason: reason)
        // 上传方向（自己分享的文件做种失败）没有「下载」可点，只写原因、不承诺可重试。
        rows[index].state = .failed(line: line, retry: direction == "下载")
    }

    /// `/pull` 被后端当场拒绝：只来一条 problem，不带卡片，归给最早一单还在等接受的卡。
    mutating func rearmEarliest(line: String) {
        guard let index = rows.firstIndex(where: { row in
            if case .waiting = row.state { return true }
            return false
        }) else { return }
        rows[index].state = .failed(line: "失败：\(line)，可重试", retry: true)
    }

    /// 还在等的那张同名卡。
    private func pendingIndex(name: String) -> Int? {
        guard !name.isEmpty else { return nil }
        return rows.firstIndex { row in
            switch row.state {
            case .waiting, .pulling:
                return row.name == name
            case .idle, .done, .failed:
                return false
            }
        }
    }
}

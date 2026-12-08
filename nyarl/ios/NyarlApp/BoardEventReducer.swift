import Foundation

/// 事件 → 界面状态的**纯函数**：不解码 JSON、不碰 UIKit、不发起调用，同样的输入永远得到
/// 同样的输出。`RoomModel` 只负责把 `NyarlBridge.Event` 翻成 `EventBody` 再喂进来，界面只读
/// `RoomState`。以后要加测试，直接对着这几个函数写表驱动用例即可。
///
/// 字段顺序与 `src/ios.rs::dispatch` 的标签数组逐条对齐（`ios/README.md` 的「事件标签」表）。
enum BoardEventReducer {

    // MARK: - 文案（与桌面同一句，改一处要同步 src/ui/gui/board/approval.rs 与 durable/client.rs）

    /// 申请已提交：后端 `client::WAITING_APPROVAL` 原句。
    static let awaitingApproval = "已提交申请，等待房主批准"
    /// 房主没批：`approval.rs::NOT_APPROVED` 原句。
    static let notApproved = "房主未批准，请重新索取邀请码"
    /// 房间解散：`approval.rs::DISSOLVED_OWNER_ABSENT` 原句。
    static let dissolvedOwnerAbsent = "房间已解散：房主长期未上线"
    /// 后端拒绝入群时 `client::REJECTED` 的原句，用来判定「这次申请没成」。
    static let rejectedPhrase = "房主未批准入群申请（已拒绝或邀请码已过期），请向房主重新索取邀请码"

    // MARK: - 事件解码

    /// 一条事件里 `tag` 之外的部分。只保留可表示的值，界面不碰 `Any`。
    enum EventBody: Equatable {
        case ready(device: String, members: [String]?, room: String)
        case display(String)
        case connected(device: String, members: [String])
        case members([String])
        case sync([String])
        case invite(String)
        case message(author: String?, text: String)
        case file(author: String?, name: String, size: Int, data: Data?)
        case submitted(digest: String, total: Int)
        case delivered(author: String, digests: [String])
        case card(name: String, size: Int64, cid: String, seeds: Int)
        case pull(name: String, done: Int64, total: Int64)
        case pullDone(name: String, path: String, size: Int64)
        case pullFail(cid: String, direction: String, reason: String)
        case notice(String)
        case problem(String)
        case removed
        /// 待批列表。当前 `src/ios.rs` 的 `dispatch` 对 `Pending` 是「收下不发」
        /// （`src/ios.rs:426`），这里先按 `["pending", [ {short, claimed_at, expires_at, old}, … ]]`
        /// 的形状实现；后端开始发这个标签时界面即生效，不必再改界面。
        case pending([PendingEntry])
        /// 标签表里没有的标签（含 `display` 这种界面用不上的）：忽略，不报错。
        case ignored
    }

    /// 房主待批列表的一行。字段来自 `network::board::WaitEntry`。
    struct PendingEntry: Equatable, Identifiable {
        let who: String
        let short: String
        let claimedAt: UInt64
        let expiresAt: UInt64
        let old: Bool
        var id: String { who }
    }

    /// `NyarlBridge.Event` 的 `fields` 是 `[Any]`（JSON 解出来的 NSNumber / String / 数组 / null）：
    /// 这里把它按标签翻成 `EventBody`。类型对不上的字段取默认值，缺字段的整条事件被忽略——
    /// 一条坏事件不该让界面停在半截状态。
    static func decode(tag: String, fields: [Any], file: Data?) -> EventBody {
        func text(_ index: Int) -> String? { index < fields.count ? fields[index] as? String : nil }
        func count(_ index: Int) -> Int? { index < fields.count ? (fields[index] as? NSNumber)?.intValue : nil }
        func wide(_ index: Int) -> Int64? { index < fields.count ? (fields[index] as? NSNumber)?.int64Value : nil }
        func list(_ index: Int) -> [String]? {
            guard index < fields.count else { return nil }
            return fields[index] as? [String]
        }

        switch tag {
        case "ready":
            guard let device = text(0), let room = text(2) else { return .ignored }
            return .ready(device: device, members: list(1), room: room)
        case "display":
            guard let key = text(0) else { return .ignored }
            return .display(key)
        case "connected":
            guard let device = text(0), let members = list(1) else { return .ignored }
            return .connected(device: device, members: members)
        case "members":
            guard let members = list(0) else { return .ignored }
            return .members(members)
        case "sync":
            guard let ids = list(0) else { return .ignored }
            return .sync(ids)
        case "invite":
            guard let code = text(0) else { return .ignored }
            return .invite(code)
        case "message":
            guard let body = text(1) else { return .ignored }
            // 作者为 null 是「自己发的」：后端用 null 表示本机。
            return .message(author: text(0), text: body)
        case "file":
            guard let name = text(1), let size = count(2) else { return .ignored }
            return .file(author: text(0), name: name, size: size, data: file)
        case "submitted":
            guard let digest = text(0), let total = count(1) else { return .ignored }
            return .submitted(digest: digest, total: total)
        case "delivered":
            guard let author = text(0), let digests = list(1) else { return .ignored }
            return .delivered(author: author, digests: digests)
        case "card":
            guard let name = text(0), let size = wide(1), let cid = text(2) else { return .ignored }
            return .card(name: name, size: size, cid: cid, seeds: count(3) ?? 0)
        case "pull":
            guard let name = text(0), let done = wide(1), let total = wide(2) else { return .ignored }
            return .pull(name: name, done: done, total: total)
        case "pulldone":
            guard let name = text(0), let path = text(1) else { return .ignored }
            return .pullDone(name: name, path: path, size: wide(2) ?? 0)
        case "pullfail":
            guard let cid = text(0), let direction = text(1), let reason = text(2) else { return .ignored }
            return .pullFail(cid: cid, direction: direction, reason: reason)
        case "notice":
            guard let line = text(0) else { return .ignored }
            return .notice(line)
        case "problem":
            guard let line = text(0) else { return .ignored }
            return .problem(line)
        case "removed":
            return .removed
        case "pending":
            guard let rows = fields.first as? [[String: Any]] else { return .ignored }
            return .pending(rows.map { row in
                PendingEntry(who: row["who"] as? String ?? "",
                             short: row["short"] as? String ?? "",
                             claimedAt: (row["claimed_at"] as? NSNumber)?.uint64Value ?? 0,
                             expiresAt: (row["expires_at"] as? NSNumber)?.uint64Value ?? 0,
                             old: row["old"] as? Bool ?? false)
            })
        default:
            return .ignored
        }
    }

    // MARK: - 归约

    /// 把一条事件并进状态，返回新状态。`now` 由调用方给（秒），函数自己不取时钟。
    static func reduce(_ state: RoomState, _ body: EventBody, now: UInt64) -> RoomState {
        var next = state
        switch body {
        case let .ready(device, members, room):
            next.device = device
            next.room = room
            next.owner = members != nil
            next.joined = true
            next.phase = .joined
            if let members = members { next = applyRoster(next, members) }
        case let .display(code):
            next.displayCode = code
        case let .connected(device, members):
            next.device = device
            next = applyRoster(next, members)
            next.joined = members.contains(device)
            if next.joined { next.phase = .joined }
        case let .members(members):
            next = applyRoster(next, members)
        case .sync:
            // 只有一条「有成员近期没确认」的提示，不影响结构化状态。
            break
        case let .invite(code):
            next.inviteCode = code
        case let .message(author, text):
            next.entries.append(.message(MessageRow(author: author, text: text)))
        case let .file(author, name, size, data):
            next.entries.append(.file(FileRow(author: author, name: name, size: size,
                                               data: data)))
        case let .submitted(digest, total):
            // 后端按摘要回报投递进度（同 Android：挂在自己最后一条消息的「已发出」上，不另开一行）。
            next.pendingDigest = digest
            next.receipt = "已发出 · 共 \(total) 人"
        case let .delivered(author, digests):
            guard !digests.isEmpty else { break }
            // 只要收到任何一份确认就先写上去；精确到「第几份」需要按消息记 receipt，留到有测试时再收细。
            if let digest = next.pendingDigest, digests.contains(digest) {
                let who = author.count >= 8 ? String(author.prefix(8)) : author
                next.receipt = "\(who) 已确认接收"
            }
        case let .card(name, size, cid, seeds):
            next.cards.upsert(CardRow(name: name, size: size, cid: cid, seeds: seeds))
        case let .pull(name, done, total):
            next.cards.startPull(name: name, done: done, total: total)
        case let .pullDone(name, path, _):
            next.cards.finishPull(name: name, line: "已下载：\(path)")
            next.status = "已下载：\(path)"
        case let .pullFail(cid, direction, reason):
            next.cards.markFailure(cid: cid, direction: direction, reason: reason)
            if !next.cards.contains(cid: cid) {
                let line = failureText(direction: direction, reason: reason)
                next.entries.append(.system(SystemRow(text: line)))
            }
        case let .notice(line):
            // 与桌面 `board.rs` / Android `hint()` 一致：落成一行状态文字，不刷进聊天记录。
            next.status = line
            // 入群申请已提交、房主还没批：后端此时发 `client::WAITING_APPROVAL` 原句且不发
            // `ready`（`client.rs:876`）。按这句话切到等待页，批准后 `ready` 会自己把页面换成聊天。
            if next.phase == .connecting && line == awaitingApproval {
                next.phase = .awaiting
            }
        case let .problem(line):
            next.status = line
            next.cards.rearmEarliest(line: line)
        case .removed:
            next.phase = .removed
        case let .pending(rows):
            next.waiting = rows
            next.waitingStamp = now
        case .ignored:
            break
        }
        return next
    }

    /// 成员表的唯一入口：顺带补名字、更新成员数、判自己是否在群里，
    /// 并把「某成员加入/离开」记成系统提示行（三类消息里那类）。
    static func applyRoster(_ state: RoomState, _ members: [String]) -> RoomState {
        var next = state
        let before = state.roster
        // 自己不在新名册里时（刚进来 / 已被移出）不当成「有人离开」。
        let known = !before.isEmpty && before.contains(state.device) && members.contains(state.device)
        next.roster = members
        next.joined = members.contains(next.device)
        var names = next.names
        var counter = next.nameCounter
        for (index, id) in members.enumerated() where names[id] == nil {
            counter += 1
            names[id] = index == 0 ? "群主" : "成员 \(counter)"
        }
        next.names = names
        next.nameCounter = counter
        if next.joined && next.phase == .idle { next.phase = .joined }

        guard known else { return next }
        let joined = members.filter { !before.contains($0) && $0 != "" }
        let left = before.filter { !members.contains($0) && $0 != "" }
        for id in joined {
            next.entries.append(.system(SystemRow(text: "\(names[id] ?? id) 加入了房间")))
        }
        for id in left {
            next.entries.append(.system(SystemRow(text: "\(names[id] ?? id) 离开了房间")))
        }
        return next
    }

    /// 会话结束：先看是不是解散/被拒这类终局，再按普通结束处理。
    /// 对应桌面 `approval.rs::finished` 的分支顺序。
    static func end(_ state: RoomState, failure: String) -> RoomState {
        var next = state
        if let notice = dissolution(failure) {
            next.dissolved = RoomState.Dissolved(title: notice.title, detail: notice.detail)
            // 已经在房间里：留在聊天页、只挂横幅、发送入口禁用（桌面 `dissolved_banner` 同款）。
            // 还在入群/连接中：整页终局，免得页面一闪就回首页。
            if state.phase != .joined { next.phase = .dissolved }
            next.waiting = []
            return next
        }
        if state.phase == .awaiting && failure.contains(rejectedPhrase) {
            next.phase = .rejected
            next.status = notApproved
            return next
        }
        next.closedReason = failure.isEmpty ? "本次群聊已结束。" : failure
        return next
    }

    /// 失败文案：下载方向可重试，上传方向只写方向与原因（与 `PullState.failureText` 同一口径）。
    static func failureText(direction: String, reason: String) -> String {
        let line = "\(direction)失败：\(reason)"
        return direction == "下载" ? line + "，可重试" : line
    }

    /// 后端解散/回收错误 → 标题 + 详情。整句以需求文案开头，括号里的本机清除结果留在详情。
    static func dissolution(_ error: String) -> (title: String, detail: String)? {
        let title: String
        if error.contains("房主长期未上线") {
            title = dissolvedOwnerAbsent
        } else if error.hasPrefix("房间已被中继回收") {
            title = "房间已被中继回收"
        } else if error.hasPrefix("房间已解散") {
            title = "房间已解散"
        } else if error.hasPrefix("房间已失效") {
            title = "房间已失效"
        } else {
            return nil
        }
        let detail = error.hasPrefix(title)
            ? String(error.dropFirst(title.count)).trimmingCharacters(in: .whitespaces)
            : error
        return (title, detail)
    }

    /// 下载进度的百分比（0…1）。总数未知时返回 nil，界面画不定长进度条。
    static func progress(done: Int64, total: Int64) -> Double? {
        guard total > 0 else { return nil }
        let ratio = Double(done) / Double(total)
        return min(max(ratio, 0), 1)
    }

    /// 等待时长：秒以内说秒，一分钟以上说分秒，再长说时分。与 `approval.rs::span` 同一套进位。
    static func span(_ seconds: UInt64) -> String {
        if seconds < 60 { return "\(seconds) 秒" }
        if seconds < 3600 { return "\(seconds / 60) 分 \(seconds % 60) 秒" }
        return "\(seconds / 3600) 小时 \(seconds % 3600 / 60) 分"
    }

    /// 已等待多久：申请时刻晚于现在（时钟回拨）时按 0 算，不显示负数。
    static func waited(now: UInt64, claimedAt: UInt64) -> UInt64 {
        now > claimedAt ? now - claimedAt : 0
    }

    /// 申请时刻的本地时间 `HH:mm`。`claimed_at` 是 Unix 秒。
    static func clock(_ unix: UInt64) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm"
        return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(unix)))
    }

    /// 文件大小：字节 / KiB / MiB / GiB，与 Android 的 `human()` 同一套单位。
    static func human(_ size: Int64) -> String {
        let kib = 1024.0, mib = kib * 1024, gib = mib * 1024
        let value = Double(size)
        if value < kib { return "\(size) 字节" }
        if value < mib { return String(format: "%.1f KiB", value / kib) }
        if value < gib { return String(format: "%.1f MiB", value / mib) }
        return String(format: "%.1f GiB", value / gib)
    }
}

import SwiftUI

/// 房主审批区：待批列表（短码、申请时间、等待时长）+ 批准 / 拒绝。
///
/// 空列表时**不占高度**：调用方 `ChatView` 已经用 `!waiting.isEmpty` 挡住，这里再来一次，
/// 免得以后有人直接嵌进来。
struct ApprovalView: View {
    @ObservedObject var model: RoomModel

    var body: some View {
        if model.state.waiting.isEmpty {
            EmptyView()
        } else {
            card
        }
    }

    private var card: some View {
        NyarlCard {
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Text("待批申请")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundColor(Palette.ink)
                    Spacer(minLength: 8)
                    Text("\(model.state.waiting.count) 条")
                        .font(.system(size: 12))
                        .foregroundColor(Palette.muted)
                }
                .padding(.bottom, 10)

                ForEach(model.state.waiting) { item in
                    row(item)
                    if item.id != model.state.waiting.last?.id {
                        Divider().padding(.vertical, 8)
                    }
                }
            }
        }
    }

    /// 一行：短码 + 申请时间 + 已等待多久；下面两个按钮。
    private func row(_ item: BoardEventReducer.PendingEntry) -> some View {
        let now = RoomModel.now()
        let waited = BoardEventReducer.waited(now: now, claimedAt: item.claimedAt)
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(item.short.isEmpty ? short(item.who) : item.short)
                    .font(.system(size: 15, weight: .bold))
                    .foregroundColor(Palette.ink)
                if item.old {
                    Text("旧版邀请码")
                        .font(.system(size: 11))
                        .foregroundColor(Palette.muted)
                }
                Spacer(minLength: 4)
                Text(BoardEventReducer.clock(item.claimedAt))
                    .font(.system(size: 12))
                    .foregroundColor(Palette.muted)
            }
            Text("已等待 \(BoardEventReducer.span(waited)) · 还剩 \(BoardEventReducer.span(remaining(now: now, expiresAt: item.expiresAt)))")
                .font(.system(size: 12))
                .foregroundColor(Palette.muted)
            HStack(spacing: 8) {
                NyarlButton(title: "批准", primary: true) {
                    model.decide(approve: true, who: item.who)
                }
                NyarlButton(title: "拒绝", primary: false) {
                    model.decide(approve: false, who: item.who)
                }
            }
        }
    }

    /// 邀请码还剩多久：已经过期就写「已过期」，不显示负数。
    private func remaining(now: UInt64, expiresAt: UInt64) -> UInt64 {
        return expiresAt > now ? expiresAt - now : 0
    }

    private func short(_ who: String) -> String {
        return who.count <= 8 ? who : String(who.prefix(8))
    }
}

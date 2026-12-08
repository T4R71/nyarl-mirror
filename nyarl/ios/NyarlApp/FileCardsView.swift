import SwiftUI

/// 文件区：可下载文件卡片（名字、大小、进度、下载 / 撤销）。
///
/// 进度只在 `.pulling` 时出现；`.failed` 且 `retry == false`（上传方向）不给「下载」按钮，
/// 免得写「可重试」又与后端原因矛盾（见 `PullState.failureText` 的注释）。
struct FileCardsView: View {
    @ObservedObject var model: RoomModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("文件")
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(Palette.muted)
            ForEach(model.state.cards.rows) { card in
                row(card)
            }
        }
    }

    private func row(_ card: CardRow) -> some View {
        NyarlCard(fill: Palette.soft) {
            VStack(alignment: .leading, spacing: 7) {
                Text(card.name)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundColor(Palette.ink)
                    .lineLimit(1)
                Text(card.detail)
                    .font(.system(size: 12))
                    .foregroundColor(Palette.muted)
                progress(card)
                footer(card)
            }
        }
    }

    /// 进度条：总数未知时画不定长的那一条。
    @ViewBuilder
    private func progress(_ card: CardRow) -> some View {
        if case let .pulling(done, total) = card.state {
            VStack(alignment: .leading, spacing: 4) {
                if let ratio = BoardEventReducer.progress(done: done, total: total) {
                    ProgressView(value: ratio)
                        .progressViewStyle(LinearProgressViewStyle(tint: Palette.green))
                } else {
                    ProgressView()
                        .progressViewStyle(LinearProgressViewStyle(tint: Palette.green))
                }
                Text("\(BoardEventReducer.human(done)) / \(BoardEventReducer.human(total))")
                    .font(.system(size: 11))
                    .foregroundColor(Palette.muted)
            }
        }
    }

    /// 底部：一句状态 + 按钮。
    private func footer(_ card: CardRow) -> some View {
        HStack(spacing: 8) {
            Text(stateLine(card))
                .font(.system(size: 12))
                .foregroundColor(Palette.muted)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 4)
            actions(card)
        }
    }

    private func stateLine(_ card: CardRow) -> String {
        switch card.state {
        case .idle: return "还没下载"
        case .waiting: return "等待对方接受…"
        case .pulling: return "下载中…"
        case let .done(line): return line
        case let .failed(line, _): return line
        }
    }

    /// 下载按钮只在还能再点的状态下出现；撤销一直可用（撤的是自己报的卡）。
    @ViewBuilder
    private func actions(_ card: CardRow) -> some View {
        HStack(spacing: 6) {
            if canPull(card) {
                smallButton("下载", emphasis: true) {
                    model.pull(cid: card.cid)
                }
            }
            smallButton("撤销", emphasis: false) {
                model.drop(cid: card.cid)
            }
        }
    }

    /// `idle` 能点；`failed` 只有下载方向（`retry == true`）能再点。
    private func canPull(_ card: CardRow) -> Bool {
        guard model.state.canSend else { return false }
        switch card.state {
        case .idle: return true
        case let .failed(_, retry): return retry
        case .waiting, .pulling, .done: return false
        }
    }

    private func smallButton(_ title: String, emphasis: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 13, weight: emphasis ? .semibold : .regular))
                .foregroundColor(emphasis ? Color.white : Palette.green)
                .padding(.horizontal, 12)
                .frame(minHeight: 32)
                .background(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(emphasis ? Palette.green : Color.white)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .stroke(emphasis ? Color.clear : Palette.line, lineWidth: 1)
                )
        }
        .buttonStyle(PlainButtonStyle())
    }
}

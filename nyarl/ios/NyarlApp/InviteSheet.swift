import SwiftUI
import UIKit

/// 邀请码面板：房主把码发给一位朋友。码由 `invite` / `display` 事件填进来。
///
/// 码一画到屏幕上就告诉后端「已展示」（kind 4），否则房主自己那份码会被当成没看过。
struct InviteSheet: View {
    @ObservedObject var model: RoomModel
    @Environment(\.dismiss) private var dismiss

    private var code: String {
        model.state.inviteCode.isEmpty ? model.state.displayCode : model.state.inviteCode
    }

    var body: some View {
        VStack(spacing: 0) {
            Text("邀请码")
                .font(.system(size: 21, weight: .bold))
                .foregroundColor(Palette.ink)
                .padding(.bottom, 6)
            Text("一次有效，交给一位朋友。对方提交后在这里批准。")
                .font(.system(size: 13))
                .foregroundColor(Palette.muted)
                .multilineTextAlignment(.center)
                .padding(.bottom, 20)

            if code.isEmpty {
                Text("正在生成…")
                    .font(.system(size: 15))
                    .foregroundColor(Palette.muted)
                    .padding(.vertical, 18)
            } else {
                Text(code)
                    .font(.system(size: 15, design: .monospaced))
                    .foregroundColor(Palette.ink)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(14)
                    .frame(maxWidth: .infinity)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(Palette.soft)
                    )
                    .padding(.bottom, 14)
                NyarlButton(title: "复制", primary: true) {
                    UIPasteboard.general.string = code
                    model.inviteShown(code)
                }
            }

            NyarlButton(title: "关闭", primary: false) {
                dismiss()
            }
            .padding(.top, 8)
        }
        .padding(22)
        .background(Palette.paper.ignoresSafeArea())
        // 面板可能在码还没回来时就弹出来了（`invite` 是异步的），所以不能只在 `onAppear`
        // 上报一次：码一来也要报。「已展示」只报一次，重复报没有副作用但不必要。
        .onAppear { reportIfReady(code) }
        .onChange(of: code) { fresh in reportIfReady(fresh) }
    }

    private func reportIfReady(_ value: String) {
        guard !value.isEmpty else { return }
        model.inviteShown(value)
    }
}

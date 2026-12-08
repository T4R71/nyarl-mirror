import SwiftUI

/// 根视图：按 `RoomState.Phase` 路由。
///
/// 三种终局状态（等待批准 / 房主未批准 / 房间已解散）与桌面同文案，见
/// `BoardEventReducer` 顶部的常量。
struct RootView: View {
    @ObservedObject var model: RoomModel

    var body: some View {
        Group {
            switch model.state.phase {
            case .idle:
                HomeView(model: model)
            case .connecting:
                connectingPage
            case .awaiting:
                // 等批准时也要能退出去：房主一直不上线时不能把人锁在这一页。
                terminalPage(title: BoardEventReducer.awaitingApproval,
                             detail: "房主打开房间批准之后就会进群。可以先把这一页留着。",
                             primary: nil,
                             secondary: ("返回首页", { model.backHome() }))
            case .joined:
                ChatView(model: model)
            case .rejected:
                terminalPage(title: BoardEventReducer.notApproved,
                             detail: "那张邀请码同时也作废了，请向房主重新索取。",
                             primary: ("重新加入", { model.backHome() }))
            case .dissolved:
                terminalPage(title: model.state.dissolved?.title ?? BoardEventReducer.dissolvedOwnerAbsent,
                             detail: model.state.dissolved?.detail ?? "",
                             primary: ("返回首页", { model.backHome() }))
            case .removed:
                terminalPage(title: "你已被移出房间",
                             detail: "再进来要房主重新发一张邀请码。",
                             primary: ("返回首页", { model.backHome() }))
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Palette.paper.ignoresSafeArea())
        .onAppear { model.prepare() }
    }

    /// 连上了但还没拿到 `ready`：建房/入群都在这一页等。
    private var connectingPage: some View {
        VStack(spacing: 14) {
            ProgressView()
                .progressViewStyle(CircularProgressViewStyle(tint: Palette.green))
            Text("正在连接…")
                .font(.system(size: 17, weight: .semibold))
                .foregroundColor(Palette.ink)
            if !model.state.status.isEmpty {
                Text(model.state.status)
                    .font(.system(size: 13))
                    .foregroundColor(Palette.muted)
                    .multilineTextAlignment(.center)
            }
            Button("取消") { model.backHome() }
                .font(.system(size: 15))
                .foregroundColor(Palette.muted)
                .padding(.top, 6)
        }
        .padding(24)
    }

    /// 终局页：一句话 + 一行说明 + 最多两个出口。`primary` 为 nil 时只有上面的文字。
    private func terminalPage(title: String, detail: String,
                              primary: (String, () -> Void)?,
                              secondary: (String, () -> Void)? = nil) -> some View {
        VStack(spacing: 0) {
            Spacer(minLength: 0)
            Text(title)
                .font(.system(size: 19, weight: .bold))
                .foregroundColor(Palette.ink)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.bottom, 8)
            if !detail.isEmpty {
                Text(detail)
                    .font(.system(size: 14))
                    .foregroundColor(Palette.muted)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.bottom, 18)
            }
            if let primary = primary {
                NyarlButton(title: primary.0, primary: true, action: primary.1)
                    .frame(maxWidth: 260)
            }
            if let secondary = secondary {
                NyarlButton(title: secondary.0, primary: false, action: secondary.1)
                    .frame(maxWidth: 260)
                    .padding(.top, 8)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 28)
    }
}

import SwiftUI
import UIKit

/// 房间页：标题栏（房间号 · 成员数）、待批区、消息列表、文件区、输入框、退群。
///
/// 布局照 Android 的 `RoomActivity.layout`：一条竖列的 `ScrollView`，输入框钉在底部，
/// 待批区在最上面（没有申请时整块不出现，不占高度）。
struct ChatView: View {
    @ObservedObject var model: RoomModel
    @State private var draft = ""
    /// 退群确认。
    @State private var confirmingLeave = false

    var body: some View {
        VStack(spacing: 0) {
            heading
            Divider()
            ScrollViewReader { proxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        if let dissolved = model.state.dissolved {
                            dissolvedBanner(dissolved)
                        }
                        approvalSection
                        // 用 `ChatEntry` 自带的 UUID 当 id：按 indices 遍历时若列表在
                        // 两个渲染帧之间变短，会取到越界下标。
                        ForEach(model.state.entries) { entry in
                            entryRow(entry)
                        }
                        if !model.state.cards.isEmpty {
                            FileCardsView(model: model)
                        }
                        if !model.state.status.isEmpty {
                            Text(model.state.status)
                                .font(.system(size: 13))
                                .foregroundColor(Palette.muted)
                        }
                        // 自己最后一条消息的送达回执（Android 的 receipt）。
                        if !model.state.receipt.isEmpty && model.state.canSend {
                            Text(model.state.receipt)
                                .font(.system(size: 11))
                                .foregroundColor(Palette.muted)
                                .frame(maxWidth: .infinity, alignment: .trailing)
                        }
                        // 滚到底用的锚点。
                        Color.clear.frame(height: 1).id("bottom")
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .padding(.bottom, 14)
                }
                .onChange(of: model.state.entries.count) { _ in
                    withAnimation(.easeOut(duration: 0.15)) {
                        proxy.scrollTo("bottom", anchor: .bottom)
                    }
                }
            }
            Divider()
            composer
        }
        .background(Palette.paper.ignoresSafeArea())
        .sheet(isPresented: $model.showingInvite) {
            InviteSheet(model: model)
        }
        .alert(isPresented: $confirmingLeave) {
            Alert(title: Text("退出群组？"),
                  message: Text("本机凭据会一起删除，再进来要新的邀请码。"),
                  primaryButton: .destructive(Text("退出")) {
                      model.leaveRoom()
                  },
                  secondaryButton: .cancel(Text("留下")))
        }
    }

    // MARK: - 标题栏

    private var heading: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(model.state.room.isEmpty ? "群聊" : "房间 \(short(model.state.room))")
                    .font(.system(size: 19, weight: .bold))
                    .foregroundColor(Palette.ink)
                Text(rosterLine)
                    .font(.system(size: 12))
                    .foregroundColor(Palette.muted)
            }
            Spacer(minLength: 8)
            if model.state.owner {
                Button(action: { model.requestInvite() }) {
                    Text("邀请")
                        .font(.system(size: 14))
                        .foregroundColor(Palette.green)
                }
                .buttonStyle(PlainButtonStyle())
            }
            Menu {
                Button("退出群组", role: .destructive) { confirmingLeave = true }
                Button("关闭聊天") { model.closeChat() }
            } label: {
                Image(systemName: "ellipsis.circle")
                    .font(.system(size: 20))
                    .foregroundColor(Palette.muted)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color.white)
    }

    /// 「3 人 · 群主」或「3 人 · 成员 2（我）」。
    private var rosterLine: String {
        let count = model.state.memberCount
        let people = count == 0 ? "还没连上" : "\(count) 人"
        guard model.state.owner || model.state.joined else { return people }
        let mine = model.state.names[model.state.device] ?? ""
        let role = model.state.owner ? "群主" : mine
        return role.isEmpty ? people : "\(people) · \(role)"
    }

    private func short(_ room: String) -> String {
        return room.count <= 8 ? room : String(room.prefix(8))
    }

    // MARK: - 解散横幅

    private func dissolvedBanner(_ notice: RoomState.Dissolved) -> some View {
        NyarlCard(fill: Palette.soft) {
            VStack(alignment: .leading, spacing: 4) {
                Text(notice.title)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundColor(Palette.ink)
                if !notice.detail.isEmpty {
                    Text(notice.detail)
                        .font(.system(size: 13))
                        .foregroundColor(Palette.muted)
                }
            }
        }
    }

    // MARK: - 待批区

    /// 房主专属。没有申请时返回空视图，不占任何高度。
    @ViewBuilder
    private var approvalSection: some View {
        if model.state.owner && !model.state.waiting.isEmpty && model.state.dissolved == nil {
            ApprovalView(model: model)
        }
    }

    // MARK: - 消息行

    /// 三类：自己（右、绿气泡）、他人（左、白气泡带名字）、系统（居中弱化一行）。
    @ViewBuilder
    private func entryRow(_ entry: ChatEntry) -> some View {
        switch entry {
        case let .system(row):
            Text(row.text)
                .font(.system(size: 12))
                .foregroundColor(Palette.muted)
                .frame(maxWidth: .infinity, alignment: .center)
                .multilineTextAlignment(.center)
                .padding(.vertical, 2)
        case let .message(row):
            bubble(mine: row.mine, name: name(of: row.author)) {
                Text(row.text)
            }
        case let .file(row):
            bubble(mine: row.mine, name: name(of: row.author)) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(row.name)
                        .font(.system(size: 15, weight: .medium))
                    Text(BoardEventReducer.human(Int64(row.size)))
                        .font(.system(size: 12))
                        .foregroundColor(row.mine ? Color.white.opacity(0.8) : Palette.muted)
                    if row.data != nil {
                        Button(action: { model.save(row) }) {
                            Text("保存")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundColor(row.mine ? Color.white : Palette.green)
                        }
                        .buttonStyle(PlainButtonStyle())
                    }
                }
            }
        }
    }

    /// 一条气泡：自己靠右绿底，他人靠左白底并在上方写名字。
    private func bubble<Body: View>(mine: Bool, name: String, @ViewBuilder content: () -> Body) -> some View {
        HStack {
            if mine { Spacer(minLength: 44) }
            VStack(alignment: mine ? .trailing : .leading, spacing: 4) {
                if !mine && !name.isEmpty {
                    Text(name)
                        .font(.system(size: 11))
                        .foregroundColor(Palette.muted)
                }
                content()
                    .font(.system(size: 16))
                    .foregroundColor(mine ? Color.white : Palette.ink)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .background(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .fill(mine ? Palette.green : Color.white)
                    )
            }
            if !mine { Spacer(minLength: 44) }
        }
        .frame(maxWidth: .infinity, alignment: mine ? .trailing : .leading)
    }

    /// 设备标识 → 显示名；认不出来的给前 8 位。
    private func name(of author: String?) -> String {
        guard let author = author else { return "我" }
        if let known = model.state.names[author] { return known }
        return author.count <= 8 ? author : String(author.prefix(8))
    }

    // MARK: - 输入

    private var composer: some View {
        HStack(spacing: 8) {
            NyarlField(hint: disabled ? "现在不能发消息" : "说点什么", text: $draft)
                .disabled(disabled)
            Button(action: send) {
                Text("发送")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 18)
                    .frame(minHeight: 46)
                    .background(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(disabled ? Palette.muted : Palette.green)
                    )
            }
            .buttonStyle(PlainButtonStyle())
            .disabled(disabled)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color.white)
    }

    /// 房间解散、还没连上、被移出时都不能发。
    private var disabled: Bool { !model.state.canSend }

    private func send() {
        // 后端没收下就不要清空输入框：那是用户刚打的字。
        if model.say(draft) { draft = "" }
    }
}

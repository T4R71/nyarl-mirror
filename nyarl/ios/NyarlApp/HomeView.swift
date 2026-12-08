import SwiftUI

/// 首页：房间列表、创建房间、加入房间。
///
/// 三块内容照 Android `RoomActivity.home` 的顺序排：加入在前、创建在后、保存过的房间列最后。
/// SwiftUI 的 `List` 在 iOS 15 上样式不好控，这里用 `ScrollView` + `VStack`。
struct HomeView: View {
    @ObservedObject var model: RoomModel
    /// 是否展开「创建房间」表单。
    @State private var creating = false
    @State private var address = ""
    @State private var pin = ""
    @State private var invite = ""
    /// 待确认「忘记房间」的那一个房间号。
    @State private var forgetting: RoomLabel?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Text("群聊")
                    .font(.system(size: 34, weight: .bold))
                    .foregroundColor(Palette.ink)
                    .padding(.bottom, 26)

                joinSection
                    .padding(.bottom, 18)

                createSection

                if !model.rooms.isEmpty {
                    roomsSection
                        .padding(.top, 22)
                }

                if !model.notice.isEmpty {
                    Text(model.notice)
                        .font(.system(size: 14))
                        .foregroundColor(Palette.muted)
                        .padding(.top, 16)
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 14)
            .padding(.bottom, 28)
            .frame(maxWidth: 620)
            .frame(maxWidth: .infinity)
        }
        .background(Palette.paper.ignoresSafeArea())
        .alert(item: $forgetting) { room in
            Alert(title: Text("忘记这个房间？"),
                  message: Text("删除本机入群凭据后，需要新邀请才能重新加入。群主同时会失去管理权限。"),
                  primaryButton: .destructive(Text("忘记")) {
                      model.forgetLocal(room: room.id)
                  },
                  secondaryButton: .cancel(Text("取消")))
        }
    }

    // MARK: - 加入

    private var joinSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("加入房间")
                .font(.system(size: 21, weight: .bold))
                .foregroundColor(Palette.ink)
                .padding(.bottom, 10)

            NyarlField(hint: "粘贴朋友发来的邀请码", text: $invite)
                .padding(.bottom, 8)

            // 需求指定：这条提示固定在输入框下方，不随内容收起。
            Text("邀请码可以被伪造，只加入你信任的人发来的邀请码。")
                .font(.system(size: 13))
                .foregroundColor(Palette.muted)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.bottom, 12)

            NyarlButton(title: "加入房间", primary: true) {
                model.join(code: invite)
            }
        }
    }

    // MARK: - 创建

    private var createSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            if creating {
                Text("创建房间")
                    .font(.system(size: 21, weight: .bold))
                    .foregroundColor(Palette.ink)
                    .padding(.bottom, 10)

                Text("服务地址")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(Palette.muted)
                    .padding(.bottom, 5)
                NyarlField(hint: "例如 192.168.1.10:9000", text: $address, keyboard: .URL)
                    .padding(.bottom, 14)

                Text("服务校验码")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(Palette.muted)
                    .padding(.bottom, 5)
                NyarlField(hint: "粘贴管理员给的校验码", text: $pin)
                    .padding(.bottom, 14)

                NyarlButton(title: "创建", primary: true) {
                    model.create(address: address, pin: pin)
                }
                .padding(.bottom, 8)
                NyarlButton(title: "取消", primary: false) {
                    creating = false
                }
            } else {
                NyarlButton(title: "创建房间", primary: false) {
                    creating = true
                }
            }
        }
    }

    // MARK: - 房间列表

    private var roomsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("本机保存的房间")
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(Palette.muted)
            // 后端只给房间号：短码取前 8 位，长按问「忘记」。
            ForEach(model.rooms, id: \.self) { room in
                NyarlButton(title: "打开房间 · \(short(room))", primary: false) {
                    model.reopen(room: room)
                }
                // 长按弹「忘记这个房间」：与 Android 的 open 按钮 setOnLongClickListener 同一个位置。
                // 用 contextMenu 而不是手接 LongPressGesture：点按仍然直接进房间，长按才出菜单。
                .contextMenu {
                    Button("忘记这个房间") { forgetting = RoomLabel(text: room) }
                }
            }
        }
    }

    private func short(_ room: String) -> String {
        return room.count <= 8 ? room : String(room.prefix(8))
    }
}

/// `alert(item:)` 要一个 `Identifiable`：拿房间号自己当 id，不去扩展 `String`。
private struct RoomLabel: Identifiable {
    let text: String
    var id: String { text }
}

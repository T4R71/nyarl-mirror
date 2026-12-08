import SwiftUI
import UIKit

/// 主按钮 / 次按钮：与 Android `RoomActivity.button` 的形状一致（12 圆角、最小高 46）。
struct NyarlButton: View {
    let title: String
    /// 主按钮用实心绿底白字；次按钮白底绿字带描边。
    let primary: Bool
    /// 不可点时压暗，避免点了没反应。
    var enabled = true
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 16, weight: primary ? .semibold : .regular))
                .foregroundColor(primary ? Color.white : Palette.green)
                .frame(maxWidth: .infinity, minHeight: 46)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(primary ? Palette.green : Color.white)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(primary ? Color.clear : Palette.line, lineWidth: 1)
                )
        }
        .buttonStyle(PlainButtonStyle())
        .opacity(enabled ? 1 : 0.45)
        .disabled(!enabled)
    }
}

/// 单行输入框：白底、12 圆角、1 像素描边，关掉自动纠正与大写。
struct NyarlField: View {
    let hint: String
    @Binding var text: String
    /// `UIKeyboardType` 是 UIKit 的类型，所以本文件 `import UIKit`。
    var keyboard: UIKeyboardType = .default

    var body: some View {
        TextField(hint, text: $text)
            .font(.system(size: 16))
            .foregroundColor(Palette.ink)
            .keyboardType(keyboard)
            // 这两个是 iOS 15 起的写法；`.autocapitalization` / `.disableAutocorrection`
            // 在 iOS 16 SDK 里已标废弃，用新名字可以少两条编译警告。
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled(true)
            .padding(.horizontal, 14)
            .frame(minHeight: 46)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color.white)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(Palette.line, lineWidth: 1)
            )
    }
}

/// 一张白底带描边的卡片容器。
struct NyarlCard<Content: View>: View {
    var fill: Color
    let content: Content

    /// 显式 `@ViewBuilder` 初始化器：不靠「存储属性上的 result builder 会不会传到逐成员
    /// 初始化器」这种因版本而异的行为。
    init(fill: Color = .white, @ViewBuilder content: () -> Content) {
        self.fill = fill
        self.content = content()
    }

    var body: some View {
        content
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous).fill(fill)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(Palette.line, lineWidth: 1)
            )
    }
}

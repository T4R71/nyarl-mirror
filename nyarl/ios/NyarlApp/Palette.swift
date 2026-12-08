import SwiftUI

/// 与 Android 版同一套颜色（`RoomActivity.java` 的 INK / GREEN / MUTED / PAPER / WHITE / LINE），
/// 两端的房间页看起来一致。
enum Palette {
    /// 正文与标题。
    static let ink = rgb(0x172e29)
    /// 主按钮、自己的气泡。
    static let green = rgb(0x155e50)
    /// 次要文字：时间、成员数、系统提示。
    static let muted = rgb(0x526b64)
    /// 页面底色。
    static let paper = rgb(0xf6f8f5)
    /// 卡片与描边。
    static let line = rgb(0xd9e3dd)
    /// 系统提示条与待批区的底色，比 paper 再深一档。
    static let soft = rgb(0xedf2ee)

    private static func rgb(_ value: UInt32) -> Color {
        Color(red: Double((value >> 16) & 0xff) / 255.0,
              green: Double((value >> 8) & 0xff) / 255.0,
              blue: Double(value & 0xff) / 255.0)
    }
}

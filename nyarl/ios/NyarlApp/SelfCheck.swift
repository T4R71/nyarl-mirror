import Foundation

/// 启动自检：把「设备密钥拿到了、也注入了 Rust」这件事写成一个文件，供 CI 断言。
///
/// 为什么需要它：模拟器上应用能启动、能画出首页，但钥匙串被拒（entitlement 缺失时
/// `SecItem*` 返回 `errSecMissingEntitlement`）时界面只多一行提示，进程照样活着。
/// 只看「进程还在」会把这种情况判成通过，所以把结论落到文件里，CI 直接读。
///
/// 文件在 app 容器的 `Documents/selftest.txt`，内容是一行状态：
/// - `configured`：钥匙串读出/生成了 32 字节密钥，且 `nyarl_configure` 接受
/// - `configure-failed`：密钥拿到了，但数据根或密钥注入没成功（见界面提示）
/// - `keychain-…` / `keychain-error`：钥匙串读写失败，**不含密钥字节**
///
/// 这个文件只写诊断结论，不写密钥、不写房间内容；每次 `prepare()` 覆盖。
enum SelfCheck {
    /// 自检文件路径；容器取不到时返回 nil（不影响界面）。
    private static var fileURL: URL? {
        guard let base = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        else { return nil }
        return base.appendingPathComponent("selftest.txt", isDirectory: false)
    }

    /// 记录一行状态。写失败就算了：自检不该影响主流程。
    static func record(_ line: String) {
        guard let url = fileURL else { return }
        // 状态行只由本文件的常量与 OSStatus 数字拼成，不含用户数据。
        try? line.appending("\n").write(to: url, atomically: true, encoding: .utf8)
    }
}

import SwiftUI
import UIKit

// 没有 storyboard / scene manifest：窗口在这里手工搭（Info.plist 里也就没有
// UIApplicationSceneManifest，系统走 AppDelegate 的旧路径）。
// 界面本体在 `RootView` 里，用 UIHostingController 包成根视图；窗口的搭法没变。
// 本文件没有在 Xcode 里编译过（见 ios/README.md 的「Swift 语法自检怎么做的」）。
@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    /// 整屏状态的所有者。`AppDelegate` 随进程活着，这里不放弱引用。
    private let model = RoomModel()

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        let window = UIWindow(frame: UIScreen.main.bounds)
        let host = UIHostingController(rootView: RootView(model: model))
        // 用 SwiftUI 自己画底色；hosting controller 自带的白底会在安全区外露出来。
        host.view.backgroundColor = UIColor.clear
        window.rootViewController = host
        window.makeKeyAndVisible()
        self.window = window
        return true
    }
}

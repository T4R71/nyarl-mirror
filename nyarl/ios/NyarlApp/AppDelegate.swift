import UIKit

// 没有 storyboard / scene manifest：窗口在这里手工搭（Info.plist 里也就没有
// UIApplicationSceneManifest，系统走 AppDelegate 的旧路径）。
// 本文件没有在 Xcode 里编译过（见 ios/README.md 的「无法验证」）。
@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        let window = UIWindow(frame: UIScreen.main.bounds)
        window.rootViewController = UINavigationController(rootViewController: ViewController())
        window.makeKeyAndVisible()
        self.window = window
        return true
    }
}

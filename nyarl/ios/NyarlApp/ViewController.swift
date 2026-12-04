import UIKit

/// 最小界面：中继地址 + TLS 指纹 + 创建按钮 + 事件日志。
/// 房间列表、成员、附件选择等页面不在骨架里；NyarlBridge 已经把这些调用包好了。
/// 本文件没有在 Xcode 里编译过（见 ios/README.md 的「无法验证」）。
final class ViewController: UIViewController, UITextFieldDelegate {
    private let addressField = UITextField()
    private let pinField = UITextField()
    private let createButton = UIButton(type: .system)
    private let logView = UITextView()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        title = "Nyarl"

        configureField(addressField, placeholder: "中继地址（host:port）", keyboard: .URL)
        configureField(pinField, placeholder: "TLS 指纹（中继首次启动时打印）", keyboard: .default)

        createButton.setTitle("创建房间", for: .normal)
        createButton.addTarget(self, action: #selector(createRoom), for: .touchUpInside)

        logView.isEditable = false
        logView.font = .monospacedSystemFont(ofSize: 12, weight: .regular)

        view.addSubview(addressField)
        view.addSubview(pinField)
        view.addSubview(createButton)
        view.addSubview(logView)

        let bridge = NyarlBridge.shared
        bridge.onEvent = { [weak self] event in
            self?.append("事件 \(event.tag): \(event.fields)")
        }
        bridge.onEnd = { [weak self] message in
            self?.append(message.isEmpty ? "会话结束" : "会话结束：\(message)")
        }
        startWithDeviceKey(bridge)
    }

    /// 启动流程的最后一步：从 Keychain 取 32 字节设备密钥，连同数据根一起交给 Rust。
    ///
    /// 读不到就只说一句提示，不崩：房间列表还能看，建房/入群会由 Rust 侧报
    /// 「房间存储尚未解锁」（`src/network/board/durable/local.rs`）。
    private func startWithDeviceKey(_ bridge: NyarlBridge) {
        do {
            let key = try KeychainStore.loadOrCreateKey()
            if !bridge.configure(deviceKey: key) {
                append("数据根或设备密钥没设上，见 ios/README.md §4.2 / §4.3")
            }
        } catch let failure as KeychainStore.Failure {
            append("读不到设备密钥：\(failure.message)")
        } catch {
            append("读不到设备密钥：\(error)")
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        let width = view.bounds.width - 32
        let top = view.safeAreaInsets.top + 12
        addressField.frame = CGRect(x: 16, y: top, width: width, height: 36)
        pinField.frame = CGRect(x: 16, y: addressField.frame.maxY + 8, width: width, height: 36)
        createButton.frame = CGRect(x: 16, y: pinField.frame.maxY + 12, width: width, height: 40)
        let logTop = createButton.frame.maxY + 12
        let bottom = view.safeAreaInsets.bottom + 16
        logView.frame = CGRect(x: 16, y: logTop, width: width,
                               height: max(0, view.bounds.height - logTop - bottom))
    }

    @objc private func createRoom() {
        guard let address = addressField.text, !address.isEmpty,
              let pin = pinField.text, !pin.isEmpty
        else {
            append("先填中继地址和 TLS 指纹")
            return
        }
        NyarlBridge.shared.create(address: address, pin: pin)
        _ = addressField.resignFirstResponder()
        _ = pinField.resignFirstResponder()
        append("正在创建房间…")
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        _ = textField.resignFirstResponder()
        return true
    }

    private func configureField(_ field: UITextField, placeholder: String,
                                keyboard: UIKeyboardType) {
        field.placeholder = placeholder
        field.borderStyle = .roundedRect
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.keyboardType = keyboard
        field.delegate = self
    }

    private func append(_ line: String) {
        logView.text += line + "\n"
        let end = logView.text.count
        logView.scrollRangeToVisible(NSRange(location: end, length: 0))
    }
}

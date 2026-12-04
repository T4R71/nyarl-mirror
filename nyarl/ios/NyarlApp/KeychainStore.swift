import Foundation
import Security

/// 房间存储密钥（32 字节）的 Keychain 存放点：`kSecClassGenericPassword`、service 固定
/// `org.nyarl.room.device-key`、`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
/// （不进 iCloud 钥匙串、不随备份迁到新设备）。
///
/// 密钥只在内存里交给 Rust：`NyarlBridge.configure(deviceKey:)` 之后由 `src/ios.rs` 的进程内槽
/// 保存，iOS 上不再创建也不读取 `keys/device.key`（见 `ios/README.md` §4.2）。
///
/// **本文件没有在 Xcode 里编译过**（构建机是 Windows，没有 swiftc）：API 签名是照 Security
/// 框架的 C 声明逐行核对的，见 `ios/README.md` 的「Swift 语法自检怎么做的」。
final class KeychainStore {
    /// 本文件唯一认识的服务名，与 README §4.2 一致。
    static let service = "org.nyarl.room.device-key"
    /// 同一 service 下只存一把钥。
    static let account = "device"
    /// 房间存储密钥的字节数（`sealed_box` 的钥长）。
    static let keyBytes = 32

    /// Keychain 读写的失败原因。文案直接进界面，**不含密钥字节**。
    enum Failure: Error {
        /// Security 框架回了非 0 的状态码。
        case status(OSStatus)
        /// 已有的记录长度不对：不覆盖、不截断，宁可报错也不换钥（换钥会让已有房间全部打不开）。
        case wrongLength(Int)

        /// 给用户看的一句话。
        var message: String {
            switch self {
            case let .status(code):
                return "Keychain 读写失败（OSStatus \(code)）"
            case let .wrongLength(count):
                return "Keychain 里的设备密钥长度不对（\(count) 字节，应为 \(KeychainStore.keyBytes)）"
            }
        }
    }

    /// 读出 32 字节设备密钥；没有就生成一把写进 Keychain。
    ///
    /// 正常路径返回 32 字节；读不到、写不进、或者已有记录长度不对就 `throw`，由调用方
    /// 提示重试——这里不 `fatalError`，也不静默换钥。
    static func loadOrCreateKey() throws -> Data {
        if let existing = try read() {
            return try validate(existing)
        }
        let generated = try randomKey()
        do {
            try write(generated)
        } catch Failure.status(let code) where code == errSecDuplicateItem {
            // 别处刚好先写入了一份（例如两个进程同时启动）：以 Keychain 里那份为准，不覆盖。
            guard let existing = try read() else {
                throw Failure.status(code)
            }
            return try validate(existing)
        }
        return generated
    }

    // MARK: - 内部

    /// 一条记录的定位键：class + service + account。
    private static func query() -> [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    /// 读一条：`errSecItemNotFound` 当成「没有」，其余非 0 都是失败。
    private static func read() throws -> Data? {
        var query = KeychainStore.query()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else {
                throw Failure.status(errSecDecode)
            }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw Failure.status(status)
        }
    }

    /// 写一条：显式带上 `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`。
    private static func write(_ key: Data) throws {
        var attributes = KeychainStore.query()
        attributes[kSecValueData as String] = key
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw Failure.status(status)
        }
    }

    /// 32 字节 CSPRNG 密钥（`SecRandomCopyBytes`）。
    private static func randomKey() throws -> Data {
        var bytes = Data(count: keyBytes)
        let status: OSStatus = bytes.withUnsafeMutableBytes { raw -> OSStatus in
            guard let base = raw.baseAddress else {
                return errSecParam
            }
            return SecRandomCopyBytes(kSecRandomDefault, keyBytes, base)
        }
        guard status == errSecSuccess else {
            throw Failure.status(status)
        }
        return bytes
    }

    /// 长度必须是 32：读出来的旧记录不对就报错，不截断也不补。
    private static func validate(_ key: Data) throws -> Data {
        guard key.count == keyBytes else {
            throw Failure.wrongLength(key.count)
        }
        return key
    }
}

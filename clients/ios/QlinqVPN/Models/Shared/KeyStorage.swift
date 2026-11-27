import CryptoKit
import Foundation
import Security

enum KeyStorage {
    private static let accountPrefix = "qlinq-vpn-key-"

    private static func query(for profileID: UUID) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "\(accountPrefix)\(profileID.uuidString)",
            kSecAttrAccessGroup as String: ServerConfig.appGroupID,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    static func save(key: [UInt8], for profileID: UUID) -> Bool {
        guard key.count == 32 else { return false }
        let data = Data(key)
        let base = query(for: profileID)
        let attributes: [String: Any] = [kSecValueData as String: data]
        let status = SecItemUpdate(base as CFDictionary, attributes as CFDictionary)
        if status == errSecSuccess { return true }
        guard status == errSecItemNotFound else { return false }
        var addQuery = base
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
    }

    static func hasKey(for profileID: UUID) -> Bool {
        var q = query(for: profileID)
        q[kSecReturnData as String] = false
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(q as CFDictionary, nil) == errSecSuccess
    }

    static func load(for profileID: UUID) -> [UInt8]? {
        var q = query(for: profileID)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data
        else { return nil }
        return Array(data)
    }

    static func fingerprint(of key: [UInt8]) -> String {
        let prk = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: Data(key)),
            salt: Data("qlinq-vpn-hkdf-v1-salt".utf8),
            info: Data("qlinq-vpn-v1-public-fingerprint".utf8),
            outputByteCount: 8
        )
        return prk.withUnsafeBytes { raw in
            raw.map { String(format: "%02x", $0) }.joined()
        }
    }

    static func fingerprint(for profileID: UUID) -> String? {
        guard let key = load(for: profileID) else { return nil }
        return fingerprint(of: key)
    }

    static func delete(for profileID: UUID) {
        SecItemDelete(query(for: profileID) as CFDictionary)
    }
}

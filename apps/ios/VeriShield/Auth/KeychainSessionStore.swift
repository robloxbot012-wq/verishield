import Foundation
import Security
import VeriShieldKit

/// Hardware-backed Apple Keychain store for offline authenticated session caching.
///
/// Uses `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` so sessions remain readable
/// in Airplane Mode immediately after device unlock while never leaving the device unencrypted.
public final class KeychainSessionStore: SessionStoreProtocol, @unchecked Sendable {
    private let service: String
    private let account: String
    private let lock = NSLock()

    public init(
        service: String = "com.verishield.ios.auth",
        account: String = "active_social_session"
    ) {
        self.service = service
        self.account = account
    }

    public func save(session: AuthSession) throws {
        lock.lock()
        defer { lock.unlock() }

        let encoded = try JSONEncoder().encode(session)
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]

        // Update existing item if present; otherwise add a new device-only Keychain entry.
        let updateAttributes: [String: Any] = [
            kSecValueData as String: encoded,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]

        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw AuthError.keychainFailure(updateStatus)
        }

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = encoded
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw AuthError.keychainFailure(addStatus)
        }
    }

    public func loadSession() throws -> AuthSession? {
        lock.lock()
        defer { lock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw AuthError.keychainFailure(status)
        }

        var decoded = try JSONDecoder().decode(AuthSession.self, from: data)
        decoded.isOfflineCached = true
        return decoded
    }

    public func clearSession() throws {
        lock.lock()
        defer { lock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AuthError.keychainFailure(status)
        }
    }
}

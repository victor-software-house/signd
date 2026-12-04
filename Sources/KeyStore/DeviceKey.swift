import CryptoKit
import Foundation
import Security

/// This device's Secure Enclave `P-256` and `ML-KEM-1024` keys, to which every device seals the keys it shares.
public struct DeviceKey: Sendable, Equatable {
    /// The Secure Enclave `P-256` handle, which opens only on this device.
    public let p256Handle: Data
    /// The X9.63 form of the `P-256` public key (65 bytes).
    public let p256PublicKey: Data
    /// The Secure Enclave `ML-KEM-1024` handle, which opens only on this device.
    public let mlkem1024Handle: Data
    /// The raw form of the `ML-KEM-1024` public key (1,568 bytes).
    public let mlkem1024PublicKey: Data

    public init(p256Handle: Data, p256PublicKey: Data, mlkem1024Handle: Data, mlkem1024PublicKey: Data) {
        self.p256Handle = p256Handle
        self.p256PublicKey = p256PublicKey
        self.mlkem1024Handle = mlkem1024Handle
        self.mlkem1024PublicKey = mlkem1024PublicKey
    }

    /// This device's record name: `device-` and the first 16 bytes of the SHA-256 of both public keys, in hex.
    public var recordName: String { Self.recordName(p256PublicKey: p256PublicKey, mlkem1024PublicKey: mlkem1024PublicKey) }

    public static func recordName(p256PublicKey: Data, mlkem1024PublicKey: Data) -> String {
        var digestInput = Data()
        digestInput.reserveCapacity(p256PublicKey.count + mlkem1024PublicKey.count)
        digestInput.append(p256PublicKey)
        digestInput.append(mlkem1024PublicKey)
        return "device-" + SHA256.hash(data: digestInput).prefix(16).map { String(format: "%02x", $0) }.joined()
    }
}

/// Keeps the device's Secure Enclave `P-256` and `ML-KEM-1024` handles as one data-protection keychain item in signd's access group.
///
/// It is readable after the first unlock, without a prompt, and never leaves this device.
public struct DeviceKeyStore: Sendable {
    static let service = "com.victor-software-house.signd.device"
    static let account = "device"

    private struct StoredHandles: Codable {
        var p256Handle: Data
        var mlkem1024Handle: Data
    }

    public init() {}

    private func base() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    /// The device key, made and stored the first time it is asked for.
    public func readOrCreate() throws(StoreError) -> DeviceKey {
        if let key = try read() { return key }
        guard SecureEnclave.isAvailable else { throw .secureEnclave("not available on this Mac") }
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, nil) else {
            throw .secureEnclave("access control refused")
        }
        let p256: SecureEnclave.P256.KeyAgreement.PrivateKey
        let mlkem1024: SecureEnclave.MLKEM1024.PrivateKey
        do {
            p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
            mlkem1024 = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
        } catch {
            throw .secureEnclave("\(error)")
        }
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let handles = StoredHandles(p256Handle: p256.dataRepresentation, mlkem1024Handle: mlkem1024.dataRepresentation)
        guard let data = try? encoder.encode(handles) else { throw .corrupt("the device key") }
        var item = base()
        item[kSecAttrLabel as String] = "signd: device key"
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        item[kSecValueData as String] = data
        let status = SecItemAdd(item as CFDictionary, nil)
        // Another signd process stored one first; that one is the device key.
        if status == errSecDuplicateItem, let stored = try read() { return stored }
        try check(status)
        return DeviceKey(
            p256Handle: p256.dataRepresentation, p256PublicKey: p256.publicKey.x963Representation,
            mlkem1024Handle: mlkem1024.dataRepresentation, mlkem1024PublicKey: mlkem1024.publicKey.rawRepresentation
        )
    }

    /// The stored device key, or nil when none is stored.
    public func read() throws(StoreError) -> DeviceKey? {
        var query = base()
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        try check(status)
        guard let data = result as? Data,
              let handles = try? PropertyListDecoder().decode(StoredHandles.self, from: data),
              let p256 = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handles.p256Handle),
              let mlkem1024 = try? SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: handles.mlkem1024Handle)
        else {
            throw .corrupt("the device key")
        }
        return DeviceKey(
            p256Handle: handles.p256Handle, p256PublicKey: p256.publicKey.x963Representation,
            mlkem1024Handle: handles.mlkem1024Handle, mlkem1024PublicKey: mlkem1024.publicKey.rawRepresentation
        )
    }

    private func check(_ status: OSStatus) throws(StoreError) {
        switch status {
        case errSecSuccess: return
        case errSecInteractionNotAllowed: throw .locked
        default: throw .keychain(status)
        }
    }
}

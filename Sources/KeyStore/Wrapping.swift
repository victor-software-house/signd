import CryptoKit
import Foundation
import SSHEncoding

/// A private key sealed with Hybrid Public Key Encryption (HPKE) over `P-256` and `ML-KEM-1024`.
public struct WrappedKey: Codable, Sendable, Equatable {
    /// The sender's ephemeral `P-256` public key.
    public var p256EncapsulatedKey: Data
    /// The `ML-KEM-1024` encapsulated ciphertext.
    public var mlkemEncapsulatedKey: Data
    public var ciphertext: Data

    public init(p256EncapsulatedKey p256: Data, mlkemEncapsulatedKey mlkem: Data, ciphertext: Data) {
        self.p256EncapsulatedKey = p256
        self.mlkemEncapsulatedKey = mlkem
        self.ciphertext = ciphertext
    }
}

/// A secret, such as the backup token, sealed with hybrid `P-256` and `ML-KEM-1024` HPKE.
public struct SealedSecret: Codable, Sendable, Equatable {
    /// The sender's ephemeral `P-256` public key.
    public var p256EncapsulatedKey: Data
    /// The `ML-KEM-1024` encapsulated ciphertext.
    public var mlkemEncapsulatedKey: Data
    public var ciphertext: Data

    public init(p256EncapsulatedKey p256: Data, mlkemEncapsulatedKey mlkem: Data, ciphertext: Data) {
        self.p256EncapsulatedKey = p256
        self.mlkemEncapsulatedKey = mlkem
        self.ciphertext = ciphertext
    }
}

/// A recipient's `P-256` and `ML-KEM-1024` public keys for hybrid HPKE wrapping.
public struct HybridRecipient: Sendable {
    public let p256: P256.KeyAgreement.PublicKey
    public let mlkem1024: MLKEM1024.PublicKey

    public init(p256: P256.KeyAgreement.PublicKey, mlkem1024: MLKEM1024.PublicKey) {
        self.p256 = p256
        self.mlkem1024 = mlkem1024
    }

    public init(p256X963: Data, mlkem1024Raw: Data) throws {
        p256 = try P256.KeyAgreement.PublicKey(x963Representation: p256X963)
        mlkem1024 = try MLKEM1024.PublicKey(rawRepresentation: mlkem1024Raw)
    }
}

public enum WrappingError: Error, Sendable, Equatable, CustomStringConvertible {
    case malformed(String)

    public var description: String {
        switch self {
        case let .malformed(reason): "wrapped key: \(reason)"
        }
    }
}

/// Seals and opens private keys and secrets with hybrid `P-256` and `ML-KEM-1024` HPKE (`RFC 9180` pre-shared key mode, `HKDF-SHA384`, `AES-GCM-256`).
public enum Wrapping {
    static let ciphersuite = HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA384, aead: .AES_GCM_256)
    static let pskDomain = Data("signd-hybrid-p256-mlkem1024".utf8)
    static let info = Data("signd wrapped key p256-mlkem1024".utf8)
    static let secretInfo = Data("signd backup token p256-mlkem1024".utf8)

    /// The key's type name and public blob, which bind the ciphertext to its public key.
    private static func authenticatedData(type: String, publicBlob: Data) -> Data {
        var data = Data()
        data.appendString(type)
        data.appendString(publicBlob)
        return data
    }

    /// Binds both recipient public keys and the `ML-KEM-1024` ciphertext into the HPKE key schedule context.
    private static func pskID(p256: P256.KeyAgreement.PublicKey, mlkem1024: MLKEM1024.PublicKey, mlkemEncapsulatedKey: Data) -> Data {
        var transcript = pskDomain
        transcript.append(p256.x963Representation)
        transcript.append(mlkem1024.rawRepresentation)
        transcript.append(mlkemEncapsulatedKey)
        return Data(SHA384.hash(data: transcript))
    }

    public static func seal(_ key: PrivateKey, comment: String, to recipient: HybridRecipient) throws -> WrappedKey {
        var plaintext = Data()
        key.write(to: &plaintext)
        plaintext.appendString(comment)
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }
        let encapsulation = try recipient.mlkem1024.encapsulate()
        let id = pskID(p256: recipient.p256, mlkem1024: recipient.mlkem1024, mlkemEncapsulatedKey: encapsulation.encapsulated)
        var sender = try HPKE.Sender(
            recipientKey: recipient.p256, ciphersuite: ciphersuite, info: info,
            presharedKey: encapsulation.sharedSecret, presharedKeyIdentifier: id
        )
        let aad = authenticatedData(type: key.publicKey.keyType, publicBlob: key.publicKey.blob)
        let ciphertext = try sender.seal(plaintext, authenticating: aad)
        return WrappedKey(p256EncapsulatedKey: sender.encapsulatedKey, mlkemEncapsulatedKey: encapsulation.encapsulated, ciphertext: ciphertext)
    }

    /// Opens a wrapped key and checks that it belongs to `publicBlob`.
    public static func open<P256Key: HPKEDiffieHellmanPrivateKey, MLKEMKey: KEMPrivateKey>(
        _ wrapped: WrappedKey, publicBlob: Data, p256: P256Key, mlkem1024: MLKEMKey
    ) throws -> (PrivateKey, String)
        where P256Key.PublicKey == P256.KeyAgreement.PublicKey, MLKEMKey.PublicKey == MLKEM1024.PublicKey
    {
        guard let publicKey = PublicKey(blob: publicBlob) else { throw WrappingError.malformed("the public key is unreadable") }
        let sharedSecret = try mlkem1024.decapsulate(wrapped.mlkemEncapsulatedKey)
        let id = pskID(p256: p256.publicKey, mlkem1024: mlkem1024.publicKey, mlkemEncapsulatedKey: wrapped.mlkemEncapsulatedKey)
        var recipient = try HPKE.Recipient(
            privateKey: p256, ciphersuite: ciphersuite, info: info, encapsulatedKey: wrapped.p256EncapsulatedKey,
            presharedKey: sharedSecret, presharedKeyIdentifier: id
        )
        var plaintext = try recipient.open(wrapped.ciphertext, authenticating: authenticatedData(type: publicKey.keyType, publicBlob: publicBlob))
        defer { plaintext.resetBytes(in: 0..<plaintext.count) }
        var reader = Reader(plaintext)
        guard let key = PrivateKey.read(from: &reader), let comment = reader.readText(), reader.isAtEnd else {
            throw WrappingError.malformed("the private key is unreadable")
        }
        guard key.publicKey.blob == publicBlob else { throw WrappingError.malformed("the private key belongs to another public key") }
        return (key, comment)
    }
}

extension Wrapping {
    /// Seals bytes to a hybrid recipient, under an info string of its own, so a sealed key never opens as a secret.
    public static func seal(secret: Data, to recipient: HybridRecipient) throws -> SealedSecret {
        let encapsulation = try recipient.mlkem1024.encapsulate()
        let id = pskID(p256: recipient.p256, mlkem1024: recipient.mlkem1024, mlkemEncapsulatedKey: encapsulation.encapsulated)
        var sender = try HPKE.Sender(
            recipientKey: recipient.p256, ciphersuite: ciphersuite, info: secretInfo,
            presharedKey: encapsulation.sharedSecret, presharedKeyIdentifier: id
        )
        let ciphertext = try sender.seal(secret, authenticating: Data())
        return SealedSecret(p256EncapsulatedKey: sender.encapsulatedKey, mlkemEncapsulatedKey: encapsulation.encapsulated, ciphertext: ciphertext)
    }

    /// Opens a sealed secret with the device's `P-256` and `ML-KEM-1024` keys.
    public static func open<P256Key: HPKEDiffieHellmanPrivateKey, MLKEMKey: KEMPrivateKey>(
        _ sealed: SealedSecret, p256: P256Key, mlkem1024: MLKEMKey
    ) throws -> Data
        where P256Key.PublicKey == P256.KeyAgreement.PublicKey, MLKEMKey.PublicKey == MLKEM1024.PublicKey
    {
        let sharedSecret = try mlkem1024.decapsulate(sealed.mlkemEncapsulatedKey)
        let id = pskID(p256: p256.publicKey, mlkem1024: mlkem1024.publicKey, mlkemEncapsulatedKey: sealed.mlkemEncapsulatedKey)
        var recipient = try HPKE.Recipient(
            privateKey: p256, ciphersuite: ciphersuite, info: secretInfo, encapsulatedKey: sealed.p256EncapsulatedKey,
            presharedKey: sharedSecret, presharedKeyIdentifier: id
        )
        return try recipient.open(sealed.ciphertext, authenticating: Data())
    }

    /// Opens a sealed secret with the device's Secure Enclave `P-256` and `ML-KEM-1024` keys.
    public static func openSecret(_ sealed: SealedSecret, device: DeviceKey) throws -> Data {
        let p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: device.p256Handle)
        let mlkem1024 = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: device.mlkem1024Handle)
        return try open(sealed, p256: p256, mlkem1024: mlkem1024)
    }

    /// Opens a stored wrapped key with its Secure Enclave `P-256` and `ML-KEM-1024` handles, and returns the private key and its comment.
    public static func openStored(_ key: StoredKey) throws(SignError) -> (PrivateKey, String) {
        guard case let .wrapped(p256Handle, mlkem1024Handle, wrapped) = key.material else {
            throw .invalidKey("\(key.name) is not a wrapped key")
        }
        do {
            let p256 = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: p256Handle)
            let mlkem1024 = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: mlkem1024Handle)
            return try open(wrapped, publicBlob: key.publicBlob, p256: p256, mlkem1024: mlkem1024)
        } catch {
            throw .invalidKey("\(error)")
        }
    }
}

extension SoftwareSigner {
    /// Opens a wrapped key with its Secure Enclave `P-256` and `ML-KEM-1024` handles.
    public init(opening key: StoredKey) throws(SignError) {
        try self.init(Wrapping.openStored(key).0)
    }
}

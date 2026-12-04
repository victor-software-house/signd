import CryptoKit
import Foundation
import KeyStore
import SSHEncoding
import Testing

@Suite struct WrappingRoundTrip {
    @Test func opensWhatItSealed() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let mlkem = try MLKEM1024.PrivateKey()
        let recipient = HybridRecipient(p256: p256.publicKey, mlkem1024: mlkem.publicKey)
        let key = try KeyImport.generate(.ed25519)
        let wrapped = try Wrapping.seal(key, comment: "wrapped", to: recipient)
        let (opened, comment) = try Wrapping.open(wrapped, publicBlob: key.publicKey.blob, p256: p256, mlkem1024: mlkem)
        #expect(opened == key)
        #expect(comment == "wrapped")
    }

    @Test func refusesACiphertextFromAnotherWrappedKey() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let mlkem = try MLKEM1024.PrivateKey()
        let recipient = HybridRecipient(p256: p256.publicKey, mlkem1024: mlkem.publicKey)
        let first = try KeyImport.generate(.ed25519)
        let second = try KeyImport.generate(.ed25519)
        var wrapped = try Wrapping.seal(first, comment: "", to: recipient)
        let other = try Wrapping.seal(second, comment: "", to: recipient)
        wrapped.ciphertext = other.ciphertext
        #expect(throws: (any Error).self) { try Wrapping.open(wrapped, publicBlob: first.publicKey.blob, p256: p256, mlkem1024: mlkem) }
    }

    @Test func refusesTamperedEncapsulatedKeys() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let mlkem = try MLKEM1024.PrivateKey()
        let recipient = HybridRecipient(p256: p256.publicKey, mlkem1024: mlkem.publicKey)
        let key = try KeyImport.generate(.ed25519)
        let wrapped = try Wrapping.seal(key, comment: "", to: recipient)

        var badMLKEM = wrapped
        badMLKEM.mlkemEncapsulatedKey[0] ^= 0xFF
        #expect(throws: (any Error).self) { try Wrapping.open(badMLKEM, publicBlob: key.publicKey.blob, p256: p256, mlkem1024: mlkem) }

        var badP256 = wrapped
        badP256.p256EncapsulatedKey[1] ^= 0xFF
        #expect(throws: (any Error).self) { try Wrapping.open(badP256, publicBlob: key.publicKey.blob, p256: p256, mlkem1024: mlkem) }
    }

    @Test func refusesAnotherPublicBlob() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let mlkem = try MLKEM1024.PrivateKey()
        let recipient = HybridRecipient(p256: p256.publicKey, mlkem1024: mlkem.publicKey)
        let first = try KeyImport.generate(.ed25519)
        let second = try KeyImport.generate(.ed25519)
        let wrapped = try Wrapping.seal(first, comment: "", to: recipient)
        #expect(throws: (any Error).self) { try Wrapping.open(wrapped, publicBlob: second.publicKey.blob, p256: p256, mlkem1024: mlkem) }
    }

    @Test func opensASealedSecretOnlyWithBothMatchingDeviceKeys() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let mlkem = try MLKEM1024.PrivateKey()
        let recipient = HybridRecipient(p256: p256.publicKey, mlkem1024: mlkem.publicKey)
        let secret = Data("a secret".utf8)
        let sealed = try Wrapping.seal(secret: secret, to: recipient)
        #expect(try Wrapping.open(sealed, p256: p256, mlkem1024: mlkem) == secret)
        #expect(throws: (any Error).self) { try Wrapping.open(sealed, p256: P256.KeyAgreement.PrivateKey(), mlkem1024: mlkem) }
        #expect(throws: (any Error).self) { try Wrapping.open(sealed, p256: p256, mlkem1024: try MLKEM1024.PrivateKey()) }
    }

    @Test func requiresBothKeysToOpenAWrappedKey() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let mlkem = try MLKEM1024.PrivateKey()
        let recipient = HybridRecipient(p256: p256.publicKey, mlkem1024: mlkem.publicKey)
        let key = try KeyImport.generate(.ed25519)
        let wrapped = try Wrapping.seal(key, comment: "", to: recipient)
        #expect(throws: (any Error).self) { try Wrapping.open(wrapped, publicBlob: key.publicKey.blob, p256: P256.KeyAgreement.PrivateKey(), mlkem1024: mlkem) }
        #expect(throws: (any Error).self) { try Wrapping.open(wrapped, publicBlob: key.publicKey.blob, p256: p256, mlkem1024: try MLKEM1024.PrivateKey()) }
    }

    @Test func keepsWrappedKeysAndSealedSecretsDomainSeparated() throws {
        let p256 = P256.KeyAgreement.PrivateKey()
        let mlkem = try MLKEM1024.PrivateKey()
        let recipient = HybridRecipient(p256: p256.publicKey, mlkem1024: mlkem.publicKey)
        let key = try KeyImport.generate(.ed25519)
        let wrapped = try Wrapping.seal(key, comment: "", to: recipient)
        let asSecret = SealedSecret(
            p256EncapsulatedKey: wrapped.p256EncapsulatedKey, mlkemEncapsulatedKey: wrapped.mlkemEncapsulatedKey, ciphertext: wrapped.ciphertext
        )
        #expect(throws: (any Error).self) { try Wrapping.open(asSecret, p256: p256, mlkem1024: mlkem) }
    }
}

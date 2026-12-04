# Post-quantum key wrapping and legacy signing

## Why

signd shares wrapped Secure Shell (SSH) keys and the backup token through CloudKit.
Each copy sits off the Mac as ciphertext sealed to one Mac's Secure Enclave key.
Today [`Wrapping.swift`][wrapping] seals every copy with P-256 Hybrid Public Key Encryption (HPKE).
A saved copy could later be decrypted if a quantum computer breaks P-256.

macOS 27 CryptoKit ships hardware `SecureEnclave.MLKEM1024` keys beside `SecureEnclave.P256` keys.
Using both inside the Secure Enclave protects CloudKit records and local keychain items.
Neither key leaves the chip, and signd needs no new package.

[`Signer.swift`][signer] also signs Rivest–Shamir–Adleman (RSA) keys with Secure Hash Algorithm 1 (SHA-1) when flags omit SHA-2.
`signd key create` and `signd key import` also accept RSA keys with no warning.

## What Changes

- signd has no external users yet, so this change updates stored keychain and CloudKit formats in place with no backward compatibility.
  The release ships as a patch bump (`signd: patch`).
- Each device stores both a `SecureEnclave.P256` key and a `SecureEnclave.MLKEM1024` key, and publishes both public keys in its `Device` record.
- [`Wrapping.swift`][wrapping] seals wrapped keys and sealed secrets only with hybrid HPKE combining Secure Enclave `P-256` and Secure Enclave `ML-KEM-1024` (`HKDF-SHA384` and `AES-GCM-256`).
- `WrappedKey` and `SealedSecret` carry typed `p256EncapsulatedKey`, `mlkemEncapsulatedKey`, and `ciphertext` fields.
- [`StoredKey.swift`][stored-key] replaces parallel optional fields with a closed `KeyMaterial` enum coupling each key kind to its Secure Enclave handles.
- [`KeychainStore.swift`][keychain-store] wraps each local key with fresh `P-256` and `ML-KEM-1024` Secure Enclave handles.
- [`Messages.swift`][messages] drops `.sha1` from `RSAAlgorithm`, [`Signer.swift`][signer] fails flagless RSA requests, and [`Server.swift`][server] logs the refusal and answers `SSH_AGENT_FAILURE`.
  `rsa-sha2-256` and `rsa-sha2-512` keep working.
- Creating or importing an RSA key prints a warning to stderr and leaves stdout unchanged.

OpenSSH post-quantum signing (`ssh-mldsa44-ed25519`) and post-quantum Transport Layer Security (TLS) client certificates wait for OpenSSH 10.6 and upstream support.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `icloud-sync`: device records publish `P-256` and `ML-KEM-1024` public keys, and `Key` and `Backup` records seal copies only with hybrid HPKE.
- `key-import`: wrapped keys bind to both Secure Enclave keys, and RSA create and import warn on stderr.
- `agent-protocol`: RSA signing requires SHA-256 or SHA-512 flags and refuses SHA-1.

## Impact

- Changed modules: `AgentProtocol`, `KeyStore`, `Sync`, `SigndCLI`, and `SigndTests`.
- [`cloudkit/schema.ckdb`][schema] needs no change, because each record stores JSON in one encrypted bytes field.
- Cutover runs once by hand after updating all Macs.
  Reset old keychain items and CloudKit records, rotate the backup token, restore wrapped keys, and recreate Secure Enclave keys.
- `mise run e2e:hardware` checks the Secure Enclave path on Apple silicon.

[wrapping]: ../../../Sources/KeyStore/Wrapping.swift
[signer]: ../../../Sources/KeyStore/Signer.swift
[server]: ../../../Sources/AgentServer/Server.swift
[stored-key]: ../../../Sources/KeyStore/StoredKey.swift
[keychain-store]: ../../../Sources/KeyStore/KeychainStore.swift
[messages]: ../../../Sources/AgentProtocol/Messages.swift
[schema]: ../../../cloudkit/schema.ckdb

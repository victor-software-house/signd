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

- Each Mac makes a `SecureEnclave.MLKEM1024` key beside its `SecureEnclave.P256` key and keeps its device id.
- `Device` records add an optional `mlkem1024PublicKey` field.
- [`Wrapping.swift`][wrapping] seals keys and secrets with hybrid HPKE using both Secure Enclave keys (`HKDF-SHA384` and `AES-GCM-256`).
- Hybrid copies store a tagged byte sequence inside `encapsulatedKey`.
  An older Mac that re-saves a record keeps that field as is.
- [`KeychainStore.swift`][keychain-store] wraps each new local key with fresh `P-256` and `ML-KEM-1024` Secure Enclave keys.
  Older local items still open and upgrade when the agent reloads.
- [`SyncCheck.swift`][sync-check] re-seals old `Key` and `Backup` copies to hybrid form once a Mac publishes its `ML-KEM-1024` key.
- [`Messages.swift`][messages] and [`Signer.swift`][signer] refuse SHA-1 RSA requests with `SSH_AGENT_FAILURE` and log why.
  `rsa-sha2-256` and `rsa-sha2-512` keep working.
- Creating or importing an RSA key prints a warning to stderr and leaves stdout unchanged.

OpenSSH post-quantum signing (`ssh-mldsa44-ed25519`) and post-quantum Transport Layer Security (TLS) client certificates wait for OpenSSH 10.6 and upstream support.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `icloud-sync`: device records publish `ML-KEM-1024` public keys, and `Key` and `Backup` records seal and upgrade copies to hybrid form.
- `key-import`: new wrapped keys bind to both Secure Enclave keys, and RSA create and import warn on stderr.
- `key-store`: old local wrapped keys upgrade to hybrid form after first unlock.
- `agent-protocol`: RSA signing requires SHA-256 or SHA-512 flags and refuses SHA-1.

## Impact

- Changed modules: `AgentProtocol`, `KeyStore`, `Sync`, `SigndCLI`, and `SigndTests`.
- [`cloudkit/schema.ckdb`][schema] needs no change, because each record stores JSON in one encrypted bytes field.
- Rolling updates stay safe across Macs; old read and seal code documents when it can go.
- `mise run e2e:hardware` checks the Secure Enclave path on Apple silicon.

[wrapping]: ../../../Sources/KeyStore/Wrapping.swift
[signer]: ../../../Sources/KeyStore/Signer.swift
[keychain-store]: ../../../Sources/KeyStore/KeychainStore.swift
[sync-check]: ../../../Sources/Sync/SyncCheck.swift
[messages]: ../../../Sources/AgentProtocol/Messages.swift
[schema]: ../../../cloudkit/schema.ckdb

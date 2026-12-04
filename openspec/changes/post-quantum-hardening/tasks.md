# Tasks

## 1. Hybrid wrapping and device keys

- [ ] 1.1 Replace classical wrapping in [`Wrapping.swift`][wrapping] with post-quantum Hybrid Public Key Encryption (HPKE) over `P-256` and `ML-KEM-1024` (`HKDF-SHA384`, `AES-GCM-256`).
  Give `WrappedKey` and `SealedSecret` typed `p256EncapsulatedKey`, `mlkemEncapsulatedKey`, and `ciphertext` fields.
  Verify [`WrappingTests.swift`][wrapping-tests] covers round-trip, tampering on either key or ciphertext, wrong recipient keys, and domain separation.
- [ ] 1.2 Update [`DeviceKey.swift`][device-key] and `DeviceKeyStore` to store `P-256` and `ML-KEM-1024` Secure Enclave handles together and derive `recordName` from both public keys.
  Verify unit tests check record name derivation and round-trip serialization.
- [ ] 1.3 Add `pqKeyData: Data?` to [`StoredKey.swift`][stored-key] (keeping `.secureEnclave` items intact) and update [`KeychainStore.swift`][keychain-store] `makeWrappedKey` to wrap with both Secure Enclave keys.
  Verify unit tests cover hybrid local wrapping, intact Secure Enclave decoding, and tampered items.

## 2. CloudKit sync and backup token

- [ ] 2.1 Require `mlkem1024PublicKey` on `DevicePayload` in [`Records.swift`][records] and `DeviceEntry` in [`SyncState.swift`][sync-state].
  Verify unit tests reject a `Device` record missing or carrying an invalid `ML-KEM-1024` public key.
- [ ] 2.2 Update [`SyncCheck.swift`][sync-check] to publish both device public keys and seal `Key` and `Backup` records with hybrid HPKE.
  Verify [`SyncTests.swift`][sync-tests] and [`BackupTests.swift`][backup-tests] cover sharing, new device sealing, backup token delivery, and one-request unchanged checks.

## 3. Legacy signing refusal and warnings

- [ ] 3.1 Drop `.sha1` from `RSAAlgorithm` in [`Messages.swift`][messages] and fail flagless Rivest–Shamir–Adleman (RSA) sign requests in [`Signer.swift`][signer] so [`Server.swift`][server] logs and answers `SSH_AGENT_FAILURE`.
  Verify [`ProtocolTests.swift`][protocol-tests] and [`SignerTests.swift`][signer-tests] check that SHA-256 and SHA-512 pass while flags `0` fails.
- [ ] 3.2 Warn on stderr through `KeyCommand.note(_:)` in [`Signd.swift`][signd-cli] when creating or importing an RSA key.
  Verify command tests check stderr has the warning and stdout stays plain public key or valid JSON.

## 4. Docs, patch release, and cutover

- [ ] 4.1 Update [`README.md`][readme] and add a `.changeset` patch fragment (`signd: patch`).
  Verify CI passes.
- [ ] 4.2 Run `mise run e2e:hardware` on Apple silicon and complete the one-time cutover.
  Reset old CloudKit records, rotate the 1Password backup token, and restore wrapped keys.
  Rotate previously shared SSH keys, or note any kept key as accepted risk.
  Verify hardware checks pass and record the patch release and UTC date here.

[wrapping]: ../../../Sources/KeyStore/Wrapping.swift
[wrapping-tests]: ../../../Tests/SigndTests/WrappingTests.swift
[device-key]: ../../../Sources/KeyStore/DeviceKey.swift
[stored-key]: ../../../Sources/KeyStore/StoredKey.swift
[keychain-store]: ../../../Sources/KeyStore/KeychainStore.swift
[records]: ../../../Sources/Sync/Records.swift
[sync-state]: ../../../Sources/Sync/SyncState.swift
[sync-check]: ../../../Sources/Sync/SyncCheck.swift
[sync-tests]: ../../../Tests/SigndTests/SyncTests.swift
[backup-tests]: ../../../Tests/SigndTests/BackupTests.swift
[messages]: ../../../Sources/AgentProtocol/Messages.swift
[signer]: ../../../Sources/KeyStore/Signer.swift
[server]: ../../../Sources/AgentServer/Server.swift
[protocol-tests]: ../../../Tests/SigndTests/ProtocolTests.swift
[signer-tests]: ../../../Tests/SigndTests/SignerTests.swift
[signd-cli]: ../../../Sources/SigndCLI/Signd.swift
[readme]: ../../../README.md

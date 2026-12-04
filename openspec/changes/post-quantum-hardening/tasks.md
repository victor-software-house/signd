# Tasks

## 1. Hybrid wrapping and device keys

- [ ] 1.1 Add Hybrid Public Key Encryption (HPKE) over `P-256` and `ML-KEM-1024` to [`Wrapping.swift`][wrapping].
  Add `EnvelopeFormat` parsing and `isPostQuantum`.
  Verify [`WrappingTests.swift`][wrapping-tests] covers round-trip, tampering, malformed tags, domain separation, and v1 reads.
- [ ] 1.2 Extend [`DeviceKey.swift`][device-key] and `DeviceKeyStore` to store a sibling `SecureEnclave.MLKEM1024` keychain item (`device-mlkem1024`).
  Keep the `P-256` item and `recordName` unchanged.
  Verify unit tests check that `recordName` stays the same and both public keys serialize cleanly.
- [ ] 1.3 Add `pqKeyData: Data?` to [`StoredKey.swift`][stored-key] and update [`KeychainStore.swift`][keychain-store] `makeWrappedKey` to wrap with both Secure Enclave keys.
  Re-wrap non-shared v1 local keys in place on agent reload.
  Verify unit tests cover v1 reads, metadata-preserving re-wrap, and tampered items.

## 2. CloudKit sync and backup token upgrade

- [ ] 2.1 Add optional `mlkem1024PublicKey: Data?` to `DevicePayload` in [`Records.swift`][records] while keeping `format = 1`.
  Bump [`SyncState`][sync-state] `currentFormat` to `3` with `mlkem1024PublicKey` and `pqSealedFor`.
  Verify unit tests cover format-1 compatibility and full-fetch reset from format 2.
- [ ] 2.2 Update [`SyncCheck.swift`][sync-check] to publish `mlkem1024PublicKey`, seal hybrid v2 for upgraded Macs, and keep v1 for older Macs.
  Re-seal v1 entries in `Key` and `Backup` records once a Mac publishes its `ML-KEM-1024` key.
  Verify [`SyncTests.swift`][sync-tests] and [`BackupTests.swift`][backup-tests] cover rolling upgrades, older-Mac re-save safety, full convergence, and one-request checks.

## 3. Legacy signing refusal and warnings

- [ ] 3.1 Drop `.sha1` from `RSAAlgorithm` in [`Messages.swift`][messages] and refuse flagless Rivest–Shamir–Adleman (RSA) sign requests in [`Signer.swift`][signer].
  Verify [`ProtocolTests.swift`][protocol-tests] and [`SignerTests.swift`][signer-tests] check that SHA-256 and SHA-512 pass while flags `0` fails.
- [ ] 3.2 Warn on stderr through `KeyCommand.note(_:)` in [`Signd.swift`][signd-cli] when creating or importing an RSA key.
  Verify command tests check stderr has the warning and stdout stays plain public key or valid JSON.

## 4. Docs, release, and hardware proof

- [ ] 4.1 Update [`README.md`][readme], note the v1 removal rule beside old wrapping code, and add a `.changeset` patch fragment.
  Verify `mise run check:repo` and CI pass.
- [ ] 4.2 Run `mise run e2e:hardware` on Apple silicon for `SecureEnclave.MLKEM1024` wrapping, local re-wrap, and multi-Mac iCloud upgrade to v2.
  Verify hardware checks pass and record the release and UTC date here.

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
[protocol-tests]: ../../../Tests/SigndTests/ProtocolTests.swift
[signer-tests]: ../../../Tests/SigndTests/SignerTests.swift
[signd-cli]: ../../../Sources/SigndCLI/Signd.swift
[readme]: ../../../README.md

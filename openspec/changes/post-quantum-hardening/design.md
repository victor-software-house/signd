# Design

## Context

Each shared key and backup token leaves a Mac in a CloudKit `Key` or `Backup` record sealed by [`Wrapping.swift`][wrapping].
Today [`Wrapping.swift`][wrapping] seals them with Hybrid Public Key Encryption (HPKE), using `P256_SHA256_AES_GCM_256` and each Mac's `SecureEnclave.P256.KeyAgreement.PrivateKey` ([`DeviceKey.swift`][device-key]).

macOS 27 CryptoKit ships `SecureEnclave.MLKEM768.PrivateKey`, `SecureEnclave.MLKEM1024.PrivateKey`, and `XWingMLKEM768X25519`.
`XWingMLKEM768X25519.PrivateKey` is software-only (`seedRepresentation`), so using it would put wrapping keys outside the chip and break [`AGENTS.md`][agents] invariant 7.
Both `SecureEnclave.P256.KeyAgreement.PrivateKey` and `SecureEnclave.MLKEM1024.PrivateKey` run inside the Secure Enclave and conform to `HPKEDiffieHellmanPrivateKey` and `KEMPrivateKey`.

## Decisions

### 1. Hybrid Secure Enclave HPKE (`P-256` and `ML-KEM-1024`)

signd pairs a Secure Enclave `P-256` key with a Secure Enclave `ML-KEM-1024` key.
It uses [RFC 9180][rfc9180] HPKE pre-shared key (PSK) mode with `HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA384, aead: .AES_GCM_256)`.

Sealing runs in three steps:

1. Encapsulate to the recipient's `MLKEM1024.PublicKey` to get the 1,568-byte ciphertext `ct_mlkem` and 32-byte `sharedSecret`.
2. Hash `SHA384("signd-hybrid-p256-mlkem1024-v1" || pk_p256_x963 || pk_mlkem_raw || ct_mlkem)` as `pskID`.
   Both public keys and `ct_mlkem` bind into the HPKE key schedule, so `pskID` never needs to be sent.
3. Seal with `HPKE.Sender` using `presharedKey: sharedSecret`, `presharedKeyIdentifier: pskID`, and domain-tagged `info`:
   - `"signd wrapped key v2"` for wrapped keys, with `(keyType, publicBlob)` as associated data;
   - `"signd backup token v2"` for sealed secrets, with empty associated data.

Opening runs both halves in the Secure Enclave:

1. Call `SecureEnclave.MLKEM1024.PrivateKey.decapsulate(ct_mlkem)`.
2. Recompute `pskID` from this device's public keys and `ct_mlkem`.
3. Open `HPKE.Recipient` with `SecureEnclave.P256.KeyAgreement.PrivateKey`, `presharedKey`, and `presharedKeyIdentifier`.

In [RFC 9180][rfc9180] section 5.1, `LabeledExtract(shared_secret, "secret", psk)` mixes both secrets with `HMAC-SHA-384`.
Breaking an envelope requires breaking both `P-256` and `ML-KEM-1024`.
`ML-KEM-1024`, `SHA-384`, and `AES-256-GCM` match the [Commercial National Security Algorithm Suite 2.0][cnsa2] set.
Each copy grows by about 1.6 KiB, far below CloudKit's 1 MiB record limit.

Generic parameters take `some HPKEDiffieHellmanPrivateKey` and `some KEMPrivateKey`.
Unit tests on runners without a Secure Enclave run the exact same code with software `P-256` and `ML-KEM-1024` keys.

### 2. Self-describing `encapsulatedKey` for rolling updates

Older releases decode [`KeyPayload`][records] and [`BackupPayload`][records] only when `format == 1`.
Their `WrappedKey` and `SealedSecret` types have only `encapsulatedKey` and `ciphertext`.
If an older Mac re-saves a record, `JSONEncoder` drops any unknown extra field on sibling entries.

To stay safe across mixed versions, `WrappedKey` and `SealedSecret` keep those two fields and tag the version inside `encapsulatedKey`:

| Envelope | Prefix | Length | Layout |
|:--|:--|:--|:--|
| Old `P-256` (v1) | `0x04` | 65 bytes | Uncompressed X9.63 `P-256` ephemeral public key |
| Hybrid `P-256` + `ML-KEM-1024` (v2) | `0x02` | 1,634 bytes | `0x02 \|\| p256_x963 (65 bytes, 0x04...) \|\| mlkem1024_ct (1,568 bytes)` |

Both types parse `encapsulatedKey` into a closed `EnvelopeFormat` enum and reject any other tag or length as `WrappingError.malformed`.
An older Mac keeps another Mac's 1,634-byte `encapsulatedKey` byte for byte on re-save, while opening its own 65-byte v1 copy.

### 3. Device keys and local keychain items

`DeviceKeyStore` leaves the `device` keychain item as is for the `P-256` handle.
It stores the `ML-KEM-1024` handle in a sibling item (`device-mlkem1024`) with the same access control.
`DeviceKey.recordName` stays `device-<sha256(p256PublicKey)[0..16]>`, so device ids do not change.

`DevicePayload` keeps `format = 1` and adds an optional `mlkem1024PublicKey: Data?` field (1,568 bytes).
Older releases ignore that field when decoding a `Device` record.

[`StoredKey`][stored-key] adds an optional `pqKeyData: Data?` field for the Secure Enclave `ML-KEM-1024` handle:

- `KeychainStore.makeWrappedKey` makes fresh `P-256` and `ML-KEM-1024` handles and seals with hybrid v2.
- Shared keys from [`SyncCheck.swift`][sync-check] store `device.p256Handle` and `device.mlkem1024Handle`.
- Older local items (`pqKeyData == nil`) still open through `Wrapping.openStored`.
  On reload after first unlock, non-shared v1 keys re-wrap in place under new hybrid Secure Enclave handles.

### 4. Automatic CloudKit upgrade and `SyncState` format 3

[`SyncState`][sync-state] bumps `currentFormat` from `2` to `3`.
`DeviceEntry` gains `mlkem1024PublicKey: Data?`, and `KeyEntry` and `BackupEntry` gain `pqSealedFor: [String]`.
`SyncState.load` resets older state files, so each Mac does one full zone read on upgrade, publishes its `ML-KEM-1024` key, and finds all v1 copies.

On each check:

- For each device with `mlkem1024PublicKey`, [`SyncCheck.swift`][sync-check] seals hybrid v2 when the device has no copy or still has a v1 copy.
- For a device without `mlkem1024PublicKey`, [`SyncCheck.swift`][sync-check] seals v1 so that Mac keeps working until it updates.
- Once every copy is hybrid v2, `pqSealedFor` matches and unchanged checks go back to one request.

Drop v1 seal and read support once every active Mac runs a hybrid release and no v1 copy remains in CloudKit or local keychains.

### 5. Legacy SHA-1 refusal and warnings

[`RSAAlgorithm`][messages] drops `.sha1` and uses `init?(flags: SignFlags)` returning `.sha512`, `.sha256`, or `nil`.
When a Rivest–Shamir–Adleman (RSA) request sets neither flag, `SoftwareSigner.sign` throws `SignError.failed`.
[`Server.swift`][server] logs why and answers `SSH_AGENT_FAILURE`.
OpenSSH 8.8 disabled `ssh-rsa` SHA-1 by default in 2021 ([OpenSSH 8.8][openssh-88]).

`KeyCommand.Create` (`rsa-3072` and `rsa-4096`) and `KeyCommand.Import` (for RSA keys) call `KeyCommand.note(_:)` to warn on stderr.
Stdout stays unchanged for public keys and `--json`.

## Risks

- An unupgraded Mac keeps v1 copies in CloudKit until it updates; sync continues normally meanwhile.
- Keychain items grow by about 3.5 KiB per wrapped key (1,833-byte handle plus 1,568-byte ciphertext).
  Hardware tests verify that items save and unlock fast on Apple silicon.
- Any old client that sends no RSA SHA-2 agent flags can no longer sign with RSA keys.
  Such clients must update or switch to Ed25519 or Elliptic Curve Digital Signature Algorithm (ECDSA) keys.

[wrapping]: ../../../Sources/KeyStore/Wrapping.swift
[device-key]: ../../../Sources/KeyStore/DeviceKey.swift
[agents]: ../../../AGENTS.md
[rfc9180]: https://www.rfc-editor.org/rfc/rfc9180
[cnsa2]: https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
[records]: ../../../Sources/Sync/Records.swift
[stored-key]: ../../../Sources/KeyStore/StoredKey.swift
[sync-check]: ../../../Sources/Sync/SyncCheck.swift
[sync-state]: ../../../Sources/Sync/SyncState.swift
[messages]: ../../../Sources/AgentProtocol/Messages.swift
[server]: ../../../Sources/AgentServer/Server.swift
[openssh-88]: https://www.openssh.com/txt/release-8.8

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
2. Hash `SHA384("signd-hybrid-p256-mlkem1024" || pk_p256_x963 || pk_mlkem_raw || ct_mlkem)` as `pskID`.
   Both public keys and `ct_mlkem` bind into the HPKE key schedule, so `pskID` never needs to be sent.
3. Seal with `HPKE.Sender` using `presharedKey: sharedSecret`, `presharedKeyIdentifier: pskID`, and scheme-tagged `info`:
   - `"signd wrapped key p256-mlkem1024"` for wrapped keys, with `(keyType, publicBlob)` as associated data;
   - `"signd backup token p256-mlkem1024"` for sealed secrets, with empty associated data.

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

### 2. Clean in-place formats with no backward compatibility

signd is at `0.0.x` with no external users, so stored and CloudKit formats update in place with no classical fallback and no format version bump.
The release ships as a `signd: patch` bump.

`WrappedKey` and `SealedSecret` carry three typed fields:

- `p256EncapsulatedKey`: 65-byte uncompressed X9.63 `P-256` ephemeral public key;
- `mlkemEncapsulatedKey`: 1,568-byte `ML-KEM-1024` encapsulated ciphertext;
- `ciphertext`: `AES-256-GCM` ciphertext and tag.

`DeviceKey` couples `p256Handle`, `p256PublicKey`, `mlkem1024Handle`, and `mlkem1024PublicKey`.
`DeviceKey.recordName` hashes `p256PublicKey || mlkem1024PublicKey`, binding the record name to both public keys.
`DeviceKeyStore` stores both Secure Enclave handles in one binary property list under `com.victor-software-house.signd.device` (`account: device`) with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and `.privateKeyUsage`.

[`DevicePayload`][records] and [`DeviceEntry`][sync-state] require both `publicKey` (65 bytes) and `mlkem1024PublicKey` (1,568 bytes).
[`SyncState`][sync-state] keeps `currentFormat = 2`; `SyncState.load` resets any old `sync.json` missing `mlkem1024PublicKey` on first launch.

### 3. Closed `KeyMaterial` enum in `StoredKey`

[`StoredKey`][stored-key] replaces its parallel `kind`, `keyData`, and optional `wrapped` fields with one closed `KeyMaterial` enum:

- `.secureEnclave(handle: Data)` for a Secure Enclave signing key;
- `.wrapped(p256Handle: Data, mlkem1024Handle: Data, sealed: WrappedKey)` for a hybrid wrapped key.

The compiler checks that every wrapped key carries both Secure Enclave handles and its sealed envelope.
Secure Enclave signing keys carry no extra optional fields.
`KeychainStore.makeWrappedKey` generates fresh `P-256` and `ML-KEM-1024` Secure Enclave handles, and [`SyncCheck.swift`][sync-check] stores `device.p256Handle` and `device.mlkem1024Handle`.

### 4. One-time cutover and secret rotation

Switching an account to the hybrid release runs once by hand rather than through migration code:

1. Update every Mac to the new patch release.
2. Delete old CloudKit records through System Settings and remove old `signd` keychain items (`signd.key` and `signd.device`).
3. Log in to backup with a newly rotated 1Password service account token, restore wrapped keys, and recreate per-device Secure Enclave keys.
4. Rotate every SSH key previously shared through CloudKit and register the new public keys on their hosts.
   Any key kept unrotated stays exposed through earlier classical CloudKit ciphertexts and must be noted as accepted risk.

### 5. Legacy SHA-1 refusal and warnings

[`RSAAlgorithm`][messages] drops `.sha1` and uses `init?(flags: SignFlags)` returning `.sha512`, `.sha256`, or `nil`.
When a Rivest–Shamir–Adleman (RSA) request sets neither flag, `SoftwareSigner.sign` throws `SignError.failed`.
[`Server.swift`][server] logs why and answers `SSH_AGENT_FAILURE`.
OpenSSH 8.8 disabled `ssh-rsa` SHA-1 by default in 2021 ([OpenSSH 8.8][openssh-88]).

`KeyCommand.Create` (`rsa-3072` and `rsa-4096`) and `KeyCommand.Import` (for RSA keys) call `KeyCommand.note(_:)` to warn on stderr.
Stdout stays unchanged for public keys and `--json`.

## Risks

- Switching to hybrid sealing never protects classical ciphertexts already captured from CloudKit before the upgrade.
  Cutover steps 3 and 4 rotate the backup token and previously shared SSH keys.
  Any key kept unrotated stays exposed and is noted as accepted risk.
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

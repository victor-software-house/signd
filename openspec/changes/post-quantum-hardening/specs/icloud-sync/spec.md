## MODIFIED Requirements

### Requirement: Shared keys are sealed to each device

signd SHALL store a shared key in the `signd` zone as a `Key` record with the public key and one sealed copy per device.
Each copy SHALL be sealed with Hybrid Public Key Encryption (HPKE) over `P-256` and `ML-KEM-1024` to both of that device's Secure Enclave keys.
signd SHALL NOT store a clear private key outside the Mac.

#### Scenario: A record contains only sealed copies

- **WHEN** a key is shared on an account with two Macs
- **THEN** its record's payload contains two hybrid sealed copies, and neither the payload nor `sync.json` contains the private key

## ADDED Requirements

### Requirement: Device records advertise a post-quantum key

Each Mac SHALL generate both a `SecureEnclave.P256` key and a `SecureEnclave.MLKEM1024` key, and bind its record name to both public keys.
Its `Device` record SHALL publish both the 65-byte `P-256` public key and the 1,568-byte `ML-KEM-1024` public key.

#### Scenario: A device publishes both public keys

- **WHEN** a Mac runs its first sync check
- **THEN** its `Device` record contains valid `P-256` and `ML-KEM-1024` public keys and matches its hashed record name

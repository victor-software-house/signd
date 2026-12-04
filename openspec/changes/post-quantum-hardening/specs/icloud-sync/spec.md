## MODIFIED Requirements

### Requirement: Shared keys are sealed to each device

signd SHALL store a shared key in the `signd` zone as a `Key` record with the public key and one sealed copy per device.
When a device's `Device` record lists an `ML-KEM-1024` public key, signd SHALL seal its copy with Hybrid Public Key Encryption (HPKE) over `P-256` and `ML-KEM-1024`.
signd SHALL NOT store a clear private key outside the Mac.

#### Scenario: A record contains only sealed copies

- **WHEN** a key is shared on an account with two upgraded Macs
- **THEN** its record's payload contains two hybrid v2 copies, and neither the payload nor `sync.json` contains the private key

#### Scenario: Rolling upgrade keeps an older Mac working

- **WHEN** an upgraded Mac shares a key while another Mac has no `ML-KEM-1024` public key yet
- **THEN** the record has a hybrid v2 copy for the upgraded Mac and a v1 copy for the older Mac, and both open their copy

## ADDED Requirements

### Requirement: Device records advertise a post-quantum key

Each Mac SHALL make a `SecureEnclave.MLKEM1024` key beside its `SecureEnclave.P256` key and keep its existing device record name.
Its `Device` record SHALL include the 1,568-byte `ML-KEM-1024` public key beside its `P-256` public key.

#### Scenario: Upgraded device keeps its identifier

- **WHEN** an upgraded Mac with an existing `P-256` device key runs its first sync check
- **THEN** its `Device` record keeps the same `device-` name and adds its valid `ML-KEM-1024` public key

### Requirement: Classical CloudKit copies upgrade automatically

Once a Mac publishes an `ML-KEM-1024` public key, signd SHALL re-seal that Mac's v1 copies to hybrid v2.
This SHALL apply to every shared key and the backup token on the next sync check.
After the upgrade, an unchanged zone SHALL cost one request again.

#### Scenario: Upgrading a second Mac re-seals its copies

- **WHEN** a Mac publishes its `ML-KEM-1024` public key while `Key` and `Backup` records have v1 copies for it
- **THEN** the next check replaces those entries with hybrid v2 copies, and the following unchanged check makes one request

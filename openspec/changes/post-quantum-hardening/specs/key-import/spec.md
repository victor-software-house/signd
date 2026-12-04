## MODIFIED Requirements

### Requirement: A wrapped key opens only with its own Secure Enclave key

signd SHALL bind each new wrapped key to its `P-256` and `ML-KEM-1024` Secure Enclave keys and to its public key, using Hybrid Public Key Encryption (HPKE).
signd SHALL keep opening old v1 wrapped items until they upgrade.
It SHALL NOT serve an item whose ciphertext fails to open.

#### Scenario: A tampered item

- **WHEN** a test alters the `ML-KEM-1024` ciphertext or swaps one wrapped item's ciphertext for another's
- **THEN** signd logs the failed open, rejects the signature, stops listing that key, and serves the others

#### Scenario: A legacy wrapped item still opens

- **WHEN** the store contains a v1 `P-256` wrapped item written by an earlier release
- **THEN** signd opens and signs with it without error

## ADDED Requirements

### Requirement: Legacy key creation and import warn on stderr

`signd key create` with `rsa-3072` or `rsa-4096` and `signd key import` of a Rivest–Shamir–Adleman (RSA) key SHALL write a warning to stderr and leave stdout unchanged.

#### Scenario: Creating an RSA key warns on stderr

- **WHEN** `signd key create legacy --type rsa-3072 --local` runs
- **THEN** stdout prints only the `ssh-rsa` public key line and stderr warns to prefer Secure Enclave or Ed25519 keys

#### Scenario: Importing an RSA key with JSON keeps stdout valid

- **WHEN** `signd key import legacy rsa3072.key --local --json` runs
- **THEN** stdout parses as one JSON object with no warning text and stderr prints the RSA warning

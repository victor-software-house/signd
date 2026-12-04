## ADDED Requirements

### Requirement: Local wrapped keys upgrade to hybrid post-quantum wrapping

After first unlock, signd SHALL upgrade each non-shared v1 wrapped key in the local keychain in place to hybrid `P-256` and `ML-KEM-1024` wrapping.
The upgraded key SHALL keep its name, public key, comment, hosts, source, and creation time.

#### Scenario: Local classical wrapped key upgrades on reload

- **WHEN** the agent reloads a store with a non-shared v1 wrapped key
- **THEN** signd replaces the keychain item with a hybrid v2 key storing both Secure Enclave handles, and signing verifies

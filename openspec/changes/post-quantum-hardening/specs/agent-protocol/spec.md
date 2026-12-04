## MODIFIED Requirements

### Requirement: signd signs with the requested hash

signd SHALL answer "sign" for a key it serves.
For a Rivest–Shamir–Adleman (RSA) key, it SHALL use SHA-512 when the flags carry 4 and SHA-256 when they carry 2.
When the flags carry neither, signd SHALL refuse the request with `SSH_AGENT_FAILURE` and log why, instead of signing with SHA-1.

#### Scenario: A signature verifies

- **WHEN** `ssh-keygen -Y sign` signs a file through the socket with a served key
- **THEN** `ssh-keygen -Y verify` accepts the signature

#### Scenario: The RSA flags choose the algorithm

- **WHEN** a sign request for an RSA key carries flag 2
- **THEN** the signature's algorithm name is `rsa-sha2-256`

#### Scenario: RSA SHA-1 without SHA-2 flags is refused

- **WHEN** a sign request for an RSA key carries flags 0
- **THEN** signd answers `SSH_AGENT_FAILURE` and logs that RSA SHA-1 signing is disabled

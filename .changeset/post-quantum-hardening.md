---
signd: patch
---

Wrapped keys and backup tokens now use hybrid `P-256` and `ML-KEM-1024` Secure Enclave encryption.
Rivest–Shamir–Adleman (RSA) keys refuse SHA-1 sign requests and print a warning on create or import.

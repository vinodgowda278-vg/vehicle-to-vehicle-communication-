# Architecture

```mermaid
flowchart LR
    V[Private vehicle keys] -->|Two proofs of possession| A[Registration authority]
    A --> D[(SQLite enrollment registry)]
    A -->|Identity credential| V
    A -->|Signed group roster and revocation list| R[Receiver]
    R -->|Receiver-bound challenge| V
    V -->|Message and credential signature or OR proof| R
    R -->|Verification and atomic consumption| B[Authentication decision]
    B --> S[Simulator metrics and dashboard]
```

The simulator serializes actual protocol bytes through an in-process boundary. Flask consumes receiver decisions and timing data. The administrator controls synthetic enrollment and sender selection. The receiver authenticates the message bytes and membership or identity, while truth assessment is a separate application responsibility.

Enrollment verifies possession of both independently generated P-256 keys. The authority signs credentials, sorted authorization rosters, and conventional revocation lists with a third key. The registry stores public keys and state in SQLite. Authorization changes and forced refreshes advance a shared version. Each receiver checks authority signatures and validates the points when installing a snapshot. Authentication uses this cached state and checks its version, digest and expiration. Receivers refuse rollbacks within the process lifetime. Revoking the final authorized vehicle removes the ZKP snapshot from trusted simulator distribution and disables issuance of ZKP challenges.

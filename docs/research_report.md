# A Lightweight Privacy-Preserving Authentication Framework for Secure Vehicle Communication Using Zero-Knowledge Proofs

## Abstract

This study compares identity-bound ECDSA authentication with anonymous membership using a Schnorr OR proof over P-256 in a synthetic vehicle communication simulator. The experiment covered 8 group sizes and accepted 1600 of 1600 measured legitimate attempts. At 500 members, mean local latency was 3.989 ms with ECDSA and 1355.577 ms with the OR proof. The packet inspection recorded explicit identity disclosure for ECDSA (True) and for Schnorr OR (False). The prototype demonstrates identity disclosure reduction at the authentication layer and quantifies the processing and wire cost of the linear construction.

**Keywords** — vehicular authentication, Schnorr OR proof, Fiat–Shamir, P-256, authorization, revocation

## Introduction and problem statement

Vehicles need to authenticate received safety alerts before deciding how to use them. Persistent sender identities in authenticated packets can aid tracking. An authorized member should be able to demonstrate the source belongs to a trusted group without publishing an individual credential in routine authentication.

## Research gap and literature review

Vehicular architectures have studied pseudonyms and group signatures, establishing both the privacy objective and the need to account for infrastructure and overhead. This study measures the cost of a simple, explicit one-of-many proof and signed roster in a controlled simulator. See the [literature review and related-work comparison](literature_review.md).

## Objectives

Authenticate enrolled vehicles, reject stale and invalid evidence, characterize receiver-visible identity disclosure, and measure latency, wire size and distribution costs under increasing group size.

## Existing and proposed systems

The baseline binds a vehicle identifier to a certified public key and authenticates each challenge with a P-256 ECDSA signature. It is a simplified identity-bound model. The proposed system uses a distinct key pair and proves knowledge of one private scalar among a signed roster of authorized keys. Both schemes bind the challenge, receiver, message digest and authorization version.

## Architecture and implementation

The authority verifies possession at enrollment and maintains SQLite authorization state. Receivers install signed snapshots and consume verified challenges atomically. The local Flask interface includes enrollment, both modes, fixed validation demonstrations and measured results. The [architecture](architecture.md) describes the trust boundary.

## Mathematical model and algorithms

For each public point Xi, reconstruct Ti = ziG − ciXi. The prover simulates all but its actual branch, uses a fresh random commitment there, and chooses that branch's challenge as the residual of a hash over the context and ordered commitments. Verification compares the sum of scalar challenges with the recomputed hash. See the [mathematical model](mathematical_model.md) for the encoding, proof generation and implementation checks.

## Experimental setup

The host reported Windows-11-10.0.26300-SP0 with Intel64 Family 6 Model 140 Stepping 1, GenuineIntel. Each size used 100 measured attempts and 3 warm-ups per protocol. Both protocols ran on the same host with alternating order. Timing used serialized local messages and excluded network delay. The [methodology](research_methodology.md) specifies accounting and statistical procedures.

## Results and comparative analysis


| Vehicles | Protocol | Mean total ms | Mean generation ms | Mean verification ms | P95 total ms | Mean wire bytes | Python peak bytes | Initial / updated authorization bytes |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 2 | ecdsa | 4.026 | 0.713 | 3.282 | 7.774 | 1374.0 | 9333 | 281 / 315 |
| 2 | schnorr-or | 4.554 | 1.889 | 2.631 | 8.379 | 1117.0 | 6858 | 415 / 346 |
| 5 | ecdsa | 5.832 | 1.367 | 4.419 | 10.518 | 1374.0 | 9333 | 281 / 315 |
| 5 | schnorr-or | 19.231 | 8.662 | 10.526 | 32.854 | 1501.0 | 9281 | 622 / 553 |
| 10 | ecdsa | 4.129 | 0.814 | 3.266 | 7.562 | 1376.0 | 9336 | 282 / 316 |
| 10 | schnorr-or | 28.884 | 13.825 | 15.023 | 51.261 | 2143.0 | 14391 | 968 / 899 |
| 25 | ecdsa | 4.444 | 0.856 | 3.542 | 7.079 | 1376.0 | 9336 | 282 / 316 |
| 25 | schnorr-or | 73.264 | 35.818 | 37.404 | 119.318 | 4063.0 | 28058 | 2003 / 1934 |
| 50 | ecdsa | 4.531 | 0.901 | 3.566 | 7.616 | 1376.0 | 9336 | 282 / 316 |
| 50 | schnorr-or | 156.793 | 77.176 | 79.560 | 285.173 | 7263.0 | 50503 | 3728 / 3659 |
| 100 | ecdsa | 4.165 | 0.809 | 3.316 | 7.117 | 1378.0 | 9339 | 283 / 317 |
| 100 | schnorr-or | 280.729 | 138.544 | 142.140 | 437.584 | 13665.0 | 95654 | 7179 / 7110 |
| 250 | ecdsa | 4.855 | 0.907 | 3.905 | 7.874 | 1378.0 | 9339 | 283 / 317 |
| 250 | schnorr-or | 749.982 | 374.644 | 375.296 | 1087.430 | 32865.0 | 230964 | 17529 / 17460 |
| 500 | ecdsa | 3.989 | 0.722 | 3.227 | 7.833 | 1378.0 | 9367 | 283 / 317 |
| 500 | schnorr-or | 1355.577 | 675.870 | 679.668 | 1788.200 | 64865.0 | 456302 | 34779 / 34710 |


The proof transmits 64 binary bytes per authorized member. Hexadecimal transport doubles this proof component before the surrounding message and metadata. The signed roster adds a separate cost on installation or update. For deployment decisions, compare the observed overhead with an explicit latency and packet budget. The experiment measures the trade-off and does not establish a universal lightweight operating point.

## Security analysis

Pytest recorded 35 passing, 0 failing and 0 skipped cases. Receiver checks address invalid and modified evidence, stale authorization, receiver binding and concurrent replay. The evidence package preserves detailed execution logs. Interpretation is bounded by the [threat model](threat_model.md).

## Privacy analysis

The packet inspection recorded explicit identity disclosure for ECDSA (True) and for Schnorr OR (False). Fresh proofs in the sampled exchanges varied. Network metadata, colluding observers, timing, message contents and external tracking can still inform membership attribution. A uniform prior over N members yields log2(N) as an idealized upper bound.

## Research contribution

The contribution is implementation, integration, receiver validation and reproducible comparison of established primitives within one vehicle communication simulator.

## Limitations and future work

The prototype uses a single local host, process-local trust state and explicitly linear proofs. Evidence excludes radio congestion, deployment overhead and independent audit. Future work can evaluate pseudonymous baselines, compact membership proofs, and packet and latency budgets on an authenticated vehicle network. See [limitations](limitations.md).

## Conclusion

At 500 members, mean local latency was 3.989 ms with ECDSA and 1355.577 ms with the OR proof. The packet inspection showed reduced explicit identity disclosure. The construction is suitable for studying anonymity and overhead in a reproducible prototype. Its per-member proof size and processing motivate benchmarking smaller operational groups or alternative memberships under realistic transport constraints.

## Verified references

Bibliographic references, supported claims and related-work comparisons appear in the [literature review](literature_review.md).

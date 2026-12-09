# Verification report

VERIFIED WITHIN TESTED SCOPE

Run 1db92ed3fa0047dd821167c44a599d1a completed at 2026-12-09T09:55:17.506981+00:00.
Python 3.13.9 on Windows-11-10.0.26300-SP0.
Measured legitimate outcomes were 1600/1600 accepted.
Pytest recorded 35 passed, 0 failed and 0 skipped.
Group sizes were 2, 5, 10, 25, 50, 100, 250, 500, with 100 measured attempts and 3 warm-up attempts per protocol and group.

## Measured comparison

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

## Receiver validation

Fixed local demonstrations rejected 7/7 cases. Unauthorized fixture acceptance was 0/1. These are fixture outcomes with one execution per case.

## Interpretation

Timing excludes network delay. Wire totals include the canonical challenge, request and decision. The ECDSA credential travels with each request, while the signed revocation list and signed Schnorr OR roster are cached. Distribution files show their separate costs for one receiver.

Memory values are peaks of traced Python allocations for one separate instrumented exchange per cell. They exclude native allocations and whole-process resident memory.

Checksums verify recorded file integrity. Independent scientific validation requires reproduction.

# Limitations

The implementation is an in-process software prototype. Its challenge/response sequence creates a round trip, and the benchmark excludes transport delay, contention, retransmission, time synchronization and radio constraints. Hardware and operating system influence timing. Wall-clock and process CPU measurements share one host. Memory comparisons cover Python allocation only.

The ZKP proof needs 64N binary bytes, twice that many characters on the hexadecimal JSON wire. Small groups offer limited plausible anonymity and large groups increase processing and transmission costs. The same roster is reused until its next version. Roster updates and outside observations can narrow the set of possible senders. There is no explicit opening or tracing mechanism.

The authority and simulator administrator can access identity mappings. Signed revocation data must arrive in time and rollback protection is in-memory. Keys and enrollment state are process-local. The prototype uses trusted in-process distribution, direct receiver bindings, and synthetic messages. Production key management, availability, relay resistance, side-channel evaluation, real vehicle tests and independent cryptographic auditing are future work.

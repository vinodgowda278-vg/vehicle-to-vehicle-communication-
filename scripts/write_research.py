from scripts.verify_project import ROOT, entries, read_json


def write_report(verification, output):
    env = read_json(output / "environment.json")
    security = read_json(output / "security_test_results.json")
    raw = [row for row in entries(output / "raw_benchmarks.csv") if row["phase"] == "measured"]
    summary = entries(output / "benchmark_summary.csv")
    sizes = sorted(env["configuration"]["group_sizes"])
    accepted = sum(row["accepted"] == "True" for row in raw)
    final = {row["protocol"]: float(row["mean"]) for row in summary
             if int(row["group_size"]) == sizes[-1] and row["metric"] == "total_ms"
             and row["mean"]}
    comparison = (f"At {sizes[-1]} members, mean local latency was {final['ecdsa']:.3f} ms "
                  f"with ECDSA and {final['schnorr-or']:.3f} ms with the OR proof."
                  if len(final) == 2 else "The largest group has incomplete timing observations.")
    privacy = read_json(output / "privacy_analysis.json")
    observation = (f"The packet inspection recorded explicit identity disclosure for ECDSA "
                   f"({privacy['ecdsa']['explicit_identity']}) and for Schnorr OR "
                   f"({privacy['schnorr-or']['explicit_identity']}).")
    results = verification.split("## Measured comparison", 1)[1].split("## Receiver validation", 1)[0]
    text = f"""# A Lightweight Privacy-Preserving Authentication Framework for Secure Vehicle Communication Using Zero-Knowledge Proofs

## Abstract

This study compares identity-bound ECDSA authentication with anonymous membership using a Schnorr OR proof over P-256 in a synthetic vehicle communication simulator. The experiment covered {len(sizes)} group sizes and accepted {accepted} of {len(raw)} measured legitimate attempts. {comparison} {observation} The prototype demonstrates identity disclosure reduction at the authentication layer and quantifies the processing and wire cost of the linear construction.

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

The host reported {env['os']} with {env['processor']}. Each size used {env['configuration']['repetitions']} measured attempts and {env['configuration']['warmup']} warm-ups per protocol. Both protocols ran on the same host with alternating order. Timing used serialized local messages and excluded network delay. The [methodology](research_methodology.md) specifies accounting and statistical procedures.

## Results and comparative analysis
{results}
The proof transmits 64 binary bytes per authorized member. Hexadecimal transport doubles this proof component before the surrounding message and metadata. The signed roster adds a separate cost on installation or update. For deployment decisions, compare the observed overhead with an explicit latency and packet budget. The experiment measures the trade-off and does not establish a universal lightweight operating point.

## Security analysis

Pytest recorded {security['passed']} passing, {security['failed']} failing and {security['skipped']} skipped cases. Receiver checks address invalid and modified evidence, stale authorization, receiver binding and concurrent replay. The evidence package preserves detailed execution logs. Interpretation is bounded by the [threat model](threat_model.md).

## Privacy analysis

{observation} Fresh proofs in the sampled exchanges varied. Network metadata, colluding observers, timing, message contents and external tracking can still inform membership attribution. A uniform prior over N members yields log2(N) as an idealized upper bound.

## Research contribution

The contribution is implementation, integration, receiver validation and reproducible comparison of established primitives within one vehicle communication simulator.

## Limitations and future work

The prototype uses a single local host, process-local trust state and explicitly linear proofs. Evidence excludes radio congestion, deployment overhead and independent audit. Future work can evaluate pseudonymous baselines, compact membership proofs, and packet and latency budgets on an authenticated vehicle network. See [limitations](limitations.md).

## Conclusion

{comparison} The packet inspection showed reduced explicit identity disclosure. The construction is suitable for studying anonymity and overhead in a reproducible prototype. Its per-member proof size and processing motivate benchmarking smaller operational groups or alternative memberships under realistic transport constraints.

## Verified references

Bibliographic references, supported claims and related-work comparisons appear in the [literature review](literature_review.md).
"""
    (ROOT / "docs/research_report.md").write_text(text, encoding="utf-8")


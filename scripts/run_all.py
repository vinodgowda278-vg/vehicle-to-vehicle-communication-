import argparse
import json
import math
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from benchmarks.analyze_results import analyze
from benchmarks.run_benchmarks import options, run, timestamp
from scripts.verify_project import entries, manifest, read_json, verify, write_json
from simulation.attack_simulator import CASES, demonstrate
from simulation.network_simulator import Network
from core.serialization import decode

EXPECTED = {
    "T01": "Accept", "T02": "Accept", "T03": "Reject", "T04": "Reject", "T05": "Reject",
    "T06": "Reject", "T07": "Reject", "T08": "Reject", "T09": "Reject", "T10": "Reject",
    "T11": "Reject", "T12": "Reject", "T13": "Reject", "T14": "Reject", "T15": "Reject",
    "T16": "Reject", "T17": "Reject", "T18": "Reject safely", "T19": "Reject safely",
    "T20": "Reject", "T21": "Reject", "T22": "At most one accepted", "T23": "Reject safely",
    "T24": "No private key exposure", "T25": "No explicit signer identity", "T26": "Accept",
    "T27": "Accept", "T28": "Pass", "T29": "Pass", "T30": "Pass",
}


def command(args, log, environment=None):
    with log.open("wb") as stream:
        return subprocess.run([sys.executable, *args], cwd=ROOT, stdout=stream,
                              stderr=subprocess.STDOUT, env=environment).returncode


def security(output, no_reproduction=False):
    logs = output / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    xml = logs / "pytest.xml"
    extra = ["--ignore=tests/test_reproduction.py"] if no_reproduction else []
    rc = command(["-m", "pytest", "-v", "-p", "no:cacheprovider", f"--junitxml={xml}", *extra],
                 logs / "pytest.log")
    by_test = {name: [] for name in EXPECTED}
    executed = 0
    passed = failed = skipped = 0
    if xml.exists():
        for node in ET.parse(xml).iter("testcase"):
            executed += 1
            error = next((item for item in node if item.tag in ("failure", "error", "skipped")), None)
            status = "PASS" if error is None else ("NOT EXECUTED" if error.tag == "skipped" else "FAIL")
            passed += status == "PASS"
            skipped += status == "NOT EXECUTED"
            failed += status == "FAIL"
            name = node.attrib["name"]
            match = re.match(r"test_(T\d\d)_(\w+)", name)
            if match:
                by_test[match[1]].append({"description": match[2].replace("_", " "),
                                          "status": status, "seconds": float(node.attrib["time"]),
                                          "error": "" if error is None else error.text or ""})
    tests = []
    for name, expected in EXPECTED.items():
        details = by_test[name]
        status = ("FAIL" if any(row["status"] == "FAIL" for row in details)
                  else "PASS" if details and all(row["status"] == "PASS" for row in details)
                  else "NOT EXECUTED")
        tests.append({"id": name, "description": details[0]["description"] if details else name,
                      "expected": expected, "status": status,
                      "actual": expected if status == "PASS" else status,
                      "duration_seconds": sum(row["seconds"] for row in details), "executions": details})
    demonstrations = []
    for case in CASES:
        try:
            demonstrations.append({"case": case, **demonstrate(case)})
        except Exception as exc:
            demonstrations.append({"case": case, "accepted": None, "error": str(exc)})
    result = {"created_utc": timestamp(), "pytest_exit": rc, "collected": executed,
              "passed": passed, "failed": failed, "skipped": skipped, "tests": tests,
              "demonstrations": demonstrations}
    write_json(output / "security_test_results.json", result)
    return result


def privacy(output, sizes):
    network = Network(receivers=("receiver",))
    sender = network.register("VEHICLE_001")
    network.register("VEHICLE_002")
    results = {}
    for protocol in ("ecdsa", "schnorr-or"):
        packets = [network.authenticate(sender.identity, "receiver", protocol, "Road hazard")
                   for _ in range(3)]
        evidence = [packet["evidence"] for packet in packets]
        results[protocol] = {
            "packets_inspected": len(packets),
            "explicit_identity": any("vehicle_id" in packet["result"] for packet in packets),
            "persistent_credential": "credential" in evidence[0] and all(
                item["credential"] == evidence[0]["credential"] for item in evidence),
            "signer_public_key": "credential" in evidence[0] and "key" in evidence[0]["credential"]["body"],
            "explicit_branch_index": "branch" in evidence[0],
            "evidence_changed": len({json.dumps(item, sort_keys=True) for item in evidence}) == len(evidence),
            "evidence_fields": sorted(evidence[0]),
        }
        private_scalars = [f"{int(key.d):064x}" for key in (
            sender._conventional, sender._anonymous, network.authority._signer)]
        results[protocol]["private_scalar_visible"] = any(
            scalar in json.dumps(packet) for scalar in private_scalars for packet in packets)
    roster = decode(network.snapshots["schnorr-or"])
    results["roster_body_fields"] = sorted(roster["body"])
    results["roster_identity_mapping_visible"] = any(identity in json.dumps(roster)
                                                     for identity in network.vehicles)
    results["ideal_uniform_prior_entropy"] = [
        {"size": size, "bits": math.log2(size)} for size in sizes]
    results["scope"] = "Three local exchanges per protocol; entropy is an upper bound, and transcript variation alone cannot establish unlinkability."
    write_json(output / "privacy_analysis.json", results)


def report(output, rows, summary, test, complete):
    run_info = read_json(output / "environment.json")
    configs = run_info["configuration"]
    measured = [row for row in rows if row["phase"] == "measured"]
    sizes = configs["group_sizes"]
    passed = sum(row["accepted"] for row in measured)
    text = ["# Verification report", "",
            ("VERIFIED WITHIN TESTED SCOPE" if complete else "PARTIALLY VERIFIED"), "",
            f"Run {run_info['run_id']} completed at {run_info['finished_utc']}.",
            f"Python {sys.version.split()[0]} on {run_info['os']}.",
            f"Measured legitimate outcomes were {passed}/{len(measured)} accepted.",
            f"Pytest recorded {test['passed']} passed, {test['failed']} failed and {test['skipped']} skipped.",
            f"Group sizes were {', '.join(map(str, sizes))}, with {configs['repetitions']} measured attempts "
            f"and {configs['warmup']} warm-up attempts per protocol and group.",
            "", "## Measured comparison", "",
            "| Vehicles | Protocol | Mean total ms | Mean generation ms | Mean verification ms | P95 total ms | Mean wire bytes | Python peak bytes | Initial / updated authorization bytes |",
            "|---:|---|---:|---:|---:|---:|---:|---:|---:|"]
    lookup = {(row.group_size, row.protocol, row.metric): row for row in summary.itertuples()}
    memory = {(int(row["group_size"]), row["protocol"]): row for row in entries(output / "memory.csv")}
    distribution = {(int(row["group_size"]), row["protocol"]): row
                    for row in entries(output / "distribution.csv")}
    for size in sorted(sizes):
        for protocol in ("ecdsa", "schnorr-or"):
            key = (size, protocol)
            wall = lookup[*key, "total_ms"]
            gen = lookup[*key, "generation_ms"].mean
            ver = lookup[*key, "verification_ms"].mean
            wire = lookup[*key, "total_bytes"].mean
            dist = distribution[key]
            text.append(f"| {size} | {protocol} | {wall.mean:.3f} | {gen:.3f} | {ver:.3f} | "
                        f"{wall.p95:.3f} | {wire:.1f} | {memory[key]['python_peak_bytes']} | "
                        f"{dist['initial_bytes']} / {dist['update_bytes']} |")
    cases = test["demonstrations"]
    rejected = sum(case["accepted"] is False for case in cases)
    unauthorized = next(case for case in cases if case["case"] == "unauthorized")
    rate = "unavailable" if unauthorized["accepted"] is None else f"{int(unauthorized['accepted'])}/1"
    text += ["", "## Receiver validation", "",
             f"Fixed local demonstrations rejected {rejected}/{len(cases)} cases. "
             f"Unauthorized fixture acceptance was {rate}. These are fixture outcomes with one execution per case.",
             "", "## Interpretation", "",
             "Timing excludes network delay. Wire totals include the canonical challenge, request and decision. "
             "The ECDSA credential travels with each request, while the signed revocation list and signed "
             "Schnorr OR roster are cached. Distribution files show their separate costs for one receiver.",
             "", "Memory values are peaks of traced Python allocations for one separate instrumented exchange "
             "per cell. They exclude native allocations and whole-process resident memory.",
             "", "Checksums verify recorded file integrity. Independent scientific validation requires reproduction.",
             ""]
    body = "\n".join(text)
    (output / "verification_report.md").write_text(body, encoding="utf-8")
    return body


def main():
    parser = argparse.ArgumentParser()
    options(parser)
    parser.add_argument("--internal-skip-reproduction", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    test = security(output, args.internal_skip_reproduction)
    demo = command(["main.py"], output / "logs/demo.log")
    rows = run(output, args.sizes, args.repetitions, args.warmup)
    privacy(output, args.sizes)
    summary = analyze(output)
    complete = (not test["pytest_exit"] and not demo and all(row["accepted"] for row in rows)
                and all(case["accepted"] is False for case in test["demonstrations"])
                and all(test["status"] == "PASS" for test in test["tests"]))
    body = report(output, rows, summary, test, complete)
    if output == ROOT / "results":
        from scripts.write_research import write_report
        write_report(body, output)
    manifest(output)
    count = verify(output)
    print(f"Verified integrity and consistency of {count} files.", flush=True)
    return int(not complete and not (
        args.internal_skip_reproduction and not test["pytest_exit"] and not demo
        and all(row["accepted"] for row in rows)))


if __name__ == "__main__":
    raise SystemExit(main())


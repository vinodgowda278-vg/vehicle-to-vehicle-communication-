import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def entries(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def source_files():
    root_names = ("app.py", "main.py", "config.py", "requirements.txt", "README.md", "LICENSE",
                  ".gitignore", "pytest.ini")
    files = [ROOT / name for name in root_names]
    for folder in ("core", "simulation", "benchmarks", "tests", "templates", "static", "scripts", "docs"):
        files.extend(path for path in (ROOT / folder).rglob("*")
                     if path.is_file() and path.suffix in {".py", ".ps1", ".html", ".css", ".js", ".md"})
    return sorted(files)


def record(path, base, run_id, generated):
    return {"path": path.relative_to(base).as_posix(), "size": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "run_id": run_id, "generated_utc": generated}


def manifest(output):
    env = read_json(output / "environment.json")
    run_id, generated = env["run_id"], env["finished_utc"]
    artifacts = sorted(path for path in output.rglob("*") if path.is_file()
                       and path.name != "evidence_manifest.json")
    data = {
        "run_id": run_id, "generated_utc": generated,
        "source": [record(path, ROOT, run_id, generated) for path in source_files()],
        "evidence": [record(path, output, run_id, generated) for path in artifacts],
    }
    write_json(output / "evidence_manifest.json", data)


def verify(output):
    metadata = read_json(output / "evidence_manifest.json")
    run = read_json(output / "environment.json")
    if metadata["run_id"] != run["run_id"]:
        raise ValueError("manifest run identifier mismatch")
    required = {"environment.json", "raw_benchmarks.csv", "benchmark_summary.csv",
                "distribution.csv", "memory.csv", "security_test_results.json",
                "privacy_analysis.json", "verification_report.md", "logs/pytest.xml",
                "logs/pytest.log", "logs/demo.log"}
    graph_names = {"authentication_latency", "generation", "verification", "communication", "proof_scaling",
                   "latency_scaling", "verification_scaling", "legitimate_outcomes", "attack_rejection",
                   "memory", "authorization_distribution", "anonymity_tradeoff"}
    required |= {f"graphs/{name}.png" for name in graph_names}
    if not required <= {item["path"] for item in metadata["evidence"]}:
        raise ValueError("missing required evidence entries")
    if {item["path"] for item in metadata["source"]} != {
            path.relative_to(ROOT).as_posix() for path in source_files()}:
        raise ValueError("manifest source paths differ")
    for section, base in (("source", ROOT), ("evidence", output)):
        for item in metadata[section]:
            path = (base / item["path"]).resolve()
            if not path.is_relative_to(base.resolve()):
                raise ValueError("manifest path escapes package")
            if item != record(path, base.resolve(), run["run_id"], metadata["generated_utc"]):
                raise ValueError(f"evidence mismatch for {path.name}")

    raw = entries(output / "raw_benchmarks.csv")
    config = run["configuration"]
    expected = Counter((str(size), protocol, str(index))
                       for size in config["group_sizes"] for protocol in ("ecdsa", "schnorr-or")
                       for index in range(-config["warmup"], config["repetitions"]))
    observed = Counter((row["group_size"], row["protocol"], row["iteration"]) for row in raw)
    if observed != expected or any(row["run_id"] != run["run_id"] for row in raw):
        raise ValueError("raw dataset does not match the benchmark configuration")
    for row in raw:
        if row["accepted"] not in ("True", "False") or row["phase"] != (
                "warmup" if int(row["iteration"]) < 0 else "measured"):
            raise ValueError("invalid observation classification")
        if row["total_bytes"] and int(row["total_bytes"]) != sum(
                int(row[key]) for key in ("challenge_bytes", "request_bytes", "response_bytes")):
            raise ValueError("wire total does not match packet sizes")
        if row["accepted"] == "True" and int(row["proof_bytes"]) != (
                64 * int(row["group_size"]) if row["protocol"] == "schnorr-or" else 0):
            raise ValueError("binary proof size does not match roster")

    import numpy as np
    import pandas as pd
    from benchmarks.analyze_results import summarize

    expected_summary = summarize(pd.read_csv(output / "raw_benchmarks.csv"))
    actual_summary = pd.read_csv(output / "benchmark_summary.csv")
    if list(actual_summary.columns) != list(expected_summary.columns) or len(actual_summary) != len(expected_summary):
        raise ValueError("summary dimensions disagree")
    for name in actual_summary:
        expected_column = expected_summary[name]
        if name in ("group_size", "protocol", "metric", "successful", "failed", "observations"):
            match = actual_summary[name].equals(expected_column)
        else:
            match = np.allclose(actual_summary[name].astype(float), expected_column.astype(float),
                                rtol=1e-12, atol=1e-12, equal_nan=True)
        if not match:
            raise ValueError(f"summary column disagrees: {name}")
    security = read_json(output / "security_test_results.json")
    if {test["id"] for test in security["tests"]} != {f"T{i:02d}" for i in range(1, 31)}:
        raise ValueError("missing security test identifiers")
    return len(metadata["source"]) + len(metadata["evidence"])


def main():
    import sys

    sys.path.insert(0, str(ROOT))
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    args = parser.parse_args()
    try:
        count = verify(args.output.resolve())
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Evidence verification failed: {exc}")
        return 1
    print(f"Evidence integrity and dataset consistency verified across {count} files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


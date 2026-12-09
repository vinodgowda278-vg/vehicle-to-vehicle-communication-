import argparse
import csv
import importlib.metadata
import os
import platform
import sys
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter_ns
from uuid import uuid4

import psutil

from config import MAX_GROUP, PROTOCOLS
from core.serialization import encode
from simulation.network_simulator import Network
from simulation.scenarios import MESSAGES

ROOT = Path(__file__).resolve().parents[1]
GROUPS = (2, 5, 10, 25, 50, 100, 250, 500)
MEASUREMENTS = ("total_ns", "generation_ns", "verification_ns", "cpu_ns", "challenge_bytes",
                "request_bytes", "response_bytes", "total_bytes")


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def write_csv(path, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def run(output, sizes=GROUPS, repetitions=100, warmup=3):
    if (not sizes or any(size < 2 or size > MAX_GROUP for size in sizes)
            or len(set(sizes)) != len(sizes) or repetitions < 1 or warmup < 0):
        raise ValueError("invalid benchmark configuration")
    output.mkdir(parents=True, exist_ok=True)
    started = timestamp()
    run_id = uuid4().hex
    rows, distributions, memory = [], [], []
    for size in sizes:
        print(f"Measuring {size} vehicles, {repetitions} repetitions per protocol", flush=True)
        setup_start = perf_counter_ns()
        network = Network(receivers=("benchmark",))
        registration_start = perf_counter_ns()
        for index in range(1, size + 1):
            network.register(f"VEHICLE_{index:03d}", distribute=False)
        distribution_start = perf_counter_ns()
        sizes_initial = network.refresh()
        distribution_ns = perf_counter_ns() - distribution_start
        message = MESSAGES["hazard"]

        for index in range(-warmup, repetitions):
            protocols = PROTOCOLS if index % 2 == 0 else PROTOCOLS[::-1]
            identity = f"VEHICLE_{1 + index % size:03d}"
            for protocol in protocols:
                result = {"run_id": run_id, "group_size": size, "protocol": protocol,
                          "iteration": index, "phase": "warmup" if index < 0 else "measured",
                          "accepted": False, "error": "",
                          **dict.fromkeys(MEASUREMENTS, None), "proof_bytes": None}
                try:
                    exchange = network.authenticate(identity, "benchmark", protocol, message)
                    result.update(exchange["metrics"])
                    result["accepted"] = exchange["result"]["accepted"]
                    result["error"] = exchange["result"].get("reason", "")
                    result["proof_bytes"] = len(exchange["evidence"].get("proof", "")) // 2
                except Exception as exc:
                    result["error"] = f"{type(exc).__name__}: {exc}"
                rows.append(result)

        for protocol in PROTOCOLS:
            tracemalloc.start()
            try:
                network.authenticate("VEHICLE_001", "benchmark", protocol, message)
                _, peak = tracemalloc.get_traced_memory()
                memory.append({"run_id": run_id, "group_size": size,
                               "protocol": protocol, "python_peak_bytes": peak})
            finally:
                tracemalloc.stop()
        update_start = perf_counter_ns()
        sizes_updated = network.transition(f"VEHICLE_{size:03d}", "revoked")
        update_ns = perf_counter_ns() - update_start
        for protocol in PROTOCOLS:
            distributions.append({"run_id": run_id, "group_size": size, "protocol": protocol,
                                  "initial_bytes": sizes_initial[protocol],
                                  "update_bytes": sizes_updated[protocol],
                                  "amortized_bytes_per_attempt": (
                                      sizes_initial[protocol] + sizes_updated[protocol]) / repetitions,
                                  "setup_ns_both_protocols": registration_start - setup_start,
                                  "registration_ns_both_protocols": distribution_start - registration_start,
                                  "initial_distribution_ns_both_protocols": distribution_ns,
                                  "update_ns_both_protocols": update_ns})
        network.authority.registry.connection.close()
    write_csv(output / "raw_benchmarks.csv", rows)
    write_csv(output / "distribution.csv", distributions)
    write_csv(output / "memory.csv", memory)
    packages = [line.split("==")[0] for line in (ROOT / "requirements.txt").read_text().splitlines()]
    environment = {
        "run_id": run_id, "started_utc": started, "finished_utc": timestamp(),
        "python": sys.version, "os": platform.platform(),
        "processor": platform.processor() or platform.machine(), "logical_cpus": os.cpu_count(),
        "memory_total_bytes": psutil.virtual_memory().total,
        "memory_available_bytes": psutil.virtual_memory().available,
        "dependencies": {name: importlib.metadata.version(name) for name in packages},
        "installed_distributions": dict(sorted((dist.metadata["Name"], dist.version)
                                                for dist in importlib.metadata.distributions()
                                                if dist.metadata["Name"])),
        "configuration": {"group_sizes": list(sizes), "repetitions": repetitions, "warmup": warmup,
                          "network_delay": False, "message_bytes": len(encode(message))},
    }
    (output / "environment.json").write_bytes(encode(environment) + b"\n")
    return rows


def options(parser):
    parser.add_argument("--sizes", type=int, nargs="+", default=list(GROUPS))
    parser.add_argument("--repetitions", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--output", type=Path, default=ROOT / "results")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options(parser)
    args = parser.parse_args()
    rows = run(args.output, args.sizes, args.repetitions, args.warmup)
    return int(any(not row["accepted"] for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())


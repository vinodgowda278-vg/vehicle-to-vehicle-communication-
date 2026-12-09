import argparse
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from .run_benchmarks import MEASUREMENTS, ROOT

METRICS = (*MEASUREMENTS, "proof_bytes")
COLORS = {"ecdsa": "#147a72", "schnorr-or": "#b45b35"}


def summarize(raw):
    measured = raw[raw.phase == "measured"]
    summary = []
    for (size, protocol), part in measured.groupby(["group_size", "protocol"]):
        successes = int(part.accepted.sum())
        for metric in METRICS:
            ms = metric.endswith("_ns")
            data = part[metric].dropna().to_numpy(dtype=float) / (1e6 if ms else 1)
            stats = [np.mean, np.median, lambda x: np.std(x, ddof=1) if len(x) > 1 else 0,
                     np.min, np.max, lambda x: np.percentile(x, 95)]
            summary.append({
                "group_size": int(size), "protocol": protocol,
                "metric": metric.removesuffix("_ns") + "_ms" if ms else metric,
                "successful": successes, "failed": len(part) - successes,
                "observations": len(data),
                **dict(zip(("mean", "median", "stddev", "minimum", "maximum", "p95"),
                           (float(fn(data)) if len(data) else None for fn in stats))),
            })
    return pd.DataFrame(summary)


def draw(output, name, title, xlabel, ylabel, data, style="line", note=""):
    fig, axis = plt.subplots(figsize=(8.6, 4.8), layout="constrained")
    for index, (label, x, y) in enumerate(data):
        color = COLORS.get(label, ("#147a72", "#b45b35")[index % 2])
        if style == "bar":
            positions = np.arange(len(x))
            width = 0.75 / len(data)
            axis.bar(positions + (index - (len(data) - 1) / 2) * width, y,
                     width=width, label=label, color=color)
            axis.set_xticks(positions, x, rotation=25 if len(str(x[0])) > 5 else 0)
        else:
            axis.plot(x, y, marker="o", label=label, color=color)
    axis.set(title=title, xlabel=xlabel, ylabel=ylabel)
    if note:
        axis.set_title(note, loc="right", fontsize=8, color="#46585f")
    axis.grid(axis="y", alpha=.23)
    axis.legend()
    fig.savefig(output / f"{name}.png", dpi=220)
    plt.close(fig)


def analyze(output):
    raw = pd.read_csv(output / "raw_benchmarks.csv")
    summary = summarize(raw)
    summary.to_csv(output / "benchmark_summary.csv", index=False)
    graphs = output / "graphs"
    graphs.mkdir(exist_ok=True)
    measured = raw[raw.phase == "measured"]
    counts = measured.groupby(["group_size", "protocol"]).size()
    note = f"{counts.min()}" + (f"–{counts.max()}" if counts.min() != counts.max() else "")
    note += " attempts per group and protocol"
    specifications = (
        ("authentication_latency", "total_ms", "Authentication latency", "Mean latency (ms)", "bar"),
        ("generation", "generation_ms", "Evidence generation time", "Mean generation (ms)", "bar"),
        ("verification", "verification_ms", "Receiver verification time", "Mean verification (ms)", "bar"),
        ("communication", "total_bytes", "Per-authentication communication", "Mean bytes", "bar"),
        ("proof_scaling", "proof_bytes", "Schnorr OR proof size", "Binary proof bytes", "line"),
        ("latency_scaling", "total_ms", "Authentication latency scaling", "Mean latency (ms)", "line"),
        ("verification_scaling", "verification_ms", "Verification scaling", "Mean verification (ms)", "line"),
    )
    for name, metric, title, unit, style in specifications:
        subset = summary[summary.metric == metric]
        if metric == "proof_bytes":
            subset = subset[subset.protocol == "schnorr-or"]
        series = [(key, frame.group_size.tolist(), frame["mean"].tolist())
                  for key, frame in subset.groupby("protocol")]
        draw(graphs, name, title, "Authorized vehicles", unit, series, style, note)

    rates = measured.groupby(["group_size", "protocol"]).accepted.mean() * 100
    series = []
    for protocol in sorted(measured.protocol.unique()):
        values = rates.xs(protocol, level="protocol")
        series += [(f"{protocol} accepted", list(values.index), list(values.values)),
                   (f"{protocol} rejected", list(values.index), list(100 - values.values))]
    draw(graphs, "legitimate_outcomes", "Legitimate authentication outcomes", "Authorized vehicles",
         "Percent of attempts", series, "bar", note)

    dist = pd.read_csv(output / "distribution.csv")
    distribution_series = [(f"{key} {label}", part.group_size.tolist(), part[column].tolist())
                           for key, part in dist.groupby("protocol")
                           for label, column in (("initial", "initial_bytes"), ("update", "update_bytes"))]
    draw(graphs, "authorization_distribution", "Signed authorization distribution", "Authorized vehicles before revocation",
         "Bytes per receiver", distribution_series, "bar", "One initial snapshot and one revocation per configuration")
    memory = pd.read_csv(output / "memory.csv")
    memory_series = [(key, part.group_size.tolist(), part.python_peak_bytes.tolist())
                     for key, part in memory.groupby("protocol")]
    draw(graphs, "memory", "Python allocation peak during authentication", "Authorized vehicles",
         "Traced peak bytes", memory_series, note="One instrumented exchange per group and protocol")
    zkp = summary[(summary.metric == "total_ms") & (summary.protocol == "schnorr-or")]
    draw(graphs, "anonymity_tradeoff", "Ideal anonymity entropy and local processing",
         "Uniform-prior maximum entropy (bits)", "Mean latency (ms)",
         [("schnorr-or", [math.log2(size) for size in zkp.group_size], zkp["mean"].tolist())],
         note=note)
    if (output / "security_test_results.json").exists():
        import json
        cases = json.loads((output / "security_test_results.json").read_text())["demonstrations"]
        if cases:
            draw(graphs, "attack_rejection", "Synthetic receiver validation outcomes", "Local demonstration",
                 "Rejections (out of one)", [("Rejected", [case["case"].replace("_", " ") for case in cases],
                                              [int(not case["accepted"]) for case in cases])], "bar",
                 "One execution of each fixed demonstration")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    analyze(parser.parse_args().output)


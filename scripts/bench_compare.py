#!/usr/bin/env python3
"""Paired, interleaved Go vs Rust benchmark (standard library only)."""

import argparse
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import time

MODES = ("segmented", "independent")
PREFIX = "ffffffffffffffff"
THRESHOLD = 0.95
GOAL = 1.20


def median(values):
    return statistics.median(values)


def bootstrap_ci(ratios, resamples=10000, seed=20261120):
    rng = random.Random(seed)
    n = len(ratios)
    meds = sorted(median(rng.choices(ratios, k=n)) for _ in range(resamples))
    return meds[int(0.025 * resamples)], meds[int(0.975 * resamples) - 1]


def label(low, high):
    if high < THRESHOLD:
        return "LOSS-INVESTIGATE"
    if low <= THRESHOLD <= high:
        return "INCONCLUSIVE"
    return "OK"


def goal(low):
    return "GOAL-MET" if low >= GOAL else "GOAL-NOT-MET"


def order(i):
    """Pair i (0-based): Go first on even pairs, Rust first on odd ones."""
    return ("go", "rust") if i % 2 == 0 else ("rust", "go")


def summarize(runs):
    """runs: list of pairs {"go": {...}, "rust": {...}} each with rate and wall_rate."""
    out = {"pairs": len(runs)}
    for key in ("rate", "wall_rate"):
        go = [p["go"][key] for p in runs]
        rust = [p["rust"][key] for p in runs]
        ratios = [r / g for g, r in zip(go, rust)]
        low, high = bootstrap_ci(ratios)
        out[key] = {
            "go": [median(go), min(go), max(go)],
            "rust": [median(rust), min(rust), max(rust)],
            "ratio_median": median(ratios),
            "ci": [low, high],
            "label": label(low, high),
            "goal": goal(low),
        }
    return out


def run_once(binary, args):
    start = time.monotonic()
    p = subprocess.run([binary, *args], capture_output=True, text=True)
    wall = time.monotonic() - start
    result = json.loads(p.stdout.strip().splitlines()[-1])
    return p.returncode, result, wall


def measure(binary, workload, mode, workers, n):
    base = ["--generator", mode, "--workers", str(workers), "--json"]
    if workload == "A":
        args, code, status = ["--benchmark", "10s", *base], 0, "benchmark"
    else:
        args = ["--prefix", PREFIX, "--dry-run", "--max-attempts", str(n), *base]
        code, status = 4, "limited"
    rc, res, wall = run_once(binary, args)
    if rc != code or res["status"] != status:
        raise RuntimeError(f"{binary} {args}: exit {rc}, status {res['status']}")
    return {"attempts": res["attempts"], "elapsed": res["elapsed_seconds"], "wall": wall,
            "rate": res["attempts"] / res["elapsed_seconds"], "wall_rate": res["attempts"] / wall}


def calibrate(go, mode, workers, seconds):
    _, res, _ = run_once(go, ["--benchmark", "3s", "--generator", mode, "--workers", str(workers), "--json"])
    return max(1000, int(res["attempts"] / res["elapsed_seconds"] * seconds))


def sh(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
    except OSError:
        return "unavailable"


def environment(go, rust):
    return {
        "cpu": sh("sysctl", "-n", "machdep.cpu.brand_string"),
        "logical_cpus": os.cpu_count(),
        "performance_cores": sh("sysctl", "-n", "hw.perflevel0.logicalcpu"),
        "efficiency_cores": sh("sysctl", "-n", "hw.perflevel1.logicalcpu"),
        "os": platform.platform(), "sw_vers": sh("sw_vers"),
        "power": sh("pmset", "-g", "batt"), "power_mode": sh("pmset", "-g"),
        "thermal_before": sh("pmset", "-g", "therm"),
        "go_version": sh(go, "-version"), "rust_version": sh(rust, "-version"),
        "rustc": sh("rustc", "-V"),
    }


def table(cells):
    lines = ["| mode | workload | W | Go median (min-max) | Rust median (min-max) | ratio | 95% CI | pairs | label | goal | wall ratio |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for c in cells:
        s, w = c["summary"]["rate"], c["summary"]["wall_rate"]
        f = lambda v: f"{v[0]:,.0f} ({v[1]:,.0f}-{v[2]:,.0f})"
        lines.append(f"| {c['mode']} | {c['workload']} | {c['workers']} | {f(s['go'])} | {f(s['rust'])} | "
                     f"{s['ratio_median']:.3f} | {s['ci'][0]:.3f}-{s['ci'][1]:.3f} | {c['summary']['pairs']} | "
                     f"{s['label']} | {s['goal']} | {w['ratio_median']:.3f} |")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--go", required=True)
    ap.add_argument("--rust", required=True)
    ap.add_argument("--out", required=True, help="raw JSON output path")
    ap.add_argument("--pairs", type=int, default=5)
    ap.add_argument("--max-pairs", type=int, default=15)
    ap.add_argument("--pause", type=float, default=5)
    ap.add_argument("--seconds", type=float, default=10)
    a = ap.parse_args()
    bins = {"go": a.go, "rust": a.rust}
    env = environment(a.go, a.rust)
    cells = []
    for mode in MODES:
        for workers in (1, os.cpu_count()):
            n = calibrate(a.go, mode, workers, a.seconds)
            time.sleep(a.pause)
            for workload in ("A", "B"):
                runs, i = [], -1  # i == -1 is the discarded warm-up pair
                while True:
                    pair = {}
                    for who in order(max(i, 0)):
                        pair[who] = measure(bins[who], workload, mode, workers, n)
                        time.sleep(a.pause)
                    if i >= 0:
                        runs.append(pair)
                    i += 1
                    if len(runs) >= a.pairs and (len(runs) >= a.max_pairs or
                            summarize(runs)["rate"]["label"] != "INCONCLUSIVE"):
                        break
                cells.append({"mode": mode, "workload": workload, "workers": workers,
                              "max_attempts": n if workload == "B" else None,
                              "runs": runs, "summary": summarize(runs)})
                print(f"{mode} {workload} W={workers}: {cells[-1]['summary']['rate']['ratio_median']:.3f}",
                      file=sys.stderr, flush=True)
    env["thermal_after"] = sh("pmset", "-g", "therm")
    with open(a.out, "w") as f:
        json.dump({"environment": env, "cells": cells}, f, indent=1)
    print(table(cells))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Paired, interleaved benchmark of two builds (or Go vs Rust). Ratios are second over first."""

import argparse
import hashlib
import json
import math
import os
import platform
import random
import shutil
import statistics
import subprocess
import sys
import time

LEGACY = ("go", "rust")
BUILDS = ("baseline", "candidate")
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


def order(i, names=LEGACY):
    """Reverse execution order on odd pairs without changing the ratio."""
    return names if i % 2 == 0 else names[::-1]


def summarize(runs, names=LEGACY):
    first, second = names
    out = {"pairs": len(runs)}
    for key in ("rate", "wall_rate"):
        before = [p[first][key] for p in runs]
        after = [p[second][key] for p in runs]
        ratios = [b / a for a, b in zip(before, after)]
        low, high = bootstrap_ci(ratios)
        out[key] = {
            first: [median(before), min(before), max(before)],
            second: [median(after), min(after), max(after)],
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
    result = json.loads(p.stdout)
    return p.returncode, result, wall


def measure(binary, workload, mode, workers, n, seconds=10):
    base = ["--generator", mode, "--workers", str(workers), "--json"]
    if workload == "A":
        # Go-style durations do not accept scientific notation.
        duration = f"{seconds:.9f}".rstrip("0").rstrip(".") + "s"
        args, code, status = ["--benchmark", duration, *base], 0, "benchmark"
    else:
        args = ["--prefix", PREFIX, "--dry-run", "--max-attempts", str(n), *base]
        code, status = 4, "limited"
    rc, res, wall = run_once(binary, args)
    if rc != code or res["status"] != status:
        raise RuntimeError(f"{binary} {args}: exit {rc}, status {res['status']}")
    attempts, elapsed = res["attempts"], res["elapsed_seconds"]
    if type(attempts) is not int or attempts <= 0 or (workload == "B" and attempts != n):
        raise RuntimeError(f"{binary} {args}: invalid attempt count {attempts}")
    if not all(type(t) in (int, float) and math.isfinite(t) and t > 0 for t in (elapsed, wall)):
        raise RuntimeError(f"{binary} {args}: invalid times {elapsed}, {wall}")
    return {"attempts": attempts, "elapsed": elapsed, "wall": wall,
            "rate": attempts / elapsed, "wall_rate": attempts / wall}


def calibrate(binary, mode, workers, seconds):
    sample = measure(binary, "A", mode, workers, None, seconds=3)
    return max(1000, int(sample["rate"] * seconds))


def sh(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
    except OSError:
        return "unavailable"


def environment(bins):
    env = {
        "cpu": sh("sysctl", "-n", "machdep.cpu.brand_string"),
        "logical_cpus": os.cpu_count(),
        "performance_cores": sh("sysctl", "-n", "hw.perflevel0.logicalcpu"),
        "efficiency_cores": sh("sysctl", "-n", "hw.perflevel1.logicalcpu"),
        "os": platform.platform(), "sw_vers": sh("sw_vers"),
        "power": sh("pmset", "-g", "batt"), "power_mode": sh("pmset", "-g"),
        "thermal_before": sh("pmset", "-g", "therm"),
        "rustc": sh("rustc", "-V"),
    }
    for name, binary in bins.items():
        env[f"{name}_version"] = sh(binary, "-version")
        # Two revisions can report the same package and compiler version.
        with open(shutil.which(binary) or binary, "rb") as f:
            env[f"{name}_sha256"] = hashlib.sha256(f.read()).hexdigest()
    return env


def table(cells, names=LEGACY):
    first, second = names
    lines = [f"| mode | workload | W | {first.title()} median (min-max) | {second.title()} median (min-max) | ratio | 95% CI | pairs | label | goal | wall ratio |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for c in cells:
        s, w = c["summary"]["rate"], c["summary"]["wall_rate"]
        f = lambda v: f"{v[0]:,.0f} ({v[1]:,.0f}-{v[2]:,.0f})"
        lines.append(f"| {c['mode']} | {c['workload']} | {c['workers']} | {f(s[first])} | {f(s[second])} | "
                     f"{s['ratio_median']:.3f} | {s['ci'][0]:.3f}-{s['ci'][1]:.3f} | {c['summary']['pairs']} | "
                     f"{s['label']} | {s['goal']} | {w['ratio_median']:.3f} |")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    for old, new in zip(LEGACY, BUILDS):
        group = ap.add_mutually_exclusive_group(required=True)
        group.add_argument("--" + old)
        group.add_argument("--" + new)
    ap.add_argument("--workers", type=int, nargs="+", help="worker counts (default: 1 and CPU count)")
    ap.add_argument("--out", required=True, help="raw JSON output path")
    ap.add_argument("--pairs", type=int, default=5)
    ap.add_argument("--max-pairs", type=int, default=15)
    ap.add_argument("--pause", type=float, default=5)
    ap.add_argument("--seconds", type=float, default=10,
                    help="duration for A and target for B at baseline speed (default: 10)")
    a = ap.parse_args(argv)
    names = LEGACY if a.go is not None else BUILDS
    bins = {name: getattr(a, name) for name in names}
    if not all(bins.values()):
        ap.error("use --go and --rust together, or --baseline and --candidate")
    if not 1e-9 <= a.seconds < 2**63 / 1e9 or not math.isfinite(a.pause) or a.pause < 0:
        ap.error("expected a positive duration in range and a nonnegative pause")
    if not 1 <= a.pairs <= a.max_pairs:
        ap.error("expected 1 <= pairs <= max-pairs")
    counts = a.workers or [1, min(os.cpu_count() or 1, 256)]
    if any(not 1 <= count <= 256 for count in counts):
        ap.error("worker counts must be in 1..256")
    env = environment(bins)
    env.update(seconds=a.seconds, pause=a.pause, pairs=a.pairs, max_pairs=a.max_pairs)
    cells = []
    for mode in MODES:
        for workers in dict.fromkeys(counts):
            n = calibrate(bins[names[0]], mode, workers, a.seconds)
            time.sleep(a.pause)
            for workload in ("A", "B"):
                runs, i = [], -1  # i == -1 is the discarded warm-up pair
                while True:
                    pair = {}
                    for who in order(max(i, 0), names):
                        pair[who] = measure(bins[who], workload, mode, workers, n, a.seconds)
                        time.sleep(a.pause)
                    if i >= 0:
                        runs.append(pair)
                    i += 1
                    if len(runs) >= a.pairs and (len(runs) >= a.max_pairs or
                            summarize(runs, names)["rate"]["label"] != "INCONCLUSIVE"):
                        break
                cells.append({"mode": mode, "workload": workload, "workers": workers,
                              "max_attempts": n if workload == "B" else None,
                              "runs": runs, "summary": summarize(runs, names)})
                print(f"{mode} {workload} W={workers}: {cells[-1]['summary']['rate']['ratio_median']:.3f}",
                      file=sys.stderr, flush=True)
    env["thermal_after"] = sh("pmset", "-g", "therm")
    with open(a.out, "w") as f:
        json.dump({"environment": env, "cells": cells}, f, indent=1)
    print(table(cells, names))


if __name__ == "__main__":
    main()

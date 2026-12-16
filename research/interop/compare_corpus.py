"""Compare four builds of the Rust public-vector test. Requires the locked crates offline."""

import argparse
import hashlib
from itertools import permutations
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import time


PROFILES = {
    "default": {},
    "fallback": {"RUSTFLAGS": '--cfg curve25519_dalek_backend="serial" --cfg sha2_backend="soft"'},
    "size": {"CARGO_PROFILE_RELEASE_OPT_LEVEL": "s"},
    "thin": {"CARGO_PROFILE_RELEASE_LTO": "thin"},
}


def build(workspace, target, settings):
    command = [
        "cargo", "test", "--frozen", "--release", "-p", "lxmf-vanity-core",
        "--test", "corpus", "--no-run", "--message-format=json",
    ]
    result = subprocess.run(
        command, cwd=workspace, check=True, stdout=subprocess.PIPE,
        env=dict(os.environ, CARGO_TARGET_DIR=str(target), **settings),
    )
    artifacts = map(json.loads, result.stdout.splitlines())
    binary, = (Path(item["executable"]) for item in artifacts
               if item["reason"] == "compiler-artifact" and item["target"]["name"] == "corpus"
               and item["executable"])
    return binary


def run(binary):
    command = [binary, "--exact", "corpus_vectors_match_reticulum_byte_for_byte", "--test-threads=1"]
    start = time.perf_counter_ns()
    result = subprocess.run(command, capture_output=True, timeout=10, check=True)
    elapsed = time.perf_counter_ns() - start
    if b"1 passed; 0 failed" not in result.stdout:
        raise ValueError("expected exactly one successful corpus test")
    return elapsed / 1e6


def compare(workspace, directory):
    binaries = {name: build(workspace, directory / name, options)
                for name, options in PROFILES.items()}
    times = {name: [] for name in binaries}
    for binary in binaries.values():
        for _ in range(3):
            run(binary)
    # Each profile appears in each position six times.
    orders = list(permutations(binaries))
    random.Random(20261220).shuffle(orders)
    for order in orders:
        for name in order:
            times[name].append(run(binaries[name]))
    return {
        name: {
            "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "bytes": binary.stat().st_size, "wall_ms": times[name],
            "median_ms": statistics.median(times[name]),
        }
        for name, binary in binaries.items()
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path, help="trusted Rust v2 workspace (the rust directory)")
    args = parser.parse_args()
    if any(k.endswith("RUSTFLAGS") or k.startswith("CARGO_PROFILE_") for k in os.environ):
        parser.error("unset compiler flags and Cargo profile overrides before measuring")
    with tempfile.TemporaryDirectory(prefix="lxmf-corpus-") as tmp:
        print(json.dumps(compare(args.workspace, Path(tmp)), indent=2))

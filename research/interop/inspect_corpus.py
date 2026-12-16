"""Check --inspect against only the published Reticulum corpus. Requires Python 3.10+."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


CORPUS = Path(__file__).resolve().parents[2] / "testdata/rns-identity-vectors.json"
CORPUS_SHA256 = "b9b43ddb8cee387c97d1dc41e0aae7b1eb12a2dfbcfac1374975b30fa370f46f"
WARNING = b"Warning: unmasked X25519 input; imported bytes were preserved and no file was written.\n"


def run(binary, directory, *args):
    result = subprocess.run(
        [binary, *args, "--json"], cwd=directory, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=10,
    )
    if result.returncode != 0:
        raise ValueError(f"CLI exited with status {result.returncode}")
    return result


def expected_json(vector, version):
    public = vector["public"]
    fields = {
        "status": "inspected", "address": vector["address"], "identity_hash": vector["hash"],
        "x25519_public": public[:64], "ed25519_public": public[64:], "public_key": public,
        "verified_files": [], "unverified_files": [], "deviations": [], "notices": [],
        "attempts": 0, "elapsed_seconds": 0, "generator": "segmented", "version": version,
    }
    return (json.dumps(fields, separators=(",", ":")) + "\n").encode()


def snapshot(path):
    stat = path.lstat()
    return stat.st_dev, stat.st_ino, stat.st_mode, stat.st_mtime_ns, path.read_bytes()


def fixtures(directory, version):
    data = CORPUS.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != CORPUS_SHA256:
        raise ValueError("expected the pinned 131-vector public corpus")
    cases = {}
    for index, vector in enumerate(json.loads(data)["vectors"]):
        stdout = expected_json(vector, version)
        for field in ("raw", "private"):
            path = directory / f"{index}-{field}"
            path.write_bytes(bytes.fromhex(vector[field]))
            stderr = WARNING if vector[field] != vector["private"] else b""
            cases[path] = stdout, stderr, snapshot(path)
    return cases


def check_pass(binary, directory, cases, jobs):
    def inspect(path):
        stdout, stderr, before = cases[path]
        out = run(binary, directory, "--inspect", path.name)
        if out.stdout != stdout or out.stderr != stderr:
            raise ValueError(f"unexpected output for public fixture {path.name}")
        if snapshot(path) != before:
            raise ValueError(f"input changed for public fixture {path.name}")

    start = time.perf_counter_ns()
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        # Consume every result so a failed check in a worker fails the whole pass.
        for _ in pool.map(inspect, cases):
            pass
    if set(directory.iterdir()) != set(cases):
        raise ValueError("inspection changed the directory entries")
    return (time.perf_counter_ns() - start) / 1e6


def measure(binary, rounds, jobs):
    with tempfile.TemporaryDirectory(prefix="lxmf-public-") as tmp:
        directory = Path(tmp)
        version = json.loads(run(binary, directory, "--version").stdout)["version"]
        cases = fixtures(directory, version)
        times = {n: [] for n in jobs}
        # Discard a full warm-up pass per configuration, then alternate the order.
        for index in range(rounds + 1):
            for n in (jobs if index % 2 else reversed(jobs)):
                ms = check_pass(binary, directory, cases, n)
                if index:
                    times[n].append(ms)
        return {
            "version": version, "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "corpus_sha256": CORPUS_SHA256, "files_per_pass": len(cases),
            "wall_ms": times, "median_ms": {n: statistics.median(t) for n, t in times.items()},
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="trusted Go or Rust CLI")
    parser.add_argument("--rounds", type=int, default=1, help="measured passes per job count")
    parser.add_argument("--jobs", type=int, nargs="+", default=[1], choices=(1, 2, 4, 8))
    args = parser.parse_args()
    if args.rounds < 1 or len(set(args.jobs)) != len(args.jobs):
        parser.error("use positive rounds and distinct job counts")
    try:
        result = measure(args.binary.resolve(strict=True), args.rounds, args.jobs)
    except (OSError, KeyError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"inspection check failed: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

"""Run bounded known-answer tests of the unmodified Metal kernels on published test data."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import host


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(binary, *args):
    result = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=30)
    require(result.returncode == 0, f"{binary.name} failed, exit {result.returncode}")
    return result.stdout


def check_report(lines, fixture, lanes, batch, keys, matches):
    """Compare every output, including all public key bytes in shader buffer order."""
    launches, remainder = divmod(len(keys), lanes * batch)
    require(launches in (1, 2) and not remainder, "incomplete reference")
    header = (f"launches={launches} candidates={len(keys)} T={lanes} G={batch} "
              f"setup={hashlib.sha256(fixture).hexdigest()}")
    expected = [header]
    for t in range(min(lanes, 4)):
        words = struct.unpack("<8I", keys[t])
        expected.append(f"dbg {t} " + " ".join(f"{word:08x}" for word in words))
    expected.append(f"hitcount {len(matches)}")
    require(lines[:len(expected)] == expected, "dimensions, setup, debug keys or hit count differ")
    # The GPU append order can vary. Multiplicity and each of the three coordinates matter.
    rows = lines[len(expected):len(expected) + len(matches)]
    require(Counter(rows) == Counter(matches), "unexpected, repeated or missing result")
    snapshots = []
    for launch in range(launches):
        first = launch * batch * lanes
        block = bytearray()
        for j in range(batch):
            row = first + j * lanes
            for offset in range(0, 32, 4):
                for key in keys[row:row + lanes]:
                    block.extend(key[offset:offset + 4])
        snapshots.append(f"snapshot {launch} {hashlib.sha256(block).hexdigest()}")
    require(lines[len(expected) + len(matches):] == snapshots, "public key buffer differs")


def public_audit(metal, directory, fixture, source, batch):
    """Restart a fixed public test once. Never resume a command queue or merge outputs."""
    original = bytes(fixture)
    for attempt in range(2):
        path = directory / f"fixture-{attempt}.bin"
        path.write_bytes(original)
        try:
            result = subprocess.run([metal, path, source, "audit", str(batch)], stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=30)
        except subprocess.TimeoutExpired:
            # run() has killed and waited for the subprocess. Its output is unusable.
            pass
        else:
            if result.returncode == 0:
                return result.stdout.decode("ascii")
            require(result.returncode == os.EX_TEMPFAIL, f"Metal host failed, exit {result.returncode}")
        require(attempt == 0, "Metal audit failed again after one restart")
        print("Metal audit interrupted. Discarding output and restarting the public test once.",
              file=sys.stderr)


def dispatch(metal, directory, fixture, lanes, batch, keys, matches):
    output = public_audit(metal, directory, fixture, HERE / "walk.metal", batch)
    check_report(output.splitlines(), fixture, lanes, batch, keys, matches)


def corpus(metal, directory):
    vectors = host.pinned(host.CORPUS, host.CORPUS_SHA256)["vectors"]
    require(len(vectors) == 131, "expected 131 vectors")
    for index, v in enumerate(vectors):
        # One lane, one step, one launch. This includes the largest clamped input.
        fixture = host.encode_fixture(1, v["address"], "", vector=index)
        require(fixture[4:20] == b"\xff" * 16, "full-address mask required")
        require(struct.pack(">4I", *struct.unpack_from("<4I", fixture, 20)).hex() == v["address"],
                "address layout mismatch")
        try:
            dispatch(metal, directory, fixture, 1, 1, [bytes.fromhex(v["public"][:64])], ["hit 0 0 0"])
        except ValueError as e:
            raise ValueError(f"RNS vector {index}: {e}") from e
    print("131 RNS public keys and full destination comparisons passed")


def negative_controls(metal, directory):
    golden = host.pinned(host.GOLDEN, host.GOLDEN_SHA256)
    fixture = bytearray(host.encode_fixture(1, golden["lxmf_address"], ""))
    key = bytes.fromhex(golden["x25519_public"])
    for word in range(4):
        # Change one expected bit in each 32-bit address word, keeping the all-ones mask.
        offset = 20 + word * 4
        fixture[offset] ^= 1
        dispatch(metal, directory, fixture, 1, 1, [key], [])
        fixture[offset] ^= 1
    print("Four full-address negative controls passed")


def field_cases():
    # Preserve the raw representations of p and p+1. host.limbs would
    # reduce them on the CPU, hiding a device canonicalization error.
    p = 2**255 - 19
    widths = [26, 25] * 5
    offsets = [sum(widths[:i]) for i in range(10)]

    def unpack(x):
        return [(x >> offset) % (1 << width) for offset, width in zip(offsets, widths)]

    values = [0, 1, 2, p - 2, p - 1, p, p + 1, 2**255 - 1]
    values.extend((1 << offset) - 1 for offset in offsets[1:])
    values.extend([1 << i for i in (25, 51, 64, 127, 192, 254)])
    inputs = [unpack(x) for x in values]
    for i, width in enumerate(widths):
        loose = unpack(2**255 - 1)
        loose[i] = 1 << width
        inputs.append(loose)
        values.append(2**255 - 1 + (1 << offsets[i]))
    rows, expected = [], [[] for _ in range(8)]
    for i, (x, limbs) in enumerate(zip(values, inputs, strict=True)):
        y = [p - 1, 1, 2, 2**255 - 1, p + 1, 1 << 254][i % 6]
        rows.append(limbs + unpack(y))
        for result, value in zip(expected, [x, y, x + y, x - y, y - x, x * y, x * x, pow(y, -1, p)],
                                 strict=True):
            result.append((value % p).to_bytes(32, "little"))
    require(len(rows) == 33, "unexpected field test geometry")
    return rows, [key for step in expected for key in step]


def field_checks(metal, directory):
    rows, expected = field_cases()
    helpers, sep, _ = (HERE / "walk.metal").read_text().partition("kernel void walk(")
    require(sep, "missing field helper section")
    table = ",\n".join("{" + ",".join(map(str, row)) + "}" for row in rows)
    source = directory / "field.metal"
    source.write_text(helpers + "constant uint pairs[33][20] = {\n" + table + "\n};\n"
                      + (HERE / "field_checks.metal").read_text())
    fixture = host.encode_fixture(33, "f", "c")
    output = public_audit(metal, directory, fixture, source, 8)
    check_report(output.splitlines(), fixture, 33, 8, expected * 2, [])
    print("264 field outputs including unreduced values and loose carries matched twice")


def rejected(metal, path, source, batch, mode, error):
    result = subprocess.run([metal, path, source, mode, str(batch)], stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=30)
    require(result.returncode == 1 and not result.stdout and error in result.stderr,
            f"{source.stem} control did not fail cleanly")


def invalid_batches(metal, directory):
    # Inject faults only in temporary copies of the shader. The host still
    # receives an approved public fixture and must discard the whole result.
    path = directory / "control.bin"
    path.write_bytes(host.encode_fixture(33, "f", "c"))
    original = (HERE / "walk.metal").read_text()
    for label, anchor, fault, mode in [
        ("zero-first", "den[j] = sub(Z, Y);",
         "if (tid == 0 && j == 0) den[j] = fe{};", "audit"),
        ("zero-middle", "den[j] = sub(Z, Y);",
         "if (tid == 16 && j == 4) den[j] = sub(Y, Y);", "audit"),
        ("zero-last", "den[j] = sub(Z, Y);",
         "if (tid == 32 && launch == 1 && j == G - 1) den[j] = fe{};", "audit"),
        ("bad-inverse", "fe inv = invert(acc);",
         "if (tid == 2 && launch == 1) inv = add(inv, inv);", "audit"),
        ("zero-scale", "fe zProduct = Z;",
         "if (tid == 31) zProduct = sub(Z, Z);", "audit"),
        ("sticky", "den[j] = sub(Z, Y);",
         "if (tid == 32 && launch == 0 && j == 1) den[j] = fe{};", "0.000001"),
    ]:
        require(original.count(anchor) == 1, "batch control injection point changed")
        source = directory / f"{label}.metal"
        source.write_text(original.replace(anchor, anchor + "\n        " + fault))
        rejected(metal, path, source, 8, mode, "invalid or incomplete Metal batch")
    print("Zero denominators, invalid inverse, zero scale and persistent failure controls passed")


def invalid_reports(metal, directory):
    # Independent of the real kernels. Use one thread and write only two in-bounds
    # words. The remaining zero-initialized entries simulate duplicate coordinates.
    path = directory / "control.bin"
    path.write_bytes(host.encode_fixture(1, "f", "c"))
    for label, count, lane, progress, error in [
        ("overflow", 4097, 0, 1, "hit buffer overflow"),
        ("duplicate", 2, 0, 1, "invalid or duplicate GPU result"),
        ("invalid-lane", 1, 1, 1, "invalid or duplicate GPU result"),
        ("no-progress", 0, 0, 0, "incomplete Metal batch"),
    ]:
        source = directory / f"{label}.metal"
        source.write_text(f"""
            #include <metal_stdlib>
            using namespace metal;
            kernel void walk(device uint *out [[buffer(5)]], device uint *progress [[buffer(6)]]) {{
                for (uint k = 0; k < 8; ++k) out[k] = 0;
                progress[0] = {progress};
            }}
            kernel void hash(device uint *out [[buffer(2)]], uint t [[thread_position_in_grid]]) {{
                out[0] = {count};
                out[1] = {lane};
            }}
        """)
        rejected(metal, path, source, 1, "audit", error)
    print("Overflow, duplicate, out-of-range and missing progress rejected with empty stdout")


def grid(metal, cli, directory, lanes, batch):
    start, seed = host.public_fixture()
    golden = host.pinned(host.GOLDEN, host.GOLDEN_SHA256)

    def inspect(index):
        # Only these two small public grids use the CLI. A file belongs to one invocation.
        path = directory / f"public-{index}"
        raw = (start + 8 * index).to_bytes(32, "little") + seed
        path.write_bytes(raw)
        result = json.loads(run(cli, "--inspect", path, "--json"))
        require(result["status"] == "inspected" and path.read_bytes() == raw, "inspection failed")
        require(result["ed25519_public"] == golden["ed25519_public"], "signing key differs")
        if index == 0:
            require(result["address"] == golden["lxmf_address"], "reference disagrees with RNS")
        return bytes.fromhex(result["x25519_public"]), result["address"]

    count = lanes * batch * 2
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(inspect, range(count)))
    matches = []
    for index, (_, address) in enumerate(rows):
        if address.startswith("f") and address.endswith("c"):
            row, lane = divmod(index, lanes)
            launch, step = divmod(row, batch)
            matches.append(f"hit {lane} {launch} {step}")
    fixture = host.encode_fixture(lanes, "F", "c")
    dispatch(metal, directory, fixture, lanes, batch, [x for x, _ in rows], matches)
    print(f"{lanes} lanes x {batch} steps x 2 launches: {count} keys, {len(matches)} exact results")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metal_host", type=Path, help="trusted build of host.swift")
    parser.add_argument("cli", type=Path, help="trusted Go or Rust lxmf-vanity CLI")
    args = parser.parse_args()
    metal, cli = args.metal_host.resolve(), args.cli.resolve()
    try:
        with tempfile.TemporaryDirectory(prefix="metal-public-") as tmp:
            directory = Path(tmp)
            pins = "public-fixtures.sha256"
            (directory / pins).write_bytes((HERE / pins).read_bytes())
            field_checks(metal, directory)
            corpus(metal, directory)
            negative_controls(metal, directory)
            grid(metal, cli, directory, 33, 8)
            grid(metal, cli, directory, 4, 128)
            invalid_reports(metal, directory)
            invalid_batches(metal, directory)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Metal fixture audit failed: {error}\n")


if __name__ == "__main__":
    main()

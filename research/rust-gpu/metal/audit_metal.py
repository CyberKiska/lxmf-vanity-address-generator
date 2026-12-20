"""Run bounded known-answer tests of the unmodified Metal kernels on published test data."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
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


def dispatch(metal, directory, fixture, lanes, batch, keys, matches):
    path = directory / "fixture.bin"
    path.write_bytes(fixture)
    output = run(metal, path, HERE / "walk.metal", "audit", str(batch))
    check_report(output.splitlines(), fixture, lanes, batch, keys, matches)


def corpus(metal, directory):
    data = (host.GOLDEN.parent / "rns-identity-vectors.json").read_bytes().replace(b"\r\n", b"\n")
    require(hashlib.sha256(data).hexdigest() ==
            "b9b43ddb8cee387c97d1dc41e0aae7b1eb12a2dfbcfac1374975b30fa370f46f", "corpus changed")
    vectors = json.loads(data)["vectors"]
    require(len(vectors) == 131, "expected 131 vectors")
    for index, v in enumerate(vectors):
        private = bytes.fromhex(v["private"])
        scalar = int.from_bytes(private[:32], "little")
        # One lane, one step, one launch. This includes the largest clamped input.
        fixture = host.encode_fixture(scalar, private[32:], 1, v["address"], "")
        require(fixture[4:20] == b"\xff" * 16, "full-address mask required")
        require(struct.pack(">4I", *struct.unpack_from("<4I", fixture, 20)).hex() == v["address"],
                "address layout mismatch")
        try:
            dispatch(metal, directory, fixture, 1, 1, [bytes.fromhex(v["public"][:64])], ["hit 0 0 0"])
        except ValueError as e:
            raise ValueError(f"RNS vector {index}: {e}") from e
    print("131 RNS public keys and full destination comparisons passed")


def negative_controls(metal, directory):
    golden = json.loads(host.GOLDEN.read_bytes())
    fixture = bytearray(host.encode_fixture(*host.public_fixture(), 1, golden["lxmf_address"], ""))
    key = bytes.fromhex(golden["x25519_public"])
    for word in range(4):
        # Change one expected bit in each 32-bit address word, keeping the all-ones mask.
        offset = 20 + word * 4
        fixture[offset] ^= 1
        dispatch(metal, directory, fixture, 1, 1, [key], [])
        fixture[offset] ^= 1
    print("Four full-address negative controls passed")


def invalid_reports(metal, directory):
    # Independent of the real kernels. Use one thread and write only two in-bounds
    # words. The remaining zero-initialized entries simulate duplicate coordinates.
    path = directory / "control.bin"
    path.write_bytes(host.encode_fixture(*host.public_fixture(), 1, "f", "c"))
    for label, count, lane, error in [
        ("overflow", 4097, 0, "hit buffer overflow"),
        ("duplicate", 2, 0, "invalid or duplicate GPU result"),
        ("invalid-lane", 1, 1, "invalid or duplicate GPU result"),
    ]:
        source = directory / f"{label}.metal"
        source.write_text(f"""
            #include <metal_stdlib>
            using namespace metal;
            kernel void walk(device uint *out [[buffer(5)]], uint t [[thread_position_in_grid]]) {{
                for (uint k = 0; k < 8; ++k) out[k] = 0;
            }}
            kernel void hash(device uint *out [[buffer(2)]], uint t [[thread_position_in_grid]]) {{
                out[0] = {count};
                out[1] = {lane};
            }}
        """)
        result = subprocess.run([metal, path, source, "audit", "1"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=30)
        require(result.returncode == 1 and not result.stdout and error in result.stderr,
                f"{label} control did not fail cleanly")
    print("Overflow, duplicate and out-of-range device reports rejected with empty stdout")


def grid(metal, cli, directory, lanes, batch):
    start, seed = host.public_fixture()
    golden = json.loads(host.GOLDEN.read_bytes())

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
    fixture = host.encode_fixture(start, seed, lanes, "F", "c")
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
            corpus(metal, directory)
            negative_controls(metal, directory)
            grid(metal, cli, directory, 33, 8)
            grid(metal, cli, directory, 4, 128)
            invalid_reports(metal, directory)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Metal fixture audit failed: {error}\n")


if __name__ == "__main__":
    main()

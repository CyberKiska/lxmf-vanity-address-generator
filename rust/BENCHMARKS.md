# Rust search benchmarks

## Reproduce the comparison

The baseline is upstream `1a96c064fdd260caa5cad75ad566f7d25b776f9c`. Its `rust/`
tree is identical to v2.0.0. The measured code is `e9d598f`. Run from the repository
root with Python 3.12+ and the pinned Rust toolchain. Use the same compiler,
power mode and background load for both builds. Keep `RUSTFLAGS` and profile
overrides unset. No identities are written.

```sh
set -eu
export RUSTUP_TOOLCHAIN=1.101.0
tmp=$(mktemp -d)
for build in baseline candidate; do
    if [ "$build" = baseline ]; then rev=1a96c06; else rev=e9d598f; fi
    mkdir "$tmp/$build"
    git archive "$rev" rust LICENSE | tar -x -C "$tmp/$build"
    (cd "$tmp/$build/rust" && cargo build --locked --release -p lxmf-vanity-cli)
done
python3 scripts/bench_compare.py \
    --baseline "$tmp/baseline/rust/target/release/lxmf-vanity" \
    --candidate "$tmp/candidate/rust/target/release/lxmf-vanity" \
    --workers 1 16 --seconds 1.5 --pairs 8 --max-pairs 8 --pause 0.15 \
    --out "$tmp/runs.json"
```

- A uses `--benchmark` with the OS entropy source and no matcher.
- B exercises the matcher and attempt reservations with `--dry-run`, a 16-digit
  prefix of `f`s and a fixed cap estimated from a three-second baseline run.
  Both binaries must exit 4 with exactly that count. An accidental hit voids the run.
- Each cell discards one warm-up pair, then reverses order on alternating pairs.
  Rates are completed attempts divided by CLI search seconds. The ratio is the
  median of **paired** ratios. The interval is a percentile bootstrap of that median
  (10,000 resamples, seed 20261120). Wall ratios include process startup.
  The JSON also contains individual observations and executable SHA-256 hashes.
  The script's historical 0.95 regression and 1.20 goal labels are separate from
  the question of whether an interval includes 1.

## Local results, 2026-12-12

Apple M3 Max (12 performance and 4 efficiency cores), macOS 27.2.1 arm64,
rustc 1.100.1 (LLVM 23.1.5), battery power, normal power mode, desktop in use.
Short runs, heterogeneous cores and thermal scheduling limit the precision,
especially at 16 workers. No x86, Windows or Linux rate is inferred.

| Generator | Workload | Workers | Baseline/s | Candidate/s | Ratio | 95% CI | Wall ratio |
|---|---|---:|---:|---:|---:|---:|---:|
| segmented | A | 1 | 101,552 | 118,122 | 1.161 | 1.149–1.175 | 1.162 |
| segmented | B | 1 | 101,791 | 117,432 | 1.153 | 1.138–1.164 | 1.153 |
| segmented | A | 16 | 1,238,880 | 1,455,261 | 1.145 | 1.109–1.203 | 1.145 |
| segmented | B | 16 | 1,093,246 | 1,353,658 | 1.187 | 1.120–1.314 | 1.185 |
| independent | A | 1 | 49,501 | 56,485 | 1.142 | 1.123–1.159 | 1.142 |
| independent | B | 1 | 35,774 | 47,757 | 1.171 | 1.142–1.423 | 1.172 |
| independent | A | 16 | 541,975 | 633,757 | 1.145 | 1.060–1.250 | 1.145 |
| independent | B | 16 | 553,270 | 624,408 | 1.151 | 1.074–1.192 | 1.150 |

Across these short comparisons paired medians rose 14–19%. The intervals
describe these eight pairs only. No cell establishes a 20% improvement.

The independent single-worker B runs varied considerably (baseline
25,537–49,894/s, candidate 29,871–58,494/s). A separate repeat of just this
cell with the same binaries, 252,369 attempts per run, one discarded pair,
ten alternating pairs and a 0.3 s pause gave **50,420 → 57,690/s**, a paired
ratio of **1.145** (95% CI 1.138–1.152). The baseline calibration targeted
five seconds. To repeat with the same cap, call `measure` in
`scripts/bench_compare.py` with workload `"B"`, mode `"independent"`, one
worker and `n=252369` for each binary. Keep these pairs separate from the
short runs above.

### Small attempt caps

End-to-end medians in ms over 40 alternating pairs after two discarded pairs.
Use `--dry-run --prefix ffffffffffffffffffffffffffffffff --json` with the indicated
`--workers` and `--max-attempts`, capture both streams, time each process with
`time.perf_counter()` and check status `limited`, exit 4 and exact attempt count.
At a cap of one, just one worker has work. Initial reservations now happen in the
spawner. Other workers can still claim further batches, and all workers with
outstanding reservations are joined.

| Workers | Cap | Baseline | Candidate |
|---:|---:|---:|---:|
| 1 | 1 | 3.341 | 3.421 |
| 16 | 1 | 3.675 | 3.376 |
| 256 | 1 | 7.133 | 3.785 |
| 256 | 64 | 7.203 | 4.080 |
| 16 | 64 | 4.114 | 4.116 |
| 16 | 1,024 | 5.269 | 5.221 |

### Dependency update, 2026-12-16

Apple M1 (4 performance and 4 efficiency cores), macOS 27.2.1, mains power,
**not idle** (load average 3 to 12). Same procedure, `--workers 1 8 --pairs 6
--pause 1`. The baseline is `9adf579`. The candidate updates sha2 to 0.11.3 and
getrandom to 0.4.4, the latter on macOS from `getentropy` to `CCRandomGenerateBytes`.

| Generator | Workload | Workers | Baseline/s | Candidate/s | Ratio | 95% CI |
|---|---|---:|---:|---:|---:|---:|
| segmented | A | 1 | 89,566 | 90,114 | 1.008 | 1.000–1.016 |
| segmented | B | 1 | 89,734 | 89,461 | 0.993 | 0.985–1.002 |
| segmented | A | 8 | 461,595 | 462,699 | 1.001 | 0.998–1.015 |
| segmented | B | 8 | 461,641 | 462,642 | 1.002 | 0.986–1.006 |
| independent | A | 1 | 43,629 | 44,750 | 1.027 | 1.022–1.031 |
| independent | B | 1 | 43,770 | 44,837 | 1.023 | 1.008–1.031 |
| independent | A | 8 | 222,555 | 222,555 | 1.008 | 0.995–1.024 |
| independent | B | 8 | 222,191 | 220,553 | 0.989 | 0.984–1.012 |

No cell is slower. Independent mode reads entropy for every candidate and gains
about 2.5% with one worker. The same candidate with `SEED_BATCH = 64` on macOS
gave ratios of 0.990 to 1.010 against eight, and every interval but one
(segmented B with 8 workers, 1.005–1.113, after one slow baseline run) contains 1.

### Rust 1.101.0 and batched Ed25519 keys, 2026-12-30

Apple M1 (4 performance and 4 efficiency cores), macOS 27.2.1, **on battery, not idle**
(load average 5 to 13, mostly other processes). Same procedure, `--workers 1 8 --pairs 6
--pause 0.5 --seconds 1.5`, with rustc 1.101.0 for both builds. The baseline is `da1645e`, the
v2.0.2 code with the new toolchain pin. The candidate is `a5c05b8`, the v2.0.3 code before the
version change. It computes the Ed25519 public keys of each seed refill together and shares one
field inversion (`compress_batch`).

| Generator | Workload | Workers | Baseline/s | Candidate/s | Ratio | 95% CI |
|---|---|---:|---:|---:|---:|---:|
| segmented | A | 1 | 88,364 | 118,024 | 1.335 | 1.304–1.340 |
| segmented | B | 1 | 88,383 | 117,232 | 1.326 | 1.313–1.352 |
| segmented | A | 8 | 440,810 | 574,749 | 1.310 | 1.295–1.377 |
| segmented | B | 8 | 434,140 | 548,427 | 1.263 | 1.221–1.288 |
| independent | A | 1 | 44,226 | 44,237 | 1.000 | 1.000–1.001 |
| independent | B | 1 | 44,084 | 44,074 | 1.000 | 0.999–1.005 |
| independent | A | 8 | 145,614 | 120,042 | 0.801 | 0.615–1.253 |
| independent | B | 8 | 198,721 | 210,852 | 1.057 | 1.007–1.158 |

The candidate was faster in all six pairs of every segmented cell. Independent mode runs the
same code in both builds. Its one-worker cells are 1.000, and its eight-worker cells show the
background load: rates are far below the idle 222K above, and one interval spans 0.6 to 1.3.
The isolated cost per key agrees: the timing tool measured 11.0 µs through `SigningKey` and
65.3 µs for a batch of eight (8.2 µs per key), ×1.35. A research run of the same patch on a
two-vCPU GitHub Codespaces Xeon Platinum 8370C (x86-64, rustc 1.100.1, batches of 64) gave ×1.29
with one worker and ×1.19 with two.

For the toolchain alone, v2.0.2 built with rustc 1.100.1 was compared with `da1645e` built with
1.101.0 (`--pairs 4 --seconds 1`). With one worker the ratios were 1.000 (0.994–1.001) and 0.998
(0.987–1.002) for segmented A and B, and 1.000 (0.897–1.053) and 0.997 (0.993–1.004) for
independent A and B. Load dominated the eight-worker cells. A first run gave segmented B 0.884
(0.798–0.998). A repeat with eight pairs at load average 11 to 17 gave 0.983, 1.010, 1.047 and
1.060, with intervals between 0.73 and 1.20. No consistent difference appeared. Repeat eight
workers on an idle machine.

The [earlier note on batch compression](#experiments-outside-the-cli) listed what shipping it
would need:

- **APIs:** curve25519-dalek 5.1.0, already locked, becomes a direct dependency. ed25519-dalek
  enables `hazmat` for the expanded secret key.
- **Storage:** one array of `SEED_BATCH` points during a refill, 1.25 KiB on macOS and 10 KiB
  elsewhere, zeroized afterwards. The public keys take 32 bytes per waiting seed and are wiped
  with the segment.
- **Cancellation latency:** workers check the stop flag before each candidate, and a refill
  candidate now derives the whole batch first. That adds about 65 µs on the M1 (8 keys) and,
  from the Xeon timings, about 0.85 ms for 64 keys.
- **Startup and winner checks:** unchanged. A winner is re-derived through `SigningKey` before
  it is saved, so a wrong batched key would stop the save instead of writing a wrong identity.
  The startup self-test covers the single derivation. Unit tests cover the batch across partial
  batches and segment boundaries.
- **Batch size:** a batch of 64 costs about 4% less per key than 8 on the M1 in isolation.
  macOS keeps 8 so that fewer seeds wait in memory.

## Which changes matter?

A preliminary one-worker screen varied one setting at a time on the baseline.
These are medians of three 500 ms `--benchmark` runs in each mode, rotating
build order. Small differences here are inconclusive. Rebuild the baseline
as above in a scratch directory with the indicated change per row.

| Build | Segmented/s | Independent/s |
|---|---:|---:|
| Baseline | 102,694 | 49,901 |
| `--features subtle/core_hint_black_box` | 117,222 | 57,469 |
| `RUSTFLAGS=-Ctarget-cpu=native` | 101,598 | 49,421 |
| Portable fallbacks from the Rust CI job | 96,804 | 48,717 |
| `CARGO_PROFILE_RELEASE_LTO=thin` | 104,326 | 50,894 |
| `CARGO_PROFILE_RELEASE_OPT_LEVEL=2` | 100,914 | 49,924 |
| `SEED_BATCH = 1` in `core/src/generator.rs` | 92,761 | 50,271 |
| `SEED_BATCH = 8` | 101,728 | 50,347 |

The largest gain came from enabling the existing [subtle 2.6.1 feature](https://docs.rs/subtle/2.6.1/src/subtle/lib.rs.html).
The fixed-base lookup still scans the table. Choice conversions use the inline
barrier instead of calling a separate function throughout the scan. The compiler
can change this behavior. [Rust's optimization hint](https://doc.rust-lang.org/std/hint/fn.black_box.html)
has no constant-time guarantee. Recheck generated code and timing as described
in [the review record](SECURITY-REVIEW.md) on compiler or feature changes.
Keep the stock Dalek and SHA backend dispatch, release profile and portable
CPU target. The fixed-base path uses the precomputed table. Forcing AVX2 for
unrelated operations would not turn that path into a multi-key SIMD kernel.

On macOS [getrandom 0.4.3](https://docs.rs/getrandom/0.4.3/src/getrandom/backends/getentropy.rs.html)
split reads at 256 bytes. Holding eight seeds instead of 64 saved 1,792 bytes
of seed storage per worker (28 KiB at 16 workers) without increasing the number
of system calls per full batch. getrandom 0.4.4 fills any length with one
`CCRandomGenerateBytes` call, and eight seeds still measure the same as 64
(see [the dependency update](#dependency-update-2026-12-16)). At most seven
unused seeds wait after a successful refill on macOS. Other platforms keep 64 slots. There are no new
per-attempt allocations or independent-mode prefetches. Drop clears the seeds
and uses the existing input and identity destructors.

## Experiments outside the CLI

The [standalone probe](../scripts/bench_crypto.rs) uses public deterministic inputs
and checks every key against SigningKey before measuring. Run it separately
after building the baseline. The disposable manifest exposes the low-level
APIs for comparison only. Its lock starts as a copy so Cargo can reuse the
exact transitive versions offline. It leaves the workspace and lock untouched.

```sh
set -eu
export RUSTUP_TOOLCHAIN=1.101.0
lab=$(mktemp -d)
mkdir "$lab/src"
cp scripts/bench_crypto.rs "$lab/src/main.rs"
cp rust/Cargo.lock "$lab/"
cat > "$lab/Cargo.toml" <<'TOML'
[package]
name = "lxmf-probe"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
ed25519-dalek = { version = "=3.0.0", features = ["hazmat"] }
curve25519-dalek = { version = "=5.1.0", default-features = false, features = ["precomputed-tables", "zeroize"] }
sha2 = "=0.11.3"
zeroize = "=1.9.2"
getrandom = "=0.4.4"
TOML
sed -n '/^\[profile.release\]/,$p' rust/Cargo.toml >> "$lab/Cargo.toml"
cargo run --release --offline --manifest-path "$lab/Cargo.toml"
```

Medians of five rounds on the same Mac, in ns per item. Each key trial uses
32,768 keys, each hash trial 1,048,576 pairs and each entropy trial 32,768
fills. The probe uses the **baseline** barrier.

| Operation | ns |
|---|---:|
| Ed25519 via SigningKey | 9,574 |
| Radix-32 table, excluding table setup | 9,676 |
| Batch compression, 2 / 4 / 8 points | 8,479 / 7,962 / 7,647 |
| Batch compression, 16 / 32 points | 7,472 / 7,442 |
| Both SHA-256 digests (64 then 26 bytes) | 80 |
| OS fill, 32 / 64 / 256 / 2,048 bytes | 1,057 / 1,058 / 1,089 / 8,844 |

- [Batch compression](https://docs.rs/curve25519-dalek/5.1.0/curve25519_dalek/edwards/struct.EdwardsPoint.html#method.compress_batch)
  amortizes one field inversion. v2.0.3 ships it; see
  [Rust 1.101.0 and batched Ed25519 keys](#rust-11010-and-batched-ed25519-keys-2026-12-30)
  for the end-to-end result and for how the items this note listed were handled.
- Radix-32 increases the constant-time table scan cost. The baseline table
  remains a good fit. Scalar walks cannot recover the required [Ed25519 seed](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.5)
  for a matching point. Recombining key pairs would reuse signing seeds.
- Public-only GPU hashing has little headroom. The two hashes cost under 1%
  of the isolated SigningKey time even before transfer or dispatch. A 32-byte
  X25519 prefix does not fill a SHA-256 block. Offloading the dominant curve
  work would put secret material in device buffers and require separate
  constant-access and erasure checks. No GPU performance was measured.

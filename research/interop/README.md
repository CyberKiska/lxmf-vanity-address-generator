# LXMF implementation and performance review

**2026-12-16 · Apple M1, eight logical CPUs · macOS 27.2.1 arm64**

Keep the Rust release profile, OS entropy source and library backend selection. Use four parallel
jobs for the public inspection suite on this machine. That reduced a full pass from **1.34 s to
0.50 s** while retaining all 262 process-level checks. Keep the Metal prototype out of the release.
Its timing and key lifecycle differ from the product's.

The checkout at `87dd8c2` contains Go and the Rust/Metal research prototypes. I used a separate
archive of [Rust v2.0.1 source at `8e68577`][tree] from the local `origin/main` ref.
The Go comparison uses the checked-out Go source with Go 1.27.5. These are local builds.
All new timings below measure verification. They give no estimate of vanity search throughput.

## Decisions and remaining assurance work

1. **Keep the existing identity derivation and save checks.** Retain the 64-byte input, the
   OS-only [entropy source][entropy], failure on incomplete reads, and the independent derivation
   from private bytes before publication. The [save routine][save] also checks the requested
   pattern before writing. [Readback][readback] checks the file identity, length, permissions and
   bytes. A speed comparison that skips these stages cannot establish end-to-end equivalence.
2. **Keep the research GPU path separate.** The [original prototype](https://github.com/CyberKiska/lxmf-vanity-address-generator/tree/87dd8c200675fafd16b68855d8ab24178acfe765/research/rust-gpu/metal)
   used a plaintext secret file and counted dispatched slots without checking every command's
   final status. The [subsequent Metal audit](../rust-gpu/metal/README.md) replaced those
   secrets with public fixtures and tested the new command checks. The historical timings exclude
   setup, host verification and persistence. Checking reported results alone cannot establish
   completeness. The alternative key sampling still needs a separate security assessment.
3. **Keep the release compiler and crypto defaults.** The [manifest][manifest] pins
   X25519/Ed25519 Dalek 3.0.0, SHA-2 0.11.3, getrandom 0.4.4 and zeroize 1.9.2. The lock
   resolves curve25519-dalek 5.1.0. Both M1 builds selected the serial curve backend in Cargo's
   build output. The fallback forces software SHA-2. This comparison cannot isolate SIMD gains.
   Native x86-64 SIMD execution remains unmeasured. The [earlier compiler screen][prior] also
   provides little evidence for changing the portable CPU target. Rust documents
   [`black_box` as a best-effort hint](https://doc.rust-lang.org/std/hint/fn.black_box.html).
   Recheck generated code and timing after compiler, feature or profile changes.
4. **Bound secret storage separately from test concurrency.** The [fixed seed array][seeds]
   reserves 256 bytes per worker on macOS and 2,048 elsewhere. At the 256-worker cap those
   arrays alone occupy 64 KiB and 512 KiB respectively. After using one seed from a full
   segmented refill, up to 7 or 63 unused seeds remain. Independent mode does no prefetch.
   These are capacity bounds, excluding the active identity, stack, provider and runtime copies.
   Keep the smaller macOS buffer. Require native measurements before changing other platforms.
   Preserve the [sidecar's up-front reservation and wiping][sidecar] when handling private exports.
5. **Automate the existing compiler comparison.** Run the [record checker][checker] on the
   macOS and Linux profiling targets when the lockfile, toolchain, features, secret-handling
   sources or profile changes. Require review of drift before accepting a new baseline.
   The [December dependency record][record] still lists independent sign-off as pending and
   omits a repeat of the Windows COFF review. The [rebuild comparison][rebuild] blocks a
   byte mismatch only for Linux amd64. Investigate other mismatches before relying on identical
   builds across all five targets.

## Protocol and reliability evidence

The [Reticulum identity format][rns] stores X25519 private bytes before the original Ed25519
seed. [RFC 7748 §5](https://www.rfc-editor.org/rfc/rfc7748.html#section-5) defines X25519
scalar decoding. [RFC 8032 §5.1.5](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5)
defines Ed25519 public-key generation from the seed. The application-specific checks also
cover [Reticulum destination construction][destination] and [LXMF delivery registration][lxmf].

| Check run | Observed result |
|---|---|
| [Rust corpus][corpus] and Go corpus | All 131 vectors passed, including key bytes, identity hashes, destinations, deterministic signatures and shared secrets. Both Rust backend configurations passed. |
| RNS 1.6.2 with LXMF 1.3.2 | PyCA 51.0.1 and the internal provider each matched all 131 vectors. The oracle exercised registration with network registration stubbed out and checked encryption round trips. |
| `rnid` import | Both providers accepted the binary file, URL-safe Base64 beginning with a hyphen, and Base32 for one published fixture. |
| [CLI inspection](inspect_corpus.py) | Go, Rust default and Rust fallback passed both encodings for each vector. Of 131 raw inputs, 129 required a warning. The check compares exact JSON and stderr, file bytes, mode, file ID, modification time and final directory entries. |
| Rust regression tests | 24 CLI tests and two corpus tests passed on each backend. Another 20 core and 144 CLI tests passed on the default build, including entropy errors, wiping, output faults and recovery. |
| Compiler and dependency checks | The recorded instruction patterns matched on macOS arm64 and Linux GNU and musl for x86-64 and arm64. The five-target dependency allowlist and third-party inventory passed. |

The four Linux checks used cross-built profiling images. GNU checks use the project's partial
link procedure. Matching patterns cannot prove constant-time execution or full memory erasure.
No native Linux or Windows execution, new side-channel timing assessment, release attestation
verification or independent release approval was performed.

## Measurements

[Raw samples, build identifiers and wheel hashes](measurements.json) accompany this review.
The pinned toolchain was rustc 1.100.1 with LLVM 23.1.5, Cargo 1.100.1 and Python 3.12.16.

### Full CLI inspection

One pass starts 262 CLI processes, each with a separate public fixture. The timer includes
process launch, thread pool lifetime, input checks and result validation. Setup and compilation
are outside it. After one warm-up per job count, six measured passes alternated ascending and
descending job order. All samples are retained.

| Concurrent jobs | Median ms | Range ms | Median paired speedup |
|---:|---:|---:|---:|
| 1 | 1,344 | 1,198–2,544 | 1.00× |
| 2 | 694 | 639–1,182 | 1.97× |
| 4 | 505 | 484–811 | 2.63× |
| 8 | 531 | 489–769 | 2.50× |

Speedup is the median of each round's one-job time divided by the corresponding parallel
time. Four and eight overlap substantially. Four uses fewer concurrent processes and had
the lowest observed median. The first measured round was slower at every job count.

### Rust backend and compiler comparison

[The comparison](compare_corpus.py) builds only the public-vector integration test.
Each process checks 131 vectors in one test. It omits the CLI's file and output paths.
Each build gets three warm-ups, followed by all 24 permutations of the four builds in
deterministically shuffled order. Each variant appears six times in each position.

| Test build | Test executable bytes | Median ms | Median paired time vs default |
|---|---:|---:|---:|
| Default, fat LTO, one codegen unit | 901,232 | 28.28 | 1.000× |
| Serial curve and software SHA-2 | 917,744 | 28.53 | 1.010× |
| Optimize for size (`s`) | 835,184 | 36.79 | 1.304× |
| Thin LTO | 951,568 | 28.64 | 1.020× |

The size setting saved 7.3% of the test executable and cost about 30% in paired elapsed
time. The other differences were small in this single-host run. Use the core test for
frequent protocol checks and retain the full inspection suite for file and output semantics.

## Reproduce from this research checkout

Use the pinned rustup toolchain, Python 3.12 and the locked crates. The first fetch needs
registry access if the cache is incomplete. The scripts accept a trusted workspace or CLI
and operate on the repository's public test vectors. Run from the repository root.

```sh
set -eu
work=$(mktemp -d)
git archive 8e6857772fde3ceb835000e3612663e23149ae12 | tar -x -C "$work"
export PATH="$(dirname "$(rustup which --toolchain 1.100.1 rustc)"):$PATH"
(
  cd "$work/rust"
  cargo fetch --locked --target aarch64-apple-darwin
  cargo build --frozen --release -p lxmf-vanity-cli
)
python3.12 -I research/interop/inspect_corpus.py "$work/rust/target/release/lxmf-vanity" --jobs 1 2 4 8 --rounds 6
python3.12 -I research/interop/compare_corpus.py "$work/rust"
```

For reference checks, use the [repository installer][installer] in an isolated environment
with the versions in the measurement file. From the extracted archive run
`python3 -I scripts/gen_rust_test_vectors.py --check`, then run
`python3 -I scripts/rns_compatibility_oracle.py --checks core --lxmf required --provider pyca --check testdata/rns-identity-vectors.json`
and repeat with `--provider internal`. The [review procedure][procedure] describes the separate
profiling checks and their toolchain requirements.

[tree]: https://github.com/CyberKiska/lxmf-vanity-address-generator/tree/8e6857772fde3ceb835000e3612663e23149ae12
[entropy]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/cli/src/os_entropy.rs#L1-L20
[save]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/cli/src/output/save.rs#L113-L159
[readback]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/cli/src/output/mod.rs#L443-L470
[manifest]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/Cargo.toml#L18-L68
[prior]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/BENCHMARKS.md#L113-L148
[seeds]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/core/src/generator.rs#L109-L123
[sidecar]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/cli/src/sidecar.rs#L94-L124
[checker]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/scripts/check_asm_patterns.py
[record]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/SECURITY-REVIEW.md#L380-L416
[rebuild]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/.github/workflows/build-binaries.yml#L406-L444
[corpus]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/core/tests/corpus.rs#L82-L148
[installer]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/scripts/install_reference.py
[procedure]: https://github.com/CyberKiska/lxmf-vanity-address-generator/blob/8e6857772fde3ceb835000e3612663e23149ae12/rust/SECURITY-REVIEW.md#L39-L132
[rns]: https://github.com/markqvist/Reticulum/blob/master/RNS/Identity.py
[destination]: https://github.com/markqvist/Reticulum/blob/master/RNS/Destination.py
[lxmf]: https://github.com/markqvist/LXMF/blob/master/LXMF/LXMRouter.py

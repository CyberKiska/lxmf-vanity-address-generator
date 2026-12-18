# Rust and GPU throughput study (2026-11-19)

**2026-12-18 update.** The [Metal audit and reproduction instructions](metal/README.md)
supersede the original safety claims and setup commands. Use published fixtures only.
Old secret files are sensitive and incompatible. The Rust vector check now exchanges
only public fields. The rates below are historical.

Research prototypes only. Nothing here is part of the `lxmf-vanity` build, the
release artifacts or an approved generator. The walk generator is Track B
(decision O-4), and these prototypes depend on things outside the Go standard
library: Rust crates, Metal and Swift. Never use a benchmark identity.

## Results

Apple M1 (4 performance + 4 efficiency cores, 7-core GPU), macOS, Go 1.27.4,
Rust 1.100. Values are candidates per second.

| Implementation | 1 worker | 4 | 8 |
|---|---|---|---|
| Go segmented (current default), `--benchmark` | 59.7K | 208K | 281K |
| Rust segmented (ed25519-dalek 3, sha2 0.11) | 76.1K | 259K | 379K |
| Rust walk (curve25519-dalek 5, batch 1024) | 2.88M | 9.73M | 14.3M |
| Metal walk, whole 7-core GPU, batch 128 | | | 45.7M |

- **Language:** the same algorithm in Rust runs 1.24–1.35× faster than Go. On the walk generator the two are at parity with the Go walk prototype from the September audit (about 13M per second with 8 workers).
- **Where a walk candidate's time goes (one core, Rust):** about 90 ns for three SHA-256 blocks and about 250 ns for the curve work.
- **Where the GPU's time goes:** the walk kernel alone reaches about 72M per second and the hash kernel alone about 124M per second. On the GPU, explicit unrolling of every fixed loop and keeping SHA-256 state in registers mattered most.
- **Other GPUs:** no comparable native measurements are available.

## GPU trust boundary

Setup now uses a fixed public Reticulum fixture. Python prepares raw projective states and
the GPU reports coordinates. Verifying the reported coordinates on the CPU cannot establish
that all matches were returned. Keep real secrets away from these prototype interfaces.

## Historical correctness checks

- Every GPU match was re-derived on the CPU, roughly 2,300 in total, with 0 failures. The first GPU public keys were also compared with the CPU's.
- A one-hex-digit pattern over 117M candidates gave a hit rate of 1.0004× the expected value.
- Walked keys from Rust (`walkcheck`) agree with direct X25519. The original `gocheck` confirmed the Rust walk vectors and GPU matches with `crypto/ecdh` and `crypto/ed25519`.

## Reproduce

Run the Go baseline from the repository root:

```bash
make build && ./lxmf-vanity --benchmark 8s --workers 8
```

Rust:

```bash
cd research/rust-gpu/rust
RUSTFLAGS="-C target-cpu=native" cargo build --release
./target/release/rustbench segmented 8 8                # mode, workers, seconds
./target/release/rustbench walk 8 8
./target/release/rustbench walkcheck 1 3                # asserts walked keys equal direct X25519
./target/release/rustbench split                        # hash vs curve cost per candidate
./target/release/rustbench vector | xargs go run ../gocheck
```

For macOS, follow the [bounded Metal checks](metal/README.md#reproduce-the-bounded-checks).
The verifier rejects old reports. Avoid piping its output to a filter that hides failure status.

## Not done

- **x86 CPUs:** not measured. AVX-512 IFMA or multi-lane SHA-256 could change the Rust vs Go picture there.
- **Other GPUs:** NVIDIA and AMD not measured; no CUDA, HIP or Vulkan port.
- **Curve-math optimisations:** not tried. A Montgomery-affine table walk needs about 6 field multiplications per candidate instead of about 11, and a dedicated squaring routine would speed up the inversion.
- **GPU edge case:** a zero denominator in a batch is not handled. A bad state can affect multiple outputs.

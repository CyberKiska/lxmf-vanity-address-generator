# Rust and GPU throughput study (2026-11-19)

Research prototypes only. Nothing here is part of the `lxmf-vanity` build, the
release artifacts or an approved generator. The walk generator is Track B
(decision O-4), and these prototypes depend on things outside the Go standard
library: Rust crates, Metal and Swift. Every identity they produce is a
disposable benchmark key. Never use one, and do not commit the `*.secret` files
written by `host.py setup`.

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
- **Other GPUs (estimates, not measured):** an RTX 4090 should reach about 2–4G per second. This scales the M1 result by hashcat SHA-256 ratios: about 21 GH/s on the RTX 4090 against about 0.26 GH/s for an M1 7-core GPU, extrapolated from the M1 Ultra.

## Design of the GPU prototype

The host (`host.py`, Python standard library only) draws `k0` and the Ed25519
seed and keeps them. The GPU receives only public data:

- the starting points `(k0 + 8t)·B`;
- the step `T·[8]B`;
- the Ed25519 public key and the pattern.

It returns `(thread, launch, step)` indices. The host recomputes each match's key
as `k0 + 8n` and checks it on the CPU. A GPU memory leak, a faulty driver or a bit
flip therefore cannot expose a key. At worst it can cause a missed match or a
rejected false match.

## Correctness checks run

- Every GPU match was re-derived on the CPU, roughly 2,300 in total, with 0 failures. The first GPU public keys were also compared with the CPU's.
- A one-hex-digit pattern over 117M candidates gave a hit rate of 1.0004× the expected value.
- Walked keys from Rust (`walkcheck`) agree with direct X25519. `gocheck` confirms the Rust walk vectors and GPU matches with `crypto/ecdh` and `crypto/ed25519`.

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

Metal (macOS):

```bash
cd research/rust-gpu/metal
swiftc -O host.swift -o host
python3 -I host.py setup run.bin run.secret 32768 cafeb   # threads, prefix [postfix]
./host run.bin walk.metal 10 128 > run.out                # seconds, batch; optional: ec | hash
python3 -I host.py verify run.secret 128 < run.out
python3 -I host.py verify run.secret 128 < run.out | awk '/^first/{print $2, $3, $4, $5}' | xargs go run ../gocheck
```

## Not done

- **x86 CPUs:** not measured. AVX-512 IFMA or multi-lane SHA-256 could change the Rust vs Go picture there.
- **Other GPUs:** NVIDIA and AMD not measured; no CUDA, HIP or Vulkan port.
- **Curve-math optimisations:** not tried. A Montgomery-affine table walk needs about 6 field multiplications per candidate instead of about 11, and a dedicated squaring routine would speed up the inversion.
- **GPU edge case:** a zero denominator in a batch is not handled. With probability about 2^-250 it would cause false negatives for that batch.

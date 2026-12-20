# Metal conformance and production readiness

**Decision on 2026-12-18 — research only.** The M1 produced the expected results on all
tested public cases. Keep this code out of identity generation. The experiment uses a
published key pair, shares signing authority across a run, and lacks a reviewed secret
lifecycle and a reliable way to detect every omitted result on arbitrary workloads.
Anyone can reconstruct the fixture keys. Never import them as an identity.

The conformance tests used a clean archive of `cf51ec1` on Apple M1, macOS 27.2.1 arm64,
Swift 6.4.2, Python 3.12.16 and Go 1.27.5. The [shader](walk.metal) itself is unchanged.
Its SHA-256 in that archive was
`330b97fbc867c478f40fb0f76db4a3e67875c8554713ce033d6ff25e550b9259`.

## Evidence

| Test | Result |
|---|---|
| [Python reference](test_host.py) | All 131 raw inputs produced the pinned private encodings, public keys and LXMF destinations. Tests also checked pattern boundaries, changed fixtures, rejected reports and file handling. |
| [Native Metal](audit_metal.py) | All 131 X25519 public keys and full 128-bit destination comparisons passed. Each input used one lane, step and launch, including the largest clamped scalar. Changing one expected bit in each of the four address words produced four correct rejections. |
| 33 lanes × 8 steps × 2 launches | All 528 public keys matched Go. The host returned exactly the three expected records. This geometry crosses the observed 32-thread SIMD width. |
| 4 lanes × 128 steps × 2 launches | All 1,024 public keys matched Go. All four expected records appeared once. |
| Ordinary timed path | One short 32-lane run completed eight launches and 2,048 slots. The verifier checked four debug keys and all four reported records. The duration determines launch count, so this check covers reported records only. |
| Additional synthetic report checks | Single-thread test shaders simulated overflow, duplicate records and an out-of-range lane. The same Swift host rejected each with exit 1 and empty stdout. These tests exercise the host's error handling independently of the real kernels. |
| [Rust vector](../rust/tests/vector.rs) and [Go checker](../gocheck/main.go) | The public keys and address agreed. Go rejected one change to each field and the old four-argument form. |

Both Swift `-O` and `-Onone` builds passed the native audit. The latter ran with
[Metal API validation](https://developer.apple.com/documentation/xcode/validating-your-apps-metal-api-usage)
requested. Both used the same shader compiler settings. Only the Swift compiler profile
changed. The [CPU comparison](../../interop/README.md) covers other Rust backends, compiler
settings, and actual RNS and LXMF imports. The GPU itself never signs, decrypts or imports
a private identity.

For the two grids, Go inspected every public fixture file independently. The audit copies
each complete GPU public-key buffer back after the command finishes and compares a SHA-256
digest of those bytes in device order with the Go-derived reference. It compares matching
coordinates as a multiset, preserving multiplicity while allowing arbitrary arrival order.
The grid tests compare selected matches. The single-lane tests check all address bits.
A successful finite test set cannot prove arithmetic correctness for every input.

## Protocol and trust boundaries

- [RFC 7748 §5](https://www.rfc-editor.org/rfc/rfc7748.html#section-5) defines X25519
  input decoding. [RFC 8032 §5.1.5](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.5)
  derives the Ed25519 public key from the original seed. Reticulum stores the 32-byte
  X25519 input followed by the 32-byte signing seed. The experiment checks public outputs.
  Neither standard validates the experiment's related-key sampling policy.
- [Reticulum](https://github.com/markqvist/Reticulum/blob/master/RNS/Identity.py)
  places the X25519 public key first. Its identity hash and the final
  [destination](https://github.com/markqvist/Reticulum/blob/master/RNS/Destination.py)
  use the first 16 digest bytes. The [LXMF delivery name](https://github.com/markqvist/LXMF/blob/master/LXMF/LXMRouter.py)
  contributes ten name-hash bytes. The pinned golden destination is
  `fae321c442e3c9bdcd7a3e79d850e03c`.
- [Setup](host.py) now uses the pinned public fixture. The second output is a JSON
  description with a fixture identifier, lane count and pattern. Both output names must
  be new. Old secret files and untagged setup files are refused. Previously written
  files remain sensitive. The Rust diagnostic now emits only two public keys and an
  address. The verifier never prints input lines, scalars or seeds.
- The device still receives raw projective coordinates computed with variable-time
  Python arithmetic. They are reproducible public data **only for the pinned fixtures**.
  The format tag distinguishes versions. The digest binds results to the expected data
  and catches accidental mixing. Neither authenticates an untrusted host, file or shader.
  Use trusted local builds and inputs. Metal's [private storage mode](https://developer.apple.com/documentation/metal/choosing-a-resource-storage-mode-for-apple-gpus)
  controls resource access and provides no cryptographic key protection.

## Reliability and memory

[Swift](host.swift) checks file type, size, lane count, batch size, device
[buffer limits](https://developer.apple.com/documentation/metal/mtldevice/maxbufferlength),
pipeline availability and allocation results. It uses a monotonic timer and checks each
[command buffer's final status](https://developer.apple.com/documentation/metal/mtlcommandbuffer/status)
after waiting. A failed command, duplicate record, out-of-range coordinate or result count
over 4,096 invalidates the run. Total slots stay within a 32-bit counter even if every
slot reports a result. The isolated hash stage uses initialized synthetic data.
Single-stage diagnostics go to stderr and cannot pass full verification.

The host accepts 1–32,768 lanes and 1–128 steps. At the largest recorded geometry the
explicit GPU buffers include 128 MiB of public keys and 5 MiB of point state, plus
456 parameter bytes, 49,156 result bytes and 128 debug bytes. These are requested lengths.
They exclude driver allocation overhead and shader scratch space. Only fixed tests allocate a
readback buffer. The compiler may spill temporary arrays. SIMD width alone says little
about occupancy or memory pressure.

### Python public fixture serialization

The old host retained Python integers for all limbs plus a transposed list. Packed 32-bit
columns cut median peak process RSS from **102.6 MiB to 37.9 MiB**. Median setup elapsed
time fell from **677 ms to 483 ms**. This measures CPU fixture preparation only.

| Alternating trial | Before ms | Packed ms | Before peak bytes | Packed peak bytes |
|---:|---:|---:|---:|---:|
| 1 | 658.0 | 474.9 | 107675648 | 39698432 |
| 2 | 646.7 | 476.8 | 107626496 | 39354368 |
| 3 | 645.0 | 471.9 | 107610112 | 39731200 |
| 4 | 707.5 | 489.3 | 107544576 | 38780928 |
| 5 | 696.4 | 519.3 | 107692032 | 39763968 |
| 6 | 710.6 | 517.0 | 107446272 | 39895040 |

One warm-up pair was discarded. Each observation used a fresh Python process.
Compare `db8551e` with `f0aec0d`. Time `encode_fixture(*public_fixture(), 32768, "f", "c")`
with `time.perf_counter_ns()` after imports. Read `resource.getrusage(resource.RUSAGE_SELF).ru_maxrss`
on macOS. Every 5,243,344-byte output had the same digest, pinned in the regression test.

## Open production requirements

1. **Sampling and secrets.** Obtain independent review of the distribution, independence
   requirements and lifetime of related keys. Two outputs from one run would share signing
   authority. Keep all secret processing within a reviewed CPU cryptographic provider.
   Require independent OS entropy, retirement on every exit, no reuse after retry or
   snapshot restore, and no more than one published identity from related state. A production
   interface must exclude private material and secret-derived intermediate representations
   from device buffers, temporary files, logs and process arguments.
2. **Arithmetic.** Independently verify field bounds, carries, canonical encoding, exceptional
   inputs and batch inversion. The present kernel has no explicit invalid-batch indication
   for a zero denominator. A single bad state can affect several outputs. Require explicit
   rejection of invalid batches and tests on each device and compiler combination.
3. **Completeness and failure.** Define how to account for omitted work and independently
   validate coverage. The ordinary verifier checks supplied records and the first known
   result. It cannot detect all omitted records. Exercise device loss, timeout, cancellation,
   allocation failure, counter limits and partial completion before accepting any output.
   [Waiting for completion](https://developer.apple.com/documentation/metal/mtlcommandbuffer/waituntilcompleted())
   can block. This audit did not induce a real device loss or certify a recovery deadline.
4. **Acceptance and persistence.** Re-derive through the trusted implementation, check the
   complete identity and pattern, and require the release CLI's protected publication,
   verified readback and recovery semantics. The benchmark cannot save a usable identity.
5. **Qualification.** Repeat functional, resource and long-duration reliability tests on
   native supported hardware, including a second Apple GPU family. Require reviewed build
   provenance and release sign-off. No CUDA, HIP, Vulkan, Windows or native x86-64 GPU
   measurements were obtained. Cross-vendor projections from unrelated hash rates are
   insufficient for a release decision.

## Reproduce the bounded checks

From the research branch root on Apple Silicon with Xcode, Swift, Python 3.12 and Go installed,
use a trusted local device. The first test suite includes Swift input rejections without
submitting any Metal commands. The second requires Metal and fails if it is unavailable.

```sh
set -eu
work=$(mktemp -d)
metal=research/rust-gpu/metal
go build -buildvcs=false -o "$work/inspect" .
swiftc -O -swift-version 6 -warnings-as-errors "$metal/host.swift" -o "$work/host"
METAL_HOST="$work/host" python3.12 -I -B "$metal/test_host.py" -v
python3.12 -I -B "$metal/audit_metal.py" "$work/host" "$work/inspect"
swiftc -Onone -swift-version 6 -warnings-as-errors "$metal/host.swift" -o "$work/host-debug"
MTL_DEBUG_LAYER=1 python3.12 -I -B "$metal/audit_metal.py" "$work/host-debug" "$work/inspect"
```

For a short smoke test of the ordinary report and verifier in the same shell, keep stdout
separate from stderr and check each command's exit status.

```sh
python3.12 -I -B "$metal/host.py" setup "$work/test.bin" "$work/test.json" 32 f c
"$work/host" "$work/test.bin" "$metal/walk.metal" 0.0005 8 > "$work/report"
python3.12 -I -B "$metal/host.py" verify "$work/test.json" 8 < "$work/report"
```

# Metal conformance and production readiness

**Decision on 2026-12-18 — research only.** The M1 produced the expected results on all
tested public cases. Keep this code out of identity generation. The experiment uses a
published key pair, shares signing authority across a run, and lacks a reviewed secret
lifecycle and a reliable way to detect every omitted result on arbitrary workloads.
Anyone can reconstruct the fixture keys. Never import them as an identity.

The current checks used a clean archive of `2f1cfe6` on Apple M1, macOS 27.2.1 arm64,
Swift 6.4.2, Python 3.12.16 and Go 1.27.5. The [shader](walk.metal) SHA-256 was
`0bfcb41a05a632cae9612f3b1f3e42a1037606b25f853c837d7e71eacf0e4161`.
Earlier throughput and memory measurements predate the per-lane checks.

## Evidence

| Test | Result |
|---|---|
| [Python reference](test_host.py) | All 131 raw inputs produced the pinned private encodings, public keys and LXMF destinations. Tests also checked pattern boundaries, changed fixtures, rejected reports and file handling. |
| [Field checks](field_checks.metal) | Two launches each matched 264 expected outputs computed with Python integers. The 33 input pairs cover zero, p − 1, p, p + 1, 2²⁵⁵ − 1 and a carry from every limb. Operations include encoding, addition, subtraction in both orders, multiplication, squaring and inversion of nonzero values. |
| [Native Metal](audit_metal.py) | All 131 X25519 public keys and full 128-bit destination comparisons passed. Each input used one lane, step and launch, including the largest clamped scalar. Changing one expected bit in each of the four address words produced four correct rejections. |
| 33 lanes × 8 steps × 2 launches | All 528 public keys matched both CPU references. The host returned exactly the three expected records. This geometry crosses the observed 32-thread SIMD width. |
| 4 lanes × 128 steps × 2 launches | All 1,024 public keys matched both CPU references. All four expected records appeared once. |
| Ordinary timed path | One short 32-lane run completed eight launches and 2,048 slots. The verifier checked four debug keys and all four reported records. The duration determines launch count, so this check covers reported records only. |
| Injected failures | Temporary shader copies forced a zero denominator at the first, middle and last step, a bad inverse, a zero scale and a first-launch error followed by more timed work. These and four synthetic report faults (overflow, duplicates, invalid lane, missing progress) returned exit 1 with empty stdout. |
| Recovery | Offline tests exercised a missing callback, late notification, error states, one fresh process after a timeout, repeated failure and rejection of partial output. No physical device was disconnected or reset. |
| Earlier [Rust vector](../rust/tests/vector.rs) and [Go checker](../gocheck/main.go) | At `cf51ec1` the public keys and address agreed. Go rejected one change to each field and the old four-argument form. |

Both Swift `-O` and `-Onone` builds passed the native audit. The latter ran with
[Metal API validation](https://developer.apple.com/documentation/xcode/validating-your-apps-metal-api-usage)
requested. Both used the same shader compiler settings. Go supplied the grid reference
for the optimized build. A local Rust v2.0.2 build from `97fbbab` supplied it for the
debug build. The [CPU comparison](../../interop/README.md) covers other Rust backends, compiler
settings, and actual RNS and LXMF imports. The GPU itself never signs, decrypts or imports
a private identity.

For the two grids, the reference CLI inspected every public fixture file independently. The audit copies
each complete GPU public-key buffer back after the command finishes and compares a SHA-256
digest of those bytes in device order with the CPU reference. It compares matching
coordinates as a multiset, preserving multiplicity while allowing arbitrary arrival order.
The grid tests compare selected matches. The single-lane tests check all address bits.
A successful finite test set cannot prove arithmetic correctness for every input.

## Field arithmetic review

This source-level argument applies to the [shader](walk.metal) at `2f1cfe6`.
It assumes the pinned starting limbs, 32-bit unsigned `uint`, 64-bit unsigned
`ulong` and the specified order of carries. It covers the field helpers only.

- **Input bound.** Let Mᵢ be the maximum digit of limb i, alternating between
  2²⁶ − 1 and 2²⁵ − 1. Allow limb 1 an additional 2¹⁵ above M₁. All ten
  limbs are still below 2²⁶. The pinned point and step encodings start with
  no excess. Both carry paths below preserve this bound.
- **Addition and subtraction.** The subtraction constants are the ten digits
  of p = 2²⁵⁵ − 19 each multiplied by four. Even the smallest constant
  exceeds 2²⁶, so the subtraction cannot borrow below zero. Before propagation,
  each sum is below 5 × 2²⁶. Each incoming carry is below 16, keeping the
  running value below 2²⁹. Folding the top carry into limb 0 adds at most
  19 × 15. The extra carry to limb 1 is at most one.
- **Multiplication.** The bit offset of limb i is ⌈51i/2⌉. Combining two odd
  offsets contributes one extra bit, and wrapping ten limbs contributes
  a factor of 19 modulo p. The precomputed 19-fold digits fit below 2³¹.
  Each wide accumulator receives ten nonnegative terms and an incoming
  carry. The bound 10 × 38 × 2⁵² + 2³⁶ < 2⁶¹ implies the next carry is
  below 2³⁶ even for a 25-bit limb. The final fold into the masked low limb
  stays below 2²⁶ + 19 × 2³⁶ < 2⁴¹. After shifting it by 26 bits the excess
  in limb 1 is below 2¹⁵, so narrowing the limbs to 32 bits is safe.
- **Encoding.** After one ordinary carry the represented integer is at most
  2²⁵⁵ − 1 + 2²⁶. The second carry either normalizes the digits without a
  top carry or folds one top bit, leaving a value below 2²⁶ + 19 in that
  case. Adding 19 to the normalized value crosses bit 255 exactly for
  inputs at least p. Selecting the low 255 bits of that sum in this case
  gives the canonical residue. The eight output words use the little-endian
  offsets in the fixture tests.

The runtime inverse check is meaningful only if multiplication and encoding
are correct. The independent integer comparisons exercise both. The range
argument does not establish that every point update is correct, account for
corrupted device memory or qualify a particular compiler.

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
- The Python encoder accepts geometry, comparison settings and an optional corpus index.
  It has no caller-supplied key arguments. Before creating a device, Swift checks a
  compiled SHA-256 pin for the [catalog](public-fixtures.sha256) next to the shader.
  It then checks the exact setup bytes against that catalog. For the golden input only,
  bytes 4 through 35 may vary and must encode a valid prefix and suffix comparison.
  The 131 corpus entries bind the full setup including the destination. They are limited
  to one lane, one step and one launch in audit mode. A regression test rebuilds every
  catalog entry from the two pinned JSON files. Review any catalog change before
  changing the Swift pin.
- The device still receives raw projective coordinates computed with variable-time
  Python arithmetic. They are reproducible public data **only for the pinned fixtures**.
  Trust the local host and shader builds. The catalog checks the input, while the report
  digest binds the output to the complete setup. Neither checks the executing code.
  Metal's [private storage mode](https://developer.apple.com/documentation/metal/choosing-a-resource-storage-mode-for-apple-gpus)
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

Each lane checks that the batch denominator product times its inverse encodes as one
and that the product of the projective scales, including the next state, is nonzero.
The checks use canonical field encodings. Each lane must acknowledge consecutive
launches in its own progress word. An invalid word persists until the process exits.
The hash stage skips that lane. The host discards the **entire** run if any word is
invalid or incomplete. It reads progress after the last outstanding command finishes,
or after each synchronous audit launch. This adds field operations and 4 bytes per lane.
The checks reuse the same field implementation, so errors shared by computation and
validation remain possible. They do not establish curve membership or hash coverage.

The host registers a [completion handler](https://developer.apple.com/documentation/metal/mtlcommandbuffer/addcompletedhandler%28_%3A%29)
before each commit and gives that submission ten seconds on a monotonic clock.
A deadline expiring does not cancel GPU work. Discard the process and all its buffers.
Timeouts and supported device-removal errors return `EX_TEMPFAIL` (75).
Only the fixed public audit retries. It also enforces a 30-second subprocess timeout,
starts a fresh host at most once from the original bytes, and checks the new report
in full. A retry emits a diagnostic. An invalid batch, malformed report, missing
device or other terminal error stops the audit. Timed runs never retry. They have no
outer watchdog for a blocked driver call outside the completion wait.

Golden runs accept powers of two from 1 through 32,768 lanes, plus 31 and 33,
and 1–128 steps. Other lane counts have no approved catalog entry.
At the largest recorded geometry the
explicit GPU buffers include 128 MiB of public keys and 5 MiB of point state, plus
456 parameter bytes, 49,156 result bytes, 128 debug bytes and 128 KiB of progress.
These are requested lengths.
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
2. **Arithmetic.** Independently establish intermediate limb bounds, carry propagation,
   canonical encoding, point invariants and batch inversion correctness across all
   supported devices and compilers. The current known answers and runtime checks cover
   specific cases. They do not rule out silent arithmetic errors.
3. **Completeness and failure.** Define how to account for omitted work and independently
   validate coverage. The ordinary verifier checks supplied records and the first known
   result. It cannot detect all omitted records. Exercise device loss, timeout, cancellation,
   allocation failure, counter limits and partial completion before accepting any output.
   Exercise process teardown and recovery under actual driver stalls. The simulated
   faults do not certify a device recovery deadline.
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
swiftc -O -DTEST_COMPLETION -swift-version 6 -warnings-as-errors "$metal/host.swift" -o "$work/completion"
"$work/completion"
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

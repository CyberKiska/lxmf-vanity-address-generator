# Security review record

## Constant-time and generated-code review

Whether code runs in constant time depends on the compiler, not only on the source. In
[RUSTSEC-2024-0344](https://rustsec.org/advisories/RUSTSEC-2024-0344.html), LLVM turned the masked
addition inside `curve25519-dalek`'s scalar subtraction into a secret-dependent branch. This
section is the procedure that looks for such changes, and the record of its runs.

The threat is a local observer who measures how long operations on private keys take, or which
memory they touch. Neither check below proves that code is constant time.

## Inventory of secret-dependent code

A secret is a private key, a seed or candidate input bytes. Symbol names are those of the
`profiling` build; "inlined into X" means the code has no symbol of its own on that target.

| Operation | Source | Where it is in the binary | Property to hold |
|---|---|---|---|
| Masking (clamp) | `identity.rs` `clamp_x25519`, dalek `clamp_integer` | inlined into `CandidateGenerator` callers, `Identity::from_file_bytes`, `PublicKey::from`, `ExpandedSecretKey` | fixed byte operations only |
| The "unmasked input" flag | `Identity::from_file_bytes` (a short-circuit `\|\|` in the source) | `lxmf_vanity_core::identity::Identity::from_file_bytes` | compiled without a branch on the key bytes |
| X25519 base multiplication | `x25519-dalek`, `curve25519-dalek` | `<x25519_dalek::x25519::PublicKey as From<&StaticSecret>>::from`, `EdwardsBasepointTable::mul_base`, `LookupTable<AffineNielsPoint>::select`, `FieldElement51::{mul, pow2k, pow22501}`, `ProjectivePoint::double`, `EdwardsPoint + AffineNielsPoint` | no branch or address depends on the scalar; table selection reads every entry |
| Ed25519 seed expansion (SHA-512) | `ed25519-dalek`, `sha2` | `ExpandedSecretKey::from`, called by `batch_publics` and by each single derivation; `sha2::sha512::x86_avx2::compress` on x86-64 | no branch or address depends on the seed or digest |
| Scalar reduction | `curve25519-dalek` `Scalar52::sub` (the RUSTSEC-2024-0344 site) | inlined into the same function as the seed expansion | the borrow becomes a mask; no branch |
| Ed25519 base multiplication | as X25519 | `generator::batch_publics` (inlined into the search worker on Linux), `VerifyingKey::from(&ExpandedSecretKey)` for single derivations, and the dalek symbols above | as X25519 |
| Batched compression of Ed25519 keys | `generator.rs` `batch_publics`, dalek `EdwardsPoint::compress_batch`, `FieldElement::invert_batch` | `lxmf_vanity_core::generator::batch_publics` on macOS, inlined into the search worker on Linux | one inversion for the batch; zero inputs are skipped with masks; loops end on the public refill count; the only branch on derived data is dalek's `assert!` that the product is nonzero (`field.rs:258`), which always goes the same way because every Z is nonzero |
| Hashing of public keys (SHA-256) | `sha2` | `Identity::refresh_hashes`, `sha2::sha256::compress256` | public data; listed because it shares the function |
| Our byte copies of secrets | `Identity::derive_into`, `Identity::install_signing_half`, `private_file_bytes`, `take_winner`, `CandidateGenerator::next_of` (including the waiting seeds) | inlined into the search worker closure, `run::run`, `OutputTarget::save_identity` | fixed lengths; no branch on content |
| Save gate comparison | `verify_consistency`, `ct_eq_all` | `Identity::ct_eq_all`; the call is inlined into `OutputTarget::save_identity` | all six fields compared, no early exit |
| Read-back comparison | `output/mod.rs` `verify_open` | inlined into `OutputTarget::verify_owned` | loop count depends on the length only |
| Base64 and Base32 export encoders | `cli/src/encode.rs` | inlined into `OutputTarget::save_identity` | no lookup table; branches depend on lengths only |
| Wiping | `zeroize`, `CandidateGenerator::forget_segment`, the point array in `batch_publics`, `Drop` for `Identity`, `CandidateInput`, `SidecarBuf`; `Zeroizing` buffers | `Identity::drop`, `CandidateGenerator::wipe`, `drop_glue<Zeroizing<..>>`, wipe loops inside the functions above | loop count depends on the length only |

Not secret-dependent, and so not required to be constant time:

- the address matcher, which sees only the public address;
- the *results* of the constant-time comparisons: the program branches on "equal" or "not equal"
  on purpose, and that outcome is visible anyway.

## Procedure

### When

- Every Rust toolchain change (`rust-toolchain.toml`).
- Every change to the version or enabled features of `curve25519-dalek`, `x25519-dalek`, `ed25519-dalek`, `sha2`,
  `digest`, `block-buffer`, `hybrid-array`, `subtle` or `zeroize`.
- Every change to `core/src/identity.rs`, `core/src/generator.rs`, `cli/src/encode.rs`,
  `cli/src/sidecar.rs`, the release profile, `RUSTFLAGS` or a target CPU setting.
- Before each release.

### 1. Generated code

From the repository root, with the pinned toolchain (its `llvm-tools` component) installed:

```bash
python3 scripts/check_asm_patterns.py --self-test
```

```bash
python3 scripts/check_asm_patterns.py --target aarch64-apple-darwin
```

```bash
python3 scripts/check_asm_patterns.py --target x86_64-unknown-linux-gnu
```

```bash
python3 scripts/check_asm_patterns.py --target aarch64-unknown-linux-gnu
```

The macOS target must be built on a Mac. The Linux targets build on a Mac without a cross linker:
the whole-program object file is linked with `rust-lld`, leaving libc unresolved. To check a binary
built natively or in a container instead (for example the shipped musl target):

```bash
python3 scripts/check_asm_patterns.py --binary PATH_TO_PROFILING_BINARY --label x86_64-unknown-linux-musl
```

Each run compares what it finds with the `ct-baseline` block for that target at the end of this
file. If they differ, the run fails and prints the added and removed lines. Then:

1. Run again with `--report report.txt`. It lists each candidate with its address, the instructions
   before it, its source line and its inline call stack.
2. Review **every** candidate that is new or moved. After a toolchain or crypto-crate change, review
   the whole report, because an unchanged count can hide one branch replacing another.
3. For each branch or indexed access, name the value its condition or address comes from, and why
   that value is public. The classes used below are enough in practice. For each new call, review
   the called code the same way.
4. Look at `Scalar52::sub` in the disassembly (source lines `u64/scalar.rs:177-204`): the borrow
   must become a mask through `subtle`'s barrier, with no branch.
5. A branch or address that depends on a secret is a security finding. Stop. Report it privately to
   the maintainer, never in a public issue, and do not release.
6. Otherwise replace the block with the output of `--print-record` and add a dated record entry.

What the tool does not see:

- It has no data-flow analysis; it lists candidates and a person decides.
- It finds secret-handling code through the source files in `SECRET_SOURCE`. A new file that handles
  secrets must be added there.
- The optimizer sometimes drops the inline scope of a call (it did for the read-back comparison).
  Loops over secret-handling code are still reported (`loop`), but a forward branch whose own source
  line lies outside the listed files would not be.
- libc `memcpy`, `memset` and `bzero` are assumed to take time that depends on the length only.
- Instruction timing that depends on operand values is not checked, apart from divisions.
- Code in the kernel (the random source, file writes) is out of scope.

### 2. Statistical timing

On an idle machine, on mains power, with low-power mode off; on Linux also set the `performance`
governor and disable turbo if possible. Do not run it in a virtual machine, under emulation or on a
shared CI runner. From `rust/`:

```bash
cargo tree --locked -p lxmf-vanity-ct-timing -e features -i subtle
cargo run --release --locked -p lxmf-vanity-ct-timing
```

Check that the tree includes `core_hint_black_box`. The timing package depends on `subtle`
directly, so it gets the CLI's barrier whether it is built alone or with the CLI.

The tool times X25519 base multiplication, Ed25519 key generation (single, and the search's batch of
`SEED_BATCH` keys) and the export encoders on a fixed input against random inputs (10^6 measurements
each; 10^6 / `SEED_BATCH` for the batch, which holds that many keys per measurement) and reports
Welch's `|t|`.
It fails above 10, and also fails if its deliberately leaky control is *not* detected. Run it three
times. A failure that repeats is a finding to investigate; one that does not repeat is noise, but
record it. The encoders are compiled into this tool from the same source file, so their machine
code is not identical to the shipped one; step 1 covers the shipped one.

### 3. Record and sign-off

Add an entry under "Records": date, commit, toolchain, crate versions, targets and results, timing
output with the conditions, who ran it and who reviewed it. The reviewer must be someone other than
the person who ran it: the maintainer, or a security reviewer the maintainer names. A release needs a
signed-off entry that covers its toolchain and crate versions.

## Records

### Baseline, 2026-12-02

- **Source:** the commit that adds this record; derivation code unchanged since `a31b8cb`.
- **Toolchain:** rustc 1.100.1 (20ddd0171 2026-11-25), LLVM 23.1.5, `llvm-objdump` and `rust-lld`
  from that toolchain.
- **Crates:** curve25519-dalek 5.0.0, x25519-dalek 3.0.0, ed25519-dalek 3.0.0, sha2 0.11.1,
  subtle 2.6.1, zeroize 1.9.2. Backends: serial 64-bit field and scalar arithmetic on the secret
  paths of all three images; SHA-2 instructions on aarch64; runtime CPU detection for SHA on x86-64
  and aarch64 Linux.
- **Run by:** the implementer of this procedure (AI-assisted). **Reviewed by:** not independently reviewed (owner decision 2026-12-02).

#### Coverage

| Release target | Generated code | Timing |
|---|---|---|
| macOS arm64 | checked: `aarch64-apple-darwin`, built on an Apple M1 | run on an Apple M1, see below |
| Linux x86-64 (musl) | checked on `x86_64-unknown-linux-gnu` code linked with `rust-lld`; the shipped musl binary itself: **not checked** | **awaiting owner verification** on native x86-64 hardware |
| Linux arm64 (musl) | checked on `aarch64-unknown-linux-gnu`, same method; musl binary: **not checked** | **not run** |
| Windows x86-64 | **not checked**: the tool reads Mach-O and ELF with DWARF only | **awaiting owner verification** |
| Windows arm64 | **not checked**, same reason | **not run** |

Windows x64 and arm64 generated code is not checked; the owner accepted the gap on 2026-12-02 (the
same source is checked on three other targets).

#### Generated code: result

No branch or memory address that depends on a secret was found in the three images. No candidate is
left unexplained. Candidate totals:

| Target | branch | loop | indexed | indirect | call |
|---|---|---|---|---|---|
| aarch64-apple-darwin | 71 | 52 | 15 | 2 | 300 |
| x86_64-unknown-linux-gnu | 122 | 42 | 94 | 4 | 331 |
| aarch64-unknown-linux-gnu | 76 | 59 | 14 | 2 | 307 |

Classes of public values that the branches and indexes come from:

- **A**, a loop counter with a fixed number of iterations (and the bounds check on it);
- **B**, a length: of an input chunk, a buffer or the output written so far (and `Vec` capacity
  checks);
- **C**, cached CPU feature detection;
- **D**, a flag or error that is not secret: operating mode, entropy failure, stop request, batch
  counter, `--private-export`, I/O and allocation results;
- **E**, public data: the address, public keys and hashes, paths and other command-line values.

| Function(s) | Candidates | Class |
|---|---|---|
| `FieldElement51::pow2k` | one loop branch | A (squaring count, a constant at each call) |
| `EdwardsBasepointTable::mul_base` | radix-16 recoding loop; two loops over the 64 digits with a parity test; digit loads; bounds check | A: the digit is loaded *by the loop counter*; its value goes only to `select` |
| `LookupTable::select` | loop over the 8 entries; indexed loads on x86-64 | A: every entry is read in order; the selecting value is used only as a mask, through `subtle::black_box` |
| `ExpandedSecretKey::from`, `sha2::*::compress*` | dispatch; x86-64 round loops, indexed round constants and message schedule | C; A (round number) |
| `pow22501`, `double`, point addition, `ct_eq_all`, `refresh_signing_half`, `from_file_bytes`, `PublicKey::from` | calls only: straight-line code | (none) |
| `Scalar52::sub` | none | see below |
| `OutputTarget::save_identity` | the encoder branches (`encode.rs:67`, "is symbol *j* used"), input loads, output stores, wipe and retry loops, the sidecar option | B; D. The 6-bit and 5-bit symbols are mapped to characters by add, subtract, shift and mask only: no compare, branch or table |
| `OutputTarget::verify_owned` | wipe loops; the comparison loop and its indexed loads; read and error loops | B; D |
| search worker closure | entropy source call and its error; batch counter; stop flag; once-cell states; the match test | D; E |
| `run::run` | mode; loops of argument parsing, progress and formatting; hex output | D; E; B |
| `write_public_identity_info`, `push_hex_field`, `push_string` | public text and hex output | E; B |
| `CandidateGenerator::{blank, wipe}`, `startup_checks`, `spec_to_string` | calls and constant string copies | (none); B |

Calls out of secret-handling code go to the functions above, `memcpy`/`memset`/`bzero` with fixed
or public lengths, `Vec` growth and reservation (public sizes), panics for failed bounds checks on
public counters, `goquote::quote_into` (the file name) and CPU feature detection.

`Scalar52::sub` (RUSTSEC-2024-0344): on aarch64 and x86-64 the compiled code is a borrow chain
(add, shift the sign down), then `subtle::black_box` on the final borrow bit, then negate to a mask,
`and` it with the group order's limbs and add. There is no conditional branch, conditional jump or
indexed access in it. On macOS arm64 the key lines are:

```text
lsr  x0, x24, #63                 ; borrow bit
bl   subtle::black_box::<u8>      ; optimization barrier
sub  x8, x8, w0, uxtb             ; x8 = 0 - bit: all zeros or all ones
and  x9, x8, x21                  ; select a limb of L, or zero
add  x11, x26, x9                 ; conditional addition without a branch
```

**Profiling build against the shipped release build** (macOS arm64 only, compared once by hand):
the profile adds debug information, which can change code generation slightly. Of the 21 functions
in that record, 18 appear instruction for instruction (addresses and immediates ignored) in the
stripped release binary. `run::run`, `startup_checks` and `OutputTarget::verify_owned` differ in
stack addressing and load order; their branch instructions, counted by mnemonic, are the same.

#### Timing: result

Apple M1 (8 cores), macOS 27.2, mains power, low-power mode off. **Caveat: the machine was not
idle** (load average 2.6 to 4.5, while other work was running), and frequency cannot be pinned
on macOS. Repeat on a quiet machine before a release.

10^6 measurements per operation, three runs, all PASS. Largest `|t|` over all crops:

| Operation | Mean time | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|
| Control (leaks on purpose; must exceed 10) | 366 / 24 ns | 9899 | 10313 | 10305 |
| X25519 base multiplication | 11.9 µs | 0.52 | 1.01 | 1.97 |
| Ed25519 key generation | 12.0 µs | 1.49 | 1.29 | 0.82 |
| Export encoders (16 times per measurement) | 4.5 µs | 0.61 | 0.69 | 1.65 |

The control's leak is large (hundreds of nanoseconds). A pass says nothing about differences far
below the clock's resolution of about 42 ns that do not show up in the mean of many measurements.

### Re-run on curve25519-dalek 5.1.0, 2026-12-02

- **Source:** the commit that bumps `curve25519-dalek` to 5.1.0; our code unchanged. Toolchain and
  the other crates as in the baseline. This entry supersedes the baseline for 5.1.0.
- **Run by:** the implementer of the bump (AI-assisted). **Reviewed by:** not independently reviewed (owner decision 2026-12-02).
- **Generated code:** the same three targets. A 5.0.0 build on the same machine matched the old
  record, so the differences come from the bump. The full candidate listings were compared between
  the two versions, ignoring addresses, immediates, source line numbers and the version in paths.
  The only differences in candidates are 8 fewer calls to `FieldElement51::pow2k` per target:
  `pow22501` (11 to 7) and `ProjectivePoint::double` (4 to 0) now square inline, as straight-line
  code. No new branch, indexed access, indirect jump or loop. Call totals are now 292, 323 and 299
  (table order); the other totals are unchanged.
- **`Scalar52::sub`:** still a borrow chain with one call, to `subtle::black_box`, and no branch on
  all three targets.
- **Not repeated:** the comparison of the profiling build against the release build.
- **Timing:** the same Apple M1, mains power, low-power mode off, **not idle** (load average 2.5 to
  2.9). Three runs of 10^6 measurements, all PASS:

| Operation | Mean time | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|
| Control (leaks on purpose; must exceed 10) | 349 / 23 ns | 10274 | 10276 | 10280 |
| X25519 base multiplication | 11.9 µs | 2.08 | 1.24 | 2.40 |
| Ed25519 key generation | 12.0 µs | 2.31 | 1.58 | 1.61 |
| Export encoders (16 times per measurement) | 4.5 µs | 1.61 | 0.87 | 1.39 |

### Re-run on batched seed reads, 2026-12-02

- **Source:** `5489be9`: segmented mode reads up to 64 seeds (2 KiB) per OS call. Toolchain and crates
  as in the previous entry. This entry supersedes it for this code.
- **Run by:** the implementer of the change (AI-assisted). **Reviewed by:** not
  independently reviewed (owner decision 2026-12-02); orchestrator review only.
- **Generated code:** the same three targets. Candidate totals (branch, loop, indexed, indirect,
  call): `aarch64-apple-darwin` 73, 52, 15, 2, 297; `x86_64-unknown-linux-gnu` 125, 41, 128, 6, 325;
  `aarch64-unknown-linux-gnu` 78, 59, 14, 2, 303. The new and moved candidates come from the
  batching:
  - branches and loops in the search worker closure: the refill test and the batch size, computed
    from `used`, `filled`, the candidates left in the segment, the caller's remaining reservation and
    the success of the entropy source (class D);
  - a `panic_bounds_check` on `seeds[used]`, a public index. It is kept on purpose: wrapping the
    index would turn an indexing bug into reuse of a wiped, all-zero seed;
  - x86-64 only: two `movups` loads of the seed in slot `used`, and 32 `movb` stores that wipe that
    slot, all at a public index (D);
  - `memset` or `bzero` in `forget_segment`: the bulk wipe of the whole seed array, fixed length;
  - `memcpy` while the generator (now 2272 bytes) is built, before it holds a secret;
  - indirect calls: the entropy source through its trait object and, on x86-64, `memcpy` through a
    register.
  No branch or address depends on a seed or a key.
- **`Scalar52::sub`:** no conditional branch and no call among the instructions attributed to
  `u64/scalar.rs:177-204` on all three targets. In the `aarch64-apple-darwin` listing the borrow
  still goes through `subtle::black_box` into a mask.
- **Secret lifetime** (not observable, so not in `DEVIATIONS.md`): up to 64 seeds that have not been
  used yet now wait in the worker's generator, where there was at most one before. Each is wiped as
  soon as it is used; the whole array is wiped when a winner is taken, on an entropy failure and when
  the generator is dropped. With an attempt cap a batch never exceeds the worker's reservation.
  Without one, up to 63 seeds that were read are discarded unused at a stop. If the OS random source
  fails, up to one batch fewer candidates have been tried than with one read per candidate.
- **Not repeated:** the comparison of the profiling build against the release build.
- **Timing:** the same Apple M1, mains power, low-power mode off, desktop session open (load average
  2.5 to 2.8, no other process above 19 % of a core). Three runs of 10^6 measurements, all PASS. The
  tool does not time the generator.

| Operation | Mean time | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|
| Control (leaks on purpose; must exceed 10) | 343 / 22 ns | 10345 | 10338 | 10322 |
| X25519 base multiplication | 11.6 µs | 0.81 | 1.91 | 1.71 |
| Ed25519 key generation | 11.8 µs | 1.64 | 1.12 | 0.82 |
| Export encoders (16 times per measurement) | 4.5 µs | 2.39 | 1.39 | 1.39 |

### The musl release targets, 2026-12-02

- **Source:** derivation code as in the previous entry; toolchain rustc 1.100.1 and crates unchanged.
  The release builds now link both Linux targets with the toolchain's `rust-lld`.
- **Run by:** the implementer of the release builds (AI-assisted). **Reviewed by:** not independently
  reviewed (owner decision 2026-12-02).
- **What was checked:** profiling builds of `x86_64-unknown-linux-musl` and
  `aarch64-unknown-linux-musl`, linked with the linker options of the release build
  (`.github/workflows/build-binaries.yml`, passed through `CARGO_ENCODED_RUSTFLAGS`), cross-built on
  macOS arm64, then `check_asm_patterns.py --binary ... --label <target>`. Not the stripped release
  bytes, which carry no debug information.
- **aarch64 musl:** identical, line for line, to the `aarch64-unknown-linux-gnu` record.
- **x86-64 musl:** differs from the `x86_64-unknown-linux-gnu` record only in how `memcpy` and
  `memset` are called. In the linked static executable, 12 calls that the gnu object file names
  (8 `memcpy`, 4 `memset`) go through the global offset table and appear as `indirect callq`. Each
  slot was resolved from its relocation to `memcpy` or `memset`; the functions and counts match the
  gnu record one for one. The target address is not secret, and the lengths are the fixed or public
  ones described above. No branch or indexed access differs.
- **Not run:** timing on Linux, and anything on x86-64 hardware.

### Inline Choice barrier and grouped encoding, 2026-12-12

Source `e9d598f`, rustc 1.100.1, LLVM 23.1.5, same locked versions as above.
The workspace enables `subtle` 2.6.1's `core_hint_black_box` feature. Both barriers
are best effort. This change requires a fresh review on compiler or feature changes.
Run and inspected by Codex with AI subagents. **Independent maintainer review and
release sign-off remain pending.** These are candidate records for that review.

| Profiling target | Branch | Loop | Indexed | Indirect | Call |
|---|---:|---:|---:|---:|---:|
| aarch64-apple-darwin | 57 | 35 | 16 | 2 | 112 |
| x86_64-unknown-linux-gnu | 71 | 40 | 113 | 6 | 132 |
| aarch64-unknown-linux-gnu | 62 | 43 | 15 | 2 | 122 |
| x86_64-unknown-linux-musl | 71 | 40 | 113 | 21 | 117 |
| aarch64-unknown-linux-musl | 62 | 43 | 15 | 2 | 122 |

The three `--target` builds and both musl images used the procedure above, including
the release linker options for musl. The following checks cover the changed sites.

- The inline barrier spills a byte to a fixed stack offset and reloads it.
  In `Scalar52::sub` the final borrow becomes a mask via negation, then AND and
  addition. The lookup still visits eight consecutive 120-byte entries. The
  secret digit controls the mask. The scan counter controls the loop and loads.
- `ct_eq_all` has four fixed 32-byte loops and two unrolled 16-byte comparisons.
  The new indexed loads use the loop counters. Read-back compares the public
  number of bytes. Both accumulate equality through the end.
- Complete export groups use fixed-width loads, shifts, masks and stores. The
  AArch64 NEON `tbl` instructions shuffle registers with constant index vectors.
  The x86-64 path also uses SIMD. Group and tail counts, capacity, padding and
  the export option are public. Hex and JSON paths process public data.
- Worker control flow uses the reservation, segment and refill counts, the stop
  flag, the public address match, panic state and result discriminants. Indirect
  entropy calls use the source vtable. The smaller macOS buffer uses the same
  bounds check. On exit the seed array is cleared and the input and slot drop
  in place. On failure the old slot is wiped before replacement.
- Allocation, bounds and error paths use lengths or status. The additional 15
  indirect calls on x86-64 musl resolve to memcpy (9) and memset (6) with fixed
  or public lengths. Both AArch64 Linux records have the same counts per entry.
- On macOS, selected instruction sequences for scalar reduction, table scan,
  comparison, read-back and the grouped encoder loops also matched the stripped
  release build after normalizing branch targets. Windows x64 and ARM64 checks
  covered the corresponding sites in release COFF objects before linking only.

The joint CLI and timing build ran on an M3 Max, macOS 27.2.1, normal power mode,
on battery with the desktop active. Repeat on idle hardware on mains before release.
Three runs of 1,000,000 measurements passed. Maximum absolute Welch t over all
crops follows. The control must exceed 10. No Linux or Windows timing was run.

| Operation | Run 1 | Run 2 | Run 3 |
|---|---:|---:|---:|
| Control | 7719.56 | 6627.41 | 8992.97 |
| X25519 | 1.62 | 2.45 | 1.03 |
| Ed25519 | 1.97 | 1.49 | 2.04 |
| Export encoders, 16 repetitions | 2.32 | 0.74 | 1.36 |

### Dependency update, 2026-12-16

- **Source:** the dependency update on `9adf579`; our secret-handling code is unchanged. rustc
  1.100.1. sha2 0.11.1 to 0.11.3 (0.11.2 is yanked), cpufeatures 0.3.1 to 0.3.2, block-buffer
  0.12.1 to 0.12.2, hybrid-array 0.4.15 to 0.4.16, getrandom 0.4.3 to 0.4.4, signal-hook-registry
  1.4.8 to 1.4.9, and on Windows windows-sys 0.61.2 to 0.101.0 and windows-link 0.2.1 to 0.101.0.
  The dalek crates, `subtle` and `zeroize` are unchanged.
- **Run by:** the implementer of the update (AI-assisted). **Reviewed by:** not independently
  reviewed. Maintainer sign-off is pending.
- **Generated code:** all five Linux and macOS records, with the musl images cross-built on macOS
  with the release link options, as in the 2026-12-02 musl entry. aarch64-apple-darwin matches its
  record. The four Linux records changed only in `sha2` code:
  - `ExpandedSecretKey::from` and `compress256` now inline the `cpufeatures` cache check: one
    comparison with "detected", one with "not initialized", then the first-use call to CPUID
    (x86-64) or `getauxval` (AArch64). The backend depends on the CPU, not on data.
  - `sha2::sha512::x86_avx2::compress` lost its slice bounds checks (two branches and the call to
    `slice_index_fail`). Its indexed schedule accesses use `(round & 7) << 4` for rounds 8 to 40,
    and an offset that steps by 16 up to 128; both loops end on these counters.
  - `Scalar52::sub` and all other lines are unchanged. Windows COFF objects were not checked; the
    changed code is the same source there.

| Profiling target | Branch | Loop | Indexed | Indirect | Call |
|---|---:|---:|---:|---:|---:|
| aarch64-apple-darwin | 57 | 35 | 16 | 2 | 112 |
| x86_64-unknown-linux-gnu | 68 | 40 | 113 | 6 | 131 |
| aarch64-unknown-linux-gnu | 62 | 43 | 15 | 2 | 122 |
| x86_64-unknown-linux-musl | 68 | 40 | 113 | 21 | 116 |
| aarch64-unknown-linux-musl | 62 | 43 | 15 | 2 | 122 |

- **Entropy:** on macOS getrandom 0.4.4 calls `CCRandomGenerateBytes` instead of `getentropy` and
  fails unless it returns `kCCSuccess`. The Linux and Windows backends are unchanged.
- **Windows:** windows-sys 0.101 declares `FILE_DISPOSITION_INFORMATION.DeleteFile` as an NT
  `BOOLEAN` (`u8`); `platform/src/windows/dir.rs` sets it to 1. The other symbols we use keep their
  values and signatures.
- **Timing:** Apple M1, macOS 27.2.1, mains power, **not idle** (load average 3.6 to 6.8), the
  timing package built alone. Three runs of 10^6 measurements, all PASS, maximum `|t|` over all
  crops:

| Operation | Mean time | Run 1 | Run 2 | Run 3 |
|---|---|---:|---:|---:|
| Control (must exceed 10) | 354 / 23 ns | 10250.65 | 10259.75 | 10236.43 |
| X25519 base multiplication | 10.7 µs | 1.35 | 1.59 | 1.22 |
| Ed25519 key generation | 10.8 µs | 2.26 | 2.94 | 1.20 |
| Export encoders, 16 repetitions | 1.25 µs | 1.38 | 0.70 | 0.35 |

### Rust 1.101.0 and batched Ed25519 keys, 2026-12-29

- **Source:** `7102bc5` on `release/v2.0.3`. rustc 1.101.0 (4fe83d837 2026-12-22), LLVM 23.1.8,
  was 1.100.1 with LLVM 23.1.5. The generator computes the Ed25519 public keys of each seed refill
  in `batch_publics`: one table multiplication per key, then `EdwardsPoint::compress_batch` with one
  inversion. ed25519-dalek 3.0.0 gains its `hazmat` feature. curve25519-dalek 5.1.0 becomes a direct
  dependency of the core crate. No locked version changes.
- **Run by:** the implementer of the change. **Reviewed by:** not independently reviewed.
  Maintainer sign-off is pending.
- **Generated code:** all five Linux and macOS records, with the musl images cross-built on macOS
  with the release link options, as in the 2026-12-02 musl entry. Every record changed. The whole
  difference was reviewed:
  - `batch_publics` has its own symbol on macOS and is inlined into the search worker on Linux.
    Its branches compare the public refill count (an unrolled `take` on macOS), or loop counters
    over 8 or 64 points and over 32 bytes in `FieldElement::is_zero`. Its indexed accesses use those
    counters. The x86-64 `cmpb` at `subtle` `lib.rs:354` is `u8::ct_eq` compiled to compare and
    set, with no branch. The one branch on derived data is dalek's `assert!` that the product of
    the Z coordinates is nonzero (`field.rs:258`). It always goes the same way, because every Z is
    nonzero and unused slots hold the identity point (Z = 1). Its panic call is unreachable.
  - Installing a candidate copies `seeds[used]` and `publics[used]`, wipes the seed in 32
    single-byte stores at the same index, and adds one bounds check on `used`. All of these are
    public counters.
  - The single derivations now call `VerifyingKey::from(&ExpandedSecretKey)` and
    `Identity::refresh_hashes` where they inlined `refresh_signing_half`. The calls moved and the
    code inside is the same.
  - `ExpandedSecretKey::from` still branches only on the `cpufeatures` cache. In `Scalar52::sub`
    on macOS the borrow is still a mask (`neg`, `and`, `add`, with the barrier's byte store and
    reload) and has no branch.
  - LLVM 23.1.8 changed bounds and capacity checks in `hex_into` and `save_identity`, and loops in
    `push_string`, `run` and `verify_owned`. These depend on lengths, capacity, status or `OnceLock`
    state. The read-back comparison is now listed as `subtle`'s slice `ct_eq` loop. That loop ends
    on its counter, with no early exit.
  - x86-64 gnu: the worker's new `callq *%r14` calls go through the `memcpy` slot, loaded from the
    GOT at entry and again after the batch. Copies of fixed size: the identity template, 160-byte
    points and the 2 KB key array. The `memset` slot loaded at the loop head serves only the stop
    path. x86-64 musl: the 15 calls that the gnu record names `memcpy` (12) and `memset` (3) go
    through the GOT. Each slot was resolved from its relocation and matches one for one. aarch64
    musl is identical, line for line, to aarch64 gnu.
  - Windows COFF objects were not checked. The changed code is the same source there.

| Profiling target | Branch | Loop | Indexed | Indirect | Call |
|---|---:|---:|---:|---:|---:|
| aarch64-apple-darwin | 69 | 44 | 22 | 2 | 170 |
| x86_64-unknown-linux-gnu | 69 | 49 | 136 | 18 | 157 |
| aarch64-unknown-linux-gnu | 64 | 50 | 21 | 2 | 155 |
| x86_64-unknown-linux-musl | 69 | 49 | 136 | 33 | 142 |
| aarch64-unknown-linux-musl | 64 | 50 | 21 | 2 | 155 |

- **Timing:** Apple M1, macOS 27.2.1, **on battery, not idle** (load average 5.0 to 6.3; file edits
  and `cargo metadata` ran alongside), the timing package built alone with `core_hint_black_box`.
  The batched case uses SEED_BATCH = 8, so 125,000 measurements of eight keys. Three runs of 10^6
  measurements, all PASS, maximum `|t|` over all crops:

| Operation | Mean time | Run 1 | Run 2 | Run 3 |
|---|---|---:|---:|---:|
| Control (must exceed 10) | 350 to 377 / 23 to 25 ns | 8444.36 | 10256.56 | 10262.43 |
| X25519 base multiplication | 10.8 µs | 1.26 | 0.59 | 1.71 |
| Ed25519 key generation | 11.0 µs | 1.57 | 1.18 | 1.57 |
| Ed25519 batched key generation, 8 keys | 65.3 µs | 1.22 | 2.79 | 1.47 |
| Export encoders, 16 repetitions | 1.23 µs | 0.84 | 1.11 | 0.91 |

Repeat the timing on idle hardware on mains before release. No Linux or Windows timing was run.

## Reviewed generated code

Read by `scripts/check_asm_patterns.py`. Each line is `count | kind | instruction or callee |
source file | function`. Change a block only after reviewing the difference (see the procedure).

### aarch64-apple-darwin

```ct-baseline aarch64-apple-darwin
1 | branch | b.eq | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hi | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hi | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
1 | branch | b.hi | library/core/src/slice/index.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hs | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hs | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.hs | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | b.ls | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | b.ls | library/alloc/src/vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | b.ne | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.ne | curve25519-dalek-5.1.0/src/backend/serial/u64/field.rs | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k
1 | branch | b.ne | library/core/src/iter/range.rs | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select
1 | branch | b.ne | library/core/src/slice/iter/macros.rs | lxmf_vanity_core::generator::batch_publics
1 | branch | cbnz | core/src/generator.rs | lxmf_vanity::run::run
1 | branch | cbnz | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | cbnz | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | cbz | cli/src/sidecar.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | cbz | core/src/generator.rs | lxmf_vanity::run::run
1 | branch | cbz | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | cbz | curve25519-dalek-5.1.0/src/field.rs | lxmf_vanity_core::generator::batch_publics
1 | branch | cbz | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | tbnz | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | tbnz | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | branch | tbz | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | <lxmf_vanity::search::SearchError as alloc::string::SpecToString>::spec_to_string
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::encode::hex_into
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | lxmf_vanity_core::generator::batch_publics
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | lxmf_vanity_core::generator::batch_publics
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::fail
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::fail | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::identity::Identity>::ct_eq_all | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | _bzero | - | lxmf_vanity::encode::hex_into
1 | call | _memcpy | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic | - | lxmf_vanity_core::generator::batch_publics
1 | call | core::panicking::panic_bounds_check | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | call | core::panicking::panic_bounds_check | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic_const::panic_const_add_overflow | - | lxmf_vanity::encode::hex_into
1 | call | core::slice::index::slice_index_fail | - | lxmf_vanity::encode::hex_into
1 | call | lxmf_vanity::goquote::quote_into | - | lxmf_vanity::sidecar::write_public_identity_info
1 | call | lxmf_vanity::sidecar::write_public_identity_info | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | lxmf_vanity_core::generator::batch_publics | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | b.eq | cli/src/output/persist.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | b.hi | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
1 | loop | b.hi | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
1 | loop | b.lo | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | b.ls | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | b.ls | library/core/src/ops/range.rs | lxmf_vanity::run::run
1 | loop | b.ne | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | b.ne | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | b.ne | library/alloc/src/rcs/arc.rs | lxmf_vanity::run::run
1 | loop | b.ne | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
1 | loop | b.ne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
1 | loop | b.ne | library/core/src/iter/adapters/zip.rs | lxmf_vanity::jsonw::push_string
1 | loop | b.ne | library/std/src/sync/once_lock.rs | lxmf_vanity::run::run
1 | loop | b.ne | library/std/src/sync/once_lock.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | cbnz | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | cbnz | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | cbnz | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | cbnz | library/core/src/num/uint_macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | cbnz | library/core/src/slice/iter/macros.rs | lxmf_vanity::jsonw::push_string
1 | loop | cbz | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | cbz | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
1 | loop | cbz | library/core/src/num/mod.rs | lxmf_vanity::run::run
1 | loop | cbz | library/core/src/time.rs | lxmf_vanity::run::run
1 | loop | cbz | library/std/src/sync/once_lock.rs | lxmf_vanity::run::run
1 | loop | tbnz | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | tbnz | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | tbnz | library/std/src/sync/once_lock.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | tbz | cli/src/output/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
10 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
2 | branch | b.eq | library/alloc/src/vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | branch | b.eq | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | branch | b.hs | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | branch | b.hs | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
2 | branch | b.ne | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
2 | branch | b.ne | library/core/src/slice/iter/macros.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | branch | tbnz | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
2 | call | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | <lxmf_vanity::output::OutputTarget>::save_identity
2 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | lxmf_vanity::sidecar::write_public_identity_info
2 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::to_bytes | - | lxmf_vanity_core::generator::batch_publics
2 | call | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::ops::drop::Drop>::drop | - | lxmf_vanity_core::generator::batch_publics
2 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | lxmf_vanity::startup_checks
2 | call | _bzero | - | <lxmf_vanity::output::OutputTarget>::save_identity
2 | indexed | ldrb | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | indexed | strb | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
2 | indexed | strb | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | indexed | strb | library/core/src/ptr/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | indirect | blr | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | loop | b.eq | library/core/src/ptr/mod.rs | lxmf_vanity::run::run
2 | loop | b.hi | library/core/src/num/mod.rs | lxmf_vanity::run::run
2 | loop | b.lo | library/core/src/iter/adapters/zip.rs | lxmf_vanity::jsonw::push_string
2 | loop | cbnz | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | loop | tbz | library/core/src/option.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
20 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | lxmf_vanity_core::generator::batch_publics
21 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
3 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | lxmf_vanity::startup_checks
3 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | lxmf_vanity::startup_checks
3 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | lxmf_vanity::startup_checks
3 | loop | b.ne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::save_identity
3 | loop | cbnz | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
4 | branch | b.ne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
4 | branch | b.ne | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
4 | branch | b.ne | library/core/src/iter/adapters/zip.rs | lxmf_vanity_core::generator::batch_publics
4 | call | <curve25519_dalek::backend::serial::curve_models::ProjectivePoint>::double | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
5 | branch | b.ne | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
6 | indexed | ldrb | subtle-2.6.1/src/lib.rs | lxmf_vanity_core::generator::batch_publics
7 | branch | b.eq | library/core/src/iter/adapters/take.rs | lxmf_vanity_core::generator::batch_publics
7 | branch | b.ls | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
7 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
8 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::sidecar::write_public_identity_info
8 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | lxmf_vanity_core::generator::batch_publics
8 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | lxmf_vanity_core::generator::batch_publics
8 | call | lxmf_vanity::encode::hex_into | - | lxmf_vanity::sidecar::write_public_identity_info
8 | indexed | ldrb | subtle-2.6.1/src/lib.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
```

### x86_64-unknown-linux-gnu

```ct-baseline x86_64-unknown-linux-gnu
1 | branch | ja | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | ja | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
1 | branch | jae | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | jae | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | jae | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | jb | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | branch | jbe | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | jbe | library/alloc/src/vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | jbe | library/core/src/slice/index.rs | lxmf_vanity::encode::hex_into
1 | branch | je | cli/src/sidecar.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | je | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | je | curve25519-dalek-5.1.0/src/field.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | je | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | branch | je | library/core/src/num/uint_macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | je | sha2-0.11.3/src/sha256.rs | sha2::sha256::compress256
1 | branch | je | sha2-0.11.3/src/sha512.rs | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | branch | jne | curve25519-dalek-5.1.0/src/backend/serial/u64/field.rs | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k
1 | branch | jne | curve25519-dalek-5.1.0/src/edwards.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | jne | library/core/src/array/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | jne | library/core/src/iter/adapters/step_by.rs | sha2::sha512::x86_avx2::compress
1 | branch | jne | library/core/src/iter/range.rs | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select
1 | branch | jne | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | branch | jne | library/core/src/slice/iter/macros.rs | sha2::sha512::x86_avx2::compress
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | <lxmf_vanity::search::SearchError as alloc::string::SpecToString>::spec_to_string
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::encode::hex_into
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::fail
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::fail | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::identity::Identity>::ct_eq_all | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic_bounds_check | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | call | core::panicking::panic_bounds_check | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic_const::panic_const_add_overflow | - | lxmf_vanity::encode::hex_into
1 | call | core::slice::index::slice_index_fail | - | lxmf_vanity::encode::hex_into
1 | call | lxmf_vanity::goquote::quote_into | - | lxmf_vanity::sidecar::write_public_identity_info
1 | call | lxmf_vanity::sidecar::write_public_identity_info | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | memcpy | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | memcpy | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | memcpy | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | memcpy | - | <lxmf_vanity_core::generator::CandidateGenerator>::fail
1 | call | memset | - | lxmf_vanity::encode::hex_into
1 | call | sha2::sha256::shani_cpuid::init_get::init_inner | - | sha2::sha256::compress256
1 | call | sha2::sha256::x86_sha::compress | - | sha2::sha256::compress256
1 | call | sha2::sha512::avx2_cpuid::init_get::init_inner | - | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | call | sha2::sha512::x86_avx2::compress | - | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | indexed | cmpb | subtle-2.6.1/src/lib.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
1 | indexed | movd | cli/src/encode.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | indexed | movdqu | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | indexed | movq | cli/src/encode.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | indexed | movq | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | indexed | movq | curve25519-dalek-5.1.0/src/field.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | indexed | movq | subtle-2.6.1/src/lib.rs | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select
1 | indexed | movzbl | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | indexed | movzbl | subtle-2.6.1/src/lib.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
1 | indexed | vmovdqa | sha2-0.11.3/src/sha512/x86_avx2.rs | sha2::sha512::x86_avx2::compress
1 | loop | ja | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | ja | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
1 | loop | ja | library/core/src/option.rs | lxmf_vanity::run::run
1 | loop | jb | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | jbe | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | je | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | je | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | je | library/core/src/num/mod.rs | lxmf_vanity::run::run
1 | loop | je | library/core/src/slice/iter/macros.rs | lxmf_vanity::run::run
1 | loop | je | library/core/src/time.rs | lxmf_vanity::run::run
1 | loop | je | library/std/src/panicking.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | jg | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | jne | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | jne | cli/src/run.rs | lxmf_vanity::run::run
1 | loop | jne | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | jne | library/core/src/array/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | jne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
1 | loop | jo | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
1 | loop | js | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
10 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
15 | indexed | movups | library/core/src/ptr/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | branch | jae | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | branch | jb | library/core/src/slice/iter/macros.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | branch | je | cpufeatures-0.3.2/src/lib.rs | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
2 | branch | je | cpufeatures-0.3.2/src/lib.rs | sha2::sha256::compress256
2 | branch | je | library/alloc/src/vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | branch | je | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
2 | branch | je | library/core/src/slice/iter/macros.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | branch | jne | core/src/generator.rs | lxmf_vanity::run::run
2 | branch | jne | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
2 | branch | jne | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
2 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
2 | call | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | <lxmf_vanity::output::OutputTarget>::save_identity
2 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | lxmf_vanity::sidecar::write_public_identity_info
2 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::to_bytes | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | lxmf_vanity::startup_checks
2 | call | memcpy | - | lxmf_vanity::startup_checks
2 | call | memcpy | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | memset | - | <lxmf_vanity::output::OutputTarget>::save_identity
2 | indexed | addb | curve25519-dalek-5.1.0/src/scalar.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | indexed | movb | cli/src/encode.rs | lxmf_vanity::encode::hex_into
2 | indexed | movb | cli/src/encode.rs | lxmf_vanity::jsonw::push_string
2 | indexed | movb | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
2 | indexed | movdqu | core/src/identity.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | indexed | movdqu | curve25519-dalek-5.1.0/src/field.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | indexed | movups | core/src/identity.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | indexed | movups | library/core/src/ptr/mod.rs | <lxmf_vanity::search::SearchError as alloc::string::SpecToString>::spec_to_string
2 | indexed | movzbl | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | indirect | callq | library/core/src/mem/mod.rs | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
2 | indirect | callq | library/core/src/slice/specialize.rs | <lxmf_vanity_core::generator::CandidateGenerator>::fail
2 | indirect | callq | library/core/src/slice/specialize.rs | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
2 | indirect | callq | library/core/src/slice/specialize.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | loop | ja | library/core/src/num/mod.rs | lxmf_vanity::run::run
2 | loop | jb | library/core/src/iter/adapters/zip.rs | lxmf_vanity::jsonw::push_string
2 | loop | je | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
2 | loop | je | library/core/src/option.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | loop | je | library/core/src/ptr/mod.rs | lxmf_vanity::run::run
2 | loop | jne | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | loop | jne | library/core/src/slice/iter/macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
21 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
3 | branch | je | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
3 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | lxmf_vanity::startup_checks
3 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | lxmf_vanity::startup_checks
3 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | lxmf_vanity::startup_checks
3 | call | sha2::sha256::compress256 | - | <lxmf_vanity_core::identity::Identity>::refresh_hashes
3 | indexed | cmpb | subtle-2.6.1/src/lib.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
3 | indexed | movb | library/core/src/ptr/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
3 | indexed | movl | library/core/src/ptr/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
3 | indexed | movzbl | subtle-2.6.1/src/lib.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
3 | loop | jne | library/std/src/sync/once_lock.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
32 | indexed | movb | library/core/src/ptr/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | branch | jne | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | branch | jne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
4 | branch | jne | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | branch | jne | library/core/src/slice/iter/macros.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
4 | call | <curve25519_dalek::backend::serial::curve_models::ProjectivePoint>::double | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | call | memcpy | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | indexed | addq | library/core/src/num/uint_macros.rs | sha2::sha512::x86_avx2::compress
4 | indexed | cmpb | subtle-2.6.1/src/lib.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
4 | indexed | movb | curve25519-dalek-5.1.0/src/scalar.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | indexed | movdqu | library/core/src/mem/maybe_uninit.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | indexed | movq | library/core/src/mem/maybe_uninit.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | indexed | movups | library/core/src/mem/maybe_uninit.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | indexed | movzbl | subtle-2.6.1/src/lib.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
4 | indirect | callq | curve25519-dalek-5.1.0/src/edwards.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | loop | jne | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | loop | jne | library/core/src/iter/adapters/zip.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
5 | indexed | movups | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
5 | loop | jne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::save_identity
6 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
6 | indirect | callq | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
7 | branch | jbe | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
7 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
7 | indexed | movdqu | subtle-2.6.1/src/lib.rs | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select
8 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::sidecar::write_public_identity_info
8 | call | lxmf_vanity::encode::hex_into | - | lxmf_vanity::sidecar::write_public_identity_info
9 | indexed | movdqu | cli/src/encode.rs | <lxmf_vanity::output::OutputTarget>::save_identity
```

### aarch64-unknown-linux-gnu

```ct-baseline aarch64-unknown-linux-gnu
1 | branch | b.eq | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | b.eq | sha2-0.11.3/src/sha256.rs | sha2::sha256::compress256
1 | branch | b.eq | sha2-0.11.3/src/sha512.rs | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | branch | b.hi | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hi | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
1 | branch | b.hi | library/core/src/slice/index.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hs | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hs | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.hs | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | b.ls | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | b.ls | library/alloc/src/vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | b.ne | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.ne | curve25519-dalek-5.1.0/src/backend/serial/u64/field.rs | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k
1 | branch | b.ne | curve25519-dalek-5.1.0/src/edwards.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.ne | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | b.ne | library/core/src/array/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.ne | library/core/src/iter/range.rs | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select
1 | branch | cbnz | core/src/generator.rs | lxmf_vanity::run::run
1 | branch | cbnz | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | cbnz | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | cbz | cli/src/sidecar.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | cbz | core/src/generator.rs | lxmf_vanity::run::run
1 | branch | cbz | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | cbz | curve25519-dalek-5.1.0/src/field.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | cbz | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | tbnz | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | tbnz | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | branch | tbz | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | <lxmf_vanity::search::SearchError as alloc::string::SpecToString>::spec_to_string
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::encode::hex_into
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::fail
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::fail | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::identity::Identity>::ct_eq_all | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::fmt::write | - | <lxmf_vanity::search::SearchError as alloc::string::SpecToString>::spec_to_string
1 | call | core::panicking::panic | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic_bounds_check | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | call | core::panicking::panic_bounds_check | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic_const::panic_const_add_overflow | - | lxmf_vanity::encode::hex_into
1 | call | core::slice::index::slice_index_fail | - | lxmf_vanity::encode::hex_into
1 | call | getauxval | - | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | call | getauxval | - | sha2::sha256::compress256
1 | call | lxmf_vanity::goquote::quote_into | - | lxmf_vanity::sidecar::write_public_identity_info
1 | call | lxmf_vanity::sidecar::write_public_identity_info | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | memset | - | lxmf_vanity::encode::hex_into
1 | call | sha2::sha256::aarch64_sha2::compress | - | sha2::sha256::compress256
1 | call | sha2::sha512::aarch64_sha3::compress | - | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | indexed | strb | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | b.eq | cli/src/output/persist.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | b.ge | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | b.hi | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
1 | loop | b.hi | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
1 | loop | b.lo | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | b.ls | library/core/src/ops/range.rs | lxmf_vanity::run::run
1 | loop | b.ne | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | b.ne | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | b.ne | library/core/src/array/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | b.ne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
1 | loop | b.ne | library/core/src/iter/adapters/zip.rs | lxmf_vanity::jsonw::push_string
1 | loop | b.ne | library/core/src/slice/iter/macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | b.ne | library/std/src/sys/pal/unix/mod.rs | lxmf_vanity::run::run
1 | loop | cbnz | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | cbnz | library/alloc/src/boxed.rs | lxmf_vanity::run::run
1 | loop | cbnz | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | cbnz | library/core/src/num/uint_macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | cbnz | library/core/src/slice/iter/macros.rs | lxmf_vanity::jsonw::push_string
1 | loop | cbnz | library/core/src/slice/iter/macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | cbz | library/core/src/time.rs | lxmf_vanity::run::run
1 | loop | tbnz | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | tbnz | library/std/src/sync/once_lock.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | tbz | cli/src/output/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
10 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
2 | branch | b.eq | cpufeatures-0.3.2/src/lib.rs | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
2 | branch | b.eq | cpufeatures-0.3.2/src/lib.rs | sha2::sha256::compress256
2 | branch | b.eq | library/alloc/src/vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | branch | b.eq | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | branch | b.hs | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | branch | b.hs | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
2 | branch | b.ne | library/core/src/slice/iter/macros.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | branch | tbnz | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
2 | call | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | lxmf_vanity::sidecar::write_public_identity_info
2 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::to_bytes | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | lxmf_vanity::startup_checks
2 | call | memset | - | <lxmf_vanity::output::OutputTarget>::save_identity
2 | call | memset | - | <lxmf_vanity_core::generator::CandidateGenerator>::fail
2 | call | memset | - | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
2 | call | memset | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | indexed | ldrb | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | indexed | strb | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | indexed | strb | library/core/src/ptr/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | indirect | blr | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | loop | b.eq | library/core/src/slice/iter/macros.rs | lxmf_vanity::run::run
2 | loop | b.hi | library/core/src/option.rs | lxmf_vanity::run::run
2 | loop | b.lo | library/core/src/iter/adapters/zip.rs | lxmf_vanity::jsonw::push_string
2 | loop | b.ne | library/std/src/sync/once_lock.rs | lxmf_vanity::run::run
2 | loop | b.ne | library/std/src/sync/once_lock.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | loop | cbnz | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | loop | tbz | library/core/src/option.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
21 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
3 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | lxmf_vanity::startup_checks
3 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | lxmf_vanity::startup_checks
3 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | lxmf_vanity::startup_checks
3 | call | sha2::sha256::compress256 | - | <lxmf_vanity_core::identity::Identity>::refresh_hashes
3 | loop | b.ne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::save_identity
3 | loop | cbnz | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
3 | loop | cbz | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
4 | branch | b.ne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
4 | branch | b.ne | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
4 | call | <curve25519_dalek::backend::serial::curve_models::ProjectivePoint>::double | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | loop | b.ne | library/core/src/iter/adapters/zip.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
5 | branch | b.ne | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
5 | call | memcpy | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
6 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
6 | indexed | ldrb | subtle-2.6.1/src/lib.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
7 | branch | b.ls | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
7 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
8 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::sidecar::write_public_identity_info
8 | call | lxmf_vanity::encode::hex_into | - | lxmf_vanity::sidecar::write_public_identity_info
8 | indexed | ldrb | subtle-2.6.1/src/lib.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
```

### x86_64-unknown-linux-musl

```ct-baseline x86_64-unknown-linux-musl
1 | branch | ja | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | ja | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
1 | branch | jae | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | jae | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | jae | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | jb | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | branch | jbe | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | jbe | library/alloc/src/vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | jbe | library/core/src/slice/index.rs | lxmf_vanity::encode::hex_into
1 | branch | je | cli/src/sidecar.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | je | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | je | curve25519-dalek-5.1.0/src/field.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | je | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | branch | je | library/core/src/num/uint_macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | je | sha2-0.11.3/src/sha256.rs | sha2::sha256::compress256
1 | branch | je | sha2-0.11.3/src/sha512.rs | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | branch | jne | curve25519-dalek-5.1.0/src/backend/serial/u64/field.rs | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k
1 | branch | jne | curve25519-dalek-5.1.0/src/edwards.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | jne | library/core/src/array/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | jne | library/core/src/iter/adapters/step_by.rs | sha2::sha512::x86_avx2::compress
1 | branch | jne | library/core/src/iter/range.rs | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select
1 | branch | jne | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | branch | jne | library/core/src/slice/iter/macros.rs | sha2::sha512::x86_avx2::compress
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | <lxmf_vanity::search::SearchError as alloc::string::SpecToString>::spec_to_string
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::encode::hex_into
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::fail
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::fail | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::identity::Identity>::ct_eq_all | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic_bounds_check | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | call | core::panicking::panic_bounds_check | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic_const::panic_const_add_overflow | - | lxmf_vanity::encode::hex_into
1 | call | core::slice::index::slice_index_fail | - | lxmf_vanity::encode::hex_into
1 | call | lxmf_vanity::goquote::quote_into | - | lxmf_vanity::sidecar::write_public_identity_info
1 | call | lxmf_vanity::sidecar::write_public_identity_info | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | sha2::sha256::shani_cpuid::init_get::init_inner | - | sha2::sha256::compress256
1 | call | sha2::sha256::x86_sha::compress | - | sha2::sha256::compress256
1 | call | sha2::sha512::avx2_cpuid::init_get::init_inner | - | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | call | sha2::sha512::x86_avx2::compress | - | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | indexed | cmpb | subtle-2.6.1/src/lib.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
1 | indexed | movd | cli/src/encode.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | indexed | movdqu | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | indexed | movq | cli/src/encode.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | indexed | movq | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | indexed | movq | curve25519-dalek-5.1.0/src/field.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | indexed | movq | subtle-2.6.1/src/lib.rs | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select
1 | indexed | movzbl | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | indexed | movzbl | subtle-2.6.1/src/lib.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
1 | indexed | vmovdqa | sha2-0.11.3/src/sha512/x86_avx2.rs | sha2::sha512::x86_avx2::compress
1 | indirect | callq | core/src/generator.rs | <lxmf_vanity_core::generator::CandidateGenerator>::fail
1 | indirect | callq | core/src/identity.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | indirect | callq | core/src/identity.rs | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | indirect | callq | ed25519-dalek-3.0.0/src/verifying.rs | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | indirect | callq | library/core/src/array/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | indirect | callq | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | indirect | callq | library/core/src/ptr/mod.rs | lxmf_vanity::encode::hex_into
1 | indirect | callq | library/core/src/slice/specialize.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | ja | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | ja | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
1 | loop | ja | library/core/src/option.rs | lxmf_vanity::run::run
1 | loop | jb | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | jbe | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | je | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | je | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | je | library/core/src/num/mod.rs | lxmf_vanity::run::run
1 | loop | je | library/core/src/slice/iter/macros.rs | lxmf_vanity::run::run
1 | loop | je | library/core/src/time.rs | lxmf_vanity::run::run
1 | loop | je | library/std/src/panicking.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | jg | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | jne | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | jne | cli/src/run.rs | lxmf_vanity::run::run
1 | loop | jne | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | jne | library/core/src/array/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | jne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
1 | loop | jo | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
1 | loop | js | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
10 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
15 | indexed | movups | library/core/src/ptr/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | branch | jae | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | branch | jb | library/core/src/slice/iter/macros.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | branch | je | cpufeatures-0.3.2/src/lib.rs | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
2 | branch | je | cpufeatures-0.3.2/src/lib.rs | sha2::sha256::compress256
2 | branch | je | library/alloc/src/vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | branch | je | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
2 | branch | je | library/core/src/slice/iter/macros.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | branch | jne | core/src/generator.rs | lxmf_vanity::run::run
2 | branch | jne | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
2 | branch | jne | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
2 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
2 | call | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | <lxmf_vanity::output::OutputTarget>::save_identity
2 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | lxmf_vanity::sidecar::write_public_identity_info
2 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::to_bytes | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | lxmf_vanity::startup_checks
2 | indexed | addb | curve25519-dalek-5.1.0/src/scalar.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | indexed | movb | cli/src/encode.rs | lxmf_vanity::encode::hex_into
2 | indexed | movb | cli/src/encode.rs | lxmf_vanity::jsonw::push_string
2 | indexed | movb | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
2 | indexed | movdqu | core/src/identity.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | indexed | movdqu | curve25519-dalek-5.1.0/src/field.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | indexed | movups | core/src/identity.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | indexed | movups | library/core/src/ptr/mod.rs | <lxmf_vanity::search::SearchError as alloc::string::SpecToString>::spec_to_string
2 | indexed | movzbl | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | indirect | callq | core/src/identity.rs | lxmf_vanity::startup_checks
2 | indirect | callq | library/core/src/mem/mod.rs | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
2 | indirect | callq | library/core/src/slice/specialize.rs | <lxmf_vanity_core::generator::CandidateGenerator>::fail
2 | indirect | callq | library/core/src/slice/specialize.rs | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
2 | indirect | callq | library/core/src/slice/specialize.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | loop | ja | library/core/src/num/mod.rs | lxmf_vanity::run::run
2 | loop | jb | library/core/src/iter/adapters/zip.rs | lxmf_vanity::jsonw::push_string
2 | loop | je | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
2 | loop | je | library/core/src/option.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | loop | je | library/core/src/ptr/mod.rs | lxmf_vanity::run::run
2 | loop | jne | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | loop | jne | library/core/src/slice/iter/macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
21 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
3 | branch | je | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
3 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | lxmf_vanity::startup_checks
3 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | lxmf_vanity::startup_checks
3 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | lxmf_vanity::startup_checks
3 | call | sha2::sha256::compress256 | - | <lxmf_vanity_core::identity::Identity>::refresh_hashes
3 | indexed | cmpb | subtle-2.6.1/src/lib.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
3 | indexed | movb | library/core/src/ptr/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
3 | indexed | movl | library/core/src/ptr/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
3 | indexed | movzbl | subtle-2.6.1/src/lib.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
3 | loop | jne | library/std/src/sync/once_lock.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
32 | indexed | movb | library/core/src/ptr/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | branch | jne | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | branch | jne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
4 | branch | jne | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | branch | jne | library/core/src/slice/iter/macros.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
4 | call | <curve25519_dalek::backend::serial::curve_models::ProjectivePoint>::double | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | indexed | addq | library/core/src/num/uint_macros.rs | sha2::sha512::x86_avx2::compress
4 | indexed | cmpb | subtle-2.6.1/src/lib.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
4 | indexed | movb | curve25519-dalek-5.1.0/src/scalar.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | indexed | movdqu | library/core/src/mem/maybe_uninit.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | indexed | movq | library/core/src/mem/maybe_uninit.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | indexed | movups | library/core/src/mem/maybe_uninit.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | indexed | movzbl | subtle-2.6.1/src/lib.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
4 | indirect | callq | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | indirect | callq | curve25519-dalek-5.1.0/src/edwards.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | loop | jne | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
4 | loop | jne | library/core/src/iter/adapters/zip.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
5 | indexed | movups | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
5 | loop | jne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::save_identity
6 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
7 | branch | jbe | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
7 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
7 | indexed | movdqu | subtle-2.6.1/src/lib.rs | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select
7 | indirect | callq | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
8 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::sidecar::write_public_identity_info
8 | call | lxmf_vanity::encode::hex_into | - | lxmf_vanity::sidecar::write_public_identity_info
9 | indexed | movdqu | cli/src/encode.rs | <lxmf_vanity::output::OutputTarget>::save_identity
```

### aarch64-unknown-linux-musl

```ct-baseline aarch64-unknown-linux-musl
1 | branch | b.eq | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | b.eq | sha2-0.11.3/src/sha256.rs | sha2::sha256::compress256
1 | branch | b.eq | sha2-0.11.3/src/sha512.rs | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | branch | b.hi | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hi | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
1 | branch | b.hi | library/core/src/slice/index.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hs | cli/src/encode.rs | lxmf_vanity::encode::hex_into
1 | branch | b.hs | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.hs | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | b.ls | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | b.ls | library/alloc/src/vec/mod.rs | lxmf_vanity::encode::hex_into
1 | branch | b.ne | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.ne | curve25519-dalek-5.1.0/src/backend/serial/u64/field.rs | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k
1 | branch | b.ne | curve25519-dalek-5.1.0/src/edwards.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.ne | library/alloc/src/vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | b.ne | library/core/src/array/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | b.ne | library/core/src/iter/range.rs | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select
1 | branch | cbnz | core/src/generator.rs | lxmf_vanity::run::run
1 | branch | cbnz | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | cbnz | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | cbz | cli/src/sidecar.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | branch | cbz | core/src/generator.rs | lxmf_vanity::run::run
1 | branch | cbz | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | cbz | curve25519-dalek-5.1.0/src/field.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | branch | cbz | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | tbnz | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
1 | branch | tbnz | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | branch | tbz | library/core/src/iter/traits/iterator.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | <lxmf_vanity::search::SearchError as alloc::string::SpecToString>::spec_to_string
1 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::encode::hex_into
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501 | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
1 | call | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::fail
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::blank | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::generator::CandidateGenerator>::fail | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | <lxmf_vanity_core::identity::Identity>::ct_eq_all | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::generator::CandidateGenerator>::blank
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | <lxmf_vanity_core::identity::Identity>::from_file_bytes
1 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::fmt::write | - | <lxmf_vanity::search::SearchError as alloc::string::SpecToString>::spec_to_string
1 | call | core::panicking::panic | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic_bounds_check | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
1 | call | core::panicking::panic_bounds_check | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | call | core::panicking::panic_const::panic_const_add_overflow | - | lxmf_vanity::encode::hex_into
1 | call | core::slice::index::slice_index_fail | - | lxmf_vanity::encode::hex_into
1 | call | getauxval | - | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | call | getauxval | - | sha2::sha256::compress256
1 | call | lxmf_vanity::goquote::quote_into | - | lxmf_vanity::sidecar::write_public_identity_info
1 | call | lxmf_vanity::sidecar::write_public_identity_info | - | <lxmf_vanity::output::OutputTarget>::save_identity
1 | call | memset | - | lxmf_vanity::encode::hex_into
1 | call | sha2::sha256::aarch64_sha2::compress | - | sha2::sha256::compress256
1 | call | sha2::sha512::aarch64_sha3::compress | - | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
1 | indexed | strb | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | b.eq | cli/src/output/persist.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | b.ge | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | b.hi | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
1 | loop | b.hi | library/core/src/intrinsics/mod.rs | lxmf_vanity::run::run
1 | loop | b.lo | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | b.ls | library/core/src/ops/range.rs | lxmf_vanity::run::run
1 | loop | b.ne | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | b.ne | cli/src/search.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | b.ne | library/core/src/array/mod.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | b.ne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
1 | loop | b.ne | library/core/src/iter/adapters/zip.rs | lxmf_vanity::jsonw::push_string
1 | loop | b.ne | library/core/src/slice/iter/macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | b.ne | library/std/src/sys/pal/unix/mod.rs | lxmf_vanity::run::run
1 | loop | cbnz | cli/src/jsonw.rs | lxmf_vanity::jsonw::push_string
1 | loop | cbnz | library/alloc/src/boxed.rs | lxmf_vanity::run::run
1 | loop | cbnz | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | cbnz | library/core/src/num/uint_macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | cbnz | library/core/src/slice/iter/macros.rs | lxmf_vanity::jsonw::push_string
1 | loop | cbnz | library/core/src/slice/iter/macros.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | cbz | library/core/src/time.rs | lxmf_vanity::run::run
1 | loop | tbnz | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::save_identity
1 | loop | tbnz | library/std/src/sync/once_lock.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
1 | loop | tbz | cli/src/output/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
10 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
2 | branch | b.eq | cpufeatures-0.3.2/src/lib.rs | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from
2 | branch | b.eq | cpufeatures-0.3.2/src/lib.rs | sha2::sha256::compress256
2 | branch | b.eq | library/alloc/src/vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | branch | b.eq | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | branch | b.hs | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | branch | b.hs | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
2 | branch | b.ne | library/core/src/slice/iter/macros.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | branch | tbnz | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from
2 | call | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <alloc::raw_vec::RawVec<u8>>::grow_one | - | lxmf_vanity::sidecar::write_public_identity_info
2 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::to_bytes | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <curve25519_dalek::window::LookupTable<curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::select | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | call | <x25519_dalek::x25519::PublicKey as core::convert::From<&x25519_dalek::x25519::StaticSecret>>::from | - | lxmf_vanity::startup_checks
2 | call | memset | - | <lxmf_vanity::output::OutputTarget>::save_identity
2 | call | memset | - | <lxmf_vanity_core::generator::CandidateGenerator>::fail
2 | call | memset | - | <lxmf_vanity_core::generator::CandidateGenerator>::take_winner
2 | call | memset | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | indexed | ldrb | curve25519-dalek-5.1.0/src/edwards.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
2 | indexed | strb | library/core/src/ptr/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | indexed | strb | library/core/src/ptr/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
2 | indirect | blr | core/src/generator.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | loop | b.eq | library/core/src/slice/iter/macros.rs | lxmf_vanity::run::run
2 | loop | b.hi | library/core/src/option.rs | lxmf_vanity::run::run
2 | loop | b.lo | library/core/src/iter/adapters/zip.rs | lxmf_vanity::jsonw::push_string
2 | loop | b.ne | library/std/src/sync/once_lock.rs | lxmf_vanity::run::run
2 | loop | b.ne | library/std/src/sync/once_lock.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
2 | loop | cbnz | library/alloc/src/raw_vec/mod.rs | <lxmf_vanity::output::OutputTarget>::verify_owned
2 | loop | tbz | library/core/src/option.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
21 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <&curve25519_dalek::edwards::EdwardsPoint as core::ops::arith::Add<&curve25519_dalek::backend::serial::curve_models::AffineNielsPoint>>::add
3 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from
3 | call | <ed25519_dalek::hazmat::ExpandedSecretKey as core::convert::From<&[u8; 32]>>::from | - | lxmf_vanity::startup_checks
3 | call | <ed25519_dalek::verifying::VerifyingKey as core::convert::From<&ed25519_dalek::hazmat::ExpandedSecretKey>>::from | - | lxmf_vanity::startup_checks
3 | call | <lxmf_vanity_core::identity::Identity>::refresh_hashes | - | lxmf_vanity::startup_checks
3 | call | sha2::sha256::compress256 | - | <lxmf_vanity_core::identity::Identity>::refresh_hashes
3 | loop | b.ne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity::output::OutputTarget>::save_identity
3 | loop | cbnz | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
3 | loop | cbz | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::run::run
4 | branch | b.ne | library/core/src/iter/adapters/zip.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
4 | branch | b.ne | library/core/src/iter/adapters/zip.rs | lxmf_vanity::encode::hex_into
4 | call | <curve25519_dalek::backend::serial::curve_models::ProjectivePoint>::double | - | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
4 | loop | b.ne | library/core/src/iter/adapters/zip.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
5 | branch | b.ne | library/core/src/iter/range.rs | <curve25519_dalek::edwards::EdwardsBasepointTable as curve25519_dalek::traits::BasepointTable>::mul_base
5 | call | memcpy | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
6 | call | <&curve25519_dalek::backend::serial::u64::field::FieldElement51 as core::ops::arith::Mul>::mul | - | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
6 | indexed | ldrb | subtle-2.6.1/src/lib.rs | std::sys::backtrace::__rust_begin_short_backtrace::<<lxmf_vanity::search::Searcher>::run::{closure#1}::{closure#1}, ()>
7 | branch | b.ls | library/alloc/src/raw_vec/mod.rs | lxmf_vanity::sidecar::write_public_identity_info
7 | call | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow2k | - | <curve25519_dalek::backend::serial::u64::field::FieldElement51>::pow22501
8 | call | <alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global> | - | lxmf_vanity::sidecar::write_public_identity_info
8 | call | lxmf_vanity::encode::hex_into | - | lxmf_vanity::sidecar::write_public_identity_info
8 | indexed | ldrb | subtle-2.6.1/src/lib.rs | <lxmf_vanity_core::identity::Identity>::ct_eq_all
```

## Advisory scanner: cargo-deny

Pinned release: cargo-deny 0.22.2 (published 2026-11-27),
<https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.22.2>. The policy is `deny.toml`.

| Archive | SHA-256 |
| --- | --- |
| `cargo-deny-0.22.2-aarch64-apple-darwin.tar.gz` (local) | `901e729e66a544985d85762b75d6e109e06a67372c8176a4faf7ef30ec2468cd` |
| `cargo-deny-0.22.2-x86_64-unknown-linux-musl.tar.gz` (CI) | `9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf` |

The darwin binary inside the archive has SHA-256
`266eef18b69cb21ae89440f0efb5ca7c0d01da72fdba1a414368bd470d7f60d3`.

Review (2026-12-02): the darwin archive matched both the published `.sha256` file and the GitHub
asset digest; the Linux value is the published one (that archive was not downloaded here).
Changelog read from 0.19.6 to 0.22.2. This is a checksum and changelog review, not a source audit.

### Scans

Both used the RustSec advisory database `9f3c50ad6a9b0dd1c74c5a15e16df52c7e29604c`
(2026-12-02T10:17:49+01:00).

- 2026-12-02 11:23 UTC: one finding,
  [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) in curve25519-dalek
  5.0.0 (wrong results from the AVX-512 backend). **Disposition: fixed by bumping to 5.1.0, owner
  decision 2026-12-02.**
- 2026-12-02 13:04 UTC, on curve25519-dalek 5.1.0: `advisories ok`. No unmaintained, unsound or
  yanked crates.
- 2026-12-16 19:24 UTC, on the dependency update, database
  `6ec1da012ca7d3ca50dbd106194d42cbf6d84f3b` (2026-12-16T11:38:03+01:00), with a local cargo-deny
  0.19.5 rather than the pinned release: `advisories ok`. CI runs the pinned 0.22.2.

### curve25519-dalek 5.0.0 to 5.1.0

Source diff of the published crates, read on 2026-12-02 by the implementer (AI-assisted);
**reviewed by:** not independently reviewed (owner decision 2026-12-02). The orchestrator
checked that `build.rs` is byte-identical and that no added line has `unsafe`, `asm!` or `include!`.

- Checksum in `Cargo.lock`: `94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f`. No
  other package, version or feature changed.
- `build.rs` is byte-identical. Dependencies are unchanged except the new development dependency
  `hex-literal`.
- The fix: `F51x4Unreduced::negate_lazy` in the AVX-512 backend subtracted from 16p, which
  multiplication results can exceed; it now subtracts from 32p.
- On the serial 64-bit path that release builds use: subtraction and negation compute the same
  16p constants through a named array, and `square` and `square2` call a new `square_limbs`
  function (the old body of the `pow2k` loop) instead of `pow2k(1)`.
- NAF digit handling in the variable-time multiplications moved into one macro.
- Additions that this tool does not call: stricter point decompression, `HalfWidthScalar`, a
  variable-time triple-base multiplication and its constant tables. The new tables and the new
  multiplication were not verified here.
- The added source lines contain no `unsafe`, assembly or `include!`. The license file gained one
  copyright line.

### Updates of 2026-12-16

Source diffs of the published crates, read on 2026-12-16 by the implementer (AI-assisted);
**reviewed by:** not independently reviewed. Checksums are in `Cargo.lock` and `THIRD_PARTY.md`.

- **sha2 0.11.3:** backend selection reworked; the x86 AVX2 SHA-512 backend now also requires
  BMI1 and BMI2, and a CPU without them uses the portable code. A big-endian AArch64 fix and a
  refactor of the portable code. Message schedule and table indices come from round counters.
- **cpufeatures 0.3.2:** a new build script runs the configured `rustc --print target-features`
  and writes one macro file into `OUT_DIR`, so that feature names this rustc does not know fall
  back to run-time detection. AArch64 Linux detection also reads `AT_HWCAP2`. Reviewed as
  build-time code in `THIRD_PARTY.md`.
- **getrandom 0.4.4:** the Apple backend calls `CCRandomGenerateBytes`. The build script, Linux
  and Windows backends are unchanged.
- **block-buffer 0.12.2:** `Sealed::get_pos` is now `unsafe fn` with the same body.
  **hybrid-array 0.4.16:** `Array::assume_init` is `const` and forgets its input after the copy.
- **signal-hook-registry 1.4.9:** a QNX flag, deprecation attributes and test changes; the handler
  code we use is unchanged.
- **windows-sys and windows-link 0.101.0:** of the symbols we use, only the two NT `BOOLEAN` fields
  changed type (`u8` instead of `bool`); constants and function signatures are the same apart from
  literal suffixes. The link macro now declares `unsafe extern` blocks. windows-sys 0.61.2 stays
  in `Cargo.lock` for `rustix` and `errno`, which no release target compiles on Windows.

# Changelog

All notable user-visible changes are recorded here.

## v2.0.3

### Changed

- Faster segmented search. The generator computes the Ed25519 public keys of each batch of fresh seeds (8 on macOS, 64 elsewhere) together, with one constant-time field inversion for the batch instead of one per candidate. Every candidate still gets its own seed from the operating system, and the winning identity is re-derived the usual way before it is saved. In [paired measurements](rust/BENCHMARKS.md#rust-11010-and-batched-ed25519-keys-2026-12-30) on an Apple M1 the segmented search ran 1.26 to 1.34 times as fast with one and eight workers. Independent mode is unchanged.
- The Rust toolchain is 1.101.0 (was 1.100.1). The constant-time review of the generated code and the statistical timing check were repeated for it and for the new code (see [rust/SECURITY-REVIEW.md](rust/SECURITY-REVIEW.md)); the timing tool now also times the batched derivation.
- The identity file format, JSON output, flags and exit statuses are unchanged.

## v2.0.2

### Fixed

- `verify.py` reports a metadata verdict only when it checked the sidecar. A missing sidecar or `--no-metadata` no longer produces a passing metadata line.
- The verifier omits provider exception messages and import names that may contain private input. Missing verification dependencies return exit code 2. Other provider failures return 1.

### Changed

- The Rust CLI formats numbers directly into the public JSON buffer and reserves space for the public key fields. The JSON format and identity file format are unchanged.
- The conformance runner checks public identity vectors with up to four workers and preserves case order in its reports. Interactive tests still run serially.

## v2.0.1

### Changed

- Releases publish seven files instead of 37: one zip per platform, `SHA256SUMS` and its Sigstore signature `SHA256SUMS.sigstore.json`. Each zip holds the `lxmf-vanity` executable, its license notices and `build-info.txt`. See [README.md](README.md#install-and-first-run) for verification.
- Faster Rust search on Apple Silicon in [paired measurements](rust/BENCHMARKS.md). Small attempt caps avoid starting idle workers. On macOS the segmented generator holds up to eight pending signing seeds per worker.
- Rust dependencies updated: sha2 0.11.3, getrandom 0.4.4 and windows-sys 0.101.0. On macOS keys now come from `CCRandomGenerateBytes` instead of `getentropy`. Both draw from the system random generator.
- The Go v1 sources and the Makefile are removed from `main`. Go v1 is developed, tested and released only from the `release/v1` branch until 2027-12-31; install it with `go install github.com/CyberKiska/lxmf-vanity-address-generator@v1.0.0` (or the newest v1 patch). The root `go.mod` stays so that `@latest` keeps resolving to v1.
- CI on `main` no longer runs Go lint, race, fuzz or govulncheck, or the Go leg of the reference checks; `release/v1` runs them.

## v2.0.0

Version 2 is a rewrite of the tool in Rust. It keeps the identity file format,
key derivation, flags, exit statuses, JSON fields and file-safety rules of Go
v1, and the release bundles keep their names. Go v1 stays supported until
2027-12-31.

### Changed

- The command-line tool is built from the Rust workspace in `rust/` (Rust 1.100.1, committed `Cargo.lock`). Install it from the attested release bundles, or from the release tag with `cargo install --locked --path rust/cli`. `go install` installs only Go v1.
- Every intended difference from Go v1 is listed in `rust/DEVIATIONS.md`, which the release notes publish in full:
  - `GODEBUG=fips140=on` or `debug` now refuses to search, dry-run, benchmark or inspect: this build has no validated FIPS 140-3 module. `fips140=only` still fails with exit status 1, with different wording, and an unknown `fips140` value gives one error line (exit status 2) instead of a crash trace.
  - The default `--workers` is the number of available CPUs; `GOMAXPROCS` is ignored.
  - `--version` names the Rust compiler instead of Go.
  - A failing system random source is reported as an error instead of crashing the process, and a match already found can still be saved.
  - `--inspect` combined with several other flags always names the first one.
  - A few unusual non-ASCII patterns get the other of two usage-error messages.
  - An error reported only when a file is closed goes unnoticed; saved files are still flushed and read back.
  - The Linux binaries are static position-independent executables with no ELF interpreter.
  - On Windows, names such as `CON.txt` are refused on every Windows version.
- Release workflow: the Rust builds are the release bundles, and every file in a bundle starts with the binary's name, so several bundles unpacked into one folder do not overwrite each other's license notices. Main builds no Go binaries and refuses v0 and v1 tags; Go v1 patch releases come from the `release/v1` branch and are not marked "Latest". The daily reference checks run on the Rust build and, while Go v1 is supported, on a Go v1 build.

### Security and supply chain

- Direct dependencies are limited to a reviewed list (`x25519-dalek`, `ed25519-dalek`, `sha2`, `subtle`, `zeroize`, `getrandom`, `rustix`, `signal-hook`, `windows-sys`), enforced in CI. `unsafe` code is forbidden outside the Windows platform layer. Secrets come only from the operating system's random source.
- `rust/THIRD_PARTY.md` inventories every package with its license and checksum, each bundle carries the license notices, and RustSec advisories are checked for every release commit with a pinned, checksum-verified `cargo-deny`, with no exceptions.
- Each target is built twice on fresh native runners, offline from vendored crates checked against `Cargo.lock`, and the copies are compared byte for byte. The native jobs execute the downloaded bytes, inspect their linkage and run the conformance suite, alone and against the Go v1.0.0 release; the Linux x86-64 bundle runs the RNS/LXMF reference checks with both providers. Attestation and publication wait for all of these.
- The Rust build is not FIPS 140-3 validated.
- There has been no independent security review. The project's own reviews, including the procedure for checking that secret-dependent code stays constant time in the generated code, are recorded in `rust/SECURITY-REVIEW.md`.
- Go v1 is supported until 2027-12-31, with backports limited to security, protocol-correctness and key-loss or recovery fixes. The `v1.0.0` tag stays frozen.

### Performance

- On an Apple M1, the release candidate measured 1.37–1.46 times the Go v1.0.0 rate in segmented mode and 2.16–2.29 times in independent mode (1 and 8 workers, paired interleaved runs). Linux and Windows performance has not been measured.

### Acknowledgements

- The Rust port started from an independent Rust rewrite of this tool by sozidatel (https://github.com/sozidatel).

## v1.0.0 (2026-11-28)

### Added

- Startup known-answer checks for standard and segmented derivation.
- Preflighted fallback output, save retries, a retry deadline, and fresh two-interrupt discard confirmation.
- Search attempt/time limits, public JSON results, public-only identity inspection, and reproducible `--version` output.
- Progress probability and remaining-time estimates; plain pipes receive infrequent status lines.
- Canonical Go module path, installation and security-reporting guidance.
- Current stable RNS/LXMF compatibility workflows with both providers, actual LXMF delivery construction, recorded wheel provenance, and scheduled failure notification.
- Five native artifact smoke jobs, cross-host reproducibility checking, isolated attestations and owner-tag release publication, all using the same artifact bytes.
- `make lint` and `make gate` with a shared build-target list.

### Changed

- macOS releases target Apple Silicon (arm64). Linux and Windows releases support amd64 and arm64.

- The default segmented generator draws both inputs independently at segment start, refreshes the signing seed for each discarded candidate, and replaces the X25519 half after 65,536 candidates. `--generator independent` redraws both halves for every candidate.
- CLI parsing is independent of execution; help succeeds and invalid arguments exit with status 2 before searching.
- Progress and notices use stderr; stdout contains only the final public result.
- Public sidecars disclose only a quoted basename. The verifier explicitly reports absent/skipped metadata and gives remediation for legacy unlabelled private exports.
- CI selects its toolchain from `go.mod`, checks all five target vets and module hygiene, and runs Python tests on Linux/macOS/Windows.
- One build job compiles the five binaries and installs the vulnerability scanner once. Native smoke, FIPS and reference checks use those artifacts. The Apple Silicon job also checks cross-host reproducibility.
- Verification dependencies updated to cryptography 50.0.2 and pycparser 3.11 with wheel hashes; artifact uploads use the pinned 7.0.2 action.

### Fixed

- Saves recheck directory permissions after search, reuse recovery slots for missing files, and verify the final name when a hard link succeeds despite a filesystem error. Both identity and sidecar publication now flush the directory where supported.
- Completed matching candidates survive another worker's returned error and search cancellation; worker errors remain diagnostics.
- Blocked progress and closed pipes cannot delay saving a winner. Failed final delivery returns status 3 when an identity was saved.
- Save gates rederive fields and recheck the pattern; exact bounded read-back, retained complete temporaries, hard-link corruption detection and bounded recovery state prevent false saved reports.
- Preflight exercises writing, sync, publication and read-back. Moved output directories remain anchored and are reported as saved deviations.
- Explicit recovery discard returns cancellation status 130 even when unverified files and warnings remain.
- Directory-sync limitations preserve other errors; artifact smoke accepts only the explicitly reported Windows durability and ACL limitations.
- Windows path validation rejects trailing separators in either syntax.
- A complete save exits 0 on Windows: unavailable directory flushing is reported as a notice (new `notices` JSON field and `Note:` lines), not a deviation.
- A sidecar collision no longer reports a deleted temporary as a verified recovery file.
- Hard-link failures reported as `errors.ErrUnsupported` (including on Windows) use the exclusive-create fallback.
- Recovery explains when the output directory is no longer at its path and retries cannot be redirected.
- `--allow-inherited-windows-acl` outside Windows is a usage error (status 2).
- Final text and JSON results retain output-protection notices, including notices discovered after preflight.

### Security

- Unsafe Unix directory ownership/write modes are refused. Private-file ownership/mode are checked before writing secrets and during read-back. An explicit portable override reports accepted weaknesses; Windows retains acknowledgement of unverified ACLs.
- Secret aggregates use pointers and owned private buffers are cleared before final output, subject to Go/runtime and operating-system limits.
- Best-effort Unix core-dump suppression and Linux dumpability reduction occur before handling private input.
- Release builds use Go 1.27.4 with a Go 1.26.11 minimum, including the November toolchain security updates and the Windows `os.Root` fix for GO-2026-6604.
- Reference dependencies are hash-pinned; upstream code runs with read-only permissions and without privileged-job executable reuse.
- The verifier reports upstream exception types without printing exception values that could contain private identity material.

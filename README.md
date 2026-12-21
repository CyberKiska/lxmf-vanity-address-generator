# LXMF Vanity Address Generator

A cross-platform, parallel command-line tool that generates Reticulum identities whose
`lxmf.delivery` destination has a chosen hexadecimal prefix and/or suffix.
Version 2 is written in Rust; the original Go version 1 stays available and
supported until 2027-12-31 (see [Staying on Go v1](#staying-on-go-v1)).
Python is used for optional verification and reference tests, never in the search loop.

## Install and first run

Download the zip for your platform from the newest release on
[Releases](https://github.com/CyberKiska/lxmf-vanity-address-generator/releases):
`lxmf-vanity-<version>-linux-amd64.zip`, `-linux-arm64`, `-darwin-arm64`,
`-windows-amd64` or `-windows-arm64`. Each zip holds one folder with the `lxmf-vanity`
executable (`lxmf-vanity.exe` on Windows), its license notices and `build-info.txt`.
A release also has `SHA256SUMS`, which lists the zips, and `SHA256SUMS.sigstore.json`,
the Sigstore signature that the tag's release workflow made for it. Releases are
immutable. Owner-created `vMAJOR.MINOR.PATCH` tags publish these files after all
gates pass. Release-candidate tags (`-rc.N`) are built, checked and attested, but
not published.

Verify the download with the [GitHub CLI](https://cli.github.com/), in the download
folder. The following Linux example assumes v2.0.2 has been published. Use the tag
and filenames of the release you downloaded.

```bash
gh attestation verify SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --repo CyberKiska/lxmf-vanity-address-generator --source-ref refs/tags/v2.0.2
sha256sum --ignore-missing -c SHA256SUMS
unzip lxmf-vanity-v2.0.2-linux-amd64.zip
./lxmf-vanity-v2.0.2-linux-amd64/lxmf-vanity --version
```

On macOS use `shasum -a 256 --ignore-missing -c SHA256SUMS`. On Windows compare
`(Get-FileHash <zip>).Hash` with the zip's line in `SHA256SUMS`. `gh release verify
v2.0.2 --repo CyberKiska/lxmf-vanity-address-generator` checks the release itself,
and each executable is also attested on its own (see [Development and
distribution](#development-and-distribution)). Checksums detect corruption; the
signature and the attestations bind the bytes to the tagged build. Pull-request
artifacts are unattested test builds. Releases up to v2.0.0 published each binary as
a loose file, with a `.sha256` file and the notices next to it.
Read [SECURITY.md](SECURITY.md) before creating an identity.

Platforms:

- **Linux** amd64 and arm64: static position-independent executables with no ELF
  interpreter and no shared-library dependencies, so they need no particular C library.
- **macOS** on Apple Silicon. The binary declares macOS 13.0 as its minimum, but
  macOS 13 has not been tested and is not claimed as supported.
- **Windows** x64 and arm64, built with the static C runtime: the import tables name
  only Windows system DLLs, no Visual C++ runtime. A run on a clean system without
  the Visual C++ runtime installed has not been tested.

Build from source with the Rust toolchain that `rust/rust-toolchain.toml` pins
(1.100.1; `rustup` selects it automatically), from the release tag:

```bash
git clone --branch v2.0.2 https://github.com/CyberKiska/lxmf-vanity-address-generator.git
cd lxmf-vanity-address-generator
cargo install --locked --path rust/cli
lxmf-vanity --version
```

The command is named `lxmf-vanity`, like the downloads. A source build reports
`2.0.2`; release builds report the tag, `v2.0.2`. The attested release builds are the
qualified artifacts: a plain source build on Linux is dynamically linked, and
`go install` cannot install version 2.

```bash
identity_dir="$HOME/.lxmf-identities"
mkdir -m 700 "$identity_dir"
lxmf-vanity --prefix cafe --out "$identity_dir/cafe"
lxmf-vanity --prefix abc --postfix def --workers 4 --out "$identity_dir/abc-def"
```

Use a directory you control, outside the source checkout, shared folders and
automatically synchronized folders. Each output name must be new. Back up a successfully saved identity
securely before using it with Reticulum.

Patterns are case-insensitive hexadecimal, matched against the final
32-character destination address. Both conditions must match when supplied.
Their combined length cannot exceed 32. All arguments must be flags; unused
positional arguments are rejected before any output files are created.

| Option | Meaning |
|---|---|
| `--prefix <hex>` | Desired address prefix |
| `--postfix <hex>` | Desired address suffix |
| `--generator segmented\|independent` | Default segmented; independent redraws both halves for every candidate |
| `--workers <int>` | Parallel workers, 1–256; defaults to the available CPUs |
| `--json` | One public result object for generation, inspection, benchmark, version and failures |
| `--version` | Print build version, compiler version and target |
| `--inspect <file>` | Print public metadata only; no search or writes |
| `--out <path>` | Private identity file; defaults to `identity` |
| `--fallback-out <path>` | Separately preflighted fallback file |
| `--save-retry-timeout <duration>` | Recovery deadline between I/O operations; 0 retries indefinitely |
| `--max-attempts <n>` | Exact reserved candidate cap; 0 is unlimited |
| `--timeout <duration>` | Search limit; a completed winner is still saved |
| `--dry-run` | Search until a match, then discard its private identity |
| `--benchmark <duration>` | Measure complete secure generation without saving; e.g. `30s` |
| `--include-private-exports` | Include reversible Base64/Base32 private exports in the sidecar |
| `--allow-weak-output-protection` | Explicitly accept failed/unavailable protection checks with specific notices |
| `--allow-inherited-windows-acl` | Explicitly accept an already secured Windows directory's inherited ACL |

At least one pattern is required outside benchmark mode. Search time is random:
`16^(prefix length + postfix length)` is the expected attempt count, not a
deadline. Progress shows the fraction of equivalent searches estimated to have
succeeded by that attempt count, and median/95% additional waiting times at the
measured rate. These are statistical estimates, not completion percentages or
deadlines. Failed attempts do not reduce the remaining-time distribution.
Use short patterns initially. `--dry-run` cannot produce a usable
identity because the private bytes are discarded; use `--benchmark` to measure
performance.

The default worker count is the number of CPUs the operating system makes
available, clamped to 1–256. Version 2 does not read the `GOMAXPROCS`
environment variable, which set the default in Go v1.

## Changes from Go v1

Version 2 keeps the identity format, key derivation, flags, exit statuses, JSON
fields and file-safety rules of Go v1. Every intended difference is listed, with
its reason, in the [deviation register](rust/DEVIATIONS.md), which each release's
notes publish in full. The ones most users notice: `--version` names the Rust
compiler; the default worker count no longer reads `GOMAXPROCS`; a failing
system random source is reported as an error instead of crashing; and the Linux
binaries are static.

**FIPS 140-3.** The Rust build is not FIPS 140-3 validated and contains no
validated cryptographic module. It still honors an explicit FIPS request in
`GODEBUG`, read as Go reads it (comma-separated `key=value` settings, the
rightmost `fips140` wins), before any cryptographic work or file access:
`fips140=on` or `debug` refuses search, dry run, benchmark and inspection with
exit status 1; `fips140=only` fails with exit status 1, as in Go v1; an unknown
`fips140` value is a usage error (exit status 2) for every command. `fips140=off`,
or no setting, runs normally. Apart from an unknown value, `--help`, `--version`
and usage errors behave as without the setting.

**Performance.** On an Apple M1 (4 performance and 4 efficiency cores), the
release candidate `v2.0.0-rc.1` measured 1.37–1.46 times the Go v1.0.0 rate in segmented mode
and 2.16–2.29 times in independent mode, with 1 and 8 workers, in paired,
interleaved runs; background indexing was running during the measurement.
For the Rust v2 comparison on an M3 Max, see the
[measurements, trade-offs and reproduction commands](rust/BENCHMARKS.md).
Linux and Windows performance has not been measured. Use `--benchmark` on your
own hardware.

## Compatibility

The implementation matches Reticulum's identity and LXMF delivery construction:

```text
public_identity = X25519_public || Ed25519_public
identity_hash   = SHA256(public_identity)[:16]
name_hash       = SHA256(UTF8("lxmf.delivery"))[:10]
destination     = SHA256(name_hash || identity_hash)[:16]
private_file    = X25519_private[32] || Ed25519_seed[32]
```

The 64-byte private file loads directly with `RNS.Identity.from_file()` and
`rnid`. Newly generated X25519 private bytes use Reticulum's canonical scalar
mask. Existing imported encodings are never rewritten by the verifier.

The reference workflow resolves the latest stable, non-yanked RNS and LXMF
releases at run start, then installs those exact versions as wheels. It is
configured to run daily and on builds, with both PyCA and internal providers.
Per-run summaries and provenance artifacts record selected versions, providers,
Python/pip versions and installed wheel hashes. The 1.4.2 fixture is historical;
the unchanged 131-vector corpus is the byte-level contract. Tests include actual
LXMF delivery registration, signatures, encryption, loading files saved by this tool and `rnid`
imports. The CLI also inspects a file saved by RNS and checks its public
identity, delivery address and preservation of the original private bytes.
RNS 1.6.2 and LXMF 1.3.2 pass these checks with both providers. Mismatches
or unavailable checks block builds; for the release bytes every check must
complete. The daily run also checks a Go v1 build while Go v1 is supported; there
only specifically recognised optional `rnid` option changes become an explicit
skipped-check warning. Scheduled jobs may be delayed or disabled after repository inactivity.

The Base64 export is URL-safe for `rnid -M=<value>`; the equals form is necessary
when an encoded value begins with `-`. Real private exports should never be
passed on a command line, where process listings and shell history expose them.
Applications expecting standard Base64 should receive the 64-byte identity file
instead. No single mandatory reference version is embedded in the tool.

## Output protection and recovery

Two files are produced:

1. `<out>`: the sensitive 64-byte private identity.
2. `<out>.txt`: public address, identity hash, public keys, full specifier and quoted private filename (no absolute directory).

The sidecar is public-only unless `--include-private-exports` is supplied.
With that option, **both files contain private identity material**. Base64 and
Base32 are reversible encodings, not encryption. Never commit private output;
ignore rules cannot cover arbitrary `--out` names. A short vanity prefix does
not authenticate a correspondent: compare the full destination address.

On Unix-like systems, the opened directory must be owned by the effective user
or root and must not be group/other writable without sticky-entry protection.
Sticky shared locations produce a notice; a private mode-0700 directory is
preferred. Files must be regular, owned by the effective user and mode `0600`,
checked through descriptors before secret writes and during verification.
`--allow-weak-output-protection` explicitly accepts failed/unavailable policy
checks with notices. Unix ACLs, remote-server enforcement and malicious
filesystems are not verified by these mode checks. The OS, filesystem,
administrator and same-user processes remain trusted. On Windows, mode bits do
not enforce a private ACL. Private output is refused by default: restrict the
output directory to your account using Windows security properties or `icacls`,
then pass `--allow-weak-output-protection` (or the Windows-only alias
`--allow-inherited-windows-acl`). This option acknowledges the inherited
ACL; it neither installs nor verifies one.

The program opens the parent directory before searching and uses that same
directory handle for writing and cleanup. Existing files, including dangling
symlinks, are never overwritten. A moved or replaced parent is reported, and
writes remain anchored to the original directory. The directory must still be
trusted; this does not protect against someone allowed to modify its contents.

Publication syncs a temporary file and prefers an atomic, no-replace hard link.
Filesystems without hard links use exclusive creation; that fallback is not
crash-atomic. Directory sync is best effort (unavailable on Windows, reported as
a notice), so portable power-loss durability is not guaranteed. Keep backups.

Every winner is re-derived and checked against the pattern before writing.
Completed temporary and published files are verified through protected, bounded
read-back. A verified recovery file is a saved identity. Written but unverified
files are reported separately. Repeated retries keep a bounded number of files.
A hard link is an alias of one inode; publication corruption is checked again
and a recovery copy is rebuilt from memory when necessary.

Recoverable save failures retry with delays of 1, 2, 4 seconds up to 30 seconds,
using the original directory handles. Configure `--fallback-out` before a long
search. `--save-retry-timeout` applies between operations and cannot interrupt a
blocked filesystem call. During recovery, two fresh Ctrl-C presses within ten
seconds abandon the in-memory winner; any retained files remain reported.
SIGTERM/SIGHUP do not confirm discard. Handled cancellation preserves an
in-flight completed match. SIGQUIT, SIGKILL, crashes and machine loss are
outside this recovery guarantee. A failing system random source ends the search
with an error; a match already found is still saved.

`--json` produces one public object with status, public keys/address when
available, verified/unverified paths, deviations, notices, attempts, elapsed
seconds, generator and version. Notices are known platform limits that do not
change the status, such as Windows directory flushing being unavailable. Statuses are `saved`, `partial`, `cancelled`, `limited`,
`failed`, `dry-run`, `benchmark`, `inspected` and `version`. No private exports
ever appear on stdout, including when saving a private sidecar.

Stdout contains the public result; banner, progress and notices use a bounded
stderr queue. Pipe progress uses plain lines once per minute. Saving never waits
for console writes. Owned private buffers are cleared before final output.
Exit statuses: 0 success; 1 no verified saved identity/runtime failure; 2 usage
error; 4 search limit without a match; 3 verified saved identity with deviations (including result delivery
failure); 130 cancellation or explicitly abandoned memory. Deviations include
recovery/fallback names, failed metadata, moved directories, retained files and
directory sync I/O errors. Inspect reported paths before retrying a search.
If the output directory is deleted or unmounted during a search, retries stay
anchored to it and cannot succeed unless `--fallback-out` was configured.

The default segmented generator draws 64 bytes at segment start, then a fresh
32-byte Ed25519 seed for each discarded candidate, replacing the X25519 half
after 65,536 candidates. Both independent secret inputs come from the
operating system's random source, with no fallback. `--generator independent` redraws both halves
per candidate. This process emits at most one identity per segment; recovery
copies are the same identity. Segment count does not bound wall-clock exposure,
and cloned process/VM snapshots can duplicate state. Independent mode avoids
deliberate reuse but does not make snapshots safe.

The CLI attempts to disable Unix core dumps and Linux dumpability before secrets.
This is best effort, and does not make tracebacks or same-user access safe.
Owned private buffers are cleared on handled returns, with no complete erasure
guarantee for compiler copies, swap or crashes. See "Changes from Go v1" for the
FIPS behavior. Known-answer checks exercise the standard
and segmented paths before searching; they are smoke checks, not proof of binary
integrity or entropy quality.

## Verification

Inspect a saved or recovery identity without Python:

```bash
./lxmf-vanity --inspect "$identity_dir/cafe"
```

Inspection writes only public metadata to stdout and creates no files. It rejects
nonregular or non-64-byte inputs; imported encodings are preserved. Regenerate
a public sidecar using a new temporary name and review it before replacing
legacy metadata that contains unlabelled private exports.

Use a Python environment with Reticulum installed:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install rns -r requirements-reference.txt
.venv/bin/python verify.py "$identity_dir/cafe"
.venv/bin/rnid -i "$identity_dir/cafe" -H lxmf.delivery
```

On Windows the environment's executables are in `.venv\Scripts`.
`verify.py` requires exactly 64 private bytes, bounds metadata reads, checks
recognized metadata fields, rejects legacy unlabelled private exports, and rejects
conflicting/duplicate fields. Missing sidecars and `--no-metadata` explicitly
report skipped checks. It
reports the actual RNS version, provider and import path. Missing RNS or a
behavioral mismatch causes a nonzero exit.

```bash
# Optional CI assertion and provider selection:
.venv/bin/python verify.py "$identity_dir/cafe" --expect-rns-version 1.6.2 --provider pyca
# Explicit independent calculation without an RNS compatibility claim:
.venv/bin/python verify.py "$identity_dir/cafe" --manual-only
```

## Development and distribution

The Rust workspace is in `rust/` (crates `core`, `cli` and `platform`), with a
committed `Cargo.lock` and the toolchain pinned by `rust/rust-toolchain.toml`:

```bash
cd rust
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --locked -p lxmf-vanity-cli
```

Repository-level checks, from the repository root:

```bash
python3 -m unittest discover -p '*_test.py'
python3 scripts/check_rust_deps.py          # dependency allowlist
python3 scripts/rust_inventory.py --check   # third-party inventory and license notices
python3 -I conformance/run.py --binary rust/target/release/lxmf-vanity
```

The Go v1 sources are not on `main`: they live on the `release/v1` branch, with
their own CI, where Go v1 changes and releases are made. The root `go.mod` stays
on `main` on purpose, with no Go sources: its module path has no `/v2` suffix,
so Go's resolver treats the v2 tags as invalid and `go install …@latest` keeps
resolving to the newest v1 release. `build_test.py` guards it.

In **Actions → Build binaries → a successful run → Artifacts**, download the
bundle for Linux or Windows (amd64/arm64) or macOS (arm64). Bundles include checksums,
build information, license notices and the zip a release would publish, and expire
after 60 days. Published releases persist.

Each release target is built twice, on two fresh native runners, offline from
vendored crates that are checked against `Cargo.lock`, and without CPU-specific
tuning. The two copies are compared byte for byte; Linux x86-64 must match. The
native jobs execute the downloaded release bytes, inspect their linkage, and run
the conformance suite on its own and against the pinned Go v1.0.0 release. The
Linux x86-64 bundle also runs the RNS/LXMF reference checks with both providers,
and RustSec advisories are checked for the same commit. Attestation and release
require all of these. The build and check jobs hold read permission only; the isolated
attestation and publication jobs check out nothing and execute no project
scripts or downloaded binaries. Successful trusted `main` and validated
release-tag builds receive GitHub build-provenance attestations for each
executable and each zip after those gates pass, and a separate one for
`SHA256SUMS`, whose Sigstore bundle a release publishes. Verify an unpacked
executable with:

```bash
gh attestation verify ./lxmf-vanity-v2.0.2-linux-amd64/lxmf-vanity --repo CyberKiska/lxmf-vanity-address-generator
```

Checksums detect corruption; provenance verification binds the bytes to their
build. Pull-request artifacts are test builds and are not attested. Use the
workflow logs for validation results and `--benchmark` to measure performance
on your own hardware.

## Staying on Go v1

Go v1 is supported until **2027-12-31**. Its patch releases fix only security,
protocol-correctness and key-loss or recovery problems (see [SECURITY.md](SECURITY.md)).
Go v1 binaries stay on the Releases page as loose files with `.sha256` files;
v1 patch releases are not marked "Latest", which stays on version 2. The 64-byte identity file format is the same in both versions.

The Go sources are on the `release/v1` branch and in the v1 tags. Install from
source with Go 1.26.11 or later (releases use Go 1.27.4):

```bash
go install github.com/CyberKiska/lxmf-vanity-address-generator@v1.0.0
```

`v1.0.0` is the original reference release and never changes. For actual use,
substitute the newest v1 patch release. `@latest` also resolves to the newest v1
release: the Go module path has no `/v2` suffix, so the version 2 tags are not
versions of the Go module, and `go install` cannot install the Rust version. The
Go command is named `lxmf-vanity-address-generator`.

## Credits

The Rust version started from an independent Rust rewrite of this tool by
sozidatel (https://github.com/sozidatel).

## License

GNU General Public License v3.0.

See [CHANGELOG.md](CHANGELOG.md) for changes and security fixes.

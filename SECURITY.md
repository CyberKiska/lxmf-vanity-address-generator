# Security policy

Report suspected key exposure, unsafe persistence, entropy wiring or protocol
incompatibility privately. Use this repository's **Security → Report a
vulnerability** entry when available; otherwise contact the maintainer privately
through the [maintainer profile](https://github.com/CyberKiska). Do not attach
private identities or exports, crash/core dumps, shell history, or backups.
Provide a public test vector or a freshly generated disposable identity instead.

## Supported versions

| Version | Language | Supported |
|---|---|---|
| 2.x | Rust | the current `main` revision and the newest published v2 release |
| 1.x | Go | until **2027-12-31**, on the `release/v1` branch |

Older releases and untested reference versions do not have a compatibility guarantee.

Go v1 is maintained throughout the migration and for 12 months after the first
stable Rust release, until 2027-12-31. The Go v1 sources live only on the
`release/v1` branch, which has its own CI; Go v1 patch releases are made from it, built, tested and attested like v2 releases, and never marked
"Latest" on GitHub. Backports to v1 are limited to:

- security fixes;
- protocol-correctness fixes (Reticulum and LXMF compatibility);
- fixes for key loss or for saving and recovering an identity.

The `v1.0.0` tag stays frozen as the reference for differential tests; for actual
use and rollback, use the newest v1 patch release.

## Dependencies and `unsafe` code

The Rust build uses this reviewed set of direct dependencies, and no others:

| Crate | Packages | Used for |
|---|---|---|
| `x25519-dalek`, `ed25519-dalek` | core | key derivation (`curve25519-dalek` arrives only through them) |
| `sha2` | core | SHA-256 and SHA-512 |
| `subtle` | core, cli | constant-time comparisons |
| `zeroize` | core, cli | wiping secrets (without its `derive` feature) |
| `getrandom` | cli | the operating system's random source, the only entropy source |
| `rustix`, `signal-hook` | platform (Unix) | directory-relative file operations, signals, process hardening |
| `windows-sys` | platform (Windows) | the Windows file, security and console APIs |

`rust/dependency-allowlist.json` records this list, and a CI check fails on any
other direct dependency. [rust/THIRD_PARTY.md](rust/THIRD_PARTY.md) is the
inventory of every package in the build, with its license, source checksum and
the packages that run code at build time; `rust/deny.toml` checks RustSec
advisories and yanked versions, with no exceptions. Each release bundle carries
the license notices. Python reference packages are test-time dependencies
executed in disposable, read-only CI jobs. Go v1 uses only the Go standard library.

`unsafe` code is forbidden in the `core` and `cli` crates. It is allowed only in
the Windows part of the `platform` crate (`rust/platform/src/windows/`), where
the Windows APIs require it, and each block carries a comment that justifies it.

The security reviews of the Rust version, recorded in `rust/SECURITY-REVIEW.md`
and `rust/THIRD_PARTY.md`, were made by the project. There has been no
independent security review or audit.

## Scope

In scope: unexpected overwrites or key disclosure, recoverable winner loss,
incorrect cryptographic derivation/import, insecure random-source wiring,
output-protection policy bypass, and build/release provenance failures.

The OS, administrator, filesystem and same-user processes are trusted. Unix
mode/owner checks do not verify ACLs or remote enforcement. Windows currently
requires explicit acknowledgement of unverified inherited ACLs. Memory clearing
and recovery do not guarantee protection against swap, snapshots, compiler
copies, SIGQUIT/SIGKILL, blocked kernel I/O, crashes or machine loss. Read-back
is not proof of power-loss durability. A vanity prefix does not authenticate a
peer; compare the entire address. The Rust build is not FIPS 140-3 validated.

If a release is found to threaten key integrity or recovery, it is withdrawn and
users are directed to the newest verified release, which may be a Go v1 patch. A
suspected key disclosure is handled as a security incident even after users
have moved to another binary.

Keep identities outside source control and automatically synchronized folders,
restrict their directory, and back up a verified result before using it. Do not
pass real private exports on command lines or share generated private sidecars.

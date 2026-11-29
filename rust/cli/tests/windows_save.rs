#![cfg(windows)]
#![expect(clippy::expect_used, reason = "test code")]
//! Process-level checks of the Windows output policy and the full save path, on a native Windows
//! host. Each test needs the save path (P3-02 and P3-05), so each is `#[ignore]`d until that
//! lands; the owner-run Windows CI then runs them with `--include-ignored` (see
//! `rust/platform/WINDOWS.md`). An ignored test is reported as ignored, never as a pass.
//!
//! The binary writes only into a directory this file creates under the system temporary
//! directory and removes afterwards. Identities are disposable and made here.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_lxmf-vanity");

/// Go's text for a write without an acknowledgement (`validatePlatformOutputSecurity`).
const REFUSAL: &str = "refusing to write a private identity with an unverified inherited Windows ACL; secure the output directory, then explicitly pass --allow-inherited-windows-acl";
/// The notices `scripts/smoke_artifact.py` allows on Windows.
const ALLOWED_NOTICES: [&str; 3] = [
    "directory sync unsupported on this filesystem; power-loss durability is not verified",
    "Weak output protection explicitly accepted: access-control verification is unavailable; inherited Windows ACLs must already be restricted",
    "Weak output protection explicitly accepted: private-file ACL verification is unavailable",
];

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("lxmf-p3-03-{}-{tag}", std::process::id()));
        fs::create_dir(&dir).expect("create the scratch directory");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(binary: &str, args: &[&Path]) -> Output {
    Command::new(binary)
        .args(args)
        .env_clear()
        .env(
            "SystemRoot",
            std::env::var_os("SystemRoot").unwrap_or_default(),
        )
        .stdin(Stdio::null())
        .output()
        .expect("run the binary")
}

fn save_args<'a>(out: &'a Path, flags: &'a [&'a str]) -> Vec<&'a Path> {
    let mut args: Vec<&Path> = ["--prefix", "0", "--workers", "1", "--json", "--out"]
        .into_iter()
        .map(Path::new)
        .collect();
    args.push(out);
    args.extend(flags.iter().map(Path::new));
    args
}

/// The raw text of a top-level JSON field.
fn field<'a>(json: &'a str, key: &str) -> &'a str {
    let start = json
        .find(&format!("\"{key}\":"))
        .expect("the field is present")
        + key.len()
        + 3;
    let rest = &json[start..];
    let end = if let Some(quoted) = rest.strip_prefix('"') {
        quoted.find('"').expect("closing quote") + 2
    } else if rest.starts_with('[') {
        rest.find(']').expect("closing bracket") + 1
    } else {
        rest.find([',', '}']).expect("end of value")
    };
    &rest[..end]
}

/// The strings of a flat JSON array of strings without escapes (the notices contain none).
fn strings(array: &str) -> BTreeSet<String> {
    let inner = array.trim_start_matches('[').trim_end_matches(']');
    if inner.is_empty() {
        return BTreeSet::new();
    }
    inner
        .split("\",\"")
        .map(|s| s.trim_matches('"').to_owned())
        .collect()
}

// Go: validatePlatformOutputSecurity (config.go), reached before any output is opened.
#[test]
#[ignore = "pending P3-05: the save path is not wired yet"]
fn a_write_without_an_acknowledgement_is_refused_and_creates_nothing() {
    let scratch = Scratch::new("refuse");
    let out = scratch.0.join("saved");
    let result = run(BIN, &save_args(&out, &[]));
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        format!("Error: {REFUSAL}\n")
    );
    let json = String::from_utf8(result.stdout).expect("utf-8 stdout");
    assert_eq!(field(&json, "status"), "\"failed\"");
    assert_eq!(field(&json, "attempts"), "0");
    assert!(
        fs::read_dir(&scratch.0).expect("list").next().is_none(),
        "the refusal created a file"
    );
}

// Go: the notice set smoke_artifact.py allows on Windows, a 64-byte identity, a public sidecar.
#[test]
#[ignore = "pending P3-05: the save path is not wired yet"]
fn a_saved_identity_reports_exactly_the_allowed_windows_notices() {
    for flag in [
        "--allow-weak-output-protection",
        "--allow-inherited-windows-acl",
    ] {
        let scratch = Scratch::new("save");
        let out = scratch.0.join("saved");
        let result = run(BIN, &save_args(&out, &[flag]));
        let json = String::from_utf8(result.stdout).expect("utf-8 stdout");
        assert_eq!(result.status.code(), Some(0), "{flag}: {json}");
        assert_eq!(field(&json, "status"), "\"saved\"");
        let want: BTreeSet<String> = ALLOWED_NOTICES.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(strings(field(&json, "notices")), want, "{flag}");
        assert_eq!(field(&json, "deviations"), "[]");
        assert_eq!(fs::metadata(&out).expect("identity").len(), 64);
        let sidecar = fs::read_to_string(scratch.0.join("saved.txt")).expect("sidecar");
        assert!(sidecar.contains("This metadata file contains public information only."));
        assert!(!sidecar.contains("WARNING: Reversible private identity exports follow."));

        // The Go reference binary, when given, reads the saved identity and says the same.
        if let Some(reference) = std::env::var_os("LXMF_GO_REFERENCE") {
            let reference = reference.to_string_lossy().into_owned();
            let inspect = Path::new("--inspect");
            let ours = run(BIN, &[inspect, &out]);
            let theirs = run(&reference, &[inspect, &out]);
            assert_eq!(theirs.status.code(), Some(0));
            assert_eq!(ours.stdout, theirs.stdout, "cross-inspection differs");
        }
    }
}

// Go: scripts/smoke_artifact.py, run the way the artifact workflow runs it.
#[test]
#[ignore = "pending P3-05: the save path is not wired yet"]
fn the_artifact_smoke_script_accepts_this_binary() {
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    };
    let scratch = Scratch::new("smoke");
    let name = format!("lxmf-vanity-windows-{arch}.exe");
    let binary = scratch.0.join(&name);
    fs::copy(BIN, &binary).expect("copy the binary");
    // `certutil` ships with Windows: its second line is the digest.
    let hash = Command::new("certutil")
        .args(["-hashfile"])
        .arg(&binary)
        .arg("SHA256")
        .output()
        .expect("run certutil");
    let text = String::from_utf8(hash.stdout).expect("utf-8 certutil output");
    let digest = text.lines().nth(1).expect("digest line").replace(' ', "");
    fs::write(
        scratch.0.join(format!("{name}.sha256")),
        format!("{digest}  {name}\n"),
    )
    .expect("write the checksum");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/smoke_artifact.py");
    let python = std::env::var("LXMF_PYTHON").unwrap_or_else(|_| "python".to_owned());
    let result = Command::new(python)
        .arg("-I")
        .arg(script)
        .arg("--directory")
        .arg(&scratch.0)
        .env("TARGET_OS", "windows")
        .env("TARGET_ARCH", arch)
        .env("EXPECTED_VERSION", env!("CARGO_PKG_VERSION"))
        .output()
        .expect("run the smoke script");
    assert!(
        result.status.success(),
        "smoke script failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

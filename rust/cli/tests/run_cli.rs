#![expect(clippy::expect_used, reason = "test code")]
//! Process-level tests of the whole run: usage errors that create nothing, the modes' streams and
//! exit statuses, and saving. Faults and fixed entropy are unit tests in `run.rs`.
//!
//! Every identity is disposable: it is made here, in a directory this file creates under the
//! system temporary directory and removes afterwards. Its bytes are never printed.
//!
//! Go: cli_test.go, version_test.go, TestCLISignalsCancelAfterReadiness and
//! TestClosedPipesSaveBeforeReportingDeliveryFailure (signals_unix_test.go).

use std::fs;
#[cfg(unix)]
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_lxmf-vanity");

/// On Windows a write is refused without an acknowledgement.
const ACK: &[&str] = if cfg!(windows) {
    &["--allow-inherited-windows-acl"]
} else {
    &[]
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("lxmf-run-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("create the scratch directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        Scratch(dir)
    }

    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .expect("list")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn command(dir: &Scratch, args: &[&str]) -> Command {
    let mut command = Command::new(BIN);
    command
        .args(args)
        .current_dir(&dir.0)
        .env_clear()
        .stdin(Stdio::null());
    #[cfg(windows)]
    command.env(
        "SystemRoot",
        std::env::var_os("SystemRoot").unwrap_or_default(),
    );
    command
}

fn run(dir: &Scratch, args: &[&str]) -> (i32, String, String) {
    let out = command(dir, args).output().expect("run the binary");
    (
        out.status.code().expect("exit code"),
        String::from_utf8(out.stdout).expect("utf-8 stdout"),
        String::from_utf8(out.stderr).expect("utf-8 stderr"),
    )
}

// Go: TestCLIRejectsTrailingArgumentsBeforeCreatingFiles
#[test]
fn trailing_arguments_are_rejected_before_any_file_is_created() {
    let dir = Scratch::new("trailing");
    for args in [
        &["--prefix", "a", "unexpected", "--dry-run"][..],
        &["--prefix", "a", "unexpected", "--out", "elsewhere"],
        &["--benchmark", "1ms", "unexpected"],
    ] {
        let (code, stdout, stderr) = run(&dir, args);
        assert_eq!(code, 2, "{args:?}");
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
        assert!(
            stderr.contains("unexpected positional arguments"),
            "{stderr}"
        );
        assert!(dir.entries().is_empty(), "{args:?}");
    }
}

// Go: TestCLIDryRunCreatesNoFiles, TestCLIBenchmarkReportsElapsedTimeWithoutFiles,
// TestCLIHelpDoesNotCreateFiles
#[test]
fn dry_run_benchmark_and_help_create_no_files() {
    let dir = Scratch::new("nofiles");
    let (code, stdout, _) = run(
        &dir,
        &[
            "--prefix",
            "A",
            "--postfix",
            "B",
            "--workers",
            "2",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0);
    assert!(stdout.starts_with("Found matching address: a"), "{stdout}");
    let (code, stdout, _) = run(&dir, &["--benchmark", "20ms", "--workers", "1"]);
    assert_eq!(code, 0);
    assert!(
        stdout.contains(" attempts in ") && stdout.contains("/s average)"),
        "{stdout}"
    );
    let (code, _, stderr) = run(&dir, &["--help"]);
    assert_eq!(code, 0);
    assert!(stderr.contains("include-private-exports"), "{stderr}");
    assert!(dir.entries().is_empty());
}

// Go: TestCLIExitCodesAndStreams
#[test]
fn exit_statuses_and_streams_follow_go() {
    let dir = Scratch::new("exits");
    let zeros = "0".repeat(32);
    let mut missing = vec!["--prefix", "f", "--out", "missing-directory/saved"];
    missing.extend(ACK);
    for (args, want) in [
        (vec!["--prefix", "f", "--workers", "1", "--dry-run"], 0),
        (missing, 1),
        (vec!["--prefix", "bad-pattern"], 2),
        (
            vec![
                "--prefix",
                &zeros,
                "--workers",
                "1",
                "--dry-run",
                "--max-attempts",
                "1",
            ],
            4,
        ),
    ] {
        let (code, stdout, stderr) = run(&dir, &args);
        assert_eq!(code, want, "{args:?}: {stderr}");
        assert!(!stdout.contains("search started"), "{args:?}");
        if want == 0 {
            assert!(stderr.contains("search started"), "{stderr}");
            assert!(stdout.contains("Found matching address"), "{stdout}");
        }
    }
    assert!(dir.entries().is_empty());
}

// Go: TestVersionBypassesSearchAndProviderValidation
#[test]
fn version_validates_no_search_flag() {
    let dir = Scratch::new("version");
    let (code, stdout, _) = run(&dir, &["--version", "--prefix", "invalid"]);
    assert_eq!(code, 0);
    assert!(
        stdout.starts_with("lxmf-vanity ") && stdout.contains("rust1."),
        "{stdout}"
    );
}

#[test]
fn a_save_writes_a_private_identity_and_a_public_sidecar_and_never_overwrites() {
    let dir = Scratch::new("save");
    let mut args = vec!["--prefix", "0", "--workers", "1", "--out", "saved"];
    args.extend(ACK);
    let (code, stdout, stderr) = run(&dir, &args);
    // Windows saves are `saved` with notices; every platform exits 0.
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stderr.contains("search started\n"), "{stderr}");
    assert!(stdout.contains("\n  Saved and verified: "), "{stdout}");
    assert_eq!(dir.entries(), ["saved", "saved.txt"]);
    let identity = dir.0.join("saved");
    assert_eq!(fs::metadata(&identity).expect("identity").len(), 64);
    #[cfg(unix)]
    for name in ["saved", "saved.txt"] {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.0.join(name))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    let address = stdout
        .strip_prefix("Found matching address: ")
        .and_then(|rest| rest.get(..32))
        .expect("the address");
    let (code, inspected, _) = run(&dir, &["--inspect", "saved"]);
    assert_eq!(code, 0);
    assert!(inspected.contains(&format!("Address (LXMF): {address}")));
    let sidecar = fs::read_to_string(dir.0.join("saved.txt")).expect("sidecar");
    assert!(sidecar.contains(&format!("Address (LXMF): {address}")));
    assert!(sidecar.contains("This metadata file contains public information only."));

    // The second run refuses at preflight and leaves the first identity alone.
    let before = fs::read(&identity).expect("read");
    let (code, stdout, stderr) = run(&dir, &args);
    assert_eq!(code, 1, "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(
        stderr.ends_with(" already exists; refusing to overwrite\n"),
        "{stderr}"
    );
    // Not `assert_eq!`: a failure must not print the bytes.
    assert!(fs::read(&identity).expect("read") == before);
}

#[test]
fn the_same_file_as_primary_and_fallback_is_refused_with_nothing_created() {
    let dir = Scratch::new("overlap");
    let mut args = vec!["--prefix", "0", "--out", "id", "--fallback-out", "id.txt"];
    args.extend(ACK);
    let (code, _, stderr) = run(&dir, &args);
    assert_eq!(code, 1);
    assert!(
        stderr.ends_with("Error: primary and fallback identity/sidecar paths overlap\n"),
        "{stderr}"
    );
    assert!(dir.entries().is_empty());
}

#[test]
fn the_fallback_hint_is_for_long_saving_searches_without_a_fallback() {
    let dir = Scratch::new("hint");
    let hint = "For expensive searches, configure --fallback-out in another protected directory.\n";
    for (prefix, extra, want) in [
        ("ffffffff", &[][..], false),
        ("fffffffff", &[][..], true),
        ("fffffffff", &["--dry-run"][..], false),
        ("fffffffff", &["--fallback-out", "other"][..], false),
    ] {
        let mut args = vec!["--prefix", prefix, "--workers", "1", "--max-attempts", "1"];
        args.extend(extra);
        if !extra.contains(&"--dry-run") {
            args.extend(ACK);
        }
        let (code, _, stderr) = run(&dir, &args);
        // One attempt can not reasonably match eight characters.
        assert_eq!(code, 4, "{stderr}");
        assert_eq!(stderr.contains(hint), want, "{prefix} {extra:?}: {stderr}");
    }
    assert!(dir.entries().is_empty());
}

// Go: TestCLISignalsCancelAfterReadiness
#[cfg(unix)]
#[test]
fn a_signal_during_the_search_of_a_saving_run_exits_130_and_writes_nothing() {
    for signal in ["INT", "TERM", "HUP"] {
        let dir = Scratch::new(&format!("signal-{signal}"));
        let zeros = "0".repeat(32);
        let mut child = command(
            &dir,
            &["--prefix", &zeros, "--workers", "1", "--out", "saved"],
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the binary");
        let mut stderr = BufReader::new(child.stderr.take().expect("stderr pipe"));
        let mut line = String::new();
        while line != "search started\n" {
            line.clear();
            let n = stderr.read_line(&mut line).expect("read stderr");
            assert!(n > 0, "{signal}: stderr ended before `search started`");
        }
        let sent = Instant::now();
        let status = Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(child.id().to_string())
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -{signal} failed");
        let mut rest = String::new();
        stderr.read_to_string(&mut rest).expect("read stderr");
        let out = child.wait_with_output().expect("wait");
        assert!(sent.elapsed() < Duration::from_secs(5), "{signal}: slow");
        assert_eq!(out.status.code(), Some(130), "{signal}: {rest}");
        assert_eq!(out.stdout, b"Search failed: context canceled\n", "{signal}");
        assert!(dir.entries().is_empty(), "{signal}");
    }
}

// Go: TestClosedPipesSaveBeforeReportingDeliveryFailure
#[cfg(unix)]
#[test]
fn closed_stdout_and_stderr_pipes_save_first_and_exit_3() {
    let dir = Scratch::new("closed");
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let status = command(&dir, &["--prefix", "f", "--workers", "1", "--out", "saved"])
        .stdout(Stdio::from(writer.try_clone().expect("clone")))
        .stderr(Stdio::from(writer))
        .status()
        .expect("run the binary");
    // `code()` is `None` when a signal killed the process.
    assert_eq!(status.code(), Some(3));
    assert_eq!(
        fs::metadata(dir.0.join("saved")).expect("identity").len(),
        64
    );
}

#![cfg(unix)]
#![expect(clippy::expect_used, reason = "test code")]
//! Process-level signal tests: the binary is cancelled by each of the three signals during the
//! search, and a closed stdout is an error, not a crash. They run the built binary, so the
//! process-wide signal handlers never share a process with other tests.
//!
//! Go: TestCLISignalsCancelAfterReadiness, TestClosedPipesSaveBeforeReportingDeliveryFailure.

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_lxmf-vanity");

/// Sends `signal` (`INT`, `TERM`, `HUP`) with the system `kill`: std cannot send these.
fn send(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(pid.to_string())
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -{signal} failed");
}

#[test]
fn each_signal_after_search_started_exits_130_with_context_canceled_within_five_seconds() {
    for signal in ["INT", "TERM", "HUP"] {
        let mut child = Command::new(BIN)
            .args([
                "--prefix",
                "ffffffffffff",
                "--dry-run",
                "--workers",
                "2",
                "--json",
            ])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the binary");
        let pid = child.id();
        let mut stderr = BufReader::new(child.stderr.take().expect("stderr pipe"));
        // The marker comes before the workers start; a missing one ends the test via the test
        // harness timeout of the pipe closing when the child exits.
        let mut line = String::new();
        loop {
            line.clear();
            let n = stderr.read_line(&mut line).expect("read stderr");
            assert!(n > 0, "{signal}: stderr ended before `search started`");
            if line == "search started\n" {
                break;
            }
        }
        let sent = Instant::now();
        send(pid, signal);
        let mut rest = String::new();
        stderr
            .read_to_string(&mut rest)
            .expect("read the rest of stderr");
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .expect("stdout pipe")
            .read_to_string(&mut stdout)
            .expect("read stdout");
        let status = child.wait().expect("wait");
        assert!(
            sent.elapsed() < Duration::from_secs(5),
            "{signal}: slow exit"
        );
        assert_eq!(status.code(), Some(130), "{signal}: exit status");
        assert!(
            stdout.contains("\"status\":\"cancelled\""),
            "{signal}: {stdout}"
        );
        assert!(
            stdout.contains("\"error\":\"context canceled\""),
            "{signal}: {stdout}"
        );
        // With `--json` stdout carries only the result; nothing is written to the saved files.
        assert!(!rest.contains("Discard armed"), "{signal}: {rest}");
    }
}

#[test]
fn a_closed_stdout_is_a_delivery_error_not_a_sigpipe_death() {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let status = Command::new(BIN)
        .args(["--prefix", "0000", "--dry-run", "--workers", "1", "--json"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(writer))
        .stderr(Stdio::null())
        .status()
        .expect("run the binary");
    // `code()` is `None` when a signal killed the process.
    assert_eq!(status.code(), Some(1));
}

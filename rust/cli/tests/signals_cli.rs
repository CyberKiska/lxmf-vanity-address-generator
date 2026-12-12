#![cfg(unix)]
#![expect(clippy::expect_used, reason = "test code")]
//! Process-level signal tests: the binary is cancelled by each of the three signals during the
//! search, and a closed stdout is an error, not a crash. They run the built binary, so the
//! process-wide signal handlers never share a process with other tests.
//!
//! Go: TestCLISignalsCancelAfterReadiness, TestClosedPipesSaveBeforeReportingDeliveryFailure.

mod common;

use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_lxmf-vanity");

#[test]
fn each_signal_after_search_started_exits_130_with_context_canceled_within_five_seconds() {
    for signal in ["INT", "TERM", "HUP"] {
        let mut command = Command::new(BIN);
        command
            .args([
                "--prefix",
                "ffffffffffff",
                "--dry-run",
                "--workers",
                "2",
                "--json",
            ])
            .env_clear()
            .stdin(Stdio::null());
        let (stdout, rest) = common::cancel_after_readiness(command, signal);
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
    // One digit is enough to exercise delivery after a successful search.
    let status = Command::new(BIN)
        .args(["--prefix", "0", "--dry-run", "--workers", "1", "--json"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(writer))
        .stderr(Stdio::null())
        .status()
        .expect("run the binary");
    // `code()` is `None` when a signal killed the process.
    assert_eq!(status.code(), Some(1));
}

//! Shared process checks for the Unix CLI tests.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// On macOS a concurrent spawn can inherit a pipe end before close-on-exec
/// is set. Confirm EPIPE before handing the pipe to the CLI. Only the fixture
/// is retried, never the command or its exit status.
pub fn closed_pipe() -> io::PipeWriter {
    let start = Instant::now();
    loop {
        let (reader, mut writer) = io::pipe().expect("pipe");
        drop(reader);
        if let Err(error) = writer.write_all(b"x") {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            return writer;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "pipe still readable"
        );
    }
}

/// Cancel a search once it is ready. Return stdout and the remaining stderr.
pub fn cancel_after_readiness(mut command: Command, signal: &str) -> (String, String) {
    let mut child = command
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

    // Only a short cancellation result is expected. Time the child exit
    // separately from pipe EOF, which can wait for another open writer.
    let limit = Duration::from_secs(5);
    while child.try_wait().expect("try_wait").is_none() {
        if sent.elapsed() >= limit {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        sent.elapsed() < limit,
        "{signal}: slow exit after {:?}",
        sent.elapsed()
    );
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).expect("read stderr");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(130), "{signal}: {rest}");
    (String::from_utf8(out.stdout).expect("UTF-8 stdout"), rest)
}

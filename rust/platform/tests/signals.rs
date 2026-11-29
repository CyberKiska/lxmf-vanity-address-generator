//! The shared signal API. The stream tests need no operating-system source. The Unix source is
//! tested in a child process, because the handlers are process-wide.

use lxmf_vanity_platform::{ProcessSignal, signal_channel};
use std::time::{Duration, Instant};

#[test]
fn a_stream_delivers_signals_in_order_and_keeps_only_sixteen() {
    let (sink, stream) = signal_channel();
    for _ in 0..16 {
        sink.push(ProcessSignal::Interrupt);
    }
    // The 17th and 18th are dropped, not blocked on.
    sink.push(ProcessSignal::Terminate);
    sink.push(ProcessSignal::Hangup);
    let mut got = Vec::new();
    while let Some(signal) = stream.try_recv() {
        got.push(signal);
    }
    assert_eq!(got, vec![ProcessSignal::Interrupt; 16]);
}

#[test]
fn a_waker_ends_a_blocked_wait_without_a_signal_and_try_recv_skips_it() {
    let (sink, stream) = signal_channel();
    let waker = stream.waker();
    let start = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            waker.wake();
        });
        assert_eq!(stream.recv_timeout(Duration::from_secs(30)), None);
    });
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "the wake-up was ignored"
    );
    waker.wake();
    sink.push(ProcessSignal::Hangup);
    assert_eq!(stream.try_recv(), Some(ProcessSignal::Hangup));
    assert_eq!(stream.try_recv(), None);
}

#[test]
fn recv_timeout_times_out_with_none() {
    let (_sink, stream) = signal_channel();
    assert_eq!(stream.recv_timeout(Duration::from_millis(10)), None);
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    const TEST: &str = "unix::the_unix_source_reports_the_three_signals_in_the_order_sent";

    #[test]
    fn the_unix_source_reports_the_three_signals_in_the_order_sent() {
        if std::env::var_os("LXMF_SIGNAL_CHILD").is_some() {
            // Child mode: print each signal as it arrives, then exit.
            let stream = lxmf_vanity_platform::subscribe_signals().unwrap();
            let mut out = std::io::stdout().lock();
            writeln!(out, "ready").unwrap();
            out.flush().unwrap();
            for _ in 0..3 {
                let signal = stream.recv_timeout(Duration::from_secs(30)).unwrap();
                writeln!(out, "{signal:?}").unwrap();
                out.flush().unwrap();
            }
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env("LXMF_SIGNAL_CHILD", "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut next = |want: &str| {
            loop {
                let line = lines.next().expect("child output ended").unwrap();
                // The libtest harness prints its own lines around ours.
                if line.trim_end().ends_with(want) {
                    return;
                }
            }
        };
        next("ready");
        for (signal, name) in [
            ("INT", "Interrupt"),
            ("TERM", "Terminate"),
            ("HUP", "Hangup"),
        ] {
            let status = Command::new("kill")
                .arg(format!("-{signal}"))
                .arg(child.id().to_string())
                .status()
                .unwrap();
            assert!(status.success());
            next(name);
        }
        assert!(child.wait().unwrap().success());
    }
}

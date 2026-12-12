//! Progress reporting of a search. Port of progress.go (`monitorProgress`, `progressLine`,
//! `successProbability`, `remainingSeconds`).
//!
//! One thread ticks every second when stderr is a character device and every minute otherwise.
//! It reads the approximate shared attempt counter and only queues messages on the console, so
//! joining it never waits for a console write. The number and time texts are `textfmt`'s.
//!
//! Basis: the cadence and the geometric estimate of the example rewrite's `search.rs`; the texts
//! and formulas are Go's, the thread ends through a channel instead of a polled flag.

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::console::Console;
use crate::textfmt::{attempts_per_second, estimate_time, format_number};

/// Go's longest address pattern, `addressHexLength`.
const ADDRESS_HEX_LENGTH: usize = 32;

/// Go: one second on a character device, one minute otherwise.
pub(crate) fn interval(terminal: bool) -> Duration {
    if terminal {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(60)
    }
}

/// Port of `successProbability`: the chance that `n` attempts found a `k`-character pattern.
fn success_probability(k: usize, n: u64) -> f64 {
    if n == 0 {
        return 0.0;
    }
    if !(1..=ADDRESS_HEX_LENGTH).contains(&k) {
        return f64::NAN;
    }
    let p = hit_chance(k);
    -(n as f64 * (-p).ln_1p()).exp_m1()
}

/// Port of `remainingSeconds`: attempts still needed to reach confidence `q`, at `rate` per second.
/// Failed attempts do not change it (the distribution is memoryless).
fn remaining_seconds(k: usize, rate: u64, q: f64) -> f64 {
    if rate == 0 {
        return f64::INFINITY;
    }
    if !(1..=ADDRESS_HEX_LENGTH).contains(&k) || q <= 0.0 || q >= 1.0 {
        return f64::NAN;
    }
    ((-q).ln_1p() / (-hit_chance(k)).ln_1p()).ceil() / rate as f64
}

/// `2^(-4k)`, the chance of one attempt matching `k` hex characters.
fn hit_chance(k: usize) -> f64 {
    // `k` is at most 32 here, so the cast is exact.
    f64::from(-4 * k as i32).exp2()
}

/// Port of `progressLine`.
pub(crate) fn progress_line(attempts: u64, rate: u64, average: u64, k: usize) -> String {
    if k == 0 {
        return format!(
            "{}/s avg {}/s | attempts {}",
            format_number(rate),
            format_number(average),
            format_number(attempts)
        );
    }
    format!(
        "{}/s | n {} | estimated succeeded {:.1}% | next 50% {}, 95% {}",
        format_number(rate),
        format_number(attempts),
        100.0 * success_probability(k, attempts),
        estimate_time(remaining_seconds(k, average, 0.5)),
        estimate_time(remaining_seconds(k, average, 0.95)),
    )
}

/// What one tick writes: `\r` and the line left-justified to 99 characters on a character device
/// (Go's `%-99s`), otherwise the line and a newline.
pub(crate) fn message(terminal: bool, line: &str) -> Vec<u8> {
    if terminal {
        format!("\r{line:<99}").into_bytes()
    } else {
        format!("{line}\n").into_bytes()
    }
}

/// Port of `monitorProgress`. Returns when `stop` is signalled or its sender is dropped.
pub(crate) fn monitor(
    stop: &Receiver<()>,
    interval: Duration,
    terminal: bool,
    pattern_length: usize,
    attempts: &dyn Fn() -> u64,
    console: &Console,
) {
    let start = Instant::now();
    let mut last_time = start;
    let mut last_attempts = 0u64;
    let mut next = start + interval;
    loop {
        match stop.recv_timeout(next.saturating_duration_since(Instant::now())) {
            Err(RecvTimeoutError::Timeout) => {}
            Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
        }
        let now = Instant::now();
        let current = attempts();
        let rate = attempts_per_second(
            current.saturating_sub(last_attempts),
            now.duration_since(last_time),
        );
        last_attempts = current;
        last_time = now;
        let average = attempts_per_second(current, now.duration_since(start));
        let line = progress_line(current, rate, average, pattern_length);
        console.status(message(terminal, &line));
        // A ticker drops the ticks a slow receiver missed instead of bursting.
        next += interval;
        if next <= now {
            next = now + interval;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::textfmt::expected_attempts;
    use std::io::Write;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread;

    // Go: TestProbabilityAndMemorylessRemainingEstimates
    #[test]
    fn probability_and_memoryless_remaining_estimates() {
        for k in [1usize, 4, 8, 32] {
            assert_eq!(success_probability(k, 0), 0.0, "zero attempt probability");
            let p = hit_chance(k);
            assert!(
                (success_probability(k, 1) - p).abs() <= p * 1e-12,
                "unstable one-attempt probability"
            );
            let before = remaining_seconds(k, 1000, 0.5);
            let _ = success_probability(k, 1_000_000);
            assert_eq!(
                before,
                remaining_seconds(k, 1000, 0.5),
                "failed attempts changed the remaining distribution"
            );
            assert_eq!(remaining_seconds(k, 0, 0.5), f64::INFINITY, "zero rate");
            let line = progress_line(u64::MAX, 1, 1, k);
            assert!(
                line.len() <= 99,
                "long progress line: {}: {line}",
                line.len()
            );
            assert_ne!(
                estimate_time(remaining_seconds(k, 1, 0.95)),
                "unknown",
                "large-time overflow"
            );
        }
        let want = 1.0 - (15.0f64 / 16.0).powi(16);
        assert!((success_probability(1, 16) - want).abs() <= 1e-12);
        assert_eq!(remaining_seconds(1, 1, 0.5), 11.0, "median attempts");
        assert!(success_probability(33, 1).is_nan(), "invalid pattern");
    }

    // Go: TestExpectedAttempts
    #[test]
    fn expected_attempts_for_the_documented_lengths() {
        for (characters, want) in [
            (0, "1"),
            (1, "16"),
            (8, "4294967296"),
            (32, "340282366920938463463374607431768211456"),
        ] {
            assert_eq!(expected_attempts(characters), want);
        }
        assert_eq!(expected_attempts(33), "invalid");
    }

    // Go: TestAttemptsPerSecondUsesElapsedTime
    #[test]
    fn rate_uses_elapsed_time() {
        assert_eq!(attempts_per_second(250, Duration::from_millis(2500)), 100);
        assert_eq!(attempts_per_second(0, Duration::ZERO), 0);
    }

    #[test]
    fn the_line_is_go_text_for_both_shapes() {
        assert_eq!(
            progress_line(2810, 55040, 54000, 0),
            "55.04K/s avg 54.00K/s | attempts 2.81K"
        );
        assert_eq!(
            progress_line(16, 1, 1, 1),
            "1/s | n 16 | estimated succeeded 64.4% | next 50% 11.0s, 95% 47.0s"
        );
        assert_eq!(
            progress_line(0, 0, 0, 2),
            "0/s | n 0 | estimated succeeded 0.0% | next 50% unknown, 95% unknown"
        );
    }

    #[test]
    fn the_cadence_is_a_second_on_a_character_device_and_a_minute_otherwise() {
        assert_eq!(interval(true), Duration::from_secs(1));
        assert_eq!(interval(false), Duration::from_secs(60));
    }

    #[test]
    fn a_character_device_gets_a_carriage_return_and_99_columns_a_pipe_gets_a_newline() {
        let terminal = message(true, "abc");
        assert_eq!(terminal.len(), 100);
        assert_eq!(&terminal[..4], b"\rabc");
        assert!(terminal[4..].iter().all(|&b| b == b' '));
        assert_eq!(message(false, "abc"), b"abc\n");
        // A longer line is never cut.
        let long = "x".repeat(120);
        assert_eq!(message(true, &long).len(), 121);
    }

    /// Collects what the console writes.
    struct Collect(Arc<Mutex<Vec<u8>>>);

    impl Write for Collect {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn run_monitor(terminal: bool) -> Vec<u8> {
        let written = Arc::new(Mutex::new(Vec::new()));
        let console = Console::new(Collect(Arc::clone(&written))).expect("thread starts");
        let (stop, stopped) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let console = &console;
            let handle = scope.spawn(move || {
                monitor(
                    &stopped,
                    Duration::from_millis(10),
                    terminal,
                    2,
                    &|| 1234,
                    console,
                );
            });
            thread::sleep(Duration::from_millis(80));
            drop(stop);
            handle
                .join()
                .expect("the monitor ends once its sender is gone");
        });
        console.close(Duration::from_secs(5));
        std::mem::take(&mut *written.lock().expect("lock"))
    }

    #[test]
    fn the_monitor_writes_padded_carriage_return_lines_on_a_character_device() {
        let out = run_monitor(true);
        assert!(!out.is_empty(), "no tick in 80 ms at a 10 ms interval");
        assert!(out.starts_with(b"\r"));
        assert!(!out.contains(&b'\n'));
        assert_eq!(out.len() % 100, 0, "every line is \\r plus 99 columns");
    }

    #[test]
    fn the_monitor_writes_newline_lines_otherwise() {
        let out = run_monitor(false);
        let text = String::from_utf8(out).expect("ascii");
        assert!(text.ends_with('\n'));
        assert!(!text.contains('\r'));
        assert!(
            text.lines()
                .all(|l| l.starts_with("0/s") || l.contains("| n 1.23K | estimated succeeded ")),
            "{text}"
        );
    }

    #[test]
    fn the_monitor_stops_at_once_when_its_sender_is_dropped() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let console = Console::new(Collect(Arc::clone(&written))).expect("thread starts");
        let (stop, stopped) = mpsc::channel::<()>();
        drop(stop);
        let start = Instant::now();
        monitor(&stopped, Duration::from_secs(60), false, 1, &|| 0, &console);
        assert!(start.elapsed() < Duration::from_secs(5));
        console.close(Duration::from_secs(5));
        assert!(written.lock().expect("lock").is_empty());
    }
}

//! The save recovery loop. Port of recovery.go `recoverWinner`.
//!
//! The winner stays in memory while saving is retried. The loop retries with a delay that doubles
//! from 1 s to 30 s and, with `--save-retry-timeout`, stops at a deadline. Two fresh interrupts no
//! more than 10 s apart abandon the winner; one only arms the discard. The timer bounds the time
//! between operations; it cannot interrupt a blocked file call.
//!
//! Time and interrupts come from a [`Clock`], so tests run on a fake one in microseconds.
//!
//! Basis: `src/recovery.rs` of the example rewrite (loop shape, merge, doubling to 30 s). Its
//! messages, its time handling and its phase change are replaced by Go's.
//!
//! Adapted from the Rust rewrite by sozidatel (https://github.com/sozidatel),
//! basis snapshot 2026-11-25.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use lxmf_vanity_platform::ProcessSignal;

use crate::console::Console;
use crate::textfmt::go_duration_string;

const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(30);
/// Two interrupts at most this far apart confirm a discard (Go: `<= 10*time.Second`).
const DISCARD_WINDOW: Duration = Duration::from_secs(10);

const LOCATION_CHANGED: &[u8] = b"Save recovery: the opened output directory is no longer at the requested path (moved, deleted or unmounted); retries stay anchored to it and are never redirected.\n";
const ARMED: &[u8] =
    b"Discard armed for 10s: press Ctrl-C again to abandon the in-memory winner.\n";
const DEADLINE_ERROR: &[u8] =
    b"save recovery deadline reached; retained files are not claimed erased";
const ABANDONED_ERROR: &[u8] =
    b"in-memory winner explicitly abandoned; retained files are not claimed erased";

/// What woke a [`Clock::wait`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Wake {
    /// The time was reached.
    Timer,
    /// An interrupt the signal owner forwarded during recovery.
    Signal(ProcessSignal),
}

/// Time and the recovery interrupts, which Go gets from `time` and a channel in one `select`.
pub(crate) trait Clock {
    fn now(&self) -> Instant;
    /// Blocks until `until` (then `Timer`) or until an interrupt is available (then `Signal`,
    /// consumed). A signal that is already queued wins over a timer that has run out.
    fn wait(&self, until: Instant) -> Wake;
}

/// Go's `saveResult`, without the secrets it never held: paths and texts only. Texts are bytes
/// because they may carry a path that is not UTF-8.
#[derive(Debug, Default)]
pub(crate) struct SaveResult {
    pub verified: Vec<PathBuf>,
    pub unverified: Vec<PathBuf>,
    pub deviations: Vec<Vec<u8>>,
    pub location_changed: bool,
    pub internal: bool,
    /// Go's `cause`; `None` is a nil error.
    pub cause: Option<Vec<u8>>,
}

impl SaveResult {
    pub(crate) fn saved(&self) -> bool {
        !self.verified.is_empty()
    }
}

/// Go's `appendUnique`.
fn append_unique(values: &mut Vec<Vec<u8>>, value: Vec<u8>) {
    if !values.contains(&value) {
        values.push(value);
    }
}

/// Retries `attempt` until a file is verified, the result is `internal`, the deadline passes
/// (`timeout` is zero for none) or the user abandons the winner. The second value is true for an
/// abandon. `enter` runs once, after the first failure: the caller switches the signal phase to
/// recovery and sets its targets' recovery deadlines there.
pub(crate) fn recover_winner(
    mut attempt: impl FnMut() -> SaveResult,
    clock: &dyn Clock,
    timeout: Duration,
    console: &Console,
    enter: impl FnOnce(),
) -> (SaveResult, bool) {
    let mut enter = Some(enter);
    let mut delay = FIRST_DELAY;
    let mut deadline: Option<Instant> = None;
    let mut armed: Option<Instant> = None;
    let mut previous = SaveResult::default();
    loop {
        if deadline.is_some_and(|d| clock.now() >= d) {
            previous.cause = Some(DEADLINE_ERROR.to_vec());
            return (previous, false);
        }
        let mut result = attempt();
        for warning in std::mem::take(&mut previous.deviations) {
            append_unique(&mut result.deviations, warning);
        }
        // A verified path must not also be labelled unverified after a retry.
        let verified = std::mem::take(&mut result.verified);
        result.unverified.retain(|path| !verified.contains(path));
        result.verified = verified;
        if result.saved() || result.internal {
            return (result, false);
        }
        previous = result;
        if let Some(enter) = enter.take() {
            if !timeout.is_zero() {
                deadline = clock.now().checked_add(timeout);
            }
            enter();
        }
        if previous.location_changed {
            // Anchored retries are never redirected; a deleted or unmounted directory can only
            // recover if it comes back via the same handle.
            console.status(LOCATION_CHANGED.to_vec());
        }
        console.status(retry_line(previous.cause.as_deref(), delay));
        let mut wait = delay;
        if let Some(d) = deadline {
            wait = wait.min(d.saturating_duration_since(clock.now()));
            if wait.is_zero() {
                continue;
            }
        }
        // `wait` is at most 30 s, so the sum cannot overflow; if it did, the timer fires at once.
        let timer = clock.now();
        let timer = timer.checked_add(wait).unwrap_or(timer);
        loop {
            match clock.wait(timer) {
                Wake::Timer => break,
                Wake::Signal(signal) => {
                    if signal != ProcessSignal::Interrupt {
                        continue;
                    }
                    let now = clock.now();
                    if armed
                        .is_some_and(|first| now.saturating_duration_since(first) <= DISCARD_WINDOW)
                    {
                        previous.cause = Some(ABANDONED_ERROR.to_vec());
                        return (previous, true);
                    }
                    armed = Some(now);
                    console.status(ARMED.to_vec());
                }
            }
        }
        delay = delay.saturating_mul(2).min(MAX_DELAY);
    }
}

/// `Save recovery: %v; retry in %s. Two fresh Ctrl-C presses within 10s discard memory; retained
/// files remain.` A nil cause prints as `<nil>`, as Go's `%v` does.
fn retry_line(cause: Option<&[u8]>, delay: Duration) -> Vec<u8> {
    let mut line = b"Save recovery: ".to_vec();
    line.extend_from_slice(cause.unwrap_or(b"<nil>"));
    line.extend_from_slice(
        format!(
            "; retry in {}. Two fresh Ctrl-C presses within 10s discard memory; retained files remain.\n",
            go_duration_string(delay)
        )
        .as_bytes(),
    );
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    /// Time that only moves when the loop waits, and interrupts scripted by time. A signal at
    /// offset `t` is delivered when a wait reaches it; waiting past it first delivers it.
    struct FakeClock {
        base: Instant,
        offset: Cell<Duration>,
        script: RefCell<Vec<(Duration, ProcessSignal)>>,
    }

    impl FakeClock {
        fn new(script: &[(Duration, ProcessSignal)]) -> FakeClock {
            let mut script = script.to_vec();
            script.reverse();
            FakeClock {
                base: Instant::now(),
                offset: Cell::new(Duration::ZERO),
                script: RefCell::new(script),
            }
        }
        fn elapsed(&self) -> Duration {
            self.offset.get()
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.base + self.offset.get()
        }
        fn wait(&self, until: Instant) -> Wake {
            let end = until.saturating_duration_since(self.base);
            let mut script = self.script.borrow_mut();
            if let Some(&(at, signal)) = script.last()
                && at <= end
            {
                script.pop();
                self.offset.set(self.offset.get().max(at));
                return Wake::Signal(signal);
            }
            self.offset.set(self.offset.get().max(end));
            Wake::Timer
        }
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn failing(cause: &str) -> SaveResult {
        SaveResult {
            cause: Some(cause.as_bytes().to_vec()),
            ..SaveResult::default()
        }
    }

    fn saved(path: &str) -> SaveResult {
        SaveResult {
            verified: vec![PathBuf::from(path)],
            ..SaveResult::default()
        }
    }

    /// A console whose lines the test can read back.
    fn console() -> (Console, Arc<Mutex<Vec<u8>>>) {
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
        let out = Arc::new(Mutex::new(Vec::new()));
        (
            Console::new(Collect(Arc::clone(&out))).expect("console starts"),
            out,
        )
    }

    fn lines(console: Console, out: &Arc<Mutex<Vec<u8>>>) -> Vec<String> {
        console.close(secs(5));
        let text = String::from_utf8(out.lock().expect("lock").clone()).expect("utf-8");
        text.lines().map(str::to_owned).collect()
    }

    // Go: TestRecoveryBackoffAndDeadline (backoff half)
    #[test]
    fn retries_back_off_1_2_4_seconds_until_a_copy_is_verified() {
        let clock = FakeClock::new(&[]);
        let (console, out) = console();
        let mut calls = 0;
        let (result, discard) = recover_winner(
            || {
                calls += 1;
                if calls == 4 {
                    saved("verified")
                } else {
                    failing("disk unavailable")
                }
            },
            &clock,
            Duration::ZERO,
            &console,
            || {},
        );
        assert!(!discard && result.saved());
        assert_eq!(clock.elapsed(), secs(7));
        let text = lines(console, &out);
        let retry = |n: &str| {
            format!(
                "Save recovery: disk unavailable; retry in {n}. Two fresh Ctrl-C presses within 10s discard memory; retained files remain."
            )
        };
        assert_eq!(text, [retry("1s"), retry("2s"), retry("4s")]);
    }

    #[test]
    fn the_delay_doubles_to_thirty_seconds_and_stays_there() {
        let clock = FakeClock::new(&[]);
        let (console, out) = console();
        let mut calls = 0;
        let (_, _) = recover_winner(
            || {
                calls += 1;
                if calls == 9 { saved("v") } else { failing("x") }
            },
            &clock,
            Duration::ZERO,
            &console,
            || {},
        );
        let delays: Vec<String> = lines(console, &out)
            .iter()
            .map(|l| {
                let rest = l.split("retry in ").nth(1).expect("retry text");
                rest.split('.').next().expect("delay").to_owned()
            })
            .collect();
        assert_eq!(delays, ["1s", "2s", "4s", "8s", "16s", "30s", "30s", "30s"]);
    }

    // Go: TestRecoveryBackoffAndDeadline (deadline half)
    #[test]
    fn the_deadline_ends_recovery_exactly_on_time_with_gos_error() {
        let clock = FakeClock::new(&[]);
        let (console, _out) = console();
        let mut entered = 0;
        let (result, discard) = recover_winner(
            || failing("disk unavailable"),
            &clock,
            Duration::from_millis(2500),
            &console,
            || entered += 1,
        );
        assert!(!discard && !result.saved());
        assert_eq!(clock.elapsed(), Duration::from_millis(2500));
        assert_eq!(entered, 1, "enter runs once");
        assert_eq!(
            result.cause.as_deref(),
            Some(&b"save recovery deadline reached; retained files are not claimed erased"[..])
        );
    }

    // Go: TestRecoveryRequiresTwoFreshInterrupts
    #[test]
    fn one_interrupt_arms_and_a_second_within_ten_seconds_abandons() {
        let int = ProcessSignal::Interrupt;
        let clock = FakeClock::new(&[
            (Duration::from_millis(300), int),
            (Duration::from_millis(600), int),
        ]);
        let (console, out) = console();
        let (result, discard) = recover_winner(
            || failing("disk unavailable"),
            &clock,
            Duration::ZERO,
            &console,
            || {},
        );
        assert!(discard);
        assert_eq!(
            result.cause.as_deref(),
            Some(
                &b"in-memory winner explicitly abandoned; retained files are not claimed erased"[..]
            )
        );
        let text = lines(console, &out);
        assert_eq!(text.len(), 2);
        assert_eq!(
            text[1],
            "Discard armed for 10s: press Ctrl-C again to abandon the in-memory winner."
        );
    }

    #[test]
    fn an_interrupt_exactly_ten_seconds_after_the_first_is_fresh_and_a_millisecond_later_is_not() {
        let int = ProcessSignal::Interrupt;
        // The loop is in a 16 s wait (delays 1+2+4+8 passed, 16 current) when these arrive.
        let run = |second: Duration| {
            let clock = FakeClock::new(&[(secs(20), int), (second, int)]);
            let (console, _out) = console();
            let mut calls = 0;
            let (_, discard) = recover_winner(
                || {
                    calls += 1;
                    if calls > 7 { saved("v") } else { failing("x") }
                },
                &clock,
                Duration::ZERO,
                &console,
                || {},
            );
            discard
        };
        assert!(run(secs(30)), "10.000 s apart confirms");
        assert!(
            !run(secs(30) + Duration::from_millis(1)),
            "10.001 s apart does not"
        );
    }

    #[test]
    fn terminate_and_hangup_neither_arm_nor_confirm() {
        let int = ProcessSignal::Interrupt;
        let clock = FakeClock::new(&[
            (Duration::from_millis(100), ProcessSignal::Terminate),
            (Duration::from_millis(200), ProcessSignal::Hangup),
            (Duration::from_millis(300), int),
            (Duration::from_millis(400), ProcessSignal::Terminate),
            (Duration::from_millis(500), int),
        ]);
        let (console, out) = console();
        let (_, discard) = recover_winner(|| failing("x"), &clock, Duration::ZERO, &console, || {});
        assert!(discard, "the second interrupt still confirms");
        let armed = lines(console, &out)
            .iter()
            .filter(|l| l.starts_with("Discard armed"))
            .count();
        assert_eq!(armed, 1, "only the first interrupt armed it");
    }

    #[test]
    fn an_interrupt_older_than_ten_seconds_only_re_arms() {
        let int = ProcessSignal::Interrupt;
        let clock = FakeClock::new(&[(secs(1), int), (secs(12), int), (secs(13), int)]);
        let (console, out) = console();
        let mut calls = 0;
        let (result, discard) = recover_winner(
            || {
                calls += 1;
                failing("x")
            },
            &clock,
            Duration::ZERO,
            &console,
            || {},
        );
        // Armed at 1 s, re-armed at 12 s (11 s later), confirmed at 13 s.
        assert!(discard && !result.saved());
        let armed = lines(console, &out)
            .iter()
            .filter(|l| l.starts_with("Discard armed"))
            .count();
        assert_eq!(armed, 2);
    }

    #[test]
    fn a_deviation_from_an_earlier_round_is_merged_and_a_verified_path_is_not_unverified() {
        let clock = FakeClock::new(&[]);
        let (console, _out) = console();
        let mut calls = 0;
        let (result, _) = recover_winner(
            || {
                calls += 1;
                if calls == 1 {
                    SaveResult {
                        deviations: vec![b"first".to_vec()],
                        unverified: vec![PathBuf::from("a")],
                        ..failing("x")
                    }
                } else {
                    SaveResult {
                        verified: vec![PathBuf::from("a")],
                        unverified: vec![PathBuf::from("a"), PathBuf::from("b")],
                        deviations: vec![b"second".to_vec(), b"first".to_vec()],
                        ..SaveResult::default()
                    }
                }
            },
            &clock,
            Duration::ZERO,
            &console,
            || {},
        );
        assert_eq!(result.deviations, [b"second".to_vec(), b"first".to_vec()]);
        assert_eq!(result.unverified, [PathBuf::from("b")]);
    }

    #[test]
    fn an_internal_failure_is_returned_at_once_without_a_retry() {
        let clock = FakeClock::new(&[]);
        let (console, out) = console();
        let mut calls = 0;
        let (result, discard) = recover_winner(
            || {
                calls += 1;
                SaveResult {
                    internal: true,
                    ..failing("internal")
                }
            },
            &clock,
            Duration::ZERO,
            &console,
            || panic!("enter must not run"),
        );
        assert!(result.internal && !discard);
        assert_eq!(calls, 1);
        assert_eq!(clock.elapsed(), Duration::ZERO);
        assert!(lines(console, &out).is_empty());
    }

    #[test]
    fn a_moved_directory_prints_its_notice_before_the_retry_line() {
        let clock = FakeClock::new(&[]);
        let (console, out) = console();
        let mut calls = 0;
        let (_, _) = recover_winner(
            || {
                calls += 1;
                if calls == 2 {
                    saved("v")
                } else {
                    SaveResult {
                        location_changed: true,
                        ..failing("gone")
                    }
                }
            },
            &clock,
            Duration::ZERO,
            &console,
            || {},
        );
        let text = lines(console, &out);
        assert_eq!(text.len(), 2);
        assert_eq!(
            text[0],
            "Save recovery: the opened output directory is no longer at the requested path (moved, deleted or unmounted); retries stay anchored to it and are never redirected."
        );
        assert!(text[1].starts_with("Save recovery: gone; retry in 1s. "));
    }

    #[test]
    fn a_missing_cause_prints_like_gos_nil_error() {
        let line = retry_line(None, secs(2));
        assert!(line.starts_with(b"Save recovery: <nil>; retry in 2s. "));
    }
}

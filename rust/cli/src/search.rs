//! The parallel search engine.
//!
//! Port of `search.go` `searcher` (`run`, `worker`, `reserveAttempts`,
//! `flushAttempts`). N scoped worker threads each own a
//! [`CandidateGenerator`] and share:
//!
//! * a bounded attempt reservation (`reserved`, a compare-exchange loop);
//! * a batched attempt counter (`attempts`, flushed every 1024 candidates);
//! * a stop flag ([`StopSignal`]) that a timer thread, the signal handler and
//!   a finishing worker can set;
//! * one slot for the winner and one for the first worker error.
//!
//! A completed winner beats a concurrent error, a limit and a cancellation:
//! after joining, the outcome is chosen in Go's order (winner, error, limit,
//! cancellation or deadline).
//!
//! Adapted from the Rust rewrite by sozidatel (https://github.com/sozidatel),
//! basis snapshot 2026-11-25.

use std::fmt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use lxmf_vanity_core::entropy::EntropySource;
use lxmf_vanity_core::generator::{CandidateGenerator, GenerateError, InvalidSegmentLength, Mode};
use lxmf_vanity_core::identity::Identity;
use lxmf_vanity_core::matcher::Matcher;

/// Largest accepted worker count (`maxWorkerCount` in Go); the argument parser uses it too.
pub const MAX_WORKERS: usize = 256;

/// Go's `attemptFlushInterval`.
const FLUSH_INTERVAL: u64 = 1024;

/// Go's cap on one reservation.
const MAX_BATCH: u64 = 64;

/// Why a search was stopped from outside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// A signal asked for it (Go: `context.Canceled`).
    Cancelled,
    /// The deadline passed (Go: `context.DeadlineExceeded`).
    Deadline,
}

const REASON_NONE: u8 = 0;
const REASON_CANCELLED: u8 = 1;
const REASON_DEADLINE: u8 = 2;

/// Tells every worker to stop. Shared between the signal handler and a run;
/// the run also sets it, without a reason, when a winner or an error ends the
/// search early.
pub struct StopSignal {
    stopped: AtomicBool,
    reason: AtomicU8,
}

impl Default for StopSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl StopSignal {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stopped: AtomicBool::new(false),
            reason: AtomicU8::new(REASON_NONE),
        }
    }

    /// Stops the search because of a signal.
    pub fn cancel(&self) {
        self.request(REASON_CANCELLED);
    }

    fn request_deadline(&self) {
        self.request(REASON_DEADLINE);
    }

    /// Records the first reason, then raises the flag.
    fn request(&self, reason: u8) {
        // Only the first reason counts. `Relaxed`: the Release store below
        // publishes it to every thread that sees the flag.
        let _ =
            self.reason
                .compare_exchange(REASON_NONE, reason, Ordering::Relaxed, Ordering::Relaxed);
        self.stop();
    }

    /// Raises the flag without a reason (a winner or a worker error).
    fn stop(&self) {
        // Release: whatever this thread wrote before (the reason, a winner,
        // an error) is visible to a worker that sees the flag with Acquire.
        self.stopped.store(true, Ordering::Release);
    }

    /// True once any thread has asked for a stop.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        // Acquire: pairs with the Release store in `stop`.
        self.stopped.load(Ordering::Acquire)
    }

    /// The first outside reason, if there was one.
    #[must_use]
    pub fn reason(&self) -> Option<StopReason> {
        match self.reason.load(Ordering::Relaxed) {
            REASON_CANCELLED => Some(StopReason::Cancelled),
            REASON_DEADLINE => Some(StopReason::Deadline),
            _ => None,
        }
    }
}

/// A search failure. `Display` is Go's text where Go has one.
#[derive(Debug)]
pub enum SearchError {
    /// Go: `invalid worker count %d`.
    InvalidWorkerCount(usize),
    /// Go: `segment length must be positive`.
    InvalidSegmentLength,
    /// The entropy source failed: `secure random source failed: <inner>`.
    Entropy(GenerateError),
    /// The operating system refused a thread. Go cannot fail this way.
    Spawn(std::io::Error),
    /// A worker panicked. Release builds abort instead; this is only seen
    /// under `panic = "unwind"` (tests).
    WorkerPanicked,
}

impl fmt::Display for SearchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWorkerCount(n) => write!(f, "invalid worker count {n}"),
            Self::InvalidSegmentLength => InvalidSegmentLength.fmt(f),
            Self::Entropy(error) => error.fmt(f),
            Self::Spawn(error) => write!(f, "cannot start search worker: {error}"),
            Self::WorkerPanicked => f.write_str("search worker panicked"),
        }
    }
}

impl std::error::Error for SearchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Entropy(error) => Some(error),
            Self::Spawn(error) => Some(error),
            _ => None,
        }
    }
}

/// How a run ended, in Go's precedence order.
pub enum SearchOutcome {
    /// A candidate matched. `warning` is the first worker error that
    /// happened anyway; the winner is still good.
    Found {
        identity: Identity,
        warning: Option<SearchError>,
    },
    Failed(SearchError),
    /// `max_attempts` candidates were completed (Go: `errAttemptLimit`).
    Limit,
    Cancelled,
    Deadline,
}

/// What to search for and how.
pub struct Searcher {
    /// 0 means unlimited.
    pub max_attempts: u64,
    pub mode: Mode,
    /// `None` is benchmark mode: nothing ever matches.
    pub matcher: Option<Matcher>,
    /// Attempts handed out to workers (Go `reserved`).
    reserved: AtomicU64,
    /// Attempts completed, flushed by the workers (Go `attempts`).
    attempts: AtomicU64,
}

/// State shared by the workers of one run.
struct Shared<'a> {
    stop: &'a StopSignal,
    source: &'a dyn EntropySource,
    batch: u64,
    /// The first winner; a later one is dropped, which wipes it.
    winner: OnceLock<Identity>,
    /// The first worker error.
    error: OnceLock<SearchError>,
}

impl Shared<'_> {
    fn fail(&self, error: SearchError) {
        // The first error is kept; the rest are dropped.
        let _ = self.error.set(error);
        self.stop.stop();
    }
}

/// Flush on every worker exit, including unwinding in non-aborting builds.
struct WorkerAttempts<'a> {
    pending: u64,
    total: &'a AtomicU64,
    shared: &'a Shared<'a>,
}

impl WorkerAttempts<'_> {
    fn flush(&mut self) {
        if self.pending != 0 {
            // Relaxed: a plain counter; the joins order the final value.
            self.total.fetch_add(self.pending, Ordering::Relaxed);
            self.pending = 0;
        }
    }
}

impl Drop for WorkerAttempts<'_> {
    fn drop(&mut self) {
        self.flush();
        // The parent may be joining a different, still searching worker.
        if thread::panicking() {
            self.shared.fail(SearchError::WorkerPanicked);
        }
    }
}

impl Searcher {
    #[must_use]
    pub fn new(max_attempts: u64, mode: Mode, matcher: Option<Matcher>) -> Self {
        Self {
            max_attempts,
            mode,
            matcher,
            reserved: AtomicU64::new(0),
            attempts: AtomicU64::new(0),
        }
    }

    /// Candidates completed so far. While a run is going the value may lag
    /// by up to 1023 per worker; after `run` returns it is exact.
    #[must_use]
    pub fn attempts(&self) -> u64 {
        // Relaxed: a statistic; the joins order the final value.
        self.attempts.load(Ordering::Relaxed)
    }

    /// Runs `workers` threads until a candidate matches, `max_attempts` are
    /// done, `stop` is raised, `deadline` passes or a worker fails.
    pub fn run(
        &self,
        workers: usize,
        stop: &StopSignal,
        deadline: Option<Instant>,
        source: &dyn EntropySource,
    ) -> SearchOutcome {
        if !(1..=MAX_WORKERS).contains(&workers) {
            return SearchOutcome::Failed(SearchError::InvalidWorkerCount(workers));
        }
        if self.mode.segment_length().is_err() {
            return SearchOutcome::Failed(SearchError::InvalidSegmentLength);
        }
        self.attempts.store(0, Ordering::Relaxed);
        self.reserved.store(0, Ordering::Relaxed);
        // A deadline that has already passed stops the run before any
        // candidate, as an expired Go context does.
        if deadline.is_some_and(|d| Instant::now() >= d) {
            stop.request_deadline();
        }
        // Share small budgets across workers and amortize reservations on
        // long runs. `workers` is at most 256, so the cast is exact.
        let batch = (self.max_attempts / workers as u64).clamp(1, MAX_BATCH);
        let shared = Shared {
            stop,
            source,
            batch,
            winner: OnceLock::new(),
            error: OnceLock::new(),
        };
        let done = AtomicBool::new(false);

        thread::scope(|scope| {
            let done = &done;
            let timer = deadline.and_then(|d| {
                let spawned = thread::Builder::new().spawn_scoped(scope, move || {
                    wait_for_deadline(d, stop, done);
                });
                match spawned {
                    Ok(handle) => Some(handle),
                    Err(error) => {
                        shared.fail(SearchError::Spawn(error));
                        None
                    }
                }
            });
            let mut handles = Vec::with_capacity(workers);
            let shared = &shared;
            for _ in 0..workers {
                if stop.is_stopped() {
                    break;
                }
                // Reserve before spawning: earlier workers may already own
                // the entire cap. Unbounded searches need no reservation.
                let budget = if self.max_attempts == 0 {
                    0
                } else {
                    let first = self.reserve(shared.batch);
                    if first == 0 {
                        break;
                    }
                    first
                };
                match thread::Builder::new()
                    .spawn_scoped(scope, move || self.worker(shared, budget))
                {
                    Ok(handle) => handles.push(handle),
                    Err(error) => {
                        // Running workers see the flag and stop.
                        shared.fail(SearchError::Spawn(error));
                        break;
                    }
                }
            }
            for handle in handles {
                if handle.join().is_err() {
                    shared.fail(SearchError::WorkerPanicked);
                }
            }
            // Release/Acquire: the timer thread sees `done` and leaves.
            done.store(true, Ordering::Release);
            if let Some(timer) = &timer {
                timer.thread().unpark();
            }
        });

        // Every thread is joined: the counters and slots are final.
        let attempts = self.attempts.load(Ordering::Relaxed);
        let Shared { winner, error, .. } = shared;
        let warning = error.into_inner();
        if let Some(identity) = winner.into_inner() {
            return SearchOutcome::Found { identity, warning };
        }
        if let Some(error) = warning {
            return SearchOutcome::Failed(error);
        }
        if self.max_attempts != 0 && attempts == self.max_attempts {
            return SearchOutcome::Limit;
        }
        // No reason cannot happen: the flag is only raised for a winner, an
        // error or an outside reason, and workers leave only for those or at
        // the limit. Report a cancellation rather than invent a result.
        match stop.reason() {
            Some(StopReason::Deadline) => SearchOutcome::Deadline,
            Some(StopReason::Cancelled) | None => SearchOutcome::Cancelled,
        }
    }

    /// Port of `searcher.worker`. The per-candidate loop allocates nothing.
    fn worker(&self, shared: &Shared<'_>, mut budget: u64) {
        let mut attempts = WorkerAttempts {
            pending: 0,
            total: &self.attempts,
            shared,
        };
        let mut generator = match CandidateGenerator::new(self.mode) {
            Ok(generator) => generator,
            Err(InvalidSegmentLength) => {
                shared.fail(SearchError::InvalidSegmentLength);
                return;
            }
        };
        loop {
            // One Acquire load per candidate; no clock read.
            if shared.stop.is_stopped() {
                break;
            }
            // How many candidates the generator may read seeds ahead for:
            // never more than this worker has reserved.
            let mut wanted = u64::MAX;
            if self.max_attempts != 0 {
                if budget == 0 {
                    budget = self.reserve(shared.batch);
                    if budget == 0 {
                        // Other workers can still have reserved candidates
                        // to finish.
                        break;
                    }
                }
                wanted = budget;
                budget -= 1;
            }
            let candidate = match generator.next_of(shared.source, wanted) {
                Ok(candidate) => candidate,
                Err(error) => {
                    shared.fail(SearchError::Entropy(error));
                    break;
                }
            };
            attempts.pending += 1;
            if attempts.pending == FLUSH_INTERVAL {
                attempts.flush();
            }
            if self
                .matcher
                .as_ref()
                .is_some_and(|m| m.matches(candidate.address()))
            {
                // Derive nothing and hold no lock here: the slot is a
                // `OnceLock` and `take_winner` runs before it is touched.
                let identity = generator.take_winner();
                // A later winner is dropped, which wipes it.
                let _ = shared.winner.set(identity);
                shared.stop.stop();
                break;
            }
        }
    }

    /// Port of `reserveAttempts`: takes up to `batch` of the remaining
    /// attempts, or returns 0 when none are left. Never exceeds
    /// `max_attempts`, even at `u64::MAX`.
    fn reserve(&self, batch: u64) -> u64 {
        // Relaxed throughout: the value is only a budget; no other data is
        // published through it.
        let mut taken = self.reserved.load(Ordering::Relaxed);
        loop {
            if taken >= self.max_attempts {
                return 0;
            }
            let count = batch.min(self.max_attempts - taken);
            match self.reserved.compare_exchange_weak(
                taken,
                taken + count,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return count,
                Err(current) => taken = current,
            }
        }
    }
}

/// Raises the deadline stop when the time comes, or returns when the run is
/// over. `park_timeout` can return early, so both conditions are rechecked.
fn wait_for_deadline(deadline: Instant, stop: &StopSignal, done: &AtomicBool) {
    // Acquire: pairs with the Release store of `done` after the joins.
    while !done.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            stop.request_deadline();
            return;
        }
        thread::park_timeout(deadline - now);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;

    use lxmf_vanity_core::entropy::EntropyError;

    use super::*;

    const GOLDEN_ADDRESS: &[u8] = b"fae321c442e3c9bdcd7a3e79d850e03c";

    /// Go's `goldenRandomInput`: the golden identity with the bits that
    /// masking must clear put back.
    fn golden_input() -> [u8; 64] {
        let mut raw: [u8; 64] = core::array::from_fn(|i| i as u8);
        raw[0] |= 0x07;
        raw[31] |= 0x80;
        raw
    }

    /// Go's `repeatingReader` with a byte counter (`countingReader`).
    struct Repeating {
        pattern: [u8; 64],
        served: AtomicU64,
    }

    impl Repeating {
        fn new() -> Self {
            Self {
                pattern: golden_input(),
                served: AtomicU64::new(0),
            }
        }
    }

    impl EntropySource for Repeating {
        fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
            for (i, byte) in buf.iter_mut().enumerate() {
                *byte = self.pattern[i % 64];
            }
            self.served.fetch_add(buf.len() as u64, Ordering::Relaxed);
            Ok(())
        }
    }

    /// Go's `readerFunc`.
    struct FromFn<F>(F);

    impl<F: Fn(&mut [u8]) -> Result<(), EntropyError> + Sync> EntropySource for FromFn<F> {
        fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
            (self.0)(buf)
        }
    }

    fn golden_matcher() -> Option<Matcher> {
        Some(Matcher::new(GOLDEN_ADDRESS, b"").unwrap())
    }

    /// A pattern no golden-input candidate matches.
    fn impossible_matcher() -> Option<Matcher> {
        Some(Matcher::new(b"0", b"").unwrap())
    }

    fn address_of(outcome: SearchOutcome) -> [u8; 16] {
        match outcome {
            SearchOutcome::Found { identity, .. } => *identity.address(),
            _ => panic!("no winner"),
        }
    }

    fn run(searcher: &Searcher, workers: usize, source: &dyn EntropySource) -> SearchOutcome {
        searcher.run(workers, &StopSignal::new(), None, source)
    }

    // Go: TestSearcherReturnsExactlyOneCompatibleResult
    #[test]
    fn one_compatible_result_is_returned_within_the_race_range() {
        let searcher = Searcher::new(0, Mode::Segmented { length: 65_536 }, golden_matcher());
        let outcome = run(&searcher, 16, &Repeating::new());
        let SearchOutcome::Found { identity, warning } = outcome else {
            panic!("no winner");
        };
        assert!(warning.is_none());
        assert_eq!(identity.address()[..], golden_address_bytes());
        assert!((1..=16).contains(&searcher.attempts()));
    }

    fn golden_address_bytes() -> [u8; 16] {
        core::array::from_fn(|i| {
            let pair = &GOLDEN_ADDRESS[2 * i..2 * i + 2];
            u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap()
        })
    }

    // Go: TestEachCandidateConsumesExactly64FreshReaderBytes
    #[test]
    fn one_candidate_consumes_exactly_64_bytes() {
        let searcher = Searcher::new(0, Mode::Segmented { length: 65_536 }, golden_matcher());
        let source = Repeating::new();
        assert!(matches!(
            run(&searcher, 1, &source),
            SearchOutcome::Found { .. }
        ));
        assert_eq!(source.served.load(Ordering::Relaxed), 64);
    }

    // Go: TestSearcherPropagatesRandomSourceFailure
    #[test]
    fn a_source_failure_is_reported_with_gos_prefix() {
        let source = FromFn(|_: &mut [u8]| Err(EntropyError::new("injected random failure")));
        let searcher = Searcher::new(0, Mode::Independent, Some(Matcher::new(b"a", b"").unwrap()));
        let SearchOutcome::Failed(error) = run(&searcher, 4, &source) else {
            panic!("expected a failure");
        };
        assert_eq!(
            error.to_string(),
            "secure random source failed: injected random failure"
        );
        assert_eq!(searcher.attempts(), 0);
    }

    #[test]
    fn a_panicking_worker_flushes_its_completed_attempts() {
        let calls = AtomicU32::new(0);
        let source = FromFn(|buf: &mut [u8]| {
            assert!(calls.fetch_add(1, Ordering::Relaxed) < 3, "injected panic");
            buf.fill(42);
            Ok(())
        });
        let searcher = Searcher::new(0, Mode::Independent, None);
        assert!(matches!(
            run(&searcher, 1, &source),
            SearchOutcome::Failed(SearchError::WorkerPanicked)
        ));
        assert_eq!(searcher.attempts(), 3);
    }

    // Go: TestSearcherHonorsCancellation
    #[test]
    fn a_stop_before_any_candidate_gives_cancelled_and_no_attempts() {
        let searcher = Searcher::new(0, Mode::Independent, impossible_matcher());
        let stop = StopSignal::new();
        stop.cancel();
        let outcome = searcher.run(8, &stop, None, &Repeating::new());
        assert!(matches!(outcome, SearchOutcome::Cancelled));
        assert_eq!(searcher.attempts(), 0);
    }

    // Go: TestSearcherBenchmarkModeRunsUntilDeadline
    #[test]
    fn benchmark_mode_runs_until_the_deadline() {
        let searcher = Searcher::new(0, Mode::Segmented { length: 65_536 }, None);
        let start = Instant::now();
        let duration = Duration::from_millis(50);
        let outcome = searcher.run(
            1,
            &StopSignal::new(),
            Some(start + duration),
            &Repeating::new(),
        );
        assert!(matches!(outcome, SearchOutcome::Deadline));
        assert!(start.elapsed() >= duration);
        assert!(searcher.attempts() > 0);
    }

    #[test]
    fn a_deadline_that_has_passed_stops_before_any_candidate() {
        let searcher = Searcher::new(0, Mode::Independent, None);
        let past = Instant::now();
        let outcome = searcher.run(4, &StopSignal::new(), Some(past), &Repeating::new());
        assert!(matches!(outcome, SearchOutcome::Deadline));
        assert_eq!(searcher.attempts(), 0);
    }

    // Go: TestSearcherCancellationDuringCandidate
    #[test]
    fn a_cancel_during_a_candidate_still_finishes_and_counts_it() {
        for matches in [false, true] {
            let stop = StopSignal::new();
            let raw = golden_input();
            let source = FromFn(|buf: &mut [u8]| {
                stop.cancel();
                for (i, byte) in buf.iter_mut().enumerate() {
                    *byte = raw[i % 64];
                }
                Ok(())
            });
            let matcher = if matches {
                golden_matcher()
            } else {
                impossible_matcher()
            };
            let searcher = Searcher::new(0, Mode::Independent, matcher);
            let outcome = searcher.run(1, &stop, None, &source);
            if matches {
                assert_eq!(address_of(outcome)[..], golden_address_bytes());
            } else {
                assert!(matches!(outcome, SearchOutcome::Cancelled));
            }
            assert_eq!(searcher.attempts(), 1, "matches {matches}");
        }
    }

    // Go: TestSearcherErrorCannotSuppressInFlightWinner
    #[test]
    fn an_error_on_one_worker_cannot_suppress_a_winner_on_another() {
        let calls = AtomicU32::new(0);
        let failed = AtomicBool::new(false);
        let raw = golden_input();
        let source = FromFn(|buf: &mut [u8]| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                // Hold the first read until the other worker has failed.
                let start = Instant::now();
                while !failed.load(Ordering::SeqCst) {
                    assert!(start.elapsed() < Duration::from_secs(10), "no second read");
                    thread::sleep(Duration::from_millis(1));
                }
                buf.copy_from_slice(&raw);
                return Ok(());
            }
            failed.store(true, Ordering::SeqCst);
            Err(EntropyError::new("unexpected EOF"))
        });
        let searcher = Searcher::new(0, Mode::Independent, golden_matcher());
        let SearchOutcome::Found { identity, warning } = run(&searcher, 2, &source) else {
            panic!("the winner was suppressed");
        };
        assert_eq!(identity.address()[..], golden_address_bytes());
        assert_eq!(
            warning.map(|w| w.to_string()),
            Some("secure random source failed: unexpected EOF".into())
        );
    }

    #[test]
    fn stop_during_a_segment_refill_counts_only_completed_candidates() {
        for fail in [false, true] {
            let stop = StopSignal::new();
            let calls = AtomicU32::new(0);
            let source = FromFn(|buf: &mut [u8]| {
                match calls.fetch_add(1, Ordering::Relaxed) {
                    0 => assert_eq!(buf.len(), 64),
                    1 => {
                        // Three attempts left in the reservation.
                        assert_eq!(buf.len(), 3 * 32);
                        stop.cancel();
                        if fail {
                            buf[0] = 1;
                            return Err(EntropyError::new("partial refill"));
                        }
                    }
                    _ => panic!("read past cancellation"),
                }
                buf.fill(42);
                Ok(())
            });
            let searcher = Searcher::new(4, Mode::Segmented { length: 100 }, None);
            let result = searcher.run(1, &stop, None, &source);
            if fail {
                assert!(matches!(
                    result,
                    SearchOutcome::Failed(SearchError::Entropy(_))
                ));
                assert_eq!(searcher.attempts(), 1);
            } else {
                assert!(matches!(result, SearchOutcome::Cancelled));
                assert_eq!(searcher.attempts(), 2);
            }
        }
    }

    // Go: TestAttemptLimitIsExactAndKeepsWinner, TestAttemptBatchesDrainExactlyAcrossWorkers
    #[test]
    fn the_attempt_cap_is_exact_for_every_worker_count() {
        for mode in [Mode::Independent, Mode::Segmented { length: 3 }] {
            for cap in [1u64, 2, 3, 7, 63, 64, 65, 1031] {
                for workers in [1usize, 2, 7, 16] {
                    for matcher in [None, impossible_matcher()] {
                        let had_matcher = matcher.is_some();
                        let searcher = Searcher::new(cap, mode, matcher);
                        let outcome = run(&searcher, workers, &Repeating::new());
                        assert!(
                            matches!(outcome, SearchOutcome::Limit),
                            "cap {cap} workers {workers} matcher {had_matcher}"
                        );
                        assert_eq!(searcher.attempts(), cap, "cap {cap} workers {workers}");
                    }
                }
            }
        }
    }

    // Go: TestAttemptLimitIsExactAndKeepsWinner
    #[test]
    fn a_winner_at_the_cap_is_kept_without_a_warning() {
        let searcher = Searcher::new(1, Mode::Segmented { length: 65_536 }, golden_matcher());
        let outcome = run(&searcher, 8, &Repeating::new());
        let SearchOutcome::Found { warning, .. } = outcome else {
            panic!("the in-flight winner was lost");
        };
        assert!(warning.is_none());
        assert_eq!(searcher.attempts(), 1);
    }

    // Go: TestAttemptBatchesDrainExactlyAcrossWorkers
    #[test]
    fn reservation_saturates_at_the_largest_cap_without_wrapping() {
        let searcher = Searcher::new(u64::MAX, Mode::Independent, None);
        searcher.reserved.store(u64::MAX - 3, Ordering::Relaxed);
        assert_eq!(searcher.reserve(64), 3);
        assert_eq!(searcher.reserve(64), 0);
        assert_eq!(searcher.reserved.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn reservation_hands_out_each_attempt_once() {
        let searcher = Searcher::new(1031, Mode::Independent, None);
        let total = AtomicU64::new(0);
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    loop {
                        let got = searcher.reserve(5);
                        if got == 0 {
                            break;
                        }
                        total.fetch_add(got, Ordering::Relaxed);
                    }
                });
            }
        });
        assert_eq!(total.load(Ordering::Relaxed), 1031);
    }

    #[test]
    fn invalid_configuration_is_rejected_with_gos_texts() {
        let searcher = Searcher::new(0, Mode::Independent, None);
        for workers in [0usize, 257, 1000] {
            let SearchOutcome::Failed(error) = run(&searcher, workers, &Repeating::new()) else {
                panic!("accepted {workers} workers");
            };
            assert_eq!(error.to_string(), format!("invalid worker count {workers}"));
        }
        let bad = Searcher::new(0, Mode::Segmented { length: 0 }, None);
        let SearchOutcome::Failed(error) = run(&bad, 1, &Repeating::new()) else {
            panic!("accepted segment length 0");
        };
        assert_eq!(error.to_string(), "segment length must be positive");
        // A worker count at the limit is accepted.
        let limited = Searcher::new(256, Mode::Independent, None);
        assert!(matches!(
            run(&limited, 256, &Repeating::new()),
            SearchOutcome::Limit
        ));
    }

    #[test]
    fn a_stop_during_a_long_run_ends_it_within_a_second() {
        let searcher = Searcher::new(0, Mode::Segmented { length: 65_536 }, None);
        let stop = StopSignal::new();
        let source = Repeating::new();
        let start = Instant::now();
        let outcome = thread::scope(|scope| {
            let handle = scope.spawn(|| searcher.run(4, &stop, None, &source));
            thread::sleep(Duration::from_millis(30));
            stop.cancel();
            handle.join().unwrap()
        });
        assert!(matches!(outcome, SearchOutcome::Cancelled));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn the_first_stop_reason_wins() {
        let stop = StopSignal::new();
        assert_eq!(stop.reason(), None);
        stop.cancel();
        stop.request_deadline();
        assert_eq!(stop.reason(), Some(StopReason::Cancelled));
        assert!(stop.is_stopped());
    }

    // The stop flag set by a finishing worker carries no reason.
    #[test]
    fn a_winner_stops_the_run_without_a_stop_reason() {
        let searcher = Searcher::new(0, Mode::Independent, golden_matcher());
        let stop = StopSignal::new();
        let outcome = searcher.run(4, &stop, None, &Repeating::new());
        assert!(matches!(outcome, SearchOutcome::Found { .. }));
        assert!(stop.is_stopped());
        assert_eq!(stop.reason(), None);
    }

    // The worker reads seeds ahead only for candidates it has reserved, so a
    // capped run draws exactly what Go draws: 64 bytes per segment start and
    // 32 per later candidate.
    #[test]
    fn a_capped_run_draws_no_byte_beyond_its_attempts() {
        for length in [3u32, 65_536] {
            for cap in [1u64, 2, 63, 64, 65, 130, 1031] {
                let searcher = Searcher::new(cap, Mode::Segmented { length }, None);
                let source = Repeating::new();
                assert!(matches!(run(&searcher, 1, &source), SearchOutcome::Limit));
                let starts = cap.div_ceil(u64::from(length));
                assert_eq!(
                    source.served.load(Ordering::Relaxed),
                    32 * cap + 32 * starts,
                    "length {length} cap {cap}"
                );
            }
        }
    }

    #[test]
    fn counts_are_shared_between_flushes_and_exit() {
        // More than one flush interval per worker, plus a remainder.
        let cap = 2 * FLUSH_INTERVAL + 5;
        let searcher = Searcher::new(cap, Mode::Segmented { length: 65_536 }, None);
        let outcome = run(&searcher, 1, &Repeating::new());
        assert!(matches!(outcome, SearchOutcome::Limit));
        assert_eq!(searcher.attempts(), cap);
    }
}

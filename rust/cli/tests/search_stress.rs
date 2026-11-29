//! Stress test of the parallel search engine: many short runs with random
//! worker counts and caps, a deterministic driver, and a per-run timeout.
//!
//! The command-line crate has no library target, so the engine's source file
//! is compiled into this test directly. It uses only the core crate.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions; clippy.toml exempts only the latter"
)]
#![expect(
    dead_code,
    reason = "the engine file is included whole; the stress test uses part of it"
)]

#[path = "../src/os_entropy.rs"]
mod os_entropy;
#[path = "../src/search.rs"]
mod search;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use lxmf_vanity_core::entropy::{EntropyError, EntropySource};
use lxmf_vanity_core::generator::Mode;
use lxmf_vanity_core::matcher::Matcher;

use search::{SearchOutcome, Searcher, StopSignal};

const ITERATIONS: usize = 200;
const RUN_TIMEOUT: Duration = Duration::from_secs(60);

/// Deterministic xorshift64*, for the driver only.
struct Driver(u64);

impl Driver {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Serves a SplitMix64 stream by position, so every read differs, and counts
/// the bytes it served.
struct Stream {
    served: AtomicU64,
}

impl EntropySource for Stream {
    fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
        let base = self.served.fetch_add(buf.len() as u64, Ordering::Relaxed);
        for (i, byte) in buf.iter_mut().enumerate() {
            let offset = base + i as u64;
            let mut z = (offset >> 3).wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            *byte = z.to_le_bytes()[(offset & 7) as usize];
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Plan {
    workers: usize,
    cap: u64,
    independent: bool,
    /// Hex digits of the prefix, 0 for benchmark mode, 40 for "impossible".
    digits: usize,
    deadline_ms: Option<u64>,
    prefix_seed: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Found,
    Limit,
    Deadline,
    Other,
}

struct Report {
    kind: Kind,
    attempts: u64,
    served: u64,
    address_matches: bool,
    warning: bool,
}

fn execute(plan: Plan) -> Report {
    let mode = if plan.independent {
        Mode::Independent
    } else {
        Mode::Segmented { length: 7 }
    };
    let matcher = match plan.digits {
        0 => None,
        // 32 digits that no 64-byte candidate will match.
        digits if digits >= 32 => Some(Matcher::new(&[b'f'; 32], b"").unwrap()),
        digits => {
            let hex: Vec<u8> = (0..digits)
                .map(|i| b"0123456789abcdef"[((plan.prefix_seed >> (4 * i)) & 15) as usize])
                .collect();
            Some(Matcher::new(&hex, b"").unwrap())
        }
    };
    let searcher = Searcher::new(plan.cap, mode, matcher.clone());
    let source = Stream {
        served: AtomicU64::new(0),
    };
    let deadline = plan
        .deadline_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));
    let outcome = searcher.run(plan.workers, &StopSignal::new(), deadline, &source);
    let (kind, address_matches, warning) = match outcome {
        SearchOutcome::Found { identity, warning } => (
            Kind::Found,
            matcher.is_some_and(|m| m.matches(identity.address())),
            warning.is_some(),
        ),
        SearchOutcome::Limit => (Kind::Limit, true, false),
        SearchOutcome::Deadline => (Kind::Deadline, true, false),
        _ => (Kind::Other, true, false),
    };
    Report {
        kind,
        attempts: searcher.attempts(),
        served: source.served.load(Ordering::Relaxed),
        address_matches,
        warning,
    }
}

#[test]
fn random_runs_never_deadlock_count_exactly_and_find_at_most_one_winner() {
    let mut driver = Driver(0x1234_5678_9abc_def1);
    for iteration in 0..ITERATIONS {
        let mut plan = Plan {
            workers: 1 + driver.below(24) as usize,
            cap: [0, 1, 2, 7, 63, 64, 65, 200, 1031][driver.below(9) as usize],
            independent: driver.below(2) == 0,
            digits: [0, 1, 2, 3, 40][driver.below(5) as usize],
            deadline_ms: (driver.below(4) == 0).then(|| 1 + driver.below(5)),
            prefix_seed: driver.next(),
        };
        // A run that nothing can end would hang: give it a deadline.
        if plan.cap == 0 && !(1..32).contains(&plan.digits) && plan.deadline_ms.is_none() {
            plan.deadline_ms = Some(2);
        }
        // The run happens in its own thread, so a deadlock fails the test
        // instead of hanging it.
        let (send, receive) = mpsc::channel();
        thread::spawn(move || {
            let _ = send.send(execute(plan));
        });
        let report = receive
            .recv_timeout(RUN_TIMEOUT)
            .unwrap_or_else(|_| panic!("run {iteration} did not finish"));
        let context = format!(
            "run {iteration}: workers {} cap {} independent {} digits {}",
            plan.workers, plan.cap, plan.independent, plan.digits
        );
        assert!(
            report.address_matches,
            "a winner that does not match: {context}"
        );
        assert!(!report.warning, "unexpected warning: {context}");
        if plan.cap != 0 {
            assert!(report.attempts <= plan.cap, "over the cap: {context}");
        }
        match report.kind {
            Kind::Found => assert!(report.attempts >= 1 && plan.digits != 0, "{context}"),
            // Exact: every reserved attempt was completed.
            Kind::Limit => assert_eq!(report.attempts, plan.cap, "{context}"),
            Kind::Deadline => assert!(plan.deadline_ms.is_some(), "{context}"),
            Kind::Other => panic!("unexpected outcome: {context}"),
        }
        // A run without a cap, matcher or deadline would never end, so one of
        // them ended it; with a cap and no match the cap must be reached.
        if plan.digits == 0 && plan.deadline_ms.is_none() {
            assert_eq!(report.kind, Kind::Limit, "{context}");
        }
        // Independent mode draws 64 bytes per completed candidate, no more.
        if plan.independent {
            assert_eq!(report.served, 64 * report.attempts, "bytes: {context}");
        }
    }
}

/// Single-thread throughput of the engine with the OS source and no matcher.
/// Not part of the normal run. Example:
///
/// `LXMF_BENCH_MODE=segmented LXMF_BENCH_SECONDS=5 cargo test --release \
///  -p lxmf-vanity-cli --test search_stress -- --ignored --nocapture measure`
#[test]
#[ignore = "a measurement, run on request"]
fn measure_single_thread_throughput() {
    let mode = match std::env::var("LXMF_BENCH_MODE").as_deref() {
        Ok("independent") => Mode::Independent,
        _ => Mode::Segmented { length: 65_536 },
    };
    let seconds: u64 = std::env::var("LXMF_BENCH_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let searcher = Searcher::new(0, mode, None);
    let start = Instant::now();
    let deadline = start + Duration::from_secs(seconds);
    let outcome = searcher.run(
        1,
        &StopSignal::new(),
        Some(deadline),
        &os_entropy::OsEntropy,
    );
    let elapsed = start.elapsed().as_secs_f64();
    assert!(matches!(outcome, SearchOutcome::Deadline));
    println!(
        "bench mode={mode:?} attempts={} elapsed={elapsed:.6} rate={:.0}",
        searcher.attempts(),
        searcher.attempts() as f64 / elapsed
    );
}

//! The search run: stderr sequence, workers, progress and the final result.
//!
//! Port of `runWithDependencies` from the matcher to the result, for the modes that write no
//! file: `--dry-run`, `--benchmark` and a search that ends at `--max-attempts` or `--timeout`.
//! The save path is added by a later task; a search that would save still stops with an error.
//! A signal during the search cancels it through `stop`, which the signal owner holds too.
//!
//! Basis: the dry-run and benchmark flow of the example rewrite's `main.rs`, with Go's stderr
//! sequence, texts, statuses and exit codes.
//!
//! Adapted from the Rust rewrite by sozidatel (https://github.com/sozidatel),
//! basis snapshot 2026-11-25.

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use lxmf_vanity_core::generator::{DEFAULT_SEGMENT_LENGTH, Mode};
use lxmf_vanity_core::matcher::Matcher;

use crate::args::{Generator, RunConfig};
use crate::console::{CLOSE_TIMEOUT, Console};
use crate::os_entropy::OsEntropy;
use crate::progress;
use crate::public_result::PublicResult;
use crate::search::{SearchOutcome, Searcher, StopSignal};
use crate::signals::{Phase, SignalOwner};
use crate::textfmt::{self, FoundText};
use crate::{deliver, fail, quoted};

/// Go's error texts for a search that ended without a winner.
const ATTEMPT_LIMIT: &[u8] = b"search attempt limit reached";
const DEADLINE: &[u8] = b"context deadline exceeded";
const CANCELLED: &[u8] = b"context canceled";

/// Everything the final write needs once the search is over.
struct Finished {
    code: u8,
    text: Vec<u8>,
}

/// Runs the mode `config` selects and returns the exit status. The console is closed before the
/// result is written, as in Go.
pub(crate) fn run(
    console: &Console,
    public: &mut PublicResult,
    config: &RunConfig,
    stop: &StopSignal,
    signals: &SignalOwner,
) -> u8 {
    let writes_output = !config.dry_run && config.benchmark.is_none();
    if writes_output {
        // Saving arrives with the save path; fail like any other start-up error.
        return fail(
            console,
            config.json,
            public,
            b"this build does not implement search yet",
        );
    }
    let matcher = if config.benchmark.is_some() {
        None
    } else {
        match Matcher::new(&config.prefix, &config.postfix) {
            Ok(matcher) => Some(matcher),
            Err(error) => return fail(console, config.json, public, error.to_string().as_bytes()),
        }
    };
    announce(console, config);

    let mode = match config.generator {
        Generator::Independent => Mode::Independent,
        // Go treats an empty generator as segmented.
        Generator::Empty | Generator::Segmented => Mode::Segmented {
            length: DEFAULT_SEGMENT_LENGTH,
        },
    };
    let searcher = Searcher::new(config.max_attempts, mode, matcher);
    // The benchmark duration takes precedence over `--timeout`.
    let limit = config
        .benchmark
        .or((!config.timeout.is_zero()).then_some(config.timeout));
    let terminal = lxmf_vanity_platform::stderr_is_char_device();
    let pattern_length = config.prefix.len() + config.postfix.len();

    let (stop_progress, progress_stopped) = mpsc::channel::<()>();
    let (outcome, elapsed) = thread::scope(|scope| {
        let searcher = &searcher;
        // The progress thread is a nicety: without it the search still runs.
        let progress = thread::Builder::new()
            .name("progress".to_owned())
            .spawn_scoped(scope, move || {
                progress::monitor(
                    &progress_stopped,
                    progress::interval(terminal),
                    terminal,
                    pattern_length,
                    &|| searcher.attempts(),
                    console,
                );
            })
            .ok();
        console.status(b"search started\n".to_vec());
        let start = Instant::now();
        // A limit too far ahead to represent never fires.
        let deadline = limit.and_then(|d| start.checked_add(d));
        let outcome = searcher.run(config.workers, stop, deadline, &OsEntropy);
        let elapsed = start.elapsed();
        // Progress only queues messages, so joining it never waits for a console write.
        drop(stop_progress);
        if let Some(progress) = progress {
            let _ = progress.join();
        }
        (outcome, elapsed)
    });

    // From here on a signal can no longer cancel the search, and none queued before can count
    // towards a discard (Go: `signals.phase("save")`).
    signals.phase(Phase::Save);
    let attempts = searcher.attempts();
    public.attempts = attempts;
    public.elapsed_seconds = elapsed.as_secs_f64();
    // Only public data leaves `finish`; the winner is wiped inside it.
    let done = finish(outcome, config, public, attempts, elapsed);
    console.close(CLOSE_TIMEOUT);
    match deliver(config.json.then_some(&*public), &done.text) {
        Ok(()) => done.code,
        Err(_) => 1,
    }
}

/// The stderr lines before the workers start, in Go's order. The fallback hint never appears:
/// these modes write no output.
fn announce(console: &Console, config: &RunConfig) {
    let mut line = b"LXMF vanity search: prefix=".to_vec();
    line.extend_from_slice(quoted(&config.prefix).as_bytes());
    line.extend_from_slice(b" postfix=");
    line.extend_from_slice(quoted(&config.postfix).as_bytes());
    line.extend_from_slice(format!(" workers={}\n", config.workers).as_bytes());
    console.status(line);
    if config.benchmark.is_none() {
        let characters = config.prefix.len() + config.postfix.len();
        console.status(
            format!(
                "Expected attempts: {} (geometric expectation; not a deadline)\n",
                textfmt::expected_attempts(characters)
            )
            .into_bytes(),
        );
    }
    if config.dry_run {
        console.status(b"Warning: --dry-run discards the matching private identity.\n".to_vec());
    }
    let mut line = b"Generator: ".to_vec();
    line.extend_from_slice(config.generator.as_bytes());
    line.push(b'\n');
    console.status(line);
}

/// Chooses status, exit code, `error` and the stdout text, in Go's order: benchmark, dry run,
/// then the failures. Consumes the outcome, so a winner is wiped on return.
fn finish(
    outcome: SearchOutcome,
    config: &RunConfig,
    public: &mut PublicResult,
    attempts: u64,
    elapsed: Duration,
) -> Finished {
    let (status, code, error): (&'static str, u8, Vec<u8>) = match outcome {
        SearchOutcome::Found { identity, warning } => {
            let found = identity.public();
            drop(identity);
            // A worker error next to a winner is a warning, as in Go.
            if let Some(warning) = warning {
                public.deviations.push(warning.to_string().into_bytes());
            }
            public.status = "dry-run";
            public.identity(&found);
            let text = FoundText {
                address: &found.address,
                attempts,
                verified: &[],
                unverified: &[],
                deviations: &public.deviations,
                notices: &[],
                not_saved_cause: None,
            }
            .render();
            return Finished { code: 0, text };
        }
        SearchOutcome::Deadline if config.benchmark.is_some() => {
            public.status = "benchmark";
            let text = textfmt::benchmark_text(attempts, elapsed, config.generator.as_bytes());
            return Finished { code: 0, text };
        }
        SearchOutcome::Deadline => ("limited", 4, DEADLINE.to_vec()),
        SearchOutcome::Limit => ("limited", 4, ATTEMPT_LIMIT.to_vec()),
        SearchOutcome::Cancelled => ("cancelled", 130, CANCELLED.to_vec()),
        SearchOutcome::Failed(error) => ("failed", 1, error.to_string().into_bytes()),
    };
    public.status = status;
    let text = textfmt::search_failed_text(&error);
    public.error = error;
    Finished { code, text }
}

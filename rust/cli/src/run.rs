//! The run: output preflight, stderr sequence, workers, progress, saving and the final result.
//!
//! Port of main.go `runWithDependencies` after the self-test. The order is Go's: platform output
//! policy, primary then fallback target, notices, matcher, banner, search, save rounds with
//! recovery, public result, wipe, console close, delivery. The caller (`main.rs`) owns the
//! console and the signal owner and has run the self-test.
//!
//! Basis: `run` in the example rewrite's `main.rs` and the fallback merge of its `recovery.rs`,
//! with Go's order, texts, statuses and exit codes.
//!
//! Adapted from the Rust rewrite by sozidatel (https://github.com/sozidatel),
//! basis snapshot 2026-11-25.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use lxmf_vanity_core::entropy::EntropySource;
use lxmf_vanity_core::generator::{DEFAULT_SEGMENT_LENGTH, Mode};
use lxmf_vanity_core::identity::Identity;
use lxmf_vanity_core::matcher::Matcher;

use crate::args::{Generator, RunConfig, TargetOs};
use crate::console::{CLOSE_TIMEOUT, Console};
use crate::os_entropy::OsEntropy;
use crate::output::{
    OutputTarget, SaveResult, append_unique, open_output_target, targets_overlap,
    validate_platform_output_security, weak_output_allowed, windows_acknowledged,
};
use crate::progress;
use crate::public_result::{PathBytes, PublicResult};
use crate::recovery::recover_winner;
use crate::search::{SearchOutcome, Searcher, StopSignal};
use crate::signals::{Phase, SignalOwner};
use crate::target_path::{TargetError, path_bytes};
use crate::textfmt::{self, FoundText};
use crate::{Deliver, deliver, fail, quoted};

/// Go's error texts for a search that ended without a winner.
const ATTEMPT_LIMIT: &[u8] = b"search attempt limit reached";
const DEADLINE: &[u8] = b"context deadline exceeded";
const CANCELLED: &[u8] = b"context canceled";

/// Everything the final write needs once the search is over.
struct Finished {
    code: u8,
    text: Vec<u8>,
}

/// Port of `runDependencies`. The signal owner and the console, Go's other two, are arguments of
/// [`run`]. Production uses [`Dependencies::production`]; tests inject sources, fault directories
/// and their own stdout.
pub(crate) struct Dependencies<'a> {
    /// Candidate bytes (Go: `rng`). Temporary file names do not come from here.
    pub entropy: &'a dyn EntropySource,
    pub open_target: &'a dyn Fn(&OsStr) -> Result<OutputTarget, TargetError>,
    pub console_timeout: Duration,
    /// Writes the final result to stdout.
    pub deliver: &'a Deliver<'a>,
}

impl Dependencies<'static> {
    pub(crate) fn production() -> Self {
        Dependencies {
            entropy: &OsEntropy,
            open_target: &open_output_target,
            console_timeout: CLOSE_TIMEOUT,
            deliver: &deliver,
        }
    }
}

/// The preflighted places a winner can go. Both stay anchored to the directory opened first.
struct Targets {
    primary: OutputTarget,
    fallback: Option<OutputTarget>,
}

/// Opens and preflights the primary, then the fallback; every error text is Go's. Nothing is left
/// behind by a failure.
fn open_targets(config: &RunConfig, deps: &Dependencies<'_>) -> Result<Targets, Vec<u8>> {
    let allow_weak = weak_output_allowed(
        TargetOs::host(),
        config.allow_inherited_windows_acl,
        config.allow_weak_output_protection,
    );
    let open = |path: &OsStr| {
        let mut target = (deps.open_target)(path).map_err(|e| e.message())?;
        target.allow_weak = allow_weak;
        Ok::<_, Vec<u8>>(target)
    };
    let mut primary = open(&config.out)?;
    primary.preflight().map_err(|e| e.message().to_vec())?;
    let fallback = match &config.fallback_out {
        None => None,
        Some(path) => {
            let mut fallback = open(path)?;
            if targets_overlap(&primary, &fallback) {
                return Err(b"primary and fallback identity/sidecar paths overlap".to_vec());
            }
            fallback.preflight().map_err(|e| e.message().to_vec())?;
            Some(fallback)
        }
    };
    Ok(Targets { primary, fallback })
}

impl Targets {
    fn each(&self) -> impl Iterator<Item = &OutputTarget> {
        std::iter::once(&self.primary).chain(&self.fallback)
    }

    /// One save round (the `round` closure): the primary, then, if it saved nothing and the
    /// failure is not internal, the fallback.
    fn save_round(
        &mut self,
        identity: &Identity,
        matcher: &Matcher,
        private_exports: bool,
    ) -> SaveResult {
        let mut primary = self
            .primary
            .save_identity(identity, matcher, private_exports);
        let Some(fallback) = &mut self.fallback else {
            return primary;
        };
        if primary.saved() || primary.internal {
            let remaining = fallback.retained_result(identity);
            primary.verified.extend(remaining.verified);
            primary.unverified.extend(remaining.unverified);
            return primary;
        }
        let mut other = fallback.save_identity(identity, matcher, private_exports);
        other.unverified.extend(primary.unverified);
        other.deviations.extend(primary.deviations);
        if other.saved() {
            append_unique(
                &mut other.deviations,
                b"saved at the preflighted fallback target".to_vec(),
            );
        }
        other
    }

    /// Stops file operations on both targets once `timeout` has passed; zero means never, and so
    /// does a time too far ahead to represent.
    fn set_recovery_deadline(&mut self, timeout: Duration) {
        if timeout.is_zero() {
            return;
        }
        let deadline = Instant::now().checked_add(timeout);
        self.primary.recovery_deadline = deadline;
        if let Some(fallback) = &mut self.fallback {
            fallback.recovery_deadline = deadline;
        }
    }
}

/// Saves the winner, retrying until it is verified, the deadline passes or the user abandons it.
/// The second value is the exit status the save alone calls for.
fn save_winner(
    targets: &mut Targets,
    identity: &Identity,
    matcher: &Matcher,
    config: &RunConfig,
    console: &Console,
    signals: &SignalOwner,
) -> (SaveResult, u8) {
    // The attempt and `enter` closures both need the targets; the loop never runs one inside the
    // other, so the borrows cannot overlap.
    let targets = RefCell::new(targets);
    let (result, abandoned) = recover_winner(
        || {
            targets
                .borrow_mut()
                .save_round(identity, matcher, config.include_private_exports)
        },
        signals,
        config.save_retry_timeout,
        console,
        || {
            signals.phase(Phase::Recovery);
            targets
                .borrow_mut()
                .set_recovery_deadline(config.save_retry_timeout);
        },
    );
    let code = if result.saved() && !(result.deviations.is_empty() && result.unverified.is_empty())
    {
        3
    } else if abandoned {
        130
    } else {
        u8::from(!result.saved())
    };
    (result, code)
}

/// Runs the mode `config` selects and returns the exit status. The console is closed before the
/// result is written, as in Go.
pub(crate) fn run(
    console: &Console,
    public: &mut PublicResult,
    config: &RunConfig,
    stop: &StopSignal,
    signals: &SignalOwner,
    deps: &Dependencies<'_>,
) -> u8 {
    let fail = |public: &mut PublicResult, message: &[u8]| {
        fail(
            console,
            config.json,
            public,
            message,
            deps.console_timeout,
            deps.deliver,
        )
    };
    let writes_output = !config.dry_run && config.benchmark.is_none();
    let os = TargetOs::host();
    let inherited = config.allow_inherited_windows_acl;
    if inherited && os != TargetOs::Windows {
        return fail(
            public,
            b"--allow-inherited-windows-acl is only valid on Windows",
        );
    }
    // Before any output is opened, so a refused run has created nothing.
    let acknowledged = windows_acknowledged(os, inherited, config.allow_weak_output_protection);
    if let Err(message) = validate_platform_output_security(os, writes_output, acknowledged) {
        return fail(public, message.as_bytes());
    }
    let mut targets = if writes_output {
        match open_targets(config, deps) {
            Ok(targets) => Some(targets),
            Err(message) => return fail(public, &message),
        }
    } else {
        None
    };
    for notice in targets
        .iter()
        .flat_map(Targets::each)
        .flat_map(|t| &t.notices)
    {
        let mut line = b"Notice: ".to_vec();
        line.extend_from_slice(notice);
        line.push(b'\n');
        console.status(line);
    }
    let matcher = if config.benchmark.is_some() {
        None
    } else {
        match Matcher::new(&config.prefix, &config.postfix) {
            Ok(matcher) => Some(matcher),
            Err(error) => return fail(public, error.to_string().as_bytes()),
        }
    };
    announce(console, config, writes_output);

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
        let outcome = searcher.run(config.workers, stop, deadline, deps.entropy);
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
    let (mut result, mut code) = (SaveResult::default(), 0);
    // A completed winner is saved even if a signal or a worker error arrived next to it. There
    // are targets only when the mode writes output, and then there is a matcher.
    if let SearchOutcome::Found { identity, .. } = &outcome
        && let (Some(targets), Some(matcher)) = (&mut targets, &searcher.matcher)
    {
        (result, code) = save_winner(targets, identity, matcher, config, console, signals);
    }
    if let SearchOutcome::Found {
        warning: Some(warning),
        ..
    } = &outcome
    {
        append_unique(&mut result.deviations, warning.to_string().into_bytes());
        if result.saved() {
            code = 3;
        }
    }
    // Keep the protection notices, including those found after preflight, even when the bounded
    // console queue dropped a message.
    for notice in targets
        .iter()
        .flat_map(Targets::each)
        .flat_map(|t| &t.notices)
    {
        append_unique(&mut result.notices, notice.clone());
    }
    let attempts = searcher.attempts();
    public.attempts = attempts;
    public.elapsed_seconds = elapsed.as_secs_f64();
    let saved = result.saved();
    // Only public data leaves `finish`; the winner is wiped inside it.
    let done = finish(outcome, result, code, config, public, attempts, elapsed);
    console.close(deps.console_timeout);
    match (deps.deliver)(config.json.then_some(&*public), &done.text) {
        Ok(()) => done.code,
        Err(_) if saved => 3,
        Err(_) => 1,
    }
}

/// The stderr lines before the workers start, in Go's order.
fn announce(console: &Console, config: &RunConfig, writes_output: bool) {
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
    if config.prefix.len() + config.postfix.len() > 8
        && config.fallback_out.is_none()
        && writes_output
    {
        console.status(
            b"For expensive searches, configure --fallback-out in another protected directory.\n"
                .to_vec(),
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

fn paths(paths: Vec<PathBuf>) -> Vec<PathBytes> {
    paths
        .into_iter()
        .map(|p| PathBytes::new(path_bytes(p.as_os_str()).into_owned(), cfg!(windows)))
        .collect()
}

/// Chooses status, `error` and the stdout text, in Go's order, and fills the public result. The
/// exit status is `code` (from the save) unless the search failed. Consumes the outcome, so the
/// winner is wiped on return, before anything is written to stdout.
fn finish(
    outcome: SearchOutcome,
    result: SaveResult,
    mut code: u8,
    config: &RunConfig,
    public: &mut PublicResult,
    attempts: u64,
    elapsed: Duration,
) -> Finished {
    let saved = result.saved();
    public.verified_files = paths(result.verified);
    public.unverified_files = paths(result.unverified);
    public.deviations = result.deviations;
    public.notices = result.notices;
    let text = match outcome {
        SearchOutcome::Found { identity, .. } => {
            let found = identity.public();
            drop(identity);
            let not_saved_cause =
                (!config.dry_run && !saved).then(|| result.cause.as_deref().unwrap_or(b"<nil>"));
            let text = FoundText {
                address: &found.address,
                attempts,
                verified: &public.verified_files,
                unverified: &public.unverified_files,
                deviations: &public.deviations,
                notices: &public.notices,
                not_saved_cause,
            }
            .render();
            public.status = if config.dry_run {
                "dry-run"
            } else if saved && code == 3 {
                "partial"
            } else if saved {
                "saved"
            } else if code == 130 {
                "cancelled"
            } else {
                "failed"
            };
            if config.dry_run || saved {
                public.identity(&found);
            } else if let Some(cause) = result.cause {
                public.error = cause;
            }
            text
        }
        SearchOutcome::Deadline if config.benchmark.is_some() => {
            public.status = "benchmark";
            textfmt::benchmark_text(attempts, elapsed, config.generator.as_bytes())
        }
        failure => {
            let (status, exit, error) = match failure {
                SearchOutcome::Deadline => ("limited", 4, DEADLINE.to_vec()),
                SearchOutcome::Limit => ("limited", 4, ATTEMPT_LIMIT.to_vec()),
                SearchOutcome::Cancelled => ("cancelled", 130, CANCELLED.to_vec()),
                SearchOutcome::Failed(error) => ("failed", 1, error.to_string().into_bytes()),
                // Handled above.
                SearchOutcome::Found { .. } => ("failed", 1, Vec::new()),
            };
            public.status = status;
            code = exit;
            let text = textfmt::search_failed_text(&error);
            public.error = error;
            text
        }
    };
    Finished { code, text }
}

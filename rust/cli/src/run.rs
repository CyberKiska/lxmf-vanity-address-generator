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

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::io::{self, Write};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};

    use lxmf_vanity_core::entropy::EntropyError;
    use lxmf_vanity_platform::{ProcessSignal, SignalSink, signal_channel};

    use super::*;
    use crate::args::{self, Config, Parsed};
    use crate::output::fault::{FaultRule, TempDir, faulty};
    use crate::public_result::write_result;

    const ADDRESS: &str = "fae321c442e3c9bdcd7a3e79d850e03c";

    /// Go's `goldenRandomInput`, a public test vector: the golden identity with the bits that
    /// masking must clear put back.
    fn golden_input() -> [u8; 64] {
        let mut raw: [u8; 64] = core::array::from_fn(|i| i as u8);
        raw[0] |= 0x07;
        raw[31] |= 0x80;
        raw
    }

    /// What a saved golden identity holds (Go: `goldenX25519Private+goldenEd25519Seed`).
    fn golden_file() -> [u8; 64] {
        let mut file: [u8; 64] = core::array::from_fn(|i| i as u8);
        file[31] |= 0x40;
        file
    }

    /// An entropy source that serves the golden input, after running `before`.
    struct Golden<F>(F);

    impl<F: Fn() + Sync> EntropySource for Golden<F> {
        fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
            (self.0)();
            for (to, from) in buf.iter_mut().zip(golden_input().iter().cycle()) {
                *to = *from;
            }
            Ok(())
        }
    }

    struct Broken;

    impl EntropySource for Broken {
        fn fill(&self, _: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError::new("no randomness here"))
        }
    }

    /// Stderr kept in memory; on the first recovery line it sends `on_recovery`.
    #[derive(Clone, Default)]
    struct Stderr {
        text: Arc<Mutex<Vec<u8>>>,
        on_recovery: Option<(SignalSink, Vec<ProcessSignal>)>,
    }

    impl Write for Stderr {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.text.lock().expect("lock").extend_from_slice(buf);
            if buf.starts_with(b"Save recovery:")
                && let Some((sink, signals)) = self.on_recovery.take()
            {
                for signal in signals {
                    sink.push(signal);
                }
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn config(args: &[&str], out: Option<&Path>) -> RunConfig {
        let mut args: Vec<OsString> = args.iter().map(OsString::from).collect();
        if let Some(out) = out {
            args.extend([OsString::from("--out"), out.into()]);
        }
        let Ok(Parsed::Raw(raw)) = args::parse(&args, 1) else {
            panic!("arguments do not parse");
        };
        let Ok(Config::Run(mut config)) = args::validate(raw, TargetOs::host()) else {
            panic!("arguments do not validate");
        };
        // The acknowledgement is a usage error elsewhere; set it directly, as Go's tests do.
        config.allow_inherited_windows_acl = cfg!(windows);
        config
    }

    struct Ran {
        code: u8,
        stdout: String,
        stderr: String,
    }

    /// One run with the given sources. `stderr.on_recovery` gets the run's own signal sink.
    fn run_with(
        config: &RunConfig,
        entropy: &dyn EntropySource,
        open_target: &dyn Fn(&OsStr) -> Result<OutputTarget, TargetError>,
        interrupts_in_recovery: usize,
    ) -> Ran {
        let (sink, stream) = signal_channel();
        let stop = Arc::new(StopSignal::new());
        let signals = SignalOwner::start(stream, Arc::clone(&stop)).expect("owner starts");
        let stderr = Stderr {
            on_recovery: Some((sink, vec![ProcessSignal::Interrupt; interrupts_in_recovery])),
            ..Stderr::default()
        };
        let console = Console::new(stderr.clone()).expect("console starts");
        let stdout = RefCell::new(Vec::new());
        let deliver = |result: Option<&PublicResult>, text: &[u8]| {
            write_result(&mut *stdout.borrow_mut(), result, text)
        };
        let deps = Dependencies {
            entropy,
            open_target,
            console_timeout: Duration::from_secs(10),
            deliver: &deliver,
        };
        let mut public = PublicResult::new(config.generator.as_bytes());
        let code = run(&console, &mut public, config, &stop, &signals, &deps);
        let stderr = stderr.text.lock().expect("lock").clone();
        let stdout = stdout.borrow().clone();
        Ran {
            code,
            stdout: String::from_utf8(stdout).expect("utf-8 stdout"),
            stderr: String::from_utf8(stderr).expect("utf-8 stderr"),
        }
    }

    fn run_golden(config: &RunConfig, before: impl Fn() + Sync) -> Ran {
        run_with(config, &Golden(before), &open_output_target, 0)
    }

    fn assert_no_private_bytes(ran: &Ran) {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let file = golden_file();
        for half in [&file[..32], &file[32..]] {
            let half = hex(half);
            assert!(!ran.stdout.contains(&half), "private half on stdout");
            assert!(!ran.stderr.contains(&half), "private half on stderr");
        }
    }

    #[cfg(unix)]
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    // Go: TestRunSavesAndReturnsWithBlockedStderr
    #[test]
    fn a_blocked_stderr_delays_neither_the_save_nor_the_exit() {
        struct Blocked(mpsc::Sender<()>, mpsc::Receiver<()>);
        impl Write for Blocked {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let _ = self.0.send(());
                let _ = self.1.recv();
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let dir = TempDir::new("run-blocked");
        let out = dir.path().join("saved");
        let config = config(&["--prefix", ADDRESS, "--workers", "1"], Some(&out));
        let (entered_tx, entered) = mpsc::channel();
        let (release, held) = mpsc::channel::<()>();
        let entered = Mutex::new(entered);
        let blocked = AtomicBool::new(false);
        let entropy = Golden(|| {
            // The search starts only once the writer is stuck.
            if !blocked.swap(true, Ordering::Relaxed) {
                entered
                    .lock()
                    .expect("lock")
                    .recv()
                    .expect("writer entered");
            }
        });
        let (_sink, stream) = signal_channel();
        let stop = Arc::new(StopSignal::new());
        let signals = SignalOwner::start(stream, Arc::clone(&stop)).expect("owner starts");
        let console = Console::new(Blocked(entered_tx, held)).expect("console starts");
        let stdout = RefCell::new(Vec::new());
        let deliver = |result: Option<&PublicResult>, text: &[u8]| {
            write_result(&mut *stdout.borrow_mut(), result, text)
        };
        let deps = Dependencies {
            entropy: &entropy,
            open_target: &open_output_target,
            console_timeout: Duration::from_millis(1),
            deliver: &deliver,
        };
        let mut public = PublicResult::new(b"segmented");
        let start = Instant::now();
        let code = run(&console, &mut public, &config, &stop, &signals, &deps);
        assert!(start.elapsed() < Duration::from_secs(30));
        drop(release);
        assert_eq!(code, 0);
        assert!(std::fs::read(&out).expect("identity") == golden_file());
        let stdout = String::from_utf8(stdout.into_inner()).expect("utf-8");
        assert!(stdout.starts_with(&format!("Found matching address: {ADDRESS}\n")));
        assert!(stdout.contains("\n  Saved and verified: "), "{stdout}");
    }

    // Go: TestResultDeliveryFailurePreservesSavedIdentity
    #[test]
    fn a_result_that_cannot_be_delivered_exits_3_after_a_save_and_1_otherwise() {
        let dir = TempDir::new("run-delivery");
        let out = dir.path().join("saved");
        for (args, out, want) in [
            (vec!["--prefix", ADDRESS], Some(out.as_path()), 3),
            (vec!["--prefix", ADDRESS, "--dry-run"], None, 1),
        ] {
            let mut config = config(&args, out);
            config.workers = 1;
            let (_sink, stream) = signal_channel();
            let stop = Arc::new(StopSignal::new());
            let signals = SignalOwner::start(stream, Arc::clone(&stop)).expect("owner starts");
            let console = Console::new(io::sink()).expect("console starts");
            let deps = Dependencies {
                entropy: &Golden(|| ()),
                open_target: &open_output_target,
                console_timeout: Duration::from_secs(10),
                deliver: &|_, _| Err(io::ErrorKind::BrokenPipe.into()),
            };
            let mut public = PublicResult::new(b"segmented");
            assert_eq!(
                run(&console, &mut public, &config, &stop, &signals, &deps),
                want
            );
        }
        assert!(std::fs::read(&out).expect("identity") == golden_file());
    }

    // Go: TestJSONPublicResultModes
    #[test]
    fn every_mode_writes_one_public_json_object_with_its_status() {
        let dir = TempDir::new("run-json");
        for (mode, args, want_code) in [
            ("saved", vec!["--prefix", ADDRESS], 0),
            ("dry-run", vec!["--prefix", ADDRESS, "--dry-run"], 0),
            (
                "limited",
                vec![
                    "--prefix",
                    "0",
                    "--dry-run",
                    "--max-attempts",
                    "1",
                    "--generator",
                    "independent",
                ],
                4,
            ),
            ("benchmark", vec!["--benchmark", "1ms"], 0),
            ("failed", vec!["--prefix", ADDRESS, "--dry-run"], 1),
        ] {
            let out = dir.path().join(mode);
            let mut args = args.clone();
            args.extend(["--json", "--workers", "1"]);
            if mode == "saved" {
                args.push("--include-private-exports");
            }
            let config = config(&args, (mode == "saved").then_some(out.as_path()));
            let ran = match mode {
                "failed" => run_with(&config, &Broken, &open_output_target, 0),
                _ => run_golden(&config, || ()),
            };
            assert_eq!(ran.code, want_code, "{mode}: {}", ran.stdout);
            assert!(
                ran.stdout.starts_with(&format!("{{\"status\":\"{mode}\",")),
                "{mode}: {}",
                ran.stdout
            );
            assert_eq!(ran.stdout.matches('\n').count(), 1, "{mode}");
            assert_no_private_bytes(&ran);
            assert_eq!(
                ran.stdout.contains(&format!("\"address\":\"{ADDRESS}\"")),
                matches!(mode, "saved" | "dry-run"),
                "{mode}"
            );
        }
    }

    /// A target with the rules `rules` adds for the calls of `op` made after its preflight,
    /// counted from 1. `run` preflights it again, so the count is taken on a first preflight.
    fn faults_after_preflight(
        op: &'static str,
        rules: impl Fn(usize) -> Vec<FaultRule>,
    ) -> impl Fn(&OsStr) -> Result<OutputTarget, TargetError> {
        move |path| {
            let (mut target, faults) = faulty(Path::new(path));
            target.preflight().expect("preflight");
            let per_preflight = faults.calls(op);
            for rule in rules(2 * per_preflight) {
                faults.rule(rule);
            }
            Ok(target)
        }
    }

    // Go: TestJSONExplicitDiscardReportsUnverifiedFiles
    #[test]
    fn two_interrupts_in_recovery_abandon_and_report_the_unverified_files() {
        let dir = TempDir::new("run-discard");
        let out = dir.path().join("saved");
        let config = config(
            &[
                "--json",
                "--prefix",
                ADDRESS,
                "--workers",
                "1",
                "--save-retry-timeout",
                "30s",
            ],
            Some(&out),
        );
        // Every file sync after the preflight fails: the full file is kept, never verified.
        let open = faults_after_preflight("sync", |done| {
            (done + 1..done + 40)
                .map(|nth| {
                    FaultRule::new(
                        "sync",
                        nth,
                        crate::output::OutputError::msg("injected sync"),
                    )
                })
                .collect()
        });
        let ran = run_with(&config, &Golden(|| ()), &open, 2);
        assert_eq!(ran.code, 130, "{}", ran.stdout);
        assert!(ran.stdout.starts_with("{\"status\":\"cancelled\","));
        assert!(
            ran.stdout
                .contains("\"verified_files\":[],\"unverified_files\":[\"")
        );
        assert!(ran.stdout.contains("injected sync"), "{}", ran.stdout);
        assert!(ran.stdout.contains(
            "\"error\":\"in-memory winner explicitly abandoned; retained files are not claimed erased\"}"
        ));
        let retained: Vec<_> = dir.entries();
        assert_eq!(retained.len(), 1, "{retained:?}");
        assert!(ran.stdout.contains(&retained[0]));
        assert_eq!(
            std::fs::metadata(dir.path().join(&retained[0]))
                .expect("retained file")
                .len(),
            64
        );
        assert_no_private_bytes(&ran);
    }

    // `--save-retry-timeout` also stops file operations that are about to start (Go: the `enter`
    // closure sets `recoveryDeadline` on both targets).
    #[test]
    fn the_recovery_deadline_stops_file_operations_of_a_running_attempt() {
        let dir = TempDir::new("run-deadline");
        let out = dir.path().join("saved");
        let config = config(
            &[
                "--prefix",
                ADDRESS,
                "--workers",
                "1",
                "--save-retry-timeout",
                "2s",
            ],
            Some(&out),
        );
        // The first attempt cannot create its file. The second starts after 1 s, inside the
        // deadline, and its create returns after the deadline has passed.
        let open = faults_after_preflight("open", |done| {
            vec![
                FaultRule::new(
                    "open",
                    done + 1,
                    crate::output::OutputError::msg("injected open"),
                ),
                FaultRule::silent("open", done + 2).delayed(Duration::from_millis(1500)),
            ]
        });
        let ran = run_with(&config, &Golden(|| ()), &open, 0);
        assert_eq!(ran.code, 1, "{}", ran.stdout);
        assert!(
            ran.stdout
                .contains("save recovery deadline reached between file operations"),
            "{}",
            ran.stdout
        );
        assert!(ran.stdout.ends_with(
            "  Identity not verified saved: save recovery deadline reached; retained files are not claimed erased\n"
        ), "{}", ran.stdout);
        assert!(!out.exists());
        assert_no_private_bytes(&ran);
    }

    // Go: TestJSONIncludesPreflightAndSaveProtectionNotices
    #[cfg(unix)]
    #[test]
    fn notices_from_the_preflight_and_from_the_save_both_reach_the_result() {
        let dir = TempDir::new("run-notices");
        std::fs::create_dir(dir.path().join(".git")).expect("mkdir");
        let out = dir.path().join("saved");
        let config = config(
            &[
                "--json",
                "--prefix",
                ADDRESS,
                "--workers",
                "1",
                "--allow-weak-output-protection",
            ],
            Some(&out),
        );
        // The directory becomes weak after the preflight, during the search.
        let ran = run_golden(&config, || chmod(dir.path(), 0o770));
        chmod(dir.path(), 0o700);
        assert_eq!(ran.code, 0, "{}", ran.stdout);
        assert!(ran.stdout.starts_with("{\"status\":\"saved\","));
        let late = "Weak output protection explicitly accepted: ";
        assert!(ran.stdout.contains("Output directory is a Git checkout"));
        assert!(ran.stdout.contains(late), "{}", ran.stdout);
        assert!(
            ran.stderr
                .contains("Notice: Output directory is a Git checkout")
        );
        assert!(!ran.stderr.contains(late), "found only after the preflight");
    }

    // Go: TestRunReportsVerifiedIdentityInMovedDirectory
    #[cfg(unix)]
    #[test]
    fn a_directory_moved_during_the_search_gets_the_identity_and_the_replacement_nothing() {
        let parent = TempDir::new("run-moved");
        let (opened, moved) = (parent.path().join("opened"), parent.path().join("moved"));
        std::fs::create_dir(&opened).expect("mkdir");
        chmod(&opened, 0o700);
        let config = config(
            &["--json", "--prefix", ADDRESS, "--workers", "1"],
            Some(&opened.join("saved")),
        );
        let done = AtomicBool::new(false);
        let ran = run_golden(&config, || {
            if !done.swap(true, Ordering::Relaxed) {
                std::fs::rename(&opened, &moved).expect("rename");
                std::fs::create_dir(&opened).expect("mkdir");
            }
        });
        assert_eq!(ran.code, 3, "{}", ran.stdout);
        assert!(ran.stdout.starts_with("{\"status\":\"partial\","));
        assert!(ran.stdout.contains(ADDRESS));
        assert!(
            ran.stdout.contains("originally opened directory"),
            "{}",
            ran.stdout
        );
        assert!(std::fs::read(moved.join("saved")).expect("identity") == golden_file());
        assert_eq!(std::fs::read_dir(&opened).expect("list").count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_primary_that_stops_working_saves_at_the_fallback_as_partial() {
        let (primary, fallback) = (TempDir::new("run-primary"), TempDir::new("run-fallback"));
        let mut config = config(
            &["--json", "--prefix", ADDRESS, "--workers", "1"],
            Some(&primary.path().join("saved")),
        );
        config.fallback_out = Some(fallback.path().join("other").into());
        let ran = run_golden(&config, || chmod(primary.path(), 0o500));
        chmod(primary.path(), 0o700);
        assert_eq!(ran.code, 3, "{}", ran.stdout);
        assert!(ran.stdout.starts_with("{\"status\":\"partial\","));
        assert!(
            ran.stdout
                .contains("saved at the preflighted fallback target")
        );
        assert!(std::fs::read(fallback.path().join("other")).expect("identity") == golden_file());
        assert!(primary.entries().is_empty());
        assert!(!ran.stderr.contains("Save recovery:"), "{}", ran.stderr);
    }

    /// A target whose file syncs all fail, so a written file is kept but never verified.
    fn unsyncable(path: &Path) -> OutputTarget {
        let (target, faults) = faulty(path);
        faults.rule(FaultRule::new(
            "sync",
            0,
            crate::output::OutputError::msg("injected sync"),
        ));
        target
    }

    // Go: the two merges of the `round` closure.
    #[test]
    fn a_save_round_reports_the_files_left_behind_on_either_target() {
        let dir = TempDir::new("run-round");
        let identity = {
            let mut input = lxmf_vanity_core::identity::CandidateInput::zeroed();
            input.as_mut_bytes().copy_from_slice(&golden_input());
            Identity::derive(&input)
        };
        let matcher = Matcher::new(ADDRESS.as_bytes(), b"").expect("pattern");
        let path = |name: &str| dir.path().join(name);
        let ends = |list: &[PathBuf], name: &str| {
            list.iter().any(|p| {
                p.file_name()
                    .is_some_and(|f| f.to_string_lossy().starts_with(name))
            })
        };

        // The primary fails and keeps a file; the fallback saves.
        let mut targets = Targets {
            primary: unsyncable(&path("first")),
            fallback: Some(crate::output::fault::test_output(&path("second"))),
        };
        let result = targets.save_round(&identity, &matcher, false);
        assert_eq!(result.verified, [path("second")]);
        assert!(ends(&result.unverified, "first"), "{:?}", result.unverified);
        let deviations = result.deviations.join(&b'\n');
        let deviations = String::from_utf8_lossy(&deviations);
        assert!(deviations.contains("injected sync"), "{deviations}");
        assert!(deviations.ends_with("saved at the preflighted fallback target"));

        // The primary saves while the fallback still holds a file from an earlier round.
        let mut fallback = unsyncable(&path("fourth"));
        assert!(!fallback.save_identity(&identity, &matcher, false).saved());
        let mut targets = Targets {
            primary: crate::output::fault::test_output(&path("third")),
            fallback: Some(fallback),
        };
        let result = targets.save_round(&identity, &matcher, false);
        assert_eq!(result.verified, [path("third")]);
        assert!(
            ends(&result.unverified, "fourth"),
            "{:?}",
            result.unverified
        );
        assert!(!path("fourth.txt").exists());
    }

    // Go: a completed winner beats a worker error, which becomes a deviation.
    #[test]
    fn a_worker_error_next_to_a_saved_winner_makes_the_run_partial() {
        /// The first read waits until a second one has failed, then serves the golden input.
        struct OneFails(AtomicBool, AtomicBool);
        impl EntropySource for OneFails {
            fn fill(&self, buf: &mut [u8]) -> Result<(), EntropyError> {
                if self.0.swap(true, Ordering::SeqCst) {
                    self.1.store(true, Ordering::SeqCst);
                    return Err(EntropyError::new("unexpected EOF"));
                }
                let start = Instant::now();
                while !self.1.load(Ordering::SeqCst) {
                    assert!(start.elapsed() < Duration::from_secs(10), "no second read");
                    thread::sleep(Duration::from_millis(1));
                }
                buf.copy_from_slice(&golden_input());
                Ok(())
            }
        }
        let dir = TempDir::new("run-warning");
        let out = dir.path().join("saved");
        let config = config(
            &[
                "--json",
                "--prefix",
                ADDRESS,
                "--workers",
                "2",
                "--generator",
                "independent",
            ],
            Some(&out),
        );
        let source = OneFails(AtomicBool::new(false), AtomicBool::new(false));
        let ran = run_with(&config, &source, &open_output_target, 0);
        assert_eq!(ran.code, 3, "{}", ran.stdout);
        assert!(ran.stdout.starts_with("{\"status\":\"partial\","));
        assert!(
            ran.stdout
                .contains("\"deviations\":[\"secure random source failed: unexpected EOF\"]"),
            "{}",
            ran.stdout
        );
        assert!(std::fs::read(&out).expect("identity") == golden_file());
    }
}

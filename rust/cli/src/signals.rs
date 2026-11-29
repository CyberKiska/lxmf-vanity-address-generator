//! The signal phase owner. Port of signals.go `newSignalOwner`.
//!
//! One thread reads the process signals and is the only one that does. What it does with a
//! signal depends on the phase the run is in:
//!
//! * `Search`: any signal cancels the search ([`StopSignal::cancel`]);
//! * `Save`: signals are ignored, so a save is never interrupted half way;
//! * `Recovery`: only an interrupt counts. It goes into a queue of 16 that drops on overflow, and
//!   the recovery loop reads it (the owner is the loop's [`Clock`]).
//!
//! A phase change is a handshake, as in Go: the caller asks, the owner thread drops every signal
//! still queued on the stream, clears the recovery queue, and only then acknowledges. So an
//! interrupt sent during the search or the save can never count towards a recovery discard.
//!
//! Basis: `src/process.rs` of the example rewrite (signal-hook thread, bounded queue of 16 with a
//! non-blocking send). It had no phase change drain; the handshake here is Go's.
//!
//! Adapted from the Rust rewrite by sozidatel (https://github.com/sozidatel),
//! basis snapshot 2026-11-25.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use lxmf_vanity_platform::{ProcessSignal, SignalStream, SignalWaker};

use crate::recovery::{Clock, Wake};
use crate::search::StopSignal;

/// Go's `make(chan os.Signal, 16)` for the recovery queue.
const RECOVERY_QUEUE_LEN: usize = 16;

/// How long the owner thread blocks when nothing happens. A phase change or `close` wakes it
/// earlier through the stream's waker, so this only bounds a wait that nobody ends.
const IDLE: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Search,
    Save,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the save path (P3-05) enters recovery")
    )]
    Recovery,
}

#[derive(Default)]
struct State {
    /// Interrupts forwarded during `Recovery`, oldest first.
    queue: VecDeque<ProcessSignal>,
    /// The phase change the owner thread has not done yet, with its ticket.
    requested: Option<(Phase, u64)>,
    next_ticket: u64,
    /// The newest ticket the owner thread has acknowledged.
    acked: u64,
    stop: bool,
    /// The owner thread has ended (after `close`, or if it panicked).
    exited: bool,
}

struct Shared {
    state: Mutex<State>,
    /// Signalled when `acked` or `exited` changes.
    acks: Condvar,
    /// Signalled when an interrupt enters `queue`.
    queue_ready: Condvar,
}

impl Shared {
    /// A panic elsewhere must not stop the recovery loop from reading its queue.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct SignalOwner {
    shared: Arc<Shared>,
    waker: SignalWaker,
    thread: Option<JoinHandle<()>>,
}

/// Adds `signal` unless 16 are already queued (Go: the non-blocking send into `owner.recovery`).
fn offer(queue: &mut VecDeque<ProcessSignal>, signal: ProcessSignal) -> bool {
    if queue.len() >= RECOVERY_QUEUE_LEN {
        return false;
    }
    queue.push_back(signal);
    true
}

impl SignalOwner {
    /// Starts the owner thread in the `Search` phase. `stop` is what a search-phase signal cancels.
    pub(crate) fn start(stream: SignalStream, stop: Arc<StopSignal>) -> io::Result<SignalOwner> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            acks: Condvar::new(),
            queue_ready: Condvar::new(),
        });
        let waker = stream.waker();
        let owned = Arc::clone(&shared);
        let thread = thread::Builder::new()
            .name("signal-owner".to_owned())
            .spawn(move || owner_loop(&owned, &stream, &stop))?;
        Ok(SignalOwner {
            shared,
            waker,
            thread: Some(thread),
        })
    }

    /// Changes the phase and returns once the owner thread has dropped every signal queued before
    /// the call and emptied the recovery queue (Go: `(*signalOwner).phase`).
    pub(crate) fn phase(&self, phase: Phase) {
        let ticket = {
            let mut state = self.shared.lock();
            if state.exited {
                return;
            }
            state.next_ticket = state.next_ticket.saturating_add(1);
            state.requested = Some((phase, state.next_ticket));
            state.next_ticket
        };
        self.waker.wake();
        let mut state = self.shared.lock();
        while state.acked < ticket && !state.exited {
            state = self
                .shared
                .acks
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Stops the owner thread and joins it (Go: `close`). Closing twice is harmless.
    pub(crate) fn close(&mut self) {
        self.shared.lock().stop = true;
        self.waker.wake();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    #[cfg(test)]
    fn queued(&self) -> usize {
        self.shared.lock().queue.len()
    }
}

impl Drop for SignalOwner {
    fn drop(&mut self) {
        self.close();
    }
}

/// The recovery loop's clock: the real time, and the queue of interrupts the owner forwards.
impl Clock for SignalOwner {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn wait(&self, until: Instant) -> Wake {
        let mut state = self.shared.lock();
        loop {
            if let Some(signal) = state.queue.pop_front() {
                return Wake::Signal(signal);
            }
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Wake::Timer;
            }
            state = self
                .shared
                .queue_ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// Marks the owner as gone when its thread ends for any reason, so a waiting `phase` returns.
struct ExitGuard<'a>(&'a Shared);

impl Drop for ExitGuard<'_> {
    fn drop(&mut self) {
        self.0.lock().exited = true;
        self.0.acks.notify_all();
        self.0.queue_ready.notify_all();
    }
}

fn owner_loop(shared: &Shared, stream: &SignalStream, stop: &StopSignal) {
    let _exit = ExitGuard(shared);
    let mut phase = Phase::Search;
    loop {
        let request = {
            let mut state = shared.lock();
            if state.stop {
                return;
            }
            state.requested.take()
        };
        if let Some((next, ticket)) = request {
            // Drop whatever arrived before the request, then switch, then empty the recovery
            // queue, and only then acknowledge (Go: the `drained` and `emptied` steps).
            while stream.try_recv().is_some() {}
            phase = next;
            let mut state = shared.lock();
            state.queue.clear();
            state.acked = state.acked.max(ticket);
            drop(state);
            shared.acks.notify_all();
            continue;
        }
        let Some(signal) = stream.recv_timeout(IDLE) else {
            // Woken for a request or a close, or the idle bound passed.
            continue;
        };
        match phase {
            // Not under the lock: the search takes no lock of ours, and cancelling is only an
            // atomic store, but nothing here should ever depend on that.
            Phase::Search => stop.cancel(),
            Phase::Recovery if signal == ProcessSignal::Interrupt => {
                let mut state = shared.lock();
                if offer(&mut state.queue, signal) {
                    drop(state);
                    shared.queue_ready.notify_all();
                }
            }
            Phase::Save | Phase::Recovery => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lxmf_vanity_platform::{SignalSink, signal_channel};

    fn owner() -> (SignalSink, SignalOwner, Arc<StopSignal>) {
        let (sink, stream) = signal_channel();
        let stop = Arc::new(StopSignal::new());
        let owner = SignalOwner::start(stream, Arc::clone(&stop)).expect("owner starts");
        (sink, owner, stop)
    }

    /// Polls `condition` for up to 10 s.
    fn eventually(condition: impl Fn() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if condition() {
                return true;
            }
            thread::sleep(Duration::from_millis(2));
        }
        condition()
    }

    #[test]
    fn each_of_the_three_signals_cancels_the_search_phase() {
        for signal in [
            ProcessSignal::Interrupt,
            ProcessSignal::Terminate,
            ProcessSignal::Hangup,
        ] {
            let (sink, owner, stop) = owner();
            sink.push(signal);
            assert!(
                eventually(|| stop.is_stopped()),
                "{signal:?} did not cancel"
            );
            assert_eq!(stop.reason(), Some(crate::search::StopReason::Cancelled));
            drop(owner);
        }
    }

    // Go: TestSaveSignalsCannotArmRecoveryDiscard (first half)
    #[test]
    fn signals_during_the_save_phase_neither_cancel_nor_reach_recovery() {
        let (sink, owner, stop) = owner();
        owner.phase(Phase::Save);
        sink.push(ProcessSignal::Interrupt);
        sink.push(ProcessSignal::Interrupt);
        // Whether the owner read them in `Save` (ignored) or the next change dropped them, the
        // outcome is the same.
        owner.phase(Phase::Recovery);
        assert!(!stop.is_stopped(), "a save signal cancelled the winner");
        assert_eq!(owner.queued(), 0, "a save signal leaked into recovery");
        assert!(matches!(
            owner.wait(Instant::now() + Duration::from_millis(20)),
            Wake::Timer
        ));
    }

    #[test]
    fn a_phase_change_empties_the_recovery_queue() {
        let (sink, owner, _stop) = owner();
        owner.phase(Phase::Recovery);
        sink.push(ProcessSignal::Interrupt);
        sink.push(ProcessSignal::Interrupt);
        assert!(eventually(|| owner.queued() == 2));
        owner.phase(Phase::Save);
        assert_eq!(owner.queued(), 0);
        owner.phase(Phase::Recovery);
        assert_eq!(owner.queued(), 0);
    }

    #[test]
    fn only_interrupts_are_forwarded_in_recovery() {
        let (sink, owner, stop) = owner();
        owner.phase(Phase::Recovery);
        sink.push(ProcessSignal::Terminate);
        sink.push(ProcessSignal::Hangup);
        sink.push(ProcessSignal::Interrupt);
        assert!(eventually(|| owner.queued() == 1));
        assert!(matches!(
            owner.wait(Instant::now() + Duration::from_secs(10)),
            Wake::Signal(ProcessSignal::Interrupt)
        ));
        assert_eq!(owner.queued(), 0);
        assert!(!stop.is_stopped(), "a recovery signal cancelled the search");
    }

    #[test]
    fn the_recovery_queue_drops_events_beyond_sixteen_silently() {
        let mut queue = VecDeque::new();
        let accepted = (0..20)
            .filter(|_| offer(&mut queue, ProcessSignal::Interrupt))
            .count();
        assert_eq!(accepted, 16);
        assert_eq!(queue.len(), 16);
    }

    #[test]
    fn close_is_idempotent_and_phase_after_close_returns() {
        let (_sink, mut owner, _stop) = owner();
        owner.close();
        owner.close();
        owner.phase(Phase::Save);
    }
}

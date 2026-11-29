//! Unix signal source: SIGINT, SIGTERM and SIGHUP through `signal-hook`.
//!
//! The handlers only set flags and wake a thread (signal-hook's job); that
//! thread forwards each signal to the common [`SignalSink`], in the order
//! signal-hook reports them. signal-hook reports a signal received several
//! times before the thread runs once, so two interrupts must be separated by
//! the scheduler waking the thread: a human's two Ctrl-C presses always are.

use std::io;
use std::thread;

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::{ProcessSignal, SignalSink};

pub(crate) fn install_signals(sink: SignalSink) -> io::Result<()> {
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
    thread::Builder::new()
        .name("signals".to_owned())
        .spawn(move || {
            for raw in signals.forever() {
                let signal = match raw {
                    SIGINT => ProcessSignal::Interrupt,
                    SIGTERM => ProcessSignal::Terminate,
                    SIGHUP => ProcessSignal::Hangup,
                    _ => continue,
                };
                // Only a push: this thread never takes a lock the program holds.
                sink.push(signal);
            }
        })?;
    Ok(())
}

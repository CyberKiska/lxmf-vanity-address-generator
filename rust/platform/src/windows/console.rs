//! Console control events as process signals. Port of Go's `os/signal` on Windows
//! (`ctrlHandler` in `runtime/os_windows.go`).
//!
//! | Event | Signal | Handler returns |
//! |---|---|---|
//! | `CTRL_C_EVENT`, `CTRL_BREAK_EVENT` | `Interrupt` | `TRUE`: the process keeps running |
//! | `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, `CTRL_SHUTDOWN_EVENT` | `Terminate` | never, see below |
//! | anything else | none | `FALSE`: the next handler runs |
//!
//! For the three terminating events Windows ends the process as soon as the handler returns, so
//! Go's handler blocks forever once the signal is queued, to let the program clean up and exit on
//! its own. This one does the same: the handler thread sleeps, and the process ends either when
//! `main` returns or when Windows gives up waiting (the system limit is a few seconds; see
//! `WINDOWS.md`).
//!
//! # Why the handler is safe to run on a system thread
//!
//! Windows runs the handler on a thread it creates for the purpose, while every other thread of
//! the process keeps running. So the handler must not wait for anything those threads can hold:
//!
//! * It reads one `OnceLock` (an atomic load; no lock) and calls `SignalSink::push`, which is a
//!   non-blocking `try_send` on a bounded channel. It never waits for room, and it drops the event
//!   when 16 are queued, like Go's `Notify` channel. The channel's internal waker lock is held by
//!   the consumer only for the short registration step, never across a blocking wait.
//! * It takes no lock of its own, allocates nothing, writes no output, and cannot panic: nothing in
//!   it indexes, unwraps or does arithmetic.
//! * After a terminating event it only sleeps. The sleep holds nothing, so the rest of the program
//!   is unaffected.

use std::io;
use std::sync::OnceLock;
use std::time::Duration;

use windows_sys::Win32::Foundation::{FALSE, TRUE};
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    SetConsoleCtrlHandler,
};

use crate::{ProcessSignal, SignalSink};

/// Where the handler sends events. Set once, before the handler is registered, and never cleared:
/// registrations stack and are never removed while the process runs.
static SINK: OnceLock<SignalSink> = OnceLock::new();

/// Registers the process-wide console handler. A second call is an error: the first stream keeps
/// its events, and a second sink would silently receive none.
pub(crate) fn install_signals(sink: SignalSink) -> io::Result<()> {
    if SINK.set(sink).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "console control handler already installed",
        ));
    }
    // SAFETY: `handler` is a function with the HandlerRoutine signature that lives for the whole
    // program, so the pointer Windows keeps never dangles. `1` adds it to the handler list. The
    // call takes no other pointer and reads no memory of ours.
    let added = unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    if added == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The handler Windows calls on its own thread. Safe to call from anywhere (the tests do), so it
/// is a plain `extern "system" fn`; it coerces to the `unsafe` pointer type the API wants.
extern "system" fn handler(event: u32) -> i32 {
    let signal = match event {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => ProcessSignal::Interrupt,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => ProcessSignal::Terminate,
        _ => return FALSE,
    };
    let Some(sink) = SINK.get() else {
        return FALSE;
    };
    sink.push(signal);
    if signal == ProcessSignal::Terminate {
        // Windows ends the process when this returns. Never return: let the program finish.
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
    TRUE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal_channel;
    use std::io::{BufRead, BufReader, Write};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;
    use windows_sys::Win32::System::Console::{
        AllocConsole, GenerateConsoleCtrlEvent, GetConsoleProcessList,
    };

    const MARKER: &str = "LXMF_CONSOLE_CHILD";
    const CHILD: &str = "windows::console::tests::child_reports_console_events";
    /// `CREATE_NEW_PROCESS_GROUP` (`Win32_System_Threading` is not a feature of this crate).
    /// It makes the child its own group, whose id is its process id, so that a break event can be
    /// aimed at it alone.
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const WAIT: Duration = Duration::from_secs(30);

    // Not a test of its own: with the marker set it is the child process of
    // `a_break_event_reaches_a_child_in_its_own_group`; without it, it does nothing.
    #[test]
    fn child_reports_console_events() {
        if std::env::var_os(MARKER).is_none() {
            return;
        }
        let stream = crate::subscribe_signals().unwrap();
        let mut out = std::io::stdout().lock();
        writeln!(out, "console-ready").unwrap();
        out.flush().unwrap();
        for _ in 0..2 {
            match stream.recv_timeout(WAIT) {
                Some(signal) => writeln!(out, "console-{signal:?}").unwrap(),
                None => writeln!(out, "console-timeout").unwrap(),
            }
            out.flush().unwrap();
        }
        // Still running after two interrupts: wait for the parent's line, then answer.
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        writeln!(out, "console-alive").unwrap();
    }

    /// The test process needs a console to send events through. Hosted runners may start it
    /// without one; then it makes its own.
    fn have_console() -> bool {
        let mut id = 0u32;
        // SAFETY: `id` is a live u32 and the count says the list holds one entry. The call writes
        // at most that many and returns the number of processes, or 0 without a console.
        if unsafe { GetConsoleProcessList(&raw mut id, 1) } != 0 {
            return true;
        }
        // SAFETY: AllocConsole takes no arguments. Run before the child is spawned, so the child
        // inherits the new console.
        unsafe { AllocConsole() != 0 }
    }

    fn send_break(group: u32) -> io::Result<()> {
        // SAFETY: plain integers in and out. The group id is a process created with
        // CREATE_NEW_PROCESS_GROUP, so the event reaches that group and not this process.
        if unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, group) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // Go: os/signal on Windows (CTRL_BREAK_EVENT is os.Interrupt, and the process keeps running)
    #[test]
    fn a_break_event_reaches_a_child_in_its_own_group() {
        if !have_console() {
            assert!(
                std::env::var_os("LXMF_ALLOW_SKIP_CONSOLE").is_some(),
                "no console is available and none could be created"
            );
            let _ = writeln!(std::io::stderr(), "SKIPPED (not a pass): no console");
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", CHILD, "--nocapture"])
            .env(MARKER, "1")
            .creation_flags(CREATE_NEW_PROCESS_GROUP)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let (lines, received) = mpsc::channel();
        let reader = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for line in reader.lines().map_while(Result::ok) {
                if lines.send(line).is_err() {
                    break;
                }
            }
        });
        let next = |want: &str| {
            // The libtest harness prints its own lines around the child's.
            loop {
                match received.recv_timeout(WAIT) {
                    Ok(line) if line.trim_end().ends_with(want) => return true,
                    Ok(_) => {}
                    Err(_) => return false,
                }
            }
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert!(next("console-ready"), "the child never subscribed");
            // Two breaks: both arrive, in order, and neither ends the child.
            for _ in 0..2 {
                send_break(child.id()).unwrap();
                assert!(next("console-Interrupt"), "no Interrupt reached the child");
            }
            stdin.write_all(b"go\n").unwrap();
            stdin.flush().unwrap();
            assert!(next("console-alive"), "the child did not keep running");
        }));
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
        assert!(status.success());
    }

    // Go: ctrlHandler in runtime/os_windows.go. The handler is called directly: a real close,
    // logoff or shutdown event cannot be produced by an automated run.
    #[test]
    fn the_handler_maps_events_like_go_and_blocks_only_after_terminating_events() {
        let (sink, stream) = signal_channel();
        assert!(SINK.set(sink).is_ok(), "another test installed the sink");

        for event in [CTRL_C_EVENT, CTRL_BREAK_EVENT] {
            assert_eq!(handler(event), TRUE);
            assert_eq!(stream.try_recv(), Some(ProcessSignal::Interrupt));
        }
        // Not ours: the next handler (and the default) runs.
        for event in [3, 4, 7, u32::MAX] {
            assert_eq!(handler(event), FALSE);
        }
        assert_eq!(stream.try_recv(), None);

        // Each terminating event queues Terminate and then never returns. The threads stay
        // blocked until the test process exits.
        for event in [CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT] {
            let blocked = std::thread::spawn(move || handler(event));
            assert_eq!(stream.recv_timeout(WAIT), Some(ProcessSignal::Terminate));
            std::thread::sleep(Duration::from_millis(200));
            assert!(!blocked.is_finished(), "the handler returned for {event}");
        }

        // The sink is taken, so a second install is refused without registering anything.
        let (again, _stream) = signal_channel();
        assert_eq!(
            install_signals(again).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
    }
}

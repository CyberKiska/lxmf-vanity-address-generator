//! Publishing a file without ever replacing anything, and keeping every complete copy until one
//! is verified under its final name. Port of `persist`, `collectRetained`, `retainedResult`,
//! `writeFile` and `recoverableWriteError` from `output.go`.
//!
//! The rule above all: the only potentially complete copy of a private key is never deleted.
//! "Complete" means all bytes were written; a later sync or close error does not change that.
//! At most two files are retained. Hard links share one inode, so the bytes are verified again
//! after publication even when the link call reported a failure.
//!
//! Go returns `(saved string, err error)` and never both non-empty; here that is a `Result`.

use std::ffi::OsString;
use std::fmt;

use super::OutputError;
use crate::target_path::path_bytes;

/// Concatenates byte strings: the texts carry paths, which need not be UTF-8.
pub(super) fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// Port of `recoverableWriteError`: the file was not published under its name, but a verified
/// copy exists under another one.
#[derive(Clone, Debug)]
pub(crate) struct RecoverableWriteError {
    pub(crate) target: OsString,
    pub(crate) recovery_path: Vec<u8>,
    /// Go's `cause`; `None` is a nil error, which `%v` prints as `<nil>`.
    pub(crate) cause: Option<OutputError>,
}

impl RecoverableWriteError {
    /// Go's `Error()`.
    pub(crate) fn message(&self) -> Vec<u8> {
        cat(&[
            b"could not publish ",
            &path_bytes(&self.target),
            b"; verified recovery file ",
            &self.recovery_path,
            b": ",
            self.cause.as_ref().map_or(&b"<nil>"[..], |c| c.message()),
        ])
    }
}

impl fmt::Display for RecoverableWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.message()))
    }
}

/// What `writeFile` returns instead of Go's `error`: callers use `errors.As` to find the
/// recoverable kind.
#[derive(Clone, Debug)]
pub(crate) enum WriteFileError {
    Recoverable(RecoverableWriteError),
    Plain(OutputError),
}

impl WriteFileError {
    /// The error as a plain error, for `fmt.Errorf("...: %w", err)`. `errors.Is` still finds the
    /// cause of a recoverable error (`Unwrap`).
    pub(crate) fn into_output_error(self) -> OutputError {
        match self {
            WriteFileError::Plain(error) => error,
            WriteFileError::Recoverable(recoverable) => {
                let kinds = recoverable
                    .cause
                    .as_ref()
                    .map_or_else(Vec::new, |c| c.kinds.clone());
                OutputError {
                    text: recoverable.message(),
                    kinds,
                }
            }
        }
    }
}

impl fmt::Display for WriteFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteFileError::Plain(error) => error.fmt(f),
            WriteFileError::Recoverable(error) => error.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn a_recoverable_error_prints_its_cause_when_there_is_one() {
        let error = RecoverableWriteError {
            target: OsString::from("t"),
            recovery_path: b"/d/t.tmp-X".to_vec(),
            cause: Some(OutputError::from_io(&io::ErrorKind::AlreadyExists.into())),
        };
        assert!(
            error
                .to_string()
                .starts_with("could not publish t; verified recovery file /d/t.tmp-X: ")
        );
        assert!(
            WriteFileError::Recoverable(error)
                .into_output_error()
                .is_exist()
        );
        let plain = WriteFileError::Plain(OutputError::msg("refused"));
        assert_eq!(plain.to_string(), "refused");
        assert_eq!(plain.into_output_error().to_string(), "refused");
    }
}

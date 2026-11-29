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

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;

use zeroize::Zeroizing;

use super::{IDENTITY_PRIVATE_KEY_SIZE, OutputError, OutputTarget, OwnedFile, SaveResult};
use crate::target_path::path_bytes;
use lxmf_vanity_core::identity::Identity;

/// Concatenates byte strings: the texts carry paths, which need not be UTF-8.
pub(super) fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// Go's `syscall.ENOTSUP`, the error `persist` invents when the preflight found that the
/// filesystem cannot hard-link. It is what `linkUnsupported` recognises.
fn not_supported() -> OutputError {
    // Go's text for the errno: Windows has its own.
    let text = if cfg!(windows) {
        "not supported by windows"
    } else {
        "operation not supported"
    };
    OutputError {
        text: text.as_bytes().to_vec(),
        kinds: vec![io::ErrorKind::Unsupported],
    }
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

impl OutputTarget {
    /// Port of `persist`: keeps at most two owned files. Complete files are reused on retries;
    /// a replacement is verified before a corrupt predecessor can be retired. Returns the name
    /// the verified bytes are under: `name`, or a recovery name.
    pub(crate) fn persist(
        &mut self,
        name: &OsStr,
        data: &[u8],
        state: &mut Vec<OwnedFile>,
    ) -> Result<OsString, OutputError> {
        // Permissions can change during a long search or between recovery rounds.
        self.check_directory_protection()?;
        let mut candidate: Option<OwnedFile> = None;
        let mut remaining: Vec<OwnedFile> = Vec::new();
        for f in state.iter() {
            match self.root.lstat(&f.name) {
                Err(e) if e.is_not_exist() => continue,
                Ok(entry) if f.info.is_some_and(|info| info.id != entry.id) => {
                    let text = cat(&[
                        b"retained entry ",
                        &self.full_path(&f.name),
                        b" was replaced; leaving its replacement untouched",
                    ]);
                    self.note(Some(OutputError::msg(text)));
                    continue;
                }
                _ => {}
            }
            if !f.complete {
                if let Err(cleanup) = self.remove_owned(f) {
                    self.note(Some(cleanup));
                    remaining.push(f.clone());
                }
                continue;
            }
            remaining.push(f.clone());
            match self.verify_owned(f, data, true) {
                Ok(()) if candidate.is_none() => candidate = Some(f.clone()),
                Ok(()) => {}
                Err(verify) => self.note(Some(verify)),
            }
        }
        *state = remaining;
        let candidate = match candidate {
            Some(candidate) => candidate,
            None => {
                if state.len() >= 2 {
                    return Err(OutputError::msg(
                        "retained file limit reached; cannot create another recovery file",
                    ));
                }
                let (file, temp) = self
                    .create_temp(name)
                    .map_err(|e| e.wrap("create recovery temporary"))?;
                let (record, write) = self.write_opened(file, temp.clone(), data);
                state.push(record.clone());
                if let Some(write) = write {
                    if !record.complete {
                        match self.remove_owned(&record) {
                            Ok(()) => {
                                state.pop();
                            }
                            Err(cleanup) => self.note(Some(cleanup)),
                        }
                    }
                    let context = cat(&[b"write/sync/close ", &self.full_path(&temp)]);
                    return Err(write.wrap(context));
                }
                self.verify_owned(&record, data, false)?;
                record
            }
        };
        self.operation_allowed()?;
        // A retry may have already published the requested entry before an error.
        if candidate.name == name {
            return Ok(name.to_owned());
        }
        let mut published = OwnedFile {
            name: name.to_owned(),
            info: candidate.info,
            complete: true,
        };
        let mut publish_error: Option<OutputError>;
        if self.exclusive {
            publish_error = Some(not_supported());
        } else {
            publish_error = self.root.link(&candidate.name, name).err();
            if publish_error.as_ref().is_some_and(|e| !e.is_exist()) {
                // A filesystem can report failure after creating the link. Only accept our own
                // inode, then pass it through the usual read-back.
                if let Ok(entry) = self.root.lstat(name)
                    && candidate.info.is_some_and(|info| info.id == entry.id)
                    && let Some(error) = publish_error.take()
                {
                    let context = cat(&[
                        b"link of ",
                        &self.full_path(name),
                        b" reported an error after publication",
                    ]);
                    self.note(Some(error.wrap(context)));
                }
            }
        }
        if publish_error.as_ref().is_some_and(|e| e.link_unsupported()) && state.len() < 2 {
            match self.root.create_exclusive(name) {
                Ok(file) => {
                    let (record, write) = self.write_opened(file, name.to_owned(), data);
                    published = record.clone();
                    publish_error = write;
                    state.push(record);
                }
                Err(create) => publish_error = Some(create),
            }
        }
        match publish_error {
            None => match self.verify_owned(&published, data, false) {
                Ok(()) => {
                    for f in state.iter() {
                        if f.name != name {
                            let removed = self.remove_owned(f).err();
                            self.note(removed);
                        }
                    }
                    return Ok(name.to_owned());
                }
                Err(verify) => self.note(Some(verify)),
            },
            Some(error) => {
                let context = cat(&[b"publication of ", &self.full_path(name)]);
                self.note(Some(error.wrap(context)));
            }
        }
        // Hard links alias the same inode. Verify the retained bytes again even if publication
        // reported failure; rebuild once when the shared inode changed. Callers report a
        // returned recovery name: the sidecar path deletes it.
        match self.verify_owned(&candidate, data, true) {
            Ok(()) => return Ok(candidate.name),
            Err(verify) => self.note(Some(verify)),
        }
        if state.len() < 2 {
            let (file, temp) = self.create_temp(name)?;
            let (record, write) = self.write_opened(file, temp.clone(), data);
            state.push(record.clone());
            let outcome = match write {
                None => self.verify_owned(&record, data, false).err(),
                Some(write) => Some(write),
            };
            return match outcome {
                None => {
                    self.note(Some(OutputError::msg(
                        "publication verification failed; rebuilt the copy from memory",
                    )));
                    Ok(temp)
                }
                Some(error) => Err(error),
            };
        }
        Err(OutputError::msg(
            "publication verification failed; retained files are unverified",
        ))
    }

    /// Port of `collectRetained`: classifies every retained file that still exists. A complete
    /// file that verifies, in a directory that is still protected, is a verified recovery copy;
    /// anything else that exists is unverified. `saved` is the name already reported.
    pub(crate) fn collect_retained(
        &mut self,
        data: &[u8],
        saved: Option<&OsStr>,
        result: &mut SaveResult,
    ) {
        if self.retained.is_empty() {
            return;
        }
        let protection = self.check_directory_protection().err();
        let protected = protection.is_none();
        self.note(protection);
        // `verify_owned` never touches `retained`, so it can be walked by value.
        let retained = std::mem::take(&mut self.retained);
        for f in &retained {
            if saved == Some(f.name.as_os_str()) {
                continue;
            }
            match self.root.lstat(&f.name) {
                Err(e) if e.is_not_exist() => continue,
                Ok(entry) if f.info.is_some_and(|info| info.id != entry.id) => continue,
                _ => {}
            }
            let path = self.root.name().join(&f.name);
            if protected && f.complete && self.verify_owned(f, data, true).is_ok() {
                if saved.is_none() {
                    let text = cat(&[
                        b"verified recovery file ",
                        &self.full_path(&f.name),
                        b" has no sidecar",
                    ]);
                    self.note(Some(OutputError::msg(text)));
                }
                super::append_unique(&mut result.verified, path);
            } else {
                super::append_unique(&mut result.unverified, path);
            }
        }
        self.retained = retained;
    }

    /// Port of `retainedResult`: what is left behind when the winner is abandoned, or when the
    /// save is over. Nothing is written.
    pub(crate) fn retained_result(&mut self, identity: &Identity) -> SaveResult {
        let mut data = Zeroizing::new([0u8; IDENTITY_PRIVATE_KEY_SIZE]);
        identity.private_file_bytes(&mut data);
        let mut result = SaveResult::default();
        self.collect_retained(&data[..], None, &mut result);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::super::fault::{FaultRule, TempDir, faulty, test_output};
    use super::super::save::fixtures::*;
    use super::*;

    fn injected(what: &str) -> OutputError {
        OutputError::msg(format!("injected {what}"))
    }

    fn text(error: &OutputError) -> String {
        error.to_string()
    }

    fn deviations(out: &OutputTarget) -> String {
        String::from_utf8_lossy(&out.deviations.join(&b'\n')).into_owned()
    }

    /// A complete private file written through the target and recorded in `state`.
    fn put(out: &mut OutputTarget, data: &[u8], state: &mut Vec<OwnedFile>) -> OwnedFile {
        let (file, temp) = out.create_temp(OsStr::new("saved")).unwrap();
        let (record, error) = out.write_opened(file, temp, data);
        assert!(error.is_none(), "{error:?}");
        state.push(record.clone());
        record
    }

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

    // ---- persist --------------------------------------------------------------------------

    #[test]
    fn persist_refuses_to_create_a_third_file_when_two_retained_ones_do_not_verify() {
        let dir = TempDir::new("limit");
        let mut out = test_output(&dir.path().join("saved"));
        let mut state = Vec::new();
        put(&mut out, &[1u8; 64], &mut state);
        put(&mut out, &[2u8; 64], &mut state);
        let error = out
            .persist(OsStr::new("saved"), &[3u8; 64], &mut state)
            .unwrap_err();
        assert_eq!(
            text(&error),
            "retained file limit reached; cannot create another recovery file"
        );
        assert_eq!(state.len(), 2);
        assert_eq!(dir.entries().len(), 2, "nothing is deleted to make room");
        assert!(deviations(&out).contains("verification: read-back differs at "));
    }

    #[test]
    fn persist_reuses_a_good_retained_copy_and_removes_the_incomplete_one() {
        let dir = TempDir::new("reuse");
        let mut out = test_output(&dir.path().join("saved"));
        let mut state = Vec::new();
        let (file, temp) = out.create_temp(OsStr::new("saved")).unwrap();
        // A short copy: the record says it is incomplete, as `write_opened` does after a short
        // write.
        let (partial, _) = out.write_opened(file, temp, &[1u8; 16]);
        state.push(OwnedFile {
            complete: false,
            ..partial
        });
        let good = put(&mut out, &golden_bytes(), &mut state);
        let saved = out
            .persist(OsStr::new("saved"), &golden_bytes(), &mut state)
            .unwrap();
        assert_eq!(saved, "saved");
        // The good copy was reused (no third file was made), and the incomplete one went.
        assert_eq!(dir.entries(), ["saved"]);
        assert_eq!(
            std::fs::read(dir.path().join("saved")).unwrap(),
            golden_bytes()
        );
        assert!(state.iter().any(|f| f.name == good.name));
    }

    #[test]
    fn persist_keeps_an_incomplete_file_it_cannot_remove_and_reports_it() {
        let dir = TempDir::new("keep-incomplete");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        let mut state = Vec::new();
        let (file, temp) = out.create_temp(OsStr::new("saved")).unwrap();
        let (record, _) = out.write_opened(file, temp, &[7u8; 64]);
        state.push(OwnedFile {
            complete: false,
            ..record
        });
        let incomplete = dir.entries();
        faults.rule(FaultRule::new("remove", 1, injected("EPERM")));
        let saved = out
            .persist(OsStr::new("saved"), &golden_bytes(), &mut state)
            .unwrap();
        assert_eq!(saved, "saved");
        assert!(
            deviations(&out).contains(": injected EPERM"),
            "{}",
            deviations(&out)
        );
        // The final cleanup pass retires it once the removal works again.
        assert_eq!(dir.entries(), ["saved"], "was {incomplete:?}");
    }

    #[test]
    fn persist_leaves_a_replaced_retained_entry_untouched_and_says_so() {
        let dir = TempDir::new("replaced");
        let mut out = test_output(&dir.path().join("saved"));
        let mut state = Vec::new();
        let record = put(&mut out, &golden_bytes(), &mut state);
        let path = dir.path().join(&record.name);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"someone else's file").unwrap();
        let saved = out
            .persist(OsStr::new("saved"), &golden_bytes(), &mut state)
            .unwrap();
        assert_eq!(saved, "saved");
        assert!(
            deviations(&out).contains(&format!(
                "retained entry {} was replaced; leaving its replacement untouched",
                path.display()
            )),
            "{}",
            deviations(&out)
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"someone else's file");
        assert!(state.is_empty() || state.iter().all(|f| f.name != record.name));
        assert_eq!(dir.entries().len(), 2);
    }

    #[test]
    fn persist_returns_the_requested_name_when_a_retry_already_published_it() {
        let dir = TempDir::new("already");
        let mut out = test_output(&dir.path().join("saved"));
        let mut state = Vec::new();
        let first = out
            .persist(OsStr::new("saved"), &golden_bytes(), &mut state)
            .unwrap();
        assert_eq!(first, "saved");
        // The published entry is itself retained (as after an exclusive-create publication).
        let published = OwnedFile {
            name: OsString::from("saved"),
            info: out.root.lstat(OsStr::new("saved")).ok(),
            complete: true,
        };
        let mut state = vec![published];
        let again = out
            .persist(OsStr::new("saved"), &golden_bytes(), &mut state)
            .unwrap();
        assert_eq!(again, "saved");
        assert_eq!(dir.entries(), ["saved"]);
    }

    #[test]
    fn persist_checks_the_directory_protection_first() {
        let dir = TempDir::new("protect-first");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("stat", 1, injected("EIO")));
        let mut state = Vec::new();
        let error = out
            .persist(OsStr::new("saved"), &golden_bytes(), &mut state)
            .unwrap_err();
        assert_eq!(
            text(&error),
            "inspect opened output directory: injected EIO"
        );
        assert_eq!(faults.calls("open"), 0);
        assert!(dir.entries().is_empty());
    }

    #[test]
    fn a_failed_create_names_the_step() {
        let dir = TempDir::new("create-fails");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("open", 1, injected("ENOSPC")));
        let mut state = Vec::new();
        let error = out
            .persist(OsStr::new("saved"), &golden_bytes(), &mut state)
            .unwrap_err();
        assert_eq!(text(&error), "create recovery temporary: injected ENOSPC");
        assert!(state.is_empty() && dir.entries().is_empty());
    }

    #[test]
    fn a_failed_write_of_a_new_copy_names_the_file_and_keeps_a_complete_one() {
        let dir = TempDir::new("write-names");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        faults.rule(FaultRule::new("sync", 1, injected("EIO")));
        let mut state = Vec::new();
        let error = out
            .persist(OsStr::new("saved"), &golden_bytes(), &mut state)
            .unwrap_err();
        let entries = dir.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            text(&error),
            format!(
                "write/sync/close {}: injected EIO",
                dir.path().join(&entries[0]).display()
            )
        );
        assert_eq!(state.len(), 1, "the complete copy is retained");
        assert!(state[0].complete);
    }

    #[test]
    fn persist_stops_between_operations_when_the_deadline_passes() {
        let dir = TempDir::new("persist-deadline");
        let (mut out, faults) = faulty(&dir.path().join("saved"));
        out.recovery_deadline = expired();
        let mut state = Vec::new();
        let error = out
            .persist(OsStr::new("saved"), &golden_bytes(), &mut state)
            .unwrap_err();
        assert!(
            text(&error).ends_with("save recovery deadline reached between file operations"),
            "{error}"
        );
        assert_eq!(faults.calls("open"), 0);
    }
}
